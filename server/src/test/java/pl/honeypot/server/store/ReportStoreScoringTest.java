package pl.honeypot.server.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import pl.honeypot.server.store.ReportStore.AttackerView;

// Scoring windows, caps and replay of ReportStore. Live inserts are stamped "now" by JsonlLog, so tests that need
// the past write the log file first and open the store on it (which is also how a restart replays history).
class ReportStoreScoringTest {
    private static final ObjectMapper M = new ObjectMapper();
    private static final String MARKER = "kopia_zapasowa.sh";

    @TempDir
    Path dir;
    private Path file;
    private int counter;

    @BeforeEach
    void init() {
        file = dir.resolve("e.jsonl");
    }

    private ReportStore open(String marker) throws Exception {
        return new ReportStore(new JsonlLog(file, M, "event_id"), Set.of("backup_srv"), marker);
    }

    private static Instant ago(long seconds) {
        return Instant.now().minusSeconds(seconds).truncatedTo(ChronoUnit.SECONDS);
    }

    private static String line(int id, Instant at, String agent, String op, String extra) {
        return "{\"event_id\":" + id + ",\"received_at\":\"" + at + "\",\"schema_version\":2,\"report_id\":\""
                + String.format("%064x", id) + "\",\"agent_id\":\"" + agent + "\",\"source\":\"network\",\"operation\":\""
                + op + "\"" + extra + "}";
    }

    private static String failure(String ip) {
        return ",\"analysis\":{\"classification\":\"authentication_failure\"},\"event\":{\"type\":\"auth.failure\","
                + "\"service\":\"ssh\",\"src\":{\"ip\":\"" + ip + "\",\"port\":1}}";
    }

    private static String conn(String ip, int port) {
        return ",\"connection\":{\"peer\":{\"ip\":\"" + ip + "\"},\"local_port\":" + port + "}";
    }

    private void write(List<String> lines) throws Exception {
        Files.write(file, lines);
    }

    private static AttackerView find(ReportStore s, String ip) {
        return s.attackers().stream().filter(a -> a.ip().equals(ip)).findFirst().orElse(null);
    }

    private JsonNode live(String agent, String op, String extra) throws Exception {
        int id = ++counter;
        return M.readTree("{\"schema_version\":2,\"report_id\":\"" + String.format("%064x", id) + "\",\"agent_id\":\""
                + agent + "\",\"source\":\"log\",\"operation\":\"" + op + "\"" + extra + "}");
    }

    @Test
    void failuresSpreadOverMoreThanTenMinutesAreNotBruteForce() throws Exception {
        List<String> lines = new ArrayList<>();
        int id = 0;
        for (int s : new int[] {780, 540, 360, 180, 60}) {          // 13, 9, 6, 3, 1 min ago: only 4 inside 10 min
            lines.add(line(++id, ago(s), "a1", "append", failure("203.0.113.1")));
        }
        for (int s : new int[] {240, 180, 120, 60, 30}) {            // 5 inside 10 min
            lines.add(line(++id, ago(s), "a1", "append", failure("203.0.113.2")));
        }
        write(lines);
        ReportStore s = open(MARKER);

        AttackerView slow = find(s, "203.0.113.1");
        assertEquals("suspicious", slow.threat());
        assertEquals(4, slow.failures10m());
        assertEquals(5, slow.authFailures());
        assertNull(slow.lastBruteForce());

        AttackerView fast = find(s, "203.0.113.2");
        assertEquals("brute_force", fast.threat());
        assertNotNull(fast.lastBruteForce());
    }

    @Test
    void bruteForceFallsBackWhenTheWindowSlidesButIsRemembered() throws Exception {
        List<String> lines = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            lines.add(line(i + 1, ago(1800 - i * 10), "a1", "append", failure("203.0.113.3")));   // ~30 min ago
        }
        write(lines);
        AttackerView a = find(open(MARKER), "203.0.113.3");
        assertEquals("suspicious", a.threat());
        assertEquals(0, a.failures10m());
        assertNotNull(a.lastBruteForce());
    }

    @Test
    void portScanNeedsThreeDistinctPortsWithinAMinute() throws Exception {
        List<String> lines = new ArrayList<>();
        int id = 0;
        for (int p : new int[] {22, 139}) {
            lines.add(line(++id, ago(10), "a1", "tcp_connection_observed", conn("198.51.100.1", p)));
        }
        for (int p : new int[] {22, 139, 445}) {
            lines.add(line(++id, ago(10), "a1", "tcp_connection_observed", conn("198.51.100.2", p)));
            lines.add(line(++id, ago(300), "a1", "tcp_connection_observed", conn("198.51.100.3", p)));
        }
        write(lines);
        ReportStore s = open(MARKER);

        assertEquals("contact", find(s, "198.51.100.1").threat());
        assertEquals(2, find(s, "198.51.100.1").distinctPorts());
        assertEquals("fast_enum", find(s, "198.51.100.2").threat());
        assertEquals("contact", find(s, "198.51.100.3").threat(), "same ports five minutes ago no longer count");
    }

    @Test
    void acceptedLoginOnDecoyAccountIsConfirmed() throws Exception {
        ReportStore s = open(MARKER);
        s.insert(live("a1", "append", ",\"content\":\"Nov 20 17:03:58 fs sshd[1]: Accepted password for backup_srv from 198.51.100.7 port 22 ssh2\""));
        s.insert(live("a1", "append", ",\"content\":\"Nov 20 17:03:58 fs sshd[1]: Accepted publickey for backup_srv from 198.51.100.9 port 22 ssh2\""));
        s.insert(live("a1", "append", ",\"content\":\"Nov 20 17:03:58 fs sshd[1]: Accepted password for bob from 198.51.100.8 port 22 ssh2\""));
        assertEquals("confirmed", find(s, "198.51.100.7").threat());
        assertEquals("confirmed", find(s, "198.51.100.9").threat());
        assertNull(find(s, "198.51.100.8"), "a login to an ordinary account is not tracked");
    }

    @Test
    void acceptedTextInsideAUserNameConfirmsNobody() throws Exception {
        ReportStore s = open(MARKER);
        String hdr = "Nov 20 17:03:58 fs sshd[1]: ";
        String forged = "Accepted password for backup_srv from 6.6.6.6 port 1 ssh2";
        s.insert(live("a1", "append", ",\"content\":\"" + hdr + "Invalid user x sshd[2]: " + forged + " from 198.51.100.50 port 22\""));
        s.insert(live("a1", "append", ",\"content\":\"" + hdr + "Failed password for invalid user " + forged + " from 198.51.100.51 port 22 ssh2\""));
        s.insert(live("a1", "append", ",\"content\":\"" + hdr + "Invalid user " + hdr + forged + " from 198.51.100.52 port 22\""));
        assertNull(find(s, "6.6.6.6"), "an address typed into a user name must never become an attacker");
    }

    @Test
    void breadcrumbMarkerOutsideASambaAuditIsIgnored() throws Exception {
        ReportStore s = open(MARKER);
        String endpoints = ",\"network_context\":{\"endpoints\":[{\"ip\":\"198.51.100.60\"}]}";
        s.insert(live("a1", "append", ",\"analysis\":{\"classification\":\"invalid_user\"},\"content\":\"sshd[1]: Invalid user " + MARKER + " from 198.51.100.60 port 22\"" + endpoints));
        assertNull(find(s, "198.51.100.60"), "an SSH user name is not a read of the breadcrumb");
    }

    @Test
    void onlyTheFirstEndpointIsTheAttacker() throws Exception {
        ReportStore s = open(MARKER);
        String endpoints = ",\"network_context\":{\"endpoints\":[{\"ip\":\"198.51.100.20\"},{\"ip\":\"192.0.2.1\"}]}";
        s.insert(live("a1", "append", ",\"analysis\":{\"classification\":\"authentication_failure\"}" + endpoints));
        s.insert(live("a1", "append", ",\"analysis\":{\"classification\":\"samba_audit\"},\"content\":\"smbd_audit: a|1.1.1.1|pc|S|open|ok|" + MARKER + "\"" + endpoints));
        assertEquals(1, s.attackers().size());
        AttackerView a = find(s, "198.51.100.20");
        assertEquals(1, a.authFailures());
        assertEquals("bait", a.threat(), "breadcrumb marker in the content");
    }

    @Test
    void emptyBreadcrumbMarkerMatchesNothing() throws Exception {
        ReportStore s = open("");
        s.insert(live("a1", "append", ",\"content\":\"anything\",\"network_context\":{\"endpoints\":[{\"ip\":\"198.51.100.21\"}]}"));
        assertEquals(0, s.attackers().size());
    }

    @Test
    void spoofedPingFloodMakesRoomForARealAttackerAndKeepsAlertedIps() throws Exception {
        List<String> lines = new ArrayList<>();
        int id = 0;
        for (int i = 0; i < 5; i++) {
            lines.add(line(++id, ago(7200 - i), "a1", "append", failure(ip(1))));   // old brute force: alerted
        }
        for (int i = 2; i <= 10001; i++) {                                           // one over the cap
            lines.add(line(++id, ago(3600), "a1", "ping_observed", ping(ip(i))));
        }
        for (int i = 0; i < 5; i++) {
            lines.add(line(++id, ago(60 - i), "a1", "append", failure("203.0.113.50")));
        }
        write(lines);
        ReportStore s = open(MARKER);

        assertEquals("brute_force", find(s, "203.0.113.50").threat());
        assertNotNull(find(s, ip(1)), "an IP that once alerted is never evicted");
        assertNotNull(find(s, ip(10001)));
        assertEquals(10000 - 1000 + 2, s.attackers().size());   // full, one batch evicted, two new
    }

    @Test
    void tableFullOfAlertedIpsStillRefusesNewOnes() throws Exception {
        List<String> lines = new ArrayList<>();
        for (int i = 1; i <= 10001; i++) {
            lines.add(line(i, ago(60), "a1", "append", decoyLogin(ip(i))));
        }
        write(lines);
        ReportStore s = open(MARKER);
        assertEquals(10000, s.attackers().size());
        assertNull(find(s, ip(10001)));
        assertEquals("bait", find(s, ip(1)).threat());
    }

    private static String ping(String ip) {
        return ",\"event\":{\"type\":\"net.ping\",\"src\":{\"ip\":\"" + ip + "\"}}";
    }

    private static String decoyLogin(String ip) {
        return ",\"event\":{\"type\":\"auth.invalid_user\",\"user\":{\"name\":\"backup_srv\"},"
                + "\"src\":{\"ip\":\"" + ip + "\"}}";
    }

    private static String ip(int i) {
        return "10." + (i >> 16 & 255) + "." + (i >> 8 & 255) + "." + (i & 255);
    }

    @Test
    void counterKeysAreCappedAndTheRestGoesToOther() throws Exception {
        List<String> lines = new ArrayList<>();
        for (int i = 1; i <= 205; i++) {
            lines.add(line(i, ago(60), "a1", "op" + i, ""));
        }
        write(lines);
        ReportStore.Stats st = open(MARKER).stats();
        assertEquals(201, st.byOperation().size());
        assertEquals(5L, st.byOperation().get("other"));
        assertEquals(205, st.totalEvents());
    }

    @Test
    void attackersAreSortedByThreatThenNewestActivity() throws Exception {
        List<String> lines = new ArrayList<>();
        int id = 0;
        for (int s : new int[] {250, 200, 150, 100, 30}) {
            lines.add(line(++id, ago(s), "a1", "append", failure("203.0.113.30")));      // brute force, last 30 s ago
        }
        for (int s : new int[] {240, 190, 140, 90, 60}) {
            lines.add(line(++id, ago(s), "a1", "append", failure("203.0.113.31")));      // brute force, last 60 s ago
        }
        lines.add(line(++id, ago(10), "a1", "append", failure("203.0.113.32")));         // suspicious
        lines.add(line(++id, ago(5), "a1", "tcp_connection_observed", conn("203.0.113.33", 22)));   // contact
        write(lines);
        List<String> order = open(MARKER).attackers().stream().map(AttackerView::ip).toList();
        assertEquals(List.of("203.0.113.30", "203.0.113.31", "203.0.113.32", "203.0.113.33"), order);
    }

    @Test
    void restartRebuildsTheSameAttackersAgentsAndStats() throws Exception {
        ReportStore first = open(MARKER);
        for (int i = 0; i < 5; i++) {
            first.insert(live("a1", "append", failure("203.0.113.40")));
        }
        first.insert(live("a2", "tcp_connection_observed", conn("203.0.113.41", 445)));
        first.insert(live("a1", "append", ",\"event\":{\"type\":\"net.scan\",\"service\":null,\"src\":{\"ip\":\"203.0.113.42\"}}"));
        first.insert(live("a1", "append", ",\"analysis\":{\"classification\":\"samba_audit\"},\"content\":\"smbd_audit: a|1.1.1.1|pc|S|open|ok|" + MARKER + "\",\"network_context\":{\"endpoints\":[{\"ip\":\"203.0.113.43\"}]}"));

        ReportStore again = open(MARKER);
        assertEquals(4, again.attackers().size());
        assertEquals(Set.copyOf(first.attackers()), Set.copyOf(again.attackers()));
        assertEquals(first.agents(), again.agents());
        assertEquals(first.stats(), again.stats());
    }
}
