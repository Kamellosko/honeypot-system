package pl.honeypot.server.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import pl.honeypot.server.store.ReportStore.AttackerView;

// Password spraying, reconnaissance signals and the attack timeline.
class ReportStoreReconTest {
    private static final ObjectMapper M = new ObjectMapper();
    private static final String IP = "203.0.113.7";

    @TempDir
    Path dir;
    private final List<String> lines = new ArrayList<>();
    private final Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

    private void add(long minutesAgo, String classification, String rest) {
        int id = lines.size() + 1;
        lines.add("{\"event_id\":" + id + ",\"received_at\":\"" + now.minusSeconds(minutesAgo * 60)
                + "\",\"schema_version\":2,\"report_id\":\"" + String.format("%064x", id)
                + "\",\"agent_id\":\"a1\",\"source\":\"log\",\"operation\":\"append\",\"analysis\":{\"classification\":\""
                + classification + "\"}" + rest + "}");
    }

    private void event(long minutesAgo, String type, String user) {
        add(minutesAgo, "auth.failure".equals(type) ? "authentication_failure" : "x", ",\"event\":{\"type\":\"" + type
                + "\",\"service\":\"smb\",\"src\":{\"ip\":\"" + IP + "\"},\"user\":"
                + (user == null ? "null" : "{\"name\":\"" + user + "\"}") + "}");
    }

    private ReportStore store() throws Exception {
        Path file = dir.resolve("e.jsonl");
        Files.write(file, lines);
        return new ReportStore(new JsonlLog(file, M, "event_id"), Set.of("backup_srv"), "marker");
    }

    private AttackerView only() throws Exception {
        List<AttackerView> all = store().attackers();
        assertEquals(1, all.size());
        return all.get(0);
    }

    private String at(long minutesAgo) {
        return now.minusSeconds(minutesAgo * 60).toString();
    }

    @Test
    void fourAccountsWithinAnHourAreASpray() throws Exception {
        event(50, "auth.failure", "anna");
        event(35, "auth.invalid_user", "jan");
        event(20, "auth.attempt", "ola");
        event(5, "auth.failure", "piotr");
        AttackerView a = only();
        assertEquals("spray", a.threat());
        assertEquals(4, a.accounts1h());
    }

    @Test
    void windowsRetryingTwoAccountsIsNotASpray() throws Exception {
        for (int i = 0; i < 4; i++) {
            event(50 - i * 12, "auth.failure", i % 2 == 0 ? "Administrator" : "ADMINISTRATOR");
            event(50 - i * 12, "auth.failure", "m.nowak");
        }
        AttackerView a = only();
        assertEquals("suspicious", a.threat());
        assertEquals(2, a.accounts1h());
    }

    @Test
    void accountsSpreadOverMoreThanAnHourAreNotASpray() throws Exception {
        event(100, "auth.failure", "anna");
        event(70, "auth.failure", "jan");
        event(30, "auth.failure", "ola");
        event(5, "auth.failure", "piotr");
        assertEquals("suspicious", only().threat());
    }

    @Test
    void sprayRanksAboveBruteForceAndBelowBait() throws Exception {
        for (String u : new String[] {"anna", "jan", "ola", "piotr", "ewa", "adam"}) {
            event(3, "auth.failure", u);
        }
        assertEquals("spray", only().threat());
        event(1, "auth.failure", "backup_srv");
        assertEquals("bait", only().threat());
    }

    @Test
    void sprayIsMailedAndQuietReconIsNot() throws Exception {
        ReportStore s = store();
        List<AlertNotice> sent = new ArrayList<>();
        s.setAlertSink(sent::add);
        event(0, "net.ping", null);
        event(0, "net.nbns_query", null);
        event(0, "auth.anonymous", null);
        for (String l : lines) {
            s.insert(M.readTree(l));
        }
        assertTrue(sent.isEmpty());
        lines.clear();
        for (int i = 0; i < 10; i++) {
            event(0, "net.ping", null);   // moves the report ids past the ones already seen
        }
        for (String u : new String[] {"anna", "jan", "ola", "piotr"}) {
            event(0, "auth.failure", u);
        }
        for (String l : lines.subList(10, 14)) {
            s.insert(M.readTree(l));
        }
        assertEquals(1, sent.size());
        assertEquals("spray", sent.get(0).attacker().threat());
        assertTrue(sent.get(0).reason().contains("4+"));
    }

    @Test
    void pingIsOnlyContactWhileNbnsAndAnonymousSessionAreSuspicious() throws Exception {
        event(9, "net.ping", null);
        assertEquals("contact", only().threat());
        event(8, "net.nbns_query", null);
        AttackerView a = only();
        assertEquals("suspicious", a.threat());
        assertTrue(a.nbnsQuery());
        assertFalse(a.anonymousSession());
        lines.clear();
        event(8, "auth.anonymous", null);
        a = only();
        assertEquals("suspicious", a.threat());
        assertTrue(a.anonymousSession());
        assertEquals(0, store().stats().unknownEventTypes());
    }

    @Test
    void timelineKeepsTheFirstMomentOfEachStageInOrder() throws Exception {
        add(40, "tcp_connection", ",\"connection\":{\"peer\":{\"ip\":\"" + IP + "\"},\"local_port\":445}");
        event(30, "net.scan", null);
        event(25, "net.scan", null);
        event(20, "auth.failure", "anna");
        event(10, "auth.failure", "backup_srv");
        AttackerView a = only();
        assertEquals(List.of("contact", "recon", "login", "bait"), List.copyOf(a.stages().keySet()));
        assertEquals(at(40), a.stages().get("contact"));
        assertEquals(at(30), a.stages().get("recon"));
        assertEquals(at(20), a.stages().get("login"));
        assertEquals(at(10), a.stages().get("bait"));

        add(5, "authentication_success", ",\"content\":\"Nov 20 17:03:58 host sshd[1]: Accepted password for backup_srv from "
                + IP + " port 5 ssh2\"");
        assertEquals(at(5), only().stages().get("takeover"));
    }

    // The PAM line (auth.attempt) can arrive before the sshd line, so it alone must leave a complete, sortable entry.
    @Test
    void passwordAttemptAloneHasALastSeenTime() throws Exception {
        event(5, "auth.attempt", "anna");
        for (String ip : new String[] {"203.0.113.8", "203.0.113.9"}) {
            add(4, "authentication_attempt", ",\"event\":{\"type\":\"auth.attempt\",\"service\":\"ssh\",\"src\":{\"ip\":\""
                    + ip + "\"},\"user\":{\"name\":\"jan\"}}");
        }
        List<AttackerView> all = store().attackers();
        assertEquals(3, all.size());
        assertEquals(at(5), all.get(2).lastSeen());
    }

    // Windows opening the "Network" folder reads the WS-Discovery description on 5357, then tries 445 and 139.
    @Test
    void windowsBrowsingTheNetworkFolderIsNotAPortScan() throws Exception {
        for (int port : new int[] {5357, 445, 139}) {
            add(0, "tcp_connection", ",\"connection\":{\"peer\":{\"ip\":\"" + IP + "\"},\"local_port\":" + port + "}");
        }
        AttackerView a = only();
        assertEquals("contact", a.threat());
        assertEquals(3, a.connections());
        add(0, "tcp_connection", ",\"connection\":{\"peer\":{\"ip\":\"" + IP + "\"},\"local_port\":22}");
        assertEquals("fast_enum", only().threat());
    }
}
