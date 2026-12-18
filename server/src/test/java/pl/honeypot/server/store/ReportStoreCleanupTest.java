package pl.honeypot.server.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

// Daily cleanup: heartbeats, loopback connections and stale "contact" addresses go; everything else stays.
class ReportStoreCleanupTest {
    private static final ObjectMapper M = new ObjectMapper();
    private static final Duration WEEK = Duration.ofDays(7);

    @TempDir
    Path dir;
    private Path file;

    @BeforeEach
    void init() {
        file = dir.resolve("e.jsonl");
    }

    private ReportStore open() throws Exception {
        return new ReportStore(new JsonlLog(file, M, "event_id"), Set.of("backup_srv"), Set.of("svc-admin"), "kopia_zapasowa.sh");
    }

    private static Instant days(int d) {
        return Instant.now().minus(d, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
    }

    private static String line(int id, Instant at, String agent, String op, String extra) {
        return "{\"event_id\":" + id + ",\"received_at\":\"" + at + "\",\"schema_version\":2,\"report_id\":\""
                + String.format("%064x", id) + "\",\"agent_id\":\"" + agent + "\",\"source\":\"network\",\"operation\":\""
                + op + "\"" + extra + "}";
    }

    private static String conn(String ip) {
        return ",\"connection\":{\"peer\":{\"ip\":\"" + ip + "\"},\"local_port\":22}";
    }

    private static String failure(String ip) {
        return ",\"analysis\":{\"classification\":\"authentication_failure\"},\"event\":{\"type\":\"auth.failure\","
                + "\"service\":\"ssh\",\"src\":{\"ip\":\"" + ip + "\",\"port\":1}}";
    }

    private static final String HEARTBEAT = ",\"event\":{\"type\":\"system.heartbeat\"}";
    private static final String GAP = ",\"event\":{\"type\":\"system.observation_gap\"}";

    private void write(List<String> lines) throws Exception {
        Files.write(file, lines);
    }

    private Set<Long> idsOnDisk() throws Exception {
        Set<Long> ids = new TreeSet<>();
        for (String l : Files.readAllLines(file)) {
            JsonNode n = M.readTree(l);
            ids.add(n.get("event_id").asLong());
        }
        return ids;
    }

    @Test
    void cleanupKeepsEvidenceOfAddressesThatOnceReachedAnAlertLevel() throws Exception {
        List<String> lines = new ArrayList<>();
        int id = 0;
        for (int i = 0; i < 5; i++) {   // brute force 10 days ago: its 10-minute window is long gone, so it reads "contact" now
            lines.add(line(++id, days(10).plusSeconds(i * 10), "a1", "append", failure("203.0.113.50")));
        }
        for (int p = 0; p < 3; p++) {   // fast enumeration (three ports within a minute) 10 days ago
            lines.add(line(++id, days(10).plusSeconds(p), "a1", "tcp_connection_observed",
                    ",\"connection\":{\"peer\":{\"ip\":\"203.0.113.51\"},\"local_port\":" + (20 + p) + "}"));
        }
        lines.add(line(++id, days(10), "a1", "append", ",\"event\":{\"type\":\"net.scan\",\"src\":{\"ip\":\"203.0.113.52\"}}"));
        lines.add(line(++id, days(10), "a1", "tcp_connection_observed", conn("203.0.113.53")));   // plain contact: goes
        write(lines);
        ReportStore s = open();
        JsonlLog.Rewritten r = s.cleanup(WEEK);
        assertEquals(1, r.removed(), "only the plain contact is noise; scanners and brute-forcers are evidence");
        assertEquals(Set.of(1L, 2L, 3L, 4L, 5L, 6L, 7L, 8L, 9L), idsOnDisk());
    }

    private List<String> mixed() {
        List<String> lines = new ArrayList<>();
        lines.add(line(1, days(1), "a1", "heartbeat", HEARTBEAT));                       // noise
        lines.add(line(2, days(1), "a1", "tcp_connection_observed", conn("127.0.0.1")));  // loopback
        lines.add(line(3, days(10), "a1", "tcp_connection_observed", conn("198.51.100.1")));   // stale contact
        lines.add(line(4, days(1), "a1", "tcp_connection_observed", conn("198.51.100.2")));    // fresh contact
        for (int i = 0; i < 5; i++) {
            lines.add(line(5 + i, days(10), "a1", "append", failure("198.51.100.3")));   // suspicious, old
        }
        lines.add(line(10, days(10), "a1", "append", ",\"path\":\"/x\""));   // no address at all
        lines.add(line(11, days(10), "a1", "observation_gap", GAP));
        return lines;
    }

    @Test
    void removesHeartbeatsLoopbackAndStaleContactButKeepsTheRest() throws Exception {
        write(mixed());
        JsonlLog.Rewritten r = open().cleanup(WEEK);
        assertEquals(3, r.removed());
        assertEquals(8, r.kept());
        assertEquals(Set.of(4L, 5L, 6L, 7L, 8L, 9L, 10L, 11L), idsOnDisk());
    }

    @Test
    void neverRemovesAnyRecordOfAnEscalatedAddress() throws Exception {
        List<String> lines = new ArrayList<>();
        lines.add(line(1, days(10), "a1", "tcp_connection_observed", conn("198.51.100.5")));
        lines.add(line(2, days(10), "a1", "append", failure("198.51.100.5")));
        lines.add(line(3, days(10), "a1", "tcp_connection_observed", conn("198.51.100.6")));
        lines.add(line(4, days(10), "a1", "net_scan",
                ",\"event\":{\"type\":\"net.scan\",\"src\":{\"ip\":\"198.51.100.6\"}}"));
        write(lines);
        assertEquals(0, open().cleanup(WEEK).removed());
        assertEquals(Set.of(1L, 2L, 3L, 4L), idsOnDisk());
    }

    @Test
    void stateAfterCleanupEqualsStateAfterRestart() throws Exception {
        write(mixed());
        ReportStore s = open();
        s.cleanup(WEEK);
        ReportStore fresh = open();
        assertEquals(Set.copyOf(fresh.attackers()), Set.copyOf(s.attackers()));
        assertEquals(fresh.stats(), s.stats());
    }

    @Test
    void cleanupKeepsAgentsOnline() throws Exception {
        write(List.of(line(1, days(10), "old", "append", ",\"path\":\"/x\""),
                line(2, days(10), "old", "heartbeat", HEARTBEAT)));   // something to remove, so the state is rebuilt
        ReportStore s = open();
        String hb = "{\"schema_version\":2,\"report_id\":\"" + String.format("%064x", 99)
                + "\",\"agent_id\":\"hbonly\",\"source\":\"system\",\"operation\":\"heartbeat\"" + HEARTBEAT + "}";
        assertTrue(s.insert(M.readTree(hb)).ignored());
        assertEquals(1, s.cleanup(WEEK).removed());
        var byId = new java.util.HashMap<String, ReportStore.AgentView>();
        s.agents().forEach(a -> byId.put(a.agentId(), a));
        assertEquals("online", byId.get("hbonly").status());
        assertEquals(1, byId.get("hbonly").totalReports());
        assertEquals("offline", byId.get("old").status());
    }

    @Test
    void cleanupOfMissingFileIsHarmless() throws Exception {
        JsonlLog.Rewritten r = open().cleanup(WEEK);
        assertEquals(0, r.kept());
        assertEquals(0, r.removed());
        assertFalse(Files.exists(file));
    }

    @Test
    void failedRewriteLeavesStateUntouched() throws Exception {
        assumeFalse("root".equals(System.getProperty("user.name")));
        write(mixed());
        ReportStore s = open();
        var attackers = Set.copyOf(s.attackers());
        var stats = s.stats();
        assertTrue(dir.toFile().setWritable(false));
        try {
            assertThrows(UncheckedIOException.class, () -> s.cleanup(WEEK));
        } finally {
            dir.toFile().setWritable(true);
        }
        assertEquals(attackers, Set.copyOf(s.attackers()));
        assertEquals(stats, s.stats());
        assertEquals(11, Files.readAllLines(file).size());
    }
}
