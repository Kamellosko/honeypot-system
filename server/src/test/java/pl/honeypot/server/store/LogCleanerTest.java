package pl.honeypot.server.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LogCleanerTest {
    private static final ObjectMapper M = new ObjectMapper();

    @TempDir
    Path dir;

    private static String line(int id, String op, String extra) {
        Instant at = Instant.now().minus(10, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
        return "{\"event_id\":" + id + ",\"received_at\":\"" + at + "\",\"schema_version\":2,\"report_id\":\""
                + String.format("%064x", id) + "\",\"agent_id\":\"a1\",\"source\":\"network\",\"operation\":\"" + op
                + "\"" + extra + "}";
    }

    private Path seeded() throws Exception {
        Path f = dir.resolve("e.jsonl");
        Files.write(f, List.of(
                line(1, "heartbeat", ",\"event\":{\"type\":\"system.heartbeat\"}"),
                line(2, "tcp_connection_observed", ",\"connection\":{\"peer\":{\"ip\":\"198.51.100.1\"},\"local_port\":22}"),
                line(3, "append", ",\"path\":\"/x\"")));
        return f;
    }

    private ReportStore store(Path f) throws Exception {
        return new ReportStore(new JsonlLog(f, M, "event_id"), Set.of(), Set.of("svc-admin"), "");
    }

    @Test
    void runOnceCleansAndReports() throws Exception {
        Path f = seeded();
        assertTrue(new LogCleaner(store(f), 7).runOnce());
        assertEquals(1, Files.readAllLines(f).size());
    }

    @Test
    void disabledWhenDaysIsZero() throws Exception {
        Path f = seeded();
        assertFalse(new LogCleaner(store(f), 0).runOnce());
        assertEquals(3, Files.readAllLines(f).size());
    }

    @Test
    void failureIsSwallowed() throws Exception {
        assumeFalse("root".equals(System.getProperty("user.name")));
        Path f = seeded();
        LogCleaner c = new LogCleaner(store(f), 7);
        assertTrue(dir.toFile().setWritable(false));
        try {
            assertFalse(c.runOnce());
        } finally {
            dir.toFile().setWritable(true);
        }
        assertEquals(3, Files.readAllLines(f).size());
    }
}
