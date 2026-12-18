package pl.honeypot.server.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

// The dedup set must not grow forever: only the most recent report ids are remembered.
class ReportStoreSeenTest {
    private static final ObjectMapper M = new ObjectMapper();
    @TempDir
    Path dir;

    private static String id(int i) {
        return String.format("%064x", i);
    }

    private static JsonNode report(int i) throws Exception {
        return M.readTree("{\"schema_version\":2,\"report_id\":\"" + id(i) + "\",\"agent_id\":\"a1\",\"source\":\"log\","
                + "\"operation\":\"append\",\"content\":\"x\"}");
    }

    @Test
    void onlyTheNewestReportIdsAreRemembered() throws Exception {
        int total = ReportStore.SEEN_MAX + 50;
        List<String> lines = new ArrayList<>();
        Instant at = Instant.now().minusSeconds(3600);
        for (int i = 1; i <= total; i++) {
            lines.add("{\"event_id\":" + i + ",\"received_at\":\"" + at + "\",\"schema_version\":2,\"report_id\":\"" + id(i)
                    + "\",\"agent_id\":\"a1\",\"source\":\"log\",\"operation\":\"append\"}");
        }
        Path file = dir.resolve("e.jsonl");
        Files.write(file, lines);
        ReportStore s = new ReportStore(new JsonlLog(file, M, "event_id"), Set.of(), Set.of("svc-admin"), "");

        assertTrue(s.insert(report(total)).duplicate(), "a recent id is still deduplicated");
        assertFalse(s.insert(report(1)).duplicate(), "the oldest id was forgotten to keep memory bounded");
    }

    @Test
    void aFilterOnlyLooksAtTheNewestRecords() throws Exception {
        int total = ReportStore.LIST_SCAN_MAX + 10;
        List<String> lines = new ArrayList<>();
        Instant at = Instant.now().minusSeconds(3600);
        for (int i = 1; i <= total; i++) {
            lines.add("{\"event_id\":" + i + ",\"received_at\":\"" + at + "\",\"schema_version\":2,\"report_id\":\"" + id(i)
                    + "\",\"agent_id\":\"" + (i == 1 ? "old" : "a1") + "\",\"source\":\"log\",\"operation\":\"append\"}");
        }
        Path file = dir.resolve("e.jsonl");
        Files.write(file, lines);
        ReportStore s = new ReportStore(new JsonlLog(file, M, "event_id"), Set.of(), Set.of("svc-admin"), "");

        assertEquals(5, s.list("a1", null, 5).size());
        assertTrue(s.list("old", null, null).isEmpty(), "the oldest record is beyond the scan limit");
        assertTrue(s.listScanned("old", null, null).truncated(), "and the answer says the search was cut off");
        assertFalse(s.listScanned("a1", null, 5).truncated(), "enough found before the limit: not cut off");
    }
}
