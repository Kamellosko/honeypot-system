package pl.honeypot.server.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import pl.honeypot.server.store.ReportStore.InsertResult;

// Heartbeats are noise: they only keep the agent "online" and never reach the log.
class ReportStoreHeartbeatTest {
    private static final ObjectMapper M = new ObjectMapper();

    @TempDir
    Path dir;
    private Path file;
    private ReportStore store;
    private int counter;

    @BeforeEach
    void init() throws Exception {
        file = dir.resolve("e.jsonl");
        store = new ReportStore(new JsonlLog(file, M, "event_id"), Set.of("backup_srv"), "kopia_zapasowa.sh");
    }

    private JsonNode report(String id, String agent, String operation, String eventType) throws Exception {
        return M.readTree("{\"schema_version\":" + (eventType == null ? 1 : 2) + ",\"report_id\":\"" + id
                + "\",\"agent_id\":\"" + agent + "\",\"source\":\"system\",\"operation\":\"" + operation + "\""
                + (eventType == null ? "" : ",\"event\":{\"type\":\"" + eventType + "\"}") + "}");
    }

    private String id() {
        return String.format("%064x", ++counter);
    }

    @Test
    void heartbeatIsNotWrittenButAgentIsOnline() throws Exception {
        InsertResult r = store.insert(report(id(), "a1", "heartbeat", "system.heartbeat"));
        assertTrue(r.ignored());
        assertFalse(r.duplicate() || r.rejected());
        assertEquals("", Files.exists(file) ? Files.readString(file) : "");
        assertEquals(0, store.stats().totalEvents());
        var agents = store.agents();
        assertEquals(1, agents.size());
        assertEquals("online", agents.get(0).status());
        assertEquals(1, agents.get(0).totalReports());
    }

    @Test
    void heartbeatWithoutEventBlockIsAlsoNoise() throws Exception {
        assertTrue(store.insert(report(id(), "a1", "heartbeat", null)).ignored());
        assertFalse(Files.exists(file) && Files.size(file) > 0);
    }

    @Test
    void gapsAreStillStored() throws Exception {
        for (String type : new String[] {"system.observation_gap", "system.source_unavailable"}) {
            InsertResult r = store.insert(report(id(), "a1", "observation_gap", type));
            assertFalse(r.ignored(), type);
            assertTrue(r.eventId() > 0, type);
        }
        assertEquals(2, store.stats().totalEvents());
    }

    @Test
    void heartbeatIsNotRememberedForDedup() throws Exception {
        String same = id();
        for (int i = 0; i < 2; i++) {
            InsertResult r = store.insert(report(same, "a1", "heartbeat", "system.heartbeat"));
            assertTrue(r.ignored());
            assertFalse(r.duplicate());
        }
    }

    @Test
    void heartbeatFromNewAgentIsRejectedWhenAgentLimitReached() throws Exception {
        for (int i = 1; i <= 1000; i++) {
            assertTrue(store.insert(report(id(), "agent" + i, "append", "file.change")).eventId() > 0);
        }
        InsertResult r = store.insert(report(id(), "newcomer", "heartbeat", "system.heartbeat"));
        assertTrue(r.rejected());
        assertFalse(r.ignored());
    }
}
