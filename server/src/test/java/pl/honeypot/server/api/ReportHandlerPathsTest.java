package pl.honeypot.server.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.javalin.Javalin;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import pl.honeypot.server.store.JsonlLog;
import pl.honeypot.server.store.ReportStore;

// Branches of POST /events that ReportHandlerTest (schema version and event block only) does not reach.
class ReportHandlerPathsTest {
    private static final String ID = "0".repeat(63) + "1";
    private static final int SERVER_PORT = 8443;

    @TempDir
    Path dir;
    private Javalin app;
    private ReportStore store;

    @AfterEach
    void stop() {
        if (app != null) {
            app.stop();
        }
    }

    private void start() throws Exception {
        store = new ReportStore(new JsonlLog(dir.resolve("e.jsonl"), new ObjectMapper(), "event_id"), Set.of(), Set.of("svc-admin"), "");
        app = Javalin.create().post("/events", new ReportHandler(store, SERVER_PORT)).start(0);
    }

    private HttpResponse<String> post(String body) throws Exception {
        return HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.port() + "/events"))
                        .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static String body(String id, String agent, String source, String op, String cls) {
        return "{\"schema_version\":2,\"report_id\":\"" + id + "\",\"agent_id\":\"" + agent + "\",\"source\":\"" + source
                + "\",\"operation\":\"" + op + "\",\"analysis\":{\"classification\":\"" + cls + "\"}," + event("log.entry") + "}";
    }

    private static String event(String type) {
        return "\"event\":{\"category\":\"system\",\"type\":\"" + type + "\",\"severity\":\"info\",\"outcome\":\"unknown\"}";
    }

    private static String upload(int localPort, String peerIp) {
        return "{\"schema_version\":2,\"report_id\":\"" + ID + "\",\"agent_id\":\"a1\",\"source\":\"network\","
                + "\"operation\":\"tcp_connection_observed\",\"connection\":{\"local_ip\":\"127.0.0.1\",\"local_port\":"
                + localPort + ",\"peer\":{\"ip\":\"" + peerIp + "\"}}," + event("net.connection") + "}";
    }

    @Test
    void ownLoopbackUploadIsAcknowledgedButNotStored() throws Exception {
        start();
        HttpResponse<String> r = post(upload(SERVER_PORT, "127.0.0.1"));
        assertEquals(200, r.statusCode());
        assertTrue(r.body().contains("\"ignored\":true"), r.body());
        assertEquals(0, store.stats().totalEvents());
    }

    @Test
    void onlyTheServersOwnLoopbackConnectionIsIgnored() throws Exception {
        start();
        assertEquals(201, post(upload(22, "127.0.0.1")).statusCode(), "other local port is stored");
        assertEquals(201, post(upload(SERVER_PORT, "203.0.113.5").replace(ID, "0".repeat(63) + "2")).statusCode(),
                "a remote peer on the server port is stored");
        assertEquals(2, store.stats().totalEvents());
    }

    @Test
    void duplicateReportIdIsAcknowledgedWithoutStoringAgain() throws Exception {
        start();
        String b = body(ID, "a1", "log", "append", "unknown");
        assertEquals(201, post(b).statusCode());
        HttpResponse<String> again = post(b);
        assertEquals(200, again.statusCode());
        assertTrue(again.body().contains("\"duplicate\":true"), again.body());
        assertEquals(1, store.stats().totalEvents());
    }

    @Test
    void heartbeatGets200WithIgnored() throws Exception {
        start();
        String hb = "{\"schema_version\":2,\"report_id\":\"" + ID + "\",\"agent_id\":\"a1\",\"source\":\"system\","
                + "\"operation\":\"heartbeat\",\"event\":{\"category\":\"system\",\"type\":\"system.heartbeat\","
                + "\"severity\":\"info\",\"outcome\":\"unknown\"}}";
        HttpResponse<String> r = post(hb);
        assertEquals(200, r.statusCode());
        assertTrue(r.body().contains("\"ignored\":true"), r.body());
        assertEquals(0, store.stats().totalEvents());
    }

    @Test
    void malformedFieldsAreRejected() throws Exception {
        start();
        List<String> bad = new ArrayList<>(List.of(
                body("abc", "a1", "log", "append", "unknown"),
                body("A".repeat(64), "a1", "log", "append", "unknown"),
                body(ID, "bad id", "log", "append", "unknown"),
                body(ID, "a".repeat(65), "log", "append", "unknown"),
                body(ID, "a1", "bogus", "append", "unknown"),
                body(ID, "a1", "log", "Bad Op", "unknown"),
                body(ID, "a1", "log", "append", "bad class!")));
        for (String b : bad) {
            assertEquals(400, post(b).statusCode(), b);
        }
        assertEquals(0, store.stats().totalEvents());
    }

    @Test
    void bodyThatIsNotAJsonObjectIsRejected() throws Exception {
        start();
        for (String b : new String[] {"[1]", "\"x\"", "not json", "{\"schema_version\":", ""}) {
            assertEquals(400, post(b).statusCode(), "[" + b + "]");
        }
    }

    @Test
    void newAgentIsRefusedPastTheAgentLimitButKnownAgentsStillReport() throws Exception {
        StringBuilder log = new StringBuilder();
        for (int i = 1; i <= 1000; i++) {
            log.append("{\"event_id\":").append(i).append(",\"received_at\":\"2026-11-20T10:00:00Z\",\"report_id\":\"")
                    .append(String.format("%064x", i + 100)).append("\",\"agent_id\":\"agent").append(i)
                    .append("\",\"source\":\"log\",\"operation\":\"append\"}\n");
        }
        Files.writeString(dir.resolve("e.jsonl"), log);
        start();
        assertEquals(400, post(body(ID, "newcomer", "log", "append", "unknown")).statusCode());
        assertEquals(201, post(body(ID, "agent1", "log", "append", "unknown")).statusCode());
    }
}
