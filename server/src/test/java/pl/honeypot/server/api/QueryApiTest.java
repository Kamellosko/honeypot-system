package pl.honeypot.server.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.javalin.Javalin;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import pl.honeypot.server.store.JsonlLog;
import pl.honeypot.server.store.ReportStore;

// The read-only /api/* endpoints the dashboard uses, fed through the real ingest handler.
class QueryApiTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private Javalin app;
    private int counter;

    @BeforeEach
    void start() throws Exception {
        Path dir = Files.createTempDirectory("hp-query");
        ReportStore store = new ReportStore(new JsonlLog(dir.resolve("e.jsonl"), mapper, "event_id"), Set.of(), Set.of("svc-admin"), "");
        app = Javalin.create();
        Routes.register(app, store, 8443, "9.9.9");
        app.start(0);
    }

    @AfterEach
    void stop() {
        app.stop();
    }

    private HttpResponse<String> http(HttpRequest.Builder b) throws Exception {
        return HttpClient.newHttpClient().send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String path) throws Exception {
        return http(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.port() + path)));
    }

    private void report(String agent, String source) throws Exception {
        String body = "{\"schema_version\":2,\"report_id\":\"" + String.format("%064x", ++counter)
                + "\",\"agent_id\":\"" + agent + "\",\"observed_at\":\"2026-11-20T10:00:00Z\",\"source\":\""
                + source + "\",\"operation\":\"append\",\"path\":\"/x\","
                + "\"analysis\":{\"classification\":\"unknown\"},\"complete\":true,\"error\":null,\"event\":{\"category\":\"system\",\"type\":\"log.entry\",\"severity\":\"info\",\"outcome\":\"unknown\"}}";
        assertEquals(201, http(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.port() + "/events"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))).statusCode());
    }

    @Test
    void emptyServerReturnsEmptyCollections() throws Exception {
        for (String p : new String[] {"/api/events", "/api/agents", "/api/attackers"}) {
            HttpResponse<String> r = get(p);
            assertEquals(200, r.statusCode(), p);
            assertEquals(0, mapper.readTree(r.body()).size(), p);
        }
        assertEquals(0, mapper.readTree(get("/api/stats").body()).get("total_events").asInt());
    }

    @Test
    void eventsAreNewestFirstAndFilterable() throws Exception {
        report("a1", "log");
        report("a2", "share");
        report("a1", "share");
        JsonNode all = mapper.readTree(get("/api/events").body());
        assertEquals(3, all.size());
        assertTrue(all.get(0).get("event_id").asLong() > all.get(2).get("event_id").asLong());
        assertEquals(2, mapper.readTree(get("/api/events?agent_id=a1").body()).size());
        assertEquals(2, mapper.readTree(get("/api/events?source=share").body()).size());
        assertEquals(1, mapper.readTree(get("/api/events?agent_id=a1&source=share").body()).size());
        assertEquals(1, mapper.readTree(get("/api/events?limit=1").body()).size());
        assertEquals(3, mapper.readTree(get("/api/events?agent_id=").body()).size(), "blank filter ignored");
    }

    @Test
    void badLimitIsRejected() throws Exception {
        for (String l : new String[] {"abc", "0", "-5", "1.5"}) {
            assertEquals(400, get("/api/events?limit=" + l).statusCode(), l);
        }
        assertEquals(200, get("/api/events?limit=999999").statusCode(), "huge limit is capped, not rejected");
    }

    @Test
    void agentsAndStatsReflectReports() throws Exception {
        report("b", "log");
        report("a", "log");
        report("a", "share");
        JsonNode agents = mapper.readTree(get("/api/agents").body());
        assertEquals("a", agents.get(0).get("agent_id").asText(), "sorted by id");
        assertEquals(2, agents.get(0).get("total_reports").asInt());
        assertEquals("online", agents.get(0).get("status").asText());
        JsonNode stats = mapper.readTree(get("/api/stats").body());
        assertEquals(3, stats.get("total_events").asInt());
        assertEquals(2, stats.get("total_agents").asInt());
    }

    private void failure(String ip) throws Exception {
        String body = "{\"schema_version\":2,\"report_id\":\"" + String.format("%064x", ++counter)
                + "\",\"agent_id\":\"a1\",\"source\":\"log\",\"operation\":\"append\","
                + "\"analysis\":{\"classification\":\"authentication_failure\"},\"event\":{\"category\":\"authentication\","
                + "\"type\":\"auth.failure\",\"severity\":\"medium\",\"outcome\":\"failure\",\"service\":\"ssh\","
                + "\"action\":null,\"src\":{\"ip\":\"" + ip + "\",\"port\":4242,\"mac\":null},\"dst\":null,\"user\":null}}";
        assertEquals(201, http(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.port() + "/events"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))).statusCode());
    }

    @Test
    void attackersAreGradedAndMostThreateningFirst() throws Exception {
        failure("203.0.113.8");
        for (int i = 0; i < 5; i++) {
            failure("203.0.113.9");
        }
        JsonNode list = mapper.readTree(get("/api/attackers").body());
        assertEquals(2, list.size());
        assertEquals("203.0.113.9", list.get(0).get("ip").asText());
        assertEquals("brute_force", list.get(0).get("threat").asText());
        assertEquals(5, list.get(0).get("auth_failures").asInt());
        assertTrue(list.get(0).get("last_brute_force").isTextual());
        assertEquals("suspicious", list.get(1).get("threat").asText());
        assertTrue(list.get(1).get("last_brute_force").isNull());
    }

    @Test
    void limitIsCappedAtOneThousand() throws Exception {
        app.stop();
        Path dir = Files.createTempDirectory("hp-cap");
        StringBuilder log = new StringBuilder();
        for (int i = 1; i <= 1001; i++) {
            log.append("{\"event_id\":").append(i).append(",\"received_at\":\"2026-11-20T10:00:00Z\",\"report_id\":\"")
                    .append(String.format("%064x", i)).append("\",\"agent_id\":\"a1\",\"source\":\"log\"}\n");
        }
        Files.writeString(dir.resolve("e.jsonl"), log);
        ReportStore store = new ReportStore(new JsonlLog(dir.resolve("e.jsonl"), mapper, "event_id"), Set.of(), Set.of("svc-admin"), "");
        app = Javalin.create().get("/api/events", new EventsQueryHandler(store)).start(0);
        assertEquals(1000, mapper.readTree(get("/api/events?limit=5000").body()).size());
        assertEquals(100, mapper.readTree(get("/api/events").body()).size(), "default limit");
    }

    @Test
    void everyRouteMainServesIsRegistered() throws Exception {
        for (String p : new String[] {"/api/events", "/api/agents", "/api/stats", "/api/attackers", "/api/version"}) {
            assertEquals(200, get(p).statusCode(), p);
        }
        JsonNode v = mapper.readTree(get("/api/version").body());
        assertEquals("9.9.9", v.get("server_version").asText());
        assertEquals("[2]", v.get("schema_versions").toString());
    }

    @Test
    void ingestIsReachableOnBothPaths() throws Exception {
        for (String path : new String[] {"/events", "/api/events"}) {
            String body = "{\"schema_version\":2,\"report_id\":\"" + String.format("%064x", ++counter)
                    + "\",\"agent_id\":\"a1\",\"source\":\"log\",\"operation\":\"append\",\"event\":{\"category\":\"system\",\"type\":\"log.entry\",\"severity\":\"info\",\"outcome\":\"unknown\"}}";
            assertEquals(201, http(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.port() + path))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))).statusCode(), path);
        }
    }

    @Test
    void searchThatStoppedEarlyIsMarkedWithAHeader() throws Exception {
        Path dir = Files.createTempDirectory("hp-trunc");
        StringBuilder log = new StringBuilder();
        for (int i = 1; i <= ReportStore.LIST_SCAN_MAX + 5; i++) {
            log.append("{\"event_id\":").append(i).append(",\"received_at\":\"2026-11-20T10:00:00Z\",\"schema_version\":2,\"report_id\":\"")
                    .append(String.format("%064x", i)).append("\",\"agent_id\":\"").append(i == 1 ? "old" : "a1").append("\",\"source\":\"log\"}\n");
        }
        Files.writeString(dir.resolve("e.jsonl"), log);
        ReportStore store = new ReportStore(new JsonlLog(dir.resolve("e.jsonl"), mapper, "event_id"), Set.of(), Set.of("svc-admin"), "");
        app.stop();
        app = Javalin.create().get("/api/events", new EventsQueryHandler(store)).start(0);

        HttpResponse<String> none = get("/api/events?agent_id=old");
        assertEquals("[]", none.body().trim());
        assertEquals(String.valueOf(ReportStore.LIST_SCAN_MAX), none.headers().firstValue("X-Scan-Truncated").orElse(null),
                "an empty answer that came from a cut-off search says so");
        assertTrue(get("/api/events?agent_id=a1&limit=5").headers().firstValue("X-Scan-Truncated").isEmpty(),
                "enough records were found before the limit, nothing is cut");
    }

    @Test
    void ingestNeedsTheTokenWhenOneIsSet() throws Exception {
        Path dir = Files.createTempDirectory("hp-token");
        ReportStore store = new ReportStore(new JsonlLog(dir.resolve("e.jsonl"), mapper, "event_id"), Set.of(), Set.of("svc-admin"), "");
        app.stop();
        app = Javalin.create();
        Routes.register(app, store, 8443, "9.9.9", "s3cret-s3cret-s3cret");
        app.start(0);
        String body = "{\"schema_version\":2,\"report_id\":\"" + String.format("%064x", ++counter)
                + "\",\"agent_id\":\"a1\",\"source\":\"log\",\"operation\":\"append\",\"event\":{\"category\":\"system\",\"type\":\"log.entry\",\"severity\":\"info\",\"outcome\":\"unknown\"}}";
        for (String path : new String[] {"/events", "/api/events"}) {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.port() + path))
                    .header("Content-Type", "application/json");
            assertEquals(401, http(b.copy().POST(HttpRequest.BodyPublishers.ofString(body))).statusCode(), path + " without a token");
            assertEquals(401, http(b.copy().header("Authorization", "Bearer wrong")
                    .POST(HttpRequest.BodyPublishers.ofString(body))).statusCode(), path + " wrong token");
            assertEquals(401, http(b.copy().header("Authorization", "s3cret-s3cret-s3cret")
                    .POST(HttpRequest.BodyPublishers.ofString(body))).statusCode(), path + " token without the Bearer word");
        }
        assertEquals("[]", get("/api/events").body().trim(), "nothing was stored by the refused calls");
        assertEquals(201, http(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.port() + "/events"))
                .header("Content-Type", "application/json").header("Authorization", "Bearer s3cret-s3cret-s3cret")
                .POST(HttpRequest.BodyPublishers.ofString(body))).statusCode());
        assertEquals(200, get("/api/stats").statusCode(), "reads stay open");
    }
}
