package pl.honeypot.server.api;

import io.javalin.Javalin;
import java.util.List;
import java.util.Map;
import pl.honeypot.server.store.ReportStore;

// Every HTTP route of the collector, in one place so Main and the tests serve exactly the same table.
public final class Routes {

    private Routes() {
    }

    public static void register(Javalin app, ReportStore reports, int serverPort, String serverVersion) {
        register(app, reports, serverPort, serverVersion, "");
    }

    // ingestToken: when not empty, POST /events and /api/events need "Authorization: Bearer <token>". Reads stay open
    // (they are only reachable through the loopback guard and the admin's SSH tunnel).
    public static void register(Javalin app, ReportStore reports, int serverPort, String serverVersion,
                                String ingestToken) {
        // Agent -> server. The agent posts to /events (hardcoded in port.c), so that path stays;
        // /api/events is the same ingress under the unified /api/* namespace.
        ReportHandler ingest = new ReportHandler(reports, serverPort, ingestToken);
        app.post("/events", ingest);
        app.post("/api/events", ingest);

        // Server -> operator (read-only views for the dashboard).
        app.get("/api/events", new EventsQueryHandler(reports));
        app.get("/api/agents", ctx -> ctx.json(reports.agents()));
        app.get("/api/stats", ctx -> ctx.json(reports.stats()));
        // Remote IPs seen in connections and failed logins, graded by behaviour (contact / suspicious / fast_enum / ...).
        app.get("/api/attackers", ctx -> ctx.json(reports.attackers()));
        // Server build version and the report schema versions it accepts.
        app.get("/api/version", ctx -> ctx.json(Map.of("server_version", serverVersion, "schema_versions", List.of(2))));
    }
}
