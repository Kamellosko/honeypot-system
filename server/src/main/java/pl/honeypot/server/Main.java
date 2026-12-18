package pl.honeypot.server;

import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.javalin.Javalin;
import io.javalin.http.staticfiles.Location;
import io.javalin.json.JavalinJackson;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Properties;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import pl.honeypot.server.alert.AgentWatch;
import pl.honeypot.server.alert.AlertConfig;
import pl.honeypot.server.alert.AlertService;
import pl.honeypot.server.alert.SmtpMailer;
import pl.honeypot.server.api.Routes;
import pl.honeypot.server.store.JsonlLog;
import pl.honeypot.server.store.LogCleaner;
import pl.honeypot.server.store.ReportStore;

public final class Main {

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("--test-alert")) {
            System.exit(testAlert(Path.of(args.length > 1 ? args[1] : "config/server.properties")));
        }
        Path configFile = Path.of(args.length > 0 ? args[0] : "config/server.properties");
        ServerConfig cfg = ServerConfig.load(configFile);

        ObjectMapper mapper = new ObjectMapper();
        // Jackson rejects any single JSON string over 20M chars by default, and a report
        // with a big base64 diff can be bigger than that. Same mapper for Javalin and the log.
        mapper.getFactory().setStreamReadConstraints(
                StreamReadConstraints.builder().maxStringLength(64 * 1024 * 1024).build());

        // Every agent report lands in data/events.jsonl, deduplicated by report_id.
        ReportStore reports = new ReportStore(
                new JsonlLog(cfg.dataDir().resolve("events.jsonl"), mapper, "event_id"),
                cfg.confirmAccounts(), cfg.trustedAccounts(), cfg.breadcrumbMarker());
        if (cfg.cleanupContactDays() > 0) {
            new LogCleaner(reports, cfg.cleanupContactDays()).start();
            System.out.println("cleanup: daily, contact-only addresses older than " + cfg.cleanupContactDays() + " days");
        }
        if (cfg.alert().enabled()) {
            SmtpMailer mailer = new SmtpMailer(cfg.alert());
            AlertService alerts = new AlertService(cfg.alert(), mailer, Clock.systemDefaultZone());
            alerts.start();
            reports.setAlertSink(alerts);
            if (cfg.alert().agentSilenceMinutes() > 0) {
                new AgentWatch(reports::agents, mailer, Clock.systemDefaultZone(),
                        java.time.Duration.ofMinutes(cfg.alert().agentSilenceMinutes())).start();
            }
            System.out.println("alert: mail via " + cfg.alert().host() + ":" + cfg.alert().port()
                    + " to " + cfg.alert().to().size() + " recipient(s)");
        }

        // An empty dashboard.dir= means "don't serve": Path.of("") is the working directory and would be served.
        boolean serveDashboard = !cfg.dashboardDir().toString().isEmpty() && Files.isDirectory(cfg.dashboardDir());

        Javalin app = Javalin.create(c -> {
            c.showJavalinBanner = false;
            c.jsonMapper(new JavalinJackson(mapper, false));
            // Agent reports can carry file diffs; the 1 MB default would reject them
            // with a 4xx and the agent would retry the same report forever.
            c.http.maxRequestSize = 64L * 1024 * 1024;
            c.jetty.addConnector((server, httpConfig) -> {
                SslContextFactory.Server ssl = new SslContextFactory.Server();
                ssl.setKeyStorePath(cfg.keystore().toAbsolutePath().toString());
                ssl.setKeyStorePassword(cfg.keystorePassword());
                ssl.setKeyStoreType("PKCS12");
                ssl.setIncludeProtocols("TLSv1.2", "TLSv1.3");
                ServerConnector connector = new ServerConnector(server,
                        new SslConnectionFactory(ssl, "http/1.1"),
                        new HttpConnectionFactory(httpConfig));
                connector.setHost(cfg.bindAddress());
                connector.setPort(cfg.port());
                return connector;
            });
            // Serve the dashboard from the same origin, so no CORS is needed.
            if (serveDashboard) {
                c.staticFiles.add(s -> {
                    s.directory = cfg.dashboardDir().toAbsolutePath().toString();
                    s.location = Location.EXTERNAL;
                });
            }
        });

        String version = Main.class.getPackage().getImplementationVersion();
        Routes.register(app, reports, cfg.port(), version != null ? version : "dev", cfg.ingestToken());

        if (!cfg.ingestToken().isEmpty()) {
            System.out.println("ingest: Authorization token required for POST /events");
        }
        app.start();
    }

    // Sends one test mail with the alert.* settings only (no keystore needed). 0 = sent, 1 = disabled or failed.
    private static int testAlert(Path configFile) {
        try {
            Properties p = new Properties();
            try (Reader r = Files.newBufferedReader(configFile)) {
                p.load(r);
            }
            AlertConfig cfg = AlertConfig.from(p);
            if (!cfg.enabled()) {
                System.err.println("alert.enabled is not true in " + configFile);
                return 1;
            }
            new SmtpMailer(cfg).send("[honeypot] test alarmu",
                    "Mail testowy z serwera honeypota. Jeśli go widzisz, alarmy e-mail działają.\n");
            System.out.println("sent to " + String.join(", ", cfg.to()) + " via " + cfg.host() + ":" + cfg.port());
            return 0;
        } catch (Exception e) {
            System.err.println("test mail failed: " + e);
            return 1;
        }
    }
}
