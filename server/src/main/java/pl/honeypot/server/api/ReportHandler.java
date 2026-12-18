package pl.honeypot.server.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import io.javalin.http.BadRequestResponse;
import io.javalin.http.Context;
import io.javalin.http.Handler;
import io.javalin.http.HttpStatus;
import io.javalin.http.UnauthorizedResponse;
import java.util.Map;
import java.util.regex.Pattern;
import pl.honeypot.server.store.ReportStore;

// POST /events - the single entry point the C agent posts every report to
// (file changes, renames, deletes, TCP connections, log evidence, heartbeats).
//
// The agent accepts any 2xx as "delivered" and drops the queued copy, and it
// retries otherwise. So we persist first and only then answer 2xx, and we reply
// 2xx to a duplicate too (seen report_id) so retries don't pile up.
public final class ReportHandler implements Handler {

    private static final Pattern REPORT_ID = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern AGENT_ID = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Pattern OPERATION = Pattern.compile("^[a-z0-9_]{1,64}$");
    private static final Pattern CLASSIFICATION = Pattern.compile("^[A-Za-z0-9_.-]{1,64}$");
    private static final java.util.Set<String> SOURCES =
            java.util.Set.of("share", "log", "network", "system", "monitor", "source");

    private final ReportStore reports;
    private final int serverPort;
    private final byte[] token;   // empty = no check

    public ReportHandler(ReportStore reports, int serverPort) {
        this(reports, serverPort, "");
    }

    // token: shared secret the agent sends as "Authorization: Bearer <token>". Empty turns the check off.
    public ReportHandler(ReportStore reports, int serverPort, String token) {
        this.reports = reports;
        this.serverPort = serverPort;
        this.token = token.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    @Override
    public void handle(Context ctx) {
        // Before the body is read: a caller without the secret must not make us parse 64 MiB.
        if (token.length > 0) {
            String given = ctx.header("Authorization");
            byte[] want = ("Bearer " + new String(token, java.nio.charset.StandardCharsets.UTF_8))
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (given == null || !java.security.MessageDigest.isEqual(given.getBytes(java.nio.charset.StandardCharsets.UTF_8), want)) {
                throw new UnauthorizedResponse("bad or missing token");
            }
        }
        JsonNode body = read(ctx);

        if (!body.isObject()) {
            throw new BadRequestResponse("body must be a JSON object");
        }
        JsonNode schema = body.get("schema_version");
        if (schema == null || !schema.isInt() || schema.asInt() != 2) {
            throw new BadRequestResponse("schema_version must be 2");
        }
        EventValidator.validate(body.get("event"));
        String reportId = ReportStore.text(body, "report_id");
        if (reportId == null || !REPORT_ID.matcher(reportId).matches()) {
            throw new BadRequestResponse("report_id must be 64 lowercase hex chars");
        }
        String agentId = ReportStore.text(body, "agent_id");
        if (agentId == null || !AGENT_ID.matcher(agentId).matches()) {
            throw new BadRequestResponse("agent_id must be 1-64 chars of [A-Za-z0-9._-]");
        }
        String source = ReportStore.text(body, "source");
        if (source != null && !SOURCES.contains(source)) {
            throw new BadRequestResponse("unknown source");
        }
        String operation = ReportStore.text(body, "operation");
        if (operation != null && !OPERATION.matcher(operation).matches()) {
            throw new BadRequestResponse("invalid operation");
        }
        JsonNode analysis = body.get("analysis");
        String classification = analysis != null ? ReportStore.text(analysis, "classification") : null;
        if (classification != null && !CLASSIFICATION.matcher(classification).matches()) {
            throw new BadRequestResponse("invalid classification");
        }

        // Agent and server share a host: the agent sees its own upload connection
        // to our loopback listener and would report it, which uploads another
        // connection, and so on. Acknowledge (so the agent drops it) but don't store.
        if (isOwnUpload(body)) {
            ctx.status(HttpStatus.OK).json(Map.of("report_id", reportId, "ignored", true));
            return;
        }

        ReportStore.InsertResult r = reports.insert(body);
        if (r.rejected()) {
            throw new BadRequestResponse("too many distinct agents");
        }
        if (r.ignored()) {
            ctx.status(HttpStatus.OK).json(Map.of("report_id", reportId, "ignored", true));
        } else if (r.duplicate()) {
            ctx.status(HttpStatus.OK).json(Map.of("report_id", reportId, "duplicate", true));
        } else {
            ctx.status(HttpStatus.CREATED).json(Map.of("event_id", r.eventId(), "report_id", reportId));
        }
    }

    private boolean isOwnUpload(JsonNode body) {
        if (!"tcp_connection_observed".equals(ReportStore.text(body, "operation"))) {
            return false;
        }
        JsonNode c = body.get("connection");
        if (c == null || !c.path("local_port").canConvertToInt() || c.path("local_port").asInt() != serverPort) {
            return false;
        }
        JsonNode peer = c.get("peer");
        return ReportStore.isLoopback(c.path("local_ip").asText("")) && peer != null
                && ReportStore.isLoopback(peer.path("ip").asText(""));
    }

    private static JsonNode read(Context ctx) {
        try {
            return ctx.bodyAsClass(JsonNode.class);
        } catch (Exception e) {
            // Only parse errors are the client's fault here; anything else (such as
            // 413 for an oversized body) keeps its own status.
            if (e instanceof JsonProcessingException) {
                throw new BadRequestResponse("body must be valid JSON");
            }
            throw e;
        }
    }
}
