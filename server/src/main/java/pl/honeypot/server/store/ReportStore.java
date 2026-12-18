package pl.honeypot.server.store;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

// Reports pushed by agents over POST /events, appended to data/events.jsonl.
//
// Every report carries an agent-generated report_id (64 hex). Transmission may
// be retried, so the same report_id can arrive more than once; we store it only
// on first sight and acknowledge later copies without appending.
//
// Liveness and aggregate counters are kept in memory, seeded from the log on
// startup. An agent is "online" while a report was received within ONLINE_AFTER.
public final class ReportStore {

    private static final Duration ONLINE_AFTER = Duration.ofSeconds(90);

    // Attacker scoring windows. On this host nobody legitimate connects, so a
    // remote IP seen here is hostile; these thresholds grade how hostile.
    private static final Duration FAIL_WINDOW = Duration.ofMinutes(10);
    private static final int FAIL_THRESHOLD = 5;            // brute force
    // Spraying: many accounts, few passwords each. Windows on its own tries two (the logged-in user and a saved one).
    private static final Duration SPRAY_WINDOW = Duration.ofMinutes(60);
    private static final int SPRAY_THRESHOLD = 4;
    private static final int MAX_ACCOUNTS = 200;            // remembered per IP; account names are typed by the attacker
    // After this long without any activity from an IP, its next escalation is mailed again.
    private static final Duration REARM_AFTER = Duration.ofMinutes(30);
    private static final Duration ENUM_WINDOW = Duration.ofSeconds(60);
    private static final int PORT_SCAN_THRESHOLD = 3;       // distinct local ports from one IP = scan
    // WS-Discovery description (wsdd). Windows reads it just by showing the "Network" folder, next to 445 and 139,
    // so it is a connection like any other but does not count towards a scan.
    private static final int WSD_PORT = 5357;

    public record InsertResult(long eventId, boolean duplicate, boolean rejected, boolean ignored) {
    }

    // Caps on client-chosen keys, so a stream of made-up values can't grow memory forever.
    private static final int MAX_KEYS = 200;
    private static final int MAX_AGENTS = 1000;
    // Log text and spoofed packets (ping, NBNS) can carry made-up IPs, so the attacker table is capped. When it is full,
    // the EVICT_BATCH least recently seen IPs that never reached an alert level make room; otherwise a flood of spoofed
    // sources would fill it and the next real attacker would not be tracked.
    private static final int MAX_ATTACKERS = 10000;
    private static final int EVICT_BATCH = 1000;

    // One agent's liveness and running totals. Written under the lock, read without it,
    // so the mutable fields are volatile.
    private static final class AgentState {
        String agentId;
        volatile Instant firstSeen;
        volatile Instant lastSeen;
        volatile String lastSource;
        volatile String lastOperation;
        volatile String lastClassification;
        volatile long totalReports;
    }

    // One attacker (a remote IP) with running counts and sliding-window buffers. Written and read under the lock.
    private static final class AttackerState {
        String ip;
        String mac;
        String lastOperation;
        Instant firstSeen;
        Instant lastSeen;
        long connections;
        long authFailures;
        boolean scanned;   // agent reported a net.scan from this IP (not windowed)
        long events;
        final Deque<Instant> failTimes = new ArrayDeque<>();   // auth failures, pruned to FAIL_WINDOW
        final Deque<Instant> eventTimes = new ArrayDeque<>();  // any events, pruned to ENUM_WINDOW
        final Map<Integer, Instant> portTimes = new HashMap<>(); // distinct local ports, pruned to ENUM_WINDOW
        boolean confirmed;        // successful login to a decoy account
        boolean breadcrumbRead;   // read a file containing the breadcrumb marker
        boolean probed;           // service probe without a valid banner (net.probe, e.g. nmap -sV)
        long invalidUsers;        // logins to accounts that do not exist (auth.invalid_user)
        boolean decoyAttempt;     // tried to log in to a decoy account (confirmAccounts), even with a wrong password
        boolean everAlerted;      // ever reached an alert level; never cleared, so cleanup keeps its events
        String alertedLevel;      // highest alert level seen so far (live or replayed); cleared after REARM_AFTER of silence,
                                  // so an attacker returning after a break is marked "NOWY INCYDENT" again
        final Map<String, Instant> accountTimes = new HashMap<>(); // accounts tried (lower case), pruned to SPRAY_WINDOW
        boolean nbnsQuery;        // asked this host for its NetBIOS names directly (nbtscan, nmap nbstat)
        boolean anonymousSession; // opened a Samba session without an account (enum4linux, smbclient -N)
        final Map<Stage, Instant> stages = new EnumMap<>(Stage.class); // first moment of each stage of the attack
        Instant lastBruteForce;   // last time the failure window reached FAIL_THRESHOLD (stays after the window empties)
    }

    // How far an attacker got, in order; the lower-case name is the key in /api/attackers "stages".
    private enum Stage { CONTACT, RECON, LOGIN, BAIT, TAKEOVER }

    // Snapshot of an agent for GET /api/agents.
    public record AgentView(
            @JsonProperty("agent_id") String agentId,
            @JsonProperty("status") String status,
            @JsonProperty("last_seen") String lastSeen,
            @JsonProperty("first_seen") String firstSeen,
            @JsonProperty("total_reports") long totalReports,
            @JsonProperty("last_source") String lastSource,
            @JsonProperty("last_operation") String lastOperation,
            @JsonProperty("last_classification") String lastClassification) {
    }

    // Summary for GET /api/stats.
    public record Stats(
            @JsonProperty("total_events") long totalEvents,
            @JsonProperty("total_agents") int totalAgents,
            @JsonProperty("online_agents") int onlineAgents,
            @JsonProperty("by_source") Map<String, Long> bySource,
            @JsonProperty("by_operation") Map<String, Long> byOperation,
            @JsonProperty("by_event_type") Map<String, Long> byEventType,
            // "type/service" (e.g. "auth.failure/ssh"), or just the type when the event has no service.
            @JsonProperty("by_event_kind") Map<String, Long> byEventKind,
            @JsonProperty("unknown_event_types") long unknownEventTypes) {
    }

    // One attacker for GET /api/attackers.
    public record AttackerView(
            @JsonProperty("ip") String ip,
            @JsonProperty("mac") String mac,
            @JsonProperty("threat") String threat,         // contact|suspicious|fast_enum|brute_force|spray|bait|confirmed
            @JsonProperty("first_seen") String firstSeen,
            @JsonProperty("last_seen") String lastSeen,
            @JsonProperty("connections") long connections,
            @JsonProperty("auth_failures") long authFailures,
            @JsonProperty("events") long events,
            @JsonProperty("failures_10m") int failures10m,
            @JsonProperty("events_1m") int events1m,
            @JsonProperty("distinct_ports") int distinctPorts,
            @JsonProperty("confirmed") boolean confirmed,
            @JsonProperty("breadcrumb_read") boolean breadcrumbRead,
            @JsonProperty("last_operation") String lastOperation,
            @JsonProperty("probed") boolean probed,
            @JsonProperty("invalid_users") long invalidUsers,
            @JsonProperty("decoy_attempt") boolean decoyAttempt,
            @JsonProperty("last_brute_force") String lastBruteForce,
            @JsonProperty("accounts_1h") int accounts1h,
            @JsonProperty("nbns_query") boolean nbnsQuery,
            @JsonProperty("anonymous_session") boolean anonymousSession,
            @JsonProperty("stages") Map<String, String> stages) {
    }

    // Event types the agent knows today (schema v2 catalog). Others are still stored, just counted separately.
    public static final Set<String> KNOWN_EVENT_TYPES = Set.of("file.change", "net.connection", "auth.failure",
            "auth.success", "samba.audit", "system.heartbeat", "system.source_unavailable",
            "system.observation_gap", "log.entry", "system.unknown", "auth.attempt", "net.scan",
            "auth.invalid_user", "auth.denied", "net.probe", "net.nbns_query", "net.ping", "auth.anonymous");

    // Levels worth an e-mail; lower ones (suspicious, contact) are mostly noise on a local network.
    public static final Set<String> ALERT_LEVELS = Set.of("fast_enum", "brute_force", "spray", "bait", "confirmed");
    private static final Set<String> AUTH_TYPES = Set.of("auth.failure", "auth.invalid_user", "auth.attempt");

    private final JsonlLog log;
    private final Object lock = new Object();
    private volatile AlertSink alertSink;
    private final Set<String> touched = new LinkedHashSet<>();   // attacker IPs changed by the current index(); under lock
    private final Set<String> confirmAccounts;
    private final Set<String> trustedAccounts;
    private final String breadcrumbMarker;

    // Dedup memory: the newest SEEN_MAX report ids (FIFO). A retry arrives within minutes, so an id older than that
    // being accepted twice is not a real case; without a bound this set grew by 64 bytes of text per report, forever.
    // Every access is under lock.
    static final int SEEN_MAX = 100_000;
    private final Set<String> seen = Collections.newSetFromMap(new LinkedHashMap<String, Boolean>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
            return size() > SEEN_MAX;
        }
    });
    private final Map<String, AgentState> agents = new ConcurrentHashMap<>();
    private final Map<String, Long> bySource = new ConcurrentHashMap<>();
    private final Map<String, Long> byOperation = new ConcurrentHashMap<>();
    private final Map<String, Long> byEventType = new ConcurrentHashMap<>();
    private final Map<String, Long> byEventKind = new ConcurrentHashMap<>();
    private volatile long unknownEventTypes;
    private final Map<String, AttackerState> attackers = new ConcurrentHashMap<>();
    private volatile long totalEvents;

    // confirmAccounts: decoy accounts (any attempt on them = bait). trustedAccounts: may log in without an alarm.
    public ReportStore(JsonlLog log, Set<String> confirmAccounts, Set<String> trustedAccounts, String breadcrumbMarker) {
        this.log = log;
        this.confirmAccounts = confirmAccounts;
        this.trustedAccounts = trustedAccounts;
        this.breadcrumbMarker = breadcrumbMarker;
        rebuild();
    }

    // Seeds dedup set, liveness and counters from whatever is already on disk.
    private void rebuild() {
        synchronized (lock) {
            log.forEach(n -> {
                String reportId = text(n, "report_id");
                if (reportId != null) {
                    seen.add(reportId);
                }
                index(n, false);   // history: remember levels, never mail
            });
        }
    }

    // Stores a report unless its report_id was seen before. Returns the new
    // event_id (duplicate=false) or marks the copy as a duplicate (no append).
    public InsertResult insert(JsonNode report) {
        String reportId = text(report, "report_id");
        synchronized (lock) {
            if (reportId != null && seen.contains(reportId)) {
                return new InsertResult(-1, true, false, false);
            }
            String agentId = text(report, "agent_id");
            if (agentId != null && !agents.containsKey(agentId) && agents.size() >= MAX_AGENTS) {
                return new InsertResult(-1, false, true, false);
            }
            // Heartbeats are noise: keep the agent online, never write them or remember their id.
            if (isHeartbeat(report)) {
                JsonNode analysis = report.get("analysis");
                touchAgent(agentId, Instant.now(), text(report, "source"), text(report, "operation"),
                        analysis != null ? text(analysis, "classification") : null);
                return new InsertResult(-1, false, false, true);
            }
            // Write first: if the append fails nothing is remembered, so the
            // agent's retry is stored instead of being answered as a duplicate.
            var stamped = log.append(report);
            if (reportId != null) {
                seen.add(reportId);
            }
            index(stamped, true);   // liveness uses the server's received_at, not the agent's
            return new InsertResult(stamped.get("event_id").asLong(), false, false, false);
        }
    }

    // Daily cleanup: drops heartbeats, connections from loopback and connections of addresses that never went beyond
    // "contact" and have been silent longer than contactAge. Everything else stays. Rewrites the log, then rebuilds the
    // in-memory state from it; agents keep their liveness. A failed rewrite throws and leaves everything as it was.
    // shortcut: the lock is held for the whole rewrite and rebuild (seconds per GB) and stats()/agents() read without
    // the lock, so they may show partial numbers meanwhile; upgrade: rewrite outside the lock, swap at the end.
    public JsonlLog.Rewritten cleanup(Duration contactAge) {
        synchronized (lock) {
            Instant now = Instant.now();
            Set<String> stale = new HashSet<>();
            for (AttackerState s : attackers.values()) {
                if (!s.everAlerted && "contact".equals(threatOf(s, now)) && s.lastSeen != null && s.lastSeen.isBefore(now.minus(contactAge))) {
                    stale.add(s.ip);
                }
            }
            JsonlLog.Rewritten r = log.rewrite(n -> keep(n, stale));
            if (r.removed() == 0) {
                return r;
            }
            Map<String, AgentState> before = new HashMap<>(agents);
            resetCounters();
            agents.clear();
            rebuild();
            before.forEach((id, old) -> {
                AgentState cur = agents.get(id);
                if (cur == null) {
                    agents.put(id, old);
                    return;
                }
                if (old.firstSeen != null && (cur.firstSeen == null || old.firstSeen.isBefore(cur.firstSeen))) {
                    cur.firstSeen = old.firstSeen;
                }
                if (old.lastSeen != null && (cur.lastSeen == null || old.lastSeen.isAfter(cur.lastSeen))) {
                    cur.lastSeen = old.lastSeen;
                    cur.lastSource = old.lastSource;
                    cur.lastOperation = old.lastOperation;
                    cur.lastClassification = old.lastClassification;
                }
                cur.totalReports = Math.max(cur.totalReports, old.totalReports);
            });
            return r;
        }
    }

    private void resetCounters() {
        seen.clear();
        bySource.clear();
        byOperation.clear();
        byEventType.clear();
        byEventKind.clear();
        attackers.clear();
        touched.clear();
        totalEvents = 0;
        unknownEventTypes = 0;
    }

    private static boolean keep(JsonNode n, Set<String> stale) {
        if (isHeartbeat(n)) {
            return false;
        }
        String ip = connectionIp(n);
        return ip == null || !(isLoopback(ip) || stale.contains(ip));
    }

    // Remote address of a connection record (agent's connection block, or a net.connection / net.ping event), else null.
    private static String connectionIp(JsonNode n) {
        JsonNode peer = n.path("connection").path("peer");
        if (peer.isObject()) {
            return text(peer, "ip");
        }
        JsonNode event = n.get("event");
        if (event != null && ("net.connection".equals(text(event, "type")) || "net.ping".equals(text(event, "type")))) {
            JsonNode src = event.get("src");
            return src != null ? text(src, "ip") : null;
        }
        return null;
    }

    // Sends escalations to sink from now on; null stops them. Reports already stored are never re-sent.
    public void setAlertSink(AlertSink sink) {
        this.alertSink = sink;
    }

    // Updates liveness and counters for one accepted report. Caller holds lock.
    // notify=false while replaying history: levels are remembered as reported, nothing is sent.
    private void index(JsonNode n, boolean notify) {
        touched.clear();
        totalEvents++;
        bump(bySource, text(n, "source"));
        bump(byOperation, capKey(byOperation, text(n, "operation")));
        JsonNode analysis = n.get("analysis");
        String classification = analysis != null ? text(analysis, "classification") : null;

        JsonNode event = n.get("event");
        String eventType = event != null ? text(event, "type") : null;
        if (eventType != null) {
            bump(byEventType, capKey(byEventType, eventType));
            String service = text(event, "service");
            String kind = service != null ? eventType + "/" + service : eventType;
            bump(byEventKind, capKey(byEventKind, kind));
            if (!KNOWN_EVENT_TYPES.contains(eventType)) {
                unknownEventTypes++;
            }
        }

        Instant parsed = parse(text(n, "received_at"));
        final Instant at = parsed != null ? parsed : Instant.now();
        String operation = text(n, "operation");

        // Source address and account parsed by the agent (sshd: client after the last " from "; Samba: "remote host"
        // or the %I field), so names the attacker typed never stand in for the address.
        String srcIp = event != null ? text(event.path("src"), "ip") : null;
        String user = event != null ? text(event.path("user"), "name") : null;

        // Inbound TCP connection (peer = the remote client); its local port counts towards a port scan.
        JsonNode conn = n.path("connection");
        if (conn.path("peer").isObject()) {
            JsonNode lp = conn.path("local_port");
            recordAttacker(text(conn.path("peer"), "ip"), text(conn.path("peer"), "mac"), at, false,
                    lp.canConvertToInt() ? lp.asInt() : null, operation);
        }

        if (srcIp != null && eventType != null) {
            switch (eventType) {
                // The agent already counted the scan over its own window: mark the source, do not recount packets.
                case "net.scan" -> markScanner(srcIp, at);
                // Probe or a guess at a non-existent account: suspicious, not a failed password (that line comes separately).
                case "net.probe", "auth.invalid_user" -> flagSuspect(srcIp, at, operation, "net.probe".equals(eventType));
                // Quiet reconnaissance: a ping is only a contact, the other two make the source suspicious.
                case "net.ping", "net.nbns_query", "auth.anonymous" -> recordRecon(srcIp, at, operation, eventType);
                // Failed login (SSH or SMB) or a Samba access denial.
                case "auth.failure", "auth.denied" -> recordAttacker(srcIp, null, at, true, null, operation);
                // Nobody legitimate logs in here except the trusted admin: any other successful login is a takeover
                // (the decoy account via the breadcrumb, or a persona whose password was guessed).
                case "auth.success" -> {
                    if (user != null && !trustedAccounts.contains(user)) {
                        markAttacker(srcIp, at, true, false);
                    }
                }
                // Only a Samba audit line says a file was opened; an SSH user name or any other text may contain the marker.
                case "samba.audit" -> {
                    String content = text(n, "content");
                    if (!breadcrumbMarker.isEmpty() && content != null && content.contains(breadcrumbMarker)) {
                        markAttacker(srcIp, at, false, true);
                    }
                }
                default -> {
                }
            }
            // Any login attempt names an account: counts towards spraying, and a decoy account means the breadcrumb was found.
            AttackerState s = user != null && AUTH_TYPES.contains(eventType) ? attacker(srcIp, at) : null;
            if (s != null) {
                seenAt(s, at, operation);
                reach(s, Stage.LOGIN, at);
                recordAccount(s, user, at);
                if (confirmAccounts.contains(user)) {
                    s.decoyAttempt = true;
                    reach(s, Stage.BAIT, at);
                }
            }
        }

        String agentId = text(n, "agent_id");
        alert(agentId, event, at, notify);
        if (agentId == null) {
            return;
        }
        touchAgent(agentId, at, text(n, "source"), operation, classification);
    }

    // Liveness and running total of one agent. Caller holds lock.
    private void touchAgent(String agentId, Instant at, String source, String operation, String classification) {
        if (agentId == null) {
            return;
        }
        AgentState a = agents.computeIfAbsent(agentId, k -> {
            AgentState s = new AgentState();
            s.agentId = k;
            s.firstSeen = at;
            return s;
        });
        if (a.firstSeen == null || at.isBefore(a.firstSeen)) {
            a.firstSeen = at;
        }
        if (a.lastSeen == null || !at.isBefore(a.lastSeen)) {
            a.lastSeen = at;
            a.lastSource = source;
            a.lastOperation = operation;
            a.lastClassification = classification;
        }
        a.totalReports++;
    }

    static boolean isHeartbeat(JsonNode report) {
        return "system.heartbeat".equals(text(report.path("event"), "type"));
    }

    // Finds or creates the state for a remote IP; null for loopback or when the table is full of alerted IPs.
    // Caller holds lock.
    private AttackerState attacker(String ip, Instant at) {
        if (isLoopback(ip)) {
            return null;
        }
        if (!attackers.containsKey(ip) && attackers.size() >= MAX_ATTACKERS && !evictQuiet()) {
            return null;
        }
        AttackerState s = attackers.computeIfAbsent(ip, k -> {
            AttackerState a = new AttackerState();
            a.ip = k;
            a.firstSeen = at;
            return a;
        });
        if (s.firstSeen == null || at.isBefore(s.firstSeen)) {
            s.firstSeen = at;
        }
        // Silence long enough: the IP is a fresh arrival again, so its next escalation is reported anew.
        if (s.lastSeen != null && at.isAfter(s.lastSeen.plus(REARM_AFTER))) {
            s.alertedLevel = null;
        }
        touched.add(ip);
        return s;
    }

    // Drops up to EVICT_BATCH least recently seen IPs that never alerted and are not part of the report being indexed.
    // A batch, not one, so a flood costs one sort per EVICT_BATCH new IPs. Their records stay in the log. Caller holds lock.
    private boolean evictQuiet() {
        List<AttackerState> quiet = new ArrayList<>();
        for (AttackerState s : attackers.values()) {
            if (!s.everAlerted && s.lastSeen != null && !touched.contains(s.ip)) {
                quiet.add(s);
            }
        }
        quiet.sort((x, y) -> x.lastSeen.compareTo(y.lastSeen));
        for (AttackerState s : quiet.subList(0, Math.min(EVICT_BATCH, quiet.size()))) {
            attackers.remove(s.ip);
        }
        return !quiet.isEmpty();
    }

    // Moves lastSeen (and the last operation, when given) forward; a replayed older record never moves it back.
    private static void seenAt(AttackerState s, Instant at, String op) {
        if (s.lastSeen == null || !at.isBefore(s.lastSeen)) {
            s.lastSeen = at;
            if (op != null) {
                s.lastOperation = op;
            }
        }
    }

    // One event in the ENUM_WINDOW activity buffer; pruning bounds the buffer to the window.
    private static void countEvent(AttackerState s, Instant at) {
        s.events++;
        s.eventTimes.addLast(at);
        pruneOlderThan(s.eventTimes, at.minus(ENUM_WINDOW));
    }

    // Remembers when a stage was first reached. Caller holds lock.
    private static void reach(AttackerState s, Stage stage, Instant at) {
        s.stages.merge(stage, at, (old, t) -> t.isBefore(old) ? t : old);
    }

    // One account name tried from this IP; names differing only in case are one account. Caller holds lock.
    private static void recordAccount(AttackerState s, String name, Instant at) {
        s.accountTimes.values().removeIf(t -> t.isBefore(at.minus(SPRAY_WINDOW)));
        String key = name.toLowerCase(Locale.ROOT);
        if (s.accountTimes.containsKey(key) || s.accountTimes.size() < MAX_ACCOUNTS) {
            s.accountTimes.put(key, at);
        }
    }

    // A ping, a direct NetBIOS name query or an anonymous Samba session. Caller holds lock.
    private void recordRecon(String ip, Instant at, String op, String eventType) {
        AttackerState s = attacker(ip, at);
        if (s == null) {
            return;
        }
        seenAt(s, at, op);
        countEvent(s, at);
        if ("net.ping".equals(eventType)) {
            reach(s, Stage.CONTACT, at);
            return;
        }
        reach(s, Stage.RECON, at);
        s.nbnsQuery |= "net.nbns_query".equals(eventType);
        s.anonymousSession |= "auth.anonymous".equals(eventType);
    }

    // Passes every touched attacker at an alarming level to the sink, marking the first time it reaches a level.
    // While replaying history (notify=false) levels are only remembered. Caller holds lock.
    private void alert(String agentId, JsonNode event, Instant at, boolean notify) {
        JsonNode src = event != null ? event.get("src") : null;
        String srcIp = src != null ? text(src, "ip") : null;
        for (String ip : touched) {
            AttackerState s = attackers.get(ip);
            if (s == null) {
                continue;
            }
            String level = threatOf(s, at);
            if (!ALERT_LEVELS.contains(level)) {
                continue;
            }
            s.everAlerted = true;
            boolean newLevel = rank(level) > rank(s.alertedLevel);
            if (newLevel) {
                s.alertedLevel = level;
            }
            AlertSink sink = alertSink;
            if (notify && sink != null) {
                AlertNotice.Recent detail = ip.equals(srcIp) ? recent(event, src, at) : null;
                sink.activity(new AlertNotice(agentId, view(s, at), REASONS.get(level), newLevel, detail));
            }
        }
    }

    // Only what a mail may show: no password, no raw log text.
    private static AlertNotice.Recent recent(JsonNode event, JsonNode src, Instant at) {
        JsonNode user = event.get("user");
        JsonNode port = src.get("port");
        return new AlertNotice.Recent(iso(at), text(event, "type"), text(event, "service"),
                user != null ? text(user, "name") : null,
                port != null && port.canConvertToInt() ? port.asInt() : null);
    }

    private static final Map<String, String> REASONS = Map.of(
            "fast_enum", "skan portów albo 3+ porty w minutę",
            "brute_force", "5+ nieudanych logowań w 10 min",
            "spray", "4+ różne konta w godzinę (password spraying)",
            "bait", "próba logowania na konto-przynętę albo odczyt pliku-przynęty",
            "confirmed", "udane logowanie (konto-przynęta albo persona)");

    // Records one attacker observation. Caller holds lock. Loopback is skipped so
    // the agent's own upload/tunnel traffic on 127.0.0.1 is not counted.
    private void recordAttacker(String ip, String mac, Instant at, boolean authFailure, Integer localPort, String op) {
        AttackerState s = attacker(ip, at);
        if (s == null) {
            return;
        }
        seenAt(s, at, op);
        if (mac != null) {
            s.mac = mac;
        }
        countEvent(s, at);
        if (authFailure) {
            s.authFailures++;
            reach(s, Stage.LOGIN, at);
            s.failTimes.addLast(at);
            pruneOlderThan(s.failTimes, at.minus(FAIL_WINDOW));
            if (s.failTimes.size() >= FAIL_THRESHOLD && (s.lastBruteForce == null || at.isAfter(s.lastBruteForce))) {
                s.lastBruteForce = at;
            }
        } else {
            s.connections++;
            reach(s, Stage.CONTACT, at);
            if (localPort != null && localPort != WSD_PORT) {
                s.portTimes.put(localPort, at);
                s.portTimes.values().removeIf(t -> t.isBefore(at.minus(ENUM_WINDOW)));
                if (s.portTimes.size() >= PORT_SCAN_THRESHOLD) {
                    reach(s, Stage.RECON, at);
                }
            }
        }
    }

    // Flags an IP the agent reported as a port scanner. Caller holds lock.
    private void markScanner(String ip, Instant at) {
        AttackerState s = attacker(ip, at);
        if (s == null) {
            return;
        }
        seenAt(s, at, null);
        s.scanned = true;
        reach(s, Stage.RECON, at);
    }

    // Flags an IP that probed a service or tried a non-existent account. Caller holds lock.
    private void flagSuspect(String ip, Instant at, String op, boolean probe) {
        AttackerState s = attacker(ip, at);
        if (s == null) {
            return;
        }
        seenAt(s, at, op);
        countEvent(s, at);
        if (probe) {
            s.probed = true;
            reach(s, Stage.RECON, at);
        } else {
            s.invalidUsers++;
            reach(s, Stage.LOGIN, at);
        }
    }

    // Flags an IP from content signals (confirmed login, breadcrumb read). Caller holds lock.
    private void markAttacker(String ip, Instant at, boolean confirmed, boolean breadcrumb) {
        AttackerState s = attacker(ip, at);
        if (s == null) {
            return;
        }
        seenAt(s, at, null);
        if (confirmed) {
            s.confirmed = true;
            reach(s, Stage.TAKEOVER, at);
        }
        if (breadcrumb) {
            s.breadcrumbRead = true;
            reach(s, Stage.BAIT, at);
        }
    }

    // All attackers seen so far, most threatening first. Takes the lock: the window buffers are not thread-safe.
    public List<AttackerView> attackers() {
        Instant now = Instant.now();
        List<AttackerView> out = new ArrayList<>();
        synchronized (lock) {
            for (AttackerState s : attackers.values()) {
                out.add(view(s, now));
            }
        }
        out.sort((x, y) -> {
            int t = rank(y.threat()) - rank(x.threat());
            return t != 0 ? t : y.lastSeen().compareTo(x.lastSeen());
        });
        return out;
    }

    // Level of one attacker at a given moment (the windows are counted back from 'now'). Caller holds lock.
    private static String threatOf(AttackerState s, Instant now) {
        int fails = countSince(s.failTimes, now.minus(FAIL_WINDOW));
        return s.confirmed ? "confirmed"
                : (s.decoyAttempt || s.breadcrumbRead) ? "bait"
                : accounts(s, now) >= SPRAY_THRESHOLD ? "spray"
                : fails >= FAIL_THRESHOLD ? "brute_force"
                : (distinctPorts(s, now) >= PORT_SCAN_THRESHOLD || s.scanned) ? "fast_enum"
                : (s.authFailures > 0 || s.probed || s.invalidUsers > 0 || s.nbnsQuery || s.anonymousSession) ? "suspicious"
                : "contact";
    }

    private static int distinctPorts(AttackerState s, Instant now) {
        Instant cut = now.minus(ENUM_WINDOW);
        return (int) s.portTimes.values().stream().filter(t -> !t.isBefore(cut)).count();
    }

    private static int accounts(AttackerState s, Instant now) {
        Instant cut = now.minus(SPRAY_WINDOW);
        return (int) s.accountTimes.values().stream().filter(t -> !t.isBefore(cut)).count();
    }

    private static AttackerView view(AttackerState s, Instant now) {
        Map<String, String> stages = new LinkedHashMap<>();   // EnumMap iterates in stage order
        s.stages.forEach((k, t) -> stages.put(k.name().toLowerCase(Locale.ROOT), iso(t)));
        return new AttackerView(s.ip, s.mac, threatOf(s, now), iso(s.firstSeen), iso(s.lastSeen),
                s.connections, s.authFailures, s.events, countSince(s.failTimes, now.minus(FAIL_WINDOW)),
                countSince(s.eventTimes, now.minus(ENUM_WINDOW)), distinctPorts(s, now),
                s.confirmed, s.breadcrumbRead, s.lastOperation, s.probed, s.invalidUsers, s.decoyAttempt,
                iso(s.lastBruteForce), accounts(s, now), s.nbnsQuery, s.anonymousSession, stages);
    }

    private static int rank(String threat) {
        if (threat == null) {
            return -1;
        }
        return switch (threat) {
            case "confirmed" -> 6;
            case "bait" -> 5;
            case "spray" -> 4;
            case "brute_force" -> 3;
            case "fast_enum" -> 2;
            case "suspicious" -> 1;
            default -> 0;
        };
    }

    private static int countSince(Deque<Instant> q, Instant cutoff) {
        int c = 0;
        for (Instant i : q) {
            if (!i.isBefore(cutoff)) {
                c++;
            }
        }
        return c;
    }

    private static void pruneOlderThan(Deque<Instant> q, Instant cutoff) {
        while (!q.isEmpty() && q.peekFirst().isBefore(cutoff)) {
            q.removeFirst();
        }
    }

    // 127.x and ::1; null counts as loopback too, so a missing address is never tracked as an attacker.
    public static boolean isLoopback(String ip) {
        return ip == null || ip.equals("::1") || ip.startsWith("127.");
    }

    // Collected reports, newest first, optionally filtered and capped.
    // A filter that matches nothing would otherwise read the whole file on every dashboard refresh (every 4 s).
    public static final int LIST_SCAN_MAX = 20_000;

    public List<JsonNode> list(String agentId, String source, Integer limit) {
        return listScanned(agentId, source, limit).events();
    }

    // Same as list(), and says whether the search stopped at LIST_SCAN_MAX records before finding enough: older
    // records may match, so an empty or short answer must not be read as "there are none".
    public record Listing(List<JsonNode> events, boolean truncated) {
    }

    public Listing listScanned(String agentId, String source, Integer limit) {
        List<JsonNode> out = new ArrayList<>();
        int[] scanned = {0};
        boolean[] cut = {false};
        log.readNewestFirst(n -> {
            if (++scanned[0] > LIST_SCAN_MAX) {
                cut[0] = true;
                return false;
            }
            if (agentId != null && !agentId.equals(text(n, "agent_id"))) {
                return true;
            }
            if (source != null && !source.equals(text(n, "source"))) {
                return true;
            }
            out.add(n);
            return limit == null || out.size() < limit;
        });
        return new Listing(out, cut[0]);
    }

    // Lock-free: reads the concurrent map and volatile fields, so it never waits on an fsync.
    public List<AgentView> agents() {
        Instant now = Instant.now();
        List<AgentView> out = new ArrayList<>();
        for (AgentState a : agents.values()) {
            Instant lastSeen = a.lastSeen;
            out.add(new AgentView(
                    a.agentId,
                    online(lastSeen, now) ? "online" : "offline",
                    iso(lastSeen),
                    iso(a.firstSeen),
                    a.totalReports,
                    a.lastSource,
                    a.lastOperation,
                    a.lastClassification));
        }
        out.sort((x, y) -> x.agentId().compareTo(y.agentId()));
        return out;
    }

    // Lock-free, like agents(). Counts may be a moment behind each other.
    public Stats stats() {
        Instant now = Instant.now();
        int online = 0;
        for (AgentState a : agents.values()) {
            if (online(a.lastSeen, now)) {
                online++;
            }
        }
        return new Stats(
                totalEvents,
                agents.size(),
                online,
                new TreeMap<>(bySource),
                new TreeMap<>(byOperation),
                new TreeMap<>(byEventType),
                new TreeMap<>(byEventKind),
                unknownEventTypes);
    }

    private static boolean online(Instant lastSeen, Instant now) {
        return lastSeen != null && Duration.between(lastSeen, now).compareTo(ONLINE_AFTER) <= 0;
    }

    // Past MAX_KEYS distinct keys, a new key is counted under "other". Caller holds lock.
    private static String capKey(Map<String, Long> counter, String key) {
        return key == null || counter.containsKey(key) || counter.size() < MAX_KEYS ? key : "other";
    }

    private static void bump(Map<String, Long> counter, String key) {
        if (key != null) {
            counter.merge(key, 1L, Long::sum);
        }
    }

    // Non-blank text field, else null. Also used by ReportHandler, so both read reports by the same rule.
    public static String text(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return v != null && v.isTextual() && !v.asText().isBlank() ? v.asText() : null;
    }

    private static Instant parse(String iso) {
        if (iso == null) {
            return null;
        }
        try {
            return Instant.parse(iso);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String iso(Instant i) {
        return i != null ? i.toString() : null;
    }
}
