package pl.honeypot.server.alert;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import pl.honeypot.server.store.ReportStore.AgentView;

// Mails when an agent that was reporting goes quiet for alert.agent_silence_minutes, and once more when it is back.
// Only agents seen alive since this server started are watched, so a long-dead agent from the stored history does not
// mail on every restart. A failed send is retried at the next check.
// shortcut: the collector runs on the same host as the agent, so someone with root who stops both sends no mail.
public final class AgentWatch implements AutoCloseable {

    private static final Duration ALIVE = Duration.ofSeconds(90);   // same as ReportStore.ONLINE_AFTER
    private static final DateTimeFormatter FULL = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z");

    private static final class State {
        boolean alerted;
        Instant silentSince;   // last report before the silence
    }

    private final Supplier<List<AgentView>> agents;
    private final Mailer mailer;
    private final Clock clock;
    private final Duration silence;
    private final Map<String, State> watched = new HashMap<>();
    private ScheduledExecutorService timer;

    public AgentWatch(Supplier<List<AgentView>> agents, Mailer mailer, Clock clock, Duration silence) {
        this.agents = agents;
        this.mailer = mailer;
        this.clock = clock;
        this.silence = silence;
    }

    public synchronized void start() {
        if (timer != null) {
            return;
        }
        timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "agent-watch");
            t.setDaemon(true);
            return t;
        });
        timer.scheduleAtFixedRate(() -> {
            try {
                check();
            } catch (RuntimeException e) {
                System.err.println("agent-watch: " + e);   // never let one bad check stop the timer
            }
        }, 60, 60, TimeUnit.SECONDS);
    }

    synchronized void check() {
        Instant now = clock.instant();
        for (AgentView a : agents.get()) {
            if (a.lastSeen() == null) {
                continue;
            }
            Instant last = Instant.parse(a.lastSeen());
            Duration quiet = Duration.between(last, now);
            State s = watched.get(a.agentId());
            if (quiet.compareTo(ALIVE) <= 0) {
                if (s == null) {
                    watched.put(a.agentId(), new State());
                } else if (s.alerted && send(backSubject(a, s, last), backBody(a, s, last))) {
                    s.alerted = false;
                }
            } else if (s != null && !s.alerted && quiet.compareTo(silence) >= 0) {
                s.silentSince = last;
                if (send(silentSubject(a, quiet), silentBody(a, last, quiet))) {
                    s.alerted = true;
                }
            }
        }
    }

    private boolean send(String subject, String body) {
        try {
            mailer.send(subject, body);
            return true;
        } catch (Exception e) {
            System.err.println("agent-watch: mail not sent, will retry: " + e);
            return false;
        }
    }

    private static long minutes(Duration d) {
        return Math.max(1, d.toMinutes());
    }

    private String when(Instant t) {
        return FULL.format(t.atZone(clock.getZone()));
    }

    private String silentSubject(AgentView a, Duration quiet) {
        return "[Honeypot " + a.agentId() + "] Agent nie odpowiada od " + minutes(quiet) + " min";
    }

    private String silentBody(AgentView a, Instant last, Duration quiet) {
        return "AGENT NIE ODPOWIADA – " + a.agentId() + "\n"
                + "Ostatni raport:  " + when(last) + "\n"
                + "Cisza od:        " + minutes(quiet) + " min (próg " + minutes(silence) + " min)\n\n"
                + "Dopóki agent milczy, wabik nie jest obserwowany: nie zobaczysz logowań, skanów ani zmian plików.\n"
                + "Możliwe przyczyny: usługa sys-auditd zatrzymana lub padła, restart albo wyłączenie maszyny, utrata łączności\n"
                + "z kolektorem, albo ktoś z uprawnieniami roota wyłączył agenta.\n\n"
                + "Co sprawdzić na wabiku:  systemctl status sys-auditd;  journalctl -u sys-auditd -n 50\n"
                + "Po powrocie agenta przyjdzie drugi mail.\n";
    }

    private String backSubject(AgentView a, State s, Instant last) {
        return "[Honeypot " + a.agentId() + "] Agent wrócił po ok. " + minutes(Duration.between(s.silentSince, last)) + " min";
    }

    private String backBody(AgentView a, State s, Instant last) {
        return "AGENT WRÓCIŁ – " + a.agentId() + "\n"
                + "Ostatni raport przed przerwą:  " + when(s.silentSince) + "\n"
                + "Pierwszy raport po przerwie:   " + when(last) + "\n"
                + "Przerwa trwała ok. " + minutes(Duration.between(s.silentSince, last)) + " min. W tym czasie zdarzenia mogły nie zostać zarejestrowane.\n";
    }

    @Override
    public synchronized void close() {
        if (timer != null) {
            timer.shutdownNow();
            timer = null;
        }
    }
}
