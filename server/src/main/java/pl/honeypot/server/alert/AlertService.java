package pl.honeypot.server.alert;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import pl.honeypot.server.store.AlertNotice;
import pl.honeypot.server.store.AlertSink;

// Mails alarms about attackers. An attacker reaching a level not seen before is mailed at once (activity() only
// buffers and wakes the mailer thread, so ReportStore never waits on the mail server). Further events from the same IP
// are held for alert.cooldown_minutes and go out together in one update mail, unless the level rises again: that is
// mailed at once too. At most alert.max_per_hour mails per hour; whatever is over the limit waits in the buffer.
// A failed send keeps the events for the next try.
public final class AlertService implements AlertSink, AutoCloseable {

    static final int MAX_ATTACKERS = 1000;

    private final AlertConfig cfg;
    private final Mailer mailer;
    private final Clock clock;
    private final Duration cooldown;
    private final Object lock = new Object();
    private Map<String, AlertFormatter.Entry> buffer = new LinkedHashMap<>();
    private final Map<String, Instant> lastSent = new HashMap<>();   // shortcut: never pruned, one Instant per alarming IP
    private final Deque<Instant> sentAt = new ArrayDeque<>();        // mails in the last hour, for max_per_hour
    private long skipped;
    private ScheduledExecutorService timer;

    public AlertService(AlertConfig cfg, Mailer mailer, Clock clock) {
        this.cfg = cfg;
        this.mailer = mailer;
        this.clock = clock;
        this.cooldown = Duration.ofMinutes(cfg.cooldownMinutes());
    }

    // How often the mailer re-checks the buffer for events whose cooldown ended or that the hourly limit held back.
    Duration interval() {
        return Duration.ofSeconds((3600 + cfg.maxPerHour() - 1) / cfg.maxPerHour());
    }

    @Override
    public void activity(AlertNotice notice) {
        String ip = notice.attacker().ip();
        synchronized (lock) {
            AlertFormatter.Entry e = buffer.get(ip);
            if (e == null) {
                if (buffer.size() >= MAX_ATTACKERS) {
                    skipped++;
                    return;
                }
                e = new AlertFormatter.Entry(ip, clock.instant());
                buffer.put(ip, e);
            }
            e.add(notice);
        }
        if (notice.newLevel()) {
            wake();
        }
    }

    private synchronized void wake() {
        if (timer == null) {
            return;
        }
        try {
            timer.execute(this::safeTick);
        } catch (RejectedExecutionException closed) {
            // shutting down
        }
    }

    private void safeTick() {
        try {
            tick();
        } catch (RuntimeException e) {
            System.err.println("alert: " + e);   // never let one bad tick stop the timer
        }
    }

    public synchronized void start() {
        if (timer != null) {
            return;
        }
        timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "alert-mailer");
            t.setDaemon(true);
            return t;
        });
        long every = interval().toSeconds();
        timer.scheduleAtFixedRate(this::safeTick, every, every, TimeUnit.SECONDS);
    }

    private boolean ready(AlertFormatter.Entry e, Instant now) {
        Instant last = lastSent.get(e.ip);
        return e.newLevel || last == null || !now.isBefore(last.plus(cooldown));
    }

    // Sends one mail with every buffered attacker that is due. true = a mail went out.
    boolean tick() {
        Instant now = clock.instant();
        Map<String, AlertFormatter.Entry> batch = new LinkedHashMap<>();
        long missed;
        synchronized (lock) {
            while (!sentAt.isEmpty() && sentAt.peekFirst().isBefore(now.minus(Duration.ofHours(1)))) {
                sentAt.pollFirst();
            }
            if (sentAt.size() >= cfg.maxPerHour()) {
                return false;
            }
            buffer.entrySet().removeIf(en -> {
                if (!ready(en.getValue(), now)) {
                    return false;
                }
                batch.put(en.getKey(), en.getValue());
                return true;
            });
            if (batch.isEmpty()) {
                return false;
            }
            missed = skipped;
            skipped = 0;
        }
        List<AlertFormatter.Entry> entries = new ArrayList<>(batch.values());
        try {
            mailer.send(AlertFormatter.subject(entries), AlertFormatter.body(entries, missed, now, clock.getZone(), cooldown));
        } catch (Exception e) {
            System.err.println("alert: mail not sent (" + entries.size() + " attackers, kept for the next try): " + e);
            synchronized (lock) {
                for (AlertFormatter.Entry older : batch.values()) {
                    AlertFormatter.Entry newer = buffer.get(older.ip);
                    if (newer == null) {
                        buffer.put(older.ip, older);
                    } else {
                        newer.absorb(older);
                    }
                }
                skipped += missed;
            }
            return false;
        }
        synchronized (lock) {
            for (String ip : batch.keySet()) {
                lastSent.put(ip, now);
            }
            sentAt.addLast(now);
        }
        return true;
    }

    @Override
    public synchronized void close() {
        if (timer != null) {
            timer.shutdownNow();
            timer = null;
        }
    }
}
