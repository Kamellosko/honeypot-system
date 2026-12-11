package pl.honeypot.server.store;

import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

// Runs ReportStore.cleanup once a day (first run 10 minutes after start). contactDays <= 0 turns it off.
public final class LogCleaner implements AutoCloseable {

    private final ReportStore store;
    private final int contactDays;
    private ScheduledExecutorService timer;

    public LogCleaner(ReportStore store, int contactDays) {
        this.store = store;
        this.contactDays = contactDays;
    }

    // true = a cleanup ran. A failure is logged and never stops the timer.
    boolean runOnce() {
        if (contactDays <= 0) {
            return false;
        }
        try {
            JsonlLog.Rewritten r = store.cleanup(Duration.ofDays(contactDays));
            System.out.println("cleanup: usunieto " + r.removed() + " z " + (r.kept() + r.removed()) + " rekordow");
            return true;
        } catch (RuntimeException e) {
            System.err.println("cleanup: " + e);
            return false;
        }
    }

    public synchronized void start() {
        if (timer != null || contactDays <= 0) {
            return;
        }
        timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "log-cleaner");
            t.setDaemon(true);
            return t;
        });
        timer.scheduleAtFixedRate(this::runOnce, 10, 24 * 60, TimeUnit.MINUTES);
    }

    @Override
    public synchronized void close() {
        if (timer != null) {
            timer.shutdownNow();
            timer = null;
        }
    }
}
