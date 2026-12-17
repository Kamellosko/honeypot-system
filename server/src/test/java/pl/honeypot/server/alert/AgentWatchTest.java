package pl.honeypot.server.alert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import pl.honeypot.server.store.ReportStore.AgentView;

class AgentWatchTest {

    static final class MovableClock extends Clock {
        Instant now = Instant.parse("2026-12-10T10:00:00Z");

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private final MovableClock clock = new MovableClock();
    private final List<String> subjects = new ArrayList<>();
    private Instant lastSeen;   // what the agent list reports; null = agent unknown
    private boolean mailDown;

    private AgentWatch watch() {
        Mailer mailer = (subject, body) -> {
            if (mailDown) {
                throw new IllegalStateException("Connection refused");
            }
            subjects.add(subject);
        };
        return new AgentWatch(() -> lastSeen == null ? List.of()
                : List.of(new AgentView("fs01", "x", lastSeen.toString(), lastSeen.toString(), 1, "log", "append", "unknown")),
                mailer, clock, Duration.ofMinutes(5));
    }

    private void later(long minutes) {
        clock.now = clock.now.plus(Duration.ofMinutes(minutes));
    }

    @Test
    void agentAlreadyDeadAtStartNeverMails() {
        lastSeen = clock.now.minus(Duration.ofDays(3));
        AgentWatch w = watch();
        w.check();
        later(10);
        w.check();
        assertTrue(subjects.isEmpty());
    }

    @Test
    void silenceMailsOnceAndReturnMailsOnce() {
        lastSeen = clock.now;
        AgentWatch w = watch();
        w.check();                   // seen alive: watched now
        later(4);
        w.check();
        assertTrue(subjects.isEmpty(), "below the threshold");
        later(2);                    // 6 min without a report
        w.check();
        w.check();
        assertEquals(1, subjects.size(), "one mail per silence");
        assertTrue(subjects.get(0).contains("Agent nie odpowiada od 6 min"), subjects.get(0));
        lastSeen = clock.now;        // agent is back
        w.check();
        w.check();
        assertEquals(2, subjects.size());
        assertTrue(subjects.get(1).contains("Agent wrócił po ok. 6 min"), subjects.get(1));
        later(10);                   // and a second silence is reported again
        w.check();
        assertEquals(3, subjects.size());
    }

    @Test
    void failedMailIsRetriedAtTheNextCheck() {
        lastSeen = clock.now;
        AgentWatch w = watch();
        w.check();
        later(6);
        mailDown = true;
        w.check();
        assertTrue(subjects.isEmpty());
        mailDown = false;
        w.check();
        assertEquals(1, subjects.size());
    }
}
