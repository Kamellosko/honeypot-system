package pl.honeypot.server.alert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import pl.honeypot.server.store.AlertNotice;
import pl.honeypot.server.store.ReportStore.AttackerView;

class AlertServiceTest {

    // A clock the test moves by hand (UTC, so the subject shows 10:00–10:01).
    static final class MovableClock extends Clock {
        Instant now = Instant.parse("2026-11-26T10:00:00Z");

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

    record Sent(String subject, String body) {
    }

    private final List<Sent> sent = new ArrayList<>();
    private final Mailer fake = (subject, body) -> sent.add(new Sent(subject, body));
    private final MovableClock clock = new MovableClock();

    private static AlertConfig cfg(int maxPerHour) {
        return new AlertConfig(true, "h", 25, false, "", "", "honeypot@x.local", List.of("a@x.pl"), maxPerHour, 10, 5);
    }

    private static AlertNotice notice(String ip, String threat, boolean newLevel, String type, String service, String user) {
        AttackerView v = new AttackerView(ip, null, threat, "2026-11-26T09:58:00Z", "2026-11-26T10:00:00Z",
                0, 41, 41, 5, 5, 0, false, false, "append", false, 0, false, null, 0, false, false, java.util.Map.of());
        return new AlertNotice("fs-finanse", v, "5+ nieudanych logowań w 10 min", newLevel,
                type == null ? null : new AlertNotice.Recent("2026-11-26T10:00:30Z", type, service, user, 49282));
    }

    private AlertService service() {
        return new AlertService(cfg(60), fake, clock);
    }

    @Test
    void quietMinuteSendsNothing() throws Exception {
        AlertService s = service();
        clock.now = clock.now.plusSeconds(60);
        assertFalse(s.tick());
        assertTrue(sent.isEmpty());
    }

    @Test
    void oneMailPerTickGroupedByIpAndType() throws Exception {
        AlertService s = service();
        s.activity(notice("192.168.56.4", "brute_force", true, "auth.failure", "smb", "administrator"));
        s.activity(notice("192.168.56.4", "brute_force", false, "auth.failure", "smb", "a.kowalska"));
        s.activity(notice("192.168.56.4", "brute_force", false, "auth.failure", "smb", "administrator"));
        s.activity(notice("198.51.100.7", "fast_enum", true, "net.scan", null, null));
        clock.now = clock.now.plusSeconds(60);
        assertTrue(s.tick());
        assertEquals(1, sent.size());
        Sent m = sent.get(0);
        assertEquals("[Honeypot fs-finanse] BRUTE FORCE – 2 adresy, m.in. 192.168.56.4", m.subject());
        assertTrue(m.body().contains("192.168.56.4"), m.body());
        assertTrue(m.body().contains("BRUTE FORCE"), m.body());
        assertTrue(m.body().contains("3× SMB · nieudane logowanie"), m.body());
        assertTrue(m.body().contains("konta: administrator, a.kowalska"), m.body());
        assertTrue(m.body().contains("1× skan portów"), m.body());
        assertTrue(m.body().indexOf("192.168.56.4") < m.body().indexOf("198.51.100.7"), "worse level first");
    }

    @Test
    void newLevelIsMarkedOnlyWhenItHappened() throws Exception {
        AlertService s = service();
        s.activity(notice("192.168.56.4", "brute_force", true, "auth.failure", "smb", "x"));
        s.tick();
        s.activity(notice("192.168.56.4", "brute_force", false, "auth.failure", "smb", "x"));
        clock.now = clock.now.plus(Duration.ofMinutes(10));   // cooldown over
        s.tick();
        assertTrue(sent.get(0).body().contains("NOWY INCYDENT"));
        assertFalse(sent.get(1).body().contains("NOWY INCYDENT"));
        assertTrue(sent.get(1).subject().startsWith("[Honeypot fs-finanse] Aktualizacja: BRUTE FORCE"), sent.get(1).subject());
    }

    @Test
    void secondTickCarriesOnlyNewEvents() throws Exception {
        AlertService s = service();
        s.activity(notice("192.168.56.4", "brute_force", true, "auth.failure", "ssh", "root"));
        s.tick();
        s.activity(notice("192.168.56.9", "fast_enum", true, "net.scan", null, null));
        s.tick();
        assertEquals(2, sent.size());
        assertFalse(sent.get(1).body().contains("192.168.56.4"));
        assertTrue(sent.get(1).subject().contains("SKANER – 192.168.56.9"), sent.get(1).subject());
    }

    @Test
    void failedSendKeepsEventsForNextTick() throws Exception {
        List<Sent> ok = new ArrayList<>();
        boolean[] down = {true};
        AlertService s = new AlertService(cfg(60), (subject, body) -> {
            if (down[0]) {
                throw new IllegalStateException("Connection refused");
            }
            ok.add(new Sent(subject, body));
        }, clock);
        s.activity(notice("192.168.56.4", "brute_force", true, "auth.failure", "ssh", "root"));
        assertFalse(s.tick());
        down[0] = false;
        s.activity(notice("192.168.56.4", "brute_force", false, "auth.failure", "ssh", "root"));
        assertTrue(s.tick());
        assertTrue(ok.get(0).body().contains("2× SSH · nieudane logowanie"), ok.get(0).body());
        assertTrue(ok.get(0).body().contains("NOWY INCYDENT"));
    }

    @Test
    void bufferHoldsAThousandAttackersAndCountsTheRestAsSkipped() throws Exception {
        AlertService s = service();
        for (int i = 0; i < 1001; i++) {
            s.activity(notice("10.0." + (i / 256) + "." + (i % 256), "brute_force", true, "auth.failure", "ssh", "root"));
        }
        s.activity(notice("10.0.0.0", "brute_force", false, "auth.failure", "ssh", "root"));   // known IP is still recorded
        assertTrue(s.tick());
        assertTrue(sent.get(0).subject().contains("1000 adresów, m.in. 10.0.0.0"), sent.get(0).subject());
        assertTrue(sent.get(0).body().contains("pominięto 1 zdarzeń"), sent.get(0).body());
        assertFalse(sent.get(0).body().contains("10.0.3.232"), "the 1001st attacker is not listed");
    }

    @Test
    void eventWithoutDetailStillListsTheAttacker() throws Exception {
        AlertService s = service();
        s.activity(notice("192.168.56.4", "bait", true, null, null, null));
        assertTrue(s.tick());
        assertTrue(sent.get(0).body().contains("PRZYNĘTA"));
        assertTrue(sent.get(0).subject().contains("PRZYNĘTA – 192.168.56.4"));
    }

    @Test
    void newLevelIsMailedAtOnceWithoutWaiting() throws Exception {
        AlertService s = service();
        s.activity(notice("192.168.56.4", "brute_force", true, "auth.failure", "smb", "x"));
        assertTrue(s.tick());   // the clock has not moved
        assertEquals(1, sent.size());
        assertTrue(sent.get(0).body().contains("Zalecenie:"), sent.get(0).body());
    }

    @Test
    void newLevelWakesTheMailerThreadWithoutAManualTick() throws Exception {
        java.util.concurrent.CountDownLatch got = new java.util.concurrent.CountDownLatch(1);
        try (AlertService s = new AlertService(cfg(60), (subject, body) -> {
            sent.add(new Sent(subject, body));
            got.countDown();
        }, clock)) {
            s.start();
            s.activity(notice("192.168.56.4", "brute_force", true, "auth.failure", "smb", "x"));
            assertTrue(got.await(3, java.util.concurrent.TimeUnit.SECONDS), "mail should go out at once, not at the next timer tick");
        }
        assertEquals(1, sent.size());
    }

    @Test
    void repeatedActivityWaitsForTheCooldown() throws Exception {
        AlertService s = service();
        s.activity(notice("192.168.56.4", "brute_force", true, "auth.failure", "smb", "x"));
        assertTrue(s.tick());
        s.activity(notice("192.168.56.4", "brute_force", false, "auth.failure", "smb", "x"));
        s.activity(notice("192.168.56.4", "brute_force", false, "auth.failure", "smb", "y"));
        clock.now = clock.now.plus(Duration.ofMinutes(9));
        assertFalse(s.tick());
        clock.now = clock.now.plus(Duration.ofMinutes(1));
        assertTrue(s.tick());
        assertEquals(2, sent.size());
        assertTrue(sent.get(1).body().contains("2× SMB · nieudane logowanie"), sent.get(1).body());
    }

    @Test
    void higherLevelSkipsTheCooldown() throws Exception {
        AlertService s = service();
        s.activity(notice("192.168.56.4", "brute_force", true, "auth.failure", "smb", "x"));
        assertTrue(s.tick());
        s.activity(notice("192.168.56.4", "confirmed", true, "auth.success", "ssh", "backup_srv"));
        assertTrue(s.tick());
        assertTrue(sent.get(1).subject().contains("POTWIERDZONY"), sent.get(1).subject());
    }

    @Test
    void hourlyLimitHoldsMailsBackInsteadOfDroppingThem() throws Exception {
        AlertService s = new AlertService(cfg(2), fake, clock);
        s.activity(notice("192.168.56.1", "fast_enum", true, "net.scan", null, null));
        assertTrue(s.tick());
        s.activity(notice("192.168.56.2", "fast_enum", true, "net.scan", null, null));
        assertTrue(s.tick());
        s.activity(notice("192.168.56.3", "fast_enum", true, "net.scan", null, null));
        assertFalse(s.tick());
        assertEquals(2, sent.size());
        clock.now = clock.now.plus(Duration.ofMinutes(61));
        assertTrue(s.tick());
        assertTrue(sent.get(2).subject().contains("192.168.56.3"), sent.get(2).subject());
    }

    @Test
    void mailShowsIpAndRecentEvents() throws Exception {
        AlertService s = service();
        AttackerView v = new AttackerView("192.168.56.101", "08:00:27:89:06:48", "brute_force", "2026-11-26T09:58:00Z",
                "2026-11-26T10:00:00Z", 3, 41, 41, 5, 5, 0, false, false, "append", true, 2, false, null, 0, false, false, java.util.Map.of());
        s.activity(new AlertNotice("fs-finanse", v, "5+ nieudanych logowań w 10 min", true,
                new AlertNotice.Recent("2026-11-26T10:00:30Z", "auth.failure", "ssh", "root", 49282)));
        s.activity(new AlertNotice("fs-finanse", v, "5+ nieudanych logowań w 10 min", false,
                new AlertNotice.Recent("2026-11-26T10:00:45Z", "auth.failure", "ssh", "admin", 49290)));
        assertTrue(s.tick());
        String body = sent.get(0).body();
        assertTrue(body.contains("Adres IP:            192.168.56.101"), body);
        assertFalse(body.contains("MAC"), body);   // the address is never mailed
        assertTrue(body.contains("Ostatnie zdarzenia (najnowsze pierwsze):"), body);
        assertTrue(body.indexOf("10:00:45") < body.indexOf("10:00:30"), "newest first: " + body);
        assertTrue(body.contains("konto: admin   port źródłowy 49290"), body);
        assertTrue(body.contains("połączeń TCP: 3"), body);
        assertTrue(body.contains("próby na nieistniejące konta: 2"), body);
        assertTrue(body.contains("sonda usługi: tak"), body);
    }

    @Test
    void timelineKeepsOnlyTheLastTen() throws Exception {
        AlertService s = service();
        for (int i = 0; i < 15; i++) {
            s.activity(notice("192.168.56.4", "brute_force", i == 0, "auth.failure", "ssh", "u" + i));
        }
        assertTrue(s.tick());
        String body = sent.get(0).body();
        assertTrue(body.contains("konto: u14"), body);
        assertTrue(body.contains("konto: u5"), body);
        assertFalse(body.contains("konto: u4 "), body);
    }

    @Test
    void intervalFollowsHourlyLimit() {
        assertEquals(Duration.ofSeconds(60), new AlertService(cfg(60), fake, clock).interval());
        assertEquals(Duration.ofSeconds(120), new AlertService(cfg(30), fake, clock).interval());
    }

    @Test
    void activityIsCheapUnderLoad() {
        AlertService s = service();
        long t0 = System.nanoTime();
        for (int i = 0; i < 20_000; i++) {
            s.activity(notice("192.0.2." + (i % 250), "brute_force", false, "auth.failure", "ssh", "u" + (i % 50)));
        }
        assertTrue(System.nanoTime() - t0 < 2_000_000_000L);
    }
}
