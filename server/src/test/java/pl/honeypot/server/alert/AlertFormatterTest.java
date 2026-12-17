package pl.honeypot.server.alert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import pl.honeypot.server.store.AlertNotice;
import pl.honeypot.server.store.ReportStore.AttackerView;

class AlertFormatterTest {
    private static final Instant FROM = Instant.parse("2026-11-26T10:00:00Z");
    private static final Instant TO = Instant.parse("2026-11-26T10:01:00Z");
    private static final Duration COOLDOWN = Duration.ofMinutes(10);

    private static AlertNotice notice(String ip, String threat, boolean newLevel, String type, String user) {
        AttackerView v = new AttackerView(ip, null, threat, "2026-11-26T09:58:00Z", "2026-11-26T10:00:00Z",
                0, 6, 6, 5, 5, 0, false, false, "append", false, 0, false, null, 0, false, false, java.util.Map.of());
        return new AlertNotice("fs", v, "powód", newLevel,
                type == null ? null : new AlertNotice.Recent("2026-11-26T10:00:30Z", type, "ssh", user, 22));
    }

    private static AlertFormatter.Entry entry(String ip, String threat) {
        AlertFormatter.Entry e = new AlertFormatter.Entry(ip, FROM);
        e.add(notice(ip, threat, false, "auth.failure", "root"));
        return e;
    }

    private static String subjectFor(int addresses) {
        List<AlertFormatter.Entry> list = new ArrayList<>();
        for (int i = 1; i <= addresses; i++) {
            list.add(entry("10.0.0." + i, "brute_force"));
        }
        return AlertFormatter.subject(list);
    }

    @Test
    void polishPluralOfAddresses() {
        String[][] cases = {{"2", "adresy"}, {"4", "adresy"}, {"5", "adresów"}, {"12", "adresów"}, {"14", "adresów"},
                {"21", "adresów"}, {"22", "adresy"}, {"112", "adresów"}, {"114", "adresów"}, {"122", "adresy"}};
        for (String[] c : cases) {
            assertTrue(subjectFor(Integer.parseInt(c[0])).contains(" – " + c[0] + " " + c[1] + ", m.in. "), c[0] + " -> " + c[1]);
        }
    }

    @Test
    void subjectNamesTheAddressAndMarksUpdatesApart() {
        // wpis bez nowego poziomu to aktualizacja
        assertEquals("[Honeypot fs] Aktualizacja: PRZYNĘTA – 1.1.1.1", AlertFormatter.subject(List.of(entry("1.1.1.1", "bait"))));
        AlertFormatter.Entry fresh = new AlertFormatter.Entry("1.1.1.1", FROM);
        fresh.add(notice("1.1.1.1", "confirmed", true, "auth.success", "backup_srv"));
        assertEquals("[Honeypot fs] POTWIERDZONY – 1.1.1.1", AlertFormatter.subject(List.of(fresh)));
        String two = AlertFormatter.subject(List.of(entry("1.1.1.1", "bait"), entry("2.2.2.2", "bait")));
        assertTrue(two.contains("2 adresy, m.in. 1.1.1.1"), two);
    }

    @Test
    void mostSevereAttackerComesFirstThenByIp() {
        List<AlertFormatter.Entry> in = List.of(entry("9.9.9.9", "fast_enum"), entry("8.8.8.8", "brute_force"),
                entry("7.7.7.7", "confirmed"), entry("6.6.6.6", "bait"), entry("5.5.5.5", "brute_force"));
        List<String> order = AlertFormatter.ordered(in).stream().map(e -> e.ip).toList();
        assertEquals(List.of("7.7.7.7", "6.6.6.6", "5.5.5.5", "8.8.8.8", "9.9.9.9"), order);
    }

    @Test
    void accountNamesAreLimitedToFiveButCountsAreNot() {
        AlertFormatter.Entry e = new AlertFormatter.Entry("1.1.1.1", FROM);
        for (int i = 1; i <= 7; i++) {
            e.add(notice("1.1.1.1", "brute_force", false, "auth.failure", "user" + i));
        }
        String body = AlertFormatter.body(List.of(e), 0, TO, ZoneOffset.UTC, COOLDOWN);
        assertTrue(body.contains("7× SSH · nieudane logowanie   konta: user1, user2, user3, user4, user5\n"), body);
        assertFalse(body.contains("konta: user1, user2, user3, user4, user5, user6"), body);   // user6 jest tylko na osi czasu
    }

    @Test
    void eventWithoutDetailIsStillMentioned() {
        AlertFormatter.Entry e = new AlertFormatter.Entry("1.1.1.1", FROM);
        e.add(notice("1.1.1.1", "bait", true, null, null));
        String body = AlertFormatter.body(List.of(e), 0, TO, ZoneOffset.UTC, COOLDOWN);
        assertTrue(body.contains("1× zdarzenie bez szczegółów"), body);
        assertTrue(body.contains("PRZYNĘTA   [NOWY INCYDENT]"), body);
    }

    @Test
    void skippedEventsAreAnnouncedOnlyWhenThereAreSome() {
        AlertFormatter.Entry e = entry("1.1.1.1", "bait");
        assertFalse(AlertFormatter.body(List.of(e), 0, TO, ZoneOffset.UTC, COOLDOWN).contains("pominięto"));
        assertTrue(AlertFormatter.body(List.of(e), 12, TO, ZoneOffset.UTC, COOLDOWN).contains("pominięto 12 zdarzeń"));
    }

    @Test
    void absorbedOlderEntrySumsCountsAndKeepsTheFiveAccountLimit() {
        AlertFormatter.Entry older = new AlertFormatter.Entry("1.1.1.1", FROM);
        AlertFormatter.Entry newer = new AlertFormatter.Entry("1.1.1.1", FROM);
        List<String> names = new ArrayList<>();
        for (int i = 1; i <= 4; i++) {
            older.add(notice("1.1.1.1", "brute_force", true, "auth.failure", "old" + i));
            names.add("old" + i);
        }
        for (int i = 1; i <= 3; i++) {
            newer.add(notice("1.1.1.1", "brute_force", false, "auth.failure", "new" + i));
        }
        newer.absorb(older);
        assertEquals(7, newer.events);
        assertTrue(newer.newLevel, "a level raised in the unsent mail must still be announced");
        assertEquals(7, newer.counts.get("SSH · nieudane logowanie"));
        assertEquals(5, newer.users.get("SSH · nieudane logowanie").size());
    }
}
