package pl.honeypot.server.alert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

    private static AlertNotice notice(String ip, String threat, boolean newLevel, String type, String user) {
        AttackerView v = new AttackerView(ip, null, threat, "2026-11-26T09:58:00Z", "2026-11-26T10:00:00Z",
                0, 6, 6, 5, 5, 0, false, false, "append", false, 0, false, null);
        return new AlertNotice("fs", v, "powód", newLevel,
                type == null ? null : new AlertNotice.Recent("2026-11-26T10:00:30Z", type, "ssh", user, 22));
    }

    private static AlertFormatter.Entry entry(String ip, String threat) {
        AlertFormatter.Entry e = new AlertFormatter.Entry(ip);
        e.add(notice(ip, threat, false, "auth.failure", "root"));
        return e;
    }

    private static String subjectFor(int events) {
        AlertFormatter.Entry e = entry("1.1.1.1", "brute_force");
        e.events = events;
        return AlertFormatter.subject(List.of(e), FROM, TO, ZoneOffset.UTC);
    }

    @Test
    void polishPluralOfEvents() {
        String[][] cases = {{"0", "zdarzeń"}, {"1", "zdarzenie"}, {"2", "zdarzenia"}, {"4", "zdarzenia"},
                {"5", "zdarzeń"}, {"12", "zdarzeń"}, {"14", "zdarzeń"}, {"21", "zdarzeń"}, {"22", "zdarzenia"},
                {"112", "zdarzeń"}, {"114", "zdarzeń"}, {"122", "zdarzenia"}};
        for (String[] c : cases) {
            assertTrue(subjectFor(Integer.parseInt(c[0])).contains(", " + c[0] + " " + c[1] + " ("), c[0] + " -> " + c[1]);
        }
    }

    @Test
    void subjectCountsAttackersAndShowsTheTimeWindow() {
        String one = AlertFormatter.subject(List.of(entry("1.1.1.1", "bait")), FROM, TO, ZoneOffset.UTC);
        assertEquals("[honeypot fs] 1 atakujący, 1 zdarzenie (10:00–10:01)", one);
        String two = AlertFormatter.subject(List.of(entry("1.1.1.1", "bait"), entry("2.2.2.2", "bait")), FROM, TO, ZoneOffset.UTC);
        assertTrue(two.contains("2 atakujących, 2 zdarzenia"), two);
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
        AlertFormatter.Entry e = new AlertFormatter.Entry("1.1.1.1");
        for (int i = 1; i <= 7; i++) {
            e.add(notice("1.1.1.1", "brute_force", false, "auth.failure", "user" + i));
        }
        String body = AlertFormatter.body(List.of(e), 0);
        assertTrue(body.contains("7× SSH · nieudane logowanie   konta: user1, user2, user3, user4, user5\n"), body);
        assertFalse(body.contains("user6"), body);
    }

    @Test
    void eventWithoutDetailIsStillMentioned() {
        AlertFormatter.Entry e = new AlertFormatter.Entry("1.1.1.1");
        e.add(notice("1.1.1.1", "bait", true, null, null));
        String body = AlertFormatter.body(List.of(e), 0);
        assertTrue(body.contains("1× zdarzenie bez szczegółów"), body);
        assertTrue(body.contains("PRZYNĘTA  (NOWY POZIOM)"), body);
    }

    @Test
    void skippedEventsAreAnnouncedOnlyWhenThereAreSome() {
        AlertFormatter.Entry e = entry("1.1.1.1", "bait");
        assertFalse(AlertFormatter.body(List.of(e), 0).contains("pominięto"));
        assertTrue(AlertFormatter.body(List.of(e), 12).contains("pominięto 12 zdarzeń"));
    }

    @Test
    void absorbedOlderEntrySumsCountsAndKeepsTheFiveAccountLimit() {
        AlertFormatter.Entry older = new AlertFormatter.Entry("1.1.1.1");
        AlertFormatter.Entry newer = new AlertFormatter.Entry("1.1.1.1");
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
