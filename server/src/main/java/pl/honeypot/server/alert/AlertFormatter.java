package pl.honeypot.server.alert;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import pl.honeypot.server.store.AlertNotice;
import pl.honeypot.server.store.ReportStore.AttackerView;

// Subject and plain-text body of an alarm mail. Built only from AlertNotice, which holds no passwords or raw log text.
public final class AlertFormatter {

    private static final Map<String, String> LABELS = Map.of(
            "confirmed", "POTWIERDZONY",
            "bait", "PRZYNĘTA",
            "spray", "PASSWORD SPRAYING",
            "brute_force", "BRUTE FORCE",
            "fast_enum", "SKANER");
    private static final Map<String, Integer> RANK = Map.of("confirmed", 5, "bait", 4, "spray", 3, "brute_force", 2, "fast_enum", 1);
    private static final Map<String, String> ADVICE = Map.of(
            "confirmed", "Ktoś zalogował się na konto-przynętę. Sprawdź na dashboardzie, co robił po zalogowaniu (pliki, połączenia).",
            "bait", "Adres użył przynęty: próbował zalogować się na konto-przynętę albo odczytał plik-przynętę. Sprawdź dashboard.",
            "spray", "Próby haseł na wielu kontach naraz. Sprawdź źródło i czy te same konta nie są atakowane na innych serwerach.",
            "brute_force", "Zgadywanie haseł. Jeśli to Twój własny test, możesz zignorować; w przeciwnym razie sprawdź źródło.",
            "fast_enum", "Skan portów albo wiele portów w krótkim czasie (rozpoznanie sieci). Obserwuj dalszą aktywność tego adresu.");
    private static final Map<String, String> EVENTS = Map.ofEntries(
            Map.entry("auth.failure", "nieudane logowanie"),
            Map.entry("auth.attempt", "próba hasła"),
            Map.entry("auth.success", "udane logowanie"),
            Map.entry("auth.invalid_user", "nieistniejące konto"),
            Map.entry("auth.denied", "odmowa dostępu"),
            Map.entry("net.scan", "skan portów"),
            Map.entry("net.probe", "sonda usługi"),
            Map.entry("auth.anonymous", "sesja anonimowa"),
            Map.entry("net.nbns_query", "zapytanie NetBIOS"),
            Map.entry("net.ping", "ping"),
            Map.entry("net.connection", "połączenie TCP"),
            Map.entry("file.change", "zmiana pliku"),
            Map.entry("samba.audit", "audyt Samby"));
    private static final int USERS_SHOWN = 5;
    private static final int TIMELINE_MAX = 10;
    private static final String RULE = "-".repeat(64);
    private static final DateTimeFormatter FULL = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z");
    private static final DateTimeFormatter HM = DateTimeFormatter.ofPattern("HH:mm");
    private static final DateTimeFormatter HMS = DateTimeFormatter.ofPattern("HH:mm:ss");

    // Everything one attacker did since the last mail about it. Mutated only under AlertService's lock.
    static final class Entry {
        final String ip;
        Instant since;
        String agentId;
        AttackerView latest;
        String reason;
        boolean newLevel;
        int events;
        final Map<String, Integer> counts = new LinkedHashMap<>();       // "SMB · nieudane logowanie" -> n
        final Map<String, Set<String>> users = new LinkedHashMap<>();    // same key -> account names (first USERS_SHOWN)
        final List<AlertNotice.Recent> timeline = new ArrayList<>();     // last TIMELINE_MAX events, oldest first

        Entry(String ip, Instant since) {
            this.ip = ip;
            this.since = since;
        }

        void add(AlertNotice n) {
            agentId = n.agentId();
            latest = n.attacker();
            reason = n.reason();
            newLevel |= n.newLevel();
            events++;
            AlertNotice.Recent e = n.event();
            if (e != null && e.type() != null) {
                timeline.add(e);
                trim();
                String key = label(e.type(), e.service());
                counts.merge(key, 1, Integer::sum);
                if (e.user() != null) {
                    Set<String> u = users.computeIfAbsent(key, k -> new LinkedHashSet<>());
                    if (u.size() < USERS_SHOWN) {
                        u.add(e.user());
                    }
                }
            }
        }

        private void trim() {
            while (timeline.size() > TIMELINE_MAX) {
                timeline.remove(0);
            }
        }

        // Folds an older, unsent entry into this one; this one's attacker view is the newer.
        void absorb(Entry older) {
            newLevel |= older.newLevel;
            events += older.events;
            if (older.since.isBefore(since)) {
                since = older.since;
            }
            timeline.addAll(0, older.timeline);
            trim();
            older.counts.forEach((k, v) -> counts.merge(k, v, Integer::sum));
            older.users.forEach((k, v) -> {
                Set<String> u = users.computeIfAbsent(k, x -> new LinkedHashSet<>());
                for (String name : v) {
                    if (u.size() < USERS_SHOWN) {
                        u.add(name);
                    }
                }
            });
        }
    }

    private AlertFormatter() {
    }

    static String label(String type, String service) {
        String name = EVENTS.getOrDefault(type, type);
        return service != null ? service.toUpperCase() + " · " + name : name;
    }

    static List<Entry> ordered(List<Entry> entries) {
        return entries.stream()
                .sorted(Comparator.comparing((Entry e) -> -RANK.getOrDefault(e.latest.threat(), 0)).thenComparing(e -> e.ip))
                .toList();
    }

    private static String level(Entry e) {
        return LABELS.getOrDefault(e.latest.threat(), e.latest.threat());
    }

    // "[Honeypot fs01] POTWIERDZONY – 192.168.56.101"; an update (no attacker reached a new level) starts with "Aktualizacja:".
    static String subject(List<Entry> entries) {
        List<Entry> o = ordered(entries);
        Entry top = o.get(0);
        boolean incident = entries.stream().anyMatch(e -> e.newLevel);
        String who = o.size() == 1 ? top.ip : o.size() + " " + addresses(o.size()) + ", m.in. " + top.ip;
        return "[Honeypot " + (top.agentId == null ? "?" : top.agentId) + "] " + (incident ? "" : "Aktualizacja: ")
                + level(top) + " – " + who;
    }

    static String body(List<Entry> entries, long skipped, Instant now, ZoneId zone, Duration cooldown) {
        List<Entry> o = ordered(entries);
        Entry top = o.get(0);
        StringBuilder b = new StringBuilder();
        b.append("ALARM HONEYPOTA – ").append(top.agentId == null ? "?" : top.agentId).append('\n');
        b.append("Czas:              ").append(FULL.format(now.atZone(zone))).append('\n');
        b.append("Najwyższy poziom:  ").append(level(top)).append('\n');
        b.append("Adresów w alarmie: ").append(o.size()).append("\n\n");
        for (Entry e : o) {
            AttackerView a = e.latest;
            b.append(RULE).append('\n');
            b.append(e.ip).append("   ").append(level(e));
            if (e.newLevel) {
                b.append("   [NOWY INCYDENT]");
            }
            b.append('\n').append(RULE).append('\n');
            b.append("Adres IP:            ").append(e.ip).append('\n');
            b.append("Powód:               ").append(e.reason).append('\n');
            b.append("Pierwszy kontakt:    ").append(when(a.firstSeen(), zone)).append('\n');
            b.append("Ostatnia aktywność:  ").append(when(a.lastSeen(), zone)).append('\n');
            b.append("Od poprzedniego maila o tym adresie (").append(HM.format(e.since.atZone(zone))).append("–")
                    .append(HM.format(now.atZone(zone))).append("):\n");
            if (e.counts.isEmpty()) {
                b.append("  ").append(e.events).append("× zdarzenie bez szczegółów (np. odczyt pliku-przynęty)\n");
            }
            e.counts.forEach((k, n) -> {
                b.append("  ").append(n).append("× ").append(k);
                Set<String> u = e.users.get(k);
                if (u != null && !u.isEmpty()) {
                    b.append("   konta: ").append(String.join(", ", u));
                }
                b.append('\n');
            });
            if (!e.timeline.isEmpty()) {
                b.append("Ostatnie zdarzenia (najnowsze pierwsze):\n");
                for (int i = e.timeline.size() - 1; i >= 0; i--) {
                    AlertNotice.Recent r = e.timeline.get(i);
                    b.append("  ").append(clock(r.at(), zone)).append("  ").append(label(r.type(), r.service()));
                    if (r.user() != null) {
                        b.append("   konto: ").append(r.user());
                    }
                    if (r.port() != null) {
                        b.append("   port źródłowy ").append(r.port());
                    }
                    b.append('\n');
                }
            }
            b.append("Łącznie z tego adresu: ").append(a.authFailures()).append(" nieudanych logowań (w ostatnich 10 min: ")
                    .append(a.failures10m()).append("), połączeń TCP: ").append(a.connections())
                    .append(", porty w ostatniej minucie: ").append(a.distinctPorts());
            if (a.invalidUsers() > 0) {
                b.append(", próby na nieistniejące konta: ").append(a.invalidUsers());
            }
            if (a.probed()) {
                b.append(", sonda usługi: tak");
            }
            b.append('\n');
            if (a.decoyAttempt() || a.breadcrumbRead()) {
                b.append("Sygnały:             ");
                if (a.decoyAttempt()) {
                    b.append("próba na konto-przynętę");
                }
                if (a.breadcrumbRead()) {
                    b.append(a.decoyAttempt() ? ", " : "").append("odczyt pliku-przynęty");
                }
                b.append('\n');
            }
            b.append("Zalecenie:           ").append(ADVICE.getOrDefault(a.threat(), "Sprawdź dashboard.")).append("\n\n");
        }
        if (skipped > 0) {
            b.append("Uwaga: pominięto ").append(skipped).append(" zdarzeń (bufor alarmów pełny).\n\n");
        }
        b.append(RULE).append('\n');
        b.append("Kolejne zdarzenia z tego samego adresu zostaną zebrane w jednym mailu najwcześniej po ")
                .append(cooldown.toMinutes()).append(" min; wyższy poziom zagrożenia wysyła alarm od razu.\n");
        b.append("Dashboard: ssh -L 8443:127.0.0.1:8443 <admin>@<wabik>  ->  https://127.0.0.1:8443/\n");
        return b.toString();
    }

    private static String clock(String iso, ZoneId zone) {
        try {
            return HMS.format(Instant.parse(iso).atZone(zone));
        } catch (RuntimeException e) {
            return String.valueOf(iso);
        }
    }

    // The attacker view carries UTC ISO times; mails show them in the server's zone.
    private static String when(String iso, ZoneId zone) {
        try {
            return FULL.format(Instant.parse(iso).atZone(zone));
        } catch (RuntimeException e) {
            return String.valueOf(iso);
        }
    }

    private static String addresses(int n) {
        if (n == 1) {
            return "adres";
        }
        int tens = n % 100;
        int ones = n % 10;
        return ones >= 2 && ones <= 4 && (tens < 12 || tens > 14) ? "adresy" : "adresów";
    }
}
