"""Testy scripts/lifesim.py na sztucznym zegarze i w katalogu tymczasowym (bez roota, bez Samby)."""
import datetime as dt
import fcntl
import hashlib
import importlib.util
import os
import re
import shutil
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("lifesim", os.path.join(HERE, "..", "lifesim.py"))
ls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ls)

DECOY = "kopia_zapasowa.sh"


class Clock(object):
    def __init__(self, t):
        self.t = t

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += dt.timedelta(seconds=seconds)


def build_tree(root):
    """Odtwarza uklad z samba_structure/setup-honeypot.sh (Finanse z seedem, Archiwum z przynęta, Wspolny, Zarzad)."""
    def mk(rel, text):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
    for y in (2022, 2023, 2024):
        mk("Finanse/Faktury/%d/FV_%d_001.csv" % (y, y), "numer;kontrahent;kwota_brutto\nFV/%d/001;Kontrahent Alfa;4000.00\n" % y)
        mk("Finanse/Rozliczenia_VAT/%d/VAT_%d.txt" % (y, y), "Rozliczenie VAT %d - przekazane do biura ksiegowego.\n" % y)
    mk("Finanse/Zestawienia/zestawienie_kosztow.csv", "dzial;koszt_miesiac\nIT;12400\nAdministracja;8300\nLogistyka;15700\n")
    mk("Finanse/Budzet/budzet_2024_projekt.csv", "pozycja;plan;wykonanie\nWynagrodzenia;1200000;980000\nUslugi obce;340000;275000\n")
    mk("Finanse/Umowy/umowa_serwis_IT.txt", "Umowa serwisowa IT - do uzupelnienia danymi kontrahenta.\n")
    mk("Finanse/do_sprawdzenia/rozbieznosc_kasa.txt", "Do wyjasnienia: rozbieznosc w raporcie kasowym.\n")
    mk("Archiwum/IT/" + DECOY, "#!/bin/sh\nUSER=backup_srv\nPASS=Tajne123\n")
    mk("Archiwum/IT/README.txt", "Skrypty kopii zapasowych.\n")
    mk("Wspolny/ogloszenia.txt", "Przypomnienie: inwentaryzacja.\n")
    os.makedirs(os.path.join(root, "Zarzad"))


def snapshot(root, skip_prefixes=()):
    out = {}
    for base, _dirs, files in os.walk(root):
        for f in files:
            p = os.path.join(base, f)
            rel = os.path.relpath(p, root)
            if any(rel.startswith(s) for s in skip_prefixes):
                continue
            with open(p, "rb") as fh:
                out[rel] = hashlib.sha256(fh.read()).hexdigest()
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hp-lifesim-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = os.path.join(self.tmp, "samba")
        build_tree(self.root)
        old_umask = os.umask(0o007)                     # jak w main(): pliki 0660
        self.addCleanup(os.umask, old_umask)
        self.logs = []
        self.clock = Clock(dt.datetime(2026, 11, 23, 0, 0, 0))      # poniedzialek
        self.ctx = ls.Ctx(root=self.root, state=os.path.join(self.tmp, "state"), backups=os.path.join(self.tmp, "bak"),
                          users=["a.kowalska", "m.nowak", "p.zielinski"], setuid=False,
                          now=self.clock.now, sleep=self.clock.sleep, log=self.logs.append)

    def simulate(self, days, step=15):
        """Cron co `step` minut: kazde wywolanie startuje o pelnym kwadransie, a sztuczny sleep przesuwa zegar."""
        t = self.clock.t
        end = t + dt.timedelta(days=days)
        while t < end:
            self.clock.t = t
            ls.run(self.ctx, step)
            t += dt.timedelta(minutes=step)


class PlanTest(unittest.TestCase):
    def test_plan_is_deterministic(self):
        d = dt.date(2026, 12, 11)
        self.assertEqual([(i.at, i.kind, i.key) for i in ls.plan_day(d)], [(i.at, i.kind, i.key) for i in ls.plan_day(d)])

    def test_hours_and_volume_over_a_year(self):
        d, end = dt.date(2026, 1, 1), dt.date(2027, 1, 1)
        work_counts, sat_with, sat_total, off_with, off_total = [], 0, 0, 0, 0
        while d < end:
            items = ls.plan_day(d)
            self.assertTrue(all(i.at.date() == d for i in items))
            if ls.is_workday(d):
                work_counts.append(len(items))
                for i in items:      # 7:30-17:30 (+6 min na koniec serii)
                    self.assertTrue(450 <= i.at.hour * 60 + i.at.minute <= 1060, (d, i))
            elif d.weekday() == 5 and not ls.is_holiday(d):
                sat_total += 1
                sat_with += bool(items)
            else:
                off_total += 1
                off_with += bool(items)
            d += dt.timedelta(days=1)
        self.assertGreaterEqual(min(work_counts), 3)
        self.assertLessEqual(max(work_counts), 28)
        self.assertTrue(8 <= sum(work_counts) / float(len(work_counts)) <= 16)
        self.assertLessEqual(sat_with / float(sat_total), 0.30)
        self.assertLessEqual(off_with / float(off_total), 0.10)

    def test_no_clustering_on_quarter_hours(self):
        seconds = set()
        d = dt.date(2026, 3, 2)
        for _ in range(60):
            seconds |= {i.at.second for i in ls.plan_day(d)}
            d += dt.timedelta(days=1)
        self.assertGreater(len(seconds), 40)      # sekundy rozrzucone, nie zawsze :00

    def test_vat_once_per_month_on_second_to_last_workday(self):
        for month in range(1, 13):
            d, n = dt.date(2026, month, 1), 0
            while d.month == month:
                n += sum(1 for i in ls.plan_day(d) if i.kind == "vat_month")
                d += dt.timedelta(days=1)
            self.assertEqual(n, 1, month)


class RunTest(Base):
    def test_week_respects_boundaries_and_numbering(self):
        before = snapshot(self.root, skip_prefixes=("Finanse",))
        self.simulate(14)
        # przynęta, Archiwum, Wspolny, Zarzad nietkniete
        self.assertEqual(before, snapshot(self.root, skip_prefixes=("Finanse",)))
        self.assertTrue(os.path.exists(os.path.join(self.root, "Archiwum", "IT", DECOY)))
        # nowe/zmienione pliki tylko w dozwolonych katalogach
        for base, _d, files in os.walk(os.path.join(self.root, "Finanse")):
            for f in files:
                rel = os.path.relpath(os.path.join(base, f), os.path.join(self.root, "Finanse"))
                self.assertIn(rel.split(os.sep)[0], ls.FIN_DIRS + ("Umowy",), rel)
        # faktury 2026: numeracja ciagla bez dziur i duplikatow
        d = os.path.join(self.root, "Finanse", "Faktury", "2026")
        nums = sorted(int(re.fullmatch(r"FV_2026_(\d+)\.csv", f).group(1)) for f in os.listdir(d))
        self.assertTrue(nums, "w dwa tygodnie powinny powstac faktury")
        self.assertEqual(nums, list(range(1, len(nums) + 1)))
        # miesieczne VAT w listopadzie
        self.assertTrue(os.path.exists(os.path.join(self.root, "Finanse", "Rozliczenia_VAT", "2026", "VAT_2026_11.txt")))
        # plik roboczy budzetu na 2027 (od wrzesnia)
        self.assertTrue(any(re.match(r"budzet_2027_projekt", f) for f in os.listdir(os.path.join(self.root, "Finanse", "Budzet"))))
        # zadna akcja nie zakonczyla sie bledem
        st = ls.load_state(self.ctx)
        self.assertNotIn("error", st["done"].values())

    def test_no_leftover_locks_and_modes(self):
        self.simulate(14)
        self.clock.t += dt.timedelta(days=1)
        ls.run(self.ctx, 15)                       # sprzatanie zaleglych blokad
        for base, _d, files in os.walk(os.path.join(self.root, "Finanse")):
            for f in files:
                self.assertFalse(f.startswith("~$"), f)
        d = os.path.join(self.root, "Finanse", "Faktury", "2026")
        mode = os.stat(os.path.join(d, sorted(os.listdir(d))[0])).st_mode & 0o777
        self.assertEqual(mode, 0o660)

    def test_logs_never_contain_file_names(self):
        self.simulate(7)
        text = "\n".join(self.logs)
        self.assertTrue(self.logs)
        for forbidden in ("FV_", ".csv", ".txt", DECOY, "Archiwum", "/srv", "Finanse"):
            self.assertNotIn(forbidden, text)

    def test_second_run_at_same_time_does_not_repeat(self):
        self.clock.t = dt.datetime(2026, 11, 24, 0, 0, 0)
        self.simulate(1)
        snap = snapshot(self.root)
        self.clock.t = dt.datetime(2026, 11, 24, 0, 0, 0)
        self.simulate(1)                           # ten sam dzien jeszcze raz (np. po przywroceniu zegara)
        self.assertEqual(snap, snapshot(self.root))

    def test_downtime_does_not_cause_a_burst(self):
        before = snapshot(self.root)
        self.clock.t = dt.datetime(2026, 11, 24, 20, 0, 0)      # maszyna wlaczona dopiero wieczorem
        n = ls.run(self.ctx, 15)
        self.assertEqual(n, 0)
        st = ls.load_state(self.ctx)
        self.assertIn("skipped", st["done"].values())            # poranne akcje pominiete, nie nadrobione
        self.assertEqual(before, snapshot(self.root))

    def test_disabled_flag_stops_everything(self):
        os.makedirs(self.ctx.state)
        open(os.path.join(self.ctx.state, "disabled"), "w").close()
        before = snapshot(self.root)
        self.simulate(3)
        self.assertEqual(before, snapshot(self.root))

    def test_dry_run_changes_nothing(self):
        before = snapshot(self.root)
        t = dt.datetime(2026, 11, 24, 7, 30, 0)
        for _ in range(60):
            self.clock.t = t
            ls.run(self.ctx, 15, dry=True)
            t += dt.timedelta(minutes=15)
        self.assertEqual(before, snapshot(self.root))
        self.assertFalse(os.path.exists(os.path.join(self.ctx.state, "state.json")))

    def test_second_process_waits_out_when_lock_is_held(self):
        os.makedirs(self.ctx.state)
        holder = open(os.path.join(self.ctx.state, "lock"), "a")
        fcntl.flock(holder, fcntl.LOCK_EX)
        self.addCleanup(holder.close)
        self.clock.t = dt.datetime(2026, 11, 24, 7, 30, 0)
        self.assertEqual(ls.run(self.ctx, 600), 0)

    def test_write_paths_are_confined(self):
        for bad in ("../Archiwum/IT/x", "Archiwum/IT/x", "/etc/passwd", "Faktury/../../Archiwum/IT/" + DECOY,
                    "Budzet/" + DECOY, "Umowy/x.txt", "x"):
            with self.assertRaises(ValueError, msg=bad):
                ls.fin_path(self.ctx, bad)
        ls.fin_path(self.ctx, "Faktury", "2026", "FV_2026_001.csv")        # dozwolone

    def test_symlink_out_of_finanse_is_refused(self):
        os.symlink(os.path.join(self.root, "Archiwum"), os.path.join(self.root, "Finanse", "Faktury", "2026"))
        with self.assertRaises(ValueError):
            ls.fin_path(self.ctx, "Faktury", "2026", "x.csv")


class BackupTest(Base):
    def test_backup_keeps_seven_and_logs_only_totals(self):
        for day in range(10):
            self.clock.t = dt.datetime(2026, 11, 20 + day, 2, 10)
            ls.backup(self.ctx)
        files = sorted(os.listdir(self.ctx.backups))
        self.assertEqual(len(files), 7)
        self.assertEqual(oct(os.stat(os.path.join(self.ctx.backups, files[-1])).st_mode & 0o777), oct(0o600))
        with tarfile.open(os.path.join(self.ctx.backups, files[-1])) as tf:
            names = tf.getnames()
        self.assertTrue(all(n.startswith("Finanse") for n in names))      # tylko Finanse, bez Archiwum i przynęty
        self.assertFalse(any(DECOY in n for n in names))
        for m in self.logs:
            self.assertTrue(re.fullmatch(r"backup ok: \d+ pozycji, \d+ KB", m), m)


if __name__ == "__main__":
    unittest.main()
