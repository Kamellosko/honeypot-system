#!/usr/bin/env python3
"""Zycie wabika, poziom 1: pliki w udziale Finanse zmieniaja sie jak w prawdziwej firmie.

Instalowany przez scripts/setup-lifesim.sh jako /usr/local/sbin/fs-housekeeping (root, 0700). Cron uruchamia
`run` co 15 minut; kazdy przebieg wykonuje akcje zaplanowane na najblizsze 15 minut, czekajac do ich dokladnej
(losowej co do sekundy) godziny, wiec czasy modyfikacji nie ukladaja sie w kwadransach.

  fs-housekeeping run [--window 15] [--dry-run]   wykonaj zaplanowane akcje
  fs-housekeeping plan [--date RRRR-MM-DD]        wypisz plan dnia (nic nie zmienia)
  fs-housekeeping backup [--jitter SEK]           nocna kopia Finanse do /var/backups

Zasady (szczegoly: docs/ZYWY-WABIK.md):
  - generator planu (plan_day) jest czysta funkcja daty: ten sam plan moze kiedys wykonywac druga maszyna;
  - pisze WYLACZNIE w Finanse/{Faktury,Rozliczenia_VAT,Zestawienia,Budzet,do_sprawdzenia}; nigdy w Archiwum
    (okruszek kopia_zapasowa.sh), Wspolny ani Zarzad;
  - zmiany robi jako konto persony (seteuid), wiec wlasciciel plikow i brak dodatkowych zdarzen chown sa jak w zyciu;
  - nie zmysla czasow: kazda operacja dzieje sie naprawde o swojej porze (mtime = ctime = teraz);
  - w logach tylko liczby, nigdy nazwy plikow (nazwa przynety w logu dalaby falszywy alarm).
Wymaga Pythona 3.9 (stdlib). Testy: scripts/tests/lifesim_test.sh.
"""
import argparse
import contextlib
import datetime as dt
import fcntl
import grp
import json
import os
import pwd
import random
import re
import subprocess
import sys
import tarfile
import time

TAG = "fs-housekeeping"
FIN_DIRS = ("Faktury", "Rozliczenia_VAT", "Zestawienia", "Budzet", "do_sprawdzenia")   # jedyne miejsca zapisu
EXCLUDED_USERS = {"administrator", "root"}
GRACE = dt.timedelta(minutes=30)       # starsze zaplanowane akcje (np. po przerwie w pracy maszyny) sa pomijane, bez zrywu
HOLIDAYS = {(1, 1), (1, 6), (5, 1), (5, 3), (8, 15), (11, 1), (11, 11), (12, 24), (12, 25), (12, 26)}   # stale; ruchome (Wielkanoc) pomijamy

# (od_minuty, do_minuty, waga) w ciagu doby; dzien roboczy: szczyt rano, dolek w lunch
WORK_HOURS = [(450, 480, 2), (480, 600, 10), (600, 720, 9), (720, 780, 3), (780, 900, 8), (900, 990, 6), (990, 1050, 2)]
WEEKEND_HOURS = [(540, 780, 1)]
WORK_KINDS = [("invoice", 28), ("cost_update", 10), ("budget_edit", 14), ("lock_edit", 20), ("note", 14), ("rename_version", 3)]
WEEKEND_KINDS = [("invoice", 10), ("budget_edit", 30), ("lock_edit", 30), ("note", 30)]
ROLES = {"invoice": {"a.kowalska": 3, "p.zielinski": 3}, "report": {"m.nowak": 3, "k.wisniewska": 3, "a.kowalska": 1}}

KONTRAHENCI = ["Kontrahent Alfa", "Hurtownia Mazowsze Sp. z o.o.", "Biuro Rachunkowe Delta", "Tech-Serwis Sp. j.", "PPHU Zielonka",
               "Meble Biurowe Nord", "Transport Kowalczyk", "Drukarnia Centrum", "Agencja Reklamowa Pixel", "Energetyka Dolnoslaska S.A.",
               "Telekom Biznes", "Ubezpieczenia Mazur", "Hotel Aurora", "Materialy Budowlane Rex", "Serwis Flotowy AutoPlus"]
POZYCJE = ["Wynagrodzenia", "Uslugi obce", "Materialy biurowe", "Delegacje", "Szkolenia", "Leasing", "Ubezpieczenia", "Media"]
NOTES = ["Do sprawdzenia: faktura {n} od kontrahenta {k}, brak potwierdzenia odbioru.",
         "Rozbieznosc w saldzie rachunku: {kwota} zl, do wyjasnienia z bankiem.",
         "Brak noty ksiegowej do dokumentu {n}, poprosic dzial zakupow.",
         "Do uzgodnienia z kontrahentem {k}: termin platnosci.",
         "Kasa: roznica {kwota} zl w raporcie za wczoraj, sprawdzic pokwitowania."]


class Item(object):
    """Jedna zaplanowana akcja."""
    def __init__(self, at, kind, key, extra=None):
        self.at, self.kind, self.key, self.extra = at, kind, key, extra or {}

    def __repr__(self):
        return "%s %s" % (self.at.strftime("%Y-%m-%d %H:%M:%S"), self.kind)


# ---------------------------------------------------------------- plan dnia (czysta funkcja daty)

def is_holiday(d):
    return (d.month, d.day) in HOLIDAYS


def is_workday(d):
    return d.weekday() < 5 and not is_holiday(d)


def working_days_left(d):
    """Ile dni roboczych w miesiacu zostalo PO dniu d (bez d)."""
    n, x = 0, d + dt.timedelta(days=1)
    while x.month == d.month:
        n += is_workday(x)
        x += dt.timedelta(days=1)
    return n


def pressure(d):
    return is_workday(d) and (working_days_left(d) <= 2 or 18 <= d.day <= 25)


def _sample(rnd, hours):
    a, b, _ = rnd.choices(hours, weights=[h[2] for h in hours])[0]
    return rnd.randrange(a * 60, b * 60)


def plan_day(d):
    """Lista Item na dzien d (posortowana). Zalezy tylko od daty."""
    rnd = random.Random("fsh|plan|" + d.isoformat())
    wd = d.weekday()
    if is_workday(d):
        n = rnd.randint(6, 16)
        n = int(n * (0.8 if wd == 4 else 1.1 if wd == 0 else 1.0) * (1.3 if pressure(d) else 1.0))
        hours, kinds = WORK_HOURS, WORK_KINDS
    elif wd == 5 and not is_holiday(d):
        n = rnd.randint(1, 3) if rnd.random() < 0.15 else 0
        hours, kinds = WEEKEND_HOURS, WEEKEND_KINDS
    else:
        n = 1 if rnd.random() < 0.03 else 0
        hours, kinds = WEEKEND_HOURS, WEEKEND_KINDS
    base = [_sample(rnd, hours) for _ in range(max(0, n - n // 4))]
    secs = list(base)
    for _ in range(n - len(base)):          # serie: kolejna akcja 30 s - 6 min po poprzedniej
        secs.append(min(base[rnd.randrange(len(base))] + rnd.randint(30, 360), 24 * 3600 - 1))
    midnight = dt.datetime.combine(d, dt.time())
    kind_names, kind_w = [k for k, _ in kinds], [w for _, w in kinds]
    items = [(midnight + dt.timedelta(seconds=s), rnd.choices(kind_names, weights=kind_w)[0]) for s in sorted(secs)]
    if is_workday(d) and working_days_left(d) == 1:    # przedostatni dzien roboczy: rozliczenie VAT za miesiac
        items.append((midnight + dt.timedelta(seconds=rnd.randrange(14 * 3600, 16 * 3600 + 1800)), "vat_month"))
    items.sort(key=lambda x: x[0])
    return [Item(at, kind, "%s#%02d" % (d.isoformat(), i)) for i, (at, kind) in enumerate(items)]


# ---------------------------------------------------------------- kontekst, ścieżki, uprawnienia

class Ctx(object):
    def __init__(self, root="/srv/samba", state="/var/lib/fs-housekeeping", backups="/var/backups", group="finanse",
                 users=None, setuid=None, now=None, sleep=None, log=None):
        self.root, self.state, self.backups, self.group, self.users = root, state, backups, group, users
        self.fin = os.path.join(root, "Finanse")
        self.setuid = (os.geteuid() == 0) if setuid is None else setuid
        self.now = now or dt.datetime.now
        self.sleep = sleep or time.sleep
        self.log = log or syslog

    def persona_users(self):
        if self.users is not None:
            return list(self.users)
        try:
            g = grp.getgrnam(self.group)
        except KeyError:
            return []
        names = set(g.gr_mem) | {p.pw_name for p in pwd.getpwall() if p.pw_gid == g.gr_gid}
        return sorted(n for n in names if n not in EXCLUDED_USERS)


def syslog(msg):
    try:
        subprocess.run(["logger", "-t", TAG, msg], check=False, timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass


def fin_path(ctx, *parts):
    """Sciezka wewnatrz Finanse, tylko w dozwolonych katalogach roboczych; inaczej ValueError."""
    rel = os.path.join(*parts)
    full = os.path.normpath(os.path.join(ctx.fin, rel))
    first = os.path.relpath(full, ctx.fin).split(os.sep)[0]
    if os.path.isabs(rel) or first not in FIN_DIRS or "kopia_zapasowa" in full or ".." in rel.split(os.sep):
        raise ValueError("sciezka poza dozwolonym obszarem")
    real_parent = os.path.realpath(os.path.dirname(full))
    if not real_parent.startswith(os.path.realpath(ctx.fin) + os.sep):
        raise ValueError("sciezka wychodzi poza Finanse (dowiazanie)")
    return full


@contextlib.contextmanager
def as_user(ctx, login):
    """Wykonuje blok jako konto persony (seteuid); poza rootem (testy) nic nie robi."""
    if not ctx.setuid or login is None:
        yield
        return
    pw = pwd.getpwnam(login)
    old_groups, old_egid = os.getgroups(), os.getegid()
    try:
        os.setgroups([grp.getgrnam(ctx.group).gr_gid, pw.pw_gid])
        os.setegid(pw.pw_gid)
        os.seteuid(pw.pw_uid)
        yield
    finally:
        os.seteuid(0)
        os.setegid(old_egid)
        os.setgroups(old_groups)


def pick_user(rnd, users, role):
    if not users:
        return None
    return rnd.choices(users, weights=[ROLES.get(role, {}).get(u, 1) for u in users])[0]


def read_text(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def write_text(path, text, mode="w"):
    with open(path, mode, encoding="utf-8") as f:
        f.write(text)


def create_new(path, data):
    """Tworzy nowy plik (O_EXCL, tryb 0660 przez umask); FileExistsError gdy juz jest."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o660)
    with os.fdopen(fd, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf-8"))


def makedirs(path):
    os.makedirs(path, mode=0o2770, exist_ok=True)


# ---------------------------------------------------------------- akcje

def money(rnd):
    return "%d.%02d" % (min(int(rnd.lognormvariate(7.6, 0.9)), 98000) + 50, rnd.randint(0, 99))


def list_dir(path):
    try:
        return sorted(os.listdir(path))
    except FileNotFoundError:
        return []


def act_invoice(ctx, it, rnd, who):
    y = it.at.year
    d = fin_path(ctx, "Faktury", str(y), "x")[:-1]
    makedirs(d)
    nums = [int(m.group(1)) for m in (re.fullmatch(r"FV_%d_(\d+)\.csv" % y, f) for f in list_dir(d)) if m]
    for n in range(max(nums, default=0) + 1, max(nums, default=0) + 6):
        body = "numer;kontrahent;kwota_brutto\nFV/%d/%03d;%s;%s\n" % (y, n, rnd.choice(KONTRAHENCI), money(rnd))
        try:
            create_new(os.path.join(d, "FV_%d_%03d.csv" % (y, n)), body)
            return "ok"
        except FileExistsError:
            continue
    return "skip"


def act_cost_update(ctx, it, rnd, who):
    p = fin_path(ctx, "Zestawienia", "zestawienie_kosztow.csv")
    makedirs(os.path.dirname(p))
    if not os.path.exists(p):
        create_new(p, "dzial;koszt_miesiac\nIT;12400\nAdministracja;8300\nLogistyka;15700\n")
        return "ok"
    out = []
    for i, line in enumerate(read_text(p).splitlines()):
        parts = line.split(";")
        if i > 0 and len(parts) == 2 and parts[1].isdigit():
            parts[1] = str(int(round(int(parts[1]) * (1 + rnd.uniform(-0.04, 0.06)) / 100.0)) * 100)
        out.append(";".join(parts))
    write_text(p, "\n".join(out) + "\n")
    return "ok"


def budget_file(ctx, d):
    """Plik roboczy budzetu na biezacy rok (od wrzesnia na nastepny). Zwraca sciezke wzgledna; tworzy, gdy brak."""
    year = d.year + (1 if d.month >= 9 else 0)
    bdir = fin_path(ctx, "Budzet", "x")[:-1]
    makedirs(bdir)
    best = None
    for f in list_dir(bdir):
        m = re.fullmatch(r"budzet_%d_projekt(?:_v(\d+))?\.csv" % year, f)
        if m and (best is None or int(m.group(1) or 1) > best[0]):
            best = (int(m.group(1) or 1), f)
    if best:
        return os.path.join(bdir, best[1])
    path = os.path.join(bdir, "budzet_%d_projekt.csv" % year)
    rnd = random.Random("fsh|budget|%d" % year)
    rows = ["pozycja;plan;wykonanie"] + ["%s;%d;%d" % (p, rnd.randint(40, 1200) * 1000, rnd.randint(30, 1000) * 1000) for p in POZYCJE[:4]]
    create_new(path, "\n".join(rows) + "\n")
    return path


def edit_budget(ctx, it, rnd):
    p = budget_file(ctx, it.at.date())
    lines = read_text(p).splitlines()
    if len(lines) > 1 and rnd.random() < 0.85:
        i = rnd.randrange(1, len(lines))
        c = lines[i].split(";")
        if len(c) == 3 and c[1].isdigit() and c[2].isdigit():
            k = rnd.choice((1, 2))
            c[k] = str(int(round(int(c[k]) * (1 + rnd.uniform(-0.08, 0.08)) / 1000.0)) * 1000)
            lines[i] = ";".join(c)
    else:
        missing = [x for x in POZYCJE if not any(l.startswith(x + ";") for l in lines)]
        if missing:
            lines.append("%s;%d;%d" % (missing[0], rnd.randint(20, 600) * 1000, rnd.randint(10, 500) * 1000))
    write_text(p, "\n".join(lines) + "\n")
    return p


def act_budget_edit(ctx, it, rnd, who):
    edit_budget(ctx, it, rnd)
    return "ok"


def act_lock_edit(ctx, it, rnd, who, st=None):
    """Plik z blokada `~$nazwa` (znak, ze ktos edytuje) + zmiana pliku; blokada znika po 4-40 minutach."""
    if rnd.random() < 0.7:
        target = budget_file(ctx, it.at.date())
    else:
        target = fin_path(ctx, "Zestawienia", "zestawienie_kosztow.csv")
        if not os.path.exists(target):
            return act_cost_update(ctx, it, rnd, who)
    lock = os.path.join(os.path.dirname(target), "~$" + os.path.basename(target))
    owner = (who or "user").encode("ascii", "ignore")[:15]
    try:
        create_new(lock, bytes([len(owner)]) + owner + b" " * (54 - len(owner)))
    except FileExistsError:
        return "skip"
    if st is not None:      # usuniecie blokady planujemy od razu, zeby blad edycji nie zostawil sieroty
        st["pending"].append({"id": it.key + "#unlock", "at": (it.at + dt.timedelta(minutes=rnd.randint(4, 40))).isoformat(),
                              "kind": "unlock", "rel": os.path.relpath(lock, ctx.fin), "who": who})
    if target.endswith("zestawienie_kosztow.csv"):
        act_cost_update(ctx, it, rnd, who)
    else:
        edit_budget(ctx, it, rnd)
    return "ok"


def act_unlock(ctx, it, rnd, who):
    try:
        os.remove(fin_path(ctx, it.extra["rel"]))
    except FileNotFoundError:
        pass
    return "ok"


def act_note(ctx, it, rnd, who):
    d = fin_path(ctx, "do_sprawdzenia", "x")[:-1]
    makedirs(d)
    old = [f for f in list_dir(d) if os.path.isfile(os.path.join(d, f)) and
           time.time() - os.path.getmtime(os.path.join(d, f)) > 4 * 86400]
    if old and rnd.random() < 0.45:           # sprawa zalatwiona: notatka znika
        os.remove(os.path.join(d, old[0]))
        return "ok"
    text = rnd.choice(NOTES).format(n="FV/%d/%03d" % (it.at.year, rnd.randint(1, 400)), k=rnd.choice(KONTRAHENCI), kwota=money(rnd))
    for i in range(1, 9):
        try:
            create_new(os.path.join(d, "uwaga_%s_%d.txt" % (it.at.strftime("%Y%m%d"), i)), text + "\n")
            return "ok"
        except FileExistsError:
            continue
    return "skip"


def act_rename_version(ctx, it, rnd, who):
    p = budget_file(ctx, it.at.date())
    m = re.fullmatch(r"(.*_projekt)(?:_v(\d+))?\.csv", os.path.basename(p))
    new = "%s_v%d.csv" % (m.group(1), int(m.group(2) or 1) + 1)
    os.rename(p, os.path.join(os.path.dirname(p), new))
    return "ok"


def act_vat_month(ctx, it, rnd, who):
    y, mth = it.at.year, it.at.month
    d = fin_path(ctx, "Rozliczenia_VAT", str(y), "x")[:-1]
    makedirs(d)
    try:
        create_new(os.path.join(d, "VAT_%d_%02d.txt" % (y, mth)), "Rozliczenie VAT %02d/%d - przekazane do biura ksiegowego.\n" % (mth, y))
    except FileExistsError:
        return "skip"
    return "ok"


ACTIONS = {"invoice": ("invoice", act_invoice), "cost_update": ("report", act_cost_update), "budget_edit": ("report", act_budget_edit),
           "lock_edit": ("report", act_lock_edit), "note": ("any", act_note), "rename_version": ("report", act_rename_version),
           "vat_month": ("invoice", act_vat_month), "unlock": ("any", act_unlock)}


def execute(ctx, it, st):
    """Wykonuje jedna akcje jako konto persony. Nie rzuca wyjatkow (cron nie ma slac maili o bledach)."""
    role, fn = ACTIONS[it.kind]
    rnd = random.Random("fsh|run|" + it.key)
    who = it.extra.get("who") or pick_user(rnd, ctx.persona_users(), role)
    if who is None and ctx.setuid:
        return "skip"
    try:
        with as_user(ctx, who):
            if fn is act_lock_edit:
                return fn(ctx, it, rnd, who, st)
            return fn(ctx, it, rnd, who)
    except Exception:       # cron nie ma slac maili; blad widac jako "error" w stanie i w testach
        return "error"


# ---------------------------------------------------------------- przebieg, stan

def load_state(ctx):
    try:
        with open(os.path.join(ctx.state, "state.json")) as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    st.setdefault("done", {})
    st.setdefault("pending", [])
    return st


def save_state(ctx, st):
    tmp = os.path.join(ctx.state, "state.json.tmp")
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.replace(tmp, os.path.join(ctx.state, "state.json"))


def run(ctx, window=15, dry=False):
    """Wykonuje akcje z najblizszego okna. Zwraca liczbe wykonanych (w dry-run: zaplanowanych)."""
    os.makedirs(ctx.state, mode=0o700, exist_ok=True)
    lockf = open(os.path.join(ctx.state, "lock"), "a")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0                               # poprzedni przebieg jeszcze trwa
    try:
        if os.path.exists(os.path.join(ctx.state, "disabled")):
            return 0
        st = load_state(ctx)
        now = ctx.now()
        end = now + dt.timedelta(minutes=window)
        items = plan_day(now.date()) + (plan_day(end.date()) if end.date() != now.date() else [])
        items += [Item(dt.datetime.fromisoformat(p["at"]), p["kind"], p["id"], p) for p in st["pending"]]
        due = []
        for it in sorted(items, key=lambda i: i.at):
            if it.key in st["done"]:
                continue
            if it.kind != "unlock" and it.at < now - GRACE:
                if not dry:
                    st["done"][it.key] = "skipped"
                continue
            if it.at < end:
                due.append(it)
        count = 0
        for it in due:
            if dry:
                print(it)
                count += 1
                continue
            wait = (it.at - ctx.now()).total_seconds()
            if wait > 0:
                ctx.sleep(wait)
            st["done"][it.key] = execute(ctx, it, st)
            st["pending"] = [p for p in st["pending"] if p["id"] not in st["done"]]
            save_state(ctx, st)
            count += 1
        if not dry:
            cutoff = (now.date() - dt.timedelta(days=3)).isoformat()
            st["done"] = {k: v for k, v in st["done"].items() if k.split("#")[0] >= cutoff}
            save_state(ctx, st)
            with open(os.path.join(ctx.state, "last_run"), "w") as f:
                f.write(now.isoformat(timespec="seconds") + "\n")
            if count:
                ctx.log("run: %d zadan" % count)
        return count
    finally:
        lockf.close()


def backup(ctx, jitter=0):
    """Nocna kopia Finanse (poza obserwowanymi udzialami); 7 ostatnich, w logu tylko sumy."""
    if jitter:
        ctx.sleep(random.randint(0, jitter))
    os.makedirs(ctx.backups, mode=0o755, exist_ok=True)
    final = os.path.join(ctx.backups, "finanse-%s.tar.gz" % ctx.now().strftime("%Y%m%d"))
    tmp = final + ".part"
    count = [0]

    def flt(ti):
        count[0] += 1
        return ti
    with tarfile.open(tmp, "w:gz") as tf:
        tf.add(ctx.fin, arcname="Finanse", filter=flt)
    os.chmod(tmp, 0o600)
    os.replace(tmp, final)
    for f in sorted(x for x in os.listdir(ctx.backups) if re.fullmatch(r"finanse-\d{8}\.tar\.gz", x))[:-7]:
        os.remove(os.path.join(ctx.backups, f))
    ctx.log("backup ok: %d pozycji, %d KB" % (count[0], os.path.getsize(final) // 1024))


def ctx_from_env():
    e = os.environ.get
    users = e("FSH_USERS")
    now = (lambda: dt.datetime.fromisoformat(e("FSH_NOW"))) if e("FSH_NOW") else None
    return Ctx(root=e("FSH_ROOT", "/srv/samba"), state=e("FSH_STATE", "/var/lib/fs-housekeeping"), backups=e("FSH_BACKUPS", "/var/backups"),
               group=e("FSH_GROUP", "finanse"), users=[u for u in users.split(",") if u] if users is not None else None,
               setuid=None if e("FSH_SETUID") is None else e("FSH_SETUID") == "1", now=now)


def main(argv=None):
    ap = argparse.ArgumentParser(prog=TAG)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--window", type=int, default=15)
    r.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("plan")
    p.add_argument("--date", default=None)
    b = sub.add_parser("backup")
    b.add_argument("--jitter", type=int, default=0)
    a = ap.parse_args(argv)
    os.umask(0o007)
    ctx = ctx_from_env()
    if a.cmd == "plan":
        d = dt.date.fromisoformat(a.date) if a.date else ctx.now().date()
        for it in plan_day(d):
            print(it)
        return 0
    if a.cmd == "run":
        run(ctx, a.window, a.dry_run)
    else:
        backup(ctx, a.jitter)
    return 0


if __name__ == "__main__":
    sys.exit(main())
