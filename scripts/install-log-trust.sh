#!/usr/bin/env bash
# Linie, ktore agent traktuje jako dowod (sshd, hp-pam, smbd_audit, kernel), moze wpisac do dziennika kazdy lokalny
# uzytkownik: `logger -p authpriv.info -t 'sshd[1]' 'Accepted password for backup_srv from <niewinny IP> ...'`.
# Atakujacy zalogowany na backup_srv moglby tak wskazac dowolny adres jako "przejecie konta".
#
# Regula rsyslog sprawdza pola, ktore journald bierze z jadra (atakujacy ich nie poda) i linie, ktore nie pasuja,
# PRZENOSI do /var/log/hp-untrusted.log (z dopisanym uid/exe/transport), zamiast je kasowac. Pomylka w regule nie
# oznacza wiec slepoty: linia jest na dysku. Po instalacji uruchom scripts/check-log-trust.sh.
#   sshd, sshd-session, hp-pam: _UID == 0 (monitor sshd i pam_exec dzialaja jako root)
#   smbd_audit: _EXE == /usr/sbin/smbd (smbd pisze z euid uzytkownika Samby, wiec uid nic nie mowi)
#   kernel: _TRANSPORT == kernel (prawdziwe linie zapory; `logger -t kernel` ma transport syslog)
# Brak pola (np. wejscie imuxsock zamiast imjournal) = linia niezaufana; check-log-trust.sh to wykaze.
#
# Idempotentne. Cofniecie: sudo scripts/install-log-trust.sh --remove
# Zmienne (opcjonalne):
#   HP_SMBD_EXE         sciezka binarki smbd (domyslnie /usr/sbin/smbd)
#   HP_TRUST_RENDER=1   tylko wypisz konfiguracje i wyjdz, nic nie instaluj
set -euo pipefail

CONF=/etc/rsyslog.d/00-hp-trust.conf      # 00-: przed 40-samba-audit.conf i przed regulami z rsyslog.conf
ROTATE=/etc/logrotate.d/hp-untrusted
OUT=/var/log/hp-untrusted.log
SMBD="${HP_SMBD_EXE:-/usr/sbin/smbd}"
case "$SMBD" in /*) ;; *) echo "HP_SMBD_EXE musi byc sciezka bezwzgledna" >&2; exit 1 ;; esac
case "$SMBD" in *'"'*|*'\'*) echo "Zla sciezka HP_SMBD_EXE" >&2; exit 1 ;; esac

RULES="# Generowane przez scripts/install-log-trust.sh. Linie udajace zaufany program trafiaja do $OUT.
template(name=\"hp_untrusted\" type=\"string\"
         string=\"%TIMESTAMP% %HOSTNAME% %syslogtag%%msg:::sp-if-no-1st-sp%%msg:::drop-last-lf% [hp-untrusted uid=%\$!_UID% exe=%\$!_EXE% transport=%\$!_TRANSPORT%]\\n\")
if ((\$programname == \"sshd\" or \$programname == \"sshd-session\" or \$programname == \"hp-pam\") and \$!_UID != \"0\")
   or (\$programname == \"smbd_audit\" and \$!_EXE != \"$SMBD\")
   or (\$programname == \"kernel\" and \$!_TRANSPORT != \"kernel\") then {
  action(type=\"omfile\" file=\"$OUT\" template=\"hp_untrusted\" fileCreateMode=\"0600\")
  stop
}"

if [ "${HP_TRUST_RENDER:-}" = 1 ]; then
  printf '%s\n' "$RULES"
  exit 0
fi

[ "$(id -u)" -eq 0 ] || { echo "Uruchom jako root:  sudo $0" >&2; exit 1; }

if [ "${1:-}" = "--remove" ]; then
  rm -f "$CONF" "$ROTATE"
  systemctl restart rsyslog
  echo "Regula zaufania logow usunieta ($OUT zostaje)."
  exit 0
fi

command -v rsyslogd >/dev/null || { echo "Brak rsyslogd." >&2; exit 1; }
grep -rqs 'imjournal' /etc/rsyslog.conf /etc/rsyslog.d/ \
  || echo "UWAGA: rsyslog nie laduje imjournal; bez pol _UID/_EXE wszystkie linie sshd trafia do $OUT." >&2

printf '%s\n' "$RULES" > "$CONF"
chmod 644 "$CONF"
if ! rsyslogd -N1 >/dev/null 2>&1; then
  rsyslogd -N1 >&2 || true
  rm -f "$CONF"
  echo "Konfiguracja rsyslog odrzucona, nic nie zmieniono." >&2
  exit 1
fi
# shortcut: logrotate sprawdza rozmiar raz na dobe, wiec zalew w ciagu dnia moze przekroczyc 10M; to samo umie juz
# zwykly `logger` do /var/log/messages, wiec nie jest to nowe ryzyko.
cat > "$ROTATE" <<EOF
$OUT {
    size 10M
    rotate 4
    compress
    missingok
    notifempty
    postrotate
        /usr/bin/systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true
    endscript
}
EOF
chmod 644 "$ROTATE"
systemctl restart rsyslog
echo "Regula zaufania logow zainstalowana ($CONF). Teraz: sudo scripts/check-log-trust.sh"
