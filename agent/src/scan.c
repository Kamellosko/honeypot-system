#define _GNU_SOURCE
#include "scan.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { F_SYN = 1, F_ACK = 2, F_FIN = 4, F_RST = 8, F_PSH = 16, F_URG = 32, F_OTHER = 64 };

/* Porty zebrane od jednego zrodla w jednym oknie; muted: ten skan juz zgloszono. */
struct window {
  int muted, nports;
  time_t first;
  const char *kind;
  unsigned short ports[HP_SCAN_PORTS_MAX];
};

enum report { R_NONE, R_FAST, R_SLOW, R_NBNS, R_PING };

struct entry {
  int used, nbns_sent, ping_sent;
  enum report pending;                /* ostatnio zwrocony wynik 2, czeka na hp_scan_ack */
  time_t last, nbns_at, ping_at;
  char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
  struct window fast, slow;
};

struct hp_scan_tracker {
  int threshold, window;
  struct entry e[HP_SCAN_SOURCES];
};

static int is_space(unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

/* Kopiuje wartosc tokenu "KEY=value" do out; 0 gdy za dluga lub pusta. */
static int copy_value(const unsigned char *v, size_t n, char *out, size_t cap) {
  if (!n || n >= cap) return 0;
  memcpy(out, v, n);
  out[n] = 0;
  return 1;
}

static int valid_ip(const char *s) {
  unsigned char buf[sizeof(struct in6_addr)];
  return inet_pton(AF_INET, s, buf) == 1 || inet_pton(AF_INET6, s, buf) == 1;
}

static const char *kind_of(int mask) {
  if (mask == F_SYN) return "syn";
  if (mask == 0) return "null";
  if (mask == F_FIN) return "fin";
  if (mask == (F_FIN | F_PSH | F_URG)) return "xmas";
  return "other";
}

static int flag_of(const unsigned char *t, size_t n) {
  if (n == 3 && !memcmp(t, "SYN", 3)) return F_SYN;
  if (n == 3 && !memcmp(t, "ACK", 3)) return F_ACK;
  if (n == 3 && !memcmp(t, "FIN", 3)) return F_FIN;
  if (n == 3 && !memcmp(t, "RST", 3)) return F_RST;
  if (n == 3 && !memcmp(t, "PSH", 3)) return F_PSH;
  if (n == 3 && !memcmp(t, "URG", 3)) return F_URG;
  return F_OTHER;
}

static int starts(const unsigned char *t, size_t n, const char *prefix) {
  size_t l = strlen(prefix);
  return n >= l && !memcmp(t, prefix, l);
}

static int group_ip(const char *s) {
  unsigned char b[sizeof(struct in6_addr)];
  if (inet_pton(AF_INET, s, b) == 1) return b[0] >= 224;   /* multicast i 255.255.255.255 */
  return inet_pton(AF_INET6, s, b) == 1 && b[0] == 0xff;
}

/* Spozniona odpowiedz uslugi, o ktora pytal sam honeypot (DNS, DHCP, NTP, NetBIOS, SSDP, WSD, mDNS, LLMNR), na port
   efemeryczny. */
static int late_reply(int sport, int dport) {
  return dport >= 32768 && (sport == 53 || sport == 67 || sport == 123 || sport == 137 || sport == 1900 ||
                            sport == 3702 || sport == 5353 || sport == 5355);
}

static int port_of(const unsigned char *v, size_t n) {
  int port = 0;
  for (size_t k = 0; k < n; k++) {
    if (v[k] < '0' || v[k] > '9') return 0;
    port = port * 10 + (v[k] - '0');
    if (port > 65535) return 0;
  }
  return port;
}

/* Rozbiera linie zapory. Zwraca 1 dla pakietu, ktory sie liczy: TCP albo UDP wyslany wprost do nas, albo linia ze
   znacznikiem HP-NBNS / HP-PING. *netfilter (opcjonalny) = 1, gdy to linia jadra z SRC=, DST= i PROTO= (dowolny
   protokol): taka linia jest konsumowana, nawet gdy sie nie liczy (rozgloszenia Windows, spoznione odpowiedzi). */
static int parse_line(const unsigned char *line, size_t len, struct hp_scan_packet *p, int *netfilter) {
  int have_src = 0, have_dst = 0, have_tcp = 0, have_udp = 0, have_icmp = 0, seen_src = 0, seen_dst = 0, seen_proto = 0;
  int port = 0, sport = 0, after_res = 0, mask = 0, field = 0, group_mac = 0, nbns = 0, ping = 0;
  memset(p, 0, sizeof(*p));
  if (netfilter) *netfilter = 0;
  size_t i = 0;
  while (i < len) {
    while (i < len && is_space(line[i])) i++;
    size_t start = i;
    while (i < len && !is_space(line[i])) i++;
    size_t n = i - start;
    if (!n) break;
    const unsigned char *t = line + start;
    /* pola syslog: miesiac, dzien, czas, host, znacznik programu (musi byc "kernel:") */
    if (field < 5) {
      if (field == 4 && !(n == 7 && !memcmp(t, "kernel:", 7))) return 0;
      field++;
      continue;
    }
    if (field == 5) {   /* znacznik reguly stoi od razu po "kernel:"; moze byc sklejony z "IN=" */
      field++;
      nbns = starts(t, n, "HP-NBNS");
      ping = starts(t, n, "HP-PING");
    }
    if (n > 4 && !memcmp(t, "SRC=", 4)) {
      seen_src = 1;
      have_src = copy_value(t + 4, n - 4, p->src_ip, sizeof(p->src_ip)) && valid_ip(p->src_ip);
    } else if (n > 4 && !memcmp(t, "DST=", 4)) {
      seen_dst = 1;
      have_dst = copy_value(t + 4, n - 4, p->dst_ip, sizeof(p->dst_ip)) && valid_ip(p->dst_ip);
    } else if (n > 6 && !memcmp(t, "PROTO=", 6)) {
      seen_proto = 1;
      if (n == 9 && !memcmp(t, "PROTO=TCP", 9)) have_tcp = 1;
      else if (n == 9 && !memcmp(t, "PROTO=UDP", 9)) have_udp = 1;
      else if (n == 10 && !memcmp(t, "PROTO=ICMP", 10)) have_icmp = 1;
    } else if (n >= 6 && !memcmp(t, "MAC=", 4)) {
      /* pierwszy bajt adresu docelowego, bit grupowy: ramka rozgloszeniowa albo multicast (tez 10.0.0.255) */
      unsigned char c = t[5];
      int low = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : 0;
      group_mac = low & 1;
    } else if (n > 4 && !memcmp(t, "SPT=", 4)) {
      sport = port_of(t + 4, n - 4);
    } else if (n > 4 && !memcmp(t, "DPT=", 4)) {
      port = port_of(t + 4, n - 4);
    } else if (n > 4 && !memcmp(t, "RES=", 4)) after_res = 1;
    else if (after_res && !memchr(t, '=', n)) mask |= flag_of(t, n);
  }
  if (field < 5) return 0;
  if (netfilter) *netfilter = seen_src && seen_dst && seen_proto;
  if (!have_src || !have_dst) return 0;
  int direct = !group_mac && !group_ip(p->dst_ip);
  if (ping) {
    p->kind = "ping";
    return have_icmp && direct;
  }
  if (port < 1) return 0;
  p->dst_port = port;
  if (have_tcp) { p->kind = kind_of(mask); return 1; }
  if (!have_udp || !direct || late_reply(sport, port)) return 0;
  p->kind = nbns ? "nbns" : "udp";
  return 1;
}

int hp_scan_parse(const unsigned char *line, size_t len, struct hp_scan_packet *p) {
  return parse_line(line, len, p, NULL);
}

struct hp_scan_tracker *hp_scan_new(int threshold, int window_seconds) {
  struct hp_scan_tracker *t = calloc(1, sizeof(*t));
  if (!t) return NULL;
  t->threshold = threshold < 1 ? 1 : threshold > HP_SCAN_PORTS_MAX ? HP_SCAN_PORTS_MAX : threshold;
  t->window = window_seconds < 1 ? 1 : window_seconds;
  return t;
}

void hp_scan_free(struct hp_scan_tracker *t) { free(t); }

/* Dolicza port do okna; nowe okno, gdy poprzednie minelo. Zwraca liczbe roznych portow (do progu). */
static int count_port(struct window *w, const struct hp_scan_packet *p, time_t now, int length, int threshold) {
  if (!w->nports || now - w->first > length) {
    memset(w, 0, sizeof(*w));
    w->first = now;
    w->kind = p->kind;
  }
  for (int k = 0; k < w->nports; k++) if (w->ports[k] == p->dst_port) return w->nports;
  if (w->nports < threshold) w->ports[w->nports++] = (unsigned short)p->dst_port;
  return w->nports;
}

static int report(struct entry *e, enum report what, const char *kind, int ports, int window, struct hp_scan_hit *hit) {
  e->pending = what;
  memset(hit, 0, sizeof(*hit));
  snprintf(hit->src_ip, sizeof(hit->src_ip), "%s", e->src);
  snprintf(hit->dst_ip, sizeof(hit->dst_ip), "%s", e->dst);
  hit->ports = ports;
  hit->kind = kind;
  hit->window_seconds = window;
  return 2;
}

int hp_scan_feed(struct hp_scan_tracker *t, const unsigned char *line, size_t len, time_t now,
                 struct hp_scan_hit *hit) {
  struct hp_scan_packet p;
  int netfilter;
  if (!parse_line(line, len, &p, &netfilter)) return netfilter; /* skonsumowane, nie liczone */
  struct entry *e = NULL, *oldest = &t->e[0];
  for (size_t i = 0; i < HP_SCAN_SOURCES; i++) {
    struct entry *c = &t->e[i];
    if (c->used && !strcmp(c->src, p.src_ip)) { e = c; break; }
    if (!c->used) { if (oldest->used) oldest = c; }
    else if (oldest->used && c->last < oldest->last) oldest = c;
  }
  if (!e) {
    e = oldest;
    memset(e, 0, sizeof(*e));
    e->used = 1;
    snprintf(e->src, sizeof(e->src), "%s", p.src_ip);
  }
  snprintf(e->dst, sizeof(e->dst), "%s", p.dst_ip);
  e->last = now;

  if (!strcmp(p.kind, "nbns")) {
    if (e->nbns_sent && now - e->nbns_at < HP_SCAN_SLOW_WINDOW) return 1;
    e->nbns_at = now;
    return report(e, R_NBNS, p.kind, 1, HP_SCAN_SLOW_WINDOW, hit);
  }
  if (!strcmp(p.kind, "ping")) {
    if (e->ping_sent && now - e->ping_at < HP_SCAN_SLOW_WINDOW) return 1;
    e->ping_at = now;
    return report(e, R_PING, p.kind, 1, HP_SCAN_SLOW_WINDOW, hit);
  }

  int fast = count_port(&e->fast, &p, now, t->window, t->threshold);
  /* "other" (ACK, RST...) to zwykle resztki zamknietych polaczen: przez godzine zebraloby sie ich na falszywy alarm. */
  int slow = strcmp(p.kind, "other") ? count_port(&e->slow, &p, now, HP_SCAN_SLOW_WINDOW, HP_SCAN_SLOW_PORTS) : 0;
  if (fast >= t->threshold && !e->fast.muted)
    return report(e, R_FAST, e->fast.kind, fast, t->window, hit);
  /* Dopoki trwa krotkie okno, rozstrzyga szybki prog: jeden skan nie daje dwoch raportow. */
  if (slow >= HP_SCAN_SLOW_PORTS && !e->slow.muted && now - e->slow.first > t->window)
    return report(e, R_SLOW, e->slow.kind, slow, HP_SCAN_SLOW_WINDOW, hit);
  return 1;
}

void hp_scan_ack(struct hp_scan_tracker *t, const char *src_ip) {
  for (size_t i = 0; i < HP_SCAN_SOURCES; i++) {
    struct entry *e = &t->e[i];
    if (!e->used || strcmp(e->src, src_ip)) continue;
    switch (e->pending) {
      case R_FAST: e->fast.muted = 1; e->slow.muted = 1; break;
      case R_SLOW: e->slow.muted = 1; break;
      case R_NBNS: e->nbns_sent = 1; break;
      case R_PING: e->ping_sent = 1; break;
      case R_NONE: break;
    }
    e->pending = R_NONE;
    return;
  }
}
