#define _GNU_SOURCE
#include "scan.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Linie SYNTETYCZNE (zakladany format firewalld; do potwierdzenia na Almie). */
static void fw(char *out, size_t n, const char *ip, int port, const char *flags) {
  snprintf(out, n,
           "Nov 20 12:00:00 honey kernel: filter_IN_public_REJECT: IN=eth0 OUT= SRC=%s DST=10.0.0.2 LEN=44 "
           "PROTO=TCP SPT=51000 DPT=%d WINDOW=1024 RES=0x00 %s URGP=0", ip, port, flags);
}

static int feed(struct hp_scan_tracker *t, const char *line, time_t now, struct hp_scan_hit *h) {
  return hp_scan_feed(t, (const unsigned char *)line, strlen(line), now, h);
}

static int parse(const char *line, struct hp_scan_packet *p) {
  return hp_scan_parse((const unsigned char *)line, strlen(line), p);
}

static void parse_syn(void) {
  char l[512]; struct hp_scan_packet p;
  fw(l, sizeof(l), "192.0.2.50", 81, "SYN");
  assert(parse(l, &p) == 1);
  assert(!strcmp(p.src_ip, "192.0.2.50") && !strcmp(p.dst_ip, "10.0.0.2") && p.dst_port == 81);
  assert(!strcmp(p.kind, "syn"));
  fw(l, sizeof(l), "192.0.2.50", 81, "");          assert(parse(l, &p) && !strcmp(p.kind, "null"));
  fw(l, sizeof(l), "192.0.2.50", 81, "FIN PSH URG"); assert(parse(l, &p) && !strcmp(p.kind, "xmas"));
  fw(l, sizeof(l), "192.0.2.50", 81, "URG FIN PSH"); assert(parse(l, &p) && !strcmp(p.kind, "xmas"));
  fw(l, sizeof(l), "192.0.2.50", 81, "FIN");       assert(parse(l, &p) && !strcmp(p.kind, "fin"));
  fw(l, sizeof(l), "192.0.2.50", 81, "SYN ACK");   assert(parse(l, &p) && !strcmp(p.kind, "other"));
  fw(l, sizeof(l), "2001:db8::1", 81, "SYN");      assert(parse(l, &p) && !strcmp(p.src_ip, "2001:db8::1"));
}

static void parse_rejects(void) {
  char l[512]; struct hp_scan_packet p;
  assert(!parse("Nov 20 12:00:00 honey sshd[1]: Failed password for invalid user SRC=1.2.3.4 DPT=80 PROTO=TCP IN=x "
                "from 203.0.113.9 port 1 ssh2", &p));
  fw(l, sizeof(l), "192.0.2.50", 81, "SYN");
  char udp[512]; memcpy(udp, l, sizeof(l)); char *x = strstr(udp, "PROTO=TCP"); memcpy(x, "PROTO=UDP", 9);
  assert(parse(udp, &p) == 1 && !strcmp(p.kind, "udp") && p.dst_port == 81);   /* UDP wprost do nas sie liczy */
  fw(l, sizeof(l), "192.0.2.50", 0, "SYN");     assert(!parse(l, &p));
  fw(l, sizeof(l), "192.0.2.50", 70000, "SYN"); assert(!parse(l, &p));
  fw(l, sizeof(l), "not-an-ip", 81, "SYN");     assert(!parse(l, &p));
  assert(!parse("", &p));
  assert(!parse("kernel: SRC=1.2.3.4 DST=1.2.3.5 PROTO=TCP DPT=1", &p));
}

static void threshold(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); assert(t);
  struct hp_scan_hit h; char l[512];
  for (int i = 0; i < 9; i++) { fw(l, sizeof(l), "192.0.2.50", 100 + i, "SYN"); assert(feed(t, l, 1000, &h) == 1); }
  for (int i = 0; i < 3; i++) { fw(l, sizeof(l), "192.0.2.50", 100, "SYN"); assert(feed(t, l, 1000, &h) == 1); }
  fw(l, sizeof(l), "192.0.2.50", 200, "SYN");
  assert(feed(t, l, 1001, &h) == 2);
  assert(h.ports == 10 && !strcmp(h.kind, "syn") && h.window_seconds == 10);
  assert(!strcmp(h.src_ip, "192.0.2.50") && !strcmp(h.dst_ip, "10.0.0.2"));
  hp_scan_free(t);
}

static void ack_and_window(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h; char l[512];
  for (int i = 0; i < 10; i++) { fw(l, sizeof(l), "192.0.2.50", 100 + i, "SYN"); feed(t, l, 1000, &h); }
  fw(l, sizeof(l), "192.0.2.50", 300, "SYN");
  assert(feed(t, l, 1000, &h) == 2);               /* bez ack: ponowienie zwraca znow 2 */
  hp_scan_ack(t, "192.0.2.50");
  for (int i = 0; i < 5; i++) { fw(l, sizeof(l), "192.0.2.50", 400 + i, "SYN"); assert(feed(t, l, 1005, &h) == 1); }
  for (int i = 0; i < 10; i++) {                   /* po oknie: znow mozna */
    fw(l, sizeof(l), "192.0.2.50", 500 + i, "SYN");
    int r = feed(t, l, 1011, &h);
    assert(r == (i == 9 ? 2 : 1));
  }
  hp_scan_free(t);
}

static void two_sources(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h; char l[512];
  for (int i = 0; i < 6; i++) {
    fw(l, sizeof(l), "192.0.2.1", 100 + i, "SYN"); assert(feed(t, l, 1000, &h) == 1);
    fw(l, sizeof(l), "192.0.2.2", 100 + i, "SYN"); assert(feed(t, l, 1000, &h) == 1);
  }
  hp_scan_free(t);
}

static void flood_bounded(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h; char l[512], ip[32];
  for (int i = 0; i < 100000; i++) {
    snprintf(ip, sizeof(ip), "10.%d.%d.%d", (i >> 16) & 255, (i >> 8) & 255, i & 255);
    fw(l, sizeof(l), ip, 80, "SYN");
    assert(feed(t, l, 1000 + i / 1000, &h) == 1);
  }
  int r = 0;
  for (int i = 0; i < 10; i++) { fw(l, sizeof(l), "198.51.100.9", 100 + i, "SYN"); r = feed(t, l, 1200, &h); }
  assert(r == 2);
  hp_scan_free(t);
}

static void not_firewall(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h;
  assert(feed(t, "Nov 20 12:00:00 honey sshd[1]: Failed password for bob from 1.2.3.4 port 5 ssh2", 1, &h) == 0);
  hp_scan_free(t);
}

static void consume_non_tcp(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h; char l[512];
  struct hp_scan_packet p;
  /* rozgloszenia UDP i ICMP bez znacznika sa konsumowane (nie wolno ich raportowac osobno), ale nie licza sie do skanu */
  for (int i = 0; i < 20; i++) {
    snprintf(l, sizeof(l), "Nov 20 12:00:00 honey kernel: filter_IN_public_REJECT: IN=eth0 OUT= SRC=192.0.2.9 "
             "DST=255.255.255.255 LEN=229 PROTO=UDP SPT=138 DPT=%d LEN=209", 100 + i);
    assert(!parse(l, &p));
    assert(feed(t, l, 1000, &h) == 1);
  }
  const char *icmp = "Nov 20 12:00:00 honey kernel: filter_IN_public_REJECT: IN=eth0 OUT= SRC=192.0.2.9 DST=10.0.0.2 "
                     "LEN=84 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1";
  assert(feed(t, icmp, 1000, &h) == 1);
  /* podrobiona linia (znacznik sshd[1]:) nie jest konsumowana */
  const char *forged = "Nov 20 12:00:00 honey sshd[1]: Failed password for invalid user SRC=1.2.3.4 DST=1.2.3.5 "
                       "PROTO=UDP from 203.0.113.9 port 1 ssh2";
  assert(feed(t, forged, 1000, &h) == 0);
  hp_scan_free(t);
}

static void udp(char *out, size_t n, const char *mac, const char *dst, int spt, int dpt) {
  snprintf(out, n, "Nov 20 12:00:00 honey kernel: filter_IN_public_REJECT: IN=eth0 OUT= MAC=%s SRC=192.0.2.60 DST=%s "
           "LEN=60 PROTO=UDP SPT=%d DPT=%d LEN=40", mac, dst, spt, dpt);
}
#define OWN_MAC "08:00:27:00:00:01:08:00:27:00:00:02:08:00"

static void udp_scan(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h; char l[512]; int r = 0;
  for (int i = 0; i < 10; i++) { udp(l, sizeof(l), OWN_MAC, "10.0.0.2", 40000, 100 + i); r = feed(t, l, 1000, &h); }
  assert(r == 2 && !strcmp(h.kind, "udp") && h.ports == 10 && h.window_seconds == 10);
  hp_scan_free(t);
}

/* Zwykly Windows: multicast, broadcast (takze podsieci, widoczny tylko po MAC) i spoznione odpowiedzi nie sa skanem. */
static void udp_noise(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h; char l[512];
  for (int i = 0; i < 30; i++) {
    time_t now = 1000 + i * 20;
    udp(l, sizeof(l), "01:00:5e:00:00:fc:08:00:27:00:00:02:08:00", "224.0.0.252", 50000, 5355 + i); assert(feed(t, l, now, &h) == 1);
    udp(l, sizeof(l), "ff:ff:ff:ff:ff:ff:08:00:27:00:00:02:08:00", "10.0.0.255", 138, 138 + i);     assert(feed(t, l, now, &h) == 1);
    udp(l, sizeof(l), OWN_MAC, "10.0.0.2", 53, 40000 + i);  assert(feed(t, l, now, &h) == 1);
    udp(l, sizeof(l), OWN_MAC, "10.0.0.2", 123, 41000 + i); assert(feed(t, l, now, &h) == 1);
    udp(l, sizeof(l), OWN_MAC, "10.0.0.2", 137, 42000 + i); assert(feed(t, l, now, &h) == 1);  /* odpowiedz na nmblookup */
  }
  /* sam port zrodlowy 53 nie ukrywa skanu zwyklych portow */
  int r = 0;
  for (int i = 0; i < 10; i++) { udp(l, sizeof(l), OWN_MAC, "10.0.0.2", 53, 100 + i); r = feed(t, l, 2000, &h); }
  assert(r == 2);
  hp_scan_free(t);
}

static void slow_scan(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h; char l[512];
  for (int i = 0; i < 5; i++) {                    /* nmap -T0: port co 5 min */
    fw(l, sizeof(l), "192.0.2.50", 100 + i, "SYN");
    assert(feed(t, l, 1000 + i * 300, &h) == (i == 4 ? 2 : 1));
  }
  assert(h.ports == 5 && h.window_seconds == 3600 && !strcmp(h.kind, "syn"));
  fw(l, sizeof(l), "192.0.2.50", 200, "SYN"); assert(feed(t, l, 2300, &h) == 2);  /* bez ack: ponowienie */
  hp_scan_ack(t, "192.0.2.50");
  for (int i = 0; i < 5; i++) { fw(l, sizeof(l), "192.0.2.50", 300 + i, "SYN"); assert(feed(t, l, 2400 + i * 300, &h) == 1); }
  /* rozlozone na ponad godzine: za rzadko */
  for (int i = 0; i < 8; i++) { fw(l, sizeof(l), "192.0.2.51", 300 + i, "SYN"); assert(feed(t, l, 1000 + i * 1000, &h) == 1); }
  hp_scan_free(t);
}

/* Szybki skan zgloszony raz nie wraca jako powolny; pakiety po zamknietym polaczeniu (ACK, RST) nie sa powolnym skanem. */
static void slow_not_doubled(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h; char l[512]; int hits = 0;
  for (int i = 0; i < 10; i++) {
    fw(l, sizeof(l), "192.0.2.50", 100 + i, "SYN");
    if (feed(t, l, 1000 + i / 2, &h) == 2) { hits++; assert(h.window_seconds == 10); hp_scan_ack(t, "192.0.2.50"); }
  }
  assert(hits == 1);
  for (int i = 0; i < 5; i++) { fw(l, sizeof(l), "192.0.2.50", 200 + i, "SYN"); assert(feed(t, l, 1100 + i * 20, &h) == 1); }
  const char *late[] = { "ACK", "ACK FIN", "RST", "ACK RST" };
  for (int i = 0; i < 20; i++) { fw(l, sizeof(l), "192.0.2.70", 40000 + i, late[i % 4]); assert(feed(t, l, 1000 + i * 60, &h) == 1); }
  hp_scan_free(t);
}

static void marked(void) {
  struct hp_scan_tracker *t = hp_scan_new(10, 10); struct hp_scan_hit h;
  const char *nbns = "Nov 20 12:00:00 honey kernel: HP-NBNS IN=eth0 OUT= MAC=" OWN_MAC " SRC=192.0.2.60 DST=10.0.0.2 "
                     "LEN=78 PROTO=UDP SPT=137 DPT=137 LEN=58";
  const char *glued = "Nov 20 12:00:00 honey kernel: HP-NBNSIN=eth0 OUT= SRC=192.0.2.62 DST=10.0.0.2 PROTO=UDP SPT=1 DPT=137";
  const char *bcast = "Nov 20 12:00:00 honey kernel: HP-NBNS IN=eth0 OUT= MAC=ff:ff:ff:ff:ff:ff:08:00:27:00:00:02:08:00 "
                      "SRC=192.0.2.61 DST=10.0.0.255 LEN=78 PROTO=UDP SPT=137 DPT=137 LEN=58";
  const char *ping = "Nov 20 12:00:00 honey kernel: HP-PING IN=eth0 OUT= MAC=" OWN_MAC " SRC=192.0.2.60 DST=10.0.0.2 "
                     "LEN=28 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1";
  assert(feed(t, bcast, 1000, &h) == 1);
  assert(feed(t, nbns, 1000, &h) == 2 && !strcmp(h.kind, "nbns") && !strcmp(h.src_ip, "192.0.2.60"));
  assert(feed(t, nbns, 1000, &h) == 2);            /* nieudany raport: ponowienie */
  hp_scan_ack(t, "192.0.2.60");
  assert(feed(t, nbns, 1001, &h) == 1);
  assert(feed(t, ping, 1001, &h) == 2 && !strcmp(h.kind, "ping"));
  hp_scan_ack(t, "192.0.2.60");
  assert(feed(t, ping, 4000, &h) == 1);
  assert(feed(t, nbns, 4601, &h) == 2);            /* po godzinie znow */
  assert(feed(t, glued, 1000, &h) == 2 && !strcmp(h.kind, "nbns"));
  hp_scan_free(t);
}

int main(void) {
  udp_scan(); udp_noise(); slow_scan(); slow_not_doubled(); marked();
  consume_non_tcp();
  parse_syn(); parse_rejects(); threshold(); ack_and_window(); two_sources(); flood_bounded(); not_firewall();
  puts("PASS scan");
  return 0;
}
