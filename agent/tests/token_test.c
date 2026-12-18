#define _GNU_SOURCE
#include "port.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Zapisuje plik z trescia i trybem; zwraca sciezke (statyczny bufor). */
static const char *make(const char *dir, const char *name, const char *text, mode_t mode) {
  static char path[512];
  snprintf(path, sizeof(path), "%s/%s", dir, name);
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  assert(fd >= 0);
  assert(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
  assert(fchmod(fd, mode) == 0);
  close(fd);
  return path;
}

int main(void) {
  char dir[] = "/tmp/hp-token-XXXXXX";
  assert(mkdtemp(dir));
  const char *good = "0123456789abcdefghij";
  assert(hp_set_token_file(make(dir, "ok", "0123456789abcdefghij\n", 0600)) == 0);
  assert(hp_set_token_file(make(dir, "group", good, 0640)) == 0);                  /* serwer czyta z grupy sysmon */
  assert(hp_set_token_file(make(dir, "world", good, 0644)) == -1);                 /* czytelny dla wszystkich */
  assert(hp_set_token_file(make(dir, "gw", good, 0660)) == -1);                    /* grupa moze zmienic */
  assert(hp_set_token_file(make(dir, "short", "krotki\n", 0600)) == -1);
  assert(hp_set_token_file(make(dir, "empty", "", 0600)) == -1);
  assert(hp_set_token_file(make(dir, "space", "0123456789 abcdefghij", 0600)) == -1);   /* spacja: wstrzykniecie naglowka */
  assert(hp_set_token_file(make(dir, "crlf", "0123456789abcdefghij\r\nX: y", 0600)) == -1);
  char big[400]; memset(big, 'a', sizeof(big) - 1); big[sizeof(big) - 1] = 0;
  assert(hp_set_token_file(make(dir, "big", big, 0600)) == -1);
  assert(hp_set_token_file(make(dir, "max", big + sizeof(big) - 1 - 256, 0600)) == 0);   /* dokladnie 256 znakow */
  char link[512], target[512];
  snprintf(target, sizeof(target), "%s/ok", dir); snprintf(link, sizeof(link), "%s/link", dir);
  assert(symlink(target, link) == 0);
  assert(hp_set_token_file(link) == -1);                                                  /* symlink odrzucony */
  assert(hp_set_token_file("/nonexistent/token") == -1);
  assert(hp_set_token_file(dir) == -1);                                                   /* katalog */
  return 0;
}
