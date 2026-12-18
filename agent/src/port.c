#define _GNU_SOURCE
#include "port.h"
#include "config.h"
#include "snapshot.h"
#include "io.h"
#include <curl/curl.h>
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define REJECTED_MAX 1000   /* parked '.rejected' reports kept for diagnosis */

static size_t discard_response(char *data, size_t size, size_t count, void *context) {
  (void)data; (void)context;
  return size && count > SIZE_MAX / size ? 0 : size * count;
}

static size_t read_report(char *data, size_t size, size_t count, void *context) {
  if (size && count > SIZE_MAX / size) return CURL_READFUNC_ABORT;
  FILE *input = context;
  size_t n = fread(data, 1, size * count, input);
  return ferror(input) ? CURL_READFUNC_ABORT : n;
}

// Set once a refusal was reported as an observation_gap, cleared by the next accepted report. Only the sender thread
// touches it. It keeps a server that refuses everything from producing a gap for every gap.
static int rejection_reported;

// One handle for the life of the process: libcurl keeps the TLS connection open between reports, so a burst of
// reports (a brute-force run) costs one handshake, not one per report. Options that never change are set once;
// URL, body source and size are set per report. A broken connection is simply reopened by the next perform.
static CURL *shared_curl;
static struct curl_slist *shared_headers;

#define TOKEN_MIN 16
#define TOKEN_MAX 256
static char auth_header[sizeof("Authorization: Bearer ") + TOKEN_MAX];   /* pusty = bez sekretu */

int hp_set_token_file(const char *path) {
  char token[TOKEN_MAX + 2];
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return -1;
  struct stat st;
  ssize_t n = -1;
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && !(st.st_mode & 027)) n = read(fd, token, sizeof(token) - 1);
  close(fd);
  if (n < 0) { explicit_bzero(token, sizeof(token)); return -1; }
  while (n > 0 && (token[n - 1] == '\n' || token[n - 1] == '\r')) n--;
  int ok = n >= TOKEN_MIN && n <= TOKEN_MAX;
  for (ssize_t i = 0; ok && i < n; i++) ok = (unsigned char)token[i] > 0x20 && (unsigned char)token[i] < 0x7f;
  if (ok) snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %.*s", (int)n, token);
  explicit_bzero(token, sizeof(token));
  return ok ? 0 : -1;
}

static void drop_shared_handle(void) {
  if (shared_curl) curl_easy_cleanup(shared_curl);
  curl_slist_free_all(shared_headers);
  shared_curl = NULL;
  shared_headers = NULL;
}

static int init_shared_handle(void) {
  shared_curl = curl_easy_init();
  shared_headers = curl_slist_append(NULL, "Content-Type: application/json");
  if (shared_headers && *auth_header) shared_headers = curl_slist_append(shared_headers, auth_header);
  if (!shared_curl || !shared_headers ||
      curl_easy_setopt(shared_curl, CURLOPT_POST, 1L) != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_READFUNCTION, read_report) != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_HTTPHEADER, shared_headers) != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_PROXY, "") != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_CONNECTTIMEOUT, 5L) != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_TIMEOUT, 30L) != CURLE_OK ||
      curl_easy_setopt(shared_curl, CURLOPT_WRITEFUNCTION, discard_response) != CURLE_OK) {
    drop_shared_handle();
    return -1;
  }
  return 0;
}

int hp_send_pending(struct hp_store *store, const char *ip, unsigned short port) {
  int fd = openat(store->pending_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return -1;
  DIR *dir = fdopendir(fd);
  if (!dir) { close(fd); return -1; }
  int delivered = 0;
  int failures = 0;   // consecutive sends the server answered with 5xx/408/429
  for (;;) {
    errno = 0;
    struct dirent *ent = readdir(dir);
    if (!ent) { if (errno) delivered = -1; break; }
    size_t name_len = strlen(ent->d_name);
    if (name_len != 69 || strcmp(ent->d_name + 64, ".json") || strspn(ent->d_name, "0123456789abcdef") != 64) continue;
    int report_fd = hp_private_file(store->pending_fd, ent->d_name, O_RDONLY, 0);
    if (report_fd < 0) continue;   // unreadable entry (bad mode, symlink): skip it, the rest still go out
    struct stat st;
    if (fstat(report_fd, &st) || st.st_size < 0) { close(report_fd); delivered = -1; break; }
    FILE *input = fdopen(report_fd, "r");
    if (!input) { close(report_fd); delivered = -1; break; }
    char input_buffer[BUFSIZ], url[128];
    CURL *curl = NULL;
    int acknowledged = 0;
    int rejected = 0;   // server answered with a final 3xx/4xx: retrying can never succeed
    long status = 0;
    CURLcode result = CURLE_FAILED_INIT;
    int retry_later = 0;   // server answered 5xx/408/429: this report may be fine, try the next one
    int n = snprintf(url, sizeof(url), strchr(ip, ':') ? "https://[%s]:%hu/events" : "https://%s:%hu/events", ip, port);
    if (n < 0 || n >= (int)sizeof(url) || setvbuf(input, input_buffer, _IOFBF, sizeof(input_buffer))) {
      delivered = -1; goto cleanup;
    }
    if (!shared_curl && init_shared_handle()) { delivered = -1; goto cleanup; }
    curl = shared_curl;
    if (curl_easy_setopt(curl, CURLOPT_URL, url) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_READDATA, input) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)st.st_size) != CURLE_OK) {
      delivered = -1; goto cleanup;
    }
    result = curl_easy_perform(curl);
    if (result == CURLE_OK && curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) == CURLE_OK) {
      acknowledged = status >= 200 && status < 300;
      rejected = status >= 300 && status < 500 && status != 408 && status != 429;
      retry_later = status >= 500 || status == 408 || status == 429;
    }
cleanup:
    hp_dev_log("send report_id=%.64s http=%ld curl=%d\n", ent->d_name, status, (int)result);
    if (curl) curl_easy_setopt(curl, CURLOPT_READDATA, NULL);   // the FILE is closed below; keep no dangling pointer
    if (fclose(input)) { acknowledged = 0; delivered = -1; }
    explicit_bzero(input_buffer, sizeof(input_buffer));
    explicit_bzero(url, sizeof(url));
    if (rejected) {
      // Park it under a name the queue filter ignores and go on with the next
      // report; otherwise this one is retried first, forever, and blocks the rest.
      // Past REJECTED_MAX parked files the report is deleted instead: the oldest ones show the cause, and a server
      // that refuses everything must not fill the disk. (Counting them towards PENDING_MAX would stop the agent.)
      char parked[96];
      int full = hp_store_rejected_count(store) >= REJECTED_MAX;
      if (full ? !unlinkat(store->pending_fd, ent->d_name, 0)
               : snprintf(parked, sizeof(parked), "%s.rejected", ent->d_name) < (int)sizeof(parked) &&
                 !renameat(store->pending_fd, ent->d_name, store->pending_fd, parked)) {
        // stderr is closed outside --dev, so tell the operator through the pipeline: the gap shows up on the dashboard.
        if (!rejection_reported) {
          rejection_reported = 1;
          hp_report_simple(store, "monitor", "observation_gap", "", "report_rejected", NULL, 0);
        }
        continue;
      }
    }
    if (acknowledged) {
      rejection_reported = 0;
      if (unlinkat(store->pending_fd, ent->d_name, 0) || hp_sync(store->pending_fd)) delivered = -1;
      else delivered = 1;
    }
    // No HTTP answer (connection or TLS error) stops the round as before; a 5xx/408/429 answer
    // moves on, and only 3 failures in a row end the round. Files are never parked for this.
    if (retry_later && delivered == 0 && ++failures < 3) continue;
    break;
  }
  if (closedir(dir)) return -1;
  return delivered;
}
