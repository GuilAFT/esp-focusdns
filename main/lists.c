#include "lists.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_rom_crc.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "schedule.h"

#define LISTS_URL                                                              \
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"
#define MIN_ENTRIES 5000
#define UPDATE_EVERY (7 * 24 * 3600)
#define CHECK_MS (60 * 60 * 1000)
#define RETRY_MS (15 * 60 * 1000)

#define BLOB_MAGIC 0x534e4446 // "FDNS"
#define BLOB_VERSION 1
#define BLOB_DATA 4096 // header gets its own sector, written last

static const char *TAG = "lists";

// Domains are kept as sorted 64-bit FNV-1a hashes in PSRAM. ~230k of them is
// under 2 MB and a lookup is a handful of binary searches.
typedef struct {
  uint64_t *v;
  size_t n, cap;
} set_t;

enum { NSFW, BYPASS, GAMBLING, NUM_DOWNLOADS };

static const char *downloads[NUM_DOWNLOADS] = {
    [NSFW] = "nsfw",
    [BYPASS] = "doh-vpn-proxy-bypass",
    [GAMBLING] = "gambling.medium",
};

typedef struct {
  uint32_t magic;
  uint32_t version;
  int64_t updated;
  uint32_t count[NUM_DOWNLOADS];
  uint32_t crc;
} blob_header_t;

extern const char custom_txt[] asm("_binary_custom_txt_start");
extern const char always_txt[] asm("_binary_always_txt_start");
extern const char except_txt[] asm("_binary_always_except_txt_start");
extern const char allow_txt[] asm("_binary_allow_txt_start");

// Firefox turns DoH off when this canary doesn't resolve, and the iCloud one
// does the same for Private Relay. NXDOMAIN, not 0.0.0.0.
static const char *nxdomain[] = {"use-application-dns.net", "mask.icloud.com"};

static set_t custom, always, except, allow, nx;
static set_t downloaded[NUM_DOWNLOADS];
static time_t updated;

// What lookups see. Rebuilt from the sets above and swapped under the lock.
static struct {
  set_t always, focus;
} active;

static SemaphoreHandle_t lock;

static uint64_t hash(const char *s, size_t len) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint8_t)s[i];
    h *= 0x100000001b3ULL;
  }
  return h;
}

static bool label_char(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

// Same as the regex on the PC version: 2+ labels of [a-z0-9_-] that don't
// start or end with '-'.
static bool valid_domain(const char *s, size_t len) {
  int labels = 0;
  size_t start = 0;

  for (size_t i = 0; i <= len; i++) {
    if (i < len && s[i] != '.') {
      if (!label_char(s[i]) && s[i] != '-')
        return false;
      continue;
    }
    if (i == start || !label_char(s[start]) || !label_char(s[i - 1]))
      return false;
    labels++;
    start = i + 1;
  }

  return labels >= 2;
}

// Drops everything after '#' and every whitespace, lowercases. Returns the new
// length, 0 when what's left isn't a domain.
static size_t normalize(char *line, size_t len) {
  size_t n = 0;

  for (size_t i = 0; i < len && line[i] != '#'; i++) {
    char c = line[i];
    if (c == ' ' || (c >= '\t' && c <= '\r'))
      continue;
    line[n++] = c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
  }

  return valid_domain(line, n) ? n : 0;
}

static void set_free(set_t *s) {
  free(s->v);
  *s = (set_t){0};
}

static bool set_reserve(set_t *s, size_t cap) {
  if (cap <= s->cap)
    return true;
  uint64_t *v = heap_caps_realloc(s->v, cap * sizeof(*v), MALLOC_CAP_SPIRAM);
  if (!v)
    return false;
  s->v = v;
  s->cap = cap;
  return true;
}

static bool set_push(set_t *s, uint64_t h) {
  if (s->n == s->cap && !set_reserve(s, s->cap ? s->cap * 2 : 1024))
    return false;
  s->v[s->n++] = h;
  return true;
}

static int cmp_u64(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return (x > y) - (x < y);
}

// Sorts, drops duplicates and gives back the unused capacity. While a new
// version is being built the old one is still in memory, so it adds up.
static void set_sort(set_t *s) {
  if (!s->n)
    return;

  qsort(s->v, s->n, sizeof(*s->v), cmp_u64);

  size_t n = 1;
  for (size_t i = 1; i < s->n; i++)
    if (s->v[i] != s->v[n - 1])
      s->v[n++] = s->v[i];
  s->n = n;

  uint64_t *v = heap_caps_realloc(s->v, n * sizeof(*v), MALLOC_CAP_SPIRAM);
  if (v) {
    s->v = v;
    s->cap = n;
  }
}

static bool set_has(const set_t *s, uint64_t h) {
  size_t lo = 0, hi = s->n;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (s->v[mid] < h)
      lo = mid + 1;
    else if (s->v[mid] > h)
      hi = mid;
    else
      return true;
  }
  return false;
}

// Splits text into lines across however many chunks it arrives in.
typedef struct {
  set_t *out;
  char line[512];
  size_t len;
  bool too_long;
  bool oom;
} parser_t;

static void parser_line(parser_t *p) {
  size_t n = p->too_long ? 0 : normalize(p->line, p->len);
  if (n && !set_push(p->out, hash(p->line, n)))
    p->oom = true;
  p->len = 0;
  p->too_long = false;
}

static void parser_feed(parser_t *p, const char *buf, size_t len) {
  for (size_t i = 0; i < len; i++) {
    if (buf[i] == '\n')
      parser_line(p);
    else if (p->len < sizeof(p->line))
      p->line[p->len++] = buf[i];
    else
      p->too_long = true;
  }
}

static bool parse(const char *text, set_t *out) {
  parser_t p = {.out = out};
  parser_feed(&p, text, strlen(text));
  parser_line(&p);
  set_sort(out);
  return !p.oom;
}

// out = union of parts minus anything in minus.
static bool merge(set_t *out, const set_t **parts, int nparts,
                  const set_t *minus) {
  size_t total = 0;
  for (int i = 0; i < nparts; i++)
    total += parts[i]->n;

  *out = (set_t){0};
  if (!set_reserve(out, total ? total : 1))
    return false;

  for (int i = 0; i < nparts; i++) {
    memcpy(out->v + out->n, parts[i]->v, parts[i]->n * sizeof(uint64_t));
    out->n += parts[i]->n;
  }
  set_sort(out);

  size_t n = 0;
  for (size_t i = 0; i < out->n; i++)
    if (!set_has(minus, out->v[i]))
      out->v[n++] = out->v[i];
  out->n = n;

  return true;
}

static esp_err_t rebuild(void) {
  const set_t *always_parts[] = {&always, &downloaded[NSFW],
                                 &downloaded[BYPASS]};
  const set_t *focus_parts[] = {&custom, &downloaded[GAMBLING]};
  set_t a, f;

  if (!merge(&a, always_parts, 3, &except))
    return ESP_ERR_NO_MEM;
  if (!merge(&f, focus_parts, 2, &allow)) {
    set_free(&a);
    return ESP_ERR_NO_MEM;
  }

  xSemaphoreTake(lock, portMAX_DELAY);
  set_free(&active.always);
  set_free(&active.focus);
  active.always = a;
  active.focus = f;
  xSemaphoreGive(lock);

  ESP_LOGI(TAG, "%u always blocked, %u during focus hours, %u KB of PSRAM free",
           (unsigned)a.n, (unsigned)f.n,
           (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024));
  return ESP_OK;
}

static const esp_partition_t *partition(void) {
  return esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x40, "lists");
}

static esp_err_t save(void) {
  const esp_partition_t *part = partition();
  if (!part)
    return ESP_ERR_NOT_FOUND;

  blob_header_t hdr = {
      .magic = BLOB_MAGIC, .version = BLOB_VERSION, .updated = updated};
  size_t size = 0;
  for (int i = 0; i < NUM_DOWNLOADS; i++) {
    hdr.count[i] = downloaded[i].n;
    hdr.crc = esp_rom_crc32_le(hdr.crc, (uint8_t *)downloaded[i].v,
                               downloaded[i].n * sizeof(uint64_t));
    size += downloaded[i].n * sizeof(uint64_t);
  }

  size_t erase = (BLOB_DATA + size + 4095) & ~4095;
  if (erase > part->size)
    return ESP_ERR_INVALID_SIZE;

  esp_err_t err = esp_partition_erase_range(part, 0, erase);
  size_t off = BLOB_DATA;
  for (int i = 0; i < NUM_DOWNLOADS && err == ESP_OK; i++) {
    err = esp_partition_write(part, off, downloaded[i].v,
                              downloaded[i].n * sizeof(uint64_t));
    off += downloaded[i].n * sizeof(uint64_t);
  }
  if (err == ESP_OK)
    err = esp_partition_write(part, 0, &hdr, sizeof(hdr));

  return err;
}

static esp_err_t load(void) {
  const esp_partition_t *part = partition();
  if (!part)
    return ESP_ERR_NOT_FOUND;

  blob_header_t hdr;
  esp_err_t err = esp_partition_read(part, 0, &hdr, sizeof(hdr));
  if (err != ESP_OK)
    return err;
  if (hdr.magic != BLOB_MAGIC || hdr.version != BLOB_VERSION)
    return ESP_ERR_NOT_FOUND;

  set_t sets[NUM_DOWNLOADS] = {0};
  size_t off = BLOB_DATA;
  uint32_t crc = 0;

  for (int i = 0; i < NUM_DOWNLOADS; i++) {
    if (hdr.count[i] > part->size / sizeof(uint64_t)) {
      err = ESP_ERR_INVALID_SIZE;
      goto fail;
    }
    size_t size = hdr.count[i] * sizeof(uint64_t);
    if (off + size > part->size || !set_reserve(&sets[i], hdr.count[i] + 1)) {
      err = ESP_ERR_INVALID_SIZE;
      goto fail;
    }
    err = esp_partition_read(part, off, sets[i].v, size);
    if (err != ESP_OK)
      goto fail;
    sets[i].n = hdr.count[i];
    crc = esp_rom_crc32_le(crc, (uint8_t *)sets[i].v, size);
    off += size;
  }

  if (crc != hdr.crc) {
    err = ESP_ERR_INVALID_CRC;
    goto fail;
  }

  for (int i = 0; i < NUM_DOWNLOADS; i++) {
    set_free(&downloaded[i]);
    downloaded[i] = sets[i];
  }
  updated = hdr.updated;
  return ESP_OK;

fail:
  for (int i = 0; i < NUM_DOWNLOADS; i++)
    set_free(&sets[i]);
  return err;
}

static esp_err_t fetch(const char *name, set_t *out) {
  char url[128];
  snprintf(url, sizeof(url), LISTS_URL "%s-onlydomains.txt", name);

  esp_http_client_config_t config = {
      .url = url,
      .crt_bundle_attach = esp_crt_bundle_attach,
      .timeout_ms = 30000,
  };
  esp_http_client_handle_t client = esp_http_client_init(&config);
  if (!client)
    return ESP_ERR_NO_MEM;

  parser_t *p = calloc(1, sizeof(*p));
  char *buf = malloc(4096);
  esp_err_t err = p && buf ? esp_http_client_open(client, 0) : ESP_ERR_NO_MEM;
  if (err != ESP_OK)
    goto done;

  esp_http_client_fetch_headers(client);
  int status = esp_http_client_get_status_code(client);
  if (status != 200) {
    ESP_LOGW(TAG, "%s: http %d", name, status);
    err = ESP_FAIL;
    goto done;
  }

  p->out = out;
  int n;
  while ((n = esp_http_client_read(client, buf, 4096)) > 0)
    parser_feed(p, buf, n);
  parser_line(p);

  if (n < 0 || !esp_http_client_is_complete_data_received(client))
    err = ESP_FAIL;
  else if (p->oom)
    err = ESP_ERR_NO_MEM;

  set_sort(out);
  if (err == ESP_OK && out->n <= MIN_ENTRIES)
    err = ESP_ERR_INVALID_SIZE;

done:
  free(buf);
  free(p);
  esp_http_client_close(client);
  esp_http_client_cleanup(client);
  return err;
}

// One list failing keeps its previous version, same as on the PC. Returns
// false if any of them failed, so it gets retried sooner.
static bool update(void) {
  bool ok = true, changed = false;

  for (int i = 0; i < NUM_DOWNLOADS; i++) {
    set_t s = {0};
    esp_err_t err = fetch(downloads[i], &s);
    if (err != ESP_OK) {
      ESP_LOGW(TAG, "%s: %s, keeping the previous version", downloads[i],
               esp_err_to_name(err));
      set_free(&s);
      ok = false;
      continue;
    }
    ESP_LOGI(TAG, "%s: %u domains", downloads[i], (unsigned)s.n);
    set_free(&downloaded[i]);
    downloaded[i] = s;
    changed = true;
  }

  if (!changed)
    return false;

  if (ok) {
    xSemaphoreTake(lock, portMAX_DELAY);
    updated = time(NULL);
    xSemaphoreGive(lock);
  }

  if (rebuild() != ESP_OK)
    ESP_LOGE(TAG, "out of memory rebuilding the lists");
  esp_err_t err = save();
  if (err != ESP_OK)
    ESP_LOGE(TAG, "couldn't save the lists: %s", esp_err_to_name(err));

  return ok;
}

static void update_task(void *arg) {
  while (1) {
    if (!schedule_clock_ok()) {
      vTaskDelay(pdMS_TO_TICKS(1000));
      continue;
    }

    bool ok = true;
    if (!updated || time(NULL) - updated >= UPDATE_EVERY)
      ok = update();

    vTaskDelay(pdMS_TO_TICKS(ok ? CHECK_MS : RETRY_MS));
  }
}

esp_err_t lists_init(void) {
  lock = xSemaphoreCreateMutex();

  if (!parse(custom_txt, &custom) || !parse(always_txt, &always) ||
      !parse(except_txt, &except) || !parse(allow_txt, &allow))
    return ESP_ERR_NO_MEM;

  for (size_t i = 0; i < sizeof(nxdomain) / sizeof(*nxdomain); i++)
    set_push(&nx, hash(nxdomain[i], strlen(nxdomain[i])));
  set_sort(&nx);

  esp_err_t err = load();
  if (err == ESP_OK)
    ESP_LOGI(TAG, "loaded from flash");
  else
    ESP_LOGW(TAG, "nothing saved (%s), only the built-in lists until the "
                  "first download",
             esp_err_to_name(err));

  return rebuild();
}

void lists_start_updates(void) {
  xTaskCreate(update_task, "lists", 8192, NULL, 3, NULL);
}

lists_match_t lists_check(const char *name, bool focus) {
  lists_match_t match = LISTS_PASS;

  xSemaphoreTake(lock, portMAX_DELAY);

  for (const char *s = name; s;) {
    uint64_t h = hash(s, strlen(s));
    bool null = set_has(&active.always, h) ||
                (focus && set_has(&active.focus, h));
    bool is_nx = set_has(&nx, h);

    if (null || is_nx) {
      match = !null ? LISTS_NXDOMAIN : is_nx ? LISTS_NULL_NX : LISTS_NULL;
      break;
    }

    const char *dot = strchr(s, '.');
    s = dot ? dot + 1 : NULL;
  }

  xSemaphoreGive(lock);
  return match;
}

void lists_stats(lists_stats_t *out) {
  xSemaphoreTake(lock, portMAX_DELAY);
  out->always = active.always.n;
  out->focus = active.focus.n;
  out->updated = updated;
  xSemaphoreGive(lock);
}
