#include "schedule.h"

#include <stdlib.h>
#include <time.h>

#include "esp_log.h"
#include "esp_netif_sntp.h"

// Distractions are allowed from FREE_FROM to FREE_UNTIL, wrapping past
// midnight.
#define FREE_FROM 18
#define FREE_UNTIL 2
#define TZ_ITALY "CET-1CEST,M3.5.0,M10.5.0/3"

static const char *TAG = "schedule";

static volatile bool synced;

static void on_sync(struct timeval *tv) {
  if (!synced)
    ESP_LOGI(TAG, "clock synced");
  synced = true;
}

void schedule_init(void) {
  setenv("TZ", TZ_ITALY, 1);
  tzset();

  esp_sntp_config_t config = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
  config.sync_cb = on_sync;
  ESP_ERROR_CHECK(esp_netif_sntp_init(&config));
}

bool schedule_clock_ok(void) { return synced; }

bool schedule_focus(void) {
  if (!synced)
    return true;

  time_t now = time(NULL);
  struct tm tm;
  localtime_r(&now, &tm);
  int h = tm.tm_hour;

  if (FREE_FROM < FREE_UNTIL)
    return h < FREE_FROM || h >= FREE_UNTIL;
  return h < FREE_FROM && h >= FREE_UNTIL;
}
