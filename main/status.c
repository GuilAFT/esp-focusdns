#include "status.h"

#include <stdio.h>
#include <time.h>

#include "esp_http_server.h"
#include "esp_log.h"
#include "lists.h"
#include "schedule.h"

static const char *TAG = "status";

static esp_err_t get_status(httpd_req_t *req) {
  lists_stats_t st;
  lists_stats(&st);

  char updated[32] = "never";
  if (st.updated) {
    struct tm tm;
    localtime_r(&st.updated, &tm);
    strftime(updated, sizeof(updated), "%d/%m/%Y %H:%M", &tm);
  }

  char buf[512];
  int n = snprintf(
      buf, sizeof(buf),
      "%s\n"
      "Porn and bypass tools: always blocked (%u domains)\n"
      "Distractions during focus hours: %u domains\n"
      "Lists updated: %s\n",
      !schedule_clock_ok() ? "FOCUS: waiting for the clock, everything blocked"
      : schedule_focus()   ? "FOCUS: everything blocked until 18:00 in Italy"
                           : "FREE: distractions allowed until 02:00 in Italy",
      (unsigned)st.always, (unsigned)st.focus, updated);

  httpd_resp_set_type(req, "text/plain; charset=utf-8");
  return httpd_resp_send(req, buf, n);
}

void status_start(void) {
  httpd_config_t config = HTTPD_DEFAULT_CONFIG();
  config.max_open_sockets = 3; // leave the sockets to DNS
  httpd_handle_t server;
  if (httpd_start(&server, &config) != ESP_OK) {
    ESP_LOGE(TAG, "couldn't start the status page");
    return;
  }

  httpd_uri_t uri = {.uri = "/", .method = HTTP_GET, .handler = get_status};
  httpd_register_uri_handler(server, &uri);
}
