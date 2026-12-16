#include "dns.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lists.h"
#include "nvs_flash.h"
#include "schedule.h"
#include "status.h"
#include "wifi.h"

static const char *TAG = "focusdns";

void app_main(void) {
  esp_err_t err = nvs_flash_init();
  if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
      err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    ESP_ERROR_CHECK(nvs_flash_erase());
    err = nvs_flash_init();
  }
  ESP_ERROR_CHECK(err);

  ESP_ERROR_CHECK(lists_init());

  esp_ip4_addr_t upstream;
  ESP_ERROR_CHECK(wifi_connect(&upstream));

  schedule_init();
  dns_start(upstream);
  status_start();
  lists_start_updates();

  bool focus = !schedule_focus();
  while (1) {
    if (schedule_focus() != focus) {
      focus = !focus;
      if (focus)
        ESP_LOGI(TAG, "focus: distractions blocked until 18:00");
      else
        ESP_LOGI(TAG, "free: distractions allowed until 02:00");
    }
    vTaskDelay(pdMS_TO_TICKS(10000));
  }
}
