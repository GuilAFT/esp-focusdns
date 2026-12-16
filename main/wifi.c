#include "wifi.h"

#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

#define GOT_IP BIT0

static const char *TAG = "wifi";

static EventGroupHandle_t events;

static void on_event(void *arg, esp_event_base_t base, int32_t id,
                     void *data) {
  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
    esp_wifi_connect();
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
    ESP_LOGW(TAG, "disconnected, retrying");
    xEventGroupClearBits(events, GOT_IP);
    esp_wifi_connect();
  } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
    ip_event_got_ip_t *e = data;
    ESP_LOGI(TAG, "got ip " IPSTR, IP2STR(&e->ip_info.ip));
    xEventGroupSetBits(events, GOT_IP);
  }
}

static esp_err_t use_static_ip(esp_netif_t *netif) {
  esp_netif_ip_info_t info = {0};
  if (esp_netif_str_to_ip4(CONFIG_FOCUSDNS_STATIC_IP, &info.ip) != ESP_OK ||
      esp_netif_str_to_ip4(CONFIG_FOCUSDNS_NETMASK, &info.netmask) != ESP_OK ||
      esp_netif_str_to_ip4(CONFIG_FOCUSDNS_GATEWAY, &info.gw) != ESP_OK) {
    ESP_LOGE(TAG, "bad static ip config");
    return ESP_ERR_INVALID_ARG;
  }

  esp_netif_dhcpc_stop(netif);
  return esp_netif_set_ip_info(netif, &info);
}

esp_err_t wifi_connect(esp_ip4_addr_t *upstream) {
  events = xEventGroupCreate();

  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  esp_netif_t *netif = esp_netif_create_default_wifi_sta();

  if (strlen(CONFIG_FOCUSDNS_STATIC_IP)) {
    esp_err_t err = use_static_ip(netif);
    if (err != ESP_OK)
      return err;
  }

  wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&init));

  ESP_ERROR_CHECK(esp_event_handler_instance_register(
      WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL, NULL));
  ESP_ERROR_CHECK(esp_event_handler_instance_register(
      IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL, NULL));

  wifi_config_t config = {0};
  strlcpy((char *)config.sta.ssid, CONFIG_FOCUSDNS_WIFI_SSID,
          sizeof(config.sta.ssid));
  strlcpy((char *)config.sta.password, CONFIG_FOCUSDNS_WIFI_PASSWORD,
          sizeof(config.sta.password));

  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &config));
  ESP_ERROR_CHECK(esp_wifi_start());

  // Modem sleep holds incoming packets until the next beacon, which adds
  // up to ~100 ms to every lookup on the network.
  esp_wifi_set_ps(WIFI_PS_NONE);

  xEventGroupWaitBits(events, GOT_IP, pdFALSE, pdTRUE, portMAX_DELAY);

  esp_netif_ip_info_t info;
  esp_netif_get_ip_info(netif, &info);
  *upstream = info.gw;

  if (strlen(CONFIG_FOCUSDNS_UPSTREAM) &&
      esp_netif_str_to_ip4(CONFIG_FOCUSDNS_UPSTREAM, upstream) != ESP_OK) {
    ESP_LOGE(TAG, "bad upstream: %s", CONFIG_FOCUSDNS_UPSTREAM);
    return ESP_ERR_INVALID_ARG;
  }

  // Our own lookups (NTP, list downloads) go straight upstream too. With DHCP
  // the router would eventually hand out our own address here.
  esp_netif_dns_info_t dns = {.ip.type = ESP_IPADDR_TYPE_V4};
  dns.ip.u_addr.ip4 = *upstream;
  esp_netif_set_dns_info(netif, ESP_NETIF_DNS_MAIN, &dns);

  ESP_LOGI(TAG, "upstream " IPSTR, IP2STR(upstream));
  return ESP_OK;
}
