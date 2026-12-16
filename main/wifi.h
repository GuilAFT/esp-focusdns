#pragma once

#include "esp_err.h"
#include "esp_netif_ip_addr.h"

// Connects to the network from menuconfig and blocks until there's an IP.
// upstream is where allowed queries should go.
esp_err_t wifi_connect(esp_ip4_addr_t *upstream);
