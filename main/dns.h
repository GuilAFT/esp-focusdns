#pragma once

#include "esp_netif_ip_addr.h"

// Answers on port 53 (UDP and TCP). Blocked names get a local answer,
// everything else goes to upstream.
void dns_start(esp_ip4_addr_t upstream);
