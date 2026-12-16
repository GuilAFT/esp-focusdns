idf_component_register(SRCS "main.c" "wifi.c" "schedule.c" "lists.c" "dns.c"
                            "status.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES esp_wifi esp_netif esp_event nvs_flash
                                     esp_http_client esp_http_server
                                     esp_partition mbedtls lwip
                       EMBED_TXTFILES "../lists/custom.txt"
                                      "../lists/always.txt"
                                      "../lists/always-except.txt"
                                      "../lists/allow.txt")
