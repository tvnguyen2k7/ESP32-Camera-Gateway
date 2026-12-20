idf_component_register(SRCS "main.c" "rtsp_diag.c" INCLUDE_DIRS "." REQUIRES esp_wifi esp_event esp_netif nvs_flash esp_http_server mbedtls esp_timer esp_hw_support spi_flash lwip)
