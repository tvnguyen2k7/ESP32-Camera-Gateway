#include <stdio.h>
#include <string.h>
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_http_server.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static esp_err_t status(httpd_req_t *r) {
 char out[512]; esp_chip_info_t chip; esp_chip_info(&chip);
 uint32_t flash=0; esp_flash_get_size(NULL,&flash);
 snprintf(out,sizeof(out),"{\"version\":\"0.1.0-bootstrap\",\"cores\":%d,\"flash_bytes\":%lu,\"free_heap\":%lu,\"minimum_heap\":%lu}",chip.cores,(unsigned long)flash,(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size());
 httpd_resp_set_type(r,"application/json"); return httpd_resp_sendstr(r,out);
}
static esp_err_t home(httpd_req_t *r) {
 return httpd_resp_sendstr(r,"<html><meta name=viewport content='width=device-width'><h1>MQ Camera Gateway</h1><p>Hardware diagnostic bootstrap</p><a href='/status'>Hardware status</a></html>");
}
void app_main(void) {
 esp_err_t err=nvs_flash_init();
 if(err==ESP_ERR_NVS_NO_FREE_PAGES || err==ESP_ERR_NVS_NEW_VERSION_FOUND){ESP_ERROR_CHECK(nvs_flash_erase());err=nvs_flash_init();}
 ESP_ERROR_CHECK(err); ESP_ERROR_CHECK(esp_netif_init()); ESP_ERROR_CHECK(esp_event_loop_create_default());
 esp_netif_create_default_wifi_ap();
 wifi_init_config_t init=WIFI_INIT_CONFIG_DEFAULT(); ESP_ERROR_CHECK(esp_wifi_init(&init));
 wifi_config_t ap={.ap={.ssid="MQ-Camera-Setup",.password="MQsetup2026",.channel=1,.max_connection=2,.authmode=WIFI_AUTH_WPA2_PSK}};
 ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP)); ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP,&ap)); ESP_ERROR_CHECK(esp_wifi_start());
 httpd_handle_t server=NULL; httpd_config_t cfg=HTTPD_DEFAULT_CONFIG();
 ESP_ERROR_CHECK(httpd_start(&server,&cfg));
 httpd_uri_t a={.uri="/",.method=HTTP_GET,.handler=home}, b={.uri="/status",.method=HTTP_GET,.handler=status};
 ESP_ERROR_CHECK(httpd_register_uri_handler(server,&a)); ESP_ERROR_CHECK(httpd_register_uri_handler(server,&b));
 while(1){printf("Free heap: %lu, minimum: %lu\n",(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size());vTaskDelay(pdMS_TO_TICKS(5000));}
}
