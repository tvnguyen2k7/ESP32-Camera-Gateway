#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "nvs.h"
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
 snprintf(out,sizeof(out),"{\"version\":\"0.1.1-wifi\",\"cores\":%d,\"flash_bytes\":%lu,\"free_heap\":%lu,\"minimum_heap\":%lu}",chip.cores,(unsigned long)flash,(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size());
 httpd_resp_set_type(r,"application/json"); return httpd_resp_sendstr(r,out);
}
static char host[128], path[256];
static int port=554;
static char probe[128]="Not tested";
static void wifi_event(void *a, esp_event_base_t b,int32_t id,void *d){
 if(b==WIFI_EVENT && id==WIFI_EVENT_STA_DISCONNECTED) esp_wifi_connect();
}
static esp_err_t configure(httpd_req_t *r){
 char body[512]; if(r->content_len>=sizeof(body)) return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Too long");
 int n=0;while(n<r->content_len){int k=httpd_req_recv(r,body+n,r->content_len-n);if(k<=0)return ESP_FAIL;n+=k;}body[n]=0;
 char *save=NULL,*ssid=strtok_r(body,"\n",&save),*pw=strtok_r(NULL,"\n",&save),*h=strtok_r(NULL,"\n",&save),*p=strtok_r(NULL,"\n",&save),*u=strtok_r(NULL,"\n",&save);
 if(!ssid||!pw||!h||!p||!u||strlen(ssid)>31||strlen(pw)>63||strlen(h)>=sizeof(host)||strlen(u)>=sizeof(path)||strpbrk(h,"\r ")||strpbrk(u,"\r "))return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Invalid fields");
 int po=atoi(p);if(po<1||po>65535||u[0]!='/')return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Invalid port/path");
 wifi_config_t sta={0};strcpy((char*)sta.sta.ssid,ssid);if(strcmp(pw,"-"))strcpy((char*)sta.sta.password,pw);
 nvs_handle_t nv;if(nvs_open("camera",NVS_READWRITE,&nv)!=ESP_OK)return ESP_FAIL;
 nvs_set_str(nv,"host",h);nvs_set_str(nv,"path",u);nvs_set_i32(nv,"port",po);nvs_commit(nv);nvs_close(nv);
 esp_wifi_disconnect();esp_err_t e=esp_wifi_set_config(WIFI_IF_STA,&sta);if(e!=ESP_OK)return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"WiFi config failed");
 httpd_resp_sendstr(r,"Saved. Restarting.");vTaskDelay(pdMS_TO_TICKS(500));esp_restart();return ESP_OK;
}
static void diagnostic(void *arg){
 while(1){
 esp_netif_ip_info_t ip={0};esp_netif_t *sta=esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
 if(sta&&esp_netif_get_ip_info(sta,&ip)==ESP_OK&&ip.ip.addr&&host[0]){
 struct addrinfo hints={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM},*ai=NULL;char service[8];snprintf(service,sizeof(service),"%d",port);
 if(getaddrinfo(host,service,&hints,&ai)==0){
 int fd=socket(ai->ai_family,ai->ai_socktype,0);
 if(fd>=0){struct timeval tv={.tv_sec=3};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
 if(connect(fd,ai->ai_addr,ai->ai_addrlen)==0){
 char req[512];int len=snprintf(req,sizeof(req),"DESCRIBE rtsp://%s:%d%s RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n",host,port,path);
 if(len>0&&len<sizeof(req)&&send(fd,req,len,0)==len){char reply[2048];int k=recv(fd,reply,sizeof(reply)-1,0);if(k>0){reply[k]=0;char *end=strstr(reply,"\r\n");if(end)*end=0;snprintf(probe,sizeof(probe),"%.110s",reply);}else snprintf(probe,sizeof(probe),"No RTSP response");}
 }else snprintf(probe,sizeof(probe),"TCP connect failed");close(fd);}
 freeaddrinfo(ai);
 }else snprintf(probe,sizeof(probe),"DNS failed");
 }else snprintf(probe,sizeof(probe),"Waiting for WiFi/config");
 vTaskDelay(pdMS_TO_TICKS(10000));
 }
}
static esp_err_t rtsp_status(httpd_req_t *r){httpd_resp_set_type(r,"text/plain");return httpd_resp_sendstr(r,probe);}
static esp_err_t scan(httpd_req_t *r){
 wifi_scan_config_t sc={.show_hidden=false};
 esp_err_t e=esp_wifi_scan_start(&sc,true);
 if(e!=ESP_OK)return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Scan busy; retry");
 uint16_t n=32; wifi_ap_record_t *aps=calloc(n,sizeof(*aps));
 if(!aps){esp_wifi_clear_ap_list();return ESP_FAIL;}
 e=esp_wifi_scan_get_ap_records(&n,aps);
 if(e!=ESP_OK){free(aps);esp_wifi_clear_ap_list();return ESP_FAIL;}
 httpd_resp_set_type(r,"application/json");httpd_resp_set_hdr(r,"Cache-Control","no-store");
 httpd_resp_sendstr_chunk(r,"[");
 for(int i=0;i<n;i++){char line[256],hex[67];size_t len=strnlen((char*)aps[i].ssid,32);
 for(size_t j=0;j<len;j++) {
  snprintf(hex+j*2,3,"%02x",aps[i].ssid[j]);
 }
 hex[len*2]=0;
 snprintf(line,sizeof(line),"%s{\"hex\":\"%s\",\"rssi\":%d,\"open\":%s}",i?",":"",hex,aps[i].rssi,aps[i].authmode==WIFI_AUTH_OPEN?"true":"false");
 httpd_resp_sendstr_chunk(r,line);}
 free(aps);httpd_resp_sendstr_chunk(r,"]");return httpd_resp_sendstr_chunk(r,NULL);
}
static esp_err_t home(httpd_req_t *r) {
 return httpd_resp_sendstr(r,"<!doctype html><html><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><style>body{font:16px Arial;background:#eef3f7;color:#173047;margin:20px}main{max-width:480px;margin:auto;background:white;padding:20px;border-radius:16px}input,select,button{box-sizing:border-box;width:100%;padding:12px;margin:6px 0 14px;border:1px solid #b9c8d4;border-radius:8px;font-size:16px}button{background:#176b87;color:white;border:0}label{font-weight:bold}pre{white-space:pre-wrap}</style><main><h2>MQ Camera Gateway</h2><small>v0.1.1 Wi-Fi Setup</small><p><a href=\"/status\">Hardware status</a> | <a href=\"/rtsp\">RTSP status</a></p><label>Wi-Fi networks (2.4 GHz)</label><select id=\"nets\" onchange=\"pick()\"><option value=\"\">Select network</option></select><button onclick=\"scan()\">Scan / Refresh Wi-Fi</button><label>Network name (SSID)</label><input id=\"s\" placeholder=\"Select above or enter hidden SSID\"><label>Wi-Fi password</label><input id=\"w\" type=\"password\" placeholder=\"Use - for open network\"><label>Camera IP</label><input id=\"h\" placeholder=\"Camera IP\"><label>RTSP port</label><input id=\"p\" value=\"554\"><label>RTSP path</label><input id=\"u\" value=\"/h264_stream\"><button onclick=\"save()\">Save and restart</button><pre id=\"o\"></pre></main><script>function el(k){return document.getElementById(k)}function pick(){var n=el('nets');if(n.value)el('s').value=n.value}function scan(){el('o').textContent='Scanning...';var x=new XMLHttpRequest();x.open('GET','/scan');x.timeout=20000;x.onload=function(){if(x.status!==200){el('o').textContent='Scan failed. Retry.';return}try{var a=JSON.parse(x.responseText),n=el('nets'),seen={};n.options.length=1;a.sort(function(a,b){return b.rssi-a.rssi});a.forEach(function(v){var s='';for(var i=0;i<v.hex.length;i+=2)s+=String.fromCharCode(parseInt(v.hex.substr(i,2),16));try{s=decodeURIComponent(escape(s))}catch(e){}if(!s||Object.prototype.hasOwnProperty.call(seen,s))return;seen[s]=1;var o=document.createElement('option');o.value=s;o.textContent=s+' ('+v.rssi+' dBm, '+(v.open?'Open':'Secured')+')';n.appendChild(o)});el('o').textContent='Found '+(n.options.length-1)+' networks'}catch(e){el('o').textContent='Scan response error'}};x.onerror=x.ontimeout=function(){el('o').textContent='Scan failed. Retry.'};x.send()}function save(){var a=['s','w','h','p','u'].map(function(k){return el(k).value});var x=new XMLHttpRequest();x.open('POST','/config');x.onload=function(){el('o').textContent=x.responseText};x.send(a.join(String.fromCharCode(10)))}scan()</script></html>");
}
void app_main(void) {
 esp_err_t err=nvs_flash_init();
 if(err==ESP_ERR_NVS_NO_FREE_PAGES || err==ESP_ERR_NVS_NEW_VERSION_FOUND){ESP_ERROR_CHECK(nvs_flash_erase());err=nvs_flash_init();}
 ESP_ERROR_CHECK(err); ESP_ERROR_CHECK(esp_netif_init()); ESP_ERROR_CHECK(esp_event_loop_create_default());
 esp_netif_create_default_wifi_ap(); esp_netif_create_default_wifi_sta();
 wifi_init_config_t init=WIFI_INIT_CONFIG_DEFAULT(); ESP_ERROR_CHECK(esp_wifi_init(&init));
 wifi_config_t ap={.ap={.ssid="MQ-Camera-Setup",.password="MQsetup2026",.channel=1,.max_connection=2,.authmode=WIFI_AUTH_WPA2_PSK}};
 ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA)); ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP,&ap)); ESP_ERROR_CHECK(esp_wifi_start()); ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT,WIFI_EVENT_STA_DISCONNECTED,wifi_event,NULL)); wifi_config_t saved={0};esp_wifi_get_config(WIFI_IF_STA,&saved);if(saved.sta.ssid[0])esp_wifi_connect(); nvs_handle_t nv;if(nvs_open("camera",NVS_READONLY,&nv)==ESP_OK){size_t z=sizeof(host);nvs_get_str(nv,"host",host,&z);z=sizeof(path);nvs_get_str(nv,"path",path,&z);int32_t pp=554;nvs_get_i32(nv,"port",&pp);port=pp;nvs_close(nv);}
 httpd_handle_t server=NULL; httpd_config_t cfg=HTTPD_DEFAULT_CONFIG();
 ESP_ERROR_CHECK(httpd_start(&server,&cfg));
 httpd_uri_t a={.uri="/",.method=HTTP_GET,.handler=home}, b={.uri="/status",.method=HTTP_GET,.handler=status};
 ESP_ERROR_CHECK(httpd_register_uri_handler(server,&a)); ESP_ERROR_CHECK(httpd_register_uri_handler(server,&b));
 httpd_uri_t conf={.uri="/config",.method=HTTP_POST,.handler=configure}, rt={.uri="/rtsp",.method=HTTP_GET,.handler=rtsp_status}; ESP_ERROR_CHECK(httpd_register_uri_handler(server,&conf)); ESP_ERROR_CHECK(httpd_register_uri_handler(server,&rt)); httpd_uri_t sr={.uri="/scan",.method=HTTP_GET,.handler=scan}; ESP_ERROR_CHECK(httpd_register_uri_handler(server,&sr)); xTaskCreate(diagnostic,"rtsp",6144,NULL,4,NULL);
 while(1){printf("Free heap: %lu, minimum: %lu\n",(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size());vTaskDelay(pdMS_TO_TICKS(5000));}
}
