#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lwip/sockets.h"
#include "nvs.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_chip_info.h"
#include "esp_flash.h"
#include "esp_http_server.h"
#include "esp_heap_caps.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "rtsp_diag.h"

static camera_config_t camera={.port=554};
static esp_netif_t *sta_netif;
static volatile bool scanning=false, restarting=false;
static bool wifi_online(void){
 wifi_ap_record_t ap;
 esp_netif_ip_info_t ip={0};
 return esp_wifi_sta_get_ap_info(&ap)==ESP_OK&&esp_netif_get_ip_info(sta_netif,&ip)==ESP_OK&&ip.ip.addr!=0;
}
static esp_err_t status(httpd_req_t *r){
 char out[1792];esp_chip_info_t chip;esp_chip_info(&chip);
 uint32_t flash=0;esp_flash_get_size(NULL,&flash);
 wifi_ap_record_t ap={0};esp_wifi_sta_get_ap_info(&ap);
 esp_netif_ip_info_t ip={0};esp_netif_get_ip_info(sta_netif,&ip);
 diag_stats_t s;diag_get(&s);
 snprintf(out,sizeof(out),"{\"version\":\"0.1.4\",\"cores\":%d,\"flash_bytes\":%lu,\"free_heap\":%lu,\"minimum_heap\":%lu,\"largest_heap\":%u,\"ip\":\"" IPSTR "\",\"rssi\":%d,\"state\":\"%s\",\"auth\":\"%s\",\"codec\":\"%s\",\"packets\":%lu,\"bytes\":%lu,\"frames\":%lu,\"gaps\":%lu,\"kbps\":%lu,\"fps_x10\":%lu,\"seconds\":%lu,\"biggest_packet\":%lu,\"attempts\":%lu,\"sessions\":%lu,\"auth_rejects\":%lu,\"longest_session\":%lu,\"retry_seconds\":%lu,\"last_rtsp_code\":%d,\"rtcp_rx\":%lu,\"rtcp_sr\":%lu,\"rtcp_tx\":%lu,\"keepalive\":\"%s\",\"last_error\":\"%s\"}",
 chip.cores,(unsigned long)flash,(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size(),(unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),IP2STR(&ip.ip),ap.rssi,s.state,s.auth,s.codec,(unsigned long)s.packets,(unsigned long)s.bytes,(unsigned long)s.frames,(unsigned long)s.gaps,(unsigned long)s.kbps,(unsigned long)s.fps_x10,(unsigned long)s.seconds,(unsigned long)s.biggest_packet,(unsigned long)s.attempts,(unsigned long)s.sessions,(unsigned long)s.auth_rejects,(unsigned long)s.longest_session,(unsigned long)s.retry_seconds,s.last_rtsp_code,(unsigned long)s.rtcp_rx,(unsigned long)s.rtcp_sr,(unsigned long)s.rtcp_tx,s.keepalive,s.last_error);
 httpd_resp_set_type(r,"application/json");httpd_resp_set_hdr(r,"Cache-Control","no-store");return httpd_resp_sendstr(r,out);
}
static esp_err_t rtsp_status(httpd_req_t *r){
 diag_stats_t s;diag_get(&s);
 char out[1024];
 snprintf(out,sizeof(out),"%s\nAuth: %s\nCodec: %s\nPackets: %lu\nBitrate: %lu kbps\nFPS x10 (estimate): %lu\nFree heap: %lu bytes\nAttempts: %lu\nSessions: %lu\nAuth rejects: %lu\nLongest session: %lu s\nKeepalive: %s\nRTCP received: %lu | SR: %lu | RR sent: %lu\nLast error: %s\nRetry: %lu s\n",s.state,s.auth,s.codec,(unsigned long)s.packets,(unsigned long)s.kbps,(unsigned long)s.fps_x10,(unsigned long)esp_get_free_heap_size(),(unsigned long)s.attempts,(unsigned long)s.sessions,(unsigned long)s.auth_rejects,(unsigned long)s.longest_session,s.keepalive,(unsigned long)s.rtcp_rx,(unsigned long)s.rtcp_sr,(unsigned long)s.rtcp_tx,s.last_error,(unsigned long)s.retry_seconds);
 httpd_resp_set_type(r,"text/plain");httpd_resp_set_hdr(r,"Cache-Control","no-store");return httpd_resp_sendstr(r,out);
}
static void tohex(const unsigned char *s,size_t n,char *out){
 for(size_t i=0;i<n;i++){snprintf(out+2*i,3,"%02x",(unsigned)s[i]);}
 out[2*n]=0;
}
static esp_err_t settings(httpd_req_t *r){
 wifi_config_t sta={0};esp_wifi_get_config(WIFI_IF_STA,&sta);
 char ssid[65],host[257],path[513],user[131],out[1100];
 tohex(sta.sta.ssid,strnlen((char*)sta.sta.ssid,sizeof(sta.sta.ssid)),ssid);
 tohex((unsigned char*)camera.host,strlen(camera.host),host);
 tohex((unsigned char*)camera.path,strlen(camera.path),path);
 tohex((unsigned char*)camera.user,strlen(camera.user),user);
 snprintf(out,sizeof(out),"{\"ssid\":\"%s\",\"host\":\"%s\",\"path\":\"%s\",\"port\":%d,\"user\":\"%s\"}",ssid,host,path,camera.port,user);
 httpd_resp_set_type(r,"application/json");httpd_resp_set_hdr(r,"Cache-Control","no-store");return httpd_resp_sendstr(r,out);
}
static bool via_setup_ap(httpd_req_t *r){
 struct sockaddr_storage addr={0};socklen_t n=sizeof(addr);
 if(getsockname(httpd_req_to_sockfd(r),(struct sockaddr*)&addr,&n)!=0)return false;
 esp_netif_ip_info_t ip={0};esp_netif_t *ap=esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
 if(!ap||esp_netif_get_ip_info(ap,&ip)!=ESP_OK)return false;
 if(addr.ss_family==AF_INET){
  const struct sockaddr_in *v4=(const struct sockaddr_in*)&addr;
  return v4->sin_addr.s_addr==ip.ip.addr;
 }
#if CONFIG_LWIP_IPV6
 if(addr.ss_family==AF_INET6){
  const struct sockaddr_in6 *v6=(const struct sockaddr_in6*)&addr;
  const unsigned char prefix[12]={0,0,0,0,0,0,0,0,0,0,255,255};
  const unsigned char *bytes=(const unsigned char*)&v6->sin6_addr;
  return memcmp(bytes,prefix,12)==0&&memcmp(bytes+12,&ip.ip.addr,4)==0;
 }
#endif
 return false;
}
static esp_err_t configure(httpd_req_t *r){
 if(!via_setup_ap(r))return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"Connect to MQ-Camera-Setup before editing settings");
 char body[1024];if(r->content_len>=sizeof(body)||!r->content_len)return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Invalid length");
 size_t n=0;while(n<r->content_len){int k=httpd_req_recv(r,body+n,r->content_len-n);if(k<=0)return ESP_FAIL;n+=(size_t)k;}body[n]=0;
 char *fields[7];fields[0]=body;
 for(int i=1;i<7;i++){char *p=strchr(fields[i-1],'\n');if(!p)return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Missing fields");*p=0;fields[i]=p+1;}
 for(int i=0;i<7;i++){if(strpbrk(fields[i],"\r\n"))return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Invalid characters");}
 const char *ssid=fields[0],*pw=fields[1],*h=fields[2],*p=fields[3],*u=fields[4],*cu=fields[5],*cp=fields[6];
 char *end=NULL;long po=strtol(p,&end,10);
 if(!*ssid||strlen(ssid)>32||strlen(pw)>63||!*h||strlen(h)>=sizeof(camera.host)||strspn(h,"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-")!=strlen(h)||strlen(u)>=sizeof(camera.path)||u[0]!='/'||strpbrk(u," \t\"\\")||!*p||*end||po<1||po>65535||strlen(cu)>=sizeof(camera.user)||strpbrk(cu,"\"\\")||strlen(cp)>=sizeof(camera.password))return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Invalid Wi-Fi or RTSP fields");
 wifi_config_t sta={0},previous={0};
 esp_wifi_get_config(WIFI_IF_STA,&previous);
 size_t sl=strlen(ssid);
 memcpy(sta.sta.ssid,ssid,sl);
 if(!*pw){
  if(strnlen((char*)previous.sta.ssid,32)==sl&&!memcmp(previous.sta.ssid,ssid,sl))memcpy(sta.sta.password,previous.sta.password,sizeof(sta.sta.password));
  else return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Enter Wi-Fi password or - for open network");
 }else if(strcmp(pw,"-"))memcpy(sta.sta.password,pw,strlen(pw));
 const char *new_cp=cp;
 if(!*cp&&!strcmp(cu,camera.user))new_cp=camera.password;
 else if(!strcmp(cp,"-"))new_cp="";
 nvs_handle_t nv;
 esp_err_t e=nvs_open("camera",NVS_READWRITE,&nv);
 if(e!=ESP_OK)return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"NVS open failed");
 e=nvs_set_str(nv,"host",h);
 if(e==ESP_OK)e=nvs_set_str(nv,"path",u);
 if(e==ESP_OK)e=nvs_set_i32(nv,"port",(int32_t)po);
 if(e==ESP_OK)e=nvs_set_str(nv,"user",cu);
 if(e==ESP_OK)e=nvs_set_str(nv,"pass",new_cp);
 if(e==ESP_OK)e=nvs_commit(nv);
 nvs_close(nv);
 if(e!=ESP_OK)return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Cannot save camera settings");
 restarting=true;esp_wifi_disconnect();
 e=esp_wifi_set_config(WIFI_IF_STA,&sta);
 if(e!=ESP_OK){restarting=false;return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Wi-Fi configuration failed");}
 httpd_resp_sendstr(r,"Saved. Restarting.");vTaskDelay(pdMS_TO_TICKS(650));esp_restart();return ESP_OK;
}
static void diagnostic(void *arg){
 while(1){
  unsigned wait_s=4;
  if(wifi_online()&&camera.host[0])wait_s=diag_run(&camera);
  else diag_wait("Waiting for Wi-Fi and camera configuration");
  vTaskDelay(pdMS_TO_TICKS(wait_s*1000));
 }
}
static esp_err_t scan(httpd_req_t *r){
 wifi_scan_config_t sc={.show_hidden=false};
 scanning=true;
 esp_err_t e=esp_wifi_scan_start(&sc,true);
 scanning=false;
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

static esp_err_t home(httpd_req_t *r){
 httpd_resp_set_type(r,"text/html; charset=utf-8");httpd_resp_set_hdr(r,"Cache-Control","no-store");
 return httpd_resp_sendstr(r,"<!doctype html><html lang=\"vi\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>MQ Camera Gateway</title><style>*{box-sizing:border-box}body{margin:0;background:#edf3f7;color:#173047;font:16px Arial,sans-serif}main{max-width:520px;margin:16px auto;padding:14px}section{background:#fff;padding:20px;border-radius:16px;margin-bottom:12px}h1{font-size:23px;margin:0 0 5px}h2{font-size:17px;margin:0 0 14px}label{display:block;font-size:14px;font-weight:bold}input,select,button{width:100%;margin:6px 0 13px;padding:12px;border:1px solid #b9c8d4;border-radius:9px;background:white;font-size:16px}button{background:#176b87;color:white;border:0;font-weight:bold}button.alt{background:#deedf3;color:#14536a}small{color:#566c79;line-height:1.5}pre{white-space:pre-wrap;word-break:break-word;font-size:14px;line-height:1.55}a{color:#176b87}#state{font-weight:bold;color:#176b87}#message{white-space:pre-wrap;color:#975015}input[type=password]{font-family:Arial} .row{display:flex;gap:8px}.row>div{flex:1;min-width:0}</style><main><section><h1>MQ Camera Gateway</h1><small>v0.1.4 · Diagnostic</small><p id=\"state\">Đang đọc trạng thái...</p><pre id=\"metrics\"></pre><small><a href=\"/status\">JSON trạng thái</a> · <a href=\"/rtsp\">RTSP diagnostic</a></small></section><section><h2>Wi-Fi gia đình (2.4 GHz)</h2><label>Chọn mạng</label><select id=\"nets\" onchange=\"pick()\"><option value=\"\">Chọn hoặc nhập thủ công</option></select><button class=\"alt\" id=\"scanbtn\" onclick=\"scan(0)\">Quét lại Wi-Fi</button><small id=\"scanmsg\"></small><label>Tên mạng (SSID)</label><input id=\"s\" autocomplete=\"off\" placeholder=\"Chọn mạng ở trên hoặc nhập SSID\"><label>Mật khẩu Wi-Fi</label><input id=\"w\" type=\"password\" placeholder=\"Để trống để giữ mật khẩu cũ\"><small>Với mạng mở, nhập dấu -.</small></section><section><h2>Camera RTSP</h2><label>URL RTSP đầy đủ (tùy chọn)</label><input id=\"url\" type=\"password\" autocomplete=\"off\" placeholder=\"rtsp://user:password@IP:554/path\"><button class=\"alt\" onclick=\"parseUrl()\">Tách thông tin URL</button><div class=\"row\"><div><label>Camera IP</label><input id=\"h\" placeholder=\"192.168.x.x\"></div><div><label>Port</label><input id=\"p\" inputmode=\"numeric\" value=\"554\"></div></div><label>RTSP path</label><input id=\"u\" value=\"/h264_stream\"><label>Tài khoản camera</label><input id=\"cu\" placeholder=\"admin\" autocomplete=\"off\"><label>Mật khẩu / mã xác minh camera</label><input id=\"cp\" type=\"password\" autocomplete=\"off\" placeholder=\"Để trống để giữ mật khẩu cũ\"><small>Chỉ lưu trên ESP32. Dùng mã xác minh RTSP của camera, không phải mật khẩu tài khoản EZVIZ. Dấu - để xóa mật khẩu.</small><p id=\"message\"></p><button id=\"savebtn\" onclick=\"save()\">Lưu và khởi động lại</button></section></main><script>function el(k){return document.getElementById(k)}function req(method,path,body,cb){var x=new XMLHttpRequest();x.open(method,path,true);x.timeout=22000;if(method==='POST')x.setRequestHeader('Content-Type','text/plain;charset=UTF-8');x.onload=function(){cb(x.status,x.responseText)};x.onerror=x.ontimeout=function(){cb(0,'Mất kết nối')};x.send(body)}function unhex(h){var s='';for(var i=0;i<h.length;i+=2)s+=String.fromCharCode(parseInt(h.substr(i,2),16));try{return decodeURIComponent(escape(s))}catch(e){return s}}function pick(){var n=el('nets');if(n.value){el('s').value=n.value;if(n.options[n.selectedIndex].getAttribute('data-open')==='1')el('w').value='-';else if(el('w').value==='-')el('w').value=''}}function scan(attempt){el('scanbtn').disabled=true;el('scanmsg').textContent='Đang quét...';req('GET','/scan',null,function(code,body){el('scanbtn').disabled=false;if(code!==200){el('scanmsg').textContent='Chưa quét được. Thử lại.';if(attempt<2)setTimeout(function(){scan(attempt+1)},2500);return}try{var a=JSON.parse(body),n=el('nets'),seen=Object.create(null);n.options.length=1;a.sort(function(a,b){return b.rssi-a.rssi});a.forEach(function(v){var s=unhex(v.hex);if(!s||seen[s])return;seen[s]=1;var o=document.createElement('option');o.value=s;o.textContent=s+' ('+v.rssi+' dBm, '+(v.open?'mở':'bảo mật')+')';o.setAttribute('data-open',v.open?'1':'0');n.appendChild(o);if(s===el('s').value)n.value=s});el('scanmsg').textContent='Tìm thấy '+(n.options.length-1)+' mạng'}catch(e){el('scanmsg').textContent='Lỗi danh sách Wi-Fi'}})}function parseUrl(){var value=el('url').value.trim();if(!value)return true;var m=/^rtsp:\\/\\/(?:([^@\\/]+)@)?([^\\/:]+)(?::(\\d+))?(\\/.*)?$/i.exec(value);if(!m){el('message').textContent='URL RTSP không hợp lệ';return false}try{if(m[1]){var j=m[1].indexOf(':');el('cu').value=decodeURIComponent(j<0?m[1]:m[1].slice(0,j));if(j>=0)el('cp').value=decodeURIComponent(m[1].slice(j+1))}el('h').value=m[2];el('p').value=m[3]||'554';el('u').value=m[4]||'/';el('url').value='';el('message').textContent='Đã tách URL. Nhấn Lưu.';return true}catch(e){el('message').textContent='URL chứa ký tự không hợp lệ';return false}}function load(){req('GET','/settings',null,function(code,body){if(code===200)try{var v=JSON.parse(body);el('s').value=unhex(v.ssid);el('h').value=unhex(v.host);el('p').value=v.port||554;el('u').value=unhex(v.path)||'/h264_stream';el('cu').value=unhex(v.user)||'admin'}catch(e){}var s=el('s').value;if(s){var o=document.createElement('option');o.value=s;o.textContent=s+' (đã lưu)';el('nets').appendChild(o);el('nets').value=s;el('scanmsg').textContent='Nhấn Quét lại Wi-Fi để đổi mạng'}else scan(0)})}function poll(){req('GET','/status',null,function(code,body){if(code===200)try{var d=JSON.parse(body);el('state').textContent=d.state;el('metrics').textContent=['IP LAN: '+d.ip,'Wi-Fi: '+d.rssi+' dBm','Codec: '+(d.codec||'--')+'    Auth: '+d.auth,'FPS (RTP marker): '+(d.fps_x10/10).toFixed(1),'Bitrate: '+d.kbps+' kbps','RTP packets: '+d.packets+'  |  Gaps: '+d.gaps,'Largest RTP packet: '+d.biggest_packet+' B','Payload: '+d.bytes+' B  |  Session: '+d.seconds+' s','Longest session: '+d.longest_session+' s','Attempts: '+d.attempts+' | Sessions: '+d.sessions,'Auth rejects: '+d.auth_rejects,'Keepalive: '+d.keepalive,'RTCP RX: '+d.rtcp_rx+' | SR: '+d.rtcp_sr+' | RR sent: '+d.rtcp_tx,'Last error: '+d.last_error,'Retry delay: '+d.retry_seconds+' s','Free heap: '+Math.round(d.free_heap/1024)+' KiB','Min heap: '+Math.round(d.minimum_heap/1024)+' KiB','Largest free block: '+Math.round(d.largest_heap/1024)+' KiB'].join('\\n')}catch(e){}setTimeout(poll,2000)})}function save(){if(!parseUrl())return;var a=['s','w','h','p','u','cu','cp'].map(function(k){return el(k).value});if(a.some(function(v){return /[\\r\\n]/.test(v)})){el('message').textContent='Không nhập xuống dòng';return}el('savebtn').disabled=true;req('POST','/config',a.join('\\n'),function(code,body){el('message').textContent=code===200?'Đã lưu. Kết nối lại Wi-Fi MQ-Camera-Setup và tải lại trang.':body;el('savebtn').disabled=false})}load();poll();</script></html>");
}

void app_main(void){
 esp_err_t err=nvs_flash_init();
 if(err==ESP_ERR_NVS_NO_FREE_PAGES||err==ESP_ERR_NVS_NEW_VERSION_FOUND){ESP_ERROR_CHECK(nvs_flash_erase());err=nvs_flash_init();}
 ESP_ERROR_CHECK(err);ESP_ERROR_CHECK(esp_netif_init());ESP_ERROR_CHECK(esp_event_loop_create_default());
 esp_netif_create_default_wifi_ap();sta_netif=esp_netif_create_default_wifi_sta();
 wifi_init_config_t init=WIFI_INIT_CONFIG_DEFAULT();ESP_ERROR_CHECK(esp_wifi_init(&init));
 wifi_config_t ap={.ap={.ssid="MQ-Camera-Setup",.password="MQsetup2026",.channel=1,.max_connection=2,.authmode=WIFI_AUTH_WPA2_PSK}};
 ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP,&ap));ESP_ERROR_CHECK(esp_wifi_start());
 esp_wifi_set_ps(WIFI_PS_NONE);
 wifi_config_t saved={0};esp_wifi_get_config(WIFI_IF_STA,&saved);if(saved.sta.ssid[0])esp_wifi_connect();
 nvs_handle_t nv;
 if(nvs_open("camera",NVS_READONLY,&nv)==ESP_OK){
  size_t z=sizeof(camera.host);nvs_get_str(nv,"host",camera.host,&z);
  z=sizeof(camera.path);nvs_get_str(nv,"path",camera.path,&z);
  z=sizeof(camera.user);nvs_get_str(nv,"user",camera.user,&z);
  z=sizeof(camera.password);nvs_get_str(nv,"pass",camera.password,&z);
  int32_t pp=554;nvs_get_i32(nv,"port",&pp);camera.port=pp;
  nvs_close(nv);
 }
 httpd_handle_t server=NULL;httpd_config_t cfg=HTTPD_DEFAULT_CONFIG();cfg.stack_size=8192;cfg.lru_purge_enable=true;
 ESP_ERROR_CHECK(httpd_start(&server,&cfg));
 httpd_uri_t endpoints[]={
  {.uri="/",.method=HTTP_GET,.handler=home},
  {.uri="/status",.method=HTTP_GET,.handler=status},
  {.uri="/settings",.method=HTTP_GET,.handler=settings},
  {.uri="/config",.method=HTTP_POST,.handler=configure},
  {.uri="/rtsp",.method=HTTP_GET,.handler=rtsp_status},
  {.uri="/scan",.method=HTTP_GET,.handler=scan}
 };
 for(size_t i=0;i<sizeof(endpoints)/sizeof(endpoints[0]);i++){ESP_ERROR_CHECK(httpd_register_uri_handler(server,&endpoints[i]));}
 if(xTaskCreate(diagnostic,"rtsp",12288,NULL,4,NULL)!=pdPASS)diag_wait("Cannot allocate diagnostic task");
 while(1){
  if(saved.sta.ssid[0]&&!scanning&&!restarting&&!wifi_online())esp_wifi_connect();
  printf("Free heap: %lu, minimum: %lu\n",(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size());
  vTaskDelay(pdMS_TO_TICKS(10000));
 }
}
