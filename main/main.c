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
#include "sdkconfig.h"

static camera_config_t camera={.port=554};
static esp_netif_t *sta_netif;
#define CONFIG_MAGIC 0x4d514347U
typedef struct {
 uint32_t magic, version;
 char ssid[33], wifi_pass[65];
 camera_config_t cam;
} gateway_config_t;
static gateway_config_t config={.magic=CONFIG_MAGIC,.version=1,.cam={.port=554}};
static bool nvs_ready=false, config_saved=false;
static const char *storage_state="Not loaded";
static bool valid_config(const gateway_config_t *v){
 return v->magic==CONFIG_MAGIC&&v->version==1&&
 memchr(v->ssid,0,sizeof(v->ssid))&&memchr(v->wifi_pass,0,sizeof(v->wifi_pass))&&
 memchr(v->cam.host,0,sizeof(v->cam.host))&&memchr(v->cam.path,0,sizeof(v->cam.path))&&
 memchr(v->cam.user,0,sizeof(v->cam.user))&&memchr(v->cam.password,0,sizeof(v->cam.password))&&
 v->ssid[0]&&v->cam.host[0]&&v->cam.path[0]=='/'&&v->cam.port>0&&v->cam.port<=65535;
}
static esp_err_t save_config(const gateway_config_t *v){
 if(!nvs_ready||!valid_config(v))return ESP_ERR_INVALID_STATE;
 nvs_handle_t nv;
 esp_err_t e=nvs_open("gateway",NVS_READWRITE,&nv);
 if(e!=ESP_OK)return e;
 e=nvs_set_blob(nv,"cfg_v1",v,sizeof(*v));
 if(e==ESP_OK)e=nvs_commit(nv);
 if(e==ESP_OK){
  gateway_config_t verify={0};size_t sz=sizeof(verify);
  e=nvs_get_blob(nv,"cfg_v1",&verify,&sz);
  if(e==ESP_OK&&(sz!=sizeof(verify)||memcmp(v,&verify,sizeof(verify))))e=ESP_FAIL;
 }
 nvs_close(nv);
 return e;
}
static void load_config(void){
 if(!nvs_ready){storage_state="NVS unavailable; not erased";return;}
 nvs_handle_t nv;
 esp_err_t e=nvs_open("gateway",NVS_READONLY,&nv);
 if(e==ESP_OK){
  gateway_config_t loaded={0};size_t sz=sizeof(loaded);
  e=nvs_get_blob(nv,"cfg_v1",&loaded,&sz);nvs_close(nv);
  if(e==ESP_OK&&sz==sizeof(loaded)&&valid_config(&loaded)){
   config=loaded;config_saved=true;storage_state="Saved configuration loaded";return;
  }
 }
 bool missing=e==ESP_ERR_NVS_NOT_FOUND;
 /* Read the existing v0.1.x driver and camera settings before switching to RAM storage. */
 wifi_config_t previous={0};
 if(esp_wifi_get_config(WIFI_IF_STA,&previous)==ESP_OK){
  memcpy(config.ssid,previous.sta.ssid,sizeof(previous.sta.ssid));
  memcpy(config.wifi_pass,previous.sta.password,sizeof(previous.sta.password));
 }
 if(nvs_open("camera",NVS_READONLY,&nv)==ESP_OK){
  size_t n=sizeof(config.cam.host);nvs_get_str(nv,"host",config.cam.host,&n);
  n=sizeof(config.cam.path);nvs_get_str(nv,"path",config.cam.path,&n);
  n=sizeof(config.cam.user);nvs_get_str(nv,"user",config.cam.user,&n);
  n=sizeof(config.cam.password);nvs_get_str(nv,"pass",config.cam.password,&n);
  int32_t p=554;nvs_get_i32(nv,"port",&p);config.cam.port=p;
  nvs_close(nv);
 }
 if(missing&&valid_config(&config)){
  esp_err_t saved=save_config(&config);
  config_saved=saved==ESP_OK;
  storage_state=config_saved?"Previous settings migrated":"Migration failed; legacy settings retained";
 }else if(!missing)storage_state="Saved record unreadable; legacy fallback";
 else storage_state="No complete saved configuration";
}
static volatile bool scanning=false, restarting=false;
static bool wifi_online(void){
 wifi_ap_record_t ap;
 esp_netif_ip_info_t ip={0};
 return esp_wifi_sta_get_ap_info(&ap)==ESP_OK&&esp_netif_get_ip_info(sta_netif,&ip)==ESP_OK&&ip.ip.addr!=0;
}
static esp_err_t status(httpd_req_t *r){
 char out[3584];esp_chip_info_t chip;esp_chip_info(&chip);
 uint32_t flash=0;esp_flash_get_size(NULL,&flash);
 wifi_ap_record_t ap={0};esp_wifi_sta_get_ap_info(&ap);
 wifi_ps_type_t ps=WIFI_PS_MIN_MODEM;bool ps_off=esp_wifi_get_ps(&ps)==ESP_OK&&ps==WIFI_PS_NONE;
 esp_netif_ip_info_t ip={0};esp_netif_get_ip_info(sta_netif,&ip);
 diag_stats_t s;diag_get(&s);
 snprintf(out,sizeof(out),"{\"version\":\"0.1.10\",\"cores\":%d,\"flash_bytes\":%lu,\"free_heap\":%lu,\"minimum_heap\":%lu,\"largest_heap\":%u,\"ip\":\"" IPSTR "\",\"rssi\":%d,\"state\":\"%s\",\"auth\":\"%s\",\"codec\":\"%s\",\"packets\":%lu,\"bytes\":%lu,\"frames\":%lu,\"gaps\":%lu,\"kbps\":%lu,\"fps_x10\":%lu,\"seconds\":%lu,\"biggest_packet\":%lu,\"attempts\":%lu,\"sessions\":%lu,\"auth_rejects\":%lu,\"longest_session\":%lu,\"retry_seconds\":%lu,\"last_rtsp_code\":%d,\"rtcp_rx\":%lu,\"rtcp_sr\":%lu,\"rtcp_tx\":%lu,\"keepalive\":\"%s\",\"last_error\":\"%s\",\"server_requests\":%lu,\"control_errors\":%lu,\"source_changes\":%lu,\"seq_resets\":%lu,\"largest_gap\":%lu,\"duplicates\":%lu,\"out_of_order\":%lu,\"source_ssrc\":%lu,\"other_channel\":%lu,\"bad_rtp\":%lu,\"truncated_rtp\":%lu,\"rtp_channel\":%lu,\"rtcp_channel\":%lu,\"payload_type\":%lu,\"idr_frames\":%lu,\"sps\":%lu,\"pps\":%lu,\"sdp_parameter_sets\":%lu,\"bad_nal\":%lu,\"other_nal\":%lu,\"idr_interval_ms\":%lu,\"max_idr_interval_ms\":%lu,\"max_au_bytes\":%lu,\"last_au_bytes\":%lu,\"max_gop_bytes\":%lu,\"last_server_method\":\"%s\",\"framing_errors\":%lu,\"resync_ok\":%lu,\"resync_failed\":%lu,\"resync_bytes\":%lu,\"last_resync_skip\":%lu,\"last_bad_byte\":%lu,\"last_rtp_seq\":%lu,\"last_rtp_size\":%lu,\"transport\":\"%s\",\"fallback_reason\":\"%s\",\"udp_attempts\":%lu,\"udp_sessions\":%lu,\"tcp_attempts\":%lu,\"tcp_sessions\":%lu,\"udp_fallbacks\":%lu,\"udp_rtp\":%lu,\"udp_rtcp\":%lu,\"udp_foreign\":%lu,\"udp_errors\":%lu,\"udp_rr_errors\":%lu,\"udp_local_rtp\":%lu,\"udp_local_rtcp\":%lu,\"udp_server_rtp\":%lu,\"udp_server_rtcp\":%lu,\"gap_events\":%lu,\"max_rtp_idle_ms\":%lu,\"contiguous_aus\":%lu,\"damaged_aus\":%lu,\"incomplete_aus\":%lu,\"udp_max_batch\":%lu,\"udp_full_batches\":%lu,\"udp_max_poll_ms\":%lu,\"wifi_ps_disabled\":%s,\"udp_mailbox\":%u,\"video_width\":%lu,\"video_height\":%lu,\"h264_profile\":%lu,\"h264_constraints\":%lu,\"h264_level\":%lu,\"sps_parsed\":%lu,\"gap_permille\":%lu,\"avg_kbps\":%lu,\"avg_fps_x10\":%lu,\"peak_kbps\":%lu,\"contiguous_idrs\":%lu,\"damaged_idrs\":%lu,\"contiguous_gops\":%lu,\"max_contiguous_idr_bytes\":%lu,\"max_contiguous_gop_bytes\":%lu,\"wifi_channel\":%u,\"wifi_rx_buffers\":%u,\"udp_batch_limit\":48,\"storage\":\"%s\",\"config_saved\":%s}",
 chip.cores,(unsigned long)flash,(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size(),(unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),IP2STR(&ip.ip),ap.rssi,s.state,s.auth,s.codec,(unsigned long)s.packets,(unsigned long)s.bytes,(unsigned long)s.frames,(unsigned long)s.gaps,(unsigned long)s.kbps,(unsigned long)s.fps_x10,(unsigned long)s.seconds,(unsigned long)s.biggest_packet,(unsigned long)s.attempts,(unsigned long)s.sessions,(unsigned long)s.auth_rejects,(unsigned long)s.longest_session,(unsigned long)s.retry_seconds,s.last_rtsp_code,(unsigned long)s.rtcp_rx,(unsigned long)s.rtcp_sr,(unsigned long)s.rtcp_tx,s.keepalive,s.last_error,(unsigned long)s.server_requests,(unsigned long)s.control_errors,(unsigned long)s.source_changes,(unsigned long)s.seq_resets,(unsigned long)s.largest_gap,(unsigned long)s.duplicates,(unsigned long)s.out_of_order,(unsigned long)s.source_ssrc,(unsigned long)s.other_channel,(unsigned long)s.bad_rtp,(unsigned long)s.truncated_rtp,(unsigned long)s.rtp_channel,(unsigned long)s.rtcp_channel,(unsigned long)s.payload_type,(unsigned long)s.idr_frames,(unsigned long)s.sps,(unsigned long)s.pps,(unsigned long)s.sdp_parameter_sets,(unsigned long)s.bad_nal,(unsigned long)s.other_nal,(unsigned long)s.idr_interval_ms,(unsigned long)s.max_idr_interval_ms,(unsigned long)s.max_au_bytes,(unsigned long)s.last_au_bytes,(unsigned long)s.max_gop_bytes,s.last_server_method,(unsigned long)s.framing_errors,(unsigned long)s.resync_ok,(unsigned long)s.resync_failed,(unsigned long)s.resync_bytes,(unsigned long)s.last_resync_skip,(unsigned long)s.last_bad_byte,(unsigned long)s.last_rtp_seq,(unsigned long)s.last_rtp_size,s.transport,s.fallback_reason,(unsigned long)s.udp_attempts,(unsigned long)s.udp_sessions,(unsigned long)s.tcp_attempts,(unsigned long)s.tcp_sessions,(unsigned long)s.udp_fallbacks,(unsigned long)s.udp_rtp,(unsigned long)s.udp_rtcp,(unsigned long)s.udp_foreign,(unsigned long)s.udp_errors,(unsigned long)s.udp_rr_errors,(unsigned long)s.udp_local_rtp,(unsigned long)s.udp_local_rtcp,(unsigned long)s.udp_server_rtp,(unsigned long)s.udp_server_rtcp,(unsigned long)s.gap_events,(unsigned long)s.max_rtp_idle_ms,(unsigned long)s.contiguous_aus,(unsigned long)s.damaged_aus,(unsigned long)s.incomplete_aus,(unsigned long)s.udp_max_batch,(unsigned long)s.udp_full_batches,(unsigned long)s.udp_max_poll_ms,ps_off?"true":"false",(unsigned)CONFIG_LWIP_UDP_RECVMBOX_SIZE,(unsigned long)s.video_width,(unsigned long)s.video_height,(unsigned long)s.h264_profile,(unsigned long)s.h264_constraints,(unsigned long)s.h264_level,(unsigned long)s.sps_parsed,(unsigned long)s.gap_permille,(unsigned long)s.avg_kbps,(unsigned long)s.avg_fps_x10,(unsigned long)s.peak_kbps,(unsigned long)s.contiguous_idrs,(unsigned long)s.damaged_idrs,(unsigned long)s.contiguous_gops,(unsigned long)s.max_contiguous_idr_bytes,(unsigned long)s.max_contiguous_gop_bytes,(unsigned)ap.primary,(unsigned)CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM,storage_state,config_saved?"true":"false");
 httpd_resp_set_type(r,"application/json");httpd_resp_set_hdr(r,"Cache-Control","no-store");httpd_resp_set_hdr(r,"Connection","close");return httpd_resp_sendstr(r,out);
}
static esp_err_t rtsp_status(httpd_req_t *r){
 diag_stats_t s;diag_get(&s);
 char out[2048];
 snprintf(out,sizeof(out),"%s\nTransport: %s\nUDP fallback: %s\nUDP RTP: %lu | RTCP: %lu\nAuth: %s\nCodec: %s\nPackets: %lu\nBitrate: %lu kbps\nFPS x10 (estimate): %lu\nFree heap: %lu bytes\nAttempts: %lu\nSessions: %lu\nAuth rejects: %lu\nLongest session: %lu s\nKeepalive: %s\nRTCP received: %lu | SR: %lu | RR sent: %lu\nCamera requests: %lu (%s) | Control errors: %lu\nFraming errors: %lu | Resync OK: %lu | Failed: %lu | Bytes skipped: %lu\nIDR: %lu | Max IDR interval: %lu ms | Max GOP: %lu bytes\nLast error: %s\nRetry: %lu s\n",s.state,s.transport,s.fallback_reason,(unsigned long)s.udp_rtp,(unsigned long)s.udp_rtcp,s.auth,s.codec,(unsigned long)s.packets,(unsigned long)s.kbps,(unsigned long)s.fps_x10,(unsigned long)esp_get_free_heap_size(),(unsigned long)s.attempts,(unsigned long)s.sessions,(unsigned long)s.auth_rejects,(unsigned long)s.longest_session,s.keepalive,(unsigned long)s.rtcp_rx,(unsigned long)s.rtcp_sr,(unsigned long)s.rtcp_tx,(unsigned long)s.server_requests,s.last_server_method,(unsigned long)s.control_errors,(unsigned long)s.framing_errors,(unsigned long)s.resync_ok,(unsigned long)s.resync_failed,(unsigned long)s.resync_bytes,(unsigned long)s.idr_frames,(unsigned long)s.max_idr_interval_ms,(unsigned long)s.max_gop_bytes,s.last_error,(unsigned long)s.retry_seconds);
 httpd_resp_set_type(r,"text/plain");httpd_resp_set_hdr(r,"Cache-Control","no-store");httpd_resp_set_hdr(r,"Connection","close");return httpd_resp_sendstr(r,out);
}
static void tohex(const unsigned char *s,size_t n,char *out){
 for(size_t i=0;i<n;i++){snprintf(out+2*i,3,"%02x",(unsigned)s[i]);}
 out[2*n]=0;
}
static bool via_setup_ap(httpd_req_t *r);
static esp_err_t settings(httpd_req_t *r){
 char ssid[65],host[257],path[513],user[131],out[1400];
 tohex((unsigned char*)config.ssid,strlen(config.ssid),ssid);
 tohex((unsigned char*)camera.host,strlen(camera.host),host);
 tohex((unsigned char*)camera.path,strlen(camera.path),path);
 tohex((unsigned char*)camera.user,strlen(camera.user),user);
 snprintf(out,sizeof(out),"{\"ssid\":\"%s\",\"host\":\"%s\",\"path\":\"%s\",\"port\":%d,\"user\":\"%s\",\"wifi_password_saved\":%s,\"camera_password_saved\":%s,\"config_saved\":%s,\"storage\":\"%s\",\"can_edit\":%s}",ssid,host,path,camera.port,user,config.wifi_pass[0]?"true":"false",camera.password[0]?"true":"false",config_saved?"true":"false",storage_state,via_setup_ap(r)?"true":"false");
 httpd_resp_set_type(r,"application/json");httpd_resp_set_hdr(r,"Cache-Control","no-store");httpd_resp_set_hdr(r,"Connection","close");return httpd_resp_sendstr(r,out);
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
 gateway_config_t next={.magic=CONFIG_MAGIC,.version=1,.cam={.port=(int)po}};
 snprintf(next.ssid,sizeof(next.ssid),"%s",ssid);
 if(!*pw){
  if(!strcmp(config.ssid,ssid))snprintf(next.wifi_pass,sizeof(next.wifi_pass),"%s",config.wifi_pass);
  else return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Enter Wi-Fi password or - for open network");
 }else if(strcmp(pw,"-"))snprintf(next.wifi_pass,sizeof(next.wifi_pass),"%s",pw);
 snprintf(next.cam.host,sizeof(next.cam.host),"%s",h);
 snprintf(next.cam.path,sizeof(next.cam.path),"%s",u);
 snprintf(next.cam.user,sizeof(next.cam.user),"%s",cu);
 const char *new_cp=cp;
 if(!*cp){
  if(strcmp(cu,camera.user)||strcmp(h,camera.host)){
   return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Enter camera password for the new camera or - for no password");
  }
  new_cp=camera.password;
 }else if(!strcmp(cp,"-"))new_cp="";
 snprintf(next.cam.password,sizeof(next.cam.password),"%s",new_cp);
 esp_err_t e=save_config(&next);
 if(e!=ESP_OK)return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Cannot save or verify settings in NVS; existing data not erased");
 restarting=true;
 httpd_resp_sendstr(r,"Saved and verified in flash. Restarting.");
 vTaskDelay(pdMS_TO_TICKS(650));esp_restart();return ESP_OK;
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
 if(!via_setup_ap(r))return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"Connect to MQ-Camera-Setup for Wi-Fi scans");
 wifi_scan_config_t sc={.show_hidden=false};
 scanning=true;
 esp_err_t e=esp_wifi_scan_start(&sc,true);
 scanning=false;
 if(e!=ESP_OK)return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Scan busy; retry");
 uint16_t n=32; wifi_ap_record_t *aps=calloc(n,sizeof(*aps));
 if(!aps){esp_wifi_clear_ap_list();return ESP_FAIL;}
 e=esp_wifi_scan_get_ap_records(&n,aps);
 if(e!=ESP_OK){free(aps);esp_wifi_clear_ap_list();return ESP_FAIL;}
 httpd_resp_set_type(r,"application/json");httpd_resp_set_hdr(r,"Cache-Control","no-store");httpd_resp_set_hdr(r,"Connection","close");
 /* Fixed-length response also works through old HTTP/1.0 clients/proxies. */
 const size_t cap=4096;char *json=calloc(1,cap);
 if(!json){free(aps);return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"No memory for scan");}
 size_t pos=1;json[0]='[';
 for(int i=0;i<n;i++){
  char hex[65];size_t len=strnlen((char*)aps[i].ssid,32);
  tohex(aps[i].ssid,len,hex);
  int k=snprintf(json+pos,cap-pos,"%s{\"hex\":\"%s\",\"rssi\":%d,\"open\":%s}",i?",":"",hex,aps[i].rssi,aps[i].authmode==WIFI_AUTH_OPEN?"true":"false");
  if(k<0||(size_t)k>=cap-pos-1){free(aps);free(json);return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Scan response too large");}
  pos+=(size_t)k;
 }
 json[pos++]=']';json[pos]=0;
 free(aps);esp_err_t result=httpd_resp_send(r,json,pos);free(json);return result;
}

/* Explicitly close each completed request; responses are fixed length. */
static esp_err_t close_after(httpd_req_t *r,esp_err_t (*fn)(httpd_req_t *)){
 int fd=httpd_req_to_sockfd(r);
 esp_err_t e=fn(r);
 if(e==ESP_OK)httpd_sess_trigger_close(r->handle,fd);
 return e;
}
static esp_err_t incompatible_http(httpd_req_t *r,httpd_err_code_t error){
 (void)error;
 httpd_resp_set_type(r,"text/plain; charset=utf-8");
 httpd_resp_send_err(r,HTTPD_505_VERSION_NOT_SUPPORTED,"MQ Camera Gateway: Use plain HTTP/1.0 or HTTP/1.1 (not HTTPS or HTTP/2). Open http://192.168.4.1 on MQ-Camera-Setup, or check LAN IP on its status page. Disable proxy/VPN for local addresses if needed.");
 return ESP_FAIL;
}
static esp_err_t home(httpd_req_t *r){
 httpd_resp_set_type(r,"text/html; charset=utf-8");httpd_resp_set_hdr(r,"Cache-Control","no-store");httpd_resp_set_hdr(r,"Connection","close");
 return httpd_resp_sendstr(r,"<!doctype html><html lang=\"vi\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>MQ Camera Gateway</title><style>*{box-sizing:border-box}body{margin:0;background:#edf3f7;color:#173047;font:16px Arial,sans-serif}main{max-width:520px;margin:16px auto;padding:14px}section{background:#fff;padding:20px;border-radius:16px;margin-bottom:12px}h1{font-size:23px;margin:0 0 5px}h2{font-size:17px;margin:0 0 14px}label{display:block;font-size:14px;font-weight:bold}input,select,button{width:100%;margin:6px 0 13px;padding:12px;border:1px solid #b9c8d4;border-radius:9px;background:white;font-size:16px}button{background:#176b87;color:white;border:0;font-weight:bold}button.alt{background:#deedf3;color:#14536a}small{color:#566c79;line-height:1.5}pre{white-space:pre-wrap;word-break:break-word;font-size:14px;line-height:1.55}a{color:#176b87}#state{font-weight:bold;color:#176b87}#message{white-space:pre-wrap;color:#975015}input[type=password]{font-family:Arial} .row{display:flex;gap:8px}.row>div{flex:1;min-width:0}</style><main><section><h1>MQ Camera Gateway</h1><small>v0.1.10 · Diagnostic</small><p id=\"state\">Đang đọc trạng thái...</p><small id=\"storage\">Đang kiểm tra cấu hình đã lưu...</small><pre id=\"metrics\"></pre><small><a href=\"/status\">JSON trạng thái</a> · <a href=\"/rtsp\">RTSP diagnostic</a></small></section><section><h2>Wi-Fi gia đình (2.4 GHz)</h2><label>Chọn mạng</label><select id=\"nets\" onchange=\"pick()\"><option value=\"\">Chọn hoặc nhập thủ công</option></select><button class=\"alt\" id=\"scanbtn\" onclick=\"scan(0)\">Quét lại Wi-Fi</button><small id=\"scanmsg\"></small><label>Tên mạng (SSID)</label><input id=\"s\" autocomplete=\"off\" placeholder=\"Chọn mạng ở trên hoặc nhập SSID\"><label>Mật khẩu Wi-Fi</label><input id=\"w\" type=\"password\" placeholder=\"Để trống để giữ mật khẩu cũ\"><small id=\"wifiSaved\">Với mạng mở, nhập dấu -.</small></section><section><h2>Camera RTSP</h2><label>URL RTSP đầy đủ (tùy chọn)</label><input id=\"url\" type=\"password\" autocomplete=\"off\" placeholder=\"rtsp://user:password@IP:554/path\"><button class=\"alt\" onclick=\"parseUrl()\">Tách thông tin URL</button><div class=\"row\"><div><label>Camera IP</label><input id=\"h\" placeholder=\"192.168.x.x\"></div><div><label>Port</label><input id=\"p\" inputmode=\"numeric\" value=\"554\"></div></div><label>RTSP path</label><input id=\"u\" value=\"/h264_stream\"><label>Tài khoản camera</label><input id=\"cu\" placeholder=\"admin\" autocomplete=\"off\"><label>Mật khẩu / mã xác minh camera</label><input id=\"cp\" type=\"password\" autocomplete=\"off\" placeholder=\"Để trống để giữ mật khẩu cũ\"><small id=\"camSaved\">Dùng mã xác minh RTSP của camera. Dấu - để xóa mật khẩu.</small><p id=\"message\"></p><button id=\"savebtn\" disabled onclick=\"save()\">Lưu và khởi động lại</button></section></main><script>function el(k){return document.getElementById(k)}function req(method,path,body,cb){var x=new XMLHttpRequest();x.open(method,path,true);x.timeout=22000;if(method==='POST')x.setRequestHeader('Content-Type','text/plain;charset=UTF-8');x.onload=function(){cb(x.status,x.responseText)};x.onerror=x.ontimeout=function(){cb(0,'Mất kết nối')};x.send(body)}function unhex(h){var s='';for(var i=0;i<h.length;i+=2)s+=String.fromCharCode(parseInt(h.substr(i,2),16));try{return decodeURIComponent(escape(s))}catch(e){return s}}function pick(){var n=el('nets');if(n.value){el('s').value=n.value;if(n.options[n.selectedIndex].getAttribute('data-open')==='1')el('w').value='-';else if(el('w').value==='-')el('w').value=''}}function scan(attempt){el('scanbtn').disabled=true;el('scanmsg').textContent='Đang quét...';req('GET','/scan',null,function(code,body){el('scanbtn').disabled=false;if(code!==200){el('scanmsg').textContent='Chưa quét được. Thử lại.';if(attempt<2)setTimeout(function(){scan(attempt+1)},2500);return}try{var a=JSON.parse(body),n=el('nets'),seen=Object.create(null);n.options.length=1;a.sort(function(a,b){return b.rssi-a.rssi});a.forEach(function(v){var s=unhex(v.hex);if(!s||seen[s])return;seen[s]=1;var o=document.createElement('option');o.value=s;o.textContent=s+' ('+v.rssi+' dBm, '+(v.open?'mở':'bảo mật')+')';o.setAttribute('data-open',v.open?'1':'0');n.appendChild(o);if(s===el('s').value)n.value=s});el('scanmsg').textContent='Tìm thấy '+(n.options.length-1)+' mạng'}catch(e){el('scanmsg').textContent='Lỗi danh sách Wi-Fi'}})}function parseUrl(){var value=el('url').value.trim();if(!value)return true;var m=/^rtsp:\\/\\/(?:([^@\\/]+)@)?([^\\/:]+)(?::(\\d+))?(\\/.*)?$/i.exec(value);if(!m){el('message').textContent='URL RTSP không hợp lệ';return false}try{if(m[1]){var j=m[1].indexOf(':');el('cu').value=decodeURIComponent(j<0?m[1]:m[1].slice(0,j));if(j>=0)el('cp').value=decodeURIComponent(m[1].slice(j+1))}el('h').value=m[2];el('p').value=m[3]||'554';el('u').value=m[4]||'/';el('url').value='';el('message').textContent='Đã tách URL. Nhấn Lưu.';return true}catch(e){el('message').textContent='URL chứa ký tự không hợp lệ';return false}}function load(){req('GET','/settings',null,function(code,body){if(code!==200){el('message').textContent='Chưa đọc được cấu hình đã lưu; đang thử lại. Không cần nhập lại.';setTimeout(load,3000);return}var v;try{v=JSON.parse(body);el('s').value=unhex(v.ssid);el('h').value=unhex(v.host);el('p').value=v.port||554;el('u').value=unhex(v.path)||'/h264_stream';el('cu').value=unhex(v.user)||'admin'}catch(e){el('message').textContent='Lỗi đọc cấu hình; đang thử lại.';setTimeout(load,3000);return}el('storage').textContent=v.storage;el('wifiSaved').textContent=v.wifi_password_saved?'Đã lưu mật khẩu Wi-Fi. Để trống để giữ nguyên.':'Chưa có mật khẩu Wi-Fi; nhập dấu - nếu mạng mở.';el('camSaved').textContent=v.camera_password_saved?'Đã lưu mã camera. Để trống để giữ nguyên.':'Chưa lưu mã camera; nhập mã xác minh hoặc - nếu không cần.';el('savebtn').disabled=!v.can_edit;el('scanbtn').disabled=!v.can_edit;el('message').textContent=v.can_edit?'':'Đang ở LAN: để thay đổi cấu hình, kết nối MQ-Camera-Setup.';var s=el('s').value;if(s){var o=document.createElement('option');o.value=s;o.textContent=s+' (đã lưu)';el('nets').appendChild(o);el('nets').value=s;el('scanmsg').textContent='Nhấn Quét lại Wi-Fi để đổi mạng'}else if(v.can_edit)scan(0)})}function poll(){req('GET','/status',null,function(code,body){if(code===200)try{var d=JSON.parse(body);el('state').textContent=d.state;el('storage').textContent=d.storage;el('metrics').textContent=['IP LAN: '+d.ip,'Wi-Fi: '+d.rssi+' dBm','Transport: '+(d.transport||'--')+' | UDP sessions: '+d.udp_sessions+' | TCP sessions: '+d.tcp_sessions,'UDP fallback: '+d.udp_fallbacks+' | '+d.fallback_reason,'UDP RTP/RTCP: '+d.udp_rtp+'/'+d.udp_rtcp+' | Errors: '+d.udp_errors+' | RR errors: '+d.udp_rr_errors,'Video: '+(d.video_width?d.video_width+'×'+d.video_height+' | Profile '+d.h264_profile+' / Level '+d.h264_level:'Chưa đọc được SPS'),'Codec: '+(d.codec||'--')+'    Auth: '+d.auth,'FPS (RTP marker): '+(d.fps_x10/10).toFixed(1),'Bitrate: '+d.kbps+' kbps | Avg: '+d.avg_kbps+' | Peak: '+d.peak_kbps,'RTP packets: '+d.packets+'  |  Gaps: '+d.gaps,'Sequence gaps: '+(d.gap_permille/10).toFixed(1)+'% | Events: '+d.gap_events+' | Max RTP idle: '+d.max_rtp_idle_ms+' ms','Marker AUs: '+d.contiguous_aus+' contiguous / '+d.damaged_aus+' damaged / '+d.incomplete_aus+' incomplete','UDP max batch: '+d.udp_max_batch+' | Full: '+d.udp_full_batches+' | Max poll: '+d.udp_max_poll_ms+' ms','Largest gap: '+d.largest_gap+' | Sequence reset: '+d.seq_resets+' | Source change: '+d.source_changes,'Largest RTP packet: '+d.biggest_packet+' B','Payload: '+d.bytes+' B  |  Session: '+d.seconds+' s','Longest session: '+d.longest_session+' s','Attempts: '+d.attempts+' | Sessions: '+d.sessions,'Auth rejects: '+d.auth_rejects,'Keepalive: '+d.keepalive,'RTCP RX: '+d.rtcp_rx+' | SR: '+d.rtcp_sr+' | RR sent: '+d.rtcp_tx,'RTP/RTCP channel: '+d.rtp_channel+'/'+d.rtcp_channel+' | Other: '+d.other_channel,'Camera RTSP requests: '+d.server_requests+' ('+d.last_server_method+') | Control errors: '+d.control_errors,'TCP framing: '+d.framing_errors+' | Recovered: '+d.resync_ok+' | Failed: '+d.resync_failed,'Resync skipped: '+d.resync_bytes+' B | Last: '+d.last_resync_skip+' B','Last RTP seq: '+d.last_rtp_seq+' | Size: '+d.last_rtp_size+' B','IDR: '+d.idr_frames+' | SPS/PPS: '+d.sps+'/'+d.pps+' | SDP sets: '+d.sdp_parameter_sets,'Max IDR interval: '+d.max_idr_interval_ms+' ms','Max frame: '+d.max_au_bytes+' B | Max GOP: '+d.max_gop_bytes+' B','Contiguous IDR/GOP: '+d.contiguous_idrs+'/'+d.contiguous_gops+' | Max intact GOP: '+d.max_contiguous_gop_bytes+' B','Last error: '+d.last_error,'Retry delay: '+d.retry_seconds+' s','Free heap: '+Math.round(d.free_heap/1024)+' KiB','Min heap: '+Math.round(d.minimum_heap/1024)+' KiB','Largest free block: '+Math.round(d.largest_heap/1024)+' KiB'].join('\\n')}catch(e){}setTimeout(poll,2000)})}function save(){if(!parseUrl())return;var a=['s','w','h','p','u','cu','cp'].map(function(k){return el(k).value});if(a.some(function(v){return /[\\r\\n]/.test(v)})){el('message').textContent='Không nhập xuống dòng';return}el('savebtn').disabled=true;req('POST','/config',a.join('\\n'),function(code,body){el('message').textContent=code===200?'Đã lưu. Kết nối lại Wi-Fi MQ-Camera-Setup và tải lại trang.':body;el('savebtn').disabled=false})}load();poll();</script></html>");
}

static esp_err_t home_close(httpd_req_t *r){return close_after(r,home);}
static esp_err_t status_close(httpd_req_t *r){return close_after(r,status);}
static esp_err_t settings_close(httpd_req_t *r){return close_after(r,settings);}
static esp_err_t rtsp_close(httpd_req_t *r){return close_after(r,rtsp_status);}
static esp_err_t scan_close(httpd_req_t *r){return close_after(r,scan);}
void app_main(void){
 esp_err_t err=nvs_flash_init();
 nvs_ready=err==ESP_OK;
 if(!nvs_ready)printf("NVS initialization failed: %s; preserving flash\n",esp_err_to_name(err));
 ESP_ERROR_CHECK(esp_netif_init());ESP_ERROR_CHECK(esp_event_loop_create_default());
 esp_netif_create_default_wifi_ap();sta_netif=esp_netif_create_default_wifi_sta();
 wifi_init_config_t init=WIFI_INIT_CONFIG_DEFAULT();if(!nvs_ready)init.nvs_enable=0;ESP_ERROR_CHECK(esp_wifi_init(&init));
 wifi_config_t ap={.ap={.ssid="MQ-Camera-Setup",.password="MQsetup2026",.channel=1,.max_connection=2,.authmode=WIFI_AUTH_WPA2_PSK}};
 ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
 load_config();
 camera=config.cam;
 ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
 ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP,&ap));
 wifi_config_t saved={0};
 memcpy(saved.sta.ssid,config.ssid,strnlen(config.ssid,sizeof(saved.sta.ssid)));
 memcpy(saved.sta.password,config.wifi_pass,strnlen(config.wifi_pass,sizeof(saved.sta.password)));
 if(saved.sta.ssid[0])ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA,&saved));
 ESP_ERROR_CHECK(esp_wifi_start());
 if(esp_wifi_set_ps(WIFI_PS_NONE)!=ESP_OK)printf("Could not disable Wi-Fi power saving\n");
 if(saved.sta.ssid[0])esp_wifi_connect();
 httpd_handle_t server=NULL;httpd_config_t cfg=HTTPD_DEFAULT_CONFIG();cfg.stack_size=8192;cfg.lru_purge_enable=true;
 ESP_ERROR_CHECK(httpd_start(&server,&cfg));
 ESP_ERROR_CHECK(httpd_register_err_handler(server,HTTPD_505_VERSION_NOT_SUPPORTED,incompatible_http));
 httpd_uri_t endpoints[]={
  {.uri="/",.method=HTTP_GET,.handler=home_close},
  {.uri="/status",.method=HTTP_GET,.handler=status_close},
  {.uri="/settings",.method=HTTP_GET,.handler=settings_close},
  {.uri="/config",.method=HTTP_POST,.handler=configure},
  {.uri="/rtsp",.method=HTTP_GET,.handler=rtsp_close},
  {.uri="/scan",.method=HTTP_GET,.handler=scan_close}
 };
 for(size_t i=0;i<sizeof(endpoints)/sizeof(endpoints[0]);i++){ESP_ERROR_CHECK(httpd_register_uri_handler(server,&endpoints[i]));}
 if(xTaskCreate(diagnostic,"rtsp",12288,NULL,6,NULL)!=pdPASS)diag_wait("Cannot allocate diagnostic task");
 while(1){
  if(saved.sta.ssid[0]&&!scanning&&!restarting&&!wifi_online())esp_wifi_connect();
  printf("Free heap: %lu, minimum: %lu\n",(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size());
  vTaskDelay(pdMS_TO_TICKS(10000));
 }
}
