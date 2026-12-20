#include "rtsp_diag.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "mbedtls/md5.h"
#include "mbedtls/base64.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define RX_SIZE 2048
#define BODY_SIZE 8192
#define PACKET_SIZE 8192
#define URL_SIZE 640
typedef struct {
 int fd, pos, end, cseq, pt, channel, timeout;
 unsigned nc;
 bool have_seq, have_frame, streaming;
 uint16_t seq;
 uint32_t ts;
 int64_t start, last_window, last_video;
 uint32_t window_bytes, window_frames;
 char rx[RX_SIZE], body[BODY_SIZE], packet[PACKET_SIZE];
 char url[URL_SIZE], track[URL_SIZE], base[URL_SIZE], aggregate[URL_SIZE];
 char session[128], realm[192], nonce[256], opaque[192], challenge[1024];
 char qop[8], algorithm[16], auth[16];
 char req[4096], authorization[2304];
 diag_stats_t stats;
 const camera_config_t *cfg;
} conn_t;

static portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
static diag_stats_t published={.state="Waiting for Wi-Fi/config"};
static void publish(conn_t *c, const char *state) {
 if(state) snprintf(c->stats.state,sizeof(c->stats.state),"%s",state);
 portENTER_CRITICAL(&mux);
 published=c->stats;
 portEXIT_CRITICAL(&mux);
}
void diag_get(diag_stats_t *out) {
 portENTER_CRITICAL(&mux);
 *out=published;
 portEXIT_CRITICAL(&mux);
}
void diag_wait(const char *state) {
 portENTER_CRITICAL(&mux);
 memset(&published,0,sizeof(published));
 snprintf(published.state,sizeof(published.state),"%s",state);
 portEXIT_CRITICAL(&mux);
}
static int64_t now_ms(void){return esp_timer_get_time()/1000;}
static int byte_read(conn_t *c) {
 if(c->pos==c->end){
  int n=recv(c->fd,c->rx,sizeof(c->rx),0);
  if(n<=0)return -1;
  c->pos=0;c->end=n;
 }
 return (unsigned char)c->rx[c->pos++];
}
static bool read_exact(conn_t *c, void *out, size_t n){
 unsigned char *dst=out;
 while(n){
  if(c->pos==c->end){
   int k=recv(c->fd,c->rx,sizeof(c->rx),0);
   if(k<=0)return false;
   c->pos=0;c->end=k;
  }
  size_t k=(size_t)(c->end-c->pos);
  if(k>n)k=n;
  if(dst){memcpy(dst,c->rx+c->pos,k);dst+=k;}
  c->pos+=(int)k;n-=k;
 }
 return true;
}
static bool read_line(conn_t *c,char *out,size_t cap,int first){
 size_t n=0;
 int b=first;
 while(b>=0 && b!='\n'){
  if(n+1>=cap)return false;
  if(b!='\r')out[n++]=(char)b;
  b=byte_read(c);
 }
 out[n]=0;
 return b=='\n';
}
static bool header(const char *line,const char *name,const char **v){
 size_t n=strlen(name);
 if(strncasecmp(line,name,n)||line[n]!=':')return false;
 *v=line+n+1;
 while(**v==' '||**v=='\t')++*v;
 return true;
}
static bool send_all(int fd,const char *s){
 size_t left=strlen(s);
 while(left){int n=send(fd,s,left,0);if(n<=0)return false;s+=n;left-=(size_t)n;}
 return true;
}
static uint16_t be16(const unsigned char *p){return (uint16_t)((p[0]<<8)|p[1]);}
static uint32_t be32(const unsigned char *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void update_rates(conn_t *c,int64_t t){
 if(!c->start)return;
 c->stats.seconds=(uint32_t)((t-c->start)/1000);
 int64_t elapsed=t-c->last_window;
 if(elapsed>=1000){
  c->stats.kbps=(uint32_t)((uint64_t)c->window_bytes*8/elapsed);
  c->stats.fps_x10=(uint32_t)((uint64_t)c->window_frames*10000/elapsed);
  c->window_bytes=0;c->window_frames=0;c->last_window=t;
  publish(c,NULL);
 }
}
static bool interleaved(conn_t *c){
 unsigned char h[3];
 if(!read_exact(c,h,3))return false;
 unsigned n=be16(h+1);
 size_t kept=n>sizeof(c->packet)?sizeof(c->packet):n;
 if(!read_exact(c,c->packet,kept)||!read_exact(c,NULL,n-kept))return false;
 if(!c->streaming||h[0]!=c->channel||n<12)return true;
 const unsigned char *p=(const unsigned char*)c->packet;
 if((p[0]>>6)!=2||(p[1]&127)!=c->pt)return true;
 size_t off=12+(p[0]&15)*4;
 if(off>kept)return true;
 if(p[0]&16){
  if(off+4>kept)return true;
  off+=4+(size_t)be16(p+off+2)*4;
 }
 if(off>=kept||off>=n)return true;
 size_t payload=n-off;
 if((p[0]&32)&&n==kept){unsigned pad=p[n-1];if(!pad||pad>=payload)return true;payload-=pad;}
 uint16_t sq=be16(p+2);
 if(c->have_seq){
  uint16_t delta=(uint16_t)(sq-c->seq);
  if(delta>1&&delta<32768)c->stats.gaps+=delta-1;
 }
 c->seq=sq;c->have_seq=true;
 c->stats.packets++;
 c->stats.bytes+=(uint32_t)payload;
 c->window_bytes+=(uint32_t)payload;
 if(n>c->stats.biggest_packet)c->stats.biggest_packet=n;
 uint32_t ts=be32(p+4);
 if((p[1]&128)&&(!c->have_frame||c->ts!=ts)){
  c->stats.frames++;c->window_frames++;c->ts=ts;c->have_frame=true;
 }
 c->last_video=now_ms();
 update_rates(c,c->last_video);
 return true;
}
static bool param(const char *s,const char *key,char *out,size_t cap){
 size_t k=strlen(key);
 out[0]=0;
 while(*s){
  while(*s==' '||*s=='\t'||*s==',')s++;
  const char *a=s;
  while(*s&&*s!='='&&*s!=',')s++;
  if(*s!='='){if(*s)s++;continue;}
  const char *e=s++;
  while(e>a&&isspace((unsigned char)e[-1]))e--;
  while(*s==' '||*s=='\t')s++;
  bool match=(size_t)(e-a)==k&&!strncasecmp(a,key,k);
  bool quoted=*s=='"';
  if(quoted)s++;
  size_t n=0;
  while(*s&&(quoted?*s!='"':*s!=',')){
   if(quoted&&*s=='\\'&&s[1])s++;
   if(match){if(n+1>=cap)return false;out[n++]=*s;}
   s++;
  }
  if(match){
   if(!quoted)while(n&&isspace((unsigned char)out[n-1]))n--;
   out[n]=0;return true;
  }
  if(quoted&&*s=='"')s++;
  while(*s&&*s!=',')s++;
 }
 return false;
}
static bool choose_auth(conn_t *c){
 const char *s=c->challenge;
 c->nc=0;
 if(!strncasecmp(s,"Basic",5)){strcpy(c->auth,"Basic");return true;}
 if(strncasecmp(s,"Digest",6))return false;
 s+=6;
 if(!param(s,"realm",c->realm,sizeof(c->realm))||!param(s,"nonce",c->nonce,sizeof(c->nonce)))return false;
 param(s,"opaque",c->opaque,sizeof(c->opaque));
 param(s,"algorithm",c->algorithm,sizeof(c->algorithm));
 if(!c->algorithm[0])strcpy(c->algorithm,"MD5");
 if(strcasecmp(c->algorithm,"MD5")&&strcasecmp(c->algorithm,"MD5-sess"))return false;
 char q[128];c->qop[0]=0;
 if(param(s,"qop",q,sizeof(q))){
  char *save=NULL;
  for(char *v=strtok_r(q,",",&save);v;v=strtok_r(NULL,",",&save)){
   while(isspace((unsigned char)*v))v++;
   size_t len=strlen(v);while(len&&isspace((unsigned char)v[len-1]))v[--len]=0;
   if(!strcasecmp(v,"auth"))strcpy(c->qop,"auth");
  }
  if(!c->qop[0])return false;
 }
 strcpy(c->auth,"Digest");return true;
}
static bool md5hex(const char *s,char out[33]){
 unsigned char d[16];
 if(mbedtls_md5((const unsigned char*)s,strlen(s),d)!=0)return false;
 for(size_t i=0;i<16;i++){snprintf(out+2*i,3,"%02x",(unsigned)d[i]);}
 return true;
}
static bool quoted_safe(const char *s){return !strpbrk(s,"\r\n\"\\");}
static bool make_auth(conn_t *c,const char *method,const char *uri){
 c->authorization[0]=0;
 if(!c->auth[0])return true;
 const camera_config_t *cfg=c->cfg;
 if(!strcmp(c->auth,"Basic")){
  char raw[200];unsigned char b64[300];size_t len=0;
  int n=snprintf(raw,sizeof(raw),"%s:%s",cfg->user,cfg->password);
  if(n<0||n>=(int)sizeof(raw)||mbedtls_base64_encode(b64,sizeof(b64),&len,(unsigned char*)raw,(size_t)n)!=0||len>=sizeof(b64))return false;
  b64[len]=0;
  snprintf(c->authorization,sizeof(c->authorization),"Authorization: Basic %s\r\n",(char*)b64);
  return true;
 }
 if(!quoted_safe(cfg->user)||!quoted_safe(c->realm)||!quoted_safe(c->nonce)||!quoted_safe(c->opaque)||!quoted_safe(uri))return false;
 char tmp[1536],ha1[33],ha2[33],response[33],cnonce[17],nc[9];
 snprintf(cnonce,sizeof(cnonce),"%08lx%08lx",(unsigned long)esp_random(),(unsigned long)esp_random());
 snprintf(nc,sizeof(nc),"%08x",++c->nc);
 snprintf(tmp,sizeof(tmp),"%s:%s:%s",cfg->user,c->realm,cfg->password);
 if(!md5hex(tmp,ha1))return false;
 if(!strcasecmp(c->algorithm,"MD5-sess")){
  snprintf(tmp,sizeof(tmp),"%s:%s:%s",ha1,c->nonce,cnonce);
  if(!md5hex(tmp,ha1))return false;
 }
 snprintf(tmp,sizeof(tmp),"%s:%s",method,uri);
 if(!md5hex(tmp,ha2))return false;
 if(c->qop[0])snprintf(tmp,sizeof(tmp),"%s:%s:%s:%s:auth:%s",ha1,c->nonce,nc,cnonce,ha2);
 else snprintf(tmp,sizeof(tmp),"%s:%s:%s",ha1,c->nonce,ha2);
 if(!md5hex(tmp,response))return false;
 int n=snprintf(c->authorization,sizeof(c->authorization),
  "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", response=\"%s\", algorithm=%s",
  cfg->user,c->realm,c->nonce,uri,response,c->algorithm);
 if(n<0||n>=(int)sizeof(c->authorization))return false;
 if(c->qop[0])n+=snprintf(c->authorization+n,sizeof(c->authorization)-(size_t)n,", qop=auth, nc=%s, cnonce=\"%s\"",nc,cnonce);
 else if(!strcasecmp(c->algorithm,"MD5-sess"))n+=snprintf(c->authorization+n,sizeof(c->authorization)-(size_t)n,", cnonce=\"%s\"",cnonce);
 if(n<0||n>=(int)sizeof(c->authorization))return false;
 if(c->opaque[0])n+=snprintf(c->authorization+n,sizeof(c->authorization)-(size_t)n,", opaque=\"%s\"",c->opaque);
 if(n<0||n+2>=(int)sizeof(c->authorization))return false;
 memcpy(c->authorization+n,"\r\n",3);
 return true;
}
static int response_read(conn_t *c){
 int b=byte_read(c);
 while(b=='$'){if(!interleaved(c))return -1;b=byte_read(c);}
 while(b=='\r'||b=='\n')b=byte_read(c);
 char line[1024];int status=0;
 if(!read_line(c,line,sizeof(line),b)||sscanf(line,"RTSP/%*s %d",&status)!=1)return -1;
 c->challenge[0]=0;
 size_t body_len=0;
 for(;;){
  if(!read_line(c,line,sizeof(line),byte_read(c)))return -1;
  if(!line[0])break;
  const char *v;
  if(header(line,"Content-Length",&v)){
   char *end=NULL;unsigned long n=strtoul(v,&end,10);
   if(end==v||n>=BODY_SIZE)return -1;
   body_len=n;
  }else if(header(line,"WWW-Authenticate",&v)){
   if(!c->challenge[0]||!strncasecmp(v,"Digest",6))snprintf(c->challenge,sizeof(c->challenge),"%s",v);
  }else if(header(line,"Content-Base",&v)||header(line,"Content-Location",&v)){
   if(!strncmp(v,"rtsp://",7)&&strlen(v)<sizeof(c->base))strcpy(c->base,v);
  }else if(header(line,"Session",&v)){
   size_t n=strcspn(v,"; \t");
   if(n>=sizeof(c->session))return -1;
   memcpy(c->session,v,n);c->session[n]=0;
   const char *t=strstr(v,"timeout=");
   if(t){int sec=atoi(t+8);if(sec>4&&sec<3600)c->timeout=sec;}
  }else if(header(line,"Transport",&v)){
   const char *t=strstr(v,"interleaved=");
   if(t){int ch=atoi(t+12);if(ch>=0&&ch<255)c->channel=ch;}
  }
 }
 if(!read_exact(c,c->body,body_len))return -1;
 c->body[body_len]=0;
 return status;
}
static int request(conn_t *c,const char *method,const char *uri,const char *extra){
 for(int attempt=0;attempt<2;attempt++){
  if(!make_auth(c,method,uri))return -2;
  int n=snprintf(c->req,sizeof(c->req),"%s %s RTSP/1.0\r\nCSeq: %d\r\nUser-Agent: MQ-Camera/0.1.2\r\n%s%s%s%s%s\r\n",
   method,uri,++c->cseq,c->session[0]?"Session: ":"",c->session,c->session[0]?"\r\n":"",c->authorization,extra);
  if(n<0||n>=(int)sizeof(c->req)||!send_all(c->fd,c->req))return -1;
  int code=response_read(c);
  if(code!=401)return code;
  if(!c->cfg->user[0])return 401;
  if(!choose_auth(c))return -2;
  snprintf(c->stats.auth,sizeof(c->stats.auth),"%s",c->auth);
 }
 return 401;
}
static bool same_camera(const conn_t *c,const char *url){
 // Reject SDP redirects to other hosts; credentials stay with the configured camera.
 char prefix[160];
 snprintf(prefix,sizeof(prefix),"rtsp://%s:%d",c->cfg->host,c->cfg->port);
 size_t n=strlen(prefix);
 if(!strncasecmp(url,prefix,n)&&url[n]=='/')return true;
 if(c->cfg->port==554){
  snprintf(prefix,sizeof(prefix),"rtsp://%s",c->cfg->host);
  n=strlen(prefix);if(!strncasecmp(url,prefix,n)&&url[n]=='/')return true;
 }
 return false;
}
static bool resolve(conn_t *c,const char *control,char out[URL_SIZE]){
 int n;
 if(!strncmp(control,"rtsp://",7))n=snprintf(out,URL_SIZE,"%s",control);
 else if(control[0]=='/')n=snprintf(out,URL_SIZE,"rtsp://%s:%d%s",c->cfg->host,c->cfg->port,control);
 else if(!strcmp(control,"*"))n=snprintf(out,URL_SIZE,"%s",c->url);
 else{
  const char *base=c->base[0]?c->base:c->url;
  size_t len=strlen(base);
  n=snprintf(out,URL_SIZE,"%s%s%s",base,len&&base[len-1]=='/'?"":"/",control);
 }
 return n>0&&n<URL_SIZE&&same_camera(c,out)&&!strpbrk(out,"\r\n ");
}
static bool parse_sdp(conn_t *c){
 char control[URL_SIZE]="", aggregate[URL_SIZE]="*";
 int pt=-1;bool video=false, seen_media=false;
 char *save=NULL;
 for(char *line=strtok_r(c->body,"\r\n",&save);line;line=strtok_r(NULL,"\r\n",&save)){
  if(!strncmp(line,"m=",2)){
   if(video&&pt>=0&&control[0])break;
   video=!strncmp(line,"m=video ",8);seen_media=true;
   if(video){pt=-1;control[0]=0;}
  }else if(!strncmp(line,"a=control:",10)){
   const char *v=line+10;
   if(strlen(v)>=URL_SIZE)return false;
   if(video)strcpy(control,v);
   else if(!seen_media)strcpy(aggregate,v);
  }else if(video&&!strncmp(line,"a=rtpmap:",9)){
   int p=-1;char codec[32];
   if(sscanf(line+9,"%d %31[^/]",&p,codec)==2&&p>=0&&p<128&&!strcasecmp(codec,"H264"))pt=p;
  }
 }
 if(pt<0||!control[0])return false;
 c->pt=pt;strcpy(c->stats.codec,"H264");
 return resolve(c,control,c->track)&&resolve(c,aggregate,c->aggregate);
}
static int open_socket(const camera_config_t *cfg){
 char port[8];snprintf(port,sizeof(port),"%d",cfg->port);
 struct addrinfo hints={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM},*ai=NULL;
 if(getaddrinfo(cfg->host,port,&hints,&ai)!=0)return -1;
 int fd=socket(ai->ai_family,ai->ai_socktype,0);
 if(fd>=0){
  int flags=fcntl(fd,F_GETFL,0);
  if(flags<0||fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0){close(fd);fd=-1;}
  if(fd>=0){
   int rc=connect(fd,ai->ai_addr,ai->ai_addrlen);
   if(rc<0&&errno==EINPROGRESS){
    fd_set wr;FD_ZERO(&wr);FD_SET(fd,&wr);struct timeval tv={.tv_sec=5};
    rc=select(fd+1,NULL,&wr,NULL,&tv);
    int err=0;socklen_t len=sizeof(err);
    rc=rc>0&&getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&len)==0&&err==0?0:-1;
   }
   if(rc<0||fcntl(fd,F_SETFL,flags)<0){close(fd);fd=-1;}
   else{struct timeval tv={.tv_sec=5};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));}
  }
 }
 freeaddrinfo(ai);return fd;
}
static void fail_code(conn_t *c,const char *stage,int code){
 char message[112];
 if(code==401)snprintf(message,sizeof(message),"%s: 401 - enter/check camera credentials",stage);
 else if(code==-2)snprintf(message,sizeof(message),"%s: unsupported authentication or header too long",stage);
 else if(code<0)snprintf(message,sizeof(message),"%s: connection/response error",stage);
 else snprintf(message,sizeof(message),"%s: RTSP %d",stage,code);
 c->stats.kbps=0;c->stats.fps_x10=0;publish(c,message);
}
void diag_run(const camera_config_t *cfg){
 conn_t *c=calloc(1,sizeof(*c));
 if(!c){diag_wait("Not enough heap for RTSP");return;}
 c->cfg=cfg;c->fd=-1;c->pt=-1;c->timeout=60;
 strcpy(c->stats.auth,"None");
 snprintf(c->url,sizeof(c->url),"rtsp://%s:%d%s",cfg->host,cfg->port,cfg->path);
 publish(c,"Connecting RTSP/TCP");
 c->fd=open_socket(cfg);
 if(c->fd<0){publish(c,"TCP connect failed");goto done;}
 int status=request(c,"DESCRIBE",c->url,"Accept: application/sdp\r\n");
 if(status!=200){fail_code(c,"DESCRIBE",status);goto done;}
 if(!parse_sdp(c)){publish(c,"No supported H.264 video track in SDP");goto done;}
 publish(c,"H.264 detected; SETUP");
 status=request(c,"SETUP",c->track,"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n");
 if(status!=200){fail_code(c,"SETUP",status);goto done;}
 if(!c->session[0]){publish(c,"SETUP missing Session");goto done;}
 c->streaming=true;c->start=c->last_window=c->last_video=now_ms();
 status=request(c,"PLAY",c->aggregate,"");
 if(status!=200){fail_code(c,"PLAY",status);goto done;}
 publish(c,"PLAY OK; waiting for H.264 RTP");
 int interval=c->timeout/2;if(interval>20)interval=20;if(interval<2)interval=2;
 int64_t keep=now_ms()+(int64_t)interval*1000;
 bool received=false;
 for(;;){
  int first=byte_read(c);
  if(first!='$'||!interleaved(c)){fail_code(c,"Stream", -1);break;}
  int64_t t=now_ms();
  if(c->stats.packets&&!received){received=true;publish(c,"Receiving H.264 RTP");}
  if(t-c->last_video>10000){fail_code(c,"No video packets", -1);break;}
  if(t>=keep){
   status=request(c,"GET_PARAMETER",c->aggregate,"Content-Length: 0\r\n");
   if(status==405||status==501||status==400)status=request(c,"OPTIONS",c->aggregate,"");
   if(status!=200){fail_code(c,"Keepalive",status);break;}
   keep=now_ms()+(int64_t)interval*1000;
  }
 }
 done:
 if(c->fd>=0)close(c->fd);
 free(c);
}
