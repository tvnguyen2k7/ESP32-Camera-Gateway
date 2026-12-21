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
 int fd, pos, end, cseq, pt, channel, rtcp_channel, timeout, response_seq;
 int rtp_fd,rtcp_fd;
 bool udp,transport_seen,transport_valid;
 struct sockaddr_in peer,rtcp_peer;
 char io_error[64];
 bool connection_close, algorithm_explicit, write_failed, read_failed;
 unsigned nc;
 bool have_seq, have_frame, streaming;
 uint16_t seq;
 uint32_t ts;
 uint32_t source_ssrc, receiver_ssrc, base_seq, ext_seq, rr_received, prior_expected, prior_received;
 uint32_t last_sr, sr_ssrc, transit;
 int64_t sr_time, next_rr;
 uint64_t jitter16;
 bool have_source, have_transit, peer_bye, server_end;
 bool have_au, have_idr, au_idr;
 uint32_t au_ts, au_bytes, idr_ts, gop_bytes;
 int64_t start, last_window, last_video, last_udp_poll;
 bool quality_have_au,quality_bad,quality_previous_marker;
 uint32_t quality_ts,clean_gop_bytes;
 bool clean_gop_valid;
 uint32_t window_bytes, window_frames;
 char rx[RX_SIZE], body[BODY_SIZE], packet[PACKET_SIZE];
 char url[URL_SIZE], track[URL_SIZE], base[URL_SIZE], aggregate[URL_SIZE];
 char session[128], realm[192], nonce[256], opaque[192], challenge[1024];
 char qop[8], algorithm[16], auth[16], cnonce[17];
 char req[4096], authorization[2304];
 diag_stats_t stats;
 const camera_config_t *cfg;
} conn_t;

static portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
static diag_stats_t published={.state="Waiting for Wi-Fi/config"};
/* Written only by the diagnostic task, copied to the HTTP task under mux. */
static uint32_t attempts=0, sessions=0, auth_rejects=0, longest_session=0, failure_streak=0;
static char last_error[112]="None";
static uint32_t server_requests=0,control_errors=0;
static uint32_t framing_errors=0,resync_ok=0,resync_failed=0,resync_bytes=0,last_resync_skip=0,last_bad_byte=0;
static bool auto_udp=true;
static uint32_t udp_attempts,udp_sessions,tcp_attempts,tcp_sessions,udp_fallbacks;
static char fallback_reason[112]="None";
static char last_server_method[24]="None";
static void history(diag_stats_t *s){
 s->udp_attempts=udp_attempts;s->udp_sessions=udp_sessions;s->tcp_attempts=tcp_attempts;s->tcp_sessions=tcp_sessions;s->udp_fallbacks=udp_fallbacks;
 snprintf(s->fallback_reason,sizeof(s->fallback_reason),"%s",fallback_reason);
 s->attempts=attempts;s->sessions=sessions;s->auth_rejects=auth_rejects;
 s->longest_session=longest_session;s->server_requests=server_requests;s->control_errors=control_errors;
 s->framing_errors=framing_errors;s->resync_ok=resync_ok;s->resync_failed=resync_failed;
 s->resync_bytes=resync_bytes;s->last_resync_skip=last_resync_skip;s->last_bad_byte=last_bad_byte;
 snprintf(s->last_server_method,sizeof(s->last_server_method),"%s",last_server_method);
 snprintf(s->last_error,sizeof(s->last_error),"%s",last_error);
}
static void publish(conn_t *c, const char *state) {
 if(state) snprintf(c->stats.state,sizeof(c->stats.state),"%s",state);
 if(c->stats.seconds>longest_session)longest_session=c->stats.seconds;
 uint64_t expected=(uint64_t)c->stats.packets+c->stats.gaps;
 c->stats.gap_permille=expected?(uint32_t)((uint64_t)c->stats.gaps*1000/expected):0;
 if(c->stats.seconds){
  c->stats.avg_kbps=(uint32_t)((uint64_t)c->stats.bytes*8/(1000ULL*c->stats.seconds));
  c->stats.avg_fps_x10=(uint32_t)((uint64_t)c->stats.frames*10/c->stats.seconds);
 }
 history(&c->stats);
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
 history(&published);
 snprintf(published.state,sizeof(published.state),"%s",state);
 portEXIT_CRITICAL(&mux);
}
static int64_t now_ms(void){return esp_timer_get_time()/1000;}
static int udp_wait(conn_t *c,int ms,bool writing);
static int poll_stream(conn_t *c,int ms);
/* Preserve a partially received RTSP/TCP frame across transient recv timeouts.
 * EOF, reset and a sustained stall have different diagnostic messages. */
/* A lookahead can span TCP recv() calls without losing bytes. The
 * existing RX buffer is compacted only when more bytes are needed. */
static bool ensure_bytes(conn_t *c,size_t need,int64_t deadline){
 if(need>sizeof(c->rx))return false;
 if((size_t)(c->end-c->pos)>=need)return true;
 if(c->pos){int n=c->end-c->pos;memmove(c->rx,c->rx+c->pos,(size_t)n);c->pos=0;c->end=n;}
 while((size_t)c->end<need){
  if(now_ms()>=deadline){
   snprintf(c->io_error,sizeof(c->io_error),"TCP receive deadline");c->read_failed=true;return false;
  }
  /* A split RTSP header/body must not starve the UDP sockets. Select on
   * the network even if an incomplete RTSP prefix is already buffered. */
  if(c->udp&&c->streaming){
   int ready=udp_wait(c,100,false);
   if(ready==0||(ready<0&&errno==EINTR))continue;
   if(ready<0){snprintf(c->io_error,sizeof(c->io_error),"UDP/control select errno %d",errno);c->read_failed=true;return false;}
  }
  int n=recv(c->fd,c->rx+c->end,sizeof(c->rx)-(size_t)c->end,0);
  if(n>0){c->end+=n;c->io_error[0]=0;continue;}
  c->read_failed=true;
  if(n==0){snprintf(c->io_error,sizeof(c->io_error),"TCP peer closed");return false;}
  int e=errno;
  if(e==EAGAIN||e==EWOULDBLOCK||e==EINTR||e==ETIMEDOUT){
   if(now_ms()<deadline){c->read_failed=false;continue;}
   snprintf(c->io_error,sizeof(c->io_error),"TCP receive deadline");
  }else if(e==ECONNRESET)snprintf(c->io_error,sizeof(c->io_error),"TCP peer reset (errno %d)",e);
  else snprintf(c->io_error,sizeof(c->io_error),"TCP recv errno %d",e);
  return false;
 }
 return true;
}
static int refill(conn_t *c){
 return ensure_bytes(c,1,now_ms()+12000)?c->end-c->pos:-1;
}
static int byte_read(conn_t *c) {
 if(c->pos==c->end){
  if(refill(c)<0)return -1;
 }
 return (unsigned char)c->rx[c->pos++];
}
static bool read_exact(conn_t *c, void *out, size_t n){
 unsigned char *dst=out;
 while(n){
  if(c->pos==c->end){
   if(refill(c)<0)return false;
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
  if(n+1>=cap){snprintf(c->io_error,sizeof(c->io_error),"RTSP line exceeds buffer");return false;}
  if(b!='\r'&&b!='\t'&&(b<32||b>126)){snprintf(c->io_error,sizeof(c->io_error),"Non-text byte in RTSP line 0x%02x",(unsigned)b);return false;}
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
static bool send_bytes(conn_t *c,const void *data,size_t left){
 const unsigned char *p=data;
 int64_t deadline=now_ms()+3000;
 while(left){
  if(c->udp&&c->streaming){
   if(now_ms()>=deadline){c->write_failed=true;snprintf(c->io_error,sizeof(c->io_error),"RTSP send deadline");return false;}
   int ready=udp_wait(c,100,true);
   if(!ready||(ready<0&&errno==EINTR))continue;
   if(ready<0){c->write_failed=true;snprintf(c->io_error,sizeof(c->io_error),"RTSP send select errno %d",errno);return false;}
  }
  int n=send(c->fd,p,left,0);
  if(n<0&&c->udp&&c->streaming&&(errno==EAGAIN||errno==EWOULDBLOCK))continue;
  if(n<0&&errno==EINTR)continue;
  if(n<=0){c->write_failed=true;snprintf(c->io_error,sizeof(c->io_error),"TCP send errno %d",n<0?errno:0);return false;}
  p+=n;left-=(size_t)n;
 }
 return true;
}
static uint16_t be16(const unsigned char *p){return (uint16_t)((p[0]<<8)|p[1]);}
static uint32_t be32(const unsigned char *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void put32(unsigned char *p,uint32_t v){p[0]=(unsigned char)(v>>24);p[1]=(unsigned char)(v>>16);p[2]=(unsigned char)(v>>8);p[3]=(unsigned char)v;}
/* Inspect the interleaved header before committing its announced length.
 * During recovery demand the negotiated video channel, payload type, same
 * SSRC and plausible sequence. Random '$' bytes inside H.264 are not enough. */
static bool valid_boundary(conn_t *c,bool recovering,int64_t deadline){
 if(!ensure_bytes(c,4,deadline))return false;
 const unsigned char *p=(const unsigned char*)c->rx+c->pos;
 if(p[0]!='$')return false;
 unsigned ch=p[1],n=be16(p+2);
 if(ch==(unsigned)c->channel){
  if(n<12||(recovering&&n>PACKET_SIZE))return false;
  if(!ensure_bytes(c,16,deadline))return false;
  p=(const unsigned char*)c->rx+c->pos;
  if((p[4]>>6)!=2||(p[5]&127)!=c->pt||12U+(p[4]&15U)*4U>n)return false;
  if(recovering){
   if(!c->have_source||be32(p+12)!=c->source_ssrc)return false;
   int16_t delta=(int16_t)(be16(p+6)-(uint16_t)c->ext_seq);
   if(delta<-100||delta>3000)return false;
  }
  return true;
 }
 if(recovering)return false;
 if(ch==(unsigned)c->rtcp_channel){
  if(n<4||!ensure_bytes(c,8,deadline))return false;
  p=(const unsigned char*)c->rx+c->pos;
  return (p[4]>>6)==2&&p[5]>=192&&p[5]<=223&&((unsigned)be16(p+6)+1U)*4U<=n;
 }
 /* An unexpected channel is only consumed if its header is RTP/RTCP-like. */
 if(n<4||!ensure_bytes(c,8,deadline))return false;
 p=(const unsigned char*)c->rx+c->pos;
 return (p[4]>>6)==2;
}
static bool control_boundary(conn_t *c,int64_t deadline){
 static const char *const prefixes[]={"RTSP/1.0 ","OPTIONS ","GET_PARAMETER ","SET_PARAMETER ","TEARDOWN ","ANNOUNCE ","REDIRECT ","DESCRIBE ","SETUP ","PLAY ","PAUSE ","RECORD "};
 if(!ensure_bytes(c,1,deadline))return false;
 char first=c->rx[c->pos];
 for(unsigned i=0;i<sizeof(prefixes)/sizeof(prefixes[0]);i++){
  if(first!=prefixes[i][0])continue;
  size_t n=strlen(prefixes[i]);
  if(!ensure_bytes(c,n,deadline))return false;
  if(!memcmp(c->rx+c->pos,prefixes[i],n))return true;
 }
 return false;
}
static bool recover_boundary(conn_t *c,unsigned first){
 framing_errors++;last_bad_byte=first;last_resync_skip=0;
 int64_t deadline=now_ms()+5000;
 uint32_t skipped=0;
 /* Keep the unread candidate in RX for the ordinary parser. Limit time and
  * bytes, so a dead or corrupt camera cannot leave the task spinning. */
 while(skipped<65536&&now_ms()<deadline&&!c->read_failed&&!c->write_failed){
  if(!ensure_bytes(c,1,deadline))break;
  if(c->rx[c->pos]=='$'&&valid_boundary(c,true,deadline)){
   resync_ok++;resync_bytes+=skipped;last_resync_skip=skipped;
   c->io_error[0]=0;
   /* Do not count an access unit/GOP spanning corrupt bytes as complete. */
   c->have_au=false;c->have_idr=false;c->have_frame=false;c->gop_bytes=0;
   snprintf(last_error,sizeof(last_error),"TCP framing recovered; skipped %lu bytes",(unsigned long)skipped);
   publish(c,"Receiving H.264 RTP");
   return true;
  }
  if(c->read_failed)break;
  c->pos++;skipped++;
 }
 resync_failed++;resync_bytes+=skipped;last_resync_skip=skipped;
 if(!c->read_failed&&!c->write_failed)snprintf(c->io_error,sizeof(c->io_error),"RTP resync could not find frame");
 return false;
}
static void rtcp_receive(conn_t *c,const unsigned char *p,size_t len){
 c->stats.rtcp_rx++;
 while(len>=4&&(p[0]>>6)==2){
  size_t n=((size_t)be16(p+2)+1)*4;
  if(n>len)break;
  if(p[1]==200&&n>=28){
   c->sr_ssrc=be32(p+4);
   c->last_sr=(be32(p+8)<<16)|(be32(p+12)>>16);
   c->sr_time=now_ms();c->stats.rtcp_sr++;
  }else if(p[1]==203){
   for(unsigned i=0;i<(p[0]&31)&&8+4*i<=n;i++){
    if(c->have_source&&be32(p+4+4*i)==c->source_ssrc)c->peer_bye=true;
   }
  }
  p+=n;len-=n;
 }
}
/* Single H.264 source on the SETUP-negotiated RTCP channel.
 * Report RR + SDES CNAME, with interval loss, highest sequence, jitter,
 * and last SR/DLSR. TCP is ordered; discontinuities reset source tracking. */
static void rr_track(conn_t *c,uint32_t source,uint16_t seq,uint32_t timestamp,int64_t now){
 int16_t delta=(int16_t)(seq-(uint16_t)c->ext_seq);
 if(!c->have_source||source!=c->source_ssrc||delta>3000||delta<-100){
  if(c->have_source){if(source!=c->source_ssrc)c->stats.source_changes++;else c->stats.seq_resets++;}
  c->have_frame=false;c->have_au=false;c->have_idr=false;c->gop_bytes=0;
  c->have_source=true;c->source_ssrc=source;c->base_seq=c->ext_seq=seq;
  c->rr_received=1;c->prior_expected=c->prior_received=0;
  c->have_transit=false;c->jitter16=0;c->next_rr=now+1000;
 }else{
  if(delta>0){c->ext_seq+=(uint16_t)delta;if(delta>1){unsigned gap=(unsigned)delta-1;c->stats.gap_events++;c->stats.gaps+=gap;if(gap>c->stats.largest_gap)c->stats.largest_gap=gap;}}
  else if(delta==0)c->stats.duplicates++;
  else c->stats.out_of_order++;
  c->rr_received++;
 }
 uint32_t transit=(uint32_t)((uint64_t)now*90)-timestamp;
 if(c->have_transit){
  int64_t d=(int32_t)(transit-c->transit);
  if(d<0)d=-d;
  c->jitter16=(uint64_t)((int64_t)c->jitter16+d-(int64_t)((c->jitter16+8)>>4));
 }
 c->transit=transit;c->have_transit=true;
}
static bool rtcp_report(conn_t *c,int64_t now){
 unsigned char b[80]={0};
 unsigned char *p=b+4;
 uint32_t expected=c->ext_seq-c->base_seq+1,ei=expected-c->prior_expected,ri=c->rr_received-c->prior_received;
 int64_t lost=(int64_t)expected-c->rr_received,li=(int64_t)ei-ri;
 unsigned fraction=ei&&li>0?(unsigned)((li*256)/ei):0;
 if(fraction>255)fraction=255;
 if(lost>8388607)lost=8388607;
 if(lost<-8388608)lost=-8388608;
 p[0]=0x81;p[1]=201;p[3]=7;put32(p+4,c->receiver_ssrc);put32(p+8,c->source_ssrc);
 put32(p+12,((uint32_t)fraction<<24)|((uint32_t)lost&0xffffff));
 put32(p+16,c->ext_seq);put32(p+20,(uint32_t)(c->jitter16>>4));
 if(c->sr_time&&c->sr_ssrc==c->source_ssrc){
  put32(p+24,c->last_sr);
  put32(p+28,(uint32_t)((now-c->sr_time)*65536/1000));
 }
 unsigned char *s=p+32;
 char cname[24];int cn=snprintf(cname,sizeof(cname),"mq-%08lx",(unsigned long)c->receiver_ssrc);
 size_t sn=(size_t)(10+cn+1+3)&~(size_t)3;
 s[0]=0x81;s[1]=202;s[3]=(unsigned char)(sn/4-1);put32(s+4,c->receiver_ssrc);
 s[8]=1;s[9]=(unsigned char)cn;memcpy(s+10,cname,(size_t)cn);
 size_t total=32+sn;
 b[0]='$';b[1]=(unsigned char)c->rtcp_channel;b[2]=(unsigned char)(total>>8);b[3]=(unsigned char)total;
 if(c->udp){
  c->next_rr=now+5000;
  if(!c->rtcp_peer.sin_port)return true;
  if(sendto(c->rtcp_fd,p,total,0,(struct sockaddr*)&c->rtcp_peer,sizeof(c->rtcp_peer))!=(ssize_t)total){c->stats.udp_rr_errors++;publish(c,NULL);return true;}
 }else if(!send_bytes(c,b,total+4))return false;
 c->prior_expected=expected;c->prior_received=c->rr_received;
 c->stats.rtcp_tx++;c->next_rr=now+5000;
 publish(c,NULL);
 return true;
}
static void update_rates(conn_t *c,int64_t t){
 if(!c->start)return;
 c->stats.seconds=(uint32_t)((t-c->start)/1000);
 int64_t elapsed=t-c->last_window;
 if(elapsed>=1000){
  c->stats.kbps=(uint32_t)((uint64_t)c->window_bytes*8/elapsed);
  c->stats.fps_x10=(uint32_t)((uint64_t)c->window_frames*10000/elapsed);
  if(c->stats.kbps>c->stats.peak_kbps)c->stats.peak_kbps=c->stats.kbps;
  c->window_bytes=0;c->window_frames=0;c->last_window=t;
  publish(c,NULL);
 }
}
/* Inspect compressed H.264 only; no decoded image or full-frame allocation.
 * These sizes help choose a future HLS buffer. Count IDR access units, not fragments. */
/* Parse only bounded SPS RBSP fields needed for profile/size. No decoder,
 * no full picture/GOP allocation. Reject malformed/truncated SPS. */
typedef struct {const unsigned char *p;size_t n,bit;bool bad;} sps_bits_t;
static unsigned sps_bits(sps_bits_t *b,unsigned count){
 unsigned v=0;
 if(count>31||b->bit+count>b->n*8){b->bad=true;return 0;}
 for(unsigned i=0;i<count;i++,b->bit++)v=(v<<1)|((b->p[b->bit/8]>>(7-b->bit%8))&1);
 return v;
}
static uint32_t sps_ue(sps_bits_t *b){
 unsigned z=0;
 while(!b->bad&&!sps_bits(b,1)){if(++z>24){b->bad=true;return 0;}}
 if(b->bad)return 0;
 return ((1U<<z)-1)+sps_bits(b,z);
}
static int32_t sps_se(sps_bits_t *b){
 uint32_t u=sps_ue(b);return (u&1)?(int32_t)((u+1)/2):-(int32_t)(u/2);
}
static bool sps_probe(conn_t *c,const unsigned char *nal,size_t n){
 if(n<5||n>256||(nal[0]&31)!=7||(nal[0]&128))return false;
 unsigned char rbsp[256];size_t j=0;unsigned zeros=0;
 for(size_t i=1;i<n;i++){
  if(zeros>=2&&nal[i]==3){if(i+1>=n||nal[i+1]>3)return false;zeros=0;continue;}
  rbsp[j++]=nal[i];zeros=nal[i]==0?zeros+1:0;
 }
 sps_bits_t b={.p=rbsp,.n=j};
 unsigned profile=sps_bits(&b,8),constraints=sps_bits(&b,8),level=sps_bits(&b,8);
 if(sps_ue(&b)>31)return false;
 unsigned chroma=1,separate=0;
 switch(profile){
 case 100:case 110:case 122:case 244:case 44:case 83:case 86:case 118:case 128:case 138:case 139:case 134:case 135:case 144:
  chroma=sps_ue(&b);if(chroma>3)return false;
  if(chroma==3)separate=sps_bits(&b,1);
  if(sps_ue(&b)>6||sps_ue(&b)>6)return false;
  sps_bits(&b,1);
  if(sps_bits(&b,1)){
   for(unsigned i=0;i<(chroma==3?12U:8U)&&!b.bad;i++){
    if(sps_bits(&b,1)){
     int last=8,next=8;
     for(unsigned k=0;k<(i<6?16U:64U)&&!b.bad;k++){
      if(next){int delta=sps_se(&b);next=(last+delta)%256;if(next<0)next+=256;}
      if(next)last=next;
     }
    }
   }
  }
  break;
 default:break;
 }
 if(sps_ue(&b)>12)return false; /* log2_max_frame_num_minus4 */
 unsigned poc=sps_ue(&b);
 if(poc==0){if(sps_ue(&b)>12)return false;}
 else if(poc==1){
  sps_bits(&b,1);sps_se(&b);sps_se(&b);
  unsigned cycle=sps_ue(&b);if(cycle>255)return false;
  for(unsigned i=0;i<cycle&&!b.bad;i++)sps_se(&b);
 }else if(poc!=2)return false;
 sps_ue(&b);sps_bits(&b,1);
 unsigned w=sps_ue(&b),h=sps_ue(&b);
 if(w>511||h>511)return false;
 unsigned frame=sps_bits(&b,1);if(!frame)sps_bits(&b,1);
 sps_bits(&b,1);
 unsigned left=0,right=0,top=0,bottom=0;
 if(sps_bits(&b,1)){left=sps_ue(&b);right=sps_ue(&b);top=sps_ue(&b);bottom=sps_ue(&b);}
 unsigned ca=separate?0:chroma;
 unsigned crop_x=ca==1||ca==2?2:1,crop_y=(ca==1?2:1)*(2-frame);
 unsigned width=(w+1)*16,height=(2-frame)*(h+1)*16;
 uint64_t dx=(uint64_t)crop_x*(left+(uint64_t)right),dy=(uint64_t)crop_y*(top+(uint64_t)bottom);
 if(b.bad||dx>=width||dy>=height)return false;
 c->stats.video_width=width-(unsigned)dx;c->stats.video_height=height-(unsigned)dy;
 c->stats.h264_profile=profile;c->stats.h264_constraints=constraints;c->stats.h264_level=level;
 c->stats.sps_parsed++;
 return true;
}
static void sdp_sps_probe(conn_t *c,const char *v){
 /* sprop-parameter-sets are comma-separated Base64 NAL units. */
 while(*v&&*v!=';'&&!isspace((unsigned char)*v)){
  size_t len=strcspn(v,",; \t");
  if(!len||len>344)return;
  unsigned char encoded[348],decoded[256];memcpy(encoded,v,len);
  size_t padded=len;while(padded%4)encoded[padded++]='=';
  size_t n=0;
  if(!mbedtls_base64_decode(decoded,sizeof(decoded),&n,encoded,padded)&&n&&(decoded[0]&31)==7)sps_probe(c,decoded,n);
  v+=len;if(*v!=',')break;v++;
 }
}
static void nal_seen(conn_t *c,unsigned type){
 if(type==5)c->au_idr=true;
 else if(type==7)c->stats.sps++;
 else if(type==8)c->stats.pps++;
}
static void h264_probe(conn_t *c,const unsigned char *p,size_t kept,size_t payload,uint32_t ts,bool marker){
 if(!c->have_au||c->au_ts!=ts){
  c->have_au=true;c->au_ts=ts;c->au_bytes=0;c->au_idr=false;
 }
 bool was_idr=c->au_idr;
 unsigned type=p[0]&31;
 if(type>=1&&type<=23){nal_seen(c,type);if(type==7&&kept==payload)sps_probe(c,p,kept);}
 else if(type==24){
  size_t i=1;
  while(i+2<=kept){
   size_t n=be16(p+i);i+=2;
   if(!n||n>kept-i){c->stats.bad_nal++;break;}
   nal_seen(c,p[i]&31);if((p[i]&31)==7)sps_probe(c,p+i,n);i+=n;
  }
 }else if(type==28&&kept>=2){if(p[1]&128)nal_seen(c,p[1]&31);}
 else c->stats.other_nal++;
 if(c->au_idr&&!was_idr){
  if(c->have_idr){
   uint32_t d=ts-c->idr_ts;
   if(d>0&&d<90000U*120){
    uint32_t ms=d/90;
    c->stats.idr_interval_ms=ms;
    if(ms>c->stats.max_idr_interval_ms)c->stats.max_idr_interval_ms=ms;
    if(c->gop_bytes>c->stats.max_gop_bytes)c->stats.max_gop_bytes=c->gop_bytes;
   }
  }
  c->stats.idr_frames++;c->have_idr=true;c->idr_ts=ts;
  /* SPS/PPS packets preceding the IDR can share its timestamp. */
  c->gop_bytes=c->au_bytes;
 }
 c->au_bytes+=(uint32_t)payload;
 if(c->have_idr)c->gop_bytes+=(uint32_t)payload;
 if(c->au_bytes>c->stats.max_au_bytes)c->stats.max_au_bytes=c->au_bytes;
 if(marker)c->stats.last_au_bytes=c->au_bytes;
}
/* Marker-based frame quality: count only AUs whose observed RTP sequence
 * is contiguous, beginning after a known previous marker. Conservative:
 * a gap, late packet, source change or missing marker invalidates the AU.
 * This is NOT an H.264 decode/bitstream integrity check. */
static void quality_track(conn_t *c,uint32_t ts,bool marker,bool contiguous){
 if(!c->quality_have_au||ts!=c->quality_ts){
  if(c->quality_have_au&&!c->quality_previous_marker)c->stats.incomplete_aus++;
  c->quality_bad=!c->quality_have_au||!c->quality_previous_marker||!contiguous;
  c->quality_have_au=true;c->quality_ts=ts;c->quality_previous_marker=false;
 }else if(!contiguous)c->quality_bad=true;
 if(marker&&!c->quality_previous_marker){
  if(c->quality_bad)c->stats.damaged_aus++;else c->stats.contiguous_aus++;
  c->quality_previous_marker=true;
 }
}
static bool rtp_packet(conn_t *c,size_t n,size_t kept){
 if(n<12){c->stats.bad_rtp++;return true;}
 const unsigned char *p=(const unsigned char*)c->packet;
 if((p[0]>>6)!=2||(p[1]&127)!=c->pt){c->stats.bad_rtp++;return true;}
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
 uint32_t source=be32(p+8),ts=be32(p+4);
 int64_t t=now_ms();
 bool contiguous=c->have_source&&source==c->source_ssrc&&(uint16_t)(c->ext_seq+1)==sq&&n==kept;
 if(!contiguous||(c->quality_have_au&&ts!=c->quality_ts&&!c->quality_previous_marker))c->clean_gop_valid=false;
 if(c->stats.packets){
  uint32_t idle=(uint32_t)(t-c->last_video);
  if(idle>c->stats.max_rtp_idle_ms)c->stats.max_rtp_idle_ms=idle;
 }
 c->stats.last_rtp_seq=sq;c->stats.last_rtp_size=n;
 quality_track(c,ts,(p[1]&128)!=0,contiguous);
 rr_track(c,source,sq,ts,t);
 c->stats.source_ssrc=c->source_ssrc;
 if(n!=kept)c->stats.truncated_rtp++;
 size_t inspect=kept-off;if(inspect>payload)inspect=payload;
 if(inspect)h264_probe(c,p+off,inspect,payload,be32(p+4),(p[1]&128)!=0);
 c->stats.packets++;
 if(c->udp)c->stats.udp_rtp++;
 c->stats.bytes+=(uint32_t)payload;
 c->window_bytes+=(uint32_t)payload;
 if(n>c->stats.biggest_packet)c->stats.biggest_packet=n;
 if((p[1]&128)&&(!c->have_frame||c->ts!=ts)){
  /* Count completed sequence-contiguous IDRs/GOPs separately. Bytes are
   * received RTP H.264 payload, not actual MPEG-TS segment sizes. */
  if(c->quality_bad){c->clean_gop_valid=false;if(c->au_idr)c->stats.damaged_idrs++;}
  else if(c->au_idr){
   c->stats.contiguous_idrs++;
   if(c->au_bytes>c->stats.max_contiguous_idr_bytes)c->stats.max_contiguous_idr_bytes=c->au_bytes;
   if(c->clean_gop_valid){c->stats.contiguous_gops++;if(c->clean_gop_bytes>c->stats.max_contiguous_gop_bytes)c->stats.max_contiguous_gop_bytes=c->clean_gop_bytes;}
   c->clean_gop_valid=true;c->clean_gop_bytes=c->au_bytes;
  }else if(c->clean_gop_valid)c->clean_gop_bytes+=c->au_bytes;
  c->stats.frames++;c->window_frames++;c->ts=ts;c->have_frame=true;
 }
 c->last_video=now_ms();
 update_rates(c,c->last_video);
 return true;
}
static bool interleaved(conn_t *c){
 unsigned char h[3];
 if(!read_exact(c,h,3))return false;
 unsigned n=be16(h+1);
 size_t kept=n>sizeof(c->packet)?sizeof(c->packet):n;
 if(!read_exact(c,c->packet,kept)||!read_exact(c,NULL,n-kept))return false;
 if(!c->streaming)return true;
 if(h[0]==c->rtcp_channel){if(n==kept)rtcp_receive(c,(const unsigned char*)c->packet,n);return true;}
 if(h[0]!=c->channel){c->stats.other_channel++;return true;}
 return rtp_packet(c,n,kept);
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
static void new_nonce(conn_t *c,const char *nonce){
 if(strcmp(c->nonce,nonce)||!c->cnonce[0]){
  snprintf(c->nonce,sizeof(c->nonce),"%s",nonce);
  c->nc=0;
  snprintf(c->cnonce,sizeof(c->cnonce),"%08lx%08lx",(unsigned long)esp_random(),(unsigned long)esp_random());
 }
}
static bool choose_auth(conn_t *c){
 const char *s=c->challenge;
 if(!strncasecmp(s,"Basic",5)){strcpy(c->auth,"Basic");return true;}
 if(strncasecmp(s,"Digest",6))return false;
 s+=6;
 char nonce[sizeof(c->nonce)];
 if(!param(s,"realm",c->realm,sizeof(c->realm))||!param(s,"nonce",nonce,sizeof(nonce))||!nonce[0])return false;
 new_nonce(c,nonce);
 param(s,"opaque",c->opaque,sizeof(c->opaque));
 c->algorithm_explicit=param(s,"algorithm",c->algorithm,sizeof(c->algorithm));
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
 char tmp[1536],ha1[33],ha2[33],response[33],nc[9];
 const char *cnonce=c->cnonce;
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
  "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", response=\"%s\"",
  cfg->user,c->realm,c->nonce,uri,response);
 if(n<0||n>=(int)sizeof(c->authorization))return false;
 if(c->algorithm_explicit)n+=snprintf(c->authorization+n,sizeof(c->authorization)-(size_t)n,", algorithm=%s",c->algorithm);
 if(n<0||n>=(int)sizeof(c->authorization))return false;
 if(c->qop[0])n+=snprintf(c->authorization+n,sizeof(c->authorization)-(size_t)n,", qop=auth, nc=%s, cnonce=\"%s\"",nc,cnonce);
 else if(!strcasecmp(c->algorithm,"MD5-sess"))n+=snprintf(c->authorization+n,sizeof(c->authorization)-(size_t)n,", cnonce=\"%s\"",cnonce);
 if(n<0||n>=(int)sizeof(c->authorization))return false;
 if(c->opaque[0])n+=snprintf(c->authorization+n,sizeof(c->authorization)-(size_t)n,", opaque=\"%s\"",c->opaque);
 if(n<0||n+2>=(int)sizeof(c->authorization))return false;
 memcpy(c->authorization+n,"\r\n",3);
 return true;
}
/* Select only when no bytes are already buffered. A quiet control socket must
 * never stop the RTP receive loop while a keepalive reply is outstanding. */
static int readable(conn_t *c,int ms){
 if(c->pos<c->end)return 1;
 fd_set rd;FD_ZERO(&rd);FD_SET(c->fd,&rd);
 struct timeval tv={.tv_sec=ms/1000,.tv_usec=(ms%1000)*1000};
 return select(c->fd+1,&rd,NULL,NULL,&tv);
}
/* Bind consecutive unicast UDP ports to the same interface as RTSP. */
static bool udp_open(conn_t *c){
 struct sockaddr_in local={0};socklen_t n=sizeof(local);
 if(getsockname(c->fd,(struct sockaddr*)&local,&n)<0||local.sin_family!=AF_INET)return false;
 n=sizeof(c->peer);
 if(getpeername(c->fd,(struct sockaddr*)&c->peer,&n)<0||c->peer.sin_family!=AF_INET)return false;
 c->rtcp_peer=c->peer;c->rtcp_peer.sin_port=0;
 for(unsigned i=0;i<16;i++){
  unsigned port=49152+2*(esp_random()%8191);
  int a=socket(AF_INET,SOCK_DGRAM,0),b=socket(AF_INET,SOCK_DGRAM,0);
  bool ok=false;
  if(a>=0&&b>=0){
   local.sin_port=htons((uint16_t)port);
   if(bind(a,(struct sockaddr*)&local,sizeof(local))==0){
    local.sin_port=htons((uint16_t)(port+1));
    if(bind(b,(struct sockaddr*)&local,sizeof(local))==0&&fcntl(a,F_SETFL,O_NONBLOCK)==0&&fcntl(b,F_SETFL,O_NONBLOCK)==0)ok=true;
   }
  }
  if(ok){c->rtp_fd=a;c->rtcp_fd=b;c->stats.udp_local_rtp=port;c->stats.udp_local_rtcp=port+1;return true;}
  if(a>=0)close(a);
  if(b>=0)close(b);
 }
 return false;
}
static const char *transport_param(const char *v,const char *key){
 size_t len=strlen(key);
 while((v=strchr(v,';'))!=NULL){
  v++;
  while(*v==' '||*v=='\t')v++;
  if(!strncasecmp(v,key,len)&&v[len]=='=')return v+len+1;
 }
 return NULL;
}
static bool port_pair(const char *t,unsigned *a,unsigned *b){
 if(!t||!isdigit((unsigned char)*t))return false;
 char *end=NULL;unsigned long first=strtoul(t,&end,10),second=first+1;
 if(*end=='-'){t=end+1;if(!isdigit((unsigned char)*t))return false;second=strtoul(t,&end,10);}
 if(!first||first>65535||!second||second>65535||(*end&&*end!=';'&&*end!=' '&&*end!='\t'))return false;
 *a=(unsigned)first;*b=(unsigned)second;return true;
}
static bool udp_transport(conn_t *c,const char *v){
 size_t n=strcspn(v,"; \t");
 if(!((n==7&&!strncasecmp(v,"RTP/AVP",7))||(n==11&&!strncasecmp(v,"RTP/AVP/UDP",11))))return false;
 if(strchr(v,',')||strstr(v,"multicast")||transport_param(v,"interleaved"))return false;
 unsigned a,b;
 const char *client=transport_param(v,"client_port"),*server=transport_param(v,"server_port");
 if(client&&(!port_pair(client,&a,&b)||a!=c->stats.udp_local_rtp||b!=c->stats.udp_local_rtcp))return false;
 if(server){
  if(!port_pair(server,&a,&b))return false;
  c->stats.udp_server_rtp=a;c->stats.udp_server_rtcp=b;c->rtcp_peer.sin_port=htons((uint16_t)b);
 }
 return true;
}
static void udp_receive(conn_t *c,int fd,bool rtcp){
 unsigned count=0;
 const unsigned limit=rtcp?8:48;
 for(;count<limit;count++){
  struct sockaddr_in from={0};socklen_t len=sizeof(from);
  ssize_t n=recvfrom(fd,c->packet,sizeof(c->packet),0,(struct sockaddr*)&from,&len);
  if(n<0){if(errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR)c->stats.udp_errors++;break;}
  if(from.sin_family!=AF_INET||from.sin_addr.s_addr!=c->peer.sin_addr.s_addr){c->stats.udp_foreign++;continue;}
  if(n>=(ssize_t)sizeof(c->packet)){c->stats.truncated_rtp++;continue;}
  if(rtcp){
   if(n<4||((unsigned char)c->packet[0]>>6)!=2||(unsigned char)c->packet[1]<192||(unsigned char)c->packet[1]>223){c->stats.udp_errors++;continue;}
   c->rtcp_peer.sin_port=from.sin_port;c->stats.udp_server_rtcp=ntohs(from.sin_port);
   c->stats.udp_rtcp++;rtcp_receive(c,(const unsigned char*)c->packet,(size_t)n);
  }else{
   uint32_t old=c->stats.packets;
   rtp_packet(c,(size_t)n,(size_t)n);
   if(c->stats.packets!=old){
    c->stats.udp_server_rtp=ntohs(from.sin_port);
    if(!c->rtcp_peer.sin_port&&ntohs(from.sin_port)<65535){c->stats.udp_server_rtcp=ntohs(from.sin_port)+1;c->rtcp_peer.sin_port=htons((uint16_t)c->stats.udp_server_rtcp);}
   }
  }
 }
 if(!rtcp){
  if(count>c->stats.udp_max_batch)c->stats.udp_max_batch=count;
  if(count==limit)c->stats.udp_full_batches++;
 }
}
/* One cooperative socket pump, including while a control response is
 * split across TCP reads or a control write temporarily blocks. */
static int udp_wait(conn_t *c,int ms,bool writing){
 fd_set rd,wr;FD_ZERO(&rd);FD_ZERO(&wr);
 if(writing)FD_SET(c->fd,&wr);else FD_SET(c->fd,&rd);
 FD_SET(c->rtp_fd,&rd);FD_SET(c->rtcp_fd,&rd);
 int max=c->fd;if(c->rtp_fd>max)max=c->rtp_fd;if(c->rtcp_fd>max)max=c->rtcp_fd;
 struct timeval tv={.tv_sec=ms/1000,.tv_usec=(ms%1000)*1000};
 int rc=select(max+1,&rd,writing?&wr:NULL,NULL,&tv);
 if(rc<0)return rc;
 int64_t t=now_ms();
 if(c->last_udp_poll){
  uint32_t gap=(uint32_t)(t-c->last_udp_poll);
  if(gap>c->stats.udp_max_poll_ms)c->stats.udp_max_poll_ms=gap;
 }
 c->last_udp_poll=t;
 if(FD_ISSET(c->rtp_fd,&rd))udp_receive(c,c->rtp_fd,false);
 if(FD_ISSET(c->rtcp_fd,&rd))udp_receive(c,c->rtcp_fd,true);
 t=now_ms();
 if(c->have_source&&t>=c->next_rr)rtcp_report(c,t);
 return writing?FD_ISSET(c->fd,&wr):FD_ISSET(c->fd,&rd);
}
static int poll_stream(conn_t *c,int ms){
 if(!c->udp)return readable(c,ms);
 bool buffered=c->pos<c->end;
 int ready=udp_wait(c,buffered?0:ms,false);
 if(ready<0)return ready;
 return buffered||ready;
}
static int control_error(conn_t *c,const char *reason){
 control_errors++;
 if(!c->io_error[0])snprintf(c->io_error,sizeof(c->io_error),"%s",reason);
 return -1;
}
/* RTSP is bidirectional. Camera keepalive requests must not be parsed as
 * failed responses to our own requests or renew the client's Digest state. */
static int read_response(conn_t *c,int b){
 char line[1024],method[24]="",version[16],extra[2];
 int status=0,server_seq=-1;
 while(b=='\r'||b=='\n')b=byte_read(c);
 if(b<0)return control_error(c,"RTSP start EOF");
 if(!isalpha((unsigned char)b)){
  snprintf(c->io_error,sizeof(c->io_error),"Unexpected control byte 0x%02x",(unsigned)b);
  return control_error(c,"Unexpected control byte");
 }
 if(!read_line(c,line,sizeof(line),b))return control_error(c,"RTSP start line incomplete");
 bool server=false,server_session_ok=true;
 if(!strncmp(line,"RTSP/1.0 ",9)){
  char *e=NULL;long v=strtol(line+9,&e,10);
  if(e==line+9||v<100||v>599||(*e&&*e!=' '))return control_error(c,"Invalid RTSP status line");
  status=(int)v;
  c->challenge[0]=0;c->response_seq=-1;c->connection_close=false;
 }else if(sscanf(line,"%23[A-Z_] %*s %15s %1s",method,version,extra)==2&&!strcmp(version,"RTSP/1.0")){
  server=true;
 }else return control_error(c,"Unrecognized RTSP start line");
 char nextnonce[256]="";
 size_t body_len=0;
 bool have_length=false;
 for(unsigned count=0;;count++){
  if(count>80)return control_error(c,"Too many RTSP headers");
  if(!read_line(c,line,sizeof(line),byte_read(c)))return control_error(c,"RTSP header incomplete");
  if(!line[0])break;
  const char *v;
  if(header(line,"Content-Length",&v)){
   char *end=NULL;unsigned long n=strtoul(v,&end,10);
   while(end&&(*end==' '||*end=='\t'))end++;
   if(!isdigit((unsigned char)v[0])||!end||*end||n>=BODY_SIZE||(have_length&&n!=body_len))return control_error(c,"Invalid RTSP Content-Length");
   body_len=n;have_length=true;
  }else if(header(line,"CSeq",&v)){
   char *end=NULL;long seq=strtol(v,&end,10);
   while(end&&(*end==' '||*end=='\t'))end++;
   if(!isdigit((unsigned char)v[0])||!end||*end||seq<0||seq>2147483647L)return control_error(c,"Invalid RTSP CSeq");
   if(server)server_seq=(int)seq;else c->response_seq=(int)seq;
  }else if(server){
   if(header(line,"Session",&v)){
    size_t n=strcspn(v,"; \t");
    if(c->session[0]&&(n!=strlen(c->session)||memcmp(c->session,v,n)))server_session_ok=false;
   }
  }else if(header(line,"Connection",&v)){
   c->connection_close=!strncasecmp(v,"close",5);
  }else if(header(line,"WWW-Authenticate",&v)){
   if(!c->challenge[0]||!strncasecmp(v,"Digest",6))snprintf(c->challenge,sizeof(c->challenge),"%s",v);
  }else if(header(line,"Authentication-Info",&v)){
   param(v,"nextnonce",nextnonce,sizeof(nextnonce));
  }else if(status==200&&(header(line,"Content-Base",&v)||header(line,"Content-Location",&v))){
   if(!strncmp(v,"rtsp://",7)&&strlen(v)<sizeof(c->base))strcpy(c->base,v);
  }else if(status==200&&header(line,"Session",&v)){
   size_t n=strcspn(v,"; \t");
   if(n>=sizeof(c->session))return control_error(c,"RTSP Session too long");
   memcpy(c->session,v,n);c->session[n]=0;
   const char *t=strstr(v,"timeout=");
   if(t){int sec=atoi(t+8);if(sec>4&&sec<3600)c->timeout=sec;}
  }else if(status==200&&header(line,"Transport",&v)){
   c->transport_seen=true;
   if(c->udp)c->transport_valid=udp_transport(c,v);
   const char *t=strstr(v,"interleaved=");
   if(t){int ch=-1,rtcp=-1;int count=sscanf(t+12,"%d-%d",&ch,&rtcp);if(count>=1&&ch>=0&&ch<255){c->channel=ch;c->rtcp_channel=count==2&&rtcp>=0&&rtcp<=255?rtcp:ch+1;}}
  }
 }
 if(!read_exact(c,c->body,body_len))return control_error(c,"RTSP body incomplete");
 c->body[body_len]=0;
 if(server){
  if(server_seq<0)return control_error(c,"Camera RTSP request missing CSeq");
  server_requests++;
  snprintf(last_server_method,sizeof(last_server_method),"%s",method);
  const char *answer="501 Not Implemented",*public="";
  if(!server_session_ok)answer="454 Session Not Found";
  else if(!strcmp(method,"OPTIONS")){answer="200 OK";public="Public: OPTIONS, GET_PARAMETER, SET_PARAMETER, TEARDOWN\r\n";}
  else if(!strcmp(method,"GET_PARAMETER")||!strcmp(method,"SET_PARAMETER"))answer=body_len?"451 Parameter Not Understood":"200 OK";
  else if(!strcmp(method,"TEARDOWN")&&c->session[0]){answer="200 OK";c->server_end=true;}
  int n=snprintf(c->req,sizeof(c->req),"RTSP/1.0 %s\r\nCSeq: %d\r\n%s%s%s%sContent-Length: 0\r\n\r\n",answer,server_seq,public,c->session[0]?"Session: ":"",c->session,c->session[0]?"\r\n":"");
  if(n<0||n>=(int)sizeof(c->req)||!send_bytes(c,c->req,(size_t)n))return control_error(c,"Camera request reply failed");
  publish(c,NULL);
  return 0;
 }
 if(status>=200&&status<300&&nextnonce[0]&&!strcmp(c->auth,"Digest")&&(c->response_seq<0||c->response_seq==c->cseq))new_nonce(c,nextnonce);
 return status;
}
static int response_read(conn_t *c,int expected){
 int64_t deadline=now_ms()+7000;
 while(now_ms()<deadline){
  int ready=c->udp&&c->streaming?poll_stream(c,500):readable(c,500);
  if(ready<0)return -1;
  if(!ready)continue;
  int b=byte_read(c);
  if(b=='$'){
   if(c->udp){snprintf(c->io_error,sizeof(c->io_error),"Unexpected TCP media in UDP mode");return -1;}
   if(!interleaved(c))return -1;
   continue;
  }
  if(b=='\r'||b=='\n')continue;
  int status=read_response(c,b);
  if(status<0)return status;
  if(status==0)continue;
  if(c->response_seq<0||c->response_seq==expected)return status;
 }
 return -1;
}
static int send_request(conn_t *c,const char *method,const char *uri,const char *extra){
 if(!make_auth(c,method,uri))return -2;
 int n=snprintf(c->req,sizeof(c->req),"%s %s RTSP/1.0\r\nCSeq: %d\r\nUser-Agent: MQ-Camera/0.1.10\r\n%s%s%s%s%s\r\n",
  method,uri,++c->cseq,c->session[0]?"Session: ":"",c->session,c->session[0]?"\r\n":"",c->authorization,extra);
 if(n<0||n>=(int)sizeof(c->req)||!send_bytes(c,c->req,(size_t)n))return -1;
 return c->cseq;
}
static int open_socket(const camera_config_t *cfg);
static bool reopen(conn_t *c){
 if(c->fd>=0)close(c->fd);
 c->fd=open_socket(c->cfg);
 c->pos=c->end=0;c->connection_close=false;c->cseq=0;c->io_error[0]=0;c->write_failed=false;c->read_failed=false;
 c->session[0]=0;c->base[0]=0;
 return c->fd>=0;
}
static bool refresh_auth(conn_t *c,bool had_auth){
 char nonce[sizeof(c->nonce)],stale[16],kind[sizeof(c->auth)];
 snprintf(nonce,sizeof(nonce),"%s",c->nonce);
 snprintf(kind,sizeof(kind),"%s",c->auth);
 param(!strncasecmp(c->challenge,"Digest",6)?c->challenge+6:c->challenge,"stale",stale,sizeof(stale));
 if(!c->cfg->user[0]||!choose_auth(c))return false;
 snprintf(c->stats.auth,sizeof(c->stats.auth),"%s",c->auth);
 return !had_auth||strcmp(kind,c->auth)||strcmp(nonce,c->nonce)||!strcasecmp(stale,"true");
}
static int request(conn_t *c,const char *method,const char *uri,const char *extra){
 bool challenge_seen=false,reopened=false;
 for(int attempt=0;attempt<4;attempt++){
  bool had_auth=c->auth[0]!=0;
  int seq=send_request(c,method,uri,extra);
  int code=seq>0?response_read(c,seq):seq;
  c->stats.last_rtsp_code=code>0?code:0;
  if(code==401){
   if(!refresh_auth(c,had_auth))return 401;
   challenge_seen=true;
   if(c->connection_close&&!strcmp(method,"DESCRIBE")&&!reopened){
    if(!reopen(c))return -1;
    reopened=true;
   }
   continue;
  }
  /* Some cameras close the authentication TCP socket after the challenge
   * without saying Connection: close. Retry DESCRIBE once on a fresh socket. */
  if(code==-1&&challenge_seen&&!reopened&&!strcmp(method,"DESCRIBE")){
   if(!reopen(c))return -1;
   reopened=true;continue;
  }
  return code;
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
  }else if(video&&!strncmp(line,"a=fmtp:",7)){
   const char *sets=strstr(line,"sprop-parameter-sets=");
   if(sets){c->stats.sdp_parameter_sets=1;sdp_sps_probe(c,sets+sizeof("sprop-parameter-sets=")-1);}
  }else if(video&&!strncmp(line,"a=rtpmap:",9)){
   int p=-1;char codec[32];
   if(sscanf(line+9,"%d %31[^/]",&p,codec)==2&&p>=0&&p<128&&!strcasecmp(codec,"H264"))pt=p;
  }
 }
 if(pt<0||!control[0])return false;
 c->pt=pt;c->stats.payload_type=(uint32_t)pt;strcpy(c->stats.codec,"H264");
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
   else{
    struct timeval rx={.tv_sec=1},tx={.tv_sec=3};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&rx,sizeof(rx));
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tx,sizeof(tx));
    int on=1;setsockopt(fd,SOL_SOCKET,SO_KEEPALIVE,&on,sizeof(on));
   }
  }
 }
 freeaddrinfo(ai);return fd;
}
static void fail_code(conn_t *c,const char *stage,int code){
 char message[112];
 if(code==401)snprintf(message,sizeof(message),"%s: 401 - authentication rejected",stage);
 else if(code==-2)snprintf(message,sizeof(message),"%s: unsupported authentication or header too long",stage);
 else if(code<0)snprintf(message,sizeof(message),"%s: %s",stage,c->io_error[0]?c->io_error:"connection/response error");
 else snprintf(message,sizeof(message),"%s: RTSP %d",stage,code);
 if(code==401)auth_rejects++;
 snprintf(last_error,sizeof(last_error),"%s",message);
 c->stats.last_rtsp_code=code>0?code:0;
 if(c->start)c->stats.seconds=(uint32_t)((now_ms()-c->start)/1000);
 c->stats.kbps=0;c->stats.fps_x10=0;publish(c,message);
}
static const char *keep_method(bool get){return get?"GET_PARAMETER":"OPTIONS";}
static int keep_send(conn_t *c,bool get){
 return send_request(c,keep_method(get),c->aggregate,get?"Content-Length: 0\r\n":"");
}
static unsigned diag_run_mode(const camera_config_t *cfg,bool udp,bool automatic){
 conn_t *c=calloc(1,sizeof(*c));
 if(!c){diag_wait("Not enough heap for RTSP");return 10;}
 attempts++;if(udp)udp_attempts++;else tcp_attempts++;
 c->udp=udp;c->rtp_fd=c->rtcp_fd=-1;
 strcpy(c->stats.transport,udp?"UDP":"TCP");
 c->cfg=cfg;c->fd=-1;c->pt=-1;c->timeout=60;c->rtcp_channel=1;c->receiver_ssrc=esp_random();
 strcpy(c->stats.auth,"None");strcpy(c->stats.keepalive,"Not started");
 snprintf(c->url,sizeof(c->url),"rtsp://%s:%d%s",cfg->host,cfg->port,cfg->path);
 publish(c,udp?"Connecting RTSP; RTP/UDP":"Connecting RTSP; RTP/TCP");
 bool received=false,try_transport=false;
 int status=-1;
 c->fd=open_socket(cfg);
 if(c->fd<0){fail_code(c,"TCP connect",-1);goto done;}
 status=request(c,"DESCRIBE",c->url,"Accept: application/sdp\r\n");
 if(status!=200){fail_code(c,"DESCRIBE",status);goto done;}
 if(!parse_sdp(c)){snprintf(last_error,sizeof(last_error),"No supported H.264 video track in SDP");publish(c,last_error);goto done;}
 publish(c,"H.264 detected; SETUP");
 try_transport=true;
 char offer[128];
 if(udp){
  if(!udp_open(c)){snprintf(c->io_error,sizeof(c->io_error),"Unable to bind UDP port pair");fail_code(c,"UDP sockets",-1);goto done;}
  snprintf(offer,sizeof(offer),"Transport: RTP/AVP;unicast;client_port=%lu-%lu\r\n",(unsigned long)c->stats.udp_local_rtp,(unsigned long)c->stats.udp_local_rtcp);
 }else strcpy(offer,"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n");
 c->transport_seen=c->transport_valid=false;
 status=request(c,"SETUP",c->track,offer);
 if(status!=200){fail_code(c,"SETUP",status);goto done;}
 if(udp&&(!c->transport_seen||!c->transport_valid)){
  snprintf(last_error,sizeof(last_error),"Camera did not negotiate unicast RTP/UDP");publish(c,last_error);goto done;
 }
 c->stats.rtp_channel=(uint32_t)c->channel;c->stats.rtcp_channel=(uint32_t)c->rtcp_channel;
 if(!c->session[0]){snprintf(last_error,sizeof(last_error),"SETUP missing Session");publish(c,last_error);goto done;}
 if(udp&&fcntl(c->fd,F_SETFL,O_NONBLOCK)<0){snprintf(c->io_error,sizeof(c->io_error),"RTSP nonblocking setup failed");fail_code(c,"UDP setup",-1);goto done;}
 c->streaming=true;c->start=c->last_window=c->last_video=now_ms();
 status=request(c,"PLAY",c->aggregate,"");
 if(status!=200){fail_code(c,"PLAY",status);goto done;}
 publish(c,"PLAY OK; waiting for H.264 RTP");
 int interval=c->timeout/3,cap=udp?15:5;
 if(interval>cap)interval=cap;
 if(interval<2)interval=2;
 int64_t keep=now_ms()+2000,deadline=0;
 int pending=0;
 bool prefer_get=false,keep_get=false,auth_retry=false,fallback_done=false;
 for(;;){
  if(c->write_failed){fail_code(c,"RTSP send",-1);break;}
  int ready=poll_stream(c,250);
  if(ready<0){if(errno==EINTR)continue;snprintf(c->io_error,sizeof(c->io_error),"TCP select errno %d",errno);fail_code(c,"TCP select",-1);break;}
  if(ready){
   if(!ensure_bytes(c,1,now_ms()+12000)){fail_code(c,"Stream closed",-1);break;}
   unsigned first=(unsigned char)c->rx[c->pos];
   int64_t boundary_deadline=now_ms()+12000;
   if(first=='$'){
     if(c->udp){snprintf(c->io_error,sizeof(c->io_error),"Camera sent interleaved data in UDP mode");fail_code(c,"RTSP transport",-1);break;}
    if(!valid_boundary(c,false,boundary_deadline)){
     if(c->read_failed||!recover_boundary(c,first)){fail_code(c,"RTP framing",-1);break;}
     continue;
    }
    c->pos++;
    if(!interleaved(c)){fail_code(c,"RTP read",-1);break;}
   }else if(first=='\r'||first=='\n'){
    c->pos++;
   }else if(!control_boundary(c,boundary_deadline)){
    if(c->udp||c->read_failed||!recover_boundary(c,first)){fail_code(c,"TCP framing",-1);break;}
    continue;
   }else{
    c->pos++;
    int code=read_response(c,(int)first);
    if(code<0){
     if(c->udp||c->read_failed||c->write_failed||!recover_boundary(c,first)){fail_code(c,"RTSP response",-1);break;}
     continue;
    }
    if(code>0&&pending&&(c->response_seq<0||c->response_seq==pending)){
     c->stats.last_rtsp_code=code;
     pending=0;
     if(code>=200&&code<300){
      prefer_get=keep_get;
      snprintf(c->stats.keepalive,sizeof(c->stats.keepalive),"%s %d",keep_method(keep_get),code);
      keep=now_ms()+(int64_t)interval*1000;
     }else if(code==401&&!auth_retry&&refresh_auth(c,true)){
      auth_retry=true;pending=keep_send(c,keep_get);deadline=now_ms()+3000;
      snprintf(c->stats.keepalive,sizeof(c->stats.keepalive),"%s: retry Digest",keep_method(keep_get));
     }else{
      if(code==401)auth_rejects++;
      snprintf(c->stats.keepalive,sizeof(c->stats.keepalive),"%s %d; RTP continues",keep_method(keep_get),code);
      if(!fallback_done){
       fallback_done=true;keep_get=!keep_get;auth_retry=false;
       pending=keep_send(c,keep_get);deadline=now_ms()+3000;
      }else{keep=now_ms()+(int64_t)interval*1000;prefer_get=false;}
     }
     if(pending<0){pending=0;keep=now_ms()+(int64_t)interval*1000;snprintf(c->stats.keepalive,sizeof(c->stats.keepalive),"Keepalive send failed; RTP continues");}
     publish(c,NULL);
    }
   }
  }
  int64_t t=now_ms();
  update_rates(c,t);
  if(c->server_end){snprintf(c->io_error,sizeof(c->io_error),"Camera requested TEARDOWN");fail_code(c,"Stream ended",-1);break;}
  if(c->peer_bye){snprintf(c->io_error,sizeof(c->io_error),"Camera sent RTCP BYE");fail_code(c,"Stream ended",-1);break;}
  if(c->have_source&&t>=c->next_rr&&!rtcp_report(c,t)){fail_code(c,"RTCP send",-1);break;}
  if(c->io_error[0]){fail_code(c,"RTSP I/O",-1);break;}
  if(c->stats.packets&&!received){received=true;sessions++;if(udp)udp_sessions++;else tcp_sessions++;publish(c,"Receiving H.264 RTP");}
  if(received&&t-c->start>=30000)failure_streak=0;
  if(t-c->last_video>12000){fail_code(c,"No video packets for 12s",-1);break;}
  if(pending&&t>=deadline){
   snprintf(c->stats.keepalive,sizeof(c->stats.keepalive),"%s timeout; RTP continues",keep_method(keep_get));
   pending=0;publish(c,NULL);
   if(!fallback_done){
    fallback_done=true;keep_get=!keep_get;auth_retry=false;
    pending=keep_send(c,keep_get);deadline=t+3000;
    if(pending<0){pending=0;keep=t+(int64_t)interval*1000;}
   }else{keep=t+(int64_t)interval*1000;prefer_get=false;}
  }
  if(!pending&&t>=keep){
   keep_get=prefer_get;auth_retry=false;fallback_done=false;
   pending=keep_send(c,keep_get);deadline=t+3000;
   if(pending<0){pending=0;keep=t+(int64_t)interval*1000;snprintf(c->stats.keepalive,sizeof(c->stats.keepalive),"Keepalive send failed; RTP continues");publish(c,NULL);}
   else keep=t+(int64_t)interval*1000;
  }
 }
 done:
 if(c->fd>=0){
  /* Best effort: free the camera's session before reconnect. Never block
   * waiting for TEARDOWN when the camera has stopped responding. */
  if(!c->io_error[0]&&c->session[0]&&status!=401&&c->aggregate[0])send_request(c,"TEARDOWN",c->aggregate,"");
  close(c->fd);
 }
 if(c->rtp_fd>=0)close(c->rtp_fd);
 if(c->rtcp_fd>=0)close(c->rtcp_fd);
 bool fallback=automatic&&udp&&try_transport&&!received&&status!=401;
 if(fallback){
  auto_udp=false;udp_fallbacks++;
  snprintf(fallback_reason,sizeof(fallback_reason),"%s",last_error);
  publish(c,"UDP unavailable; retry with TCP");
 }
 unsigned delay=4;
 if(received)failure_streak=0;
 if(!received){
  if(failure_streak<5)failure_streak++;
  delay=4U<<failure_streak;
  if(delay>60)delay=60;
  if(status==401&&delay<15)delay=15;
 }
 if(fallback){delay=2;failure_streak=0;}
 c->stats.retry_seconds=delay;
 publish(c,NULL);
 free(c);
 return delay;
}

unsigned diag_run(const camera_config_t *cfg){return diag_run_mode(cfg,auto_udp,true);}
unsigned diag_run_transport(const camera_config_t *cfg,bool udp){return diag_run_mode(cfg,udp,false);}
