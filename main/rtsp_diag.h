#pragma once
#include <stdint.h>
#include <stdbool.h>
typedef struct {
 char host[128], path[256], user[65], password[129];
 int port;
} camera_config_t;
typedef struct {
 char state[112], auth[16], codec[16];
 uint32_t packets, bytes, frames, gaps, kbps, fps_x10, seconds, biggest_packet;
 char last_error[112], keepalive[80];
 uint32_t attempts, sessions, auth_rejects, longest_session, retry_seconds;
 uint32_t rtcp_rx, rtcp_sr, rtcp_tx;
 int last_rtsp_code;
} diag_stats_t;
unsigned diag_run(const camera_config_t *cfg);
void diag_get(diag_stats_t *out);
void diag_wait(const char *state);
