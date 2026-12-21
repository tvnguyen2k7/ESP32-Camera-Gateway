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
 uint32_t server_requests, control_errors, source_changes, seq_resets, largest_gap, duplicates, out_of_order, source_ssrc;
 uint32_t other_channel, bad_rtp, truncated_rtp, rtp_channel, rtcp_channel, payload_type;
 uint32_t idr_frames, sps, pps, sdp_parameter_sets, bad_nal, other_nal, idr_interval_ms, max_idr_interval_ms, max_au_bytes, last_au_bytes, max_gop_bytes;
 char last_server_method[24];
 uint32_t framing_errors, resync_ok, resync_failed, resync_bytes, last_resync_skip, last_bad_byte, last_rtp_seq, last_rtp_size;
 int last_rtsp_code;
} diag_stats_t;
unsigned diag_run(const camera_config_t *cfg);
void diag_get(diag_stats_t *out);
void diag_wait(const char *state);
