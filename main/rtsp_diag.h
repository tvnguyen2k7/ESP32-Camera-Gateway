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
 char transport[8],fallback_reason[112];
 uint32_t udp_attempts,udp_sessions,tcp_attempts,tcp_sessions,udp_fallbacks;
 uint32_t udp_rtp,udp_rtcp,udp_foreign,udp_errors,udp_rr_errors,udp_local_rtp,udp_local_rtcp,udp_server_rtp,udp_server_rtcp;
 uint32_t gap_events,max_rtp_idle_ms,contiguous_aus,damaged_aus,incomplete_aus;
 uint32_t udp_max_batch,udp_full_batches,udp_max_poll_ms;
 uint32_t video_width,video_height,h264_profile,h264_constraints,h264_level,sps_parsed;
 uint32_t gap_permille,avg_kbps,avg_fps_x10,peak_kbps;
 uint32_t contiguous_idrs,damaged_idrs,contiguous_gops,max_contiguous_idr_bytes,max_contiguous_gop_bytes;
 int last_rtsp_code;
} diag_stats_t;
unsigned diag_run(const camera_config_t *cfg);
unsigned diag_run_transport(const camera_config_t *cfg,bool udp);
void diag_get(diag_stats_t *out);
void diag_wait(const char *state);
