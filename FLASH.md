# MQ Camera Gateway v0.1.6 Diagnostic

ESP32 classic (4 MB, DIO) only. This release tests **compressed H.264 reception**, not playback/HLS.

## Flash
- Upgrade from v0.1.1 through v0.1.5: use **firmware-update.bin at 0x10000**, preserving the existing partition table and NVS. Do not select Erase Flash, Erase All, or use a merged image for an upgrade. This update cannot restore data already erased. Existing Wi-Fi and camera settings are migrated on first boot, if readable. Password fields remain blank intentionally; the page shows whether each password is stored.
- First install/recovery: use **firmware.bin at 0x0** (merged image; may overwrite saved settings).
- ESP32, UART, DIO, 40 MHz, 115200 baud. Select your COM port. Press EN after flashing.

## Setup
The status page can be read via the current LAN IP shown on the setup AP. Settings edits and Wi-Fi scans require the setup AP. HTTP/1.0 and HTTP/1.1 are supported; use explicit http://, not HTTPS or HTTP/2. If storage is unavailable, firmware no longer erases NVS automatically. The page reports the storage error.
1. Join MQ-Camera-Setup (password MQsetup2026) and open http://192.168.4.1 in a normal browser. Stay on the setup network when saving. The setup AP uses a publicly known development password; keep it physically private, do not expose port 80/554 to the Internet.
2. Choose a 2.4 GHz Wi-Fi network. Existing SSID and camera fields are prefilled from NVS. A blank Wi-Fi password keeps the saved password for the same SSID; use '-' for an open network.
3. Paste a full RTSP URL or fill IP, port, path, user and camera verification password separately. The password stays on the ESP32 (plain NVS, not encrypted). Basic authentication and setup HTTP are not encrypted; use only a trusted LAN.
4. Save and restart, then revisit the page. Status is also available at /status and /rtsp. A successful test shows Receiving H.264 RTP with increasing packet count, estimated frame rate and bitrate. Leave running at least 10 minutes and test reconnection. 
5. Key metrics: RTP marker-derived FPS estimate, H.264 payload bitrate (kbps), packet sequence gaps, session duration, largest RTP packet, free/minimum/largest heap. Per-session counters reset when reconnecting; lifetime attempts, successful sessions, auth rejections, longest session and last error persist until reboot. OPTIONS/GET_PARAMETER keepalive failures do not interrupt healthy media. RTCP RX counts interleaved control packets, SR counts camera Sender Reports, and RR sent counts compound Receiver Reports sent to the camera. TCP peer closed/reset and prolonged read stalls are recorded separately. Camera-initiated RTSP OPTIONS and empty GET_PARAMETER/SET_PARAMETER requests are answered without resetting the session; unsupported methods receive an RTSP error. Control errors report parsing stage or socket error. Sequence gaps are tracked per current SSRC with resets, duplicates, and out-of-order counts. IDR/SPS/PPS counters inspect compressed NAL units (single NAL, STAP-A and FU-A), with estimated max access-unit and completed GOP payload sizes. These are diagnostics, not a decoder, and damaged streams can make size estimates incomplete. No video decoded or recorded. No Dashboard changes.
6. Authentication: Basic and Digest MD5 / MD5-sess with legacy no-qop or qop=auth. SHA-256, auth-int, H.265, UDP and TLS not implemented. Prefer the camera substream if available.

This is a diagnostic build; hardware and exact camera SDP/auth compatibility must be tested.
