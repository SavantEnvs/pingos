/*
 * pingos fuzz targets, each driven through a real connection to one of nginx's listeners
 * (see fuzz_common.h). One source, built once per mode (build.sh passes -DFZ_MODE=...):
 *
 *   FZ_MODE_SESSION  the input is everything an RTMP client sends to `listen 1935`: handshake,
 *                    chunk stream, AMF commands (connect/publish/play), audio/video/data messages
 *                    (codec headers, onMetaData, live, gop cache, record, HLS, hls2/mpegts, DASH).
 *   FZ_MODE_PROXY    the same, on `listen 1936 proxy_protocol`: the input starts with the PROXY
 *                    protocol header.
 *   FZ_MODE_HTTP     the input is everything an HTTP client sends to `listen 8080`, whose
 *                    locations are pingos's HTTP handlers: flv_live, ts_live, hls2_live,
 *                    rtmp_stat, sys_stat, rtmp_control, broadcast and the ts ingest.
 *   FZ_MODE_TS       the input is an MPEG-TS stream POSTed to the `ts` location (nginx-ts-module:
 *                    TS packets, PAT/PMT/PES, AVC/AAC, then ts_hls/ts_dash segmenting); the
 *                    harness sends a fixed request header with the input's Content-Length.
 *   FZ_MODE_NOTIFY   a canned RTMP client connects and publishes to an application with
 *                    on_publish/on_play/on_meta HTTP callbacks; the input is the
 *                    callback server's reply (nginx-client-module's HTTP response parser, then
 *                    ngx_rtmp_notify_module's handling of status, Location and body).
 *   FZ_MODE_RELAY    a canned RTMP client plays from an application with `pull rtmp://...`; the
 *                    input is what the remote origin sends to pingos's relay (client-side
 *                    handshake, AMF _result/onStatus, then media, ngx_live_relay_rtmp.c).
 *   FZ_MODE_RELAY_HTTPFLV  the same canned `play`, on an application with `pull http://...`; the
 *                    input is the remote origin's HTTP-FLV reply to pingos's relay: status line and
 *                    headers (nginx-client-module), then the FLV header and tags
 *                    (ngx_live_relay_httpflv.c).
 */

#include "fuzz_common.h"

#define FZ_MODE_SESSION 1
#define FZ_MODE_PROXY   2
#define FZ_MODE_HTTP    3
#define FZ_MODE_TS      4
#define FZ_MODE_NOTIFY  5
#define FZ_MODE_RELAY   6
#define FZ_MODE_RELAY_HTTPFLV 7

#ifndef FZ_MODE
#error "build with -DFZ_MODE=FZ_MODE_..."
#endif

#if (FZ_MODE == FZ_MODE_TS)
static fz_buf_t fz_req;
#endif
#if (FZ_MODE == FZ_MODE_NOTIFY || FZ_MODE == FZ_MODE_RELAY || FZ_MODE == FZ_MODE_RELAY_HTTPFLV)
static fz_buf_t fz_script;   /* the canned client conversation */
#endif

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void) argc; (void) argv;
    fz_init();
#if (FZ_MODE == FZ_MODE_NOTIFY)
    fz_rtmp_handshake(&fz_script);
    fz_rtmp_connect(&fz_script, "notify");
    fz_rtmp_stream_cmd(&fz_script, "publish", "s", "live");
#elif (FZ_MODE == FZ_MODE_RELAY)
    fz_rtmp_handshake(&fz_script);
    fz_rtmp_connect(&fz_script, "relay");
    fz_rtmp_stream_cmd(&fz_script, "play", "s", NULL);
#elif (FZ_MODE == FZ_MODE_RELAY_HTTPFLV)
    fz_rtmp_handshake(&fz_script);
    fz_rtmp_connect(&fz_script, "relayflv");
    fz_rtmp_stream_cmd(&fz_script, "play", "s", NULL);
#endif
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz_run_t r;

    memset(&r, 0, sizeof(r));
    r.listen_port = FZ_PORT_RTMP;
    r.active_rounds = 24;
    r.client = data;
    r.client_len = size;

#if (FZ_MODE == FZ_MODE_PROXY)
    r.listen_port = FZ_PORT_PROXY;
#elif (FZ_MODE == FZ_MODE_HTTP)
    r.listen_port = FZ_PORT_HTTP;
#elif (FZ_MODE == FZ_MODE_TS)
    {
        char hdr[256];
        int  n;

        n = snprintf(hdr, sizeof(hdr),
                     "POST /publish/s HTTP/1.1\r\nHost: localhost\r\n"
                     "Content-Length: %zu\r\n\r\n", size);
        fz_req.len = 0;
        fz_put(&fz_req, hdr, (size_t) n);
        if (size) {
            fz_put(&fz_req, data, size);
        }
        r.listen_port = FZ_PORT_HTTP;
        r.client = fz_req.p;
        r.client_len = fz_req.len;
    }
#elif (FZ_MODE == FZ_MODE_NOTIFY || FZ_MODE == FZ_MODE_RELAY || FZ_MODE == FZ_MODE_RELAY_HTTPFLV)
    r.client = fz_script.p;
    r.client_len = fz_script.len;
    r.upstream = data;
    r.upstream_len = size;
#endif

    fz_run(&r);
    return 0;
}
