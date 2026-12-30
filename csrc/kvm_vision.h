#ifndef KVM_VISION_H_
#define KVM_VISION_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IMG_BUFFER_FULL -3
#define IMG_VENC_ERROR  -2
#define IMG_NOT_EXIST   -1
#define IMG_MJPEG_TYPE   0
#define IMG_H264_TYPE_IF 3
#define IMG_H264_TYPE_PF 4
#define IMG_H265_TYPE_IF 6
#define IMG_H265_TYPE_PF 7

typedef struct {
    uint8_t *data;
    uint32_t size;
    uint64_t timestamp;
    uint64_t token;
    uint8_t codec;
} kvmv_frame_t;

void kvmv_init(uint8_t debug_info);
void kvmv_deinit(void);

// type: 0 = MJPEG, 1 = H.264, 2 = H.265 (HEVC).
// A zero width/height follows the input size.
// quality: MJPEG 50..100, H.264/H.265 500..10000 Kbps. fps: 1..60.
// Returns -7 input error, -6 unsupported size, -5 busy, -4 reconfiguring,
// -3 allocation failure, -2 encoder error, -1 no frame, 0 JPEG,
// 3 H.264 IDR, 4 H.264 P-frame, 5 unchanged JPEG,
// 6 H.265 IDR, 7 H.265 P-frame.
int kvmv_read_img(uint16_t width, uint16_t height, uint8_t type,
                  uint16_t quality, uint16_t fps, kvmv_frame_t *frame);
void kvmv_release_frame(kvmv_frame_t *frame);
void kvmv_stop_stream(uint8_t type);
void set_h264_gop(uint8_t gop);
void set_frame_detact(uint8_t interval);
int kvmv_hdmi_control(uint8_t enable);
uint8_t kvmv_hdmi_signal_active(void);
int kvmv_capture_state(uint64_t *receiver_sequence);

// Optional H.265/IDR extensions exported by patched libkvm.so.
int kvmv_supports_h265(void);
int kvmv_request_idr(uint8_t type);

#ifdef __cplusplus
}
#endif

#endif // KVM_VISION_H_
