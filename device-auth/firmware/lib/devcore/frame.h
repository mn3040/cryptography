/* frame.h - binary framing over a serial byte stream (UART1 on the device).
 *
 *   +------+------+-----+----------------+---------+
 *   | SOF  | TYPE | LEN | PAYLOAD[LEN]   | CRC16   |   CRC over TYPE, LEN, PAYLOAD
 *   | 0xA5 |  1B  | 1B  | 0..64 bytes    | 2B (BE) |   (CRC-16/CCITT-FALSE)
 *   +------+------+-----+----------------+---------+
 *
 * A UART (or USB CDC) delivers a BYTE STREAM, not messages: one write on the PC can arrive
 * split across several reads, or two writes can arrive glued together. Framing restores message
 * boundaries. SOF lets us find the start, LEN tells us where the end is, the CRC tells us
 * the bytes in between survived, and the inter-byte timeout throws away a frame whose
 * sender died halfway through (so the next frame is not glued onto stale bytes).
 */
#ifndef DEVCORE_FRAME_H
#define DEVCORE_FRAME_H

#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FRAME_SOF          0xA5u
#define FRAME_MAX_PAYLOAD  64u
#define FRAME_OVERHEAD     5u       /* SOF + TYPE + LEN + CRC(2) */
#define FRAME_MAX_SIZE     (FRAME_MAX_PAYLOAD + FRAME_OVERHEAD)
#define FRAME_TIMEOUT_MS   50u      /* max gap between bytes INSIDE one frame */

typedef enum {
    FP_WAIT_SOF = 0, FP_TYPE, FP_LEN, FP_PAYLOAD, FP_CRC_HI, FP_CRC_LO
} fp_state;

typedef enum {
    FP_NONE = 0,       /* byte consumed, no complete frame yet */
    FP_FRAME,          /* a valid frame is in p->type / p->len / p->payload */
    FP_ERR_LEN,        /* LEN > FRAME_MAX_PAYLOAD: rejected before buffering anything */
    FP_ERR_CRC         /* frame complete but CRC mismatch: discarded */
} fp_result;

typedef struct {
    uint16_t frames_ok, err_crc, err_len, err_timeout, bytes_dropped;
} fp_stats;

typedef struct {
    fp_state st;
    uint8_t  type;
    uint8_t  len;
    uint8_t  idx;                          /* invariant: idx <= len <= FRAME_MAX_PAYLOAD */
    uint16_t crc_calc;
    uint16_t crc_rx;
    uint32_t last_ms;                      /* time of the previous byte */
    uint8_t  payload[FRAME_MAX_PAYLOAD];   /* fixed buffer: no malloc, size checked at LEN */
    fp_stats stats;
} frame_parser;

void      fp_init(frame_parser *p);
/* Feed one received byte. now_ms is a free-running millisecond clock (wraps every ~49 days;
 * all comparisons use unsigned subtraction so the wrap is harmless). */
fp_result fp_feed(frame_parser *p, uint8_t byte, uint32_t now_ms);
/* Call periodically even when no bytes arrive: abandons a half-received frame after the
 * timeout, so a stalled sender cannot leave the parser stuck mid-frame. Returns 1 if it did. */
uint8_t   fp_poll(frame_parser *p, uint32_t now_ms);

/* Build a frame into out[]. Returns the frame size, or 0 if len is too big or out is too small. */
size_t frame_encode(uint8_t type, const uint8_t *payload, uint8_t len, uint8_t *out, size_t out_cap);

size_t fp_size(void);      /* sizeof(frame_parser), for host tests (ctypes) */

#ifdef __cplusplus
}
#endif
#endif
