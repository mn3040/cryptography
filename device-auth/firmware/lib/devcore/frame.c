/* frame.c - the receive side is an explicit state machine (one switch, one state variable).
 * Every byte moves us through exactly one transition, so it is easy to reason about which
 * inputs are possible in which state, and to prove the buffer bound:
 *   - LEN is checked against FRAME_MAX_PAYLOAD BEFORE any payload byte is stored;
 *   - a payload byte is stored only while idx < len;
 * therefore idx < FRAME_MAX_PAYLOAD at every write. Any error returns to FP_WAIT_SOF.
 */
#include "frame.h"
#include "crc16.h"

static void reset(frame_parser *p)
{
    p->st = FP_WAIT_SOF;
    p->idx = 0;
    p->len = 0;
}

void fp_init(frame_parser *p)
{
    uint8_t *b = (uint8_t *)p;
    size_t i;
    for (i = 0; i < sizeof *p; i++) b[i] = 0;
    reset(p);
}

uint8_t fp_poll(frame_parser *p, uint32_t now_ms)
{
    if (p->st != FP_WAIT_SOF && (uint32_t)(now_ms - p->last_ms) > FRAME_TIMEOUT_MS) {
        p->stats.err_timeout++;
        reset(p);
        return 1;
    }
    return 0;
}

fp_result fp_feed(frame_parser *p, uint8_t byte, uint32_t now_ms)
{
    fp_poll(p, now_ms);         /* a late byte does not belong to the stale frame */
    p->last_ms = now_ms;

    switch (p->st) {
    case FP_WAIT_SOF:
        if (byte == FRAME_SOF) {
            p->crc_calc = CRC16_INIT;
            p->st = FP_TYPE;
        } else {
            p->stats.bytes_dropped++;   /* noise / garbage between frames: resync */
        }
        return FP_NONE;

    case FP_TYPE:
        p->type = byte;
        p->crc_calc = crc16_update(p->crc_calc, byte);
        p->st = FP_LEN;
        return FP_NONE;

    case FP_LEN:
        if (byte > FRAME_MAX_PAYLOAD) {  /* the overflow check happens HERE, up front */
            p->stats.err_len++;
            reset(p);
            return FP_ERR_LEN;
        }
        p->len = byte;
        p->idx = 0;
        p->crc_calc = crc16_update(p->crc_calc, byte);
        p->st = (byte == 0) ? FP_CRC_HI : FP_PAYLOAD;
        return FP_NONE;

    case FP_PAYLOAD:
        p->payload[p->idx++] = byte;     /* safe: idx < len <= FRAME_MAX_PAYLOAD */
        p->crc_calc = crc16_update(p->crc_calc, byte);
        if (p->idx >= p->len) p->st = FP_CRC_HI;
        return FP_NONE;

    case FP_CRC_HI:
        p->crc_rx = (uint16_t)byte << 8;
        p->st = FP_CRC_LO;
        return FP_NONE;

    case FP_CRC_LO:
        p->crc_rx |= byte;
        p->st = FP_WAIT_SOF;
        if (p->crc_rx != p->crc_calc) {  /* CRC is public data: a normal compare is fine */
            p->stats.err_crc++;
            return FP_ERR_CRC;
        }
        p->stats.frames_ok++;
        return FP_FRAME;

    default:                             /* corrupted state variable: recover, never trap */
        reset(p);
        return FP_NONE;
    }
}

size_t frame_encode(uint8_t type, const uint8_t *payload, uint8_t len, uint8_t *out, size_t out_cap)
{
    size_t n = (size_t)len + FRAME_OVERHEAD;
    uint16_t crc;
    uint8_t i;
    if (len > FRAME_MAX_PAYLOAD || out_cap < n) return 0;
    out[0] = FRAME_SOF;
    out[1] = type;
    out[2] = len;
    for (i = 0; i < len; i++) out[3 + i] = payload[i];
    crc = crc16(out + 1, (size_t)len + 2u);
    out[3 + len] = (uint8_t)(crc >> 8);
    out[4 + len] = (uint8_t)crc;
    return n;
}

size_t fp_size(void) { return sizeof(frame_parser); }
