// feedback.h - lights and sound on the Circuit Playground Classic, so the cartridge shows
// what it is doing without a terminal: the NeoPixel ring is an ink gauge, and every
// protocol event gets a short animation and chime.
//
//   boot, self-test PASS   cyan comet around the ring + rising chime
//   waiting to provision   amber breathing
//   provisioned            green spiral + major chord (then the board resets)
//   ready                  ink gauge: one pixel per 10% left, green -> amber -> red
//   authenticated          soft blue pulse
//   ink consumed           white sparkle on the gauge's top pixel + tick
//   request rejected       red double flash + two low buzzes (bad tag, replayed nonce, ...)
//   empty                  first pixel blinks red
//   failed (self-test or storage)   slow red pulse + descending tones
//
// The slide switch mutes the buzzer. The red LED (pin 13) keeps its old meaning.
//
// Timing rule: writing the NeoPixels disables interrupts for ~300 us (10 pixels x 24 bits
// x 1.25 us). At 38400 baud a byte takes 260 us and the USART holds 2 received bytes plus the
// one being shifted in, so ~300 us is survivable, but the ring is still only redrawn while
// no frame is arriving (fb_poll is told whether the link is idle). Everything is
// non-blocking except the provisioning finale, which runs just before the reset.
#ifndef FEEDBACK_H
#define FEEDBACK_H

#include <stdint.h>

void fb_begin();
// Call once after dev_boot. state: DEV_*; used: current usage count.
void fb_boot(uint8_t state, uint32_t used);
// Call after every response is sent. req: request type; rtype/code: response type and, for
// ERROR, its code; used: usage count after the request.
void fb_event(uint8_t req, uint8_t rtype, uint8_t code, uint8_t state, uint32_t used);
// Call from loop(). link_idle: no frame is half received and no byte is waiting.
void fb_poll(bool link_idle, uint8_t state, uint32_t used);
// Blocking ~0.7 s goodbye after provisioning; calls feed() so the watchdog stays fed.
void fb_provisioned(void (*feed)());

#endif
