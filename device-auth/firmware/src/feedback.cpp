// feedback.cpp - NeoPixel ring + piezo on the Circuit Playground Classic. See feedback.h.
#include "feedback.h"

#include <Adafruit_NeoPixel.h>
#include <Arduino.h>
#include <avr/pgmspace.h>

#include "cart.h"
#include "device.h"

// Circuit Playground Classic pins (Adafruit board pinout)
static const uint8_t PIX_PIN = 17, N = 10, BUZZER = 5, SWITCH = 21;
static Adafruit_NeoPixel ring(N, PIX_PIN, NEO_GRB + NEO_KHZ800);

// NeoPixels at full power are blinding on a desk; everything here is a fraction of 255.
static const uint8_t GAUGE = 18, PULSE = 70;

// ---- sound: a tiny non-blocking sequencer over PROGMEM note lists ---------------------
struct Note { uint16_t hz, ms; };                // hz 0 = rest
static const Note BOOT[] PROGMEM = {{1047, 70}, {1319, 70}, {1568, 70}, {2093, 150}};
static const Note FAIL[] PROGMEM = {{784, 160}, {0, 50}, {659, 160}, {0, 50}, {523, 360}};
static const Note TICK[] PROGMEM = {{1976, 14}};
static const Note REJECT[] PROGMEM = {{196, 110}, {0, 70}, {185, 160}};
static const Note PROVISIONED[] PROGMEM = {{1047, 90}, {1319, 90}, {1568, 90}, {2093, 300}};
static const Note EMPTY[] PROGMEM = {{880, 120}, {0, 40}, {440, 280}};

static const Note *song;
static uint8_t song_len, song_i;
static uint32_t note_end;

static bool muted() { return digitalRead(SWITCH) == LOW; }

#define PLAY(s) play((s), sizeof(s) / sizeof((s)[0]))
static void play(const Note *s, uint8_t n)
{
    if (muted()) return;
    song = s;
    song_len = n;
    song_i = 0;
    note_end = millis();
}

static void sound_poll(uint32_t now)
{
    if (!song || (int32_t)(now - note_end) < 0) return;
    if (song_i == song_len || muted()) {
        noTone(BUZZER);
        song = nullptr;
        return;
    }
    uint16_t hz = pgm_read_word(&song[song_i].hz), ms = pgm_read_word(&song[song_i].ms);
    if (hz) tone(BUZZER, hz); else noTone(BUZZER);
    note_end = now + ms;
    song_i++;
}

// ---- light: a base layer from the device state, plus one short overlay animation -------
enum { A_NONE, A_COMET, A_AUTH, A_SPARKLE, A_REJECT };
static uint8_t anim;
static uint32_t anim_t0;
static uint16_t anim_len;
static uint8_t px[N][3];
static uint32_t last_draw;

static void start(uint8_t a, uint16_t len)
{
    anim = a;
    anim_t0 = millis();
    anim_len = len;
}

static uint8_t sc(uint8_t c, uint8_t level) { return (uint16_t)c * level / 255; }

// 0 -> 255 -> 0 over `period` ms: a breathing curve (triangle; smooth enough at these levels)
static uint8_t tri(uint32_t t, uint16_t period)
{
    uint16_t v = (uint32_t)(t % period) * 510u / period;
    return v > 255 ? 510 - v : v;
}

static void set(uint8_t i, uint8_t r, uint8_t g, uint8_t b) { px[i][0] = r; px[i][1] = g; px[i][2] = b; }

static void add(uint8_t i, uint8_t r, uint8_t g, uint8_t b)
{
    uint8_t in[3] = {r, g, b};
    for (uint8_t c = 0; c < 3; c++) {
        uint16_t v = px[i][c] + in[c];
        px[i][c] = v > 255 ? 255 : v;
    }
}

static uint32_t remaining(uint32_t used) { return used >= CART_CAPACITY ? 0 : CART_CAPACITY - used; }

// Pixels lit: one per started 10% of ink left (1000 left: 10, 1 left: 1, empty: 0).
static uint8_t gauge_n(uint32_t used) { return (remaining(used) * N + CART_CAPACITY - 1) / CART_CAPACITY; }

static void base(uint8_t state, uint32_t used, uint32_t now)
{
    memset(px, 0, sizeof px);
    if (state == DEV_FAILED) {
        uint8_t l = 3 + sc(40, tri(now, 2000));
        for (uint8_t i = 0; i < N; i++) set(i, l, 0, 0);
    } else if (state == DEV_UNPROVISIONED) {
        uint8_t l = 3 + sc(30, tri(now, 3000));
        for (uint8_t i = 0; i < N; i++) set(i, l, sc(l, 110), 0);
    } else if (state == DEV_READY) {
        uint32_t rem = remaining(used);
        uint8_t n = gauge_n(used);
        // green when full, amber at half, red when nearly empty
        uint8_t r = rem * 2 >= CART_CAPACITY ? 255 - (uint32_t)255 * (rem * 2 - CART_CAPACITY) / CART_CAPACITY : 255;
        uint8_t g = rem * 2 >= CART_CAPACITY ? 255 : (uint32_t)255 * rem * 2 / CART_CAPACITY;
        for (uint8_t i = 0; i < n; i++) set(i, sc(r, GAUGE), sc(g, GAUGE), 0);
        if (n) {                                      // the top pixel breathes: "alive"
            uint8_t l = 8 + sc(28, tri(now, 2600));
            set(n - 1, sc(r, l), sc(g, l), 0);
        } else if ((now >> 9) & 1) {
            set(0, 30, 0, 0);                         // empty: first pixel blinks red
        }
    }
}

static void overlay(uint8_t state, uint32_t used, uint32_t now)
{
    if (anim == A_NONE) return;
    uint32_t t = now - anim_t0;
    if (t >= anim_len) { anim = A_NONE; return; }
    uint8_t fade = 255 - (uint32_t)255 * t / anim_len;   // 255 -> 0 over the animation

    switch (anim) {
    case A_COMET: {                                   // two laps, head + fading tail
        memset(px, 0, sizeof px);
        uint8_t head = (t / 40) % N;
        for (uint8_t k = 0; k < 4; k++)
            set((head + N - k) % N, 0, sc(180, 60 >> k), sc(255, 60 >> k));
        break;
    }
    case A_AUTH:                                      // a soft blue wash
        for (uint8_t i = 0; i < N; i++) add(i, 0, sc(25, fade), sc(PULSE, fade));
        break;
    case A_SPARKLE: {                                 // white glint where the ink just went
        uint8_t top = gauge_n(used);
        uint8_t i = top < N ? top : N - 1;            // the pixel that just went out (or top)
        add(i, sc(110, fade), sc(110, fade), sc(110, fade));
        break;
    }
    case A_REJECT:                                    // two red flashes
        if ((t / 160) % 2 == 0)
            for (uint8_t i = 0; i < N; i++) set(i, sc(PULSE, fade), 0, 0);
        break;
    }
    (void)state;
}

static void draw(uint8_t state, uint32_t used, uint32_t now)
{
    base(state, used, now);
    overlay(state, used, now);
    for (uint8_t i = 0; i < N; i++) ring.setPixelColor(i, px[i][0], px[i][1], px[i][2]);
    ring.show();
}

// ---- API ------------------------------------------------------------------------------

void fb_begin()
{
    pinMode(SWITCH, INPUT_PULLUP);
    pinMode(BUZZER, OUTPUT);
    ring.begin();
    ring.clear();
    ring.show();
}

void fb_boot(uint8_t state, uint32_t used)
{
    (void)used;
    if (state == DEV_FAILED) {
        PLAY(FAIL);
    } else {
        start(A_COMET, 2 * N * 40);
        PLAY(BOOT);
    }
}

void fb_event(uint8_t req, uint8_t rtype, uint8_t code, uint8_t state, uint32_t used)
{
    (void)req;
    (void)state;
    if (rtype == CART_T_AUTH) {
        start(A_AUTH, 350);
    } else if (rtype == CART_T_CONSUMED) {
        start(A_SPARKLE, 450);
        if (used >= CART_CAPACITY) PLAY(EMPTY); else PLAY(TICK);
    } else if (rtype == CART_T_ERROR && code != CART_E_SELFTEST && code != CART_E_STORAGE) {
        start(A_REJECT, 640);                         // failed state already pulses red
        PLAY(REJECT);
    }
}

void fb_poll(bool link_idle, uint8_t state, uint32_t used)
{
    uint32_t now = millis();
    sound_poll(now);
    // ~40 frames/s, and never while a frame is coming in (show() blocks interrupts ~300 us)
    if (!link_idle || now - last_draw < 25) return;
    last_draw = now;
    draw(state, used, now);
}

void fb_provisioned(void (*feed)())
{
    song = nullptr;
    PLAY(PROVISIONED);
    uint32_t t0 = millis();
    for (uint32_t now = t0; now - t0 < 700; now = millis()) {
        feed();
        sound_poll(now);
        uint8_t lit = (now - t0) / 60;               // green spiral fills the ring
        memset(px, 0, sizeof px);
        for (uint8_t i = 0; i < N && i <= lit; i++) set(i, 0, 40, sc(40, 80));
        for (uint8_t i = 0; i < N; i++) ring.setPixelColor(i, px[i][0], px[i][1], px[i][2]);
        ring.show();
        delay(15);
    }
    noTone(BUZZER);
    ring.clear();
    ring.show();
}
