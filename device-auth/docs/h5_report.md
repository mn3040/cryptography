# H5 logic-analyzer capture on the board (2026-12-11): `capture.vcd`

**Result: PASS**

## Lines

| Line | Channel | Bytes | UART framing errors | Measured bit rate | vs. 38400 | Byte time | Gap between bytes in a frame (max) |
|---|---|---:|---:|---:|---:|---:|---:|
| P>C | D0 | 82 | 0 | 38446 baud | +0.12% | 260.1 µs | 0 µs |
| C>P | D1 | 108 | 0 | 38361 baud | -0.10% | 260.7 µs | 0 µs |

## Exchanges

| # | Scenario | Request | Reply | Request on wire (ms) | Latency (ms) | Reply on wire (ms) | Checks |
|---:|---|---|---|---:|---:|---:|---|
| 1 | ping | PING | PONG | 1.30 | 7.20 | 3.65 | version 1, cart CartDev1 |
| 2 | job | CHALLENGE | AUTH | 5.46 | 127.28 | 12.77 | tag1 verifies (cart CartDev1, used=3) |
| 3 | job | CONSUME | CONSUMED | 5.98 | 251.09 | 6.52 | tag2 verifies (delta=1); tag3 verifies, used' = 3 + 1 = 4 |
| 4 | replay | CONSUME | ERROR NO_SESSION | 5.98 | 0.65 | 1.56 | ERROR NO_SESSION; replay of the CONSUME in exchange 3 |
| 5 | framing | PING (crc error) | none | 1.30 | — | — | request has a framing error (crc): no reply expected (§2) |
| 6 | framing | PING | PONG | 1.30 | 3.30 | 3.65 | version 1, cart CartDev1 |

## Latency (end of request's stop bit → reply's start bit)

| Exchange | n | min (ms) | median (ms) | max (ms) |
|---|---:|---:|---:|---:|
| PING → PONG | 2 | 3.30 | 5.25 | 7.20 |
| CHALLENGE → AUTH | 1 | 127.28 | 127.28 | 127.28 |
| CONSUME → CONSUMED | 1 | 251.09 | 251.09 | 251.09 |
| CONSUME → ERROR | 1 | 0.65 | 0.65 | 0.65 |

## Decoded frames (layout of PROTOCOL.md §7)

```
#1 ping    P>C      0.000 ms  PING
            a5 00 00 1d 0f
           C>P      8.502 ms  PONG
            a5 80 09
            01                                                version = 1
            43 61 72 74 44 65 76 31                           cart_id "CartDev1"
            ac 71                                             CRC

#2 job     P>C    320.620 ms  CHALLENGE
            a5 01 10
            14 31 1a 46 28 66 42 5d ca 84 35 16 db de d2 18   Np
            92 a6                                             CRC
           C>P    453.358 ms  AUTH
            a5 81 2c
            43 61 72 74 44 65 76 31                           cart_id "CartDev1"
            00 00 00 03                                       used = 3
            fa 21 5c de 32 73 6f 12 3e 29 6d c3 f4 67 f9 8b   Nk
            34 21 14 8d ac c6 d4 54 2c 35 9c e4 d1 83 90 dc   tag1
            f3 d9                                             CRC

#3 job     P>C    481.757 ms  CONSUME
            a5 02 12
            00 01                                             delta = 1
            20 4b 4f ae b6 4f 0d f7 be a3 79 21 8d 21 fd 71   tag2
            c6 61                                             CRC
           C>P    738.834 ms  CONSUMED
            a5 82 14
            00 00 00 04                                       used' = 4
            a1 68 c5 13 8c 4c a5 65 cf d8 9e da d0 f8 0f 6a   tag3
            9a 3a                                             CRC

#4 replay  P>C   1068.892 ms  CONSUME
            a5 02 12
            00 01                                             delta = 1
            20 4b 4f ae b6 4f 0d f7 be a3 79 21 8d 21 fd 71   tag2
            c6 61                                             CRC
           C>P   1075.522 ms  ERROR
            a5 7f 01
            03                                                code NO_SESSION
            3b f7                                             CRC

#5 framing P>C   1403.922 ms  PING [CRC ERROR]
            a5 00 00 1d 0e

#6 framing P>C   1927.838 ms  PING
            a5 00 00 1d 0f
           C>P   1932.434 ms  PONG
            a5 80 09
            01                                                version = 1
            43 61 72 74 44 65 76 31                           cart_id "CartDev1"
            ac 71                                             CRC

```
