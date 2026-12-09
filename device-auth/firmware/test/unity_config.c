#ifdef __AVR__
#include <avr/io.h>
#include <avr/interrupt.h>
#include <avr/sleep.h>
#include "unity_config.h"

void unityOutputStart(unsigned long baudrate)
{
    (void)baudrate;
    UBRR1 = 51;                     /* 9600 baud @ 8 MHz (ignored by simavr) */
    UCSR1B = (1 << TXEN1);
}

void unityOutputChar(unsigned int c)
{
    while (!(UCSR1A & (1 << UDRE1))) {}
    UDR1 = (uint8_t)c;
}

void unityOutputFlush(void) {}

void unityOutputComplete(void)
{
    /* Sleeping with interrupts disabled is simavr's signal to exit cleanly. */
    cli();
    sleep_cpu();
}
#endif
