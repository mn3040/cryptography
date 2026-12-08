/* Unity output hooks. On the host Unity uses putchar(); on the AVR simulator we print
 * through USART1, which simavr echoes to its console. */
#ifndef UNITY_CONFIG_H
#define UNITY_CONFIG_H

#ifdef __AVR__
#ifdef __cplusplus
extern "C" {
#endif
void unityOutputStart(unsigned long baudrate);
void unityOutputChar(unsigned int c);
void unityOutputFlush(void);
void unityOutputComplete(void);
#ifdef __cplusplus
}
#endif
#define UNITY_OUTPUT_START()    unityOutputStart(9600)
#define UNITY_OUTPUT_CHAR(c)    unityOutputChar(c)
#define UNITY_OUTPUT_FLUSH()    unityOutputFlush()
#define UNITY_OUTPUT_COMPLETE() unityOutputComplete()
#endif

#endif
