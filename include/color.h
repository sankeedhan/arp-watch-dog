#ifndef ANSI_COLORS_H
#define ANSI_COLORS_H

#include <stdio.h>

/* Reset */
#define ANSI_RESET          "\x1b[0m"

/* Text colors */
#define ANSI_BLACK          "\x1b[30m"
#define ANSI_RED            "\x1b[31m"
#define ANSI_GREEN          "\x1b[32m"
#define ANSI_YELLOW         "\x1b[33m"
#define ANSI_BLUE           "\x1b[34m"
#define ANSI_MAGENTA        "\x1b[35m"
#define ANSI_CYAN           "\x1b[36m"
#define ANSI_WHITE          "\x1b[37m"

/* Bright text colors */
#define ANSI_BRIGHT_BLACK   "\x1b[90m"
#define ANSI_BRIGHT_RED     "\x1b[91m"
#define ANSI_BRIGHT_GREEN   "\x1b[92m"
#define ANSI_BRIGHT_YELLOW  "\x1b[93m"
#define ANSI_BRIGHT_BLUE    "\x1b[94m"
#define ANSI_BRIGHT_MAGENTA "\x1b[95m"
#define ANSI_BRIGHT_CYAN    "\x1b[96m"
#define ANSI_BRIGHT_WHITE   "\x1b[97m"

/* Background colors */
#define ANSI_BG_BLACK       "\x1b[40m"
#define ANSI_BG_RED         "\x1b[41m"
#define ANSI_BG_GREEN       "\x1b[42m"
#define ANSI_BG_YELLOW      "\x1b[43m"
#define ANSI_BG_BLUE        "\x1b[44m"
#define ANSI_BG_MAGENTA     "\x1b[45m"
#define ANSI_BG_CYAN        "\x1b[46m"
#define ANSI_BG_WHITE       "\x1b[47m"

/* Styles */
#define ANSI_BOLD           "\x1b[1m"
#define ANSI_DIM            "\x1b[2m"
#define ANSI_ITALIC         "\x1b[3m"
#define ANSI_UNDERLINE      "\x1b[4m"
#define ANSI_BLINK          "\x1b[5m"

/* Generic color printer */
#define PRINT_COLOR(COLOR, ...)                 \
    do                                          \
    {                                           \
        printf(COLOR);                          \
        printf(__VA_ARGS__);                    \
        printf(ANSI_RESET "\n");                \
    } while (0)

/* Foreground colors */
#define PRINT_R(...) PRINT_COLOR(ANSI_RED, __VA_ARGS__)
#define PRINT_G(...) PRINT_COLOR(ANSI_GREEN, __VA_ARGS__)
#define PRINT_Y(...) PRINT_COLOR(ANSI_YELLOW, __VA_ARGS__)
#define PRINT_B(...) PRINT_COLOR(ANSI_BLUE, __VA_ARGS__)
#define PRINT_M(...) PRINT_COLOR(ANSI_MAGENTA, __VA_ARGS__)
#define PRINT_C(...) PRINT_COLOR(ANSI_CYAN, __VA_ARGS__)
#define PRINT_W(...) PRINT_COLOR(ANSI_WHITE, __VA_ARGS__)

/* Bright colors */
#define PRINT_BR(...) PRINT_COLOR(ANSI_BRIGHT_RED, __VA_ARGS__)
#define PRINT_BG(...) PRINT_COLOR(ANSI_BRIGHT_GREEN, __VA_ARGS__)
#define PRINT_BY(...) PRINT_COLOR(ANSI_BRIGHT_YELLOW, __VA_ARGS__)
#define PRINT_BB(...) PRINT_COLOR(ANSI_BRIGHT_BLUE, __VA_ARGS__)
#define PRINT_BM(...) PRINT_COLOR(ANSI_BRIGHT_MAGENTA, __VA_ARGS__)
#define PRINT_BC(...) PRINT_COLOR(ANSI_BRIGHT_CYAN, __VA_ARGS__)
#define PRINT_BW(...) PRINT_COLOR(ANSI_BRIGHT_WHITE, __VA_ARGS__)

/* Background colors */
#define PRINT_R_BG(...) PRINT_COLOR(ANSI_BG_RED, __VA_ARGS__)
#define PRINT_G_BG(...) PRINT_COLOR(ANSI_BG_GREEN, __VA_ARGS__)
#define PRINT_Y_BG(...) PRINT_COLOR(ANSI_BG_YELLOW, __VA_ARGS__)
#define PRINT_B_BG(...) PRINT_COLOR(ANSI_BG_BLUE, __VA_ARGS__)
#define PRINT_M_BG(...) PRINT_COLOR(ANSI_BG_MAGENTA, __VA_ARGS__)
#define PRINT_C_BG(...) PRINT_COLOR(ANSI_BG_CYAN, __VA_ARGS__)

/* Styled printing */
#define PRINT_BOLD(...)                        \
    do                                         \
    {                                          \
        printf(ANSI_BOLD);                     \
        printf(__VA_ARGS__);                   \
        printf(ANSI_RESET "\n");               \
    } while (0)

#define PRINT_UNDERLINE(...)                   \
    do                                         \
    {                                          \
        printf(ANSI_UNDERLINE);                \
        printf(__VA_ARGS__);                   \
        printf(ANSI_RESET "\n");               \
    } while (0)

#endif /* ANSI_COLORS_H */