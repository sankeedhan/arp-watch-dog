#include <stdio.h>

#ifndef ANSI_COLORS_H
#define ANSI_COLORS_H

#define ANSI_COLOR_RED        "\x1b[31m"
#define ANSI_COLOR_GREEN      "\x1b[32m"
#define ANSI_COLOR_YELLOW     "\x1b[33m"
#define ANSI_COLOR_BLUE       "\x1b[34m"
#define ANSI_COLOR_MAGENTA    "\x1b[35m"
#define ANSI_COLOR_CYAN       "\x1b[36m"

#define ANSI_COLOR_RED_B      "\x1b[41m"
#define ANSI_COLOR_GREEN_B    "\x1b[42m"
#define ANSI_COLOR_YELLOW_B   "\x1b[43m"
#define ANSI_COLOR_BLUE_B     "\x1b[44m"
#define ANSI_COLOR_MAGENTA_B  "\x1b[45m"
#define ANSI_COLOR_CYAN_B     "\x1b[46m"

#define ANSI_COLOR_RESET      "\x1b[0m"

#endif /* ANSI_COLORS_H */


#define PRINT_R(X) printf("%s%s%s\n", ANSI_COLOR_RED, X, ANSI_COLOR_RESET)
#define PRINT_R_B(X) printf("%s%s%s\n", ANSI_COLOR_RED_B, X, ANSI_COLOR_RESET)

#define PRINT_G(X) printf("%s%s%s\n", ANSI_COLOR_GREEN, X, ANSI_COLOR_RESET)
#define PRINT_G_B(X) printf("%s%s%s\n", ANSI_COLOR_GREEN_B, X, ANSI_COLOR_RESET)

#define PRINT_Y(X) printf("%s%s%s\n", ANSI_COLOR_YELLOW, X, ANSI_COLOR_RESET)
#define PRINT_Y_B(X) printf("%s%s%s\n", ANSI_COLOR_YELLOW_B, X, ANSI_COLOR_RESET)

#define PRINT_B(X) printf("%s%s%s\n", ANSI_COLOR_BLUE, X, ANSI_COLOR_RESET)
#define PRINT_B_B(X) printf("%s%s%s\n", ANSI_COLOR_BLUE_B, X, ANSI_COLOR_RESET)

#define PRINT_M(X) printf("%s%s%s\n", ANSI_COLOR_MAGENTA, X, ANSI_COLOR_RESET)
#define PRINT_M_B(X) printf("%s%s%s\n", ANSI_COLOR_MAGENTA_B, X, ANSI_COLOR_RESET)

#define PRINT_C(X) printf("%s%s%s\n", ANSI_COLOR_CYAN, X, ANSI_COLOR_RESET)
#define PRINT_C_B(X) printf("%s%s%s\n", ANSI_COLOR_CYAN_B, X, ANSI_COLOR_RESET)
