#ifndef ALERTS_H
#define ALERTS_H

#include <stdint.h>
#include <stdbool.h>
#include "detector.h" // ← Needs detection_result type

// Alert configuration
typedef struct
{
    bool desktop_notify;
    bool syslog;
    bool log_file;
    bool is_cli;
} alert_config;

// Function declarations
void alert_init(alert_config *config);
void alert_send(detection_result *detection);
void alert_welcome(void);
void alert_cleanup(void);
void alert(const char *fmt, ...);
void desktop_notify(const char *message);
void log_message(const char *msg);

#endif // ALERTS_H