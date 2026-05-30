#ifndef LOGS_H
#define LOGS_H

#include <pthread.h>
#include <stdio.h>

#define DEFAULT_LOG_PATH "/var/log/arpwatchdog/arpwatchdog.log"

// Convenience Macros
#define log_error(fmt, ...) log_msg(LOG_LEVEL_ERROR, __FILE__, __LINE__, fmt, ##__VA_ARGS__)
#define log_warn(fmt, ...) log_msg(LOG_LEVEL_WARN, __FILE__, __LINE__, fmt, ##__VA_ARGS__)
#define log_notice(fmt, ...) log_msg(LOG_LEVEL_NOTICE, __FILE__, __LINE__, fmt, ##__VA_ARGS__)
#define log_info(fmt, ...) log_msg(LOG_LEVEL_INFO, __FILE__, __LINE__, fmt, ##__VA_ARGS__)
#define log_debug(fmt, ...) log_msg(LOG_LEVEL_DEBUG, __FILE__, __LINE__, fmt, ##__VA_ARGS__)

// Log Levels
typedef enum
{
    LOG_LEVEL_ERROR = 0,
    LOG_LEVEL_WARN = 1,
    LOG_LEVEL_NOTICE = 2,
    LOG_LEVEL_INFO = 3,
    LOG_LEVEL_DEBUG = 4,
} LogLevel;

static const char *LOG_LEVEL_STR[] = {
    "ERROR",
    "WARN",
    "NOTICE",
    "INFO",
    "DEBUG",
};

// Logger State
typedef struct
{
    FILE *fp;
    char path[256];
    pthread_mutex_t lock;
    LogLevel min_level;
    int also_syslog;     // mirror to syslog (journald picks this up)
    int also_stderr;     // useful during dev
    int is_cli;     // useful for check cli or not
    long max_size_bytes; // rotate when file hits this
    int max_rotations;   // keep N rotated files
} Logger;

static Logger g_logger = {
    .fp = NULL,
    .path = DEFAULT_LOG_PATH,
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .min_level = LOG_LEVEL_INFO,
    .also_syslog = 1,
    .also_stderr = 0,
    .is_cli = 0,
    .max_size_bytes = 10 * 1024 * 1024, // 10MB before rotate
    .max_rotations = 5,
};

static int ensure_log_dir(const char *filepath);
static void rotate_log_locked(void);
static void check_rotate_locked(void);
int logger_init(const char *path, LogLevel min_level, int also_syslog, int also_stderr, int is_cli);
void logger_close(void);
void log_msg(LogLevel level, const char *file, int line, const char *fmt, ...);

#endif