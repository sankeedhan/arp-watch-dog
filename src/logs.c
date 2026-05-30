#include "logs.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <fcntl.h>
#include <syslog.h>

#include "color.h"

// Internal: Create Log Directory if Missing
static int ensure_log_dir(const char *filepath)
{
    char dir[256];
    strncpy(dir, filepath, sizeof(dir) - 1);

    // Find last slash — get the directory part
    char *slash = strrchr(dir, '/');
    if (!slash)
        return 0; // no directory component
    *slash = '\0';

    // mkdir -p equivalent
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", dir);
    for (char *p = tmp + 1; *p; p++)
    {
        if (*p == '/')
        {
            *p = '\0';
            if (mkdir(tmp, 0750) != 0 && errno != EEXIST)
            {
                fprintf(stderr, "[logger] mkdir(%s) failed: %s\n",
                        tmp, strerror(errno));
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0750) != 0 && errno != EEXIST)
    {
        fprintf(stderr, "[logger] mkdir(%s) failed: %s\n",
                tmp, strerror(errno));
        return -1;
    }
    return 0;
}

// Internal: Rotate Logs
// Produces: arpwatchdog.log.1, arpwatchdog.log.2 ... like logrotate
static void rotate_log_locked(void)
{
    if (g_logger.fp)
    {
        fclose(g_logger.fp);
        g_logger.fp = NULL;
    }

    // Shift existing rotated files: .4 → delete, .3 → .4, ..., .1 → .2
    for (int i = g_logger.max_rotations - 1; i >= 1; i--)
    {
        char old_name[300], new_name[300];
        snprintf(old_name, sizeof(old_name), "%s.%d", g_logger.path, i);
        snprintf(new_name, sizeof(new_name), "%s.%d", g_logger.path, i + 1);
        rename(old_name, new_name); // ignore errors — file may not exist
    }

    // Rotate current → .1
    char rotated[300];
    snprintf(rotated, sizeof(rotated), "%s.1", g_logger.path);
    rename(g_logger.path, rotated);

    // Reopen fresh log file
    g_logger.fp = fopen(g_logger.path, "a");
    if (!g_logger.fp)
    {
        fprintf(stderr, "[logger] FATAL: can't reopen log after rotate: %s\n",
                strerror(errno));
    }
}

// Internal: Check Size and Rotate if Needed
static void check_rotate_locked(void)
{
    if (!g_logger.fp || g_logger.max_size_bytes <= 0)
        return;

    long pos = ftell(g_logger.fp);
    if (pos >= g_logger.max_size_bytes)
    {
        rotate_log_locked();
    }
}

// Public API: Init Logger
int logger_init(const char *path, LogLevel min_level,
                int also_syslog, int also_stderr, int is_cli)
{

    if (is_cli == 0)
    {
        if (ensure_log_dir(path) != 0)
            return -1;

        pthread_mutex_lock(&g_logger.lock);

        strncpy(g_logger.path, path, sizeof(g_logger.path) - 1);
        g_logger.min_level = min_level;
        g_logger.also_syslog = also_syslog;
        g_logger.also_stderr = also_stderr;

        g_logger.fp = fopen(path, "a");
        if (!g_logger.fp)
        {
            fprintf(stderr, "[logger] fopen(%s) failed: %s\n",
                    path, strerror(errno));
            pthread_mutex_unlock(&g_logger.lock);
            return -1;
        }

        // Line buffering — flush after each \n (good balance of perf vs safety)
        setvbuf(g_logger.fp, NULL, _IOLBF, 0);

        if (also_syslog)
        {
            // Connect to journald / syslog
            openlog("arpwatchdog", LOG_PID | LOG_NDELAY, LOG_DAEMON);
        }

        pthread_mutex_unlock(&g_logger.lock);
    }
    else
    {
        g_logger.is_cli = is_cli;
    }

    return 0;
}

// Public API: Close Logger
void logger_close(void)
{
    if (g_logger.is_cli == 0)
    {
        pthread_mutex_lock(&g_logger.lock);
        if (g_logger.fp)
        {
            fclose(g_logger.fp);
            g_logger.fp = NULL;
        }
        if (g_logger.also_syslog)
        {
            closelog();
        }
        pthread_mutex_unlock(&g_logger.lock);
    }
}

// Public API: Core Log Function
void log_msg(LogLevel level, const char *file, int line, const char *fmt, ...)
{

    if (level > g_logger.min_level)
        return; // fast path — level filtered

    // Format the user message
    char user_msg[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(user_msg, sizeof(user_msg), fmt, args);
    va_end(args);

    // ── Timestamp ────────────────────────────────────────────────────────────
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_info;
    localtime_r(&ts.tv_sec, &tm_info);

    char timestamp[40];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", &tm_info);

    // Add milliseconds (Apache error.log does this)
    char ts_ms[48];
    snprintf(ts_ms, sizeof(ts_ms), "%s.%03ld", timestamp, ts.tv_nsec / 1000000);

    // Full log line
    // Apache format: [timestamp] [level] [pid N] file:line message
    char log_line[1200];
    snprintf(log_line, sizeof(log_line),
             "[%s] [%s] [pid %d] %s:%d — %s",
             ts_ms,
             LOG_LEVEL_STR[level],
             getpid(),
             file, line,
             user_msg);

    if (g_logger.is_cli == 0)
    {

        pthread_mutex_lock(&g_logger.lock);

        // Write to file
        if (g_logger.fp)
        {
            check_rotate_locked();
            fprintf(g_logger.fp, "%s\n", log_line);
            // Flush immediately on ERROR — don't lose critical logs on crash
            if (level == LOG_LEVEL_ERROR)
            {
                fflush(g_logger.fp);
                fsync(fileno(g_logger.fp)); // force kernel buffer → disk
            }
        }

        // Mirror to syslog/journald
        if (g_logger.also_syslog)
        {
            static const int syslog_levels[] = {
                LOG_ERR, LOG_WARNING, LOG_NOTICE, LOG_INFO, LOG_DEBUG};
            syslog(syslog_levels[level], "%s", log_line);
        }

        // Mirror to stderr
        if (g_logger.also_stderr)
        {
            fprintf(stderr, "%s\n", log_line);
        }

        pthread_mutex_unlock(&g_logger.lock);
    }
    // CLI MODE
    else
    {
        // Check if terminal supports color
        int use_color = isatty(STDOUT_FILENO);
        if (use_color)
        {
            switch (level)
            {
            case 0:
                PRINT_R(log_line);
                break;
            case 1:
                PRINT_Y(log_line);
                break;
            case 2:
                PRINT_B(log_line);
                break;
            case 3:
                PRINT_B(log_line);
                break;
            default:
                fprintf(stdout, "%s\n", log_line);
            }
        }
        else
        {
            // No color — piped output, file redirect etc
            fprintf(stdout, "%s\n", log_line);
        }

        // DEBUG level also shows file:line:func
        if (level == LOG_LEVEL_DEBUG)
        {
            // fprintf(stdout, "%s:%d %s()\n", file, line, func);
        }
    }
}
