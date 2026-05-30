#include "alerts.h"

#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <unistd.h>
#include <stdarg.h>
#include <time.h>

#include "logs.h"

static alert_config global_config;

void alert_init(alert_config *config)
{
    global_config = *config;
    // openlog("arpwatchdog", LOG_PID | LOG_NDELAY, LOG_DAEMON);
    // Init logger first — before anything else
    if (logger_init("/var/log/arpwatchdog/arpwatchdog.log",
                    LOG_LEVEL_DEBUG,
                    config->syslog, // also_syslog = yes → journald gets it
                    0,              // also_stderr = no in prod, yes during dev
                    config->is_cli) != 0)
    {
        fprintf(stderr, "FATAL: logger init failed\n");
    }
}

void alert_send(detection_result *detection)
{
    // Create string representations
    char ip_str[16];
    char mac_str[18];

    // Format IP address
    snprintf(ip_str, sizeof(ip_str), "%d.%d.%d.%d",
             detection->suspicious_ip[0],
             detection->suspicious_ip[1],
             detection->suspicious_ip[2],
             detection->suspicious_ip[3]);

    // Format MAC address
    snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x",
             detection->suspicious_mac[0],
             detection->suspicious_mac[1],
             detection->suspicious_mac[2],
             detection->suspicious_mac[3],
             detection->suspicious_mac[4],
             detection->suspicious_mac[5]);

    // Desktop notification
    if (global_config.desktop_notify)
    {
        // char command[512];
        // snprintf(command, sizeof(command),
        //          "sudo -u $(logname) "
        //          "DISPLAY=:0 "
        //          "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u $(logname))/bus "
        //          "notify-send -i arpwatchdog "
        //          "\"ARP Spoofing Detected\" "
        //          "\"%s from IP: %s and MAC: %s\" "
        //          "-a \"ARPwatchdog\" -t 5000",
        //          detection->description,
        //          ip_str,
        //          mac_str);

        // system(command);
        char msg[512];
        snprintf(msg, sizeof(msg), "ARP Spoofing Detected: %s from IP: %s and MAC: %s", detection->description,
                 ip_str,
                 mac_str);
        desktop_notify(msg);
    }

    // Syslog
    if (global_config.syslog)
    {
        syslog(LOG_WARNING, "ARP spoofing: %s", detection->description);
    }

    // Log file
    // if (global_config.log_file)
    // {
    //     FILE *fp = fopen(global_config.log_path, "a");
    //     // Write to file...
    // }
}
void alert_welcome(void)
{
    if (global_config.desktop_notify)
    {
        desktop_notify("Hello, ARP WATCH-DOG!🐶\nI stopped the ARP Spoofing and Protected you.💪");
        // int notify_rcode = system(
        //     "sudo -u $(logname) "
        //     "DISPLAY=:0 "
        //     "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u $(logname))/bus "
        //     "notify-send -i arpwatchdog "
        //     "\"Hello, ARP WATCH-DOG!🐶\" "
        //     "\"I stopped the ARP Spoofing and Protected you.💪\" "
        //     "-a \"ARPwatchdog\" -t 5000");
        // if (notify_rcode == -1)
        // {
        //     perror("system");
        //     return;
        // }
    }

    // Log file
    if (global_config.log_file)
    {
        log_notice("[*] ARP WATCH-DOG starting up.");
    }
}

void alert_cleanup(void)
{
    printf("alert_cleanup");
}

void desktop_notify(const char *message)
{
    char cmd[4096];

    snprintf(
        cmd,
        sizeof(cmd),
        "sudo -u $(logname) "
        "DISPLAY=:0 "
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u $(logname))/bus "
        "notify-send -i arpwatchdog "
        "\"ARP Watch Dog\" "
        "\"%s\" "
        "-a \"ARPwatchdog\" -t 5000",
        message);

    if (system(cmd) == -1)
    {
        perror("system");
    }
}

// void log_message(const char *msg)
// {
//     FILE *fp = fopen(global_config.log_path, "a");

//     if (fp == NULL)
//     {
//         perror("fopen");
//         return;
//     }

//     time_t now = time(NULL);

//     struct tm tm_info;

//     localtime_r(&now, &tm_info);

//     char timestamp[32];

//     strftime(timestamp,
//              sizeof(timestamp),
//              "%Y-%m-%d %H:%M:%S",
//              &tm_info);

//     fprintf(fp,
//             "[%s] %s\n",
//             timestamp,
//             msg);

//     fclose(fp);
// }