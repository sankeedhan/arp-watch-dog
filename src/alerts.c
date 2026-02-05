#include "alerts.h"

#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <unistd.h>

static alert_config global_config;

void alert_init(alert_config *config)
{
    global_config = *config;
    if (config->syslog)
    {
        openlog("arpsniffer", LOG_PID, LOG_DAEMON);
    }
}

void alert_send(detection_result *detection)
{
    // Desktop notification
    if (global_config.desktop_notify)
    {
        char command[512];
        snprintf(command, sizeof(command),
                 "sudo -u $(logname) "
                 "DISPLAY=:0 "
                 "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u $(logname))/bus "
                 "notify-send -i %s "
                 "\"ARP Spoofing Detected.\" "
                 "\"Too many ARP Responses from IP: %s and MAC: %s. "
                 "The MAC might be spoofed. Secure system immediately.\" "
                 "-a \"Arpsniffer\" -t 5000",
                 detection->message_type, detection->suspicious_ip, detection->suspicious_mac);

        int notify_rcode = system(command);
        if (notify_rcode == -1)
        {
            syslog(LOG_WARNING, "Can't notify use notify-send. :(");
        }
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
    int notify_rcode = system(
        "sudo -u $(logname) "
        "DISPLAY=:0 "
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u $(logname))/bus "
        "notify-send -i face-cool "
        "\"You’re welcome! 😊\" "
        "\"I stopped the ARP Spoofing and Protected you.💪\" "
        "-a \"Arpsniffer\" -t 5000");
    if (notify_rcode == -1)
    {
        perror("system");
        return;
    }
    syslog(LOG_INFO, "ARP spoofing detecter is start...");
}

void alert_cleanup(void){
    printf("alert_cleanup");
}