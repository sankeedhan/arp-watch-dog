#ifndef ARPWATCHDOG_VERSION
#define ARPWATCHDOG_VERSION "unknown"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pcap.h>
#include <net/ethernet.h>
#include <netinet/if_ether.h>
#include <stdbool.h>
#include <time.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <sys/socket.h>
#include <stddef.h>
#include <stdarg.h>

// Your project headers - order matters!
#include "arp_cache.h" // ← All project headers
#include "detector.h"
#include "alerts.h"
#include "common.h"
#include "color.h"
#include "interfaces.h"
#include "logs.h"

// ARP header definition (could also go in detector.h)
#define ARP_REQUEST 1
#define ARP_RESPONSE 2
#define ETHERNET_HEADER_LEN 14

typedef struct _arp_hdr arp_hdr;
struct _arp_hdr
{
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t opcode;
    uint8_t sender_mac[6];
    uint8_t sender_ip[4];
    uint8_t target_mac[6];
    uint8_t target_ip[4];
};

typedef struct
{
    uint16_t counter;
    uint8_t device_mac_addr[6];
} device_stats_t;

// Global state
static arp_cache g_cache;
static pcap_t *g_handle = NULL;

void signal_handler(int signo);
void print_help(char *prog);
void print_version(void);
int get_mac(const char *ifname, uint8_t mac[6]);
void sniffing_packet(u_char *device, const struct pcap_pkthdr *header, const u_char *data);
int sniff_arp(char *device_name);

// Signal handler for cleanup
void signal_handler(int signo)
{
    printf("\nShutting down gracefully...\n");
    if (g_handle)
    {
        pcap_close(g_handle);
    }
    arp_cache_cleanup(&g_cache);
    printf("%d\n", signo);
    exit(0);
}

void print_help(char *prog)
{
    printf("Usage: %s -i <interface> [You can look for the available interfaces using -l or --lookup]\n", prog);
    printf("\n");
    printf("-h, --help\tshow this help message and exit\n");
    printf("-v, --version\tshow program's version number and exit\n");
    printf("-l, --lookup\tshow the available interfaces\n");
    printf("-i, --interface\tprovide the interface to sniff on\n");
    printf("-a, --auto\tAuto-detect if -i not provided to sniff on\n");
}

void print_version(void)
{
    PRINT_BC(" █████╗ ██████╗ ██████╗       ██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗      ██████╗  ██████╗  ██████╗ ");
    PRINT_BC("██╔══██╗██╔══██╗██╔══██╗      ██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║      ██╔══██╗██╔═══██╗██╔════╝ ");
    PRINT_BC("███████║██████╔╝██████╔╝█████╗██║ █╗ ██║███████║   ██║   ██║     ███████║█████╗██║  ██║██║   ██║██║  ███╗");
    PRINT_BC("██╔══██║██╔══██╗██╔═══╝ ╚════╝██║███╗██║██╔══██║   ██║   ██║     ██╔══██║╚════╝██║  ██║██║   ██║██║   ██║");
    PRINT_BC("██║  ██║██║  ██║██║           ╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║      ██████╔╝╚██████╔╝╚██████╔╝");
    PRINT_BC("╚═╝  ╚═╝╚═╝  ╚═╝╚═╝            ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝      ╚═════╝  ╚═════╝  ╚═════╝ ");
    printf("%*s%sARP Spoof Detector %s%s\n",
           30, "",
           ANSI_BRIGHT_MAGENTA,
           ARPWATCHDOG_VERSION,
           ANSI_RESET);
    printf("%*s%sThis tool will sniff for ARP packets in the interface and can possibly detect%s\n",
           8, "",
           ANSI_BRIGHT_WHITE,
           ANSI_RESET);

    printf("%*s%sif there is an ongoing ARP spoofing attack. This tool is still in a beta stage :)%s\n",
           8, "",
           ANSI_BRIGHT_WHITE,
           ANSI_RESET);
    printf("\n");
}

int get_mac(const char *ifname, uint8_t mac[6])
{
    int fd;
    struct ifreq ifr;

    // Create a socket for ioctl calls
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
    {
        perror("socket");
        return -1;
    }

    memset(&ifr, 0, sizeof(struct ifreq));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    // Perform ioctl to get hardware address
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0)
    {
        perror("ioctl");
        close(fd);
        return -1;
    }

    close(fd);

    // Copy MAC address (Ethernet = 6 bytes)
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    return 0;
}

void sniffing_packet(u_char *device, const struct pcap_pkthdr *header, const u_char *data)
{
    device_stats_t *device_data = (device_stats_t *)device;
    device_data->counter++;
    arp_hdr *arp_header = (arp_hdr *)(data + ETHERNET_HEADER_LEN);
    if ((ntohs(arp_header->opcode) == ARP_RESPONSE)) // & (compare_mac(device_data->device_mac_addr, arp_header->sender_mac) != 0)
    {
        detection_result result = detector_check_arp_packet(&g_cache, arp_header->sender_ip, arp_header->sender_mac, arp_header->opcode);
        if (detector_is_flood(arp_header->sender_mac, time(NULL)) == true)
        {
            result.type = DETECT_ARP_FLOOD;
            memcpy(result.suspicious_ip, arp_header->sender_ip, sizeof(result.suspicious_ip));
            memcpy(result.suspicious_mac, arp_header->sender_mac, sizeof(result.suspicious_mac));
            strncpy(result.description, "Warning! ARP Flooding...", sizeof(result.description));
            strncpy(result.message_type, "info", sizeof(result.message_type));
        }
        if (result.type != DETECT_NONE)
        {
            alert_send(&result);
        }
        arp_cache_update(&g_cache, arp_header->sender_ip, arp_header->sender_mac);
        // arp_cache_print(&g_cache);
    }

    //     **For each ARP packet:**
    // 1. Update the ARP cache
    // 2. Check for spoofing
    // 3. Send alerts if needed

    // **Flow idea:**
    // ```
    // If (ARP Response):  // Only care about responses
    //     result = detector_check_arp_packet(cache, sender_ip, sender_mac, opcode)

    //
}

int sniff_arp(char *device_name)
{
    pcap_t *pack_desc;
    char errbuf[PCAP_ERRBUF_SIZE];
    char filter_exp[] = "arp";
    bpf_u_int32 net, mask;
    struct bpf_program fp;
    uint8_t device_mac[6];
    device_stats_t device_data;

    if (get_mac((const char *)device_name, device_mac) == -1)
    {
        fprintf(stderr, "Couldn't get mac address of the device:(\n");
        exit(-1);
    }
    device_data.counter = 0;
    memcpy(device_data.device_mac_addr, device_mac, 6);

    // Get network and mask
    if (pcap_lookupnet(device_name, &net, &mask, errbuf) == -1)
    {
        fprintf(stderr, "Couldn't get netmask for device %s: %s\n", device_name, errbuf);
        exit(-1);
    }

    // Open device for live capture
    pack_desc = pcap_open_live(device_name, BUFSIZ, 1, 1, errbuf);
    if (pack_desc == NULL)
    {
        fprintf(stderr, "Couldn't open device %s: %s\n", device_name, errbuf);
        // TODO
        //  config->desktop_notify = false;
        //  alert_send()
        PRINT_R("***Network Interfaces***");
        interfaces_lookup();
        exit(-1);
    }

    // Compile and set the filter for ARP packet
    if (pcap_compile(pack_desc, &fp, filter_exp, 0, net) == -1)
    {
        fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(pack_desc));
        exit(-1);
    }
    if (pcap_setfilter(pack_desc, &fp) == -1)
    {
        fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(pack_desc));
        exit(-1);
    }

    // printf("Listening on %s...\n", device_name);

    if (pcap_loop(pack_desc, -1, sniffing_packet, (u_char *)&device_data) == -1)
    {
        fprintf(stderr, "Couldn't loop %s\n", pcap_geterr(pack_desc));
        exit(-1);
    }
    return 0;
}

//  Runtime mode
typedef enum
{
    RUN_MODE_CLI,     // running in terminal by human
    RUN_MODE_SERVICE, // running as systemd service
} RunMode;

static RunMode g_run_mode = RUN_MODE_CLI; // default

//  Detect mode automatically
RunMode detect_run_mode(void)
{
    // isatty() returns 1 if stdin is a real terminal (human at keyboard)
    // systemd connects stdin to /dev/null — NOT a tty
    // So isatty(STDIN_FILENO) == 0 means we're a service
    if (!isatty(STDIN_FILENO))
    {
        return RUN_MODE_SERVICE;
    }

    // Also check INVOCATION_ID — systemd sets this env var
    // for every service it spawns. Terminals never have this.
    if (getenv("INVOCATION_ID") != NULL)
    {
        return RUN_MODE_SERVICE;
    }

    return RUN_MODE_CLI;
}

int main(int argc, char *argv[])
{
    if (geteuid() != 0)
    {
        PRINT_R("You don't have permission.");
        exit(-1);
    }
    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGSEGV, signal_handler);

    // Detect mode FIRST before anything else
    g_run_mode = detect_run_mode();

    // Init logger based on mode
    if (g_run_mode == RUN_MODE_SERVICE)
    {
        alert_config config = {
            .desktop_notify = false,
            .syslog = true,
            .log_file = true,
            .is_cli = false,
        };
        alert_init(&config);

        if (config.desktop_notify)
        {
            if (access("/usr/bin/notify-send", F_OK) == -1)
            {
                printf("Missing Dependencies: libnotify -bin\n");
                printf("Please run: sudo apt install libnotify-bin\n");
                exit(-1);
            }
        }
        alert_welcome();
    }
    else
    {
        alert_config config = {
            .desktop_notify = false,
            .syslog = false,
            .log_file = false,
            .is_cli = true,
        };
        alert_init(&config);

        if (config.desktop_notify)
        {
            if (access("/usr/bin/notify-send", F_OK) == -1)
            {
                printf("Missing Dependencies: libnotify -bin\n");
                printf("Please run: sudo apt install libnotify-bin\n");
                exit(-1);
            }
        }
    }

    if ((argc == 1) || (strncmp(argv[1], "-a", strlen("-a") + 1) == 0) || (strncmp(argv[1], "--auto", strlen("--auto") + 1) == 0))
    {
        print_version();
        RouteEntry routes[MAX_IFACES];
        int n = get_default_routes(routes, MAX_IFACES);
        log_info("[*] Auto-detecting network interface...");
        // printf("[*] Auto-detecting network interface...\n");
        if (n <= 0)
        {
            log_info("[*] No default route found.");
            // printf("[*] No default route found.\n");
            exit(-1);
        }

        if (n == 1)
        {
            log_info("[*] Found default route on: %s", routes[0].name);
            // printf("[*] Found default route on: %s\n", routes[0].name);
        }
        else
        {
            log_info("[*] Multiple active interfaces found:");
            // printf("[*] Multiple active interfaces found:\n");
            for (int i = 0; i < n; i++)
            {
                struct in_addr addr;
                addr.s_addr = routes[i].gateway;
                log_info("    #%d  %-6s (has default route, metric=%d)",
                         i, routes[i].name, routes[i].metric);
                // printf("    #%d  %-6s (has default route, metric=%d)\n",
                //        i, routes[i].name, routes[i].metric);
            }
        }

        // Select lowest metric
        int best = 0;
        for (int i = 1; i < n; i++)
        {
            if (routes[i].metric < routes[best].metric)
                best = i;
        }

        struct in_addr gwaddr;
        gwaddr.s_addr = routes[best].gateway;
        if (n > 1)
        {
            log_info("[*] Selected: %s (lowest metric)", routes[best].name);
            // printf("[*] Selected: %s (lowest metric)\n", routes[best].name);
            log_info("[*] Override with: sudo arpwatchdog -i your-interface");
            // printf("[*] Override with: sudo arpwatchdog -i your-interface\n");
        }
        log_info("[*] Starting ARP monitoring on %s...", routes[best].name);
        // printf("[*] Starting ARP monitoring on %s...\n", routes[best].name);
        log_info("[*] Gateway IP: %s", inet_ntoa(gwaddr));
        // printf("[*] Gateway IP: %s\n", inet_ntoa(gwaddr));
        arp_cache_init(&g_cache);
        sniff_arp((char *)routes[best].name);
    }
    else if ((strncmp(argv[1], "-h", strlen("-h") + 1) == 0) || (strncmp(argv[1], "--help", strlen("--help") + 1) == 0))
    {
        print_version();
        print_help((char *)argv[0]);
        exit(1);
    }
    else if ((strncmp(argv[1], "-v", strlen("-v") + 1) == 0) || (strncmp(argv[1], "--version", strlen("--version") + 1) == 0))
    {
        print_version();
        exit(1);
    }
    else if ((strncmp(argv[1], "-l", strlen("-l") + 1) == 0) || (strncmp(argv[1], "--lookup", strlen("--lookup") + 1) == 0))
    {
        PRINT_R("***Network Interfaces***");
        interfaces_lookup();
        exit(1);
    }
    else if ((strncmp(argv[1], "-i", strlen("-i") + 1) == 0) || (strncmp(argv[1], "--interface", strlen("--interface") + 1) == 0))
    {
        if (argc != 3)
        {
            printf("Usage: %s -i <interface> [You can look for the available interfaces using -l or --lookup]\n", argv[0]);
            PRINT_R("***Network Interfaces***");
            interfaces_lookup();
            exit(1);
        }
        // Initialize subsystems
        arp_cache_init(&g_cache);
        sniff_arp((char *)argv[2]);
    }
    else
    {
        print_help((char *)argv[0]);
    }

    return 0;
}