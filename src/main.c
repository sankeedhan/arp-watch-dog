#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pcap.h>
#include <net/ethernet.h>
#include <netinet/if_ether.h>
#include <stdbool.h>

// Your project headers - order matters!
#include "arp_cache.h"   // ← All project headers
#include "detector.h"
#include "alerts.c"
#include "common.h"
#include "color.h"

// ARP header definition (could also go in detector.h)
#define ARP_REQUEST 1
#define ARP_RESPONSE 2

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

// Global state
static arp_cache g_cache;
static pcap_t *g_handle = NULL;

void signal_handler(int signo);
void print_help(char *prog);
void print_version(void);
void print_available_interfaces(void);

void print_available_interfaces(void)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *interfaces, *temp;
    int i = 0;
    if (pcap_findalldevs(&interfaces, errbuf) == -1)
    {
        printf("Can't Find the devices.\n");
        exit(1);
    }
    printf("The available interfaces are:\n");
    for (temp = interfaces; temp; temp = temp->next, i++)
    {
        printf("#%02d %s\n", i, temp->name);
        // interfaces_[i] = temp->name;
    }
}

// Signal handler for cleanup
void signal_handler(int signo)
{
    printf("\nShutting down gracefully...\n");
    if (g_handle)
    {
        pcap_close(g_handle);
    }
    // alert_cleanup();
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
}

void print_version(void)
{
    PRINT_C(" █████╗ ██████╗ ██████╗   ███████╗███╗   ██╗██╗███████╗███████╗███████╗██████╗ ");
    PRINT_C("██╔══██╗██╔══██╗██╔══██╗  ██╔════╝████╗  ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗");
    PRINT_C("███████║██████╔╝██████╔╝  ███████╗██╔██╗ ██║██║█████╗  █████╗  █████╗  ██████╔╝");
    PRINT_C("██╔══██║██╔══██╗██╔═══╝   ╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗");
    PRINT_C("██║  ██║██║  ██║██║       ███████║██║ ╚████║██║██║     ██║     ███████╗██║  ██║");
    PRINT_C("╚═╝  ╚═╝╚═╝  ╚═╝╚═╝       ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝");
    printf("%*s%sARP Spoof Detector v1.0\n", 30, "", ANSI_COLOR_RED);
    PRINT_B("This tool will sniff for ARP packets in the interface and can possibly detect\nif there is an ongoing ARP spoofing attack. This tool is still in a beta stage:)");
}

int main(int argc, char *argv[])
{
    alert_config config = {
        .desktop_notify = true,
        .syslog = true,
        .log_file = false,
        .log_path = ""};
    // alert_init(&config);

    if (access("/usr/bin/notify-send", F_OK) == -1)
    {
        printf("Missing Dependencies: libnotify -bin\n");
        printf("Please run: sudo apt install libnotify-bin\n");
        exit(-1);
    }
    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGSEGV, signal_handler);
    // alert_welcome();

    if ((argc < 2) || (strncmp(argv[1], "-h", strlen("-h") + 1) == 0) || (strncmp(argv[1], "--help", strlen("--help") + 1) == 0))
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
        print_available_interfaces();
        exit(1);
    }
    else if ((strncmp(argv[1], "-i", strlen("-i") + 1) == 0) || (strncmp(argv[1], "--interface", strlen("--interface") + 1) == 0))
    {
        if (argc != 3)
        {
            print_available_interfaces();
            printf("Usage: %s -i <interface> [You can look for the available interfaces using -l or --lookup]\n", argv[0]);
            exit(1);
        }
        // sniff_arp((char *)argv[2]);
    }
    else
    {
        print_version();
        print_help((char *)argv[0]);
        exit(1);
    }

    // Initialize subsystems
    // arp_cache_init(&g_cache);

    // ... rest of main logic
    return 0;
}