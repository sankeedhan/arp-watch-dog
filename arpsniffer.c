#include <stdio.h>
#include <pcap.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>
#include <netinet/if_ether.h>
#include <string.h>
#include <unistd.h>
#include "include/color.h"

#define ARP_REQUEST 1
#define ARP_RESPONSE 2
// ARP pack struct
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

void alert_spoof(char *ip, char *mac);
void welcome_alert();
void print_available_interfaces(void);
void print_help(char *prog);
void print_version(void);
void print_mac_addr(uint8_t mac[6]);
void print_ip_addr(uint8_t ip[4]);
int sniff_arp(char *device_name);

void alert_spoof(char *ip, char *mac)
{
    char command[512];
    snprintf(command, sizeof(command),
             "sudo -u $(logname) "
             "DISPLAY=:0 "
             "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u $(logname))/bus "
             "notify-send -i info "
             "\"ARP Spoofing Detected.\" "
             "\"Too many ARP Responses from IP: %s and MAC: %s. "
             "The MAC might be spoofed. Secure system immediately.\" "
             "-a \"Arpsniffer\" -t 5000",
             ip, mac);

    int notify_rcode = system(command);
    if (notify_rcode == -1)
    {
        perror("system");
        return;
    }
}

// Done :>
void welcome_alert()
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
}

// Done :>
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

// Done :>
void print_help(char *prog)
{
    printf("Usage: %s -i <interface> [You can look for the available interfaces using -l or --lookup]\n", prog);
    printf("\n");
    printf("-h, --help\tshow this help message and exit\n");
    printf("-v, --version\tshow program's version number and exit\n");
    printf("-l, --lookup\tshow the available interfaces\n");
    printf("-i, --interface\tprovide the interface to sniff on\n");
    exit(1);
}

// Done :>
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

// Done :>
void print_mac_addr(uint8_t mac[6])
{
    for (int i = 0; i < 6; i++)
    {
        printf("%s%02x", (i == 0) ? "" : ":", mac[i]);
    }
    printf("\n");
}

// Done :>
void print_ip_addr(uint8_t ip[4])
{
    for (int i = 0; i < 4; i++)
    {
        printf("%s%d", (i == 0) ? "" : ".", ip[i]);
    }
    printf("\n");
}

int sniff_arp(char *device_name)
{
    int i;
    int counter = 1;
    time_t c_time, l_time;
    pcap_t *pack_desc;
    char error[PCAP_ERRBUF_SIZE];
    const u_char *packet;
    struct pcap_pkthdr header;
    struct ether_header *eptr; /* net/ethernet.h */
    u_char *ptr;
    arp_hdr *arpheader = NULL;

    pack_desc = pcap_open_live(device_name, BUFSIZ, 0, 1, error);
    if (pack_desc == NULL)
    {
        fprintf(stderr, "Couldn't open device %s: %s\n", device_name, error);
        print_available_interfaces();
        return -1;
    }
    printf("Listening on %s...\n", device_name);
    l_time = time(NULL);
    while (1)
    {
        packet = pcap_next(pack_desc, &header);
        if (packet == NULL)
        {
            fprintf(stderr, "Error:\n");
            return -1;
        }

        eptr = (struct ether_header *)packet;

        if (ntohs(eptr->ether_type) == ETHERTYPE_ARP)
        {
            arpheader = (arp_hdr *)(packet + 14);
            printf("---------------------------------------------\n");
            printf("Received a packet with length %d\n", header.len);
            printf("Received at %s", ctime((const time_t *)&header.ts.tv_sec));
            printf("Ethernet address length: %d\n", ETHER_HDR_LEN);
            printf("Operation Type: %s\n", (ntohs(arpheader->opcode) == ARP_REQUEST) ? "ARP REQUEST" : "ARP RESPONSE");
            ptr = eptr->ether_dhost;
            i = ETHER_ADDR_LEN;
            printf("Sender Mac:");
            print_mac_addr(arpheader->sender_mac);
            printf("Sender Ip:");
            print_ip_addr(arpheader->sender_ip);
            printf("Target Mac:");
            print_mac_addr(arpheader->target_mac);
            printf("Target Ip:");
            print_ip_addr(arpheader->target_ip);
            printf("---------------------------------------------\n");
            // printf("%d\n", counter);
            if (counter >= 10)
            {
                c_time = time(NULL);
                if (c_time - l_time < 10)
                {
                    alert_spoof("192.168.1.13", "f8:e4:33:aa:5c:3a");
                }
                // printf("%ld\n", c_time - l_time);
                l_time = time(NULL);
                counter = 1;
                continue;
            }
            counter++;
        }
        else
        {
            continue;
        }
    }
}

int main(int argc, char const *argv[])
{

    if (access("/usr/bin/notify-send", F_OK) == -1)
    {
        printf("Missing Dependencies: libnotify -bin\n");
        printf("Please run: sudo apt install libnotify-bin\n");
        exit(-1);
    }
    // alert_spoof("192.168.1.13", "f8:e4:33:aa:5c:3a");
    welcome_alert();
    if ((argc < 2) || (strncmp(argv[1], "-h", strlen("-h") + 1) == 0) || (strncmp(argv[1], "--help", strlen("--help") + 1) == 0))
    {
        print_version();
        print_help((char *)argv[0]);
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
        sniff_arp((char *)argv[2]);
    }
    else
    {
        print_version();
        print_help((char *)argv[0]);
    }

    return 0;
}
