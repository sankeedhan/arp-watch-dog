#include "interfaces.h"

#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <string.h>
#include <stddef.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>

// Convert dotted netmask to CIDR prefix length
int mask_to_prefix(const char *mask) {
    struct in_addr addr;
    if (inet_aton(mask, &addr) == 0) return -1;
    unsigned long m = ntohl(addr.s_addr);
    int prefix = 0;
    while (m) {
        prefix += (m & 1);
        m >>= 1;
    }
    return prefix;
}

// Get IP and netmask for an interface
int get_ip_netmask(const char *iface, char *ipbuf, size_t iplen, char *maskbuf, size_t masklen) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return -1;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    ifr.ifr_name[IFNAMSIZ - 1] = '\0';

    if (ioctl(sock, SIOCGIFADDR, &ifr) == 0) {
        struct sockaddr_in *addr = (struct sockaddr_in *)&ifr.ifr_addr;
        snprintf(ipbuf, iplen, "%s", inet_ntoa(addr->sin_addr));
    }

    if (ioctl(sock, SIOCGIFNETMASK, &ifr) == 0) {
        struct sockaddr_in *mask = (struct sockaddr_in *)&ifr.ifr_netmask;
        snprintf(maskbuf, masklen, "%s", inet_ntoa(mask->sin_addr));
    }

    close(sock);
    return 0;
}


void interfaces_lookup(void) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *interfaces, *temp;

    if (pcap_findalldevs(&interfaces, errbuf) == -1) {
        fprintf(stderr, "Can't find devices: %s\n", errbuf);
        exit(EXIT_FAILURE);
    }

    for (temp = interfaces; temp; temp = temp->next) {
        char ip[64], mask[64];
        if (get_ip_netmask(temp->name, ip, sizeof(ip), mask, sizeof(mask)) == 0) {
            int prefix = mask_to_prefix(mask);
            if (prefix >= 0)
                printf("[*] %s %s/%d\n", temp->name, ip, prefix);
            else
                printf("[*] %s %s/%s\n", temp->name, ip, mask);
        }
    }

    pcap_freealldevs(interfaces);
}





int get_default_routes(RouteEntry *routes, int max_routes) {
    FILE *fp = fopen("/proc/net/route", "r");
    if (!fp) {
        perror("fopen");
        return -1;
    }

    char line[256];
    unsigned long destination, gateway;
    int flags, metric;
    int count = 0;

    // Skip header
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return -1;
    }

    while (fgets(line, sizeof(line), fp)) {
        char iface[IFACE_LEN];
        if (sscanf(line, "%63s %lx %lx %X %*d %*d %d",
                   iface, &destination, &gateway, &flags, &metric) < 5)
            continue;

        if (destination == 0 && count < max_routes) {
            strncpy(routes[count].name, iface, IFACE_LEN - 1);
            routes[count].name[IFACE_LEN - 1] = '\0';
            routes[count].gateway = gateway;
            routes[count].metric = metric;
            count++;
        }
    }

    fclose(fp);
    return count;
}

