#include "common.h"

#include <stdio.h>
#include <string.h>

void print_mac_addr(const uint8_t mac[6]) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void print_ip_addr(const uint8_t ip[4]) {
    printf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
}

int compare_mac(const uint8_t mac1[6], const uint8_t mac2[6]) {
    return memcmp(mac1, mac2, MAC_ADDR_LEN);
}

int compare_ip(const uint8_t ip1[4], const uint8_t ip2[4]) {
    return memcmp(ip1, ip2, IP_ADDR_LEN);
}