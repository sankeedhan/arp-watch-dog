#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>

#define MAC_ADDR_LEN 6
#define IP_ADDR_LEN 4

void print_mac_addr(const uint8_t mac[6]);
void print_ip_addr(const uint8_t ip[4]);
int compare_mac(const uint8_t mac1[6], const uint8_t mac2[6]);
int compare_ip(const uint8_t ip1[4], const uint8_t ip2[4]);

#endif