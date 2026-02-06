#ifndef ARP_CACHE_H
#define ARP_CACHE_H

#include <stdint.h>
#include <time.h>
#include <stdbool.h>

// Constants
#define MAX_ARP_CACHE_SIZE 256
#define MAX_IP_CACHE_SIZE 5
#define ARP_ENTRY_TIMEOUT 300 // 5 minutes

// Data structures
typedef struct
{
    uint8_t ip[4];
    uint8_t mac[6];
    time_t first_seen;
    time_t last_seen;
    int change_count;
    uint8_t previous_mac[6]; // For tracking changes
} arp_entry;

typedef struct
{
    arp_entry entries[MAX_ARP_CACHE_SIZE];
    int count;
    time_t time_s;
} arp_cache;

typedef struct
{
    uint8_t *entries[MAX_IP_CACHE_SIZE];
    int count;
} ip_cache;

// Function declarations
void arp_cache_init(arp_cache *cache);
arp_entry *arp_cache_lookup_by_ip(arp_cache *cache, uint8_t ip[4]);
arp_entry *arp_cache_lookup_by_mac(arp_cache *cache, uint8_t mac[6]);
bool arp_cache_update(arp_cache *cache, uint8_t ip[4], uint8_t mac[6]);
void arp_cache_cleanup(arp_cache *cache);
ip_cache arp_cache_count_ips_for_mac(arp_cache *cache, uint8_t mac[6]);
void arp_cache_print(arp_cache *cache);

#endif // ARP_CACHE_H