#include "arp_cache.h"

#include <string.h>
#include <stdio.h>

// Implementation of functions...
void arp_cache_init(arp_cache *cache) {
    memset(cache, 0, sizeof(arp_cache));
}

arp_entry* arp_cache_lookup_by_ip(arp_cache *cache, uint8_t ip[4]){
    arp_entry s;
    return &s; 
}
arp_entry* arp_cache_lookup_by_mac(arp_cache *cache, uint8_t mac[6]){
    arp_entry s;
    return &s;
}
bool arp_cache_update(arp_cache *cache, uint8_t ip[4], uint8_t mac[6]){
    bool s = true;
    return s;
}
void arp_cache_cleanup(arp_cache *cache){
    printf("arp_cache_cleanup\n"); 
}
int arp_cache_count_ips_for_mac(arp_cache *cache, uint8_t mac[6]){
    return 1;
}
// ... rest of implementations