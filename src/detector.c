#include "detector.h"

#include <string.h>
#include <stdio.h>
#include <time.h>
#include "alerts.h"  // ← For triggering alerts

// Helper structures for flood detection
typedef struct {
    uint8_t mac[6];
    time_t last_seen;
    int count;
} flood_tracker;

static flood_tracker flood_table[64];

// Implementation...
detection_result detector_check_arp_packet(
    arp_cache *cache,
    uint8_t sender_ip[4],
    uint8_t sender_mac[6],
    uint16_t opcode
) {
    detection_result result = {0};
    
    // Check IP-MAC binding changes
    arp_entry *existing = arp_cache_lookup_by_ip(cache, sender_ip);
    if (existing != NULL) {
        if (memcmp(existing->mac, sender_mac, 6) != 0) {
            result.type = DETECT_IP_MAC_CHANGE;
            // Fill details...
        }
    }
    
    // Check MAC claiming multiple IPs
    int ip_count = arp_cache_count_ips_for_mac(cache, sender_mac);
    if (ip_count > MAC_MULTI_IP_THRESHOLD) {
        result.type = DETECT_MAC_MULTI_IP;
        // Fill details...
    }
    
    return result;
}

bool detector_is_flood(uint8_t mac[6], time_t current_time){
    bool s = true;
    return s;
}