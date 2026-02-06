#include "detector.h"

#include <string.h>
#include <stdio.h>
#include <time.h>
#include "alerts.h" // ← For triggering alerts
#include "common.h"

// Helper structures for flood detection
typedef struct
{
    uint8_t mac[6];
    time_t last_seen;
    int count;
} flood_tracker;

typedef struct
{
    int e_count;
    flood_tracker flood_entries[64];
    time_t start_time;
} flood_table;

static flood_table table;
// table.e_count = 0;

// Implementation...
detection_result detector_check_arp_packet(
    arp_cache *cache,
    uint8_t sender_ip[4],
    uint8_t sender_mac[6],
    uint16_t opcode)
{
    detection_result result = {0};

    // Check IP-MAC binding changes
    arp_entry *existing = arp_cache_lookup_by_ip(cache, sender_ip);
    if (existing != NULL)
    {
        if (memcmp(existing->mac, sender_mac, 6) != 0)
        {
            result.type = DETECT_IP_MAC_CHANGE;
            memcpy(result.suspicious_ip, sender_ip, sizeof(result.suspicious_ip));
            memcpy(result.suspicious_mac, sender_mac, sizeof(result.suspicious_mac));
            strncpy(result.description, "Warning! MAC change of IP.", sizeof(result.description));
            strncpy(result.message_type, "info", sizeof(result.message_type));
            return result;
        }
    }

    // Check MAC claiming multiple IPs
    ip_cache ips = arp_cache_count_ips_for_mac(cache, sender_mac);
    if (ips.count > MAC_MULTI_IP_THRESHOLD)
    {
        result.type = DETECT_MAC_MULTI_IP;
        memcpy(result.suspicious_ip, sender_ip, sizeof(result.suspicious_ip));
        memcpy(result.suspicious_mac, sender_mac, sizeof(result.suspicious_mac));
        strncpy(result.description, "Warning: Same MAC but multible IP Entry.", sizeof(result.description));
        strncpy(result.message_type, "info", sizeof(result.message_type));
        // for (int i = 0; i < ips.count; i++)
        // {
        //     print_ip_addr(ips.entries[i]);
        //     printf("\n");
        // }
        return result;
    }
    result.type = DETECT_NONE;
    return result;
}

bool detector_is_flood(uint8_t mac[6], time_t current_time)
{
    if ((table.e_count == 0) || (table.e_count >= 64)||(time(NULL)-table.start_time>ARP_FLOOD_TIMEOUT))
    {
        arp_flood_cleanup();
        memcpy(table.flood_entries[table.e_count].mac, mac, sizeof(table.flood_entries[table.e_count].mac));
        table.flood_entries[table.e_count].last_seen = current_time;
        table.flood_entries[table.e_count].count = 1;
        table.e_count++;
        return false;
    }
    for (int i = 0; i < table.e_count; i++)
    {
        if (compare_mac(table.flood_entries[i].mac, mac) == 0)
        {
            if (((current_time - table.flood_entries[i].last_seen) < ARP_FLOOD_WINDOW_SEC) & (table.flood_entries[i].count > ARP_FLOOD_THRESHOLD))
            {
                table.flood_entries[i].last_seen = current_time;
                table.flood_entries[i].count = 1;
                return true;
            }
            table.flood_entries[i].last_seen = current_time;
            table.flood_entries[i].count++;
            return false;
        }
    }
    memcpy(table.flood_entries[table.e_count].mac, mac, sizeof(table.flood_entries[table.e_count].mac));
    table.flood_entries[table.e_count].last_seen = current_time;
    table.flood_entries[table.e_count].count = 1;
    table.e_count++;
    return false;
}

// void arp_flood_init(void)
// {
//     memset(table.flood_entries, 0, sizeof(table.flood_entries));
//     table.e_count = 0;
//     table.start_time = time(NULL);
// }
void arp_flood_cleanup(void)
{
    memset(&table, 0, sizeof(flood_table));
    table.start_time = time(NULL);
}