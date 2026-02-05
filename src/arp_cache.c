#include "arp_cache.h"

#include <string.h>
#include <stdio.h>
#include <time.h>
#include "common.h"
#include "detector.h"
#include "alerts.h"

// Implementation of functions...
void arp_cache_init(arp_cache *cache)
{
    memset(cache, 0, sizeof(arp_cache));
}

arp_entry *arp_cache_lookup_by_ip(arp_cache *cache, uint8_t ip[4])
{
    if (cache->count == 0)
    {
        return NULL;
    }
    for (int i = 0; i < cache->count; i++)
    {
        if (compare_ip(ip, cache->entries[i].ip) == 0)
        {
            return &cache->entries[i];
        }
    }
    return NULL;
}

arp_entry *arp_cache_lookup_by_mac(arp_cache *cache, uint8_t mac[6])
{
    if (cache->count == 0)
    {
        return NULL;
    }
    for (int i = 0; i < cache->count; i++)
    {
        if (compare_mac(mac, cache->entries[i].mac) == 0)
        {
            return &cache->entries[i];
        }
    }
    return NULL;
}

bool arp_cache_update(arp_cache *cache, uint8_t ip[4], uint8_t mac[6])
{
    if (cache->count >= MAX_ARP_CACHE_SIZE)
    {
        arp_cache_cleanup(cache);
    }
    arp_entry *updata_data = arp_cache_lookup_by_ip(cache, ip);
    if (updata_data == NULL)
    {
        memcpy(cache->entries[cache->count].ip, ip, 4);
        memcpy(cache->entries[cache->count].mac, mac, 6);
        cache->entries[cache->count].first_seen = time(NULL);
        cache->entries[cache->count].last_seen = time(NULL);
        cache->entries[cache->count].change_count = 0;
        cache->count += 1;
        printf("update succss...\n");
        return true;
    }
    else
    {
        if (compare_mac(updata_data->mac, mac) == 0)
        {
            updata_data->last_seen = time(NULL);
            return false;
        }
        else
        {
            detection_result alert_mgs;
            alert_mgs.type = DETECT_IP_MAC_CHANGE;
            strncpy(alert_mgs.message_type, "info", sizeof(alert_mgs.message_type));
            memcpy(alert_mgs.suspicious_ip, ip, 4);
            memcpy(alert_mgs.suspicious_mac, mac, 6);
            strncpy(alert_mgs.description, "This is suspicious! (potential spoofing)", sizeof(alert_mgs.description));
            alert_send(&alert_mgs);

            memcpy(updata_data->previous_mac, updata_data->mac, 6);
            memcpy(updata_data->mac, mac, 6);
            updata_data->last_seen = time(NULL);
            updata_data->change_count++;
            return true;
        }
    }
}

void arp_cache_cleanup(arp_cache *cache)
{
    // TODO:
    printf("arp_cache_cleanup\n");
    memset(cache, 0, sizeof(arp_cache));
}

int arp_cache_count_ips_for_mac(arp_cache *cache, uint8_t mac[6])
{
    int count = 0;
    if (cache->count == 0)
    {
        return count;
    }
    for (int i = 0; i < cache->count; i++)
    {
        if (compare_mac(mac, cache->entries[i].mac) == 0)
        {
            count++;
        }
    }
    return count;
}

void arp_cache_print(arp_cache *cache)
{
    if (cache->count == 0)
    {
        printf("Nothing ...\n");
        return;
    }
    printf("=== ARP Cache (%d entries) ===\n\n", cache->count);
    for (int i = 0; i < cache->count; i++)
    {
        printf("IP : ");
        print_ip_addr(cache->entries[i].ip);
        printf("\n");
        printf("MAC : ");
        print_mac_addr(cache->entries[i].mac);
        printf("\n");
        printf("First Seen : %s", ctime(&cache->entries[i].first_seen));
        printf("Last Seen : %s", ctime((&cache->entries[i].last_seen)));
        printf("Change Count : %d\n", cache->entries[i].change_count);
        printf("Previous MAC : ");
        print_mac_addr(cache->entries[i].previous_mac);
        printf("\n");
        printf("------------------------------------\n");
    }
}