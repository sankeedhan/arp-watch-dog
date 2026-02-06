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
    cache->time_s = time(NULL);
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
    if ((cache->count >= MAX_ARP_CACHE_SIZE) || (time(NULL) - cache->time_s > ARP_ENTRY_TIMEOUT))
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
    cache->time_s = time(NULL);
}

ip_cache arp_cache_count_ips_for_mac(arp_cache *cache, uint8_t mac[6])
{
    ip_cache ips;
    int count = 0;
    if (cache->count == 0)
    {
        ips.count = count;
        return ips;
    }
    for (int i = 0; i < cache->count; i++)
    {
        // TODO after is update.
        if (count >= MAX_IP_CACHE_SIZE)
        {
            break;
        }

        if (compare_mac(mac, cache->entries[i].mac) == 0)
        {
            ips.entries[count] = cache->entries[i].ip;
            count++;
        }
    }
    ips.count = count;
    return ips;
}

void arp_cache_print(arp_cache *cache)
{
    if (cache->count == 0)
    {
        printf("ARP Cache is empty.\n");
        return;
    }

    printf("\n%-15s   %-17s   %-8s   %s\n", "IP", "MAC", "Changes", "Last Seen");
    printf("================================================================\n");

    for (int i = 0; i < cache->count; i++)
    {
        char ip_str[16];
        char mac_str[18];
        char time_str[26];

        // Format IP
        snprintf(ip_str, sizeof(ip_str), "%d.%d.%d.%d",
                 cache->entries[i].ip[0],
                 cache->entries[i].ip[1],
                 cache->entries[i].ip[2],
                 cache->entries[i].ip[3]);

        // Format MAC
        snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x",
                 cache->entries[i].mac[0],
                 cache->entries[i].mac[1],
                 cache->entries[i].mac[2],
                 cache->entries[i].mac[3],
                 cache->entries[i].mac[4],
                 cache->entries[i].mac[5]);

        // Format time (remove newline)
        strncpy(time_str, ctime(&cache->entries[i].last_seen), 25);
        time_str[24] = '\0';

        printf("%-15s | %-17s | %-10d | %s\n",
               ip_str,
               mac_str,
               cache->entries[i].change_count,
               time_str);
    }
    printf("\n");
}