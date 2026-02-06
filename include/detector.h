#ifndef DETECTOR_H
#define DETECTOR_H

#include <stdint.h>
#include <stdbool.h>
#include "arp_cache.h"  // ← Needs cache structures

// Detection thresholds
#define ARP_FLOOD_THRESHOLD 10
#define ARP_FLOOD_WINDOW_SEC 10
#define MAC_MULTI_IP_THRESHOLD 1
#define ARP_FLOOD_TIMEOUT 120

// Detection result types
typedef enum {
    DETECT_NONE = 0,
    DETECT_IP_MAC_CHANGE,
    DETECT_MAC_MULTI_IP,
    DETECT_ARP_FLOOD,
    DETECT_BROADCAST_ANOMALY
} detection_type;

typedef struct {
    detection_type type;
    char message_type[16];
    uint8_t suspicious_ip[4];
    uint8_t suspicious_mac[6];
    char description[256];
} detection_result;

// Function declarations
detection_result detector_check_arp_packet(
    arp_cache *cache,
    uint8_t sender_ip[4],
    uint8_t sender_mac[6],
    uint16_t opcode
);
bool detector_is_flood(uint8_t mac[6], time_t current_time);
// void arp_flood_init(void);
void arp_flood_cleanup(void);
#endif // DETECTOR_H