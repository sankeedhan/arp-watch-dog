#ifndef INTERFACES_H
#define INTERFACES_H
#include <stddef.h>

#define IFACE_LEN 64
#define MAX_IFACES 16

typedef struct {
    char name[IFACE_LEN];
    unsigned long gateway;
    int metric;
} RouteEntry;

void interfaces_lookup(void);
int get_default_routes(RouteEntry *routes, int max_routes);
int mask_to_prefix(const char *mask);
int get_ip_netmask(const char *iface, char *ipbuf, size_t iplen, char *maskbuf, size_t masklen);

#endif