#include "interfaces.h"

#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>

void interfaces_lookup(void)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *interfaces, *temp;
    if (pcap_findalldevs(&interfaces, errbuf) == -1)
    {
        printf("Can't Find the devices.\n");
        exit(-1);
    }
    printf("The available interfaces are:\n");
    for (temp = interfaces; temp; temp = temp->next)
    {
        printf("# %s\n", temp->name);
    }
}