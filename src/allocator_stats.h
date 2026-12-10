#ifndef __ALLOCATOR_STATS_H
#define __ALLOCATOR_STATS_H

#include <stddef.h>
#include "monotonic.h"

/* The allocator stats, as sampled by the allocator stats thread. */
typedef struct allocatorStats {
    monotime start; /* When the sample's refresh began. */
    size_t allocated;
    size_t active;
    size_t resident;
    size_t muzzy;
    size_t frag_smallbins_bytes;
} allocatorStats;

void allocatorStatsStart(void);
void allocatorStatsGet(allocatorStats *stats);

#endif /* __ALLOCATOR_STATS_H */
