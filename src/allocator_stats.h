#ifndef __ALLOCATOR_STATS_H
#define __ALLOCATOR_STATS_H

/* A periodic sample of jemalloc's memory stats.
 *
 * A dedicated thread takes a sample every 100 ms, and callers get a copy of the latest one.
 * A sample holds:
 * - when it was taken
 * - the memory totals, such as the allocated, active and resident bytes
 * - the slab and region counts of each small bin
 *
 * With other allocators there is no thread, and the stats are zero.
 */

#include <stddef.h>
#include "monotonic.h"

/* One sample of the allocator stats. */
typedef struct {
    monotime start;              /* When the sample's refresh began. */
    size_t allocated;            /* Bytes allocated by the process (jemalloc stats.allocated). */
    size_t active;               /* Bytes in pages that hold allocations (jemalloc stats.active). */
    size_t resident;             /* Bytes in resident pages mapped by jemalloc (jemalloc stats.resident). */
    size_t muzzy;                /* Bytes in pages freed with MADV_FREE, still in RSS until the OS reuses them. */
    size_t frag_smallbins_bytes; /* Bytes in unused regions of small bin slabs (external fragmentation). */
} allocatorStats;

/* Start the stats thread. Call once at start-up, after allocatorDefragInit(). */
void allocatorStatsStart(void);

/* Copy the latest totals into 'stats', and the latest small bin usage into je_usage_info.
 * Callers hold the GIL. */
void allocatorStatsGet(allocatorStats *stats);

#endif /* __ALLOCATOR_STATS_H */
