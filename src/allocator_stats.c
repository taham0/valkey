/*
 * Copyright (c) Valkey Contributors
 * All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */
/*
 * The allocator stats thread.
 *
 * A jemalloc stats refresh merges every arena's stats under jemalloc's ctl mutex, which every
 * stats read also takes. With many arenas this takes milliseconds, so a dedicated thread refreshes
 * and reads the stats every 100 ms, and the main thread only copies its latest sample.
 */

#include "server.h"
#include "allocator_stats.h"

#if defined(USE_JEMALLOC)

#define STATS_THREAD_PERIOD_US 100000

typedef struct allocatorStatsSample {
    allocatorStats stats;
    struct jemallocBinUsageData *bins; /* The bin usage active defrag reads. */
} allocatorStatsSample;

static bool stats_thread_running = false; /* Main thread only. */
static pthread_mutex_t stats_mutex = PTHREAD_MUTEX_INITIALIZER;
static allocatorStatsSample *stats_latest = NULL; /* Last published sample. After start-up only the stats thread writes it, under stats_mutex. */
static allocatorStats stats_copy;                 /* The last copy of it. Main thread only. */

static void allocatorStatsPostforkChild(void) {
    stats_thread_running = false;
}

static allocatorStatsSample *createStatsSample(void) {
    allocatorStatsSample *sample = zcalloc(sizeof(*sample));
    sample->bins = zcalloc(allocatorDefragBinUsageSize());
    return sample;
}

/* Refresh the stats and read the totals and the usage of every bin into 'sample'. */
static void takeStatsSample(allocatorStatsSample *sample) {
    allocatorStats *stats = &sample->stats;
    stats->start = getMonotonicUs();
    zmalloc_refresh_allocator_stats();
    zmalloc_get_allocator_info(&stats->allocated, &stats->active, &stats->resident, NULL, &stats->muzzy);
    stats->frag_smallbins_bytes = allocatorDefragGetFragSmallbins(sample->bins);
}

static void *allocatorStatsThreadMain(void *arg) {
    allocatorStatsSample *sample = arg;
    valkey_set_thread_title("allocator_stats");
    /* Like the bio threads: stay off the main thread's CPU and leave SIGALRM to it. */
    serverSetCpuAffinity(server.bio_cpulist);
    sigset_t sigset;
    sigemptyset(&sigset);
    sigaddset(&sigset, SIGALRM);
    pthread_sigmask(SIG_BLOCK, &sigset, NULL);

    while (1) {
        usleep(STATS_THREAD_PERIOD_US);
        takeStatsSample(sample);

        /* Publish the new sample and reuse the previous one for the next refresh. */
        allocatorStatsSample *prev = stats_latest;
        pthread_mutex_lock(&stats_mutex);
        stats_latest = sample;
        pthread_mutex_unlock(&stats_mutex);
        sample = prev;
    }
    return NULL;
}

/* Start the stats thread. Call it after allocatorDefragInit(), which sizes the bin usage. */
void allocatorStatsStart(void) {
    /* Take the first sample here, so that there is always one to copy. */
    stats_latest = createStatsSample();
    takeStatsSample(stats_latest);

    int pthread_rc = pthread_atfork(NULL, NULL, allocatorStatsPostforkChild);
    serverAssert(pthread_rc == 0); // Fails only without memory

    pthread_t thread_id;
    pthread_attr_t attr;
    pthread_rc = pthread_attr_init(&attr);
    serverAssert(pthread_rc == 0); // Can't fail in linux
    pthread_rc = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    serverAssert(pthread_rc == 0); // Can't fail in linux
    pthread_rc = pthread_create(&thread_id, &attr, &allocatorStatsThreadMain, createStatsSample());
    serverAssert(pthread_rc == 0); // Very unlikely to fail (big issues if we can't start a thread)
    pthread_rc = pthread_attr_destroy(&attr);
    serverAssert(pthread_rc == 0); // Can't fail in linux
    stats_thread_running = true;
}

/* Copy the latest sample into 'stats', and its bin usage into the table active defrag reads.
 * A forked child has no stats thread, so there it returns the copy taken before the fork.
 * Callers hold the GIL. */
void allocatorStatsGet(allocatorStats *stats) {
    if (!server.crashed && stats_thread_running && !server.in_fork_child) {
        pthread_mutex_lock(&stats_mutex);
        stats_copy = stats_latest->stats;
        allocatorDefragSetBinUsage(stats_latest->bins);
        pthread_mutex_unlock(&stats_mutex);
    }
    *stats = stats_copy;
}

#else

void allocatorStatsStart(void) {
}

/* Other allocators don't report these stats. */
void allocatorStatsGet(allocatorStats *stats) {
    memset(stats, 0, sizeof(*stats));
    stats->start = getMonotonicUs();
}

#endif
