#ifndef BW_EXFAT_SOURCE_H
#define BW_EXFAT_SOURCE_H
#include "pfs_source.h"
/* Files plus directories in one exFAT namespace (folder sources allow the
 * same). Files alone stay within BW_MANIFEST_MAX_FILES downstream. */
#define BW_EXFAT_MAX_ENTRIES 262144u
/* Fragmented allocations: at most this many cluster runs in total (8 MiB). */
#define BW_EXFAT_MAX_RUNS (1u << 20)
/* One contiguous piece of a fragmented allocation: cluster index within the
 * file or directory -> first heap cluster of that piece. */
struct bw_exfat_run {uint32_t logical,physical;};
/* A fragmented allocation, keyed by its first cluster (the token inode).
 * Its pieces are runs[run .. run+runs), in logical order. */
struct bw_exfat_fragment {uint32_t first,run,runs,clusters;};
/* Read-only workspace. The Unicode up-case map is decoded once, not on
 * every asset read. File tokens retain their existing 32-byte representation.
 * Contiguous images allocate nothing beyond this struct. Fragmented images
 * retain a bounded run table built once at open; bw_container_close frees it. */
struct bw_exfat {
    bw_pfs_pread_fn pread;
    void *source;
    uint64_t size,fat,heap,bitmap,bitmap_size,root_size,cached_page,upcase_base,upcase_size;
    uint32_t cluster_size,clusters,root;
    uint16_t upcase[65536];
    /* Separate metadata page caches. Directory, FAT and allocation-bitmap
     * reads interleave for every entry; sharing one page made each entry cost
     * several source (SMB/PFSC) reads. 64 KiB pages match one PFSC block. */
    uint8_t cache[65536],fat_cache[65536],bitmap_cache[16384];
    size_t cached_bytes,fat_bytes,bitmap_bytes;
    uint64_t fat_page,bitmap_page;
    int ready,cache_valid,namespace_validated,fat_valid,bitmap_valid;
    struct bw_exfat_fragment *fragments; /* open-addressed, fragment_slots */
    struct bw_exfat_run *runs;
    uint32_t fragment_slots,fragment_count,run_count,run_capacity;
    int recording;
};
#endif
