#ifndef BW_LARGE_ALLOC_H
#define BW_LARGE_ALLOC_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
/* Table-sized allocations (manifest lookup slots, companion projection rows,
 * maps and digests: tens of MiB for a 166,727-file game). Inside the in-game
 * reader the game's startup heap cannot hold them, so the reader build
 * (BW_READER_LARGE_ALLOC) takes them from its AMPR internal pool through
 * bp_large_alloc; bp_large_free releases pool or malloc blocks. Every other
 * build keeps plain calloc/free. */
#if defined(BW_READER_LARGE_ALLOC) && BW_READER_LARGE_ALLOC
void *bp_large_alloc(size_t);
void bp_large_free(void *);
static inline void *bw_large_calloc(size_t count,size_t size){
    if(size&&count>SIZE_MAX/size)return NULL;size_t total=count*size;
    void *p=bp_large_alloc(total?total:1);if(p)memset(p,0,total?total:1);return p;
}
static inline void bw_large_free(void *p){if(p)bp_large_free(p);}
static inline void *bw_large_realloc(void *p,size_t old_size,size_t size){
    if(!size){bw_large_free(p);return NULL;}void *grown=bp_large_alloc(size);if(!grown)return NULL;
    if(p){memcpy(grown,p,old_size<size?old_size:size);bp_large_free(p);}return grown;
}
#else
static inline void *bw_large_calloc(size_t count,size_t size){return calloc(count,size);}
static inline void bw_large_free(void *p){free(p);}
static inline void *bw_large_realloc(void *p,size_t old_size,size_t size){(void)old_size;return realloc(p,size);}
#endif
#endif
