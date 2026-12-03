/* Internal read-only MkPFS exFAT adapter, compiled in container_source.c.
 * Format: Microsoft exFAT specification, sections 3, 4, 6 and 7.
 * Only one-FAT, fully initialized allocations are admitted. Contiguous
 * (FAT-linked or NoFatChain) and fragmented FAT-linked files and directories
 * are accepted; a fragmented root/bitmap/up-case, TexFAT and unknown critical
 * entries refuse explicitly. No mounting, extraction or filesystem writes.
 * Fragmented allocations are recorded once at open as cluster runs. */
#include "large_alloc.h"
#include <stdlib.h>
/* Diagnostic resident builds name the refused exFAT path. The reader is built
 * without BW_SEND_DIAGNOSTIC, so its bytes are unchanged by this. */
#if defined(BW_SEND_DIAGNOSTIC) && BW_SEND_DIAGNOSTIC
#include "send_diagnostic.h"
#define EX_CHAR_REFUSED(why,c,at) (bw_send_log("container-path-refused","fs=exfat reason=%s char=U+%04X index=%u",(why),(unsigned)(c),(unsigned)(at)),BW_PFS_PATH)
#define EX_NAME_REFUSED(why,a,b) (bw_send_log("container-path-refused","fs=exfat reason=%s name=%.300s other=%.300s",(why),(a),(b)),BW_PFS_PATH)
#define EX_NOTE(code,why,name,value) (bw_send_log("container-refused","fs=exfat reason=%s name=%.300s value=%llu",(why),(name),(unsigned long long)(value)),(code))
#define EX_FRAGMENT_SUMMARY(p) ((p)->fragment_count?bw_send_log("container-fragmented","fs=exfat allocations=%u runs=%u",(p)->fragment_count,(p)->run_count):(void)0)
#define EX_PATH_TOO_LONG(dir,dir_length,leaf) (bw_send_log("container-path-refused","fs=exfat reason=path_too_long folder=%.*s leaf=%.300s bytes=%zu",(int)((dir_length)>600?600:(dir_length)),(dir),(leaf),(size_t)(dir_length)+1+strlen(leaf)),BW_PFS_PATH)
#else
#define EX_CHAR_REFUSED(why,c,at) BW_PFS_PATH
#define EX_NAME_REFUSED(why,a,b) BW_PFS_PATH
#define EX_PATH_TOO_LONG(dir,dir_length,leaf) BW_PFS_PATH
#define EX_NOTE(code,why,name,value) (code)
#define EX_FRAGMENT_SUMMARY(p) ((void)0)
#endif

static uint16_t ex16(const uint8_t *p){return (uint16_t)(p[0]|(uint16_t)p[1]<<8);}
static uint32_t ex32(const uint8_t *p){return (uint32_t)ex16(p)|(uint32_t)ex16(p+2)<<16;}
static uint64_t ex64(const uint8_t *p){return (uint64_t)ex32(p)|(uint64_t)ex32(p+4)<<32;}
static uint32_t ex_sum(uint32_t sum){return (sum>>1)|(sum<<31);}
static int ex_paged(struct bw_exfat *p,uint64_t at,void *out,size_t size,uint8_t *cache,size_t capacity,uint64_t *cached_page,size_t *cached_bytes,int *valid){
    uint8_t *dest=out;if(at>p->size||size>p->size-at)return BW_PFS_RANGE;
    while(size){uint64_t page=at/capacity*capacity;size_t within=(size_t)(at-page);
        if(!*valid||*cached_page!=page){
            *valid=0;uint64_t left=p->size-page;*cached_bytes=left<capacity?(size_t)left:capacity;
            if(p->pread(p->source,page,cache,*cached_bytes))return BW_PFS_IO;*cached_page=page;*valid=1;
        }
        size_t take=*cached_bytes-within;if(take>size)take=size;
        memcpy(dest,cache+within,take);dest+=take;at+=take;size-=take;
    }return 0;
}
static int ex_read(struct bw_exfat *p,uint64_t at,void *out,size_t size){
    return ex_paged(p,at,out,size,p->cache,sizeof p->cache,&p->cached_page,&p->cached_bytes,&p->cache_valid);
}
static int ex_read_fat(struct bw_exfat *p,uint64_t at,void *out,size_t size){
    return ex_paged(p,at,out,size,p->fat_cache,sizeof p->fat_cache,&p->fat_page,&p->fat_bytes,&p->fat_valid);
}
static int ex_read_bitmap(struct bw_exfat *p,uint64_t at,void *out,size_t size){
    return ex_paged(p,at,out,size,p->bitmap_cache,sizeof p->bitmap_cache,&p->bitmap_page,&p->bitmap_bytes,&p->bitmap_valid);
}
static int ex_cluster(const struct bw_exfat *p,uint32_t first,uint64_t length,uint64_t *base,uint32_t *count){
    uint64_t n=length/p->cluster_size+!!(length%p->cluster_size);
    if(!n){if(first)return BW_PFS_FORMAT;*base=0;*count=0;return 0;}
    if(first<2||first-2>=p->clusters||n>p->clusters-(first-2))return BW_PFS_FORMAT;
    *base=p->heap+(uint64_t)(first-2)*p->cluster_size;*count=(uint32_t)n;return 0;
}
/* Start and cluster count of a FAT-linked allocation, which may be fragmented;
 * the chain itself is validated by ex_map during the namespace walk. */
static int ex_first(const struct bw_exfat *p,uint32_t first,uint64_t length,uint64_t *base,uint32_t *count){
    uint64_t n=length/p->cluster_size+!!(length%p->cluster_size);
    if(!n){if(first)return BW_PFS_FORMAT;*base=0;*count=0;return 0;}
    if(first<2||first-2>=p->clusters||n>p->clusters)return BW_PFS_FORMAT;
    *base=p->heap+(uint64_t)(first-2)*p->cluster_size;*count=(uint32_t)n;return 0;
}
static uint32_t ex_slot_of(uint32_t first,uint32_t slots){return (first*2654435761u)&(slots-1);}
static const struct bw_exfat_fragment *ex_fragment(const struct bw_exfat *p,uint32_t first){
    if(!p->fragment_slots||first<2)return NULL;
    for(uint32_t slot=ex_slot_of(first,p->fragment_slots);;slot=(slot+1)&(p->fragment_slots-1)){
        const struct bw_exfat_fragment *f=p->fragments+slot;if(!f->first)return NULL;if(f->first==first)return f;}
}
static void ex_release(struct bw_exfat *p){
    bw_large_free(p->fragments);bw_large_free(p->runs);p->fragments=NULL;p->runs=NULL;
    p->fragment_slots=p->fragment_count=p->run_count=p->run_capacity=0;p->recording=0;
}
static int ex_fragment_add(struct bw_exfat *p,uint32_t first,uint32_t run,uint32_t runs,uint32_t clusters){
    if(p->fragment_count>=BW_EXFAT_MAX_ENTRIES)return BW_PFS_LIMIT;
    if((p->fragment_count+1)*2>p->fragment_slots){
        uint32_t size=p->fragment_slots?p->fragment_slots*2:1024;struct bw_exfat_fragment *table=bw_large_calloc(size,sizeof *table);
        if(!table)return BW_PFS_MEMORY;
        for(uint32_t i=0;i<p->fragment_slots;i++)if(p->fragments[i].first){
            uint32_t slot=ex_slot_of(p->fragments[i].first,size);while(table[slot].first)slot=(slot+1)&(size-1);table[slot]=p->fragments[i];}
        bw_large_free(p->fragments);p->fragments=table;p->fragment_slots=size;
    }
    uint32_t slot=ex_slot_of(first,p->fragment_slots);
    for(;p->fragments[slot].first;slot=(slot+1)&(p->fragment_slots-1))if(p->fragments[slot].first==first)return BW_PFS_FORMAT;
    p->fragments[slot]=(struct bw_exfat_fragment){first,run,runs,clusters};p->fragment_count++;return 0;
}
static int ex_run_add(struct bw_exfat *p,uint32_t logical,uint32_t physical){
    if(p->run_count==p->run_capacity){
        if(p->run_capacity>=BW_EXFAT_MAX_RUNS)return BW_PFS_LIMIT;
        uint32_t size=p->run_capacity?p->run_capacity*2:4096;if(size>BW_EXFAT_MAX_RUNS)size=BW_EXFAT_MAX_RUNS;
        void *grown=bw_large_realloc(p->runs,(size_t)p->run_capacity*sizeof *p->runs,(size_t)size*sizeof *p->runs);if(!grown)return BW_PFS_MEMORY;p->runs=grown;p->run_capacity=size;
    }
    p->runs[p->run_count++]=(struct bw_exfat_run){logical,physical};return 0;
}
static int ex_fat(struct bw_exfat *p,uint32_t cluster,uint32_t *next){
    uint8_t v[4];if(cluster<2||cluster-2>=p->clusters)return BW_PFS_FORMAT;
    int r=ex_read_fat(p,p->fat+(uint64_t)cluster*4,v,4);if(!r)*next=ex32(v);return r;
}
static int ex_chain(struct bw_exfat *p,uint32_t first,uint64_t length,int nofat){
    uint64_t base;uint32_t count;int r=ex_cluster(p,first,length,&base,&count);if(r||nofat)return r;
    for(uint32_t i=0;i<count;i++){uint32_t next;r=ex_fat(p,first+i,&next);if(r)return r;
        if(i+1==count){if(next!=UINT32_MAX)return BW_PFS_FORMAT;}
        else if(next!=first+i+1)return next>=2&&next-2<p->clusters?BW_PFS_UNSUPPORTED:BW_PFS_FORMAT;
    }return 0;
}
static int ex_allocated(struct bw_exfat *p,uint32_t first,uint64_t length){
    uint64_t base;uint32_t count;int r=ex_cluster(p,first,length,&base,&count);if(r||!count)return r;
    uint64_t bit=first-2,last=bit+count;uint8_t data[512];
    while(bit<last){uint64_t byte=bit/8;size_t take=(size_t)((last+7)/8-byte);if(take>sizeof data)take=sizeof data;
        if(byte>p->bitmap_size||take>p->bitmap_size-byte)return BW_PFS_FORMAT;
        r=ex_read_bitmap(p,p->bitmap+byte,data,take);if(r)return r;
        uint64_t end=(byte+take)*8;if(end>last)end=last;
        while(bit<end){if(!(data[bit/8-byte]&(1u<<(bit%8))))return BW_PFS_FORMAT;bit++;}
    }return 0;
}
/* Read bytes of one file or directory allocation. Metadata reads use the page
 * cache; data reads go straight to the source. Fragmented allocations are
 * split at run boundaries; others keep the single contiguous read. */
static int ex_node_read(struct bw_exfat *p,uint32_t first,uint64_t length,uint64_t at,void *out,size_t size,int metadata){
    if(at>length||size>length-at)return BW_PFS_RANGE;
    const struct bw_exfat_fragment *f=ex_fragment(p,first);
    if(!f){uint64_t base;uint32_t count;int r=ex_cluster(p,first,length,&base,&count);if(r||!size)return r;
        return metadata?ex_read(p,base+at,out,size):(p->pread(p->source,base+at,out,size)?BW_PFS_IO:0);}
    uint8_t *dest=out;
    while(size){uint64_t index=at/p->cluster_size;uint32_t lo=0,hi=f->runs;
        while(hi-lo>1){uint32_t mid=lo+(hi-lo)/2;if(p->runs[f->run+mid].logical<=index)lo=mid;else hi=mid;}
        const struct bw_exfat_run *run=p->runs+f->run+lo;uint32_t end=lo+1<f->runs?run[1].logical:f->clusters;
        uint64_t offset=at-(uint64_t)run->logical*p->cluster_size,avail=(uint64_t)(end-run->logical)*p->cluster_size-offset;
        size_t take=avail<size?(size_t)avail:size;uint64_t where=p->heap+(uint64_t)(run->physical-2)*p->cluster_size+offset;
        int r=metadata?ex_read(p,where,dest,take):(p->pread(p->source,where,dest,take)?BW_PFS_IO:0);if(r)return r;
        dest+=take;at+=take;size-=take;
    }return 0;
}
static int ex_boot_checksum(struct bw_exfat *p,uint32_t sector,uint64_t start){
    uint8_t data[512];uint32_t sum=0;
    for(uint64_t at=0;at<(uint64_t)sector*11;at+=sizeof data){
        int r=ex_read(p,start+at,data,sizeof data);if(r)return r;
        for(unsigned i=0;i<sizeof data;i++){uint64_t pos=at+i;if(pos==106||pos==107||pos==112)continue;sum=ex_sum(sum)+data[i];}
    }
    for(uint32_t at=0;at<sector;at+=sizeof data){int r=ex_read(p,start+(uint64_t)sector*11+at,data,sizeof data);if(r)return r;
        for(unsigned i=0;i<sizeof data;i+=4)if(ex32(data+i)!=sum)return BW_PFS_FORMAT;
    }return 0;
}
struct ex_item {struct bw_pfs_inode node;uint16_t name[255];uint8_t length,nofat;uint32_t bytes;char text[256];};
static uint16_t ex_name_hash(struct bw_exfat *p,const uint16_t *name,unsigned length){
    uint16_t sum=0;for(unsigned i=0;i<length;i++){uint16_t c=p->upcase[name[i]];
        sum=(uint16_t)((sum>>1)|(sum<<15));sum=(uint16_t)(sum+(c&255));
        sum=(uint16_t)((sum>>1)|(sum<<15));sum=(uint16_t)(sum+(c>>8));
    }return sum;
}
static int ex_name_text(struct ex_item *item){
    size_t used=0;for(unsigned i=0;i<item->length;i++){uint32_t c=item->name[i];
        if(c<32||c==127||(c<128&&strchr("\"*/:<>?\\|",(int)c)))return EX_CHAR_REFUSED("forbidden_character",c,i);
        if(c>=0xd800&&c<=0xdbff){if(++i>=item->length||item->name[i]<0xdc00||item->name[i]>0xdfff)return EX_CHAR_REFUSED("broken_surrogate",c,i);
            c=0x10000+((c-0xd800)<<10)+(item->name[i]-0xdc00);
        }else if(c>=0xdc00&&c<=0xdfff)return EX_CHAR_REFUSED("broken_surrogate",c,i);
        unsigned n=c<0x80?1:c<0x800?2:c<0x10000?3:4;if(used+n>255)return EX_CHAR_REFUSED("name_over_255_bytes",c,i);
        if(n==1)item->text[used++]=(char)c;
        else{item->text[used++]=(char)((n==2?0xc0:n==3?0xe0:0xf0)|(c>>(6*(n-1))));
            for(unsigned j=n-1;j;j--)item->text[used++]=(char)(0x80|((c>>(6*(j-1)))&63));}
    }item->text[used]=0;return bw_manifest_validate_path(item->text,used)?EX_NAME_REFUSED("manifest_path_rule",item->text,""):0;
}
/* 0=item, 1=unused/end entry, 2=skipped inactive/benign/system entry. */
static int ex_entry(struct bw_exfat *p,uint32_t dir,uint64_t length,uint32_t at,int root,struct ex_item *item){
    uint8_t data[32*19];memset(item,0,sizeof *item);
    if(at==length)return 1;if(at>length||length-at<32)return BW_PFS_FORMAT;
    int r=ex_node_read(p,dir,length,at,data,32,1);if(r)return r;item->bytes=32;
    if(!data[0])return 1;if(!(data[0]&0x80))return 2;
    if(root&&(data[0]==0x81||data[0]==0x82||data[0]==0x83))return 2;
    if(data[0]!=0x85)return (data[0]&0x20)?2:EX_NOTE(BW_PFS_UNSUPPORTED,"unknown_critical_entry_type","",data[0]);
    unsigned count=data[1];if(count<2||count>18||(uint64_t)(count+1)*32>length-at)return BW_PFS_FORMAT;
    item->bytes=(count+1)*32;r=ex_node_read(p,dir,length,at+32,data+32,count*32,1);if(r)return r;
    uint16_t sum=0;for(unsigned i=0;i<item->bytes;i++){if(i==2||i==3)continue;sum=(uint16_t)(((sum>>1)|(sum<<15))+data[i]);}
    if(sum!=ex16(data+2)||data[32]!=0xc0)return BW_PFS_FORMAT;
    const uint8_t *stream=data+32;item->length=stream[3];unsigned names=(item->length+14u)/15u;
    if(!item->length||count!=names+1||stream[1]&~3u)return EX_NOTE(BW_PFS_UNSUPPORTED,"stream_flags_or_name_count","",stream[1]);
    for(unsigned i=0;i<names;i++){const uint8_t *name=data+64+i*32;if(name[0]!=0xc1||name[1])return BW_PFS_FORMAT;
        for(unsigned j=0;j<15&&i*15+j<item->length;j++)item->name[i*15+j]=ex16(name+2+j*2);}
    if(ex_name_hash(p,item->name,item->length)!=ex16(stream+4))return BW_PFS_FORMAT;
    if((r=ex_name_text(item)))return r;
    uint16_t attr=ex16(data+4);if(attr&~0x37u)return EX_NOTE(BW_PFS_UNSUPPORTED,"file_attributes",item->text,attr);
    uint64_t size=ex64(stream+24),valid=ex64(stream+8);uint32_t first=ex32(stream+20),clusters;
    if(valid>size||size>BW_PFS_MAX_VOLUME)return BW_PFS_FORMAT;
    if(valid!=size)return EX_NOTE(BW_PFS_UNSUPPORTED,"valid_length_shorter_than_size",item->text,size-valid);
    if(size&&!(stream[1]&1u))return BW_PFS_FORMAT;
    r=(stream[1]&2u)?ex_cluster(p,first,size,&item->node.base,&clusters):ex_first(p,first,size,&item->node.base,&clusters);if(r)return r;
    item->node.id=first;item->node.blocks=clusters;item->node.links=1;item->node.mode=(attr&16)?0x4000:0x8000;
    item->node.logical_size=item->node.stored_size=size;
    if((attr&16)&&(!size||size%p->cluster_size||size>BW_PFS_MAX_DIRECTORY))return EX_NOTE(BW_PFS_LIMIT,"directory_size",item->text,size);
    item->nofat=!!(stream[1]&2u);return 0;
}
struct ex_extent {uint64_t first,last;};
static int ex_extent_compare(const void *a,const void *b){const struct ex_extent *x=a,*y=b;return x->first<y->first?-1:x->first>y->first?1:0;}
struct ex_extents {struct ex_extent *v;uint32_t total,capacity;};
static int ex_extent_add(struct ex_extents *e,uint64_t first,uint64_t last){
    if(e->total==e->capacity){const uint32_t most=BW_EXFAT_MAX_ENTRIES+3u+BW_EXFAT_MAX_RUNS;if(e->capacity>=most)return BW_PFS_LIMIT;
        uint32_t size=e->capacity*2;if(size>most)size=most;void *grown=bw_large_realloc(e->v,(size_t)e->capacity*sizeof *e->v,(size_t)size*sizeof *e->v);
        if(!grown)return BW_PFS_MEMORY;e->v=grown;e->capacity=size;}
    e->v[e->total++]=(struct ex_extent){first,last};return 0;
}
/* Validate one allocation: FAT chain, bitmap and extents of each contiguous
 * run. While recording (the walk inside ex_open) a fragmented chain is stored
 * as runs; later walks must reproduce exactly the recorded runs. */
static int ex_map(struct bw_exfat *p,const struct ex_item *item,struct ex_extents *e){
    uint32_t first=item->node.id,count=item->node.blocks;uint64_t cs=p->cluster_size;int r;
    if(!count)return 0;
    if(item->nofat){if((r=ex_allocated(p,first,item->node.logical_size)))return r;
        return ex_extent_add(e,item->node.base,item->node.base+(uint64_t)count*cs);}
    const struct bw_exfat_fragment *known=p->recording?NULL:ex_fragment(p,first);
    uint32_t cluster=first,run_first=first,run_logical=0,runs=0,start=p->run_count;
    for(uint32_t i=0;i<count;i++){uint32_t next;if((r=ex_fat(p,cluster,&next)))return r;int last=i+1==count;
        if(last){if(next!=UINT32_MAX)return BW_PFS_FORMAT;}
        else if(next<2||next-2>=p->clusters)return BW_PFS_FORMAT;
        if(last||next!=cluster+1){uint32_t length=i+1-run_logical;
            if((r=ex_allocated(p,run_first,(uint64_t)length*cs)))return r;
            uint64_t at=p->heap+(uint64_t)(run_first-2)*cs;if((r=ex_extent_add(e,at,at+(uint64_t)length*cs)))return r;
            if(!last||runs){
                if(p->recording){if((r=ex_run_add(p,run_logical,run_first)))return r;}
                else if(!known||runs>=known->runs||p->runs[known->run+runs].logical!=run_logical||p->runs[known->run+runs].physical!=run_first)return BW_PFS_FORMAT;
            }
            runs++;run_first=next;run_logical=i+1;
        }
        cluster=next;
    }
    if(runs>1)return p->recording?ex_fragment_add(p,first,start,runs,count):known->runs==runs&&known->clusters==count?0:BW_PFS_FORMAT;
    return known?BW_PFS_FORMAT:0;
}
struct ex_slot {uint64_t hash;uint32_t parent,at;};
struct ex_frame {uint64_t size;uint32_t cluster,at;size_t prefix;};
static int ex_equal(struct bw_exfat *p,const struct ex_item *a,const struct ex_item *b){
    if(a->length!=b->length)return 0;for(unsigned i=0;i<a->length;i++)if(p->upcase[a->name[i]]!=p->upcase[b->name[i]])return 0;return 1;
}
static int ex_walk_nodes(struct bw_exfat *p,bw_pfs_visit_fn visit,void *context,uint32_t *count,int directories){
    if(count)*count=0;if(!p||!p->ready)return BW_PFS_ARGUMENT;p->namespace_validated=0;
    /* Name table grows with the namespace (load <= 1/2), so small games do not
     * pay for the largest admitted one. */
    size_t capacity=16384,used=0;struct ex_slot *slots=bw_large_calloc(capacity,sizeof *slots);
    struct ex_extents ext={bw_large_calloc(1024,sizeof(struct ex_extent)),3,1024};struct ex_extent *extents=ext.v;
    struct ex_frame frames[BW_PFS_MAX_DEPTH+1];char path[BW_MANIFEST_MAX_PATH+1]={0};
    unsigned depth=0;uint32_t entries=0,files=0;int result=BW_PFS_MEMORY;
    if(!slots||!extents)goto done;
    extents[0]=(struct ex_extent){p->heap+(uint64_t)(p->root-2)*p->cluster_size,p->heap+(uint64_t)(p->root-2)*p->cluster_size+p->root_size};
    extents[1]=(struct ex_extent){p->bitmap,p->bitmap+(p->bitmap_size+p->cluster_size-1)/p->cluster_size*p->cluster_size};
    /* up-case allocation was separately validated at open; preserve its extent. */
    extents[2]=(struct ex_extent){p->upcase_base,p->upcase_base+(p->upcase_size+p->cluster_size-1)/p->cluster_size*p->cluster_size};
    frames[0]=(struct ex_frame){p->root_size,p->root,0,0};
    for(;;){struct ex_frame *frame=frames+depth;struct ex_item item;uint32_t at=frame->at;
        result=ex_entry(p,frame->cluster,frame->size,at,!depth,&item);
        if(result==1){if(!depth)break;depth--;path[frames[depth].prefix]=0;continue;}
        if(result<0){result=EX_NOTE(result,"directory_entry_in",path,(unsigned)-result);goto done;}frame->at+=item.bytes;if(result==2)continue;
        if(++entries>BW_EXFAT_MAX_ENTRIES){result=EX_NOTE(BW_PFS_LIMIT,"too_many_entries",path,entries);goto done;}
        if((used+1)*2>capacity){size_t size=capacity*2;struct ex_slot *grown=bw_large_calloc(size,sizeof *grown);if(!grown){result=BW_PFS_MEMORY;goto done;}
            for(size_t i=0;i<capacity;i++)if(slots[i].parent){size_t s=(size_t)(slots[i].hash^slots[i].parent)&(size-1);while(grown[s].parent)s=(s+1)&(size-1);grown[s]=slots[i];}
            bw_large_free(slots);slots=grown;capacity=size;}
        uint64_t hash=UINT64_C(14695981039346656037);for(unsigned i=0;i<item.length;i++)hash=(hash^p->upcase[item.name[i]])*UINT64_C(1099511628211);
        size_t slot=(size_t)(hash^frame->cluster)&(capacity-1);for(size_t n=0;;n++,slot=(slot+1)&(capacity-1)){
            struct ex_slot *old=slots+slot;if(!old->parent){*old=(struct ex_slot){hash,frame->cluster,at};used++;break;}
            if(n==capacity){result=EX_NOTE(BW_PFS_LIMIT,"name_table_full",path,capacity);goto done;}
            if(old->parent==frame->cluster&&old->hash==hash){struct ex_item other;result=ex_entry(p,frame->cluster,frame->size,old->at,!depth,&other);
                if(result||ex_equal(p,&item,&other)){result=result<0?result:result?BW_PFS_PATH:EX_NAME_REFUSED("case_insensitive_duplicate",item.text,other.text);goto done;}}
        }
        /* Validate allocation once per namespace walk, not again for every
         * unrelated directory entry scanned during each path lookup. Source
         * generation fences keep the admitted metadata immutable afterward. */
        result=ex_map(p,&item,&ext);if(result){result=EX_NOTE(result,"allocation_chain_or_bitmap",item.text,item.node.logical_size);goto done;}
        /* Reject cycles and repeated directory allocations before descending. */
        if(item.node.blocks&&item.node.mode==0x4000)for(unsigned i=0;i<=depth;i++)if(frames[i].cluster==item.node.id){result=BW_PFS_FORMAT;goto done;}
        size_t prefix=frame->prefix,length=strlen(item.text);if(prefix+!!prefix+length>BW_MANIFEST_MAX_PATH){result=EX_PATH_TOO_LONG(path,prefix,item.text);goto done;}
        if(prefix)path[prefix++]='/';memcpy(path+prefix,item.text,length+1);
        if(item.node.mode==0x4000){if(depth==BW_PFS_MAX_DEPTH){result=EX_NOTE(BW_PFS_LIMIT,"too_deep",path,depth);goto done;}
            if(directories){files++;if(visit&&visit(context,path,&item.node)){result=BW_PFS_CALLBACK;goto done;}}
            frames[++depth]=(struct ex_frame){item.node.logical_size,item.node.id,0,prefix+length};
        }else{files++;if(visit&&visit(context,path,&item.node)){result=BW_PFS_CALLBACK;goto done;}path[frame->prefix]=0;}
    }
    extents=ext.v;qsort(extents,ext.total,sizeof *extents,ex_extent_compare);
    for(uint32_t i=1;i<ext.total;i++)if(extents[i].first<extents[i-1].last){result=BW_PFS_FORMAT;goto done;}
    result=0;p->namespace_validated=1;if(count)*count=files;
done:bw_large_free(slots);bw_large_free(ext.v);return result;
}
static int ex_walk(struct bw_exfat *p,bw_pfs_visit_fn visit,void *context,uint32_t *count){return ex_walk_nodes(p,visit,context,count,0);}
static int ex_open(struct bw_exfat *p,bw_pfs_pread_fn read_source,void *context,uint64_t size){
    memset(p,0,sizeof *p);p->pread=read_source;p->source=context;p->size=size;uint8_t head[512],other[512];
    if(size<24*512u||size>BW_PFS_MAX_VOLUME)return BW_PFS_FORMAT;int r=ex_read(p,0,head,sizeof head);if(r)return r;
    if(memcmp(head,"\xeb\x76\x90",3)||memcmp(head+3,"EXFAT   ",8)||ex16(head+510)!=0xaa55)return BW_PFS_FORMAT;
    for(unsigned i=11;i<64;i++)if(head[i])return BW_PFS_FORMAT;
    if(ex16(head+104)!=0x100||head[110]!=1||ex16(head+106))return EX_NOTE(BW_PFS_UNSUPPORTED,"volume_revision_fat_count_or_flags","",head[110]);
    if(head[108]<9||head[108]>12||head[109]>25-head[108])return BW_PFS_FORMAT;
    uint32_t sector=1u<<head[108];p->cluster_size=1u<<(head[108]+head[109]);
    uint64_t volume=ex64(head+72),fat=ex32(head+80),fat_length=ex32(head+84),heap=ex32(head+88);
    p->clusters=ex32(head+92);p->root=ex32(head+96);
    if(volume>size/sector||volume<24||fat<24||!fat_length||fat_length>volume-fat||fat>volume||
       heap<fat+fat_length||heap>volume||!p->clusters||p->clusters>0xfffffff5u||
       (uint64_t)p->clusters+2>fat_length*sector/4||(uint64_t)p->clusters*(p->cluster_size/sector)>volume-heap)return BW_PFS_FORMAT;
    p->size=volume*sector;p->fat=fat*sector;p->heap=heap*sector;
    if((r=ex_boot_checksum(p,sector,0))||(r=ex_boot_checksum(p,sector,(uint64_t)sector*12)))return r;
    if((r=ex_read(p,(uint64_t)sector*12,other,sizeof other)))return r;
    if(memcmp(head,other,106)||memcmp(head+108,other+108,4))return BW_PFS_FORMAT;
    uint32_t cluster=p->root;for(;;){uint32_t next;if((r=ex_fat(p,cluster,&next)))return r;p->root_size+=p->cluster_size;
        if(p->root_size>BW_PFS_MAX_DIRECTORY)return EX_NOTE(BW_PFS_LIMIT,"root_directory_size","",p->root_size);if(next==UINT32_MAX)break;
        if(next!=cluster+1)return next>=2&&next-2<p->clusters?EX_NOTE(BW_PFS_UNSUPPORTED,"root_directory_fragmented","",cluster):BW_PFS_FORMAT;cluster=next;}
    uint64_t root;uint32_t root_clusters;if((r=ex_cluster(p,p->root,p->root_size,&root,&root_clusters)))return r;
    uint32_t bitmap_first=0,upcase_first=0,upcase_sum=0;unsigned label=0;int end=0;
    for(uint64_t at=0;at<p->root_size;at+=32){uint8_t entry[32];if((r=ex_read(p,root+at,entry,sizeof entry)))return r;
        if(!entry[0]){end=1;break;}if(!(entry[0]&0x80))continue;
        if(entry[0]==0x81){if(bitmap_first||entry[1])return BW_PFS_FORMAT;bitmap_first=ex32(entry+20);p->bitmap_size=ex64(entry+24);}
        else if(entry[0]==0x82){if(upcase_first)return BW_PFS_FORMAT;upcase_first=ex32(entry+20);p->upcase_size=ex64(entry+24);upcase_sum=ex32(entry+4);}
        else if(entry[0]==0x83){if(label++||entry[1]>11)return BW_PFS_FORMAT;}
        else if(entry[0]==0x85){unsigned n=entry[1];if(n<2||n>18||(uint64_t)(n+1)*32>p->root_size-at)return BW_PFS_FORMAT;at+=(uint64_t)n*32;}
        else if(!(entry[0]&0x20))return EX_NOTE(BW_PFS_UNSUPPORTED,"unknown_root_entry_type","",entry[0]);
    }
    (void)end;if(!bitmap_first||!upcase_first||p->bitmap_size!=((uint64_t)p->clusters+7)/8||
       p->upcase_size<256||p->upcase_size>131072||p->upcase_size%2)return BW_PFS_FORMAT;
    uint32_t n;if((r=ex_cluster(p,bitmap_first,p->bitmap_size,&p->bitmap,&n))||
       (r=ex_cluster(p,upcase_first,p->upcase_size,&p->upcase_base,&n))||
       (r=ex_chain(p,bitmap_first,p->bitmap_size,0))||(r=ex_chain(p,upcase_first,p->upcase_size,0))||
       (r=ex_allocated(p,bitmap_first,p->bitmap_size))||(r=ex_allocated(p,upcase_first,p->upcase_size))||
       (r=ex_allocated(p,p->root,p->root_size)))return r;
    uint32_t sum=0,index=0;int run=0;for(uint64_t at=0;at<p->upcase_size;at+=2){uint8_t bytes[2];if((r=ex_read(p,p->upcase_base+at,bytes,2)))return r;
        sum=ex_sum(sum)+bytes[0];sum=ex_sum(sum)+bytes[1];uint16_t value=ex16(bytes);
        if(run){if(!value||value>65536u-index)return BW_PFS_FORMAT;for(unsigned i=0;i<value;i++)p->upcase[index]=(uint16_t)index,index++;run=0;}
        else if(value==0xffff&&index!=65535)run=1;
        else{if(index>=65536)return BW_PFS_FORMAT;p->upcase[index++]=value;}
    }
    if(run||index!=65536||sum!=upcase_sum)return BW_PFS_FORMAT;
    for(unsigned i=0;i<128;i++)if(p->upcase[i]!=(i>='a'&&i<='z'?i-32:i))return BW_PFS_FORMAT;
    p->ready=1;p->recording=1;r=ex_walk(p,NULL,NULL,NULL);p->recording=0;
    if(r){p->ready=0;ex_release(p);return r;}EX_FRAGMENT_SUMMARY(p);return 0;
}
static int ex_find(struct bw_exfat *p,const char *path,struct bw_pfs_inode *out){
    if(!p||!p->ready||!out||!path)return BW_PFS_ARGUMENT;size_t length=strnlen(path,BW_MANIFEST_MAX_PATH+1);
    if(bw_manifest_validate_path(path,length))return BW_PFS_PATH;
    uint32_t dir=p->root;uint64_t size=p->root_size;const char *part=path;int root=1;
    for(;;){const char *slash=strchr(part,'/');size_t n=slash?(size_t)(slash-part):strlen(part);int found=0;struct ex_item match={0},query={0};
        unsigned units=0;for(size_t at=0;at<n;){uint32_t c=(uint8_t)part[at++];unsigned more=c<128?0:c<224?1:c<240?2:3;
            if(more){c&=(1u<<(6-more))-1;for(unsigned j=0;j<more;j++)c=(c<<6)|((uint8_t)part[at++]&63);}
            if(units+(c>65535?2:1)>255)return BW_PFS_PATH;
            if(c>65535){c-=65536;query.name[units++]=(uint16_t)(0xd800+(c>>10));query.name[units++]=(uint16_t)(0xdc00+(c&1023));}
            else query.name[units++]=(uint16_t)c;
        }query.length=(uint8_t)units;
        for(uint32_t at=0;at<size;){struct ex_item item;int r=ex_entry(p,dir,size,at,root,&item);if(r==1)break;if(r<0)return r;at+=item.bytes;if(r==2)continue;
            if(ex_equal(p,&item,&query)){if(found)return BW_PFS_PATH;match=item;found=1;}}
        if(!found)return BW_PFS_NOT_FOUND;if(!slash){if(match.node.mode!=0x8000)return BW_PFS_NOT_FOUND;*out=match.node;return 0;}
        if(match.node.mode!=0x4000)return BW_PFS_NOT_FOUND;dir=match.node.id;size=match.node.logical_size;part=slash+1;root=0;
    }
}
static int ex_file_read(struct bw_exfat *p,uint32_t first,uint64_t length,uint64_t at,void *out,size_t size){
    if(!p||!p->ready||(!out&&size)||size>BW_PFSC_MAX_READ)return BW_PFS_ARGUMENT;
    if(at>length||size>length-at)return BW_PFS_RANGE;return ex_node_read(p,first,length,at,out,size,0);
}
