#include "native_launch.h"
#include "native_prepared_target.h"
#include "../streamreader/startup_mode.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
/* Launch selection needs only the map's count, checksum and eboot size.
 * bw_files_load also resolves and stats every row (realpath + lstat), which
 * for Astro Bot's 166,727 files exceeded the reader's 20 s home-startup
 * window before the home worker left phase 1. The map bytes are checked
 * against prepared.bin by the light inspection before and after this read,
 * and the reader re-checks each file when it opens it. Startup executables
 * still need their execute bits, so only those LOCAL rows are stat'ed. */
static int nl_same(const struct stat *a,const struct stat *b){
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_size==b->st_size&&a->st_mtime==b->st_mtime;
}
int bw_native_map_load(const char *root,struct bw_native_map *m){
    memset(m,0,sizeof *m);char path[2048];struct stat root_st,before,opened,after;int fd=-1,result=-1;
    int n=snprintf(path,sizeof path,"%s/blackwire.files",root);if(n<0||(size_t)n>=sizeof path)return -1;
    if(lstat(root,&root_st)||!S_ISDIR(root_st.st_mode)||lstat(path,&before)||!S_ISREG(before.st_mode)||before.st_nlink!=1||
       before.st_dev!=root_st.st_dev||before.st_size<(off_t)BW_MANIFEST_HEADER_SIZE||(uint64_t)before.st_size>BW_MANIFEST_MAX_BYTES)return -1;
    fd=open(path,O_RDONLY|O_NOFOLLOW);
    if(fd<0||fstat(fd,&opened)||!S_ISREG(opened.st_mode)||opened.st_nlink!=1||!nl_same(&before,&opened))goto done;
    size_t size=(size_t)opened.st_size,used=0;m->bytes=malloc(size);if(!m->bytes)goto done;
    while(used<size){ssize_t got=read(fd,(uint8_t *)m->bytes+used,size-used);if(got<0&&errno==EINTR)continue;if(got<=0)goto done;used+=(size_t)got;}
    if(fstat(fd,&after)||!nl_same(&opened,&after)||lstat(path,&before)||!nl_same(&after,&before)||bw_manifest_open(&m->manifest,m->bytes,size))goto done;
    for(uint32_t i=0;i<m->manifest.count;i++){
        struct bw_manifest_record row;struct stat st;char file[2048];if(bw_manifest_get(&m->manifest,i,&row))goto done;
        if(row.flags!=BW_MANIFEST_LOCAL||!(bw_startup_mode(row.path)&0111))continue;
        n=snprintf(file,sizeof file,"%s/%s",root,row.path);
        if(n<0||(size_t)n>=sizeof file||lstat(file,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=1||st.st_dev!=root_st.st_dev||
           (uint64_t)st.st_size!=row.size||(st.st_mode&0111)!=0111)goto done;
    }
    result=0;
done:
    if(fd>=0&&close(fd))result=-1;
    if(result){free(m->bytes);memset(m,0,sizeof *m);}
    return result;
}
static int inspect_expected(const char *base,const struct bw_provider_binding *identity,
    const struct bw_native_prepared *expected,struct bw_native_prepared *out){
    if(!expected->prepared_policy)return bw_native_send_inspect_light(base,identity,out);
    if(expected->prepared_policy==3){
        if(!memchr(expected->prepared_component,0,sizeof expected->prepared_component)||strcmp(expected->prepared_component,identity->binding.game)||
           expected->provenance_size<384||expected->provenance_size>1024u*1024u)return -1;
        return bw_native_send_inspect_light(base,identity,out);
    }
    if(expected->prepared_policy==BW_DERIVED_PLAN_POLICY){
        struct bw_native_derived_snapshot snapshot={0};
        int result=bw_native_derived_send_inspect(base,identity,&snapshot);
        if(!result)result=bw_native_prepared_from_derived(&snapshot.prepared,out);
        bw_native_derived_snapshot_destroy(&snapshot);return result;
    }
    if(expected->prepared_policy==BW_BATCH_POLICY){
        struct bw_native_batch_snapshot snapshot={0};
        int result=bw_native_batch_inspect_exact(base,identity,expected->prepared_component,expected->record_sha256,&snapshot);
        if(!result)result=bw_native_prepared_from_batch(&snapshot.prepared,out);
        bw_native_batch_snapshot_destroy(&snapshot);return result;
    }
    return -1;
}
int bw_native_launch_selection(const char *base,const struct bw_provider_binding *identity,const struct bw_native_prepared *expected,const char *run,struct bw_reader_selection *out){
    if(!out)return -1;memset(out,0,sizeof *out);
    if(!base||!identity||identity->policy!=BW_PROVIDER_POLICY_V1||
       (identity->kind!=BW_PROVIDER_FOLDER&&identity->kind!=BW_PROVIDER_CONTAINER)||
       !expected||expected->state!=BW_PREPARED_VALID||!run||strnlen(run,33)!=32)return -1;
    const struct bw_source_binding *binding=&identity->binding;
    unsigned nonzero=0;for(unsigned i=0;i<32;i++){if(!strchr("0123456789abcdef",run[i]))return -1;nonzero|=run[i]!='0';}if(!nonzero)return -1;
    struct bw_native_prepared before={0},after={0};struct bw_native_map files={0};struct bw_reader_selection selected={0};char root[1024];int result=-1;
    if(inspect_expected(base,identity,expected,&before)||before.state!=BW_PREPARED_VALID||strcmp(expected->game,binding->game)||
       before.prepared_policy!=expected->prepared_policy||strcmp(before.prepared_component,expected->prepared_component)||
       before.provenance_size!=expected->provenance_size||memcmp(before.provenance_sha256,expected->provenance_sha256,32)||
       memcmp(before.record_sha256,expected->record_sha256,32))goto done;
    const char *target=before.prepared_policy?before.prepared_component:binding->game;
    int n=snprintf(root,sizeof root,"%s/games/%s",base,target);if(n<0||(size_t)n>=sizeof root||bw_native_map_load(root,&files))goto done;
    strcpy(selected.source,binding->source);strcpy(selected.game,binding->game);strcpy(selected.title,binding->title);strcpy(selected.run,run);strcpy(selected.binding_hex,binding->game+10);
    for(unsigned i=0;i<32;i++)snprintf(selected.prepared_record_hex+2*i,3,"%02x",before.record_sha256[i]);
    selected.manifest_count=files.manifest.count;selected.manifest_hash=files.manifest.checksum;
    selected.source_kind=(uint32_t)identity->kind;selected.source_policy=identity->policy;
    if(before.prepared_policy){selected.prepared_policy=before.prepared_policy;strcpy(selected.prepared_game,before.prepared_component);
        for(unsigned i=0;i<32;i++)snprintf(selected.provenance_hex+2*i,3,"%02x",before.provenance_sha256[i]);}
    for(uint32_t i=0;i<selected.manifest_count;i++){struct bw_manifest_record row;if(bw_manifest_get(&files.manifest,i,&row))goto done;if(!strcmp(row.path,"eboot.bin")&&row.flags==BW_MANIFEST_LOCAL)selected.eboot_size=row.size;}
    if(!selected.eboot_size||selected.eboot_size>UINT64_C(2147483648)||inspect_expected(base,identity,expected,&after)||after.state!=BW_PREPARED_VALID||
       memcmp(before.record_sha256,after.record_sha256,32))goto done;
    char serialized[BW_READER_SELECTION_BYTES+1];size_t serialized_size=0;
    if(bw_reader_selection_serialize(&selected,serialized,sizeof serialized,&serialized_size))goto done;
    *out=selected;result=0;
done:
    free(files.bytes);return result;
}

#include "../streamreader/copy_sha256.h"
static int snapshot_binding_same(const struct bw_provider_binding *a,const struct bw_provider_binding *b){
    return a&&b&&a->kind==b->kind&&a->policy==b->policy&&
        memchr(a->binding.source,0,sizeof a->binding.source)&&memchr(b->binding.source,0,sizeof b->binding.source)&&
        memchr(a->binding.game,0,sizeof a->binding.game)&&memchr(b->binding.game,0,sizeof b->binding.game)&&
        memchr(a->binding.title,0,sizeof a->binding.title)&&memchr(b->binding.title,0,sizeof b->binding.title)&&
        !strcmp(a->binding.source,b->binding.source)&&!strcmp(a->binding.game,b->binding.game)&&
        !strcmp(a->binding.title,b->binding.title)&&!memcmp(a->binding.sha256,b->binding.sha256,32);
}
static int snapshot_prepared_same(const struct bw_derived_prepared_identity *a,const struct bw_derived_prepared_identity *b){
    return a->policy==b->policy&&memchr(a->domain,0,sizeof a->domain)&&memchr(b->domain,0,sizeof b->domain)&&
        memchr(a->component,0,sizeof a->component)&&memchr(b->component,0,sizeof b->component)&&
        !strcmp(a->domain,b->domain)&&!strcmp(a->component,b->component)&&
        !memcmp(a->policy_sha256,b->policy_sha256,32)&&!memcmp(a->namespace_sha256,b->namespace_sha256,32)&&
        !memcmp(a->commitment_sha256,b->commitment_sha256,32);
}
int bw_native_launch_batch_snapshot(const struct bw_provider_binding *identity,const struct bw_native_batch_snapshot *snapshot,const char *run,struct bw_reader_selection *out){
    if(!out)return -1;memset(out,0,sizeof *out);
    if(!identity||identity->kind!=BW_PROVIDER_FOLDER||identity->policy!=BW_PROVIDER_POLICY_V1||
       !snapshot||!run||strnlen(run,33)!=32)return -1;
    const struct bw_batch_terminal_record *r=&snapshot->terminal;
    const struct bw_batch_facts *f=bw_batch_provenance_view(&snapshot->provenance);
    struct bw_native_prepared prepared={0};struct bw_manifest map={0};struct bw_reader_selection selected={0};
    uint8_t terminal[BW_BATCH_TERMINAL_LIMIT],hash[32];size_t size=0;const char *error=NULL;
    if(!f||bw_native_prepared_from_batch(&snapshot->prepared,&prepared)||
       bw_batch_terminal_encode(r,terminal,sizeof terminal,&size,&error)||size!=snapshot->prepared.terminal_size)return -1;
    cp_sha_bytes(terminal,size,hash);
    if(memcmp(hash,snapshot->prepared.terminal_sha256,32)||!snapshot_binding_same(identity,&r->original)||
       !snapshot_binding_same(identity,&f->original)||!snapshot_prepared_same(&r->prepared,&snapshot->prepared.prepared)||
       !snapshot_prepared_same(&r->prepared,&f->prepared)||strcmp(prepared.game,identity->binding.game)||
       !memchr(prepared.run,0,sizeof prepared.run)||strcmp(prepared.run,r->run)||
       strcmp(prepared.prepared_component,r->prepared.component)||prepared.local_count!=r->local_count||
       prepared.stream_count!=r->stream_count||prepared.entries!=r->entries||prepared.local_bytes!=r->local_bytes||
       prepared.remote_bytes!=r->remote_bytes||prepared.allocated_bytes!=r->allocated_bytes||
       prepared.provenance_size!=r->provenance.size||memcmp(prepared.provenance_sha256,r->provenance.sha256,32)||
       !snapshot->provenance_bytes||snapshot->provenance_size!=r->provenance.size||snapshot->provenance_size>BW_BATCH_PROVENANCE_LIMIT||
       !f->map||!f->digests||!f->count||f->count>BW_BATCH_MAX_RECORDS||f->map_size>40u+BW_BATCH_MAX_RECORDS*(32u+241u)||
       f->digest_size!=56u+32u*f->count||f->map_size!=r->map.size||f->digest_size!=r->digests.size||
       f->count!=r->count||f->local_count!=r->local_count||f->stream_count!=r->stream_count||
       f->local_bytes!=r->local_bytes||f->remote_bytes!=r->remote_bytes||f->bootstrap_bytes!=r->bootstrap_bytes)return -1;
    cp_sha_bytes(snapshot->provenance_bytes,snapshot->provenance_size,hash);if(memcmp(hash,r->provenance.sha256,32))return -1;
    cp_sha_bytes(f->map,f->map_size,hash);if(memcmp(hash,r->map.sha256,32)||memcmp(hash,f->map_sha256,32))return -1;
    cp_sha_bytes(f->digests,f->digest_size,hash);if(memcmp(hash,r->digests.sha256,32)||memcmp(hash,f->digests_sha256,32)||
       bw_manifest_open(&map,f->map,f->map_size)||map.count!=r->count)return -1;
    strcpy(selected.source,identity->binding.source);strcpy(selected.game,identity->binding.game);
    strcpy(selected.title,identity->binding.title);strcpy(selected.run,run);strcpy(selected.binding_hex,identity->binding.game+10);
    strcpy(selected.prepared_game,prepared.prepared_component);selected.prepared_policy=BW_BATCH_POLICY;
    selected.source_kind=(uint32_t)identity->kind;selected.source_policy=identity->policy;
    selected.manifest_count=map.count;selected.manifest_hash=map.checksum;
    for(unsigned i=0;i<32;i++){
        snprintf(selected.prepared_record_hex+2*i,3,"%02x",prepared.record_sha256[i]);
        snprintf(selected.provenance_hex+2*i,3,"%02x",prepared.provenance_sha256[i]);
    }
    for(uint32_t i=0;i<map.count;i++){struct bw_manifest_record row;if(bw_manifest_get(&map,i,&row))return -1;
        if(!strcmp(row.path,"eboot.bin")&&row.flags==BW_MANIFEST_LOCAL)selected.eboot_size=row.size;}
    char serialized[BW_READER_SELECTION_BYTES+1];size_t serialized_size=0;
    if(!selected.eboot_size||selected.eboot_size>UINT64_C(2147483648)||
       bw_reader_selection_serialize(&selected,serialized,sizeof serialized,&serialized_size))return -1;
    *out=selected;return 0;
}
