extern "C" {
#include "perf_dlfilter.h"
struct perf_dlfilter_fns perf_dlfilter_fns;
}
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_set>
struct State {FILE*ips,*codes,*bins,*flags;std::string prefix;uint64_t n=0,limit=0,last_end=0,bin_count=0,errors=0;int tid=-1;std::unordered_set<uint64_t> seen;bool finished=false;};
static void finish(State*s,bool limited){
 if(s->finished)return;s->finished=true;
 fclose(s->ips);fclose(s->codes);fclose(s->bins);fclose(s->flags);
 FILE*f=fopen((s->prefix+".export.json").c_str(),"wx");
 fprintf(f,"{\"instructions\":%llu,\"unique_pcs\":%zu,\"bins\":%llu,\"errors\":%llu,\"limited\":%s,\"tid\":%d}",(unsigned long long)s->n,s->seen.size(),(unsigned long long)s->bin_count,(unsigned long long)s->errors,limited?"true":"false",s->tid);fclose(f);
}
extern "C" int start(void**data,void*ctx){
 int n;char**a=perf_dlfilter_fns.args(ctx,&n);if(n!=2)return -1;State*s=new State;s->prefix=a[0];s->limit=strtoull(a[1],nullptr,10);
 s->ips=fopen((s->prefix+".ips.bin").c_str(),"wbx");s->codes=fopen((s->prefix+".codes.tsv").c_str(),"wx");s->bins=fopen((s->prefix+".bins.csv").c_str(),"wx");s->flags=fopen((s->prefix+".flags.csv").c_str(),"wx");
 if(!s->ips||!s->codes||!s->bins||!s->flags)return -2;
 fprintf(s->bins,"end,instructions,cycles,time,previous_end\n");fprintf(s->flags,"index,flags\n");*data=s;return 0;
}
extern "C" int filter_event(void*data,const perf_dlfilter_sample*p,void*ctx){
 State*s=(State*)data;
 if(!p->event||strncmp(p->event,"instructions",12)){
  if(p->event&&strstr(p->event,"error")){s->errors++;fprintf(stderr,"PT error %s\n",p->event);}return 1;
 }
 if(s->tid<0)s->tid=p->tid;if(s->tid!=p->tid||p->period!=1)return -3;
 if(s->seen.insert(p->ip).second){unsigned len=0;auto code=perf_dlfilter_fns.insn(ctx,&len);fprintf(s->codes,"%llu\t",(unsigned long long)p->ip);if(code)for(unsigned i=0;i<len&&i<15;i++)fprintf(s->codes,"%02x",((unsigned char*)code)[i]);fputc('\n',s->codes);}
 fwrite(&p->ip,8,1,s->ips);s->n++;
 if(p->flags&(PERF_DLFILTER_FLAG_TRACE_BEGIN|PERF_DLFILTER_FLAG_TRACE_END|PERF_DLFILTER_FLAG_ASYNC|PERF_DLFILTER_FLAG_SYSCALLRET|PERF_DLFILTER_FLAG_INTERRUPT))fprintf(s->flags,"%llu,%u\n",(unsigned long long)(s->n-1),p->flags);
 if(p->cyc_cnt){fprintf(s->bins,"%llu,%llu,%llu,%llu,%llu\n",(unsigned long long)s->n,(unsigned long long)p->insn_cnt,(unsigned long long)p->cyc_cnt,(unsigned long long)p->time,(unsigned long long)s->last_end);s->last_end=s->n;s->bin_count++;}
 if(s->n>=s->limit){finish(s,true);exit(0);}return 1;
}
extern "C" int stop(void*data,void*){State*s=(State*)data;finish(s,false);delete s;return 0;}
