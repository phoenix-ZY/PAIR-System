extern "C" {
#include "perf_dlfilter.h"
struct perf_dlfilter_fns perf_dlfilter_fns;
}
#include <cstdio>
#include <cstring>
#include <string>
struct S {std::string path;unsigned long long insn=0,cycles=0,events=0,errors=0;};
extern "C" int start(void**d,void*ctx){int n;char**a=perf_dlfilter_fns.args(ctx,&n);if(n!=1)return -1;S*s=new S;s->path=a[0];*d=s;return 0;}
extern "C" int filter_event(void*d,const perf_dlfilter_sample*p,void*){S*s=(S*)d;if(p->event&&!strncmp(p->event,"instructions",12)){s->insn+=p->insn_cnt;s->cycles+=p->cyc_cnt;s->events++;}else if(p->event&&strstr(p->event,"error"))s->errors++;return 1;}
extern "C" int stop(void*d,void*){S*s=(S*)d;FILE*f=fopen(s->path.c_str(),"wx");if(!f)return -1;fprintf(f,"{\"instructions\":%llu,\"cycles\":%llu,\"events\":%llu,\"errors\":%llu}",s->insn,s->cycles,s->events,s->errors);fclose(f);delete s;return 0;}
