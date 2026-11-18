extern "C" {
#include "perf_dlfilter.h"
struct perf_dlfilter_fns perf_dlfilter_fns;
}
#include <capstone/capstone.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <vector>
#include <unordered_map>
#include <string>
struct Desc {uint64_t target=0; int size=0,type=0;};
struct Pred{int bits,hbits;uint64_t history=0,n=0,miss=0;std::vector<unsigned char>tab;Pred(int b,int h):bits(b),hbits(h),tab(1<<b,1){}void use(uint64_t pc,bool taken){uint64_t hist=hbits?history&((1ULL<<hbits)-1):0;unsigned idx=((pc>>2)^hist^(hist>>bits))&(tab.size()-1);bool pred=tab[idx]>=2;n++;miss+=pred!=taken;if(taken){if(tab[idx]<3)tab[idx]++;}else if(tab[idx])tab[idx]--;history=(history<<1)|taken;}};
struct Model {std::vector<Pred>pred;std::vector<uint64_t>ras;uint64_t tag[4096],target[4096];uint64_t cond=0,ind=0,ret=0,indir_miss=0,ras_miss=0,unknown=0,total=0,direct=0;Model(){pred.emplace_back(14,0);pred.emplace_back(14,8);pred.emplace_back(14,16);pred.emplace_back(16,32);for(auto&t:tag)t=~0ULL;}
 void use(uint64_t pc,const Desc&d,uint64_t next){total++;if(d.type==1){bool taken=next==d.target;if(!taken&&next!=pc+d.size){unknown++;return;}cond++;for(auto&p:pred)p.use(pc,taken);}
 if(d.type==2||d.type==4)direct++;
 if(d.type==3||d.type==6){ind++;unsigned idx=(pc>>2)&4095;indir_miss+=tag[idx]!=pc||target[idx]!=next;tag[idx]=pc;target[idx]=next;}
 if(d.type==4||d.type==6){if(ras.size()==16)ras.erase(ras.begin());ras.push_back(pc+d.size);}
 if(d.type==5){ret++;ras_miss+=ras.empty()||ras.back()!=next;if(!ras.empty())ras.pop_back();}}
};
struct State {csh cs;std::unordered_map<uint64_t,Desc>d;Model m;uint64_t n=0,errors=0,decode_errors=0,cycles=0,cyc_insn=0,last=0,gaps=0,sys=0;Desc prev;bool have=false;int tid=-1;std::string dest;FILE*seq;};
extern "C" int start(void**data,void*ctx){int n;char**a=perf_dlfilter_fns.args(ctx,&n);if(n!=1)return -1;auto*s=new State;s->dest=a[0];if(cs_open(CS_ARCH_X86,CS_MODE_64,&s->cs)!=CS_ERR_OK)return -2;cs_option(s->cs,CS_OPT_DETAIL,CS_OPT_ON);s->seq=fopen((s->dest+".branches.bin").c_str(),"wbx");if(!s->seq)return -3;*data=s;return 0;}
extern "C" int filter_event(void*data,const perf_dlfilter_sample*p,void*ctx){auto*s=(State*)data;if(!p->event||strncmp(p->event,"instructions",12)){if(p->event&&strstr(p->event,"error"))s->errors++;return 1;}if(s->tid<0)s->tid=p->tid;if(s->tid!=p->tid||p->period!=1)return -4;
 // Resolve a preceding branch only from the actual next retired instruction.
 if(s->have&&s->prev.type){s->m.use(s->last,s->prev,p->ip);uint64_t rec[4]={s->last,p->ip,(uint64_t)s->prev.type,s->n-1};fwrite(rec,sizeof(rec),1,s->seq);}
 auto it=s->d.find(p->ip);if(it==s->d.end()){Desc d;unsigned len=0;auto bytes=perf_dlfilter_fns.insn(ctx,&len);cs_insn*i=nullptr;size_t count=bytes?cs_disasm(s->cs,(const uint8_t*)bytes,len,p->ip,1,&i):0;if(count){d.size=i->size;auto &x=i->detail->x86;bool imm=x.op_count&&x.operands[0].type==X86_OP_IMM;if(imm)d.target=x.operands[0].imm;
 if(cs_insn_group(s->cs,i,CS_GRP_RET))d.type=5;else if(cs_insn_group(s->cs,i,CS_GRP_CALL))d.type=imm?4:6;else if(cs_insn_group(s->cs,i,CS_GRP_JUMP))d.type=(i->id==X86_INS_JMP||i->id==X86_INS_LJMP)?(imm?2:3):1;else if(i->id==X86_INS_LOOP||i->id==X86_INS_LOOPE||i->id==X86_INS_LOOPNE)d.type=1;
 cs_free(i,count);}else s->decode_errors++;it=s->d.emplace(p->ip,d).first;}
 s->prev=it->second;s->last=p->ip;s->have=true;s->n++;s->cycles+=p->cyc_cnt;if(p->cyc_cnt)s->cyc_insn+=p->insn_cnt;if(p->flags&(PERF_DLFILTER_FLAG_TRACE_BEGIN|PERF_DLFILTER_FLAG_TRACE_END|PERF_DLFILTER_FLAG_ASYNC|PERF_DLFILTER_FLAG_INTERRUPT))s->gaps++;if(p->flags&PERF_DLFILTER_FLAG_SYSCALLRET)s->sys++;return 1;}
extern "C" int stop(void*data,void*){auto*s=(State*)data;fclose(s->seq);auto&m=s->m;FILE*f=fopen((s->dest+".json").c_str(),"wx");if(!f)return -5;
 fprintf(f,"{\"instructions\":%llu,\"unique_pcs\":%zu,\"errors\":%llu,\"decode_errors\":%llu,\"cycles\":%llu,\"cycle_instructions\":%llu,\"boundary_flags\":%llu,\"syscall_flags\":%llu,\"branches\":%llu,\"conditional\":%llu,\"direct_unconditional_call\":%llu,\"indirect\":%llu,\"returns\":%llu,\"unknown_conditional\":%llu,\"tail_branch\":%d,\"indirect_misses\":%llu,\"ras16_misses\":%llu,\"predictors\":[",s->n,s->d.size(),s->errors,s->decode_errors,s->cycles,s->cyc_insn,s->gaps,s->sys,m.total,m.cond,m.direct,m.ind,m.ret,m.unknown,s->prev.type!=0,m.indir_miss,m.ras_miss);
 for(size_t j=0;j<m.pred.size();j++){auto&p=m.pred[j];fprintf(f,"%s{\"bits\":%d,\"history\":%d,\"misses\":%llu}",j?",":"",p.bits,p.hbits,p.miss);}fprintf(f,"]}");fclose(f);FILE*df=fopen((s->dest+".desc.tsv").c_str(),"wx");if(!df)return -6;for(const auto&kv:s->d)fprintf(df,"%llu %d %d %llu\n",kv.first,kv.second.size,kv.second.type,kv.second.target);fclose(df);cs_close(&s->cs);delete s;return 0;}
