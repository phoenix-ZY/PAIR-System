// Complete i1 PT stream, bounded block state; only cycle-account-matched intervals enter S/Z.
extern "C" {
#include "perf_dlfilter.h"
struct perf_dlfilter_fns perf_dlfilter_fns;
}
#include <capstone/capstone.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "address_relations_v2.hpp"
#include "fp64_model.hpp"
using U=uint64_t;
static std::unordered_map<U,std::string> binary_code;
struct Sem {std::array<double,16> extra{};FP::Sem fp; AR::Sem ar;bool ok=false,load=false,store=false,cond=false,control=false,call=false,ret=false,indirect=false,vec=false;int cls=-1,size=0;U target=0;std::vector<int> rd,wr;};
struct Item {U ip;unsigned flags;bool gap;};
struct State {
 FILE*extra;
 std::array<double,4096> loaddepth;
 std::array<std::array<double,4096>,3> small_d,small_l,small_h,small_u;
 std::array<double,24> ex;
 std::array<double,3> small_md,small_ml,small_mh,small_mu,sum_d,sum_sensitivity,sum_u;
 double max_loaddepth=0;
 void extra_reset(){ex.fill(0);max_loaddepth=0;small_md.fill(0);small_ml.fill(0);small_mh.fill(0);small_mu.fill(0);sum_d.fill(0);sum_sensitivity.fill(0);sum_u.fill(0);}
 void finish_scale(int k){sum_d[k]+=small_md[k];sum_sensitivity[k]+=small_mh[k]-small_ml[k];sum_u[k]+=small_mu[k];small_md[k]=small_ml[k]=small_mh[k]=small_mu[k]=0;}
 void extra_flush(){if(!n)return;for(int k=0;k<3;k++)finish_scale(k);
  std::vector<double> sorted=rawdist;std::sort(sorted.begin(),sorted.end());
  double p50=sorted.empty()?0:sorted[size_t(.5*(sorted.size()-1))],p90=sorted.empty()?0:sorted[size_t(.9*(sorted.size()-1))];
  fprintf(extra,"%d",n);for(int j=0;j<24;j++)fprintf(extra,",%.12g",ex[j]/n);
  fprintf(extra,",%.12g,%.12g,%.12g",p50,p90,max_loaddepth/n);
  for(int k=0;k<3;k++)fprintf(extra,",%.12g,%.12g,%.12g",sum_u[k]/n,sum_d[k]/n,sum_sensitivity[k]/n);
  fputc('\n',extra);
 }

 FP::Model fp; FILE*fpblocks; csh cs;FILE*blocks;FILE*addrblocks;AR::Model address;std::string prefix;std::unordered_map<U,Sem> cache;std::vector<Item> pending;
 std::array<double,10> tp,lat;double ml=0,mh=0,m8=0,bpen=0,l1i=32768;
 U samples=0,all_i=0,all_c=0,used_i=0,used_c=0,skipped_i=0,skipped_c=0,mismatch=0,mismatch_i=0,zero_i_c=0,other=0,boundaries=0,decode_bad=0,discontinuous=0;
 U first_time=0,last_time=0,first_account_i=0,first_pending=0;bool started=false,gap_next=true;
 int tid=-1,n=0;U prev_ip=0;Sem prev;bool hasprev=false;
 std::array<int,512> last;std::array<double,4096> dep,lo,hi,unit;
 std::array<double,10> forms;std::array<double,22> s;
 std::unordered_map<U,U> pc_frequency;std::unordered_set<U> lines,pages;std::unordered_map<U,int> last_branch;
 std::unordered_map<U,std::array<U,2>> outcomes;std::unordered_set<U> indirect_targets;
 std::vector<double> rawdist;double maxdep=0,maxlo=0,maxhi=0,maxunit=0,d2sum=0;U knownlat=0,knowntp=0,missing=0;
 void reset(){extra_reset();fp.reset();n=0;last.fill(-1);forms.fill(0);s.fill(0);lines.clear();pages.clear();last_branch.clear();outcomes.clear();indirect_targets.clear();rawdist.clear();maxdep=maxlo=maxhi=maxunit=d2sum=0;knownlat=knowntp=missing=0;hasprev=false;}
 void flush(){
  if(!n){reset();return;}
  extra_flush();address.flush(addrblocks,ml,mh,m8);
  fp.flush(fpblocks,n,forms,tp);
  double e1=0,e2=0;for(int j=0;j<10;j++)if(tp[j]>=0){double v=forms[j]*tp[j]/n;e1=std::max(e1,v);e2+=v;}
  double ent=0,bcount=0;for(auto &p:outcomes){double z=p.second[0]+p.second[1];if(z){double e=0;for(auto v:p.second)if(v){double q=v/z;e-=q*std::log2(q);}ent+=z*e;bcount+=z;}}
  s[15]=bcount?ent/bcount:0;s[16]=s[17]?s[16]/s[17]:0;s[17]=bcount?s[18]/bcount:0;
  s[18]=rawdist.empty()?0:([&](){double v=0;for(double x:rawdist)v+=x;return v/rawdist.size();})();
  s[19]=maxunit/n;s[20]=double(missing)/n;s[21]=double(indirect_targets.size())/n;
  std::array<double,8> z={e1,e2,maxdep/n,d2sum/n,(maxhi-maxlo)/n,lines.size()*64./l1i,s[2]/n*.01*bpen,s[0]/n*m8};
  fprintf(blocks,"%d,%zu,%zu,%.12g,%.12g",n,lines.size(),pages.size(),double(knownlat)/n,double(knowntp)/n);
  for(int j=0;j<22;j++){double v=s[j];if(j<15)v/=n;fprintf(blocks,",%.12g",v);}
  for(double v:z)fprintf(blocks,",%.12g",v);
  fprintf(blocks,",%.12g,%.12g,%.12g,%.12g,%.12g,%.12g\n",std::max(z[0],z[2]),std::min(z[0],z[2]),z[0]*z[2],z[0]*z[4],z[5]*z[6],z[4]*z[7]);reset();
 }
 int regid(unsigned id){
  const char*p=cs_reg_name(cs,id);if(!p)return -1;std::string r(p);
  static const std::vector<std::vector<std::string>> groups={{"rax","eax","ax","al","ah"},{"rbx","ebx","bx","bl","bh"},{"rcx","ecx","cx","cl","ch"},{"rdx","edx","dx","dl","dh"},{"rsi","esi","si","sil"},{"rdi","edi","di","dil"},{"rbp","ebp","bp","bpl"},{"rsp","esp","sp","spl"}};
  for(size_t i=0;i<groups.size();i++)for(auto&v:groups[i])if(v==r)return i;
  for(int i=8;i<16;i++){std::string v="r"+std::to_string(i);if(r==v||r==v+"d"||r==v+"w"||r==v+"b")return i;}
  if(r=="eflags"||r=="rflags"||r=="flags")return 16;
  if(r=="rip"||r=="eip"||r=="ip")return -1;
  for(auto pre:{"xmm","ymm","zmm"})if(r.rfind(pre,0)==0)return 32+std::stoi(r.substr(3));
  return 128+int(id);
 }
 Sem semantic(U ip,void*ctx){
  Sem a;auto it=binary_code.find(ip);if(it==binary_code.end())return a;unsigned len=it->second.size();const unsigned char*code=(const unsigned char*)it->second.data();if(!len)return a;
  cs_insn*ins=nullptr;if(cs_disasm(cs,code,len,ip,1,&ins)!=1)return a;
  a.ok=true;a.size=ins->size;auto &x=ins->detail->x86;std::string mn=ins->mnemonic;
  a.control=cs_insn_group(cs,ins,CS_GRP_JUMP)||cs_insn_group(cs,ins,CS_GRP_CALL)||cs_insn_group(cs,ins,CS_GRP_RET)||cs_insn_group(cs,ins,CS_GRP_INT)||cs_insn_group(cs,ins,CS_GRP_IRET);
  a.call=cs_insn_group(cs,ins,CS_GRP_CALL);a.ret=cs_insn_group(cs,ins,CS_GRP_RET);
  a.cond=cs_insn_group(cs,ins,CS_GRP_JUMP)&&ins->id!=X86_INS_JMP&&ins->id!=X86_INS_LJMP;
  a.indirect=a.ret||((a.call||ins->id==X86_INS_JMP)&&x.op_count&&x.operands[0].type!=X86_OP_IMM);
  if(a.control&&x.op_count&&x.operands[0].type==X86_OP_IMM)a.target=x.operands[0].imm;
  cs_regs rd,wr;uint8_t nr=0,nw=0;cs_regs_access(cs,ins,rd,&nr,wr,&nw);
  for(unsigned i=0;i<nr;i++){int r=regid(rd[i]);if(r>=0&&r<512)a.rd.push_back(r);}
  for(unsigned i=0;i<nw;i++){int r=regid(wr[i]);if(r>=0&&r<512)a.wr.push_back(r);}
  for(int i=0;i<x.op_count;i++){
   auto &o=x.operands[i];if(o.type==X86_OP_MEM&&ins->id!=X86_INS_LEA){a.load|=o.access&CS_AC_READ;a.store|=o.access&CS_AC_WRITE;}
   if(o.type==X86_OP_REG){const char*r=cs_reg_name(cs,o.reg);if(r&&(strstr(r,"xmm")||strstr(r,"ymm")||strstr(r,"zmm")))a.vec=true;}
  }
  // Register class representative semantics are explicit approximations, not exact µop models.
  if(mn=="add"||mn=="sub"||mn=="and"||mn=="or"||mn=="xor"||mn=="inc"||mn=="dec"||mn=="neg"||mn=="not"||mn=="adc"||mn=="sbb")a.cls=0;
  else if(mn=="imul"||mn=="mul")a.cls=1;
  else if(mn=="lea")a.cls=2;
  else if(mn=="sar"||mn=="shr"||mn=="shl"||mn=="sal"||mn=="ror"||mn=="rol")a.cls=3;
  else if(mn=="mov"||mn=="movzx"||mn=="movsx"||mn=="movsxd")a.cls=4;
  else if(mn=="test"||mn=="cmp")a.cls=5;
  else if(mn=="addss"||mn=="subss")a.cls=6;
  else if(mn=="mulss")a.cls=7;
  else if(mn=="divss")a.cls=8;
  else if(mn=="cvtsi2ss")a.cls=9;
  if((mn=="xor"||mn=="pxor"||mn=="xorps")&&x.op_count==2&&x.operands[0].type==X86_OP_REG&&x.operands[1].type==X86_OP_REG&&x.operands[0].reg==x.operands[1].reg)a.rd.clear();
  a.fp=FP::decode(cs,ins,a.rd,a.wr,a.cls,a.load,a.store,a.cond);
  a.ar=AR::decode(cs,ins);
  a.extra[0]=mn=="addsd"||mn=="subsd"||mn=="mulsd"||mn=="divsd"||mn=="vaddsd"||mn=="vsubsd"||mn=="vmulsd"||mn=="vdivsd";
  a.extra[1]=mn=="div"||mn=="idiv";a.extra[2]=mn.find("fmadd")!=std::string::npos||mn.find("fmsub")!=std::string::npos;
  a.extra[3]=x.prefix[0]==X86_PREFIX_LOCK||mn=="xchg";
  a.extra[4]=mn=="lfence"||mn=="sfence"||mn=="mfence";
  a.extra[5]=mn=="pause";a.extra[6]=mn=="prefetcht0"||mn=="prefetcht1"||mn=="prefetcht2"||mn=="prefetchnta";
  a.extra[7]=a.control&&!a.cond&&!a.call&&!a.ret&&!a.indirect;
  for(int i=0;i<x.op_count;i++){auto&o=x.operands[i];if(o.type==X86_OP_MEM&&ins->id!=X86_INS_LEA){if(o.access&CS_AC_READ)a.extra[8]+=o.size;if(o.access&CS_AC_WRITE)a.extra[9]+=o.size;}
   if(o.type==X86_OP_REG){const char*r=cs_reg_name(cs,o.reg);if(r&&strstr(r,"ymm"))a.extra[10]=1;if(r&&strstr(r,"zmm"))a.extra[11]=1;}}
  a.extra[12]=a.rd.size();a.extra[13]=a.wr.size();a.extra[14]=a.load&&a.store;a.extra[15]=a.cls<0;
cs_free(ins,1);return a;
 }
 void add(const Item&it){
  const Sem&a=cache.at(it.ip);
  if(it.gap){flush();address.gap();boundaries++;}
  if(!a.ok){decode_bad++;flush();address.gap();return;}
  if(hasprev&&!prev.control&&it.ip!=prev_ip+prev.size){discontinuous++;flush();address.gap();}
  if(n==4096)flush();
  for(int j=0;j<16;j++)ex[j]+=a.extra[j];
  address.step(it.ip,a.ar);
  fp.step(a.fp,a.load?-1:(a.cls>=0?lat[a.cls]:-1),ml,mh);
  if(hasprev&&prev.cond){int o=it.ip==prev_ip+prev.size?0:(it.ip==prev.target?1:-1);if(o>=0){outcomes[prev_ip][o]++;s[18]+=o;auto p=last_branch.find(prev_ip);if(p!=last_branch.end()){s[17]++;s[16]+=p->second!=o;}last_branch[prev_ip]=o;}}
  if(hasprev&&prev.indirect)indirect_targets.insert(it.ip);
  double d=0,l=0,h=0,u=0;bool miss=false;int parents[64];int np=0;
  for(int r:a.rd){if(last[r]<0)miss=true;else {int p=last[r];bool found=false;for(int k=0;k<np;k++)found|=parents[k]==p;if(!found&&np<64)parents[np++]=p;}}
  for(int k=0;k<np;k++){int p=parents[k];d=std::max(d,dep[p]);l=std::max(l,lo[p]);h=std::max(h,hi[p]);u=std::max(u,unit[p]);rawdist.push_back(n-p);}
  ex[16]+=np;ex[17]+=np>=2;ex[18]+=np==0;
  double ld=0;for(int k=0;k<np;k++)ld=std::max(ld,loaddepth[parents[k]]);
  loaddepth[n]=ld+a.load;max_loaddepth=std::max(max_loaddepth,loaddepth[n]);
  if(a.load)ex[19]+=loaddepth[n];
  if(a.cond){ex[20]+=u;ex[21]+=ld>0;ex[22]+=h-l;ex[23]+=ld;}
  if(a.cond)d2sum+=d;
  double w=a.cls>=0?lat[a.cls]:-1;if(a.load)w=-1;
  knownlat+=w>=0;knowntp+=a.cls>=0&&tp[a.cls]>=0;missing+=miss;
  const int widths[3]={64,256,1024};
  for(int k=0;k<3;k++){if(n&&n%widths[k]==0)finish_scale(k);int begin=n/widths[k]*widths[k];double xd=0,xl=0,xh=0,xu=0;
   for(int j=0;j<np;j++){int p=parents[j];if(p>=begin){xd=std::max(xd,small_d[k][p]);xl=std::max(xl,small_l[k][p]);xh=std::max(xh,small_h[k][p]);xu=std::max(xu,small_u[k][p]);}}
   small_d[k][n]=xd+(w>=0?w:0);small_l[k][n]=xl+(a.load?ml:(w>=0?w:0));small_h[k][n]=xh+(a.load?mh:(w>=0?w:0));small_u[k][n]=xu+1;
   small_md[k]=std::max(small_md[k],small_d[k][n]);small_ml[k]=std::max(small_ml[k],small_l[k][n]);small_mh[k]=std::max(small_mh[k],small_h[k][n]);small_mu[k]=std::max(small_mu[k],small_u[k][n]);}
  dep[n]=d+(w>=0?w:0);lo[n]=l+(a.load?ml:(w>=0?w:0));hi[n]=h+(a.load?mh:(w>=0?w:0));unit[n]=u+1;
  maxdep=std::max(maxdep,dep[n]);maxlo=std::max(maxlo,lo[n]);maxhi=std::max(maxhi,hi[n]);maxunit=std::max(maxunit,unit[n]);
  for(int r:a.wr)last[r]=n;
  s[0]+=a.load;s[1]+=a.store;s[2]+=a.cond;s[3]+=a.indirect;s[4]+=a.call;s[5]+=a.ret;s[6]+=a.vec;
  s[7]+=a.cls==0;s[8]+=a.cls==1;s[9]+=a.cls==2;s[10]+=a.cls==3;s[11]+=a.cls==4;s[12]+=a.cls>=6&&a.cls<=8;s[13]+=a.cls==9;s[14]+=a.size;
  if(a.cls>=0)forms[a.cls]++;
  for(U line=it.ip/64;line<=(it.ip+a.size-1)/64;line++)lines.insert(line);
  pc_frequency[it.ip]++;pages.insert(it.ip/4096);hasprev=true;prev=a;prev_ip=it.ip;n++;
 }
};
extern "C" int start(void**data,void*ctx){
 int n=0;char**a=perf_dlfilter_fns.args(ctx,&n);if(n!=2)return -1;
 State*s=new State;s->prefix=a[0];s->tp.fill(-1);s->lat.fill(-1);s->reset();
 if(cs_open(CS_ARCH_X86,CS_MODE_64,&s->cs)!=CS_ERR_OK){delete s;return -2;}cs_option(s->cs,CS_OPT_DETAIL,CS_OPT_ON);
 std::ifstream f(a[1]);int c;double x,y;while(f>>c>>x>>y){if(c<10){s->tp[c]=x;s->lat[c]=y;}else if(c==100){s->ml=x;s->mh=y;}else if(c==101){s->m8=x;s->bpen=y;}else if(c==102)s->l1i=x;}
 if(!s->fp.load(a[1]))return -10;
 s->extra=fopen((s->prefix+".extra.csv").c_str(),"wx");if(!s->extra)return -8;
 fprintf(s->extra,"n");for(int j=0;j<24;j++)fprintf(s->extra,",e%d",j);fprintf(s->extra,",raw_p50,raw_p90,load_depth_max_per_instruction");
 for(int w:{64,256,1024})fprintf(s->extra,",unit%d,dep%d,sensitivity%d",w,w,w);fputc('\n',s->extra);

 s->fpblocks=fopen((s->prefix+".fp.csv").c_str(),"wx");if(!s->fpblocks)return -11;FP::header(s->fpblocks);
 s->blocks=fopen((s->prefix+".blocks.csv").c_str(),"wx");if(!s->blocks){cs_close(&s->cs);delete s;return -3;}
 fprintf(s->blocks,"n,code_lines,code_pages,latency_coverage,throughput_coverage");for(int j=0;j<22;j++)fprintf(s->blocks,",s%d",j);for(int j=0;j<8;j++)fprintf(s->blocks,",z%d",j);for(int j=0;j<6;j++)fprintf(s->blocks,",j%d",j);fputc('\n',s->blocks);
 s->addrblocks=fopen((s->prefix+".address.csv").c_str(),"wx");if(!s->addrblocks)return -8;
 fprintf(s->addrblocks,"n");for(int i=0;i<16;i++)fprintf(s->addrblocks,",a%d",i);for(int i=0;i<4;i++)fprintf(s->addrblocks,",az%d",i);fputc('\n',s->addrblocks);
 *data=s;return 0;
}
extern "C" int filter_event(void*data,const perf_dlfilter_sample*p,void*ctx){
 State*s=(State*)data;
 bool boundary=p->flags&(PERF_DLFILTER_FLAG_TRACE_BEGIN|PERF_DLFILTER_FLAG_TRACE_END|PERF_DLFILTER_FLAG_ASYNC|PERF_DLFILTER_FLAG_SYSCALLRET|PERF_DLFILTER_FLAG_INTERRUPT);
 if(boundary)s->gap_next=true;
 if(!p->event||strncmp(p->event,"instructions",12)){s->other++;if(p->event&&strstr(p->event,"error")){fprintf(stderr,"PT error event: %s\n",p->event);s->gap_next=true;}return 1;}
 if(s->tid==-1)s->tid=p->tid;if(s->tid!=p->tid)return -5;
 if(p->period!=1)return -6;
 if(!s->cache.count(p->ip))s->cache.emplace(p->ip,s->semantic(p->ip,ctx));
 s->samples++;s->all_i+=p->insn_cnt;s->all_c+=p->cyc_cnt;
 s->pending.push_back({p->ip,p->flags,s->gap_next});s->gap_next=false;
 if(p->cyc_cnt){
  if(!s->started){s->started=true;s->first_time=p->time;s->first_account_i=p->insn_cnt;s->first_pending=s->pending.size();s->skipped_i+=p->insn_cnt;s->skipped_c+=p->cyc_cnt;s->gap_next=true;}
  else if(p->insn_cnt==s->pending.size()){
   for(const auto&it:s->pending)s->add(it);s->used_i+=p->insn_cnt;s->used_c+=p->cyc_cnt;s->last_time=p->time;
  }else{s->mismatch++;s->mismatch_i+=p->insn_cnt;s->skipped_i+=p->insn_cnt;s->skipped_c+=p->cyc_cnt;s->flush();s->gap_next=true;}
  if(!p->insn_cnt)s->zero_i_c+=p->cyc_cnt;
  s->pending.clear();
 }
 return 1;
}
extern "C" int stop(void*data,void*){
 State*s=(State*)data;s->flush();fclose(s->blocks);fclose(s->addrblocks);
 FILE*pf=fopen((s->prefix+".pc.csv").c_str(),"wx");if(!pf)return -9;fprintf(pf,"ip,count\n");for(auto &kv:s->pc_frequency)fprintf(pf,"%llu,%llu\n",(unsigned long long)kv.first,(unsigned long long)kv.second);fclose(pf);
 FILE*f=fopen((s->prefix+".summary.json").c_str(),"wx");if(!f)return -7;
 fprintf(f,"{\"tid\":%d,\"instruction_samples\":%llu,\"account_i\":%llu,\"account_c\":%llu,\"used_i\":%llu,\"used_c\":%llu,\"skipped_i\":%llu,\"skipped_c\":%llu,\"first_account_i\":%llu,\"first_pending\":%llu,\"tail_instructions\":%zu,\"mismatch_intervals\":%llu,\"mismatch_instructions\":%llu,\"zero_i_cycles\":%llu,\"trace_boundaries\":%llu,\"decode_bad\":%llu,\"noncontrol_gaps\":%llu,\"unique_ips\":%zu,\"first_time_ns\":%llu,\"last_time_ns\":%llu}",s->tid,(unsigned long long)s->samples,(unsigned long long)s->all_i,(unsigned long long)s->all_c,(unsigned long long)s->used_i,(unsigned long long)s->used_c,(unsigned long long)s->skipped_i,(unsigned long long)s->skipped_c,(unsigned long long)s->first_account_i,(unsigned long long)s->first_pending,s->pending.size(),(unsigned long long)s->mismatch,(unsigned long long)s->mismatch_i,(unsigned long long)s->zero_i_c,(unsigned long long)s->boundaries,(unsigned long long)s->decode_bad,(unsigned long long)s->discontinuous,s->cache.size(),(unsigned long long)s->first_time,(unsigned long long)s->last_time);
 fclose(f);fclose(s->fpblocks);fclose(s->extra);cs_close(&s->cs);delete s;return 0;
}


int main(int argc,char**argv){
 if(argc!=7)return 20;
 std::ifstream cf(argv[1]);U ip;std::string hex;
 while(cf>>ip>>hex){std::string bytes;for(size_t j=0;j+1<hex.size();j+=2)bytes.push_back((char)strtoul(hex.substr(j,2).c_str(),nullptr,16));binary_code.emplace(ip,bytes);}
 char*a[]={argv[3],argv[4]};
 State*s=new State;s->prefix=a[0];s->tp.fill(-1);s->lat.fill(-1);s->reset();
 if(cs_open(CS_ARCH_X86,CS_MODE_64,&s->cs)!=CS_ERR_OK){delete s;return -2;}cs_option(s->cs,CS_OPT_DETAIL,CS_OPT_ON);
 std::ifstream f(a[1]);int c;double x,y;while(f>>c>>x>>y){if(c<10){s->tp[c]=x;s->lat[c]=y;}else if(c==100){s->ml=x;s->mh=y;}else if(c==101){s->m8=x;s->bpen=y;}else if(c==102)s->l1i=x;}
 if(!s->fp.load(a[1]))return -10;
 s->extra=fopen((s->prefix+".extra.csv").c_str(),"wx");if(!s->extra)return -8;
 fprintf(s->extra,"n");for(int j=0;j<24;j++)fprintf(s->extra,",e%d",j);fprintf(s->extra,",raw_p50,raw_p90,load_depth_max_per_instruction");
 for(int w:{64,256,1024})fprintf(s->extra,",unit%d,dep%d,sensitivity%d",w,w,w);fputc('\n',s->extra);

 s->fpblocks=fopen((s->prefix+".fp.csv").c_str(),"wx");if(!s->fpblocks)return -11;FP::header(s->fpblocks);
 s->blocks=fopen((s->prefix+".blocks.csv").c_str(),"wx");if(!s->blocks){cs_close(&s->cs);delete s;return -3;}
 fprintf(s->blocks,"n,code_lines,code_pages,latency_coverage,throughput_coverage");for(int j=0;j<22;j++)fprintf(s->blocks,",s%d",j);for(int j=0;j<8;j++)fprintf(s->blocks,",z%d",j);for(int j=0;j<6;j++)fprintf(s->blocks,",j%d",j);fputc('\n',s->blocks);
 s->addrblocks=fopen((s->prefix+".address.csv").c_str(),"wx");if(!s->addrblocks)return -8;
 fprintf(s->addrblocks,"n");for(int i=0;i<16;i++)fprintf(s->addrblocks,",a%d",i);for(int i=0;i<4;i++)fprintf(s->addrblocks,",az%d",i);fputc('\n',s->addrblocks);

 U begin=strtoull(argv[5],nullptr,10),end=strtoull(argv[6],nullptr,10);std::ifstream is(argv[2],std::ios::binary);is.seekg(begin*8);
 for(U i=begin;i<end;i++){
  if(!is.read((char*)&ip,8))return 21;
  if(!s->cache.count(ip))s->cache.emplace(ip,s->semantic(ip,nullptr));
  s->add({ip,0,false});s->used_i++;
 }
 bool ok=s->decode_bad==0&&s->discontinuous==0;stop(s,nullptr);return ok?0:22;
}
