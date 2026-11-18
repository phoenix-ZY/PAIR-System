#include <capstone/capstone.h>
#include <vector>
#include <deque>
#include <unordered_map>
#include <array>
#include <fstream>
#include <sstream>
#include <iostream>
#include <cstdint>
#include <cmath>
#include <algorithm>
#include "fp64_model.hpp"
using U=uint64_t;
struct Mem{U ip,a;int size;bool read;};
U num(const std::string&s,const std::string&k,int b=10){auto p=s.find("\""+k+"\":");if(p==std::string::npos)throw 1;p+=k.size()+3;while(s[p]==' '||s[p]=='"')p++;return std::stoull(s.substr(p),0,b);}
int regid(csh cs,unsigned id){const char*p=cs_reg_name(cs,id);if(!p)return -1;std::string r(p);static const std::vector<std::vector<std::string>> g={{"rax","eax","ax","al","ah"},{"rbx","ebx","bx","bl","bh"},{"rcx","ecx","cx","cl","ch"},{"rdx","edx","dx","dl","dh"},{"rsi","esi","si","sil"},{"rdi","edi","di","dil"},{"rbp","ebp","bp","bpl"},{"rsp","esp","sp","spl"}};for(int i=0;i<8;i++)for(auto&v:g[i])if(v==r)return i;for(int i=8;i<16;i++){auto v="r"+std::to_string(i);if(r==v||r==v+"d"||r==v+"w"||r==v+"b")return i;}if(r=="eflags"||r=="rflags")return 16;if(r=="rip"||r=="eip")return -1;for(auto pre:{"xmm","ymm","zmm"})if(r.rfind(pre,0)==0)return 32+std::stoi(r.substr(3));return 128+id;}
struct Desc{FP::Sem fp;std::vector<int>rd,wr;double lat;int uops;bool vec,stack;};
struct Store{U idx,a,ip;int size;bool vec;double ready;};
int classify(const Store&s,const Mem&m,bool vec,int owners){if(owners>1)return 13;if(s.vec!=vec)return 12;U a=s.a,b=m.a;int sw=s.size,lw=m.size;if(sw==8&&lw==8&&a==b){if((a>>12)!=((a+7)>>12))return vec?12:6;if((a>>6)!=((a+7)>>6))return vec?15:5;if(a%8==0)return vec?14:1;}
 if(!vec&&sw==8&&lw==4&&a==b&&a%8==0)return 2;if(!vec&&sw==4&&lw==8&&a==b&&a%8==0)return 3;if(sw==8&&lw==8&&b==a+4&&a%8==0&&(b>>6)==((b+7)>>6))return vec?16:4;if(!vec&&sw==4&&lw==4&&a==b&&a%4==0)return 7;if(vec&&sw==16&&lw==16&&a==b&&a%16==0)return 8;if(vec&&sw==16&&lw==8&&a==b&&a%16==0)return 9;if(vec&&sw==16&&lw==16&&b==a+8&&a%16==0)return 10;return 12;}
int main(int argc,char**argv){if(argc!=9)return 2;std::string base=argv[1];U start=std::stoull(argv[3]),end=std::stoull(argv[4]);int mode=atoi(argv[5]),win=atoi(argv[6]),rob=atoi(argv[7]);std::ifstream hf(argv[8]);std::array<double,20>h;h.fill(-1);int hi;double hv;while(hf>>hi>>hv)h[hi]=hv;
 std::ifstream fi(base+"/ips.bin",std::ios::binary);std::vector<U>ips(end);if(!fi.read((char*)ips.data(),end*8))return 3;
 csh cs;cs_open(CS_ARCH_X86,CS_MODE_64,&cs);cs_option(cs,CS_OPT_DETAIL,CS_OPT_ON);std::unordered_map<U,Desc>d;std::ifstream df(base+"/desc.tsv");U pc;std::string hex;double lat,tp;int uops;
 while(df>>pc>>hex>>lat>>uops>>tp){std::vector<uint8_t>bytes;for(size_t j=0;j<hex.size();j+=2)bytes.push_back(std::stoul(hex.substr(j,2),0,16));cs_insn*i=nullptr;if(cs_disasm(cs,bytes.data(),bytes.size(),pc,1,&i)!=1)return 4;Desc v;v.lat=lat;v.uops=uops;v.vec=false;v.stack=cs_insn_group(cs,i,CS_GRP_CALL)||cs_insn_group(cs,i,CS_GRP_RET)||i->id==X86_INS_PUSH||i->id==X86_INS_POP;cs_regs rr,ww;uint8_t nr,nw;cs_regs_access(cs,i,rr,&nr,ww,&nw);for(int k=0;k<nr;k++){int id=regid(cs,rr[k]);if(id>=0)v.rd.push_back(id);}for(int k=0;k<nw;k++){int id=regid(cs,ww[k]);if(id>=0)v.wr.push_back(id);}auto&x=i->detail->x86;bool load=false;for(int k=0;k<x.op_count;k++)if(x.operands[k].type==X86_OP_MEM&&i->id!=X86_INS_LEA)load|=x.operands[k].access&CS_AC_READ;load|=i->id==X86_INS_POP||cs_insn_group(cs,i,CS_GRP_RET);
 if(i->id==X86_INS_XOR&&x.op_count==2&&x.operands[0].type==X86_OP_REG&&x.operands[1].type==X86_OP_REG&&x.operands[0].reg==x.operands[1].reg)v.rd.clear();
 for(int id:v.rd)if(id>=32&&id<64)v.vec=true;for(int id:v.wr)if(id>=32&&id<64)v.vec=true;
 v.fp=FP::decode(cs,i,v.rd,v.wr,-1,load,false,false);d[pc]=v;cs_free(i,1);}
 std::vector<std::vector<Mem>>mem(end);std::ifstream mf(argv[2]);std::string line;U events=0,badpc=0,last=0;
 while(std::getline(mf,line)){U idx=num(line,"ginsn");if(idx>=end)continue;if(events&&idx<last)return 5;last=idx;Mem m{num(line,"ip",16),num(line,"addr",16),(int)num(line,"size"),line.find("\"read\"")!=std::string::npos};badpc+=m.ip!=ips[idx];mem[idx].push_back(m);events++;}if(badpc)return 6;
 std::array<double,4096>regs{};std::vector<double>ret(end);std::deque<Store>stores;std::array<U,20>classes{};U loads=0,matched=0,unknown=0;double dc=0,du=0,rc=0,ru=0,maxend=0;U totaluops=0;
 for(U idx=0;idx<end;idx++){auto it=d.find(ips[idx]);if(it==d.end())return 7;auto&v=it->second;double floor=idx>=(U)rob?ret[idx-rob]+1:0;if(dc<floor){dc=floor;du=0;}int cost=std::max(1,v.uops);if(du+cost>6){dc+=std::floor((du+cost-1)/6);du=0;}double dispatch=dc;du+=cost;if(du>=6){dc+=std::floor(du/6);du=std::fmod(du,6);}totaluops+=v.uops;
 double store_ready=dispatch;for(auto&g:v.fp.groups)for(int reg:g.rd)store_ready=std::max(store_ready,regs[reg]);
 while(!stores.empty()&&idx-stores.front().idx>(U)win)stores.pop_front();double memready=dispatch,serv=5;bool overlap=false,hasload=false,supported=false;
 for(auto&m:mem[idx])if(m.read){hasload=true;loads+=idx>=start;const Store*latest=nullptr;U mask=0;int owners=0;if(m.size>0&&m.size<=64){U full=m.size==64?~0ULL:((1ULL<<m.size)-1);for(auto s=stores.rbegin();s!=stores.rend();++s){U begin=std::max(m.a,s->a),stop=std::min(m.a+m.size,s->a+s->size);if(begin>=stop)continue;U bits=0;for(U a=begin;a<stop;a++)bits|=1ULL<<(a-m.a);if((bits&~mask)==0)continue;mask|=bits;owners++;if(!latest)latest=&*s;if(mode)memready=std::max(memready,s->ready);if(mask==full)break;}}
 int cl=latest?classify(*latest,m,v.vec,owners):0;if(idx>=start)classes[cl]++;if(latest){overlap=true;if(h[cl]>=0){supported=true;if(mode==2)serv=std::max(serv==5?0:serv,h[cl]);}else if(mode==2)unknown+=idx>=start;}}
 if(mode==3){for(auto&s:stores)memready=std::max(memready,s.ready);}
 if(idx>=start&&supported)matched++;
 double finish=dispatch;std::vector<double>ends;for(auto&g:v.fp.groups){double ready=dispatch;for(int reg:g.rd)ready=std::max(ready,regs[reg]);double l=g.zero?0:v.lat;if(g.load&&hasload&&mode){ready=std::max(ready,memready);if(mode==2&&overlap&&supported)l=std::max(0.0,v.lat-5)+serv;}double done=ready+l;ends.push_back(done);finish=std::max(finish,done);}
 for(size_t j=0;j<v.fp.groups.size();j++)for(int reg:v.fp.groups[j].wr)regs[reg]=(v.stack&&reg==7)?store_ready:ends[j];
 for(auto&m:mem[idx])if(!m.read)stores.push_back({idx,m.a,m.ip,m.size,v.vec,store_ready});
 double nr=std::ceil(finish);if(nr>rc){rc=nr;ru=0;}if(ru+cost>8){rc+=std::floor((ru+cost-1)/8);ru=0;}ru+=cost;ret[idx]=rc;maxend=std::max(maxend,finish);
 }
 std::cout<<"{\"mode\":"<<mode<<",\"window\":"<<win<<",\"rob\":"<<rob<<",\"instructions\":"<<end-start<<",\"cpi\":"<<(ret[end-1]-(start?ret[start-1]:0))/(end-start)<<",\"loads\":"<<loads<<",\"matched_load_instructions\":"<<matched<<",\"unknown_overlap_loads\":"<<unknown<<",\"bad_memory_pc\":"<<badpc<<",\"classes\":[";for(int i=0;i<20;i++){if(i)std::cout<<",";std::cout<<classes[i];}std::cout<<"]}\n";cs_close(&cs);
}