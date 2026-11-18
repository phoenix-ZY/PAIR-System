#pragma once
#include <capstone/capstone.h>
#include <array>
#include <vector>
#include <string>
#include <fstream>
#include <algorithm>
#include <cstdio>
#include <cassert>
namespace FP {
constexpr int NS=25,NZ=9,NQ=5;
struct Group {std::vector<int> rd,wr;int destination=-1;bool load=false,zero=false;};
struct Sem {std::vector<Group> groups;int form=-1,feature=-1;bool memory_form=false,vector=false,special=false,cond=false;};
inline int xmm(csh cs,unsigned id){const char*r=cs_reg_name(cs,id);if(!r||std::string(r).rfind("xmm",0)!=0)return -1;return std::stoi(r+3);}
inline int lane(int r,int i=0){return 512+8*r+i;}
inline std::vector<int> scalar(const std::vector<int>&r){std::vector<int>v;for(int i:r)if(i<32||i>=64)v.push_back(i);return v;}
inline std::vector<int> expanded(const std::vector<int>&r){std::vector<int>v;for(int i:r)if(i>=32&&i<64){for(int k=0;k<8;k++)v.push_back(lane(i-32,k));}else v.push_back(i);return v;}
inline Sem decode(csh cs,const cs_insn*ins,const std::vector<int>&rd,const std::vector<int>&wr,int /*cls*/,bool load,bool /*store*/,bool cond){
 Sem s;s.cond=cond;auto &x=ins->detail->x86;std::string mn=ins->mnemonic;
 for(int r:rd)if(r>=32&&r<64)s.vector=true;for(int r:wr)if(r>=32&&r<64)s.vector=true;
 auto gpr=scalar(rd);auto opreg=[&](int i){return i<x.op_count&&x.operands[i].type==X86_OP_REG?xmm(cs,x.operands[i].reg):-1;};
 int d=opreg(0),r=opreg(1);std::array<std::string,6> names={"addsd","subsd","mulsd","divsd","addpd","mulpd"};int f=-1;for(int i=0;i<6;i++)if(mn==names[i])f=i;
 if(f>=0&&x.op_count==2&&d>=0&&(r>=0||x.operands[1].type==X86_OP_MEM)){
  s.special=s.vector=true;s.memory_form=r<0;s.form=r>=0?f:-1;s.feature=r>=0?f:6+f;
  for(int k=0;k<(f>=4?2:1);k++){Group g;g.rd=gpr;g.rd.push_back(lane(d,k));if(r>=0)g.rd.push_back(lane(r,k));g.wr={lane(d,k)};g.destination=lane(d,k);g.load=r<0;s.groups.push_back(g);}return s;
 }
 bool copy128=mn=="movapd"||mn=="movupd"||mn=="movdqa"||mn=="movdqu";
 if((mn=="movsd"||copy128)&&x.op_count==2){
  int count=copy128?2:1;int base=copy128?15:12;
  if(d>=0&&r>=0){s.special=s.vector=true;s.feature=base;for(int k=0;k<count;k++){Group g;g.rd={lane(r,k)};g.wr={lane(d,k)};s.groups.push_back(g);}return s;}
  if(d>=0&&x.operands[1].type==X86_OP_MEM){s.special=s.vector=true;s.feature=base+1;for(int k=0;k<count;k++){Group g;g.rd=gpr;g.wr={lane(d,k)};g.load=true;s.groups.push_back(g);}if(!copy128){Group z;z.zero=true;z.wr={lane(d,1)};s.groups.push_back(z);}return s;}
  if(x.operands[0].type==X86_OP_MEM&&r>=0){s.special=s.vector=true;s.feature=base+2;Group g;g.rd=gpr;for(int k=0;k<count;k++)g.rd.push_back(lane(r,k));s.groups.push_back(g);return s;}
 }
 if(mn=="cvtsi2sd"&&d>=0){s.special=s.vector=true;s.feature=18;Group g;g.rd=gpr;g.wr={lane(d)};g.load=load;s.groups.push_back(g);return s;}
 if((mn=="cvtsd2si"||mn=="cvttsd2si")&&x.op_count==2){s.special=s.vector=true;s.feature=19;Group g;g.rd=gpr;if(r>=0)g.rd.push_back(lane(r));g.wr=scalar(wr);g.load=load;s.groups.push_back(g);return s;}
 if((mn=="ucomisd"||mn=="comisd")&&d>=0){s.special=s.vector=true;s.feature=20;Group g;g.rd=gpr;g.rd.push_back(lane(d));if(r>=0)g.rd.push_back(lane(r));g.wr=scalar(wr);g.load=load;s.groups.push_back(g);return s;}
 if((mn=="pxor"||mn=="xorpd"||mn=="xorps")&&d>=0&&d==r){s.special=s.vector=true;s.feature=21;Group g;g.zero=true;g.wr={lane(d),lane(d,1)};s.groups.push_back(g);return s;}
 Group g;g.rd=expanded(rd);g.wr=expanded(wr);g.load=load;s.groups.push_back(g);if(s.vector)s.feature=22;return s;
}
struct Score {double p,r,lo,hi,u;};
struct Model {
 std::array<double,6> tp{},lat{};std::array<Score,1024> regs;std::array<bool,1024> present;
 std::array<double,NS> s;double maxp,maxr,maxlo,maxhi,maxu,branchp,oldknown,newknown,oldtp,vector_n,special_n,external,reads;
 void reset(){regs.fill({0,0,0,0,0});present.fill(false);s.fill(0);maxp=maxr=maxlo=maxhi=maxu=branchp=oldknown=newknown=oldtp=vector_n=special_n=external=reads=0;}
 Model(){reset();}
 bool load(const char*path){std::ifstream f(path);int c;double x,y;int n=0;while(f>>c>>x>>y)if(c>=200&&c<206){tp[c-200]=x;lat[c-200]=y;n++;}return n==6&&std::all_of(lat.begin(),lat.end(),[](double x){return x>0;});}
 void step(const Sem&a,double base,double ml,double mh){
  if(a.feature>=0)s[a.feature]++;if(a.memory_form)s[23]++;if(a.feature==12||a.feature==15)s[24]++;
  oldknown+=base>=0;newknown+=a.form>=0;vector_n+=a.vector;special_n+=a.special;
  std::array<Score,8> outputs;assert(a.groups.size()<=outputs.size());size_t gi=0;
  for(auto&g:a.groups){
   Score o{0,0,0,0,0};double l=a.form>=0?lat[a.form]:(!a.special&&base>=0?base:0);
   if(!g.zero){
    for(int reg:g.rd){assert(reg>=0&&reg<1024);const auto&v=regs[reg];reads++;external+=!present[reg];
     double edge=a.form>=0?(reg==g.destination?l:0):l;
     o.p=std::max(o.p,v.p+edge);o.r=std::max(o.r,v.r+l);o.lo=std::max(o.lo,v.lo+edge);o.hi=std::max(o.hi,v.hi+edge);o.u=std::max(o.u,v.u);
    }
    if(g.rd.empty()){o.p=o.r=o.lo=o.hi=l;}
    if(g.load){o.lo+=ml;o.hi+=mh;}
   }
   o.u+=1;outputs[gi++]=o;
   maxp=std::max(maxp,o.p);maxr=std::max(maxr,o.r);maxlo=std::max(maxlo,o.lo);maxhi=std::max(maxhi,o.hi);maxu=std::max(maxu,o.u);
   if(a.cond)branchp+=o.p;
  }
  gi=0;for(auto&g:a.groups){auto o=outputs[gi++];for(int reg:g.wr){assert(reg>=0&&reg<1024);regs[reg]=o;present[reg]=true;}}
 }
 void flush(FILE*f,int n,const std::array<double,10>&forms,const std::array<double,10>&base_tp){
  std::array<double,10> service{};double fpservice=0;for(int i=0;i<10;i++)if(base_tp[i]>=0)service[i]=forms[i]*base_tp[i]/n;
  for(int i=0;i<6;i++){double v=s[i]*tp[i]/n;fpservice+=v;service[(i==0||i==1||i==4)?6:((i==2||i==5)?7:8)]+=v;}
  double emax=0,esum=0;for(double v:service){emax=std::max(emax,v);esum+=v;}
  fprintf(f,"%d",n);for(double v:s)fprintf(f,",%.12g",v/n);
  for(double v:{emax,esum,fpservice,maxp/n,maxr/n,(maxr-maxp)/n,(maxhi-maxlo)/n,maxu/n,branchp/n})fprintf(f,",%.12g",v);
  for(double v:{(oldknown+newknown)/n,newknown/n,s[23]/n,reads?external/reads:0,vector_n?special_n/vector_n:0})fprintf(f,",%.12g",v);
  fputc('\n',f);
 }
};
inline void header(FILE*f){fprintf(f,"n");for(int i=0;i<NS;i++)fprintf(f,",s%d",i);for(int i=0;i<NZ;i++)fprintf(f,",z%d",i);for(int i=0;i<NQ;i++)fprintf(f,",q%d",i);fputc('\n',f);}
}
