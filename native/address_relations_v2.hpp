// Conservative 64-bit modular affine identities, not concrete address replay.
#include <map>
#include <array>
#include <unordered_set>
#include <unordered_map>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
namespace AR {
using U=uint64_t;
struct Expr {
 U id[2]={0,0},coef[2]={0,0},off=0;bool ok=true;
 bool operator==(const Expr&b)const{return ok==b.ok&&off==b.off&&id[0]==b.id[0]&&id[1]==b.id[1]&&coef[0]==b.coef[0]&&coef[1]==b.coef[1];}
 bool samebase(const Expr&b)const{return ok&&b.ok&&id[0]==b.id[0]&&id[1]==b.id[1]&&coef[0]==b.coef[0]&&coef[1]==b.coef[1];}
};
struct Hash{size_t operator()(const Expr&e)const{U h=e.off;for(int j=0;j<2;j++){h^=e.id[j]+0x9e3779b97f4a7c15ULL+(h<<6)+(h>>2);h^=e.coef[j]+0x9e3779b97f4a7c15ULL+(h<<6)+(h>>2);}return h;}};
inline Expr add(Expr a,const Expr&b,U scale=1){
 if(!a.ok||!b.ok){a.ok=false;return a;}
 // At most four terms, merged without allocating in the dynamic hot path.
 U ids[4]={a.id[0],a.id[1],b.id[0],b.id[1]},cs[4]={a.coef[0],a.coef[1],b.coef[0]*scale,b.coef[1]*scale};
 for(int i=0;i<4;i++)if(ids[i])for(int j=i+1;j<4;j++)if(ids[i]==ids[j]){cs[i]+=cs[j];ids[j]=0;}
 a.off+=b.off*scale;a.id[0]=a.id[1]=a.coef[0]=a.coef[1]=0;int n=0;
 for(int i=0;i<4;i++)if(ids[i]&&cs[i]){if(n==2){a.ok=false;return a;}a.id[n]=ids[i];a.coef[n++]=cs[i];}
 if(a.id[1]&&a.id[0]>a.id[1]){std::swap(a.id[0],a.id[1]);std::swap(a.coef[0],a.coef[1]);}return a;
}
inline int reg(csh cs,unsigned r){
 const char*p=cs_reg_name(cs,r);if(!p)return -1;std::string s(p);
 static const std::string names[8][5]={{"rax","eax","ax","al","ah"},{"rbx","ebx","bx","bl","bh"},{"rcx","ecx","cx","cl","ch"},{"rdx","edx","dx","dl","dh"},{"rsi","esi","si","sil",""},{"rdi","edi","di","dil",""},{"rbp","ebp","bp","bpl",""},{"rsp","esp","sp","spl",""}};
 for(int i=0;i<8;i++)for(auto&n:names[i])if(s==n)return i;
 for(int i=8;i<16;i++){auto n="r"+std::to_string(i);if(s==n||s==n+"d"||s==n+"w"||s==n+"b")return i;}return -1;
}
struct Op{int type=0,r=-1,base=-1,index=-1,scale=1,width=0;U imm=0,disp=0;bool rip=false,bad=false,read=false,write=false;};
struct Sem{unsigned id=0;int size=0;std::array<Op,8>op;int count=0;std::array<bool,16>rd{},wr{};bool repeat=false,addr64=true;};
inline Sem decode(csh cs,const cs_insn*ins){
 Sem s;s.id=ins->id;s.size=ins->size;auto&x=ins->detail->x86;s.addr64=x.addr_size==8;s.count=std::min(8,int(x.op_count));
 // Only actual repeatable string operations are excluded; mandatory SIMD prefixes are not REP loops.
 std::string mn=ins->mnemonic;s.repeat=mn.rfind("rep",0)==0;
 cs_regs rd,wr;uint8_t nr=0,nw=0;cs_regs_access(cs,ins,rd,&nr,wr,&nw);for(int i=0;i<nr;i++){int r=reg(cs,rd[i]);if(r>=0)s.rd[r]=true;}for(int i=0;i<nw;i++){int r=reg(cs,wr[i]);if(r>=0)s.wr[r]=true;}
 for(int i=0;i<s.count;i++){auto&a=s.op[i];auto&o=x.operands[i];a.type=o.type;a.width=o.size;a.read=o.access&CS_AC_READ;a.write=o.access&CS_AC_WRITE;
  if(o.type==X86_OP_REG)a.r=reg(cs,o.reg);if(o.type==X86_OP_IMM)a.imm=o.imm;
  if(o.type==X86_OP_MEM){a.base=reg(cs,o.mem.base);a.index=reg(cs,o.mem.index);a.scale=o.mem.scale;a.disp=o.mem.disp;a.rip=o.mem.base==X86_REG_RIP;a.bad=!s.addr64||s.repeat||o.mem.segment==X86_REG_FS||o.mem.segment==X86_REG_GS||(o.mem.base!=X86_REG_INVALID&&!a.rip&&a.base<0)||(o.mem.index!=X86_REG_INVALID&&a.index<0);}
 }return s;
}
struct Previous{Expr e;U delta=0;bool has_delta=false;};
struct Model{
 std::array<Expr,16>regs;std::array<unsigned,16>depth{};U serial=0,n=0,total_gaps=0;std::array<double,16>v{};
 std::unordered_set<Expr,Hash>seen;std::unordered_map<U,Previous>previous;
 Model(){gap();total_gaps=0;}
 Expr fresh(){Expr e;e.id[0]=++serial;e.coef[0]=1;return e;}
 void gap(){for(auto&r:regs)r=fresh();depth.fill(0);seen.clear();previous.clear();total_gaps++;}
 Expr ea(U ip,const Op&o){Expr e;e.off=o.disp;if(o.bad){e.ok=false;return e;}if(o.rip){e.off+=ip;}else if(o.base>=0)e=add(e,regs[o.base]);if(o.index>=0)e=add(e,regs[o.index],o.scale);return e;}
 Expr val(const Op&o){if(o.type==X86_OP_IMM){Expr e;e.off=o.imm;return e;}if(o.type==X86_OP_REG&&o.r>=0&&o.width==8)return regs[o.r];Expr e;e.ok=false;return e;}
 void step(U ip,const Sem&s){
  n++;unsigned dep=0;for(int r=0;r<16;r++)if(s.rd[r])dep=std::max(dep,depth[r]);bool hasload=false;
  for(int j=0;j<s.count;j++){const auto&o=s.op[j];if(o.type!=X86_OP_MEM||s.id==X86_INS_LEA)continue;
   if(!o.read){if(o.write)v[15]++;continue;}hasload=true;v[0]++;v[8]+=o.width;
   unsigned ad=0;if(o.base>=0)ad=depth[o.base];if(o.index>=0)ad=std::max(ad,depth[o.index]);v[6]+=ad>0;v[7]+=ad;v[14]=std::max(v[14],double(ad));v[10]+=o.base==6||o.base==7;
   Expr e=ea(ip+s.size,o);if(!e.ok){v[9]++;continue;}v[13]+=!e.id[0]&&!e.id[1];v[1]+=!seen.insert(e).second;
   U key=ip*9+j;auto it=previous.find(key);Previous next{e,0,false};
   if(it!=previous.end()&&e.samebase(it->second.e)){v[2]++;U delta=e.off-it->second.e.off;next.delta=delta;next.has_delta=true;v[3]+=delta==0;v[4]+=delta&&std::min(delta,U(0)-delta)<=64;v[5]+=delta&&it->second.has_delta&&it->second.delta==delta;}previous[key]=next;
  }
  Expr candidate;candidate.ok=false;int dest=s.count&&s.op[0].type==X86_OP_REG?s.op[0].r:-1;bool assigned=false;int width=s.count?s.op[0].width:0;
  if(dest>=0){
   if(s.id==X86_INS_MOV&&s.count==2&&s.op[1].type!=X86_OP_MEM){candidate=val(s.op[1]);assigned=true;}
   else if(s.id==X86_INS_LEA&&s.count==2){candidate=ea(ip+s.size,s.op[1]);assigned=true;}
   else if((s.id==X86_INS_XOR||s.id==X86_INS_SUB)&&s.count==2&&s.op[1].type==X86_OP_REG&&s.op[1].r==dest&&s.op[0].width==s.op[1].width){candidate=Expr{};assigned=true;}
   else if((s.id==X86_INS_ADD||s.id==X86_INS_SUB)&&s.count==2&&width==8){candidate=add(regs[dest],val(s.op[1]),s.id==X86_INS_SUB?U(-1):1);assigned=true;}
   else if((s.id==X86_INS_INC||s.id==X86_INS_DEC)&&width==8){candidate=regs[dest];candidate.off+=s.id==X86_INS_INC?1:U(-1);assigned=true;}
   if(width==4&&candidate.ok&&!candidate.id[0]&&!candidate.id[1])candidate.off&=0xffffffffULL;
   else if(width!=8)candidate.ok=false;
  }
  Expr stack=regs[7];unsigned stackdepth=depth[7];bool stackstep=(s.id==X86_INS_CALL||s.id==X86_INS_RET||s.id==X86_INS_PUSH||s.id==X86_INS_POP);
  if(stackstep){U bytes=(s.id==X86_INS_PUSH||s.id==X86_INS_POP)&&s.count&&s.op[0].width==2?2:8;stack.off+=(s.id==X86_INS_CALL||s.id==X86_INS_PUSH)?U(0)-bytes:bytes;if(s.id==X86_INS_RET&&s.count&&s.op[0].type==X86_OP_IMM)stack.off+=s.op[0].imm;}
  for(int r=0;r<16;r++)if(s.wr[r]){regs[r]=fresh();depth[r]=std::min(64u,dep+(hasload?1u:0u));v[12]++;}
  if(dest>=0&&assigned&&candidate.ok){regs[dest]=candidate;v[11]++;if(s.wr[dest])v[12]--;if(!candidate.id[0]&&!candidate.id[1])depth[dest]=0;}
  if(stackstep&&!(s.id==X86_INS_POP&&dest==7)){regs[7]=stack;depth[7]=stackdepth;}
 }
 void flush(FILE*f,double ml,double mh,double m8){
  if(!n)return;double loads=v[0],den=std::max(1.,loads);fprintf(f,"%llu",(unsigned long long)n);
  // s0 load operands/ISA; s1..10 read-relative; s11..12 ISA-relative; s13 read-relative; s14 depth; s15 stores/ISA.
  for(int j=0;j<16;j++){double x=v[j];if(j==0||j==11||j==12||j==15)x/=n;else if(j!=14)x/=den;fprintf(f,",%.12g",x);}
  double z[]={v[14]*(mh-ml)/n,v[6]*ml/n,v[5]*m8/n,v[1]*ml/n};for(double x:z)fprintf(f,",%.12g",x);fputc('\n',f);
  n=0;v.fill(0);seen.clear();depth.fill(0); // same-PC history and register identities persist within a continuous trace.
 }
};
}
