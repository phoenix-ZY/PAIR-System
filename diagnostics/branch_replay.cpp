#include "branch_audit_v3.cpp"
#include <fstream>
#include <iostream>
int main(int argc,char**argv){if(argc!=3)return 2;std::unordered_map<uint64_t,Desc>d;std::ifstream df(std::string(argv[1])+".desc.tsv");uint64_t pc,t;int size,type;while(df>>pc>>size>>type>>t)d[pc]={t,size,type};Model m;bool warm=atoi(argv[2]);uint64_t records=0;
 for(int pass=0;pass<(warm?2:1);pass++){
  m.cond=m.ind=m.ret=m.indir_miss=m.ras_miss=m.unknown=m.total=m.direct=0;for(auto&p:m.pred)p.n=p.miss=0;records=0;
  std::ifstream f(std::string(argv[1])+".branches.bin",std::ios::binary);uint64_t rec[4];while(f.read((char*)rec,sizeof(rec))){auto it=d.find(rec[0]);if(it==d.end()||it->second.type!=rec[2])return 3;m.use(rec[0],it->second,rec[1]);records++;}
 }
 std::cout<<"{\"warm_replay\":"<<warm<<",\"branches\":"<<records<<",\"unknown\":"<<m.unknown<<",\"indirect_misses\":"<<m.indir_miss<<",\"ras16_misses\":"<<m.ras_miss<<",\"conditional_misses\":[";for(int i=0;i<4;i++){if(i)std::cout<<",";std::cout<<m.pred[i].miss;}std::cout<<"]}\n";
}