#include <iostream>
#include <fstream>
#include <vector>
#include <unordered_map>
#include <cstdint>
#include <algorithm>
struct Desc{uint64_t target;int size,type;};
struct Cache{int sets,ways;uint64_t tick=0,miss=0,access=0;std::vector<uint64_t>tag,age;Cache(int s,int w):sets(s),ways(w),tag(s*w,~0ULL),age(s*w){} void use(uint64_t line,bool count){int base=(line%sets)*ways,best=base;tick++;if(count)access++;for(int j=base;j<base+ways;j++){if(tag[j]==line){age[j]=tick;return;}if(age[j]<age[best])best=j;}if(count)miss++;tag[best]=line;age[best]=tick;}};
struct Pred{int bits,hbits;uint64_t history=0,n=0,miss=0;std::vector<unsigned char>tab;Pred(int b,int h):bits(b),hbits(h),tab(1<<b,1){}void use(uint64_t pc,bool taken,bool count){uint64_t hist= hbits?history&((1ULL<<hbits)-1):0;uint64_t fold=hist^(hist>>bits);unsigned idx=((pc>>2)^fold)&(tab.size()-1);bool pred=tab[idx]>=2;if(count){n++;miss+=pred!=taken;}if(taken){if(tab[idx]<3)tab[idx]++;}else if(tab[idx])tab[idx]--;history=(history<<1)|taken;}};
int main(int argc,char**argv){if(argc!=6)return 2;std::ifstream df(argv[2]);std::unordered_map<uint64_t,Desc>d;uint64_t pc,target;int size,type;while(df>>pc>>size>>type>>target)d[pc]={target,size,type};std::ifstream f(argv[1],std::ios::binary);f.seekg(0,std::ios::end);size_t n=f.tellg()/8;f.seekg(0);std::vector<uint64_t>ips(n);f.read((char*)ips.data(),n*8);uint64_t start=std::stoull(argv[3]),end=std::stoull(argv[4]);bool warm=std::stoi(argv[5]);if(end>n||start>=end)return 3;
 Cache ic32(64,8),ic64(64,16),tlb(16,4);std::vector<Pred>pred;pred.emplace_back(14,0);pred.emplace_back(14,8);pred.emplace_back(14,16);pred.emplace_back(16,32);uint64_t cond=0,indirect=0,indir_miss=0,ret=0,ret_miss16=0,ret_miss32=0,unknown=0,last_unknown=0;std::vector<uint64_t>ras16,ras32;std::vector<uint64_t>btb_tag(4096,~0ULL),btb_target(4096);uint64_t begin=warm?0:start;
 for(uint64_t i=begin;i<end;i++){
  bool count=i>=start;pc=ips[i];auto at=d.find(pc);if(at==d.end())return 4;auto v=at->second;ic32.use(pc>>6,count);ic64.use(pc>>6,count);if((pc>>6)!=((pc+v.size-1)>>6)){ic32.use((pc+v.size-1)>>6,count);ic64.use((pc+v.size-1)>>6,count);}tlb.use(pc>>12,count);
  if(!v.type)continue;if(i+1>=ips.size()){last_unknown+=count;continue;}uint64_t next=ips[i+1];
  if(v.type==1){bool taken=next==v.target;bool valid=taken||next==pc+v.size;if(!valid){unknown+=count;continue;}cond+=count;for(auto &p:pred)p.use(pc,taken,count);}
  if(v.type==3||v.type==6){unsigned idx=(pc>>2)&4095;if(count){indirect++;indir_miss+=(btb_tag[idx]!=pc||btb_target[idx]!=next);}btb_tag[idx]=pc;btb_target[idx]=next;}
  if(v.type==4||v.type==6){if(ras16.size()==16)ras16.erase(ras16.begin());if(ras32.size()==32)ras32.erase(ras32.begin());ras16.push_back(pc+v.size);ras32.push_back(pc+v.size);}
  if(v.type==5){if(count){ret++;ret_miss16+=ras16.empty()||ras16.back()!=next;ret_miss32+=ras32.empty()||ras32.back()!=next;}if(!ras16.empty())ras16.pop_back();if(!ras32.empty())ras32.pop_back();}
 }
 std::cout<<"{\"instructions\":"<<end-start<<",\"warm_prefix\":"<<(warm?start:0)<<",\"cond\":"<<cond<<",\"unknown_cond\":"<<unknown<<",\"unknown_tail\":"<<last_unknown<<",\"indirect\":"<<indirect<<",\"last_target_misses\":"<<indir_miss<<",\"returns\":"<<ret<<",\"ras16_misses\":"<<ret_miss16<<",\"ras32_misses\":"<<ret_miss32<<",\"predictors\":[";
 for(size_t i=0;i<pred.size();i++){auto&p=pred[i];if(i)std::cout<<",";std::cout<<"{\"table_bits\":"<<p.bits<<",\"history_bits\":"<<p.hbits<<",\"misses\":"<<p.miss<<",\"branches\":"<<p.n<<"}";}std::cout<<"],\"icache32_misses\":"<<ic32.miss<<",\"icache64_misses\":"<<ic64.miss<<",\"icache_accesses\":"<<ic32.access<<",\"itlb64_misses\":"<<tlb.miss<<"}\n";
}
