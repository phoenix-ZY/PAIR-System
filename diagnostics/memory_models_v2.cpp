#include <fstream>
#include <iostream>
#include <vector>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <cstdint>
#include <algorithm>
struct Cache{uint64_t tick=0,miss=0,n=0;int sets,ways;std::vector<uint64_t>tag,age;Cache(int s,int w):sets(s),ways(w),tag(s*w,~0ULL),age(s*w){}bool use(uint64_t a,bool c){if(c)n++;tick++;int b=(a%sets)*ways,v=b;for(int j=b;j<b+ways;j++){if(tag[j]==a){age[j]=tick;return true;}if(age[j]<age[v])v=j;}if(c)miss++;tag[v]=a;age[v]=tick;return false;}};
uint64_t number(const std::string&s,const std::string&key,int base=10){auto p=s.find("\""+key+"\":");if(p==std::string::npos)throw 1;p+=key.size()+3;while(s[p]==' '||s[p]=='"')p++;return std::stoull(s.substr(p),0,base);}
struct Model{Cache l1{64,12},l2{2048,16},l3{106496,15},dtlb{16,4},stlb{128,16};uint64_t dram=0;void use(uint64_t a,bool c){if(!l1.use(a>>6,c))if(!l2.use(a>>6,c))if(!l3.use(a>>6,c))dram+=c;if(!dtlb.use(a>>12,c))stlb.use(a>>12,c);}void print(){std::cout<<"{\"line_accesses\":"<<l1.n<<",\"l1_misses\":"<<l1.miss<<",\"l2_misses\":"<<l2.miss<<",\"l3_misses\":"<<l3.miss<<",\"dtlb_misses\":"<<dtlb.miss<<",\"stlb_misses\":"<<stlb.miss<<"}";}};
int main(int argc,char**argv){if(argc!=5)return 2;std::ifstream f(argv[1]);uint64_t start=std::stoull(argv[2]),end=std::stoull(argv[3]);std::ofstream sample(argv[4]);Model warm,cold,cycle;uint64_t events=0,roi=0,reads=0,writes=0,first=~0ULL,last=0,prev=0,backwards=0;std::unordered_map<uint64_t,uint64_t>pc_reads;std::string s;
 {std::ifstream ff(argv[1]);std::string z;while(std::getline(ff,z)){if(z.empty())continue;auto idx=number(z,"ginsn"),a=number(z,"addr",16),size=number(z,"size");if(idx>=end)continue;for(uint64_t l=a>>6;l<=(a+std::max<uint64_t>(size,1)-1)>>6;l++)cycle.use(l<<6,false);}}
 while(std::getline(f,s)){if(s.empty())continue;uint64_t idx=number(s,"ginsn"),a=number(s,"addr",16),ip=number(s,"ip",16),size=number(s,"size");if(events&&idx<prev)backwards++;prev=idx;events++;first=std::min(first,idx);last=idx;if(idx>=end)continue;bool c=idx>=start;bool read=s.find("\"read\"")!=std::string::npos;if(c){roi++;if(read){reads++;auto rank=pc_reads[ip]++;if(rank%10007==0)sample<<idx<<" "<<ip<<" "<<a<<" "<<rank<<"\n";}else writes++;}
  for(uint64_t line=a>>6;line<=(a+std::max<uint64_t>(size,1)-1)>>6;line++){warm.use(line<<6,c);cycle.use(line<<6,c);if(c)cold.use(line<<6,true);}
 }
 std::cout<<"{\"events\":"<<events<<",\"roi_events\":"<<roi<<",\"roi_reads\":"<<reads<<",\"roi_writes\":"<<writes<<",\"first_ginsn\":"<<first<<",\"last_ginsn\":"<<last<<",\"backwards\":"<<backwards<<",\"warm\":";warm.print();std::cout<<",\"cold\":";cold.print();std::cout<<",\"cyclic_warm\":";cycle.print();std::cout<<"}\n";
}
