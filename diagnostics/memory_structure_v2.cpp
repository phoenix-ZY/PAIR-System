#define main old_cache_main
#include "memory_models_v2.cpp"
#undef main
#include <deque>
struct Store{uint64_t idx,a,size;};
int main(int argc,char**argv){if(argc<4||argc>5)return 2;std::ofstream flags;if(argc==5)flags.open(argv[4],std::ios::binary);uint64_t start=std::stoull(argv[2]),end=std::stoull(argv[3]),reads=0,writes=0,cross=0,overlap[4]={0,0,0,0};std::unordered_set<uint64_t>lines,pages;std::deque<Store>stores;std::ifstream f(argv[1]);std::string s;while(std::getline(f,s)){uint64_t idx=number(s,"ginsn"),a=number(s,"addr",16),sz=number(s,"size");if(idx>=end)continue;while(!stores.empty()&&idx-stores.front().idx>256)stores.pop_front();bool read=s.find("\"read\"")!=std::string::npos;bool c=idx>=start;if(c){reads+=read;writes+=!read;cross+=(a>>6)!=((a+sz-1)>>6);for(uint64_t x=a>>6;x<=(a+sz-1)>>6;x++)lines.insert(x);for(uint64_t x=a>>12;x<=(a+sz-1)>>12;x++)pages.insert(x);}
 if(read&&c){uint64_t dist=~0ULL;for(auto it=stores.rbegin();it!=stores.rend();++it)if(it->idx<idx&&a<it->a+it->size&&it->a<a+sz){dist=idx-it->idx;break;}int windows[4]={32,64,128,256};uint64_t mask=0;for(int i=0;i<4;i++){bool hit=dist<=(uint64_t)windows[i];overlap[i]+=hit;mask|=(uint64_t)hit<<i;}if(flags.is_open()){uint64_t rec[4]={idx,number(s,"ip",16),sz,mask};flags.write((char*)rec,sizeof(rec));}}
 if(!read)stores.push_back({idx,a,sz});}
 std::cout<<"{\"reads\":"<<reads<<",\"writes\":"<<writes<<",\"unique_lines\":"<<lines.size()<<",\"unique_pages\":"<<pages.size()<<",\"cross_line_events\":"<<cross<<",\"load_overlaps_recent_store_32_64_128_256\":["<<overlap[0]<<","<<overlap[1]<<","<<overlap[2]<<","<<overlap[3]<<"]}\n";
}