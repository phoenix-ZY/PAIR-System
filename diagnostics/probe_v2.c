#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include "probe_table.h"
static unsigned char buf[65536] __attribute__((aligned(4096)));
static void fail(const char*s){perror(s);exit(2);}
int main(int argc,char**argv){
 if(argc!=4)return 2;int cpu=atoi(argv[3]);uint64_t n=strtoull(argv[2],0,10);cpu_set_t set;CPU_ZERO(&set);CPU_SET(cpu,&set);if(sched_setaffinity(0,sizeof(set),&set))fail("affinity");
 uint64_t(*fn)(uint64_t,void*)=NULL;for(int j=0;j<NPROBES;j++)if(!strcmp(argv[1],names[j]))fn=fns[j];if(!fn)return 3;memset(buf,0,sizeof(buf));for(int j=0;j<5;j++)fn(1000,buf);
 int fd[6];uint64_t cfg[6]={PERF_COUNT_HW_CPU_CYCLES,PERF_COUNT_HW_INSTRUCTIONS,PERF_COUNT_HW_REF_CPU_CYCLES,0x8203,0x0403,0x8803};
 for(int i=0;i<6;i++){struct perf_event_attr a={0};a.size=sizeof(a);a.type=i<3?PERF_TYPE_HARDWARE:PERF_TYPE_RAW;a.config=cfg[i];a.disabled=!i;a.pinned=!i;a.exclude_kernel=1;a.exclude_hv=1;a.read_format=PERF_FORMAT_GROUP|PERF_FORMAT_TOTAL_TIME_ENABLED|PERF_FORMAT_TOTAL_TIME_RUNNING;fd[i]=syscall(SYS_perf_event_open,&a,0,-1,i?fd[0]:-1,0);if(fd[i]<0)fail("perf");}
 struct rusage a,b;getrusage(RUSAGE_SELF,&a);if(ioctl(fd[0],PERF_EVENT_IOC_RESET,PERF_IOC_FLAG_GROUP))fail("reset");if(ioctl(fd[0],PERF_EVENT_IOC_ENABLE,PERF_IOC_FLAG_GROUP))fail("enable");uint64_t checksum=fn(n,buf);if(ioctl(fd[0],PERF_EVENT_IOC_DISABLE,PERF_IOC_FLAG_GROUP))fail("disable");getrusage(RUSAGE_SELF,&b);
 struct{uint64_t nr,en,run,v[6];}x;if(read(fd[0],&x,sizeof(x))!=sizeof(x)||x.nr!=6||!x.run)fail("read");
 printf("{\"name\":\"%s\",\"actual_cpu\":%d,\"iterations\":%llu,\"cycles\":%llu,\"instructions\":%llu,\"ref_cycles\":%llu,\"store_forward_blocks\":%llu,\"address_alias_blocks\":%llu,\"split_blocks\":%llu,\"enabled\":%llu,\"running\":%llu,\"checksum\":%llu,\"switches\":%ld,\"faults\":%ld,\"cpi\":%.9f}\n",argv[1],sched_getcpu(),(unsigned long long)n,(unsigned long long)x.v[0],(unsigned long long)x.v[1],(unsigned long long)x.v[2],(unsigned long long)x.v[3],(unsigned long long)x.v[4],(unsigned long long)x.v[5],(unsigned long long)x.en,(unsigned long long)x.run,(unsigned long long)checksum,b.ru_nvcsw+b.ru_nivcsw-a.ru_nvcsw-a.ru_nivcsw,b.ru_minflt+b.ru_majflt-a.ru_minflt-a.ru_majflt,(double)x.v[0]/x.v[1]);return 0;
}
