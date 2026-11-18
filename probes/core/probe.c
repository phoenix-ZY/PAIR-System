#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include "gadgets.h"
static int fd[5];static volatile uint64_t sink;
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC_RAW,&t);return t.tv_sec+t.tv_nsec*1e-9;}
static void fail(const char*s){perror(s);exit(2);}
static void pmu_open(void){
    uint64_t cfg[5]={PERF_COUNT_HW_CPU_CYCLES,PERF_COUNT_HW_INSTRUCTIONS,PERF_COUNT_HW_BRANCH_INSTRUCTIONS,PERF_COUNT_HW_BRANCH_MISSES,PERF_COUNT_HW_REF_CPU_CYCLES};
    for(int i=0;i<5;i++){struct perf_event_attr a;memset(&a,0,sizeof(a));a.type=PERF_TYPE_HARDWARE;a.size=sizeof(a);a.config=cfg[i];a.disabled=(i==0);a.pinned=(i==0);a.exclude_kernel=1;a.exclude_hv=1;a.read_format=PERF_FORMAT_GROUP|PERF_FORMAT_TOTAL_TIME_ENABLED|PERF_FORMAT_TOTAL_TIME_RUNNING;
        fd[i]=syscall(__NR_perf_event_open,&a,0,-1,i?fd[0]:-1,0);if(fd[i]<0)fail("perf_event_open");}
}
static uint64_t rng_state=42;
static uint64_t rng(void){uint64_t x=rng_state;x^=x<<13;x^=x>>7;x^=x<<17;return rng_state=x;}
static unsigned char *alloc_bytes(size_t n){void*p;if(posix_memalign(&p,4096,n))fail("alloc");if(madvise(p,n,MADV_NOHUGEPAGE))fail("madvise");memset(p,0,n);return p;}
__attribute__((noinline)) static uint64_t branch_run(uint64_t n,unsigned char*data,uint64_t mask){
    uint64_t s=0,idx=0;
    asm volatile("1: movzbl (%[p],%[i]),%%edx\n test %%edx,%%edx\n jz 2f\n add $3,%[s]\n2: inc %[i]\n and %[m],%[i]\n dec %[n]\n jnz 1b"
        :[s]"+&r"(s),[i]"+&r"(idx),[n]"+&r"(n):[p]"r"(data),[m]"r"(mask):"rdx","cc","memory");return s;
}
__attribute__((noinline)) static uint64_t stream_run(uint64_t repeats,uint64_t*p,size_t n){
    uint64_t a=0,b=0,c=0,d=0,e=0,f=0,g=0,h=0;
    for(uint64_t r=0;r<repeats;r++)for(size_t i=0;i<n;i+=8){a+=p[i];b+=p[i+1];c+=p[i+2];d+=p[i+3];e+=p[i+4];f+=p[i+5];g+=p[i+6];h+=p[i+7];}
    return a+b+c+d+e+f+g+h;
}
int main(int argc,char**argv){
    if(argc<3){fprintf(stderr,"probe NAME ITERATIONS [BYTES/PATTERN] [CPU]\n");return 2;}
    const char*name=argv[1];uint64_t iters=strtoull(argv[2],0,10);if(!iters)return 2;
    size_t bytes=argc>3?strtoull(argv[3],0,10):0;int cpu=argc>4?atoi(argv[4]):40;cpu_set_t set;CPU_ZERO(&set);CPU_SET(cpu,&set);if(sched_setaffinity(0,sizeof(set),&set))fail("affinity");
    struct gadget*gd=NULL;for(unsigned i=0;i<sizeof(gadgets)/sizeof(gadgets[0]);i++)if(!strcmp(name,gadgets[i].name))gd=&gadgets[i];
    int branch=!strncmp(name,"branch_",7),stream=!strcmp(name,"stream");if(!gd&&!branch&&!stream)return 3;
    unsigned char*data=NULL;void*heads[8]={0};uint64_t operations=gd?iters*gd->ops:branch?iters:iters*(bytes/8);const char*family=gd?gd->family:branch?"branch_pattern":"scalar_stream_read";
    if(gd&&(!strncmp(name,"hot_",4)||!strncmp(name,"forward",7))){data=alloc_bytes(4096);heads[0]=data;}
    else if(gd&&!strncmp(name,"mem_",4)){
        if(bytes<4096||bytes%64)return 4;
        data=alloc_bytes(bytes);size_t n=bytes/64;uint32_t*order=malloc(n*sizeof(*order));if(!order)fail("order");for(size_t j=0;j<n;j++)order[j]=j;
        for(size_t j=n-1;j>0;j--){size_t k=rng()%(j+1);uint32_t t=order[j];order[j]=order[k];order[k]=t;}
        for(size_t j=0;j<n;j++)*(void**)(data+64*order[j])=data+64*order[(j+1)%n];
        for(unsigned k=0;k<gd->chains;k++)heads[k]=data+64*order[k*n/gd->chains];
        free(order);sink=gd->fn((n+127)/128,heads);
    }else if(branch){
        if(!bytes||(bytes&(bytes-1)))return 4;
        data=alloc_bytes(bytes);
        for(size_t j=0;j<bytes;j++)data[j]=!strcmp(name,"branch_random")?(rng()&1):!strcmp(name,"branch_alternate")?(j&1):0;
        sink=branch_run(bytes*2,data,bytes-1);
    }else if(stream){
        if(bytes<4096||bytes%64)return 4;
        data=alloc_bytes(bytes);for(size_t j=0;j<bytes/8;j++)((uint64_t*)data)[j]=j;sink=stream_run(2,(uint64_t*)data,bytes/8);
    }
    double until=now()+.15;while(now()<until)sink=add_1(10000,NULL);
    if(gd&&strncmp(name,"mem_",4))sink=gd->fn(1000000/gd->ops+1,heads);
    pmu_open();struct rusage r0,r1;getrusage(RUSAGE_SELF,&r0);
    if(ioctl(fd[0],PERF_EVENT_IOC_RESET,PERF_IOC_FLAG_GROUP))fail("reset");
    double t0=now();if(ioctl(fd[0],PERF_EVENT_IOC_ENABLE,PERF_IOC_FLAG_GROUP))fail("enable");
    uint64_t value=gd?gd->fn(iters,heads):branch?branch_run(iters,data,bytes-1):stream_run(iters,(uint64_t*)data,bytes/8);
    if(ioctl(fd[0],PERF_EVENT_IOC_DISABLE,PERF_IOC_FLAG_GROUP))fail("disable");
    double sec=now()-t0;sink=value;getrusage(RUSAGE_SELF,&r1);
    struct{uint64_t nr,enabled,running,val[5];}result;
    if(read(fd[0],&result,sizeof(result))!=sizeof(result)||result.nr!=5||!result.running)fail("read counters");
    if(data&&gd&&!strncmp(name,"mem_",4) && (value<(uintptr_t)data || value>=(uintptr_t)data+bytes || (value-(uintptr_t)data)%64)) {fprintf(stderr,"pointer checksum outside buffer\n");return 5;}
    printf("{\"name\":\"%s\",\"family\":\"%s\",\"cpu\":%d,\"chains\":%u,\"iterations\":%llu,\"operations\":%llu,\"bytes\":%zu,\"seconds\":%.9f,\"cycles\":%llu,\"instructions\":%llu,\"branches\":%llu,\"branch_misses\":%llu,\"ref_cycles\":%llu,\"time_enabled_ns\":%llu,\"time_running_ns\":%llu,\"cycles_per_operation\":%.9f,\"ns_per_operation\":%.9f,\"ipc\":%.9f,\"checksum\":%llu,\"minor_faults_roi\":%ld,\"major_faults_roi\":%ld,\"voluntary_switches_roi\":%ld,\"involuntary_switches_roi\":%ld}\n",name,family,cpu,gd?gd->chains:0,(unsigned long long)iters,(unsigned long long)operations,bytes,sec,(unsigned long long)result.val[0],(unsigned long long)result.val[1],(unsigned long long)result.val[2],(unsigned long long)result.val[3],(unsigned long long)result.val[4],(unsigned long long)result.enabled,(unsigned long long)result.running,(double)result.val[0]/operations,sec*1e9/operations,(double)result.val[1]/result.val[0],(unsigned long long)value,r1.ru_minflt-r0.ru_minflt,r1.ru_majflt-r0.ru_majflt,r1.ru_nvcsw-r0.ru_nvcsw,r1.ru_nivcsw-r0.ru_nivcsw);
    return 0;
}
