// xcrun clang++ -std=c++17 -O2 -Wall -Wextra mac_meter.cpp -o mac_meter
// mac_meter PID [INTERVAL_MS [MODEL_SHARD ...]]; 0 means self / once.
// Read-only sidecar. No task_for_pid, privilege, memory pressure or cache flush.
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <mach/vm_statistics.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <libproc.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#include <cstdint>
#include <climits>
#include <cstdlib>
#include <cstdio>
#include <ctime>
#include <set>
#include <utility>
#include <vector>
using U = uint64_t;
static U ns() {
    timespec t{};
    if(clock_gettime(CLOCK_MONOTONIC,&t)) { perror("clock_gettime"); exit(2); }
    return U(t.tv_sec)*1000000000ULL+U(t.tv_nsec);
}
static long number(const char* s,long limit) {
    char* e=nullptr; errno=0;
    long v=strtol(s,&e,10);
    if(errno || s==e || *e || v<0 || v>limit) {
        fputs("Invalid integer argument\n",stderr); exit(2);
    }
    return v;
}
template<typename T>
static bool read_ctl(const char *name,T &out) {
    size_t len=sizeof(out);
    return !sysctlbyname(name,&out,&len,nullptr,0) && len==sizeof(out);
}
static void field(const char *k,U v,bool valid=true) {
    printf(",\"%s\":",k);
    if(valid) printf("%llu",(unsigned long long)v);
    else fputs("null",stdout);
}
struct File {
    int fd; struct stat initial;
    void *base;
};
struct Cache {
    std::vector<File> files;
    U bytes=0;
    void add(const char *name) {
        int fd=open(name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        struct stat st{};
        if(fd<0 || fstat(fd,&st)) {perror("open/fstat model"); exit(2);}
        if(!S_ISREG(st.st_mode) || st.st_size<=0 || st.st_uid!=geteuid()) {
            fputs("Expected an owned, regular, nonempty model shard\n",stderr);exit(2);
        }
        for(const auto &f:files)
            if(f.initial.st_dev==st.st_dev && f.initial.st_ino==st.st_ino) {
                fputs("Duplicate shard\n",stderr);exit(2);
            }
        void *p=mmap(nullptr,size_t(st.st_size),PROT_READ,MAP_SHARED,fd,0);
        if(p==MAP_FAILED) {perror("mmap model"); exit(2);}
        files.push_back({fd,st,p});bytes+=U(st.st_size);
    }
    ~Cache() {
        for(auto &f:files) {munmap(f.base,size_t(f.initial.st_size)); close(f.fd);}
    }
    // No load from the mapping. Use current page size, bound each query and
    // count the last resident page in full. A scan is not an atomic sample.
    bool probe(U ps,U &resident) {
        resident=0;
        std::vector<char> bits(4096);
        for(const auto &f:files) {
            struct stat now{};
            const auto &st=f.initial;
            if(fstat(f.fd,&now) || now.st_size!=st.st_size ||
               now.st_mtimespec.tv_sec!=st.st_mtimespec.tv_sec ||
               now.st_mtimespec.tv_nsec!=st.st_mtimespec.tv_nsec) {
                fputs("Model changed during observation\n",stderr);exit(3);
            }
            for(U off=0;off<U(st.st_size);) {
                U n=U(st.st_size)-off;
                if(n>ps*bits.size()) n=ps*bits.size();
                if(mincore(static_cast<char*>(f.base)+off,n,bits.data())) {
                    perror("mincore"); return false;
                }
                for(U i=0;i<(n+ps-1)/ps;i++) if(bits[i]&1)resident+=ps;
                off+=n;
            }
        }
        return true;
    }
};
int main(int argc,char **argv) {
    if(argc<2) {
        fputs("Usage: mac_meter PID [INTERVAL_MS [MODEL_SHARD ...]]\n",stderr);
        return 2;
    }
    pid_t pid=pid_t(number(argv[1],INT_MAX));
    if(pid==0)pid=getpid();
    long interval=argc>2?number(argv[2],3600000):0;
    if(interval>0 && interval<10) {
        fputs("Use an interval of at least 10 ms\n",stderr);return 2;
    }
    mach_port_t host=mach_host_self();
    vm_size_t psize=0;
    if(host_page_size(host,&psize)!=KERN_SUCCESS || !psize || psize!=vm_size_t(getpagesize())) {
        fputs("Use a native executable with matching host and user page sizes\n",stderr);return 2;
    }
    U ps=psize,ram=0,start_id=0,next_probe=0;
    bool has_ram=read_ctl("hw.memsize",ram),started=false;
    Cache cache;
    for(int i=3;i<argc;i++)cache.add(argv[i]);
    for(;;) {
        U t=ns();
        struct rusage_info_v4 ru{};
        if(proc_pid_rusage(pid,RUSAGE_INFO_V4,reinterpret_cast<rusage_info_t*>(&ru))!=0) {
            if(started && errno==ESRCH) break;
            perror("proc_pid_rusage");return 3;
        }
        if(started && start_id!=ru.ri_proc_start_abstime)break;
        started=true;start_id=ru.ri_proc_start_abstime;
        vm_statistics64_data_t vm{};
        mach_msg_type_number_t ct=HOST_VM_INFO64_COUNT;
        bool ok=host_statistics64(host,HOST_VM_INFO64,reinterpret_cast<host_info64_t>(&vm),&ct)==KERN_SUCCESS;
        struct xsw_usage sw{};
        bool has_swap=read_ctl("vm.swapusage",sw);
        int pressure=0;
        bool has_pressure=read_ctl("kern.memorystatus_vm_pressure_level",pressure);
        bool scheduled=!cache.files.empty() && t>=next_probe;
        U cached=0,begin=ns();
        bool sampled=scheduled && cache.probe(ps,cached);
        U finish=ns();
        if(scheduled) next_probe=finish+5000000000ULL;
        printf("{\"pid\":%d",int(pid));
        field("t_ns",t);field("start_id",start_id);
        field("page_size",ps);field("ram",ram,has_ram);
        field("rss",ru.ri_resident_size);
        field("phys_footprint",ru.ri_phys_footprint);
        field("peak_phys_footprint",ru.ri_lifetime_max_phys_footprint);
        field("read_bytes",ru.ri_diskio_bytesread);field("write_bytes",ru.ri_diskio_byteswritten);
        field("proc_pageins",ru.ri_pageins);
        field("free",ps*vm.free_count,ok);field("speculative",ps*vm.speculative_count,ok);
        field("active",ps*vm.active_count,ok);field("inactive",ps*vm.inactive_count,ok);
        field("wired",ps*vm.wire_count,ok);field("purgeable",ps*vm.purgeable_count,ok);
        field("external",ps*vm.external_page_count,ok);field("internal",ps*vm.internal_page_count,ok);
        field("compressor",ps*vm.compressor_page_count,ok);
        field("compressions",vm.compressions,ok);field("decompressions",vm.decompressions,ok);
        field("pageins",vm.pageins,ok);field("pageouts",vm.pageouts,ok);
        field("swapins",vm.swapins,ok);field("swapouts",vm.swapouts,ok);
        field("swap_used",sw.xsu_used,has_swap);field("pressure",U(pressure),has_pressure);
        field("model_bytes",cache.bytes,!cache.files.empty());field("model_cached",cached,sampled);
        field("probe_ns",finish-begin,scheduled);
        puts("}");
        if(fflush(stdout)==EOF)return 3;
        if(!interval)break;
        U deadline=t+U(interval)*1000000ULL;
        U now=ns();
        if(now<deadline) {
            U d=deadline-now;
            timespec dur{time_t(d/1000000000ULL),long(d%1000000000ULL)};
            while(nanosleep(&dur,&dur)<0 && errno==EINTR) {}
        }
    }
    mach_port_deallocate(mach_task_self(),host);
    return 0;
}
