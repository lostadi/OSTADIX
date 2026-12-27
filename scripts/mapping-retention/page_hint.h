// Interpreter for compiler-produced GGUF page releases. Only the mapped CPU
// path in llama.cpp 254b177 is admitted. Loader progress fences each transfer.
// A trace mismatch rejects this worker, including all its measurements.
#pragma once
#include "ggml-backend.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <ostream>
#include <stdexcept>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <vector>

struct Hint {
    struct Row { size_t id,off,len; size_t end() const {return off+len;} };
    struct Mapping { uintptr_t lo=0, hi=0; size_t off=0; };
    static inline thread_local Hint* active=nullptr;
    const std::string loader;
    struct stat st{};
    size_t page,bytes=0,next=0,calls=0,kib=0,errors=0;
    double elapsed=0;
    std::vector<Row> events,expected,releases;
    Mapping cached;
    uintptr_t base=0;
    bool pending=false,terminal=false,started=false;
    const char* failure=nullptr;

    static void require(bool ok,const char* msg){if(!ok) throw std::runtime_error(msg);}
    bool instrumented() const {return loader!="auto";}
    Hint(const char* path,const char* mode):loader(mode){
        long sz=sysconf(_SC_PAGESIZE);
        require(sz>=1024 && sz%1024==0,"page size");
        page=size_t(sz);
        if(!instrumented())return;
        require(loader=="trace" || loader=="apply","expected trace, apply or auto");
        require(stat(path,&st)==0 && S_ISREG(st.st_mode) && st.st_size>0 &&
                uintmax_t(st.st_size)<=SIZE_MAX,"expected one regular GGUF");
        bytes=size_t(st.st_size);
        if(loader=="apply")read_plan();
    }

    // All quantities in the schedule are unsigned decimal byte units, except
    // transfer kinds, event indices and counts. No virtual addresses enter it.
    static size_t number(std::istream& in){
        std::string s;
        require(bool(in>>s) && s.size()<=20,"truncated schedule or huge number");
        size_t n=0;
        for(unsigned char c:s){
            require(c>='0' && c<='9' && n<=(SIZE_MAX-(c-'0'))/10,"bad schedule number");
            n=10*n+(c-'0');
        }
        return n;
    }
    void read_plan(){
        const char* file="schedule.txt";
        struct stat info{};
        require(stat(file,&info)==0 && S_ISREG(info.st_mode) && info.st_size<=4194304,"missing or large schedule");
        std::ifstream in(file);
        std::string tag;
        require(bool(in>>tag) && tag=="OSTADIX1" && number(in)==bytes && number(in)==page,"schedule header mismatch");
        size_t n=number(in), k=number(in);
        require(n && n<=8192 && k<=65536 && n*k<=16777216,"schedule size bounds");
        std::vector<Row> copies;
        for(size_t i=0;i<n+k;i++){
            Row x{number(in),number(in),number(in)};
            require(x.off<bytes && x.len && x.len<=bytes-x.off,"out of file range");
            if(i<n){
                require(x.id==1 || x.id==2,"unknown transfer");
                expected.push_back(x);
                if(x.id==1)copies.push_back(x);
            }else{
                require(x.id<n && x.off%page==0 && x.len%page==0 &&
                        (releases.empty() || releases.back().id<=x.id),"bad release index, order or alignment");
                releases.push_back(x);
            }
        }
        in>>std::ws;
        require(in.eof() && !in.bad(),"schedule trailing data");
        // Check safety of the proposed actions. The compiler chooses when and
        // where. No advice may intersect a borrow or an outstanding copy.
        auto by_offset=[](Row a,Row b){return a.off<b.off;};
        std::sort(copies.begin(),copies.end(),by_offset);
        auto ranges=releases;
        std::sort(ranges.begin(),ranges.end(),by_offset);
        size_t last=0;
        for(Row r:ranges){
            require(r.off>=last,"overlapping releases");
            last=r.end();
            size_t cursor=r.off;
            for(Row c:copies){
                if(c.off>cursor)break;
                cursor=std::max(cursor,c.end());
                if(cursor>=r.end())break;
            }
            require(cursor>=r.end(),"page not fully covered by copies");
            for(size_t i=0;i<n;i++){
                Row e=expected[i];
                if(e.off<r.end() && r.off<e.end())
                    require(e.id==1 && i<=r.id,"release overlaps borrow or later use");
            }
        }
    }

    static bool contains(const Mapping& m,uintptr_t addr,size_t n){
        return addr>=m.lo && addr<m.hi && n<=m.hi-addr;
    }
    Mapping find(uintptr_t addr,size_t n) const {
        std::ifstream maps("/proc/self/maps");
        std::string line;
        while(std::getline(maps,line)){
            unsigned long a,b,off,ino;
            unsigned ma,mi;
            char perm[5]{};
            if(std::sscanf(line.c_str(),"%lx-%lx %4s %lx %x:%x %lu",&a,&b,perm,&off,&ma,&mi,&ino)!=7)continue;
            if(addr<a || addr>=b)continue;
            Mapping m{a,b,off};
            require(contains(m,addr,n) && (!std::strcmp(perm,"r--p") || !std::strcmp(perm,"r--s")) &&
                    ino==st.st_ino && ma==major(st.st_dev) && mi==minor(st.st_dev) &&
                    off<=a && off<bytes && addr-a<bytes-off && n<=bytes-off-(addr-a),
                    "unexpected GGUF mapping, protection or offset");
            return m;
        }
        throw std::runtime_error("GGUF mapping unavailable");
    }
    void release(Row r){
        using Clock=std::chrono::steady_clock;
        const auto start=Clock::now();
        require(base!=0 && base<=UINTPTR_MAX-r.end(),"mapping address overflow");
        uintptr_t ptr=base+r.off;
        // Recheck bounds, read-only protection, device, inode and file offset
        // on every syscall. No anonymous, writable or unrelated pages.
        Mapping current=find(ptr,r.len);
        require(current.lo-current.off==base && ptr%page==0,"mapping changed");
        if(madvise(reinterpret_cast<void*>(ptr),r.len,MADV_DONTNEED)){
            ++errors;
            throw std::runtime_error("GGUF mapping advice failed");
        }
        ++calls;
        kib+=r.len/1024;
        elapsed+=std::chrono::duration<double,std::milli>(Clock::now()-start).count();
    }
    void transfer(size_t kind,const void* data,size_t n){
        require(pending && data && n && events.size()<8192,"unexpected transfer");
        uintptr_t addr=reinterpret_cast<uintptr_t>(data);
        if(!contains(cached,addr,n))cached=find(addr,n);
        uintptr_t here=cached.lo-cached.off;
        if(!base)base=here;
        require(here==base && addr>=base && addr-base<bytes && n<=bytes-(addr-base),"multiple model views or out-of-file transfer");
        Row actual{kind,addr-base,n};
        size_t i=events.size();
        if(loader=="apply"){
            require(i<expected.size() && expected[i].id==kind &&
                    expected[i].off==actual.off && expected[i].len==n,"model transfer differs from trace");
        }
        events.push_back(actual);
        pending=false;
        while(next<releases.size() && releases[next].id==i)release(releases[next++]);
    }
    static bool progress(float p,void* state) noexcept{
        auto& h=*static_cast<Hint*>(state);
        if(h.failure)return false;
        if(active!=&h || h.pending || h.terminal || !std::isfinite(p) || p<0 || p>1){
            h.failure="unexpected progress sequence or missing transfer";
            return false;
        }
        h.started=true;
        h.terminal=p==1.0f;
        h.pending=!h.terminal;
        return true;
    }
    void finish(){
        if(!instrumented())return;
        if(failure)throw std::runtime_error(failure);
        require(!pending && terminal && !events.empty(),"incomplete transfer coverage");
        require(loader=="trace" || (events.size()==expected.size() && next==releases.size()),"incomplete replay");
    }
    void emit(std::ostream& out) const {
        out<<",\"loader\":\""<<loader<<"\",\"page_size\":"<<page<<",\"advice_ms\":"<<elapsed
           <<",\"advice_kib\":"<<kib<<",\"advice_errors\":"<<errors<<",\"events\":[";
        bool comma=false;
        for(auto e:events){
            if(comma)out<<',';
            out<<'['<<e.id<<','<<e.off<<','<<e.len<<']';
            comma=true;
        }
        out<<']';
    }
};

// Link with --wrap on the two C symbols used by load_all_data. The CPU set
// operation is synchronous. A pointer bound via alloc can escape indefinitely.
extern "C" {
    decltype(ggml_backend_tensor_set) __real_ggml_backend_tensor_set;
    decltype(ggml_backend_tensor_alloc) __real_ggml_backend_tensor_alloc;
    void __wrap_ggml_backend_tensor_set(ggml_tensor* t,const void* data,size_t off,size_t n){
        __real_ggml_backend_tensor_set(t,data,off,n);
        Hint* h=Hint::active;
        if(!h || !h->started || h->failure)return;
        try{
            Hint::require(t && t->data && !off && ggml_nbytes(t)==n,"unsupported partial copy");
            uintptr_t a=reinterpret_cast<uintptr_t>(data), b=reinterpret_cast<uintptr_t>(t->data);
            h->transfer((a<=b?b-a:a-b)<n?2:1,data,n);
        }catch(...){h->failure="GGUF copy validation, mapping or release failed";}
    }
    enum ggml_status __wrap_ggml_backend_tensor_alloc(ggml_backend_buffer_t buf,ggml_tensor* t,void* addr){
        auto rc=__real_ggml_backend_tensor_alloc(buf,t,addr);
        Hint* h=Hint::active;
        if(h && h->started && !h->failure){
            try{
                Hint::require(t && rc==GGML_STATUS_SUCCESS,"unsuccessful tensor binding");
                h->transfer(2,addr,ggml_nbytes(t));
            }catch(...){h->failure="GGUF borrow validation, mapping or release failed";}
        }
        return rc;
    }
}
static long counter(const char *label) {
    std::ifstream f("/proc/self/status");std::string s;
    while(getline(f,s))if(s.rfind(label,0)==0)return std::stol(s.substr(std::strlen(label)));
    throw std::runtime_error("missing RSS split");
}
