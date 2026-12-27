// Local hints only for read-only mappings of this worker's verified GGUF.
// Report lengths passed to successful calls, including repeated ranges.
// Advised lengths are virtual extents. Measure saved memory from peak RSS.
#pragma once
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <ostream>
#include <stdexcept>
#include <string>
#include <vector>

struct Hint {
    struct Sample { int bp; long anon,file,rss; };
    struct Event { int bp,calls; unsigned long long kib; double ms; };
    struct stat st{};
    const std::string loader;
    int frequency=0, milestone=-1, calls=0, errors=0, final_calls=0;
    bool failed=false;
    std::size_t next=0;
    unsigned long long kib=0;
    double elapsed=0;
    std::vector<int> points;
    std::vector<Sample> trace;
    std::vector<Event> events;

    Hint(const char* path,const char* mode):loader(mode) {
        if(stat(path,&st) || !S_ISREG(st.st_mode))throw std::runtime_error("model file");
        if(loader=="auto" || loader=="watch" || loader=="read" || loader=="end")return;
        if(loader=="trim"){frequency=16;return;}
        for(int f:{2,4,8,16,32,64}){
            if(loader=="every:"+std::to_string(f)){frequency=f;return;}
        }
        if(loader.compare(0,3,"at:")!=0)throw std::runtime_error("unknown loader");
        std::size_t i=3;
        for(;;){
            const std::size_t start=i;
            int point=0;
            while(i<loader.size() && loader[i]>='0' && loader[i]<='9'){
                point=10*point+(loader[i++]-'0');
                if(point>=10000)throw std::runtime_error("trim point out of range");
            }
            if(start==i || (!points.empty() && point<=points.back()))
                throw std::runtime_error("expected increasing trim points from 0 to 9999");
            points.push_back(point);
            if(i==loader.size())break;
            if(loader[i++]!=',')throw std::runtime_error("invalid trim points");
        }
    }
    bool callback() const {return loader=="watch" || frequency || !points.empty();}
    bool trimming() const {return loader=="end" || frequency || !points.empty();}

    // Only watch runs pay for progress-time RSS samples. Read all values from
    // the same status file handle. Keep the final post-load event separately.
    void observe(int bp){
        std::ifstream f("/proc/self/status");
        std::string line;
        Sample s{bp,-1,-1,-1};
        while(getline(f,line)){
            if(sscanf(line.c_str(),"RssAnon: %ld",&s.anon)==1)continue;
            if(sscanf(line.c_str(),"RssFile: %ld",&s.file)==1)continue;
            if(sscanf(line.c_str(),"VmRSS: %ld",&s.rss)==1)continue;
        }
        if(s.anon<0 || s.file<0 || s.rss<0)throw std::runtime_error("missing RSS trace");
        trace.push_back(s);
    }
    void release(int bp) {
        using clock_type=std::chrono::steady_clock;
        const auto start=clock_type::now();
        std::ifstream maps("/proc/self/maps");
        std::string s;
        Event e{bp,0,0,0};
        if(!maps)throw std::runtime_error("cannot read own maps");
        while(getline(maps,s)){
            unsigned long a,b,ino,off;unsigned ma,mi;char prot[5]={};
            if(sscanf(s.c_str(),"%lx-%lx %4s %lx %x:%x %lu",&a,&b,prot,&off,&ma,&mi,&ino)!=7)continue;
            if((strcmp(prot,"r--p") && strcmp(prot,"r--s")) || a>=b || ino!=st.st_ino ||
               ma!=major(st.st_dev) || mi!=minor(st.st_dev))continue;
            if(madvise(reinterpret_cast<void*>(a),b-a,MADV_DONTNEED)==0){
                e.calls++;
                e.kib+=(b-a)/1024;
            }else ++errors;
        }
        if(maps.bad())throw std::runtime_error("cannot finish reading maps");
        e.ms=std::chrono::duration<double,std::milli>(clock_type::now()-start).count();
        calls+=e.calls;
        kib+=e.kib;
        elapsed+=e.ms;
        events.push_back(e);
    }
    static bool progress(float p,void* v) noexcept {
        auto& x=*static_cast<Hint*>(v);
        if(x.failed)return false;
        try {
            if(!std::isfinite(p))throw std::runtime_error("invalid progress");
            p=p<0?0:(p>1?1:p);
            const int bp=static_cast<int>(p*10000);
            if(x.loader=="watch"){
                if(x.trace.empty() || bp!=x.trace.back().bp)x.observe(bp);
            }else if(x.frequency){
                const int bucket=static_cast<int>(p*x.frequency);
                if(bucket>x.milestone){x.milestone=bucket;x.release(bp);}
            }else if(x.next<x.points.size() && bp>=x.points[x.next]){
                // A coarse progress callback may cross several thresholds.
                // One release at the observed point handles all of them.
                do{++x.next;}while(x.next<x.points.size() && bp>=x.points[x.next]);
                x.release(bp);
            }
            return true;
        }catch(...){
            x.failed=true;
            return false;
        }
    }
    void finish(){
        if(failed)throw std::runtime_error("progress callback failed");
        if(loader=="watch")observe(10000);
        if(trimming()){
            release(10000);
            final_calls=events.back().calls;
            if(errors)throw std::runtime_error("mapping advice failed");
            if(!calls)throw std::runtime_error("no matching read-only mapping");
        }
    }
    // loader is restricted to the grammar checked in the constructor.
    void emit(std::ostream& out) const {
        out<<",\"loader\":\""<<loader<<"\",\"advice_ms\":"<<elapsed
           <<",\"advice_kib\":"<<kib<<",\"advice_errors\":"<<errors
           <<",\"final_calls\":"<<final_calls<<",\"trim_events\":[";
        bool comma=false;
        for(const auto& e:events){
            if(comma)out<<',';
            out<<'['<<e.bp<<','<<e.calls<<','<<e.kib<<','<<e.ms<<']';
            comma=true;
        }
        out<<"],\"watch_trace\":[";
        comma=false;
        for(const auto& s:trace){
            if(comma)out<<',';
            out<<'['<<s.bp<<','<<s.anon<<','<<s.file<<','<<s.rss<<']';
            comma=true;
        }
        out<<']';
    }
};
static long counter(const char *label) {
    std::ifstream f("/proc/self/status"); std::string s;
    while(getline(f,s))if(s.rfind(label,0)==0)return std::stol(s.substr(strlen(label)));
    throw std::runtime_error("missing RSS split");
}
