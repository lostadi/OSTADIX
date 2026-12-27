// Local hint for this worker's read-only mapping of the frozen GGUF.
// No file writes, global cache eviction, unmapping, or privilege changes.
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <cstdio>
struct Hint {
    struct stat st{};
    int milestone=-1, calls=0;
    explicit Hint(const char* path) {
        if(stat(path,&st) || !S_ISREG(st.st_mode))throw std::runtime_error("model file");
    }
    void release() {
        std::ifstream maps("/proc/self/maps");
        std::string s;
        while(getline(maps,s)){
            unsigned long a,b,ino,off;unsigned ma,mi;char prot[5]={};
            if(sscanf(s.c_str(),"%lx-%lx %4s %lx %x:%x %lu",&a,&b,prot,&off,&ma,&mi,&ino)!=7)continue;
            if((strcmp(prot,"r--p") && strcmp(prot,"r--s")) || a>=b || ino!=st.st_ino || ma!=major(st.st_dev) || mi!=minor(st.st_dev))continue;
            if(madvise(reinterpret_cast<void*>(a),b-a,MADV_DONTNEED)==0)calls++;
        }
    }
    static bool progress(float p,void* v){
        auto& x=*static_cast<Hint*>(v);
        int bucket=int(p*16);
        if(bucket>x.milestone){x.milestone=bucket;x.release();}
        return true;
    }
};
static long counter(const char *label) {
    std::ifstream f("/proc/self/status"); std::string s;
    while(getline(f,s))if(s.rfind(label,0)==0)return std::stol(s.substr(strlen(label)));
    throw std::runtime_error("missing RSS split");
}
