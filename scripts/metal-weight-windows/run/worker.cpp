// For the pinned Metal llama.cpp build instrumented by adapt.py.
// Each worker owns its private output directory. No saved plan is replayed.
#include "llama.h"
#include "ggml.h"
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <spawn.h>
#include <fcntl.h>
#include <crt_externs.h>
#include <algorithm>
#include <cmath>
#include <chrono>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <vector>
#include <set>
#include <sstream>
#include <string>
using namespace std;
using U=uint64_t;
using Clock=chrono::steady_clock;
static void require(bool ok,const char* what) {
    if(!ok){cerr<<"refused: "<<what<<" errno="<<errno<<endl;_exit(43);}
}
struct Shard {
    int fd;
    struct stat st;
    uintptr_t base;
    void *mirror;
    U size() const {return st.st_size;}
    void check() const {
        struct stat s{};
        require(!fstat(fd,&s) && s.st_size==st.st_size &&
            s.st_mtimespec.tv_sec==st.st_mtimespec.tv_sec &&
            s.st_mtimespec.tv_nsec==st.st_mtimespec.tv_nsec,"checkpoint changed");
    }
};
static vector<Shard> shards;
extern "C" void ow_done();
static bool reference=false;
static U read_ns=0;
static U logical=0,commands=0,measured_gpu=0;
extern "C" void ow_completed(double seconds){
    ++commands;
    if(seconds>0 && isfinite(seconds))++measured_gpu;
}
extern "C" int ow_owned(const void *ptr,size_t n){
    if(reference)return 0;
    const U a=uintptr_t(ptr);
    for(auto&m:shards)if(m.base && a>=m.base && a-m.base<m.size() && n<=m.size()-(a-m.base))return 1;
    return 0;
}
extern "C" void ow_read(const void *ptr,void *out,size_t n){
    U a=uintptr_t(ptr);
    for(auto&m:shards)if(m.base && a>=m.base && a-m.base<m.size() && n<=m.size()-(a-m.base)){
        m.check();U pos=a-m.base;
        auto read_start=Clock::now();
        while(n){
            auto got=pread(m.fd,out,min(n,size_t(2<<20)),pos);
            if(got<0 && errno==EINTR)continue;
            require(got>0,"weight read");
            n-=got;pos+=got;logical+=got;
            out=static_cast<char*>(out)+got;
        }
        read_ns+=chrono::duration_cast<chrono::nanoseconds>(Clock::now()-read_start).count();
        return;
    }
    require(false,"unexpected staging source");
}

static U page,keep,group_size;
static bool enabled=false,active=false,geometry=false;
static string planner;
static bool automatic=false;
static int horizon=0;
static size_t graphs=0,fences=0,scheduled=0,rows=0;
static double plan_seconds=0,release_seconds=0;
struct Range {size_t op,shard; U offset,bytes,release;};
static vector<Range> ranges;
static vector<ggml_tensor*> nodes;
static size_t cursor=0;
extern "C" void ow_mapping(void *addr,int fd,unsigned long n) {
    struct stat s{};
    require(!fstat(fd,&s) && (fcntl(fd,F_GETFL)&O_ACCMODE)==O_RDONLY,"read-only mapping");
    for(auto& m:shards) if(m.st.st_dev==s.st_dev && m.st.st_ino==s.st_ino) {
        require(!m.base && n==m.size() && !(uintptr_t(addr)%page),"duplicate or partial map");
        m.base=uintptr_t(addr);return;
    }
    require(false,"unknown shard");
}
static void invoke(const string& input,const string& output) {
    posix_spawn_file_actions_t actions;
    require(!posix_spawn_file_actions_init(&actions) &&
        !posix_spawn_file_actions_addopen(&actions,0,input.c_str(),O_RDONLY,0) &&
        !posix_spawn_file_actions_addopen(&actions,1,output.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600),"planner files");
    string step=to_string(graphs), limit=to_string(horizon);
    char *args[]={planner.data(),automatic?step.data():nullptr,automatic?limit.data():nullptr,nullptr};
    pid_t pid;
    require(!posix_spawn(&pid,planner.c_str(),&actions,nullptr,args,*_NSGetEnviron()),"planner launch");
    posix_spawn_file_actions_destroy(&actions);
    int status=0;
    require(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status),"native planner");
}
extern "C" void ow_graph(void *raw) {
    if(!active || reference)return;
    auto tick=Clock::now();
    auto*g=static_cast<ggml_cgraph*>(raw);
    int n=ggml_graph_n_nodes(g);
    require(n>0 && n<=131072 && cursor==ranges.size(),"unfinished graph or length");
    ++graphs;
    auto**v=ggml_graph_nodes(g);
    nodes.assign(v,v+n);cursor=0;ranges.clear();
    const string id=to_string(graphs);
    ofstream f(id+".json");
    f<<"{\"page_bytes\":"<<page<<",\"group_bytes\":"<<group_size;
    if(!automatic)f<<",\"keep_bytes\":"<<keep;
    f
     <<",\"fenced_reads\":true,\"immutable_mapping\":true,\"complete_reads\":true,\"shard_bytes\":[";
    for(size_t i=0;i<shards.size();i++){
        auto&m=shards[i];m.check();require(m.base,"missing shard mapping");
        f<<(i?",":"")<<m.size();
    }
    f<<"],\"reads\":[";
    set<ggml_tensor*> seen;
    for(int i=0;i<n;i++){
        require(v[i] && seen.insert(v[i]).second,"duplicate graph node");
        f<<(i?",[":"[");bool comma=false;
        for(auto*s:v[i]->src) {
            if(!s || !s->data)continue;
            auto a=uintptr_t(s->data);
            for(size_t j=0;j<shards.size();j++){
                auto&m=shards[j];
                if(a<m.base || a-m.base>=m.size())continue;
                const U off=a-m.base,len=ggml_nbytes(s);
                require(len>0 && len<=m.size()-off,"operand bounds");
                f<<(comma?",[":"[")<<j<<','<<off<<','<<len<<']';comma=true;
            }
        }
        f<<']';
    }
    f<<"]}\n";f.close();require(f.good(),"trace output");
    invoke(id+".json",id+".plan");
    ifstream in(id+".plan");
    require(in.good(),"plan file");
    string line;
    while(getline(in,line)){
        Range r{};istringstream l(line);string extra;
        require(bool(l>>r.op>>r.shard>>r.offset>>r.bytes>>r.release) && !(l>>extra) &&
             r.op<nodes.size() && r.shard<shards.size() && r.bytes>0 &&
             r.offset<=shards[r.shard].size() && r.bytes<=shards[r.shard].size()-r.offset &&
             r.release<=r.bytes && !(r.release%page) && !(r.offset%page) && !(r.bytes%page) &&
             (ranges.empty() || r.op>=ranges.back().op),"invalid plan");
        ranges.push_back(r);
    }
    require(in.eof() && !ranges.empty(),"missing page releases");
    plan_seconds+=chrono::duration<double>(Clock::now()-tick).count();
    if(geometry){
        U bytes=0;set<size_t> cuts;set<size_t> files;
        for(auto&r:ranges){bytes+=r.bytes;cuts.insert(r.op);files.insert(r.shard);}
        cout<<"{\"geometry_only\":true,\"nodes\":"<<n<<",\"cuts\":"<<cuts.size()
            <<",\"advisory_bytes\":"<<bytes<<",\"shards\":"<<shards.size()<<",\"release_shards\":"<<files.size()<<"}"<<endl;
        _exit(0);
    }
}
static bool callback(ggml_tensor*t,bool ask,void*) {
    if(!active || cursor==ranges.size())return !ask;
    const auto op=ranges[cursor].op;
    if(ask)return t==nodes[op];
    require(t==nodes[op],"scheduler order");
    auto begin=Clock::now();
    ow_done();
    const auto prev=scheduled;
    do {
        const auto&r=ranges[cursor++];
        if(!enabled || !r.release)continue;
        const U bytes=r.release;
        auto&m=shards[r.shard];m.check();
        // Independent full-file alias survives llama.cpp's partial unmaps.
        auto a=static_cast<char*>(m.mirror)+r.offset;
        require(!msync(a,bytes,MS_SYNC|MS_INVALIDATE),"cache invalidation");
        scheduled+=bytes;rows++;
    } while(cursor<ranges.size() && ranges[cursor].op==op);
    if(scheduled!=prev)++fences;
    release_seconds+=chrono::duration<double>(Clock::now()-begin).count();
    if(cursor==ranges.size() || (enabled && scheduled!=prev && fences%8==0))cerr<<"graph "<<graphs<<" fences "<<fences<<" advised "<<scheduled<<endl;
    return true;
}
int main(int argc,char**argv) {
    require(argc>=9,"mode planner keep_bytes group_bytes threads outputs prompt model...");
    page=getpagesize();planner=argv[2];group_size=stoull(argv[4]);
    automatic=string(argv[1])=="auto";
    if(automatic) require(string(argv[3])=="infer" && getenv("OW_PROFILE"),"automatic policy");
    else keep=stoull(argv[3]);
    geometry=string(argv[1])=="geometry";
    enabled=automatic || geometry || string(argv[1])=="scheduled";
    reference=string(argv[1])=="reference";
    require(reference || enabled || string(argv[1])=="direct","mode");
    const int threads=stoi(argv[5]),outputs=stoi(argv[6]);
    horizon=outputs;
    string prompt=argv[7];
    require(threads>=1 && threads<=10 && outputs>=2 && outputs<=128,"bounds");
    vector<const char*> files;
    for(int i=8;i<argc;i++) {
        Shard m{};
        m.fd=open(argv[i],O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        require(m.fd>=0 && !fstat(m.fd,&m.st) && S_ISREG(m.st.st_mode) &&
            m.st.st_uid==geteuid() && m.st.st_size>0,"shard");
        for(auto&b:shards)require(b.st.st_dev!=m.st.st_dev || b.st.st_ino!=m.st.st_ino,"duplicate file");
        require(!reference || m.size()<(1ULL<<30),"small reference only");
        m.mirror=mmap(nullptr,m.size(),PROT_READ,MAP_SHARED,m.fd,0);
        require(m.mirror!=MAP_FAILED,"mirror map");shards.push_back(m);files.push_back(argv[i]);
    }
    llama_backend_init();
    auto mp=llama_model_default_params();
    mp.n_gpu_layers=999;mp.load_mode=LLAMA_LOAD_MODE_MMAP;mp.use_extra_bufts=false;
    mp.lazy_mode=LLAMA_LAZY_MODE_OFF;mp.check_tensors=false;
    auto*model=llama_model_load_from_splits(files.data(),files.size(),mp);
    require(model,"load");
    for(auto&m:shards)require(m.base,"mapped model required");
    auto*vocab=llama_model_get_vocab(model);
    int nv=llama_vocab_n_tokens(vocab);
    vector<llama_token> input(64);
    int n=llama_tokenize(vocab,prompt.data(),int(prompt.size()),input.data(),64,true,true);
    require(n>=1 && n<=64 && nv>0 && nv<1000000,"tokenization");
    auto cp=llama_context_default_params();
    cp.n_ctx=512;cp.n_batch=64;cp.n_ubatch=64;cp.n_threads=cp.n_threads_batch=threads;
    if(!reference)cp.cb_eval=callback;
    auto*ctx=llama_init_from_model(model,cp);
    require(ctx && llama_n_ctx(ctx)==512 && llama_n_batch(ctx)==64,"context");
    ofstream scores("scores.bin",ios::binary);
    cout<<setprecision(12);
    cout<<"{\"params\":"<<llama_model_n_params(model)<<",\"vocab\":"<<nv
        <<",\"prompt_tokens\":"<<n<<",\"layers\":"<<llama_model_n_layer(model)<<"}"<<endl;
    for(int j=0;j<outputs;j++){
        auto a=Clock::now();
        auto gpu_before=commands,bytes_before=logical;
        auto batch=llama_batch_get_one(input.data(),n);
        size_t prev=fences;
        U read_before=read_ns;
        active=true;
        require(llama_decode(ctx,batch)==0,"decode");
        auto*logits=llama_get_logits_ith(ctx,-1);
        active=false;
        llama_synchronize(ctx); ow_done();
        require(commands>gpu_before && (reference || logical>bytes_before),"no Metal GPU work");
        require(logits && cursor==ranges.size() && (automatic || !enabled || fences>prev),"missed release");
        require(!automatic || graphs==size_t(j+1),"expected one complete graph per pass");
        require(all_of(logits,logits+nv,[](float x){return isfinite(x);}),"non-finite score");
        input[0]=llama_token(max_element(logits,logits+nv)-logits);n=1;
        double sec=chrono::duration<double>(Clock::now()-a).count();
        scores.write(reinterpret_cast<char*>(logits),nv*sizeof(float));scores.flush();
        require(scores.good(),"scores");
        cout<<"{\"token\":"<<input[0]<<",\"sec\":"<<sec<<",\"cuts\":"<<fences<<",\"rows\":"<<rows
            <<",\"read_ns\":"<<(read_ns-read_before)<<",\"metal_checks\":"<<commands<<",\"timed_checks\":"<<measured_gpu<<",\"metal_bytes\":"<<logical
            <<",\"advised\":"<<scheduled<<",\"plan_s\":"<<plan_seconds<<",\"sync_s\":"<<release_seconds<<"}"<<endl;
    }
    if(getenv("OW_FINAL_PROBE")) sleep(6);
    for(auto&m:shards)m.check();
    llama_free(ctx);llama_model_free(model);llama_backend_free();
}
