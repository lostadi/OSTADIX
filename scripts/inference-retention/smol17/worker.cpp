// Native CPU lowering for a single, fixed-length, greedy generation.
// Probe the actual tokenizer and C API defaults before scheduling each prompt.
#include "llama.h"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstring>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include <sys/resource.h>
#include <sched.h>
#include <unistd.h>
#include "page_hint.h"
using namespace std;
using Clock=chrono::steady_clock;
static double ms(Clock::time_point t){return chrono::duration<double,milli>(Clock::now()-t).count();}
static rusage usage(){rusage u{}; if(getrusage(RUSAGE_SELF,&u))throw runtime_error("rusage");return u;}
static void check(bool b,const char* msg){if(!b)throw runtime_error(msg);}
static int number(const char *s){
    int v=0;
    const char *end=s+strlen(s);
    auto parsed=from_chars(s,end,v);
    check(parsed.ec==errc{} && parsed.ptr==end && v>=0,"invalid nonnegative integer");
    return v;
}
// smaps_rollup fields are end snapshots, not simultaneous peak counters.
// Some Android builds omit specific fields. Null always means unavailable.
struct Rollup {
    long pss=-1,anon=-1,file=-1,swap=-1,dirty=-1;
    Rollup(){
        ifstream f("/proc/self/smaps_rollup");
        string s;
        while(getline(f,s)){
            if(sscanf(s.c_str(),"Pss: %ld",&pss)==1)continue;
            if(sscanf(s.c_str(),"Pss_Anon: %ld",&anon)==1)continue;
            if(sscanf(s.c_str(),"Pss_File: %ld",&file)==1)continue;
            if(sscanf(s.c_str(),"SwapPss: %ld",&swap)==1)continue;
            if(sscanf(s.c_str(),"Private_Dirty: %ld",&dirty)==1)continue;
        }
    }
    void emit(ostream &os) const{
        auto field=[&](const char* label,long value){
            os<<",\""<<label<<"\":"<<(value<0?"null":to_string(value));
        };
        field("pss_kib",pss);field("pss_anon_kib",anon);field("pss_file_kib",file);
        field("swap_pss_kib",swap);field("private_dirty_kib",dirty);
    }
};
static void logger(enum ggml_log_level level,const char* msg,void*){
    if(level==GGML_LOG_LEVEL_ERROR || strstr(msg,"buffer size") || strstr(msg,"KV self size"))cerr<<msg;
}
int main(int argc,char **argv)try{
    check(argc==2||argc==11,"args: gguf [threads ctx batch ubatch max_outputs generated logits_path loader cpu]");
    const string prompt((istreambuf_iterator<char>(cin)),istreambuf_iterator<char>());
    check(prompt.size() && prompt.size()<=65535,"prompt size");
    const int cpu=argc==11 ? number(argv[10]) : -1;
    int samples=0;
    auto verify_pin=[&](){
        cpu_set_t mask;
        check(!sched_getaffinity(0,sizeof mask,&mask) && CPU_COUNT(&mask)==1 &&
              CPU_ISSET(cpu,&mask) && sched_getcpu()==cpu,"worker changed CPU or allowed mask");
        ++samples;
    };
    if(argc==11){
        cpu_set_t mask;
        check(cpu>=0 && cpu<CPU_SETSIZE && !sched_getaffinity(0,sizeof mask,&mask) &&
              CPU_ISSET(cpu,&mask),"requested CPU unavailable");
        CPU_ZERO(&mask);CPU_SET(cpu,&mask);
        check(!sched_setaffinity(0,sizeof mask,&mask),"worker affinity denied");
        verify_pin();
        check(number(argv[2])==1,"only a single pinned thread is allowed");
        // Never open an existing checkpoint as the logit output.
        struct stat src{},dest{};
        check(!stat(argv[1],&src),"model file");
        check(stat(argv[8],&dest)!=0 || src.st_ino!=dest.st_ino || src.st_dev!=dest.st_dev,"logits overlap model");
    }
    const auto init_usage=usage();
    auto start=Clock::now();
    llama_log_set(logger,nullptr);
    llama_backend_init();
    auto mp=llama_model_default_params();
    mp.n_gpu_layers=0;mp.vocab_only=(argc==2);
    if(argc==11 && string(argv[9])=="read")mp.load_mode=LLAMA_LOAD_MODE_NONE;
    Hint hint(argv[1],argc==11?argv[9]:"auto");
    if(hint.callback()){mp.progress_callback=Hint::progress;mp.progress_callback_user_data=&hint;}
    auto *m=llama_model_load_from_file(argv[1],mp);
    check(!hint.failed,"progress callback failed");
    check(m!=nullptr,"model");
    hint.finish();
    const auto *v=llama_model_get_vocab(m);
    int nv=llama_vocab_n_tokens(v);check(nv>0,"empty vocabulary");
    vector<llama_token> ids(prompt.size()+16);
    int n=llama_tokenize(v,prompt.data(),prompt.size(),ids.data(),ids.size(),true,true);
    check(n>0,"tokenization");
    ids.resize(n);
    auto cp=llama_context_default_params();
    if(argc==2){
        auto meta=[&](const char *key){
            char val[96]{};
            check(llama_model_meta_val_str(m,key,val,sizeof(val))>0,"missing GGUF field");
            return stoi(val);
        };
        cout<<"{\"prompt\":"<<n<<",\"window\":"<<meta("llama.context_length")
            <<",\"vocab\":"<<nv<<",\"layers\":"<<meta("llama.block_count")
            <<",\"width\":"<<meta("llama.embedding_length")<<",\"heads\":"<<meta("llama.attention.head_count")
            <<",\"kv_heads\":"<<meta("llama.attention.head_count_kv")
            <<",\"native_threads\":"<<cp.n_threads<<",\"native_batch_threads\":"<<cp.n_threads_batch
            <<",\"defaults\":["<<cp.n_ctx<<","<<cp.n_batch<<","<<cp.n_ubatch<<","<<cp.n_outputs_max<<"]}\n";
        llama_model_free(m);llama_backend_free();return 0;
    }
    auto load=ms(start);
    const int nt=number(argv[2]), gen=number(argv[7]);
    cp.n_threads_batch=cp.n_threads=nt;
    cp.n_ctx=number(argv[3]);cp.n_batch=number(argv[4]);cp.n_ubatch=number(argv[5]);cp.n_outputs_max=number(argv[6]);
    check(nt==1 && gen>=2 && gen<=256 && cp.n_batch>=n && cp.n_ubatch>=n && n+gen<=cp.n_ctx && cp.n_ctx<=llama_model_n_ctx_train(m),"plan bounds");
    check(cp.n_outputs_max<=1 && cp.n_batch<=65536 && cp.n_ubatch<=cp.n_batch,"batch plan");
    check(cp.type_k==GGML_TYPE_F16 && cp.type_v==GGML_TYPE_F16,"KV precision");
    auto *ctx=llama_init_from_model(m,cp);
    check(ctx!=nullptr,"context");
    check(llama_n_ctx(ctx)>=n+gen && llama_n_batch(ctx)>=n && llama_n_ubatch(ctx)>=n,"capacity");
    const double setup=ms(start);
    const auto setup_usage=usage();
    const long before=counter("VmRSS:");
    auto step=[&](llama_token *t,int l){
        auto b=llama_batch_get_one(t,l); // same last-position semantics for every plan
        check(llama_decode(ctx,b)==0,"decode");
        float *p=llama_get_logits_ith(ctx,-1);
        check(p!=nullptr,"logits");return p;
    };
    auto greedy=[&](float *p)->llama_token{return max_element(p,p+nv)-p;};
    // Identical short warmup. Clear logical state. Each replicate is a fresh process.
    const int initial_steps=min(gen-1,3);
    verify_pin();
    const auto before_initial=usage();
    const auto first_tick=Clock::now();
    auto x=greedy(step(ids.data(),n));
    const double initial_prefill=ms(first_tick);
    const auto next_tick=Clock::now();
    for(int j=0;j<initial_steps;j++)x=greedy(step(&x,1));
    const double initial_decode=ms(next_tick);
    const auto after_initial=usage();
    llama_memory_clear(llama_get_memory(ctx),false);
    vector<llama_token> out;out.reserve(gen);
    ofstream log(argv[8],ios::binary|ios::trunc);check(log.good(),"logit file");
    double pre=0, dec=0;
    // Fault deltas also cover score validation and log writes. Timed warm
    // inference covers only the native step and greedy selection.
    const auto before_warm=usage();
    for(int j=0;j<gen;j++){
        verify_pin();
        auto tick=Clock::now();
        float* p=j==0 ? step(ids.data(),n) : step(&out.back(),1);
        out.push_back(greedy(p));
        double elapsed=ms(tick);
        verify_pin();
        if(j==0)pre=elapsed;else dec+=elapsed;
        for(int k=0;k<nv;k++)check(isfinite(p[k]),"nonfinite logits");
        log.write(reinterpret_cast<char*>(p),sizeof(float)*nv);
    }
    log.close(); check(log.good(),"logit write");
    const auto after_warm=usage();
    verify_pin();
    long end=counter("VmRSS:"), hwm=counter("VmHWM:");
    const long high=max({end,hwm,static_cast<long>(after_warm.ru_maxrss)});
    long anon=counter("RssAnon:"),file=counter("RssFile:");
    const Rollup rollup;
    vector<char> s(8192);
    int len=llama_detokenize(v,out.data(),out.size(),s.data(),s.size(),false,false);
    check(len>=0,"detokenize");
    cout<<setprecision(12)<<"{\"cpu\":"<<cpu<<",\"affinity_checks\":"<<samples
        <<",\"peak_kib\":"<<high<<",\"vmhwm_kib\":"<<hwm<<",\"ru_maxrss_kib\":"<<after_warm.ru_maxrss
        <<",\"anon_kib\":"<<anon<<",\"file_kib\":"<<file<<",\"advice_calls\":"<<hint.calls<<",\"rss_init_kib\":"<<before<<",\"rss_end_kib\":"<<end;
    rollup.emit(cout);
    hint.emit(cout);
    cout<<",\"initial_prefill_ms\":"<<initial_prefill<<",\"initial_decode_ms\":"<<initial_decode<<",\"initial_steps\":"<<initial_steps
        <<",\"setup_minflt\":"<<setup_usage.ru_minflt-init_usage.ru_minflt<<",\"setup_majflt\":"<<setup_usage.ru_majflt-init_usage.ru_majflt
        <<",\"initial_minflt\":"<<after_initial.ru_minflt-before_initial.ru_minflt<<",\"initial_majflt\":"<<after_initial.ru_majflt-before_initial.ru_majflt
        <<",\"warm_minflt\":"<<after_warm.ru_minflt-before_warm.ru_minflt<<",\"warm_majflt\":"<<after_warm.ru_majflt-before_warm.ru_majflt
        <<",\"prefill_ms\":"<<pre<<",\"decode_ms\":"<<dec<<",\"steps\":"<<gen-1<<",\"threads\":"<<nt
        <<",\"prompt\":"<<n<<",\"actual_shape\":["<<llama_n_ctx(ctx)<<","<<llama_n_batch(ctx)<<","<<llama_n_ubatch(ctx)
        <<"],\"model_load_ms\":"<<load<<",\"setup_ms\":"<<setup<<",\"tokens\":[";
    for(int j=0;j<gen;j++)cout<<(j?",":"")<<out[j];
    cout<<"],\"text_hex\":\"";const char* hex="0123456789abcdef";
    for(int j=0;j<len;j++){unsigned c=(unsigned char)s[j];cout<<hex[c>>4]<<hex[c&15];}
    cout<<"\"}\n";
    llama_free(ctx);llama_model_free(m);llama_backend_free();
    return 0;
}catch(const exception& e){cerr<<"FAIL "<<e.what()<<endl;return 1;}
