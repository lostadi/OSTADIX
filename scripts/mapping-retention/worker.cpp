// Native CPU lowering for a single, fixed-length, greedy generation.
// Probe the actual tokenizer and C API defaults before scheduling each prompt.
#include "llama.h"
#include <algorithm>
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
static long rss(){ifstream f("/proc/self/statm"); long a=0,b=0;f>>a>>b;return b*(sysconf(_SC_PAGESIZE)/1024);}
static void check(bool b,const char* msg){if(!b)throw runtime_error(msg);}
static void logger(enum ggml_log_level level,const char* msg,void*){
    if(level==GGML_LOG_LEVEL_ERROR || strstr(msg,"buffer size") || strstr(msg,"KV self size"))cerr<<msg;
}
int main(int argc,char **argv)try{
    check(argc==2||argc==10,"args: gguf [threads ctx batch ubatch max_outputs generated logits_path load]");
    const string prompt((istreambuf_iterator<char>(cin)),istreambuf_iterator<char>());
    check(prompt.size() && prompt.size()<=65535,"prompt size");
    const auto init_usage=usage();
    auto start=Clock::now();
    llama_log_set(logger,nullptr);
    llama_backend_init();
    auto mp=llama_model_default_params();
    mp.n_gpu_layers=0;mp.vocab_only=(argc==2);
    Hint hint(argv[1],argc==10?argv[9]:"auto");
    if(hint.instrumented()){
        check((mp.load_mode==LLAMA_LOAD_MODE_AUTO || mp.load_mode==LLAMA_LOAD_MODE_MMAP) && !mp.check_tensors && !mp.no_alloc,"expected synchronous mmap CPU loader");
        mp.progress_callback=Hint::progress;
        mp.progress_callback_user_data=&hint;
        Hint::active=&hint;
    }
    auto *m=llama_model_load_from_file(argv[1],mp);
    Hint::active=nullptr;
    hint.finish();
    check(m!=nullptr,"model");
    const auto *v=llama_model_get_vocab(m);
    int nv=llama_vocab_n_tokens(v);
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
    const int nt=stoi(argv[2]), gen=stoi(argv[7]);
    cp.n_threads_batch=cp.n_threads=nt;
    cp.n_ctx=stoi(argv[3]);cp.n_batch=stoi(argv[4]);cp.n_ubatch=stoi(argv[5]);cp.n_outputs_max=stoi(argv[6]);
    check(nt>0 && nt<=8 && gen>=2 && gen<=256 && cp.n_batch>=n && cp.n_ubatch>=n && n+gen<=cp.n_ctx && cp.n_ctx<=llama_model_n_ctx_train(m),"plan bounds");
    check(cp.type_k==GGML_TYPE_F16 && cp.type_v==GGML_TYPE_F16,"KV precision");
    auto *ctx=llama_init_from_model(m,cp);
    check(ctx!=nullptr,"context");
    check(llama_n_ctx(ctx)>=n+gen && llama_n_batch(ctx)>=n && llama_n_ubatch(ctx)>=n,"capacity");
    const double setup=ms(start);
    const auto setup_usage=usage();
    const long before=rss();
    auto step=[&](llama_token *t,int l){
        auto b=llama_batch_get_one(t,l); // same last-position semantics for every plan
        check(llama_decode(ctx,b)==0,"decode");
        float *p=llama_get_logits_ith(ctx,-1);
        check(p!=nullptr,"logits");return p;
    };
    auto greedy=[&](float *p)->llama_token{return max_element(p,p+nv)-p;};
    // Identical short warmup. Clear logical state. Each replicate is a fresh process.
    const int initial_steps=min(gen-1,3);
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
        auto tick=Clock::now();
        float* p=j==0 ? step(ids.data(),n) : step(&out.back(),1);
        out.push_back(greedy(p));
        double elapsed=ms(tick);
        if(j==0)pre=elapsed;else dec+=elapsed;
        for(int k=0;k<nv;k++)check(isfinite(p[k]),"nonfinite logits");
        log.write(reinterpret_cast<char*>(p),sizeof(float)*nv);
    }
    log.close(); check(log.good(),"logit write");
    const auto after_warm=usage();
    long end=rss(), high=max(end,after_warm.ru_maxrss);
    long anon=counter("RssAnon:"),file=counter("RssFile:");
    vector<char> s(8192);
    int len=llama_detokenize(v,out.data(),out.size(),s.data(),s.size(),false,false);
    check(len>=0,"detokenize");
    cout<<setprecision(12)<<"{\"peak_kib\":"<<high<<",\"anon_kib\":"<<anon<<",\"file_kib\":"<<file<<",\"advice_calls\":"<<hint.calls<<",\"rss_init_kib\":"<<before<<",\"rss_end_kib\":"<<end;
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
