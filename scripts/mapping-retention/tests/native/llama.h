// Synthetic llama.cpp interface for exercising real /proc, mmap and madvise.
#pragma once
#include "ggml-backend.h"
#include <string>
#include <cstring>
#include <cstdlib>
#include <cstdio>
#include <sys/mman.h>
#include <stdexcept>
#include <unistd.h>
#include <fcntl.h>
#include <vector>

using llama_token=int;
enum {LLAMA_LOAD_MODE_NONE, LLAMA_LOAD_MODE_AUTO, LLAMA_LOAD_MODE_MMAP, GGML_TYPE_F16=15};
enum ggml_log_level{GGML_LOG_LEVEL_ERROR};
void llama_log_set(void(*)(ggml_log_level,const char*,void*),void*){}
void llama_backend_init(){}
void llama_backend_free(){}
struct llama_model_params{
    int n_gpu_layers=0;
    bool vocab_only=false;
    int load_mode=LLAMA_LOAD_MODE_AUTO;
    bool check_tensors=false,no_alloc=false;
    bool(*progress_callback)(float,void*)=nullptr;
    void* progress_callback_user_data=nullptr;
};
llama_model_params llama_model_default_params(){
    llama_model_params mp;
    if(std::getenv("UNSUPPORTED_LOAD"))mp.load_mode=LLAMA_LOAD_MODE_NONE;
    if(std::getenv("ASYNC_CHECK"))mp.check_tensors=true;
    if(std::getenv("NO_ALLOC"))mp.no_alloc=true;
    if(std::getenv("EXPLICIT_MMAP"))mp.load_mode=LLAMA_LOAD_MODE_MMAP;
    return mp;
}
struct llama_model{
    unsigned char *src=nullptr,*cow=nullptr,*alias=nullptr;
    size_t page=static_cast<size_t>(sysconf(_SC_PAGESIZE));
    std::vector<unsigned char> copy;
    ~llama_model(){
        if(src && src!=MAP_FAILED)munmap(src,page*3);
        if(cow && cow!=MAP_FAILED)munmap(cow,page*3);
    }
};
llama_model* llama_model_load_from_file(const char *name,llama_model_params mp){
    auto* m=new llama_model;
    if(mp.vocab_only)return m;
    const size_t pg=m->page;
    int fd=open(std::getenv("WRONG_SOURCE")?"other.bin":name,O_RDONLY);
    if(fd<0)throw std::runtime_error("fixture file");
    m->src=static_cast<unsigned char*>(mmap(nullptr,pg*3,PROT_READ,
                         std::getenv("SHARED")?MAP_SHARED:MAP_PRIVATE,fd,0));
    m->cow=static_cast<unsigned char*>(mmap(nullptr,pg*3,PROT_READ|PROT_WRITE,MAP_PRIVATE,fd,0));
    close(fd);
    if(m->src==MAP_FAILED || m->cow==MAP_FAILED)throw std::runtime_error("fixture mmap");
    m->cow[0]=33;
    m->copy.resize(3*pg);
    auto progress=[&](float p){return !mp.progress_callback || mp.progress_callback(p,mp.progress_callback_user_data);};
    auto copy=[&](size_t pos,size_t len){
        ggml_tensor t{m->copy.data()+pos,len};
        auto* source=std::getenv("WRITABLE")?m->cow:m->src;
        ggml_backend_tensor_set(&t,source+pos,0,len);
    };
    if(!progress(0))return nullptr;
    // Two half-page copies together cover page 0. The second also covers page 1.
    if(!std::getenv("SKIP_TRANSFER"))copy(0,pg/2);
    if(!progress(.25f))return nullptr;
    copy(pg/2,pg+pg/2);
    if(!progress(.5f))return nullptr;
    // Page 1 remains live because the backend borrows just one byte.
    ggml_tensor tensor{nullptr,1};
    ggml_backend_tensor_alloc(nullptr,&tensor,m->src+pg+19);
    m->alias=static_cast<unsigned char*>(tensor.data);
    if(!progress(.75f))return nullptr;
    copy(2*pg,pg);
    if(!progress(1))return nullptr;
    return m;
}
void llama_model_free(llama_model* m){
    if(m->src && (m->cow[0]!=33 || *m->alias!=5 || m->src[0]!=4 ||
                  m->copy[0]!=4 || m->copy[m->page]!=5 || m->copy.back()!=6))
        throw std::runtime_error("fixture source or private copy changed");
    delete m;
}
llama_model* llama_model_get_vocab(llama_model* m){return m;}
int llama_vocab_n_tokens(const llama_model*){return 12;}
int llama_tokenize(const llama_model*,const char*,int n,int* out,int,bool,bool){*out=1;return n;}
struct llama_context_params{
    int n_threads=4, n_threads_batch=4,n_ctx=512,n_batch=2048,n_ubatch=512,n_outputs_max=0;
    int type_k=15,type_v=15;
};
llama_context_params llama_context_default_params(){return {};}
int llama_model_meta_val_str(llama_model*,const char*,char* val,size_t){strcpy(val,"99");return 2;}
int llama_model_n_ctx_train(llama_model*){return 8192;}
llama_context_params* llama_init_from_model(llama_model*,llama_context_params cp){return new llama_context_params(cp);}
int llama_n_ctx(llama_context_params* p){return p->n_ctx;}
int llama_n_batch(llama_context_params* p){return p->n_batch;}
int llama_n_ubatch(llama_context_params* p){return p->n_ubatch;}
int llama_batch_get_one(int*,int){return 0;}
int llama_decode(llama_context_params*,int){return 0;}
float* llama_get_logits_ith(llama_context_params*,int){static float p[12]={1,2,3};return p;}
int llama_get_memory(llama_context_params*){return 0;}
void llama_memory_clear(int,bool){}
int llama_detokenize(const llama_model*,int*,int,char* s,int,bool,bool){*s='A';return 1;}
void llama_free(llama_context_params* p){delete p;}
