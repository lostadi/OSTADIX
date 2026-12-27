// Distinct object file so --wrap intercepts the worker's unresolved references.
#include "ggml-backend.h"
#include <cstring>

void ggml_backend_tensor_set(ggml_tensor* t,const void* src,size_t offset,size_t bytes){
    std::memcpy(static_cast<unsigned char*>(t->data)+offset,src,bytes);
}
ggml_status ggml_backend_tensor_alloc(ggml_backend_buffer_t,ggml_tensor* t,void* ptr){
    t->data=ptr;
    return GGML_STATUS_SUCCESS;
}
