// Fixture ABI only. No real model or third-party library is required.
#pragma once
#include <cstddef>
struct ggml_tensor {void *data; size_t size;};
using ggml_backend_buffer_t=void*;
enum ggml_status {GGML_STATUS_SUCCESS,GGML_STATUS_FAILURE};
inline size_t ggml_nbytes(ggml_tensor* t){return t->size;}
extern "C" void ggml_backend_tensor_set(ggml_tensor*,const void*,size_t,size_t);
extern "C" enum ggml_status ggml_backend_tensor_alloc(ggml_backend_buffer_t,ggml_tensor*,void*);
