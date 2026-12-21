"""Instrument a disposable copy of llama.cpp at 254b177307b14d055bbe4c050c9c441a1e06d8a4."""
import sys
from pathlib import Path
root=Path(sys.argv[1])/'src'
def hook(name,signature,at,insert):
    file=root/name
    body=file.read_text()
    prefix='extern "C" void '+signature+';\n'
    if prefix in body and insert in body:
        return
    if body.count(at)!=1:raise ValueError('unexpected llama.cpp version '+name)
    file.write_text(prefix+body.replace(at,insert+'\n'+at))
hook('llama-mmap.cpp','ow_mapping(void*,int,unsigned long)',
     '        // page-aligned madvise over [beg, end), clamped to the file',
     '        ow_mapping(addr,fd,file->size());\n        prefetch = 0;')
hook('llama-context.cpp','ow_graph(void*)',
     '    auto status = ggml_backend_sched_graph_compute_async(sched.get(), gf);',
     '    ow_graph(gf);')
# Use the same bounded Metal weights in both arms. Keep each temporary buffer
# alive through GPU completion, including unretained command references.
def change(file,marker,repl):
    path=root.parent/'ggml/src/ggml-metal'/file
    src=path.read_text()
    if repl in src:return
    if src.count(marker)!=1:raise ValueError('unexpected source '+file)
    path.write_text(src.replace(marker,repl))
dev='ggml-metal-device.m'
sig='ggml_metal_buffer_t ggml_metal_buffer_map(ggml_metal_device_t dev, void * ptr, size_t size, size_t max_tensor_size) {'
change(dev,sig,'''extern int ow_owned(const void *, size_t);
extern void ow_read(const void *, void *, size_t);
static NSMutableDictionary *ow_pending;
static uint64_t ow_bytes;
void ow_done(void) {
    @synchronized([NSMutableDictionary class]) {
        [ow_pending removeAllObjects];
        ow_bytes=0;
    }
}
static struct ggml_metal_buffer_id ow_stage(ggml_metal_buffer_t buf, const struct ggml_tensor * t) {
    @autoreleasepool {
        @synchronized([NSMutableDictionary class]) {
            size_t size=ggml_nbytes(t);
            if (!size || size>(1ULL<<30) || !ow_owned(t->data,size)) abort();
            if (!ow_pending) ow_pending=[[NSMutableDictionary alloc] init];
            NSString *key=[NSString stringWithFormat:@"%p-%zu", t->data, size];
            id<MTLBuffer> b=[ow_pending objectForKey:key];
            if (!b) {
                ow_bytes+=size;
                if (ow_bytes>(2ULL<<30)) abort();
                b=[buf->dev->mtl_device newBufferWithLength:((size+255)&~(size_t)255)
                    options:MTLResourceStorageModeShared];
                if (!b || !b.contents) abort();
                ow_read(t->data,b.contents,size);
                [ow_pending setObject:b forKey:key];
                [b release];
            }
            return (struct ggml_metal_buffer_id){b,0};
        }
    }
}
'''+sig)
key='    res->owned = false;\n\n    res->n_buffers = 0;'
change(dev,key,key+'\n    if (ow_owned(ptr,size)) return res;')
key='    // find the view that contains the tensor fully'
change(dev,key,'''    if (!buf->owned && !buf->n_buffers && ow_owned(buf->all_data,buf->all_size)) {
        return ow_stage(buf,t);
    }
'''+key)
ctx='ggml-metal-context.m'
change(ctx,'void ggml_metal_synchronize(ggml_metal_t ctx) {','extern void ow_completed(double);\nvoid ggml_metal_synchronize(ggml_metal_t ctx) {')
key='            MTLCommandBufferStatus status = [cmd_buf status];\n            if (status != MTLCommandBufferStatusCompleted) {'
path=root.parent/'ggml/src/ggml-metal'/ctx
s=path.read_text()
if 'ow_completed([cmd_buf' not in s:
    if key not in s:raise ValueError('Metal status')
    s=s.replace(key,'''            MTLCommandBufferStatus status = [cmd_buf status];
            if (status == MTLCommandBufferStatusCompleted) {
                ow_completed([cmd_buf GPUEndTime]-[cmd_buf GPUStartTime]);
            }
            if (status != MTLCommandBufferStatusCompleted) {
                abort();''')
    path.write_text(s)
# Preserve virtual-address identity for the lifetime of the model.
path=root/'llama-mmap.cpp'
src=path.read_text()
old='void unmap_fragment(size_t first, size_t last) {\n        int page_size = sysconf(_SC_PAGESIZE);'
new=old.replace('        int page_size','        if (addr != MAP_FAILED) return; // No address reuse during graph analysis.\n        int page_size')
if new not in src:
    if src.count(old)!=1:raise ValueError('unexpected mmap')
    path.write_text(src.replace(old,new))
