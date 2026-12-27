from pathlib import Path
import subprocess,os,hashlib,json
root=Path(__file__).resolve().parent
ll=Path(os.environ.get("LLAMA_ROOT",Path.home()/"ostadix-voice/runtime/llama-cpp"))
libs=[ll/'build'/f for f in ('src/libllama.a','ggml/src/libggml.a','ggml/src/libggml-cpu.a','ggml/src/libggml-base.a')]
subprocess.run(['clang++','-std=c++17','-O3','-DNDEBUG','-I'+str(ll/'include'),'-I'+str(ll/'ggml/include'),
                'worker.cpp','-Wl,--start-group',*libs,'-Wl,--end-group','-ldl','-lm','-pthread','-o','worker'],cwd=root,check=True)
records={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in [*libs,ll/'include/llama.h',root/'page_hint.h',root/'worker.cpp',root/'worker']}
(root/'build.json').write_text(json.dumps(records,indent=2)+'\n')
print(json.dumps(records))
