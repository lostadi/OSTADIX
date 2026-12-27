// Transport and input checks only. All page analysis runs inside olangc's output.
'use strict';
const fs=require('fs'), path=require('path'), crypto=require('crypto');
const plan=JSON.parse(fs.readFileSync(path.join(__dirname,'mapping.json'),'utf8'));
const trace=JSON.parse(fs.readFileSync(0,'utf8'));
const bytes=Buffer.from(plan.wasm_hex,'hex');
const hash=crypto.createHash('sha256').update(bytes).digest('hex');
function check(b,m){if(!b) throw Error(m)}
check(hash===plan.pass_sha256 && plan.schema==='ostadix.mapping-retention/v1','compiler artifact mismatch');
const mod=new WebAssembly.Module(bytes);
check(WebAssembly.Module.imports(mod).length===0,'compiler pass has unexpected imports');
const pass=new WebAssembly.Instance(mod,{}).exports;
const {events,page_size,file_bytes}=trace;
check(pass.token_count()===plan.generate && (pass.file_size() >>> 0)===file_bytes && file_bytes===plan.file_bytes,'consumer or file changed');
function u32(v){return Number.isSafeInteger(v) && v>=0 && v<2**32}
check(u32(page_size) && Array.isArray(events) && events.length<=4096 &&
  events.every(a=>Array.isArray(a)&&a.length===3&&a.every(u32)),'bad transfer ABI');
const region=new DataView(pass.memory.buffer);
let i=pass.inputs();
for(const a of events) for(const n of a){region.setUint32(i,n,true);i+=4}
const n=pass.lower(page_size,events.length);
check(n>=0 && n<=131072,'compiler refused mapping facts');
const releases=[];
i=pass.outputs();
for(let j=0;j<n;j++,i+=12) releases.push([0,4,8].map(off=>region.getUint32(i+off,true)));
process.stdout.write(JSON.stringify({releases,core_sha256:hash}));
