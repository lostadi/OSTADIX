// Independent byte-interval oracle. No backend or optimization strategy is assumed.
'use strict';
const assert=require('assert'), fs=require('fs'), path=require('path');
const p=JSON.parse(fs.readFileSync(path.join(__dirname,'mapping.json'),'utf8'));
const bytes=Buffer.from(p.wasm_hex,'hex');
const mod=new WebAssembly.Module(bytes);
assert(!WebAssembly.Module.imports(mod).length);
const a=new WebAssembly.Instance(mod,{}).exports;
assert.equal(a.file_size(),p.file_bytes);
const i=new DataView(a.memory.buffer);
function lower(e,page){
  let x=a.inputs();
  for(const row of e)for(const v of row){i.setUint32(x,v,true);x+=4}
  const n=a.lower(page,e.length);
  if(n<0)return null;
  const rows=[];
  for(let k=0;k<n;k++){
    let at=a.outputs()+12*k;
    rows.push([0,4,8].map(d=>i.getUint32(at+d,true)));
  }
  return rows;
}
// Check each test page byte for byte. Only pages with full copy coverage
// and no outstanding borrow may appear, exactly once at their last read.
function oracle(e,page){
  const max=Math.max(...e.map(x=>x[1]+x[2]));
  const out=[];
  for(let off=0;off+page<=max;off+=page){
    let bits=new Uint8Array(page),borrow=false,last=-1;
    e.forEach(([kind,start,len],idx)=>{
      if(start<off+page && start+len>off){
        if(kind===2)borrow=true;
        else {bits.fill(1,Math.max(0,start-off),Math.min(page,start+len-off));last=idx}
      }
    });
    if(borrow||bits.indexOf(0)!==-1)continue;
    let prev=out[out.length-1];
    if(prev && prev[0]===last && prev[1]+prev[2]===off)prev[2]+=page;
    else out.push([last,off,page]);
  }
  return out.sort((x,y)=>x[0]-y[0]||x[1]-y[1]);
}
let seed=20261221;
const rand=n=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return Math.floor(seed/4294967296*n)};
let count=0;
for(const page of [4096,16384,65536]){
  for(let r=0;r<160;r++){
    const events=[];
    for(let j=0;j<2+rand(16);j++)events.push([rand(5)===0?2:1,rand(5*page),1+rand(page*3)]);
    assert.deepStrictEqual(lower(events,page),oracle(events,page));count++;
  }
  for(const e of [[[1,0,2*page],[2,7,5],[1,0,2*page]],[[1,0,2*page],[1,page-2,4]],
    [[1,0,page/2],[1,page/2,page/2]],[[1,1,page-1]],[[2,0,page]],[[1,p.file_bytes-1,1]]]){
    const expected=e[0][1]===p.file_bytes-1?[]:oracle(e,page);
    assert.deepStrictEqual(lower(e,page),expected);count++;
  }
}
for(const e of [[],[[0,0,4096]],[[1,p.file_bytes,1]],[[1,0,0]],[[1,4294967295,2]]])assert.strictEqual(lower(e,4096),null);
assert.strictEqual(lower([[1,0,4096]],4200),null);
console.log('PASS',count,'byte-coverage checks, 6 rejected inputs, no imports');
