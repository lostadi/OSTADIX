"""Re-evaluate a complete auto_study series. No tuning on evaluation trials."""
import argparse, itertools, json, math, statistics
from pathlib import Path
from statistics import mean
from compare import margin, telemetry, GIB
from verify_auto import audit_arm, need, read, DIGESTS, PROMPT, PILOT
from auto_study import profile, orders

TIMES=('prefill','decode','total','wall')
MEM=('peak_model_cached','peak_host_occupied','peak_including_speculative','peak_worker_footprint','worker_read_bytes')
def interval_pair(a,b,ratio):
    delta=[math.log(x/y) if ratio else y-x for x,y in zip(a,b,strict=True)]
    center=mean(delta)
    v={'estimate':math.exp(center) if ratio else center,'wins':sum(x<y for x,y in zip(a,b))}
    if len(delta)>1:
        v['upper95' if ratio else 'lower95']=math.exp(center+margin(delta)) if ratio else center-margin(delta)
    return v

def analyze(d):
    protocol=read(d/'protocol.json')
    p=read(d/'profile.json')
    need(not protocol['smoke'] and protocol['model_sha']==DIGESTS,'model')
    need(protocol['orders']==[list(t) for t in orders] and 1<=protocol['blocks']<=24,'unregistered order')
    need(protocol['legacy_keep_bytes']>0 and protocol['steps']>=2,'reference')
    common={};workers=set();prev=0
    def arm(name,mode,pair,idx):
        nonlocal prev
        folder=d/name
        r=read(folder/'record.json')
        need((r['mode'],r['pair'],r['order'],r['prompt'],r['build_sha'])==
             (mode,pair,idx,PROMPT,protocol['build_sha']),'arm identity')
        need(len(r['steps'])==protocol['steps'] and r['hashes'][:2]==PILOT,'step count or pilot digest mismatch')
        result=audit_arm(folder,common,p if mode=='auto' else None)
        need(result['pilot_prefix_matches'],'historical prefix differs')
        uid=r['samples'][0]['pid'],r['samples'][0]['start_id']
        need(uid not in workers and r['before']['t_ns']>prev,'duplicate, overlap, or order')
        prev=r['after']['t_ns'];workers.add(uid)
        telemetry(r)
        ks=result['plan_keep_bytes']
        if mode in ('legacy','direct'):
            need(set(ks)==({protocol['legacy_keep_bytes']} if mode=='legacy' else {0}),'reference changed')
        else:
            need(len(set(ks[:-1]))==1 and ks[-1]==0,'unstable retention')
        stats=result['meter']
        row={k:stats[k]/GIB for k in MEM}
        row.update(prefill=r['seconds'][0],decode=mean(r['seconds'][1:]),total=sum(r['seconds']),
                   wall=r['elapsed'],kept=ks[0]/GIB,first_decode=r['seconds'][1],
                   peak_swapout_pages=stats['swapout_pages'],cache_probes=stats['probes'],
                   admission_occupied=(r['before']['ram']-r['before']['free'])/GIB,
                   prefill_read=r['steps'][0]['read_ns']/1e9,decode_read=mean(s['read_ns'] for s in r['steps'][1:])/1e9)
        return row,r
    _,direct=arm('cal-direct','direct',-1,0)
    _,legacy=arm('cal-legacy','legacy',-1,1)
    need(profile(direct,legacy,read(d/'probe.json'),p['layout_sha256'])==p,'calibration replay failed')
    rows=[]
    for b in range(protocol['blocks']):
        row={}
        for i,mode in enumerate(orders[b%6]):
            row[mode]=arm(f'{b:02d}-{mode}',mode,b,i)[0]
        rows.append(row)
    balanced=len(rows)%6==0
    def series(mode,key):
        return [r[mode][key] for r in rows]
    means={m:{k:mean(series(m,k)) for k in rows[0][m]} for m in ('direct','legacy','auto')}
    verdicts={}
    for base in ('direct','legacy'):
        v={k:interval_pair(series('auto',k),series(base,k),k in TIMES) for k in TIMES+MEM}
        v['no_slowdown_supported']=balanced and all(v[k]['upper95']<=1 for k in ('prefill','decode','total'))
        v['reduced_cache_supported']=balanced and v['peak_model_cached']['lower95']>0
        verdicts[base]=v
    return dict(blocks=len(rows),balanced=balanced,score_match=True,held_out_workers=len(rows)*3,
                calibration_workers=2,protocol=protocol,profile=p,means=means,auto_vs=verdicts,
                tokens=direct['tokens'],hashes=direct['hashes'],rows=rows,
                units='seconds, GiB. Auto / control paired geometric timing ratios and control minus auto mean memory differences. One-sided 95% Student bounds across blocks.')
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('folder',type=Path)
    args=parser.parse_args()
    print(json.dumps(analyze(args.folder),indent=2,allow_nan=False))
