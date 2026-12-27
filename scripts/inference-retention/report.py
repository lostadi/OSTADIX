"""Check recorded worker results against the compiled plan and report paired effects."""
import json
from pathlib import Path
import sys
from bench import check, sha, summarize_runs, validate


def report(path):
    t = json.loads(path.read_text())
    plan = t['compiled']
    policies = t['policies']
    check(sha(path.parent/'plan.json') == t['plan_sha256'] and
          json.loads((path.parent/'plan.json').read_text())==plan, 'plan mismatch')
    meta = {k:plan[k] for k in ('backend','model_sha256','worker_sha256',
                                 'prompts_sha256','generate','observed')}
    validate(plan,meta,policies)
    check(t['repeats'] == len(t['runs']) and t['threads']==1, 'trial count')
    check([json.loads(x) for x in (path.parent/'pairs.jsonl').read_text().splitlines()]
          == t['runs'], 'pair log mismatch')
    ref = {}
    for i, rec in enumerate(t['runs']):
        j = i % len(plan['observed'])
        check(i==rec['index'] and j==rec['prompt_id'] and sorted(rec['order'])==sorted(policies)
              and set(rec['samples'])==set(policies),'wrong block')
        for name,s in rec['samples'].items():
            choice = plan['schedules'][j]['plans'][name]
            key = (s['logit_sha256'],s['tokens'])
            check(len(key[0])==64 and len(key[1])==plan['generate'] and
                  ref.setdefault(j,key)==key, 'score or token mismatch')
            check(s['actual_shape'][0]==choice['shape'][0] and s['prompt']==meta['observed'][j]['prompt']
                  and min(s['actual_shape'][1:])>=s['prompt'] and s['steps']==plan['generate']-1
                  and (s['advice_calls']>0)==(choice['load']=='trim'), 'plan or input mismatch')
            check(s['cpu']==t['cpu'] and s['threads']==1 and
                  (s.get('sampled_masks',0)>0 or s.get('affinity_checks')==2*plan['generate']+3),
                  'placement evidence')
    summaries, selection = summarize_runs(t['runs'], policies)
    check(summaries==t['summaries'] and selection==t['strict_selection'], 'summary mismatch')
    print('PASS',len(t['runs'])*len(policies),'runs on CPU',t['cpu'],
          'with equal token IDs and full FP32 score digests within each prompt.')
    for label,v in summaries.items():
        a,b = v['baseline'],v['optimized']
        print(label.replace('__',' -> '))
        print('  mean peak RSS saved %.2f MiB (%.2f%%), end anonymous %.2f, file %.2f MiB' %
              (v['mean_saved_mib'],v['mean_saved_pct'],v['mean_saved_anon_mib'],v['mean_saved_file_mib']))
        print('  median decode %.2f -> %.2f tok/s, setup %.1f -> %.1f ms' %
              (a['decode_tps'],b['decode_tps'],a['setup_ms'],b['setup_ms']))
        print('  latency upper 95% ratios (prefill, decode, total):',
              ' '.join('%.4f'%r['upper95_ratio'] if r['upper95_ratio'] else 'n/a'
                       for r in v['ratios'].values()))
        print('  strict warm',v['strict_speed'],'also passes setup',v['strict_including_setup'])
    print('Selected for warm inference',json.dumps(selection))
    print('Evidence',path)


if __name__=='__main__':
    report(Path(sys.argv[1]))
