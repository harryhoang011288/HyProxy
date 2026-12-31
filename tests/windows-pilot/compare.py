"""Paired same-process comparison of the inspection budgets on identical small requests."""
import contextlib
import copy
import json
import statistics
import psutil
from loopback import Pilot,LOOP,HTTPConnection,options,save,require
from performance import perform,sample,quantile

def main():
    args=options('Alternating 64/96 KiB comparison in Detect mode')
    waf=json.loads((args.output.parent/'tuning/candidate-site.json').read_text(encoding='utf-8'))['waf']
    before=copy.deepcopy(waf)
    before['advanced']['inspectionBytes']=65536
    require(waf['mode']=='detect' and waf['advanced']['inspectionBytes']==98304,'Unexpected policy')
    settings={'OriginalLimit':before,'RevisedLimit':waf}
    trials=[]
    with Pilot(args.proxy,settings,capture=False) as app:
        info=app.info()
        proc=psutil.Process(app.proc.pid)
        for site in settings:
            with contextlib.closing(HTTPConnection(LOOP,app.port,timeout=60)) as c:
                for i in range(128): perform(c,site,i)
            sample(app,proc,site,4,0)
        for k in range(8):
            for site in list(settings)[::1 if k%2==0 else -1]:
                t=sample(app,proc,site,4,k+1)
                trials.append(t)
                print(k+1,site,t['rps'],flush=True)
        require(app.origin.count==256+18*(640+16),'Incorrect origin count')
        require(not app.completed_report(app.origin.count),'Unexpected WAF event')
    summary=[]
    for site in settings:
        group=[t for t in trials if t['mode']==site]
        times=[x for t in group for x in t['latencyMs']]
        summary.append(dict(site=site,requests=len(times),rps=round(len(times)/sum(t['seconds'] for t in group),1),
               p50Ms=quantile(times,.50),p95Ms=quantile(times,.95),p99Ms=quantile(times,.99),
               minimumBatchRps=min(t['rps'] for t in group),maximumBatchRps=max(t['rps'] for t in group)))
    rates={site:[t['rps'] for t in trials if t['mode']==site] for site in settings}
    ratios=[b/a for a,b in zip(rates['OriginalLimit'],rates['RevisedLimit'])]
    result=dict(platform=info,clients=4,comparison=summary,
                revisedVsOriginalPercentByPair=[round(100*(r-1),1) for r in ratios],
                medianPairedChangePercent=round(100*(statistics.median(ratios)-1),1))
    save(args.output/'paired.json',result)
    save(args.output/'trials.json',trials)
    print(result)
if __name__=='__main__':
    main()
