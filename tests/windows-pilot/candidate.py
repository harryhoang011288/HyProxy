"""Final 96 KiB candidate. Verify multipart byte boundaries, then measure accepted small HTTP requests."""
from loopback import Pilot, options, save, require, LOOP, HTTPConnection
from performance import sample, quantile, perform, rss
import contextlib
import json
import psutil

def main():
    args=options('Confirm the detection-only pilot candidate and its blocking behavior')
    policy=json.loads((args.output.parent/'tuning'/'candidate-site.json').read_text(encoding='utf-8'))['waf']
    require(policy['mode']=='detect' and policy['advanced']['coreRuleSet'] and
            policy['advanced']['threshold']==5 and not policy['advanced']['rules'],'Unexpected candidate')
    limit=policy['advanced']['inspectionBytes']
    require(limit==98304,'Expected 96 KiB including multipart framing')
    modes={'CandidateDetect':policy,'CandidateBlock':dict(policy,mode='block')}
    checked=[]
    trials=[]
    with Pilot(args.proxy,modes) as app:
        for site in modes:
            for size in [limit-1,limit,limit+1]:
                prefix=(b'--FixtureBoundary\r\nContent-Disposition: form-data; name="item"; filename="example.txt"\r\n'
                        b'Content-Type: text/plain\r\n\r\n')
                suffix=b'\r\n--FixtureBoundary--\r\n'
                body=prefix+b'Z'*(size-len(prefix)-len(suffix))+suffix
                r=app.send(site,'POST','/reports/upload',body,'multipart/form-data; boundary=FixtureBoundary')
                require(r['rule']==('inspectionLimit' if size>limit else None),'Wrong limit action')
                block=size>limit and site=='CandidateBlock'
                require(r['blocked']==block and r['status']==(413 if block else 201),'Wrong limit response')
                checked.append(dict(bodyBytes=size,**r))
        require(app.origin.count==5,'Unexpected origin count')
        app.origin.capture=False
        proc=psutil.Process(app.proc.pid)
        for site in modes:
            with contextlib.closing(HTTPConnection(LOOP,app.port,timeout=60)) as client:
                for i in range(256): perform(client,site,i)
        for k in range(4):
            for site in list(modes)[::1 if k%2==0 else -1]:
                row=sample(app,proc,site,4,k+1)
                trials.append(row)
                print(k+1,site,row['rps'],flush=True)
        require(app.origin.count==5+512+sum(r['requests']+16 for r in trials),'Unexpected dispatch total')
        # The rejected boundary request has a Traffic row but no backend call.
        events=app.completed_report(app.origin.count + 1)
        require(len(events)==2 and all(r['rule']=='inspectionLimit' for r in events) and
                sum(r['detections'] for r in events)==1 and sum(r['blocks'] for r in events)==1,
                'Unexpected WAF findings during candidate verification')
        info=app.info()
    table=[]
    for site in modes:
        group=[row for row in trials if row['mode']==site]
        times=[x for row in group for x in row['latencyMs']]
        table.append(dict(mode=site,clients=4,requests=len(times),
                  rps=round(len(times)/sum(row['seconds'] for row in group),1),
                  p50Ms=quantile(times,.5),p95Ms=quantile(times,.95),p99Ms=quantile(times,.99),
                  sampledPeakMiB=max(row['sampledPeakMiB'] for row in group)))
    save(args.output/'candidate-check.json',dict(platform=info,checks=checked,comparison=table))
    save(args.output/'trials.json',trials)
    print(table)
if __name__=='__main__':
    main()
