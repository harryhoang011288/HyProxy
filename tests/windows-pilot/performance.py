"""A fixed-size, loopback-only HyProxy comparison. No external targets."""
import concurrent.futures
import contextlib
import json
import math
import statistics
import threading
import time
import psutil
from loopback import Pilot, LOOP, HTTPConnection, headers, options, policy, require, save

MODES = ['Off','Basic','Detect','Block']
COUNT, REPEATS = 640, 4
BODY = json.dumps({'status':'published','page':15,'note':'Quarterly revenue by region. '*24}).encode()

def quantile(values,p):
    return round(sorted(values)[math.ceil(p*len(values))-1],3)

def perform(client,site,index):
    if index%2:
        client.request('POST','/reports',BODY,headers(site,'application/json'))
    else:
        client.request('GET','/reports?category=summary&page=2',headers=headers(site))
    reply = client.getresponse()
    data = reply.read()
    require(reply.status==(201 if index%2 else 200) and data==b'{"reports":42}' and
            reply.getheader('X-Test-Origin')=='fixture',f'Bad {site} response {reply.status}')

def rss(proc):
    return round(proc.memory_info().rss/1048576,1)

def cpu(proc):
    t=proc.cpu_times()
    return t.user+t.system

def sample(app,proc,site,clients,run):
    gate=threading.Barrier(clients+1,timeout=60)
    def visitor(k):
        with contextlib.closing(HTTPConnection(LOOP,app.port,timeout=60)) as conn:
            for i in range(4): perform(conn,site,i)
            gate.wait()
            gate.wait()
            times=[]
            for i in range(COUNT//clients):
                start=time.perf_counter_ns()
                perform(conn,site,i+k)
                times.append((time.perf_counter_ns()-start)/1e6)
            return times, time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
        jobs=[pool.submit(visitor,k) for k in range(clients)]
        gate.wait()
        before=app.origin.count
        used=cpu(proc)
        peaks=[rss(proc)]
        start=time.perf_counter()
        gate.wait()
        while not all(job.done() for job in jobs):
            peaks.append(rss(proc))
            time.sleep(.025)
        end=max(job.result()[1] for job in jobs)
        cost=cpu(proc)-used
        times=[t for job in jobs for t in job.result()[0]]
    require(len(times)==COUNT and app.origin.count-before==COUNT,'Measured request count mismatch')
    return dict(mode=site,clients=clients,trial=run,requests=COUNT,seconds=end-start,
                rps=round(COUNT/(end-start),1),cpuSeconds=round(cost,3),sampledPeakMiB=max(peaks),
                latencyMs=[round(t,5) for t in times])

def main():
    args=options('Local WAF mode comparison')
    basic=dict(allowedMethods=['GET','POST'],maxUrlBytes=8192,maxHeaderBytes=32768,maxBodyBytes=1048576)
    test=policy()
    policies={'Off':None,'Basic':dict(basic,mode='block'),'Detect':dict(basic,**test),
              'Block':dict(basic,**{**test,'mode':'block'})}
    trials=[]
    with Pilot(args.proxy,policies,capture=False) as app:
        proc=psutil.Process(app.proc.pid)
        with contextlib.closing(HTTPConnection(LOOP,app.port,timeout=60)) as conn:
            for s in ['Off','Basic']:
                for i in range(20): perform(conn,s,i)
            prior=rss(proc)
            start=time.perf_counter()
            perform(conn,'Detect',0)
            cold=round((time.perf_counter()-start)*1000,2)
            for s in ['Detect','Block']:
                for i in range(20): perform(conn,s,i)
        # Prepare each request path, then rotate mode order to limit the influence of tiered JIT.
        for s in MODES:
            with contextlib.closing(HTTPConnection(LOOP,app.port,timeout=60)) as conn:
                for i in range(256): perform(conn,s,i)
        warm=rss(proc)
        print('First CRS GET in ms',cold,'RSS before and after in MiB',prior,warm,flush=True)
        for k in range(REPEATS):
            for n in ([1,4] if k%2==0 else [4,1]):
                for site in MODES[k:]+MODES[:k]:
                    row=sample(app,proc,site,n,k+1)
                    trials.append(row)
                    print('Trial',k+1,n,site,row['rps'],'rps',flush=True)
        expected=81+256*len(MODES)+sum(r['requests']+4*r['clients'] for r in trials)
        require(expected==app.origin.count,'Dispatch mismatch')
        for _ in range(200):
            live=app.api('live?after='+str(expected-1))
            if live['requests'] and live['requests'][-1]['id']==expected and live['inProgress']==0: break
            time.sleep(.05)
        else:
            raise RuntimeError('Outstanding visitor requests')
        events=app.api('waf/report')['entries']
        info=app.info()
    results=[]
    for n in (1,4):
        for site in MODES:
            group=[r for r in trials if r['clients']==n and r['mode']==site]
            values=[t for r in group for t in r['latencyMs']]
            seconds=sum(r['seconds'] for r in group)
            results.append(dict(mode=site,clients=n,requests=len(values),
                rps=round(len(values)/seconds,1),medianTrialRps=round(statistics.median(r['rps'] for r in group),1),
                p50Ms=quantile(values,.5),p95Ms=quantile(values,.95),p99Ms=quantile(values,.99),
                proxyCpuMsPerRequest=round(1000*sum(r['cpuSeconds'] for r in group)/len(values),3),
                sampledPeakMiB=max(r['sampledPeakMiB'] for r in group)))
    result=dict(platform=info,comparison=results,firstCrsGetMs=cold,beforeCrsMiB=prior,afterWarmupMiB=warm,
        successfulMeasuredRequests=sum(r['requests'] for r in results),totalBackendCallsIncludingWarmups=expected,
        wafEventsIncludingWarmups=events,postBytes=len(BODY),policies=policies)
    save(args.output/'performance.json',result)
    save(args.output/'trials.json',trials)
    for row in results: print(row)
    print('Security findings including warmup',events)
if __name__=='__main__':
    main()
