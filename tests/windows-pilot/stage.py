"""Exercise a private two-site instance with isolated settings, fake data and no real services."""
from loopback import Pilot, as_json, options, policy, require, save
from collections import Counter
import csv
import io
import time

def main():
    args = options('Local staging rehearsal')
    with Pilot(args.proxy, {'Pilot':policy(),'Control':None},csv=True) as app:
        rows=[]
        def check(site,step,method,target,body=None,rule=None,score=None,blocked=False):
            result=app.send(site,method,target,body,'application/json' if body else None)
            require((result['rule'],result['score'],result['blocked'])==(rule,score,blocked),
                    f'{step} had an unexpected result {result}')
            rows.append(dict(step=step,**result))

        query='/reports?category=monthly-preview'
        body=b'{"status":"draft-preview","report":28}'
        for site in ['Pilot','Control']:
            match = site=='Pilot'
            check(site,'clean query','GET','/reports?category=summary')
            check(site,'clean JSON','POST','/reports',b'{"status":"normal"}')
            check(site,'marked query','GET',query,rule='custom.PilotQuery' if match else None,score=3 if match else None)
            check(site,'marked JSON','POST','/reports',body,'custom.PilotBody' if match else None,5 if match else None)
        original=app.api('config')
        def change(mode):
            cfg=app.api('config')
            cfg['config']['sites'][0]['waf']['mode']=mode
            return app.api('config',dict(config=cfg['config'],basedOn=cfg['version']),'PUT')['version']
        changed=change('block')
        require(changed!=original['version'],'Policy version did not advance')
        check('Pilot','below threshold','GET',query,rule='custom.PilotQuery',score=3)
        check('Pilot','threshold block','POST','/reports',body,'custom.PilotBody',5,True)
        check('Control','control during block','POST','/reports',body)
        require(change('detect')==original['version'],'Original configuration did not return')
        check('Pilot','after rollback','POST','/reports',body,'custom.PilotBody',5)
        report=app.completed_report(len(rows))
        require(sum(r['detections'] for r in report)==4 and sum(r['blocks'] for r in report)==1,'Counter mismatch')
        events=[e for e in app.api('events') if e['id']==212]
        require(len(events)==5,'Expected one event per WAF finding')
        for _ in range(100):
            files=[f.read_text(encoding='utf-8-sig') for f in app.work.rglob('traffic-*.csv')]
            records=[r for text in files for r in csv.DictReader(io.StringIO(text))]
            if len(records)>=12 and all(r.get('denial_reason') is not None for r in records): break
            time.sleep(.1)
        require(len(records)==12 and sum(r.get('denial_reason')=='waf' for r in records)==1,'Incomplete CSV')
        # Match actions, rules, scores and sites irrespective of CSV rotation or event order.
        findings=Counter()
        for row in rows:
            if row['rule']:
                action='block' if row['blocked'] else 'detect'
                detail=f"WAF {action} {row['rule']} score {row['score']}"
                findings[detail,row['site']]+=1
        csv_findings=Counter((r['detail'],r['site']) for r in records if r['detail'].startswith('WAF '))
        require(csv_findings==findings,'CSV findings differ from Traffic')
        expected=Counter({f'{detail} on "{site}"':n for (detail,site),n in findings.items()})
        actual=Counter(e['message'].partition(' (settings ')[0] for e in events)
        require(actual==expected,'Event 212 findings differ from Traffic')
        logs=as_json([app.api('live')['requests'],report,events])+''.join(files)
        require(all(value not in logs for value in ('monthly-preview','draft-preview')),'Marker found in logs')
        require(app.origin.count==11,'Wrong origin count')
        result=dict(platform=app.info(),mode='isolated loopback HTTP',requests=rows,
                    backendCalls=app.origin.count,securityReport=report,redactionPassed=True,
                    originalPolicyRestored=True,eventCount=len(events),csvRows=12)
    save(args.output/'stage.json',result)
    print('PASS: 12 requests, 11 dispatches, 4 detections, 1 block and rollback')
if __name__=='__main__':
    main()
