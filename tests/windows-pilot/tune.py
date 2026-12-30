"""Compare two inspection budgets with identical protections and separate holdout inputs."""
from loopback import Pilot, options, policy, require, save
from cases import cases, controls
import copy

def main():
    args=options('Evaluate a scoped detection-only candidate on synthetic benign traffic')
    original=policy()
    revised=copy.deepcopy(original)
    revised['advanced']['inspectionBytes']=96*1024
    require(original['advanced']['inspectionBytes']==65536,'Unexpected baseline limit')
    # A second candidate removes the two synthetic pilot rules after the comparison.
    candidate=copy.deepcopy(revised)
    candidate['advanced']['rules']=[]
    profiles={'BaseDetect':original,'BaseBlock':dict(original,mode='block'),
              'TestDetect':revised,'TestBlock':dict(revised,mode='block'),
              'CleanDetect':candidate,'CleanBlock':dict(candidate,mode='block')}
    detail=[]
    summary=[]
    checks=[]
    with Pilot(args.proxy,profiles) as app:
        for split,held in [('calibration',False),('holdout',True)]:
            batch=cases(held)
            for site in profiles:
                rows=[]
                for label,method,target,body,media in batch:
                    result=app.send(site,method,target,body,media)
                    rows.append(dict(split=split,id=label,bodyBytes=len(body or b''),**result))
                detail.extend(rows)
                summary.append(dict(split=split,site=site,requests=len(rows),
                        flagged=sum(bool(r['rule']) for r in rows),
                        signatureMatches=sum((r['rule'] or '').startswith('crs.') for r in rows),
                        budgetFindings=sum(r['rule']=='inspectionLimit' for r in rows),
                        blocked=sum(r['blocked'] for r in rows),backendCalls=sum(r['backendCalls'] for r in rows)))
                print(summary[-1],flush=True)
        for site in profiles:
            for label,method,target,body,media in controls():
                # The clean candidate intentionally excludes the two synthetic marker rules.
                result=app.send(site,method,target,body,media)
                checks.append(dict(id=label,**result))
        info=app.info()
        report=app.api('waf/report')['entries']
        require(sum(r['detections']+r['blocks'] for r in report)==sum(bool(r['rule']) for r in detail+checks),
                'Security report did not reconcile with the traffic history')
    save(args.output/'tuning-summary.json',dict(platform=info,results=summary,report=report))
    save(args.output/'benign.json',detail)
    save(args.output/'controls.json',checks)
    for row in detail:
        expected='inspectionLimit' if row['site'].startswith('Base') and row['bodyBytes']>65536 else None
        require(row['rule']==expected and row['blocked']==(row['site'].endswith('Block') and expected is not None),
                'Unexpected result on benign data. Review the evidence before tuning')
        if row['blocked']: require(row['status']==413,'Wrong block reason')
    for row in checks:
        name=row['id']
        rule,score,status={'marker-below':('custom.PilotQuery',3,None),'marker-block':('custom.PilotBody',5,403),
              'invalid-json':('invalidBody',None,400),'unsupported-media':('unsupportedBody',None,415),
              'over-budget':('inspectionLimit',None,413)}[name]
        if name.startswith('marker-') and row['site'].startswith('Clean'):
            rule,score,status=None,None,None
        block=row['site'].endswith('Block') and status is not None
        require((row['rule'],row['score'],row['blocked'])==(rule,score,block) and (not block or row['status']==status),
                'Control mismatch: '+row['site']+' '+name)
    save(args.output/'tuned-pilot-site.json',dict(waf=revised))
    save(args.output/'candidate-site.json',dict(waf=candidate))
    print('PASS',len(detail),'benign observations and',len(checks),'controls')
if __name__=='__main__':
    main()
