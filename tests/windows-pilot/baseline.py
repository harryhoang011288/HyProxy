from cases import cases
from loopback import Pilot,options,policy,save
args=options('Profile the initial pilot policy against synthetic tuning inputs')
with Pilot(args.proxy,{'Pilot':policy()}) as app:
    rows=[]
    for label,method,target,body,media in cases(False):
        result=app.send('Pilot',method,target,body,media)
        rows.append(dict(id=label,bodyBytes=len(body or b''),**result))
        if result['rule']: print(label,result,flush=True)
    print(len(rows),'tuning cases')
save(args.output/'baseline.json',rows)
