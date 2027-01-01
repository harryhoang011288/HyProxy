"""Synthetic local workflows. Evaluation cases use different data from the tuning cases."""
import json
from urllib.parse import urlencode

def cases(held_out=False):
    result=[]
    def get(label,route,params):
        result.append((label,'GET',route+'?'+urlencode(params),None,None))
    def post(label,path,body,media='application/json'):
        result.append((label,'POST',path,body,media))
    def add_json(label,path,fields):
        post(label,path,json.dumps(fields,ensure_ascii=False).encode('utf-8'))
    for i,q in enumerate(([
        'Dvořák', "L'Oréal", 'C++ reference', 'Acme & Partners', '5% savings',
        'Seattle / Tacoma', 'Q1: sales (net)', 'Größe 48', 'river+trail', '08:45–17:15',
        'reserved #12', '12.5 kg', 'chair? blue', '2 < 8', '会議室', 'sales@example.test'
    ] if held_out else [
        "O'Connor", 'Bánh mì', 'C# manual', 'Health & wellness', '20% off',
        'A/B comparison', 'Q4 totals (local)', 'Smörgåsbord', 'hot+cold', '09:30–12:00',
        'order #68', '3.14 liters', 'size? medium', '5 > 3', '東京', 'mail@example.test'
    ])):
        get('search-'+str(i+1),'/search',{'q':q,'page':2 if held_out else 1})
    for i in range(4):
        value = (200 if held_out else 100)+i
        get(f'filter-{i+1}','/reports',[('team','A'),('team','B'),('project',value),('order','name:asc')])
        add_json(f'order-{i+1}','/orders',{'items':[{'sku':f'blue-{value}','qty':3}], 'note':'Leave at reception', 'approved':False})
        post(f'form-{i+1}','/contact',urlencode({'name':"D'Angelo" if held_out else "O'Brien",
             'reference':value,'phone':'+1 202 555 0110','message':'AM & PM?'}).encode(),'application/x-www-form-urlencoded')
    for i,markup in enumerate(([
        '<h2>Workshop agenda</h2>', '<p>Budget <strong>revised</strong></p>', '€45 · 2 × 3',
        'SELECT author FROM library', '2026-10-31T01:30:00Z', 'City: Kraków'
    ] if held_out else [
        '<h1>Team notes</h1>', '<p>Title in <em>italics</em></p>', '£23 · 5 × 7',
        'SELECT title FROM books', '2026-12-01T10:30:00Z', 'City: São Paulo'
    ])):
        add_json(f'lesson-{i+1}','/learning/notes',{'subject':'study','text':markup})
    for i,size in enumerate([1024,32768,72000,96000] if held_out else [2048,16384,70000,91000]):
        boundary='HyProxyFixture2026'
        body=(f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="report-{i}.txt"\r\n'
              'Content-Type: text/plain\r\n\r\n').encode()+b'A'*size+f'\r\n--{boundary}--\r\n'.encode()
        post(f'attachment-{i+1}','/reports/upload',body,'multipart/form-data; boundary='+boundary)
    return result

def controls():
    return [
        ('marker-below','GET','/reports?category=monthly-preview',None,None),
        ('marker-block','POST','/reports',b'{"status":"draft-preview"}','application/json'),
        ('invalid-json','POST','/reports',b'{"status":','application/json'),
        ('unsupported-media','POST','/uploads',b'opaque','application/octet-stream'),
        ('over-budget','POST','/reports',b'x'*132000,'text/plain')
    ]
