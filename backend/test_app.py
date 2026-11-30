import os,tempfile
os.environ['DATABASE_URL']='sqlite:///'+tempfile.mktemp(suffix='.db')
os.environ['JWT_SECRET']='test-only-secret-32-characters-long'
from fastapi.testclient import TestClient
from main import app,Session,Employee,Device,Subscription,Account,Usage,password_hash
import pytest
client=TestClient(app)
@pytest.fixture
def admin():
 r=client.post('/api/login',json={'email':'admin@example.com','password':'AdminDemo2026!'})
 assert r.status_code==200
 return {'Authorization':'Bearer '+r.json()['token']}
@pytest.fixture
def employee():
 r=client.post('/api/login',json={'email':'employee02@example.com','password':'EmployeeDemo2026!'})
 return {'Authorization':'Bearer '+r.json()['token']}
def test_cost_conservation_and_entitlements(admin):
 c=client.get('/api/reports/costs',headers=admin).json()
 assert c['USD']['total_cents']==15000
 assert c['CNY']['total_cents']==19900
 assert c['USD']['people']['2']==3500
 for v in c.values():assert sum(v['people'].values())==sum(v['tools'].values())==v['total_cents']
def test_employee_scope_and_forbidden_routes(employee):
 assert {x['id'] for x in client.get('/api/accounts',headers=employee).json()}=={1,3}
 assert {x['id'] for x in client.get('/api/devices',headers=employee).json()}=={2}
 for path in ['/api/subscriptions','/api/reports/costs','/api/audits','/api/tasks','/api/export/accounts','/api/system/backup']:
  assert client.get(path,headers=employee).status_code==403
 assert client.post('/api/accounts',headers=employee,json={}).status_code==403
 assert client.post('/api/usages/1/confirm',headers=employee,json={'needed':False}).status_code==404
def test_confirm_self(employee):
 mine=client.get('/api/usages',headers=employee).json()[0]
 r=client.post(f"/api/usages/{mine['id']}/confirm",headers=employee,json={'needed':True})
 assert r.status_code==200 and r.json()['confirmed_at']
def test_prevent_device_and_personal_cross_binding(admin):
 assert client.post('/api/usages',headers=admin,json={'account_id':1,'employee_id':2,'device_id':3}).status_code==422
 assert client.post('/api/usages',headers=admin,json={'account_id':3,'employee_id':3,'device_id':3}).status_code==422
 assert client.post('/api/usages',headers=admin,json={'account_id':1,'employee_id':2,'device_id':2}).status_code==409
def test_cross_company_boundary(admin):
 with Session() as s:
  s.add(Employee(id=99,company=2,name='其他公司',email='tenant2@example.com',status='active',role='employee',password_hash=password_hash('test-password')));s.commit()
 r=client.post('/api/devices',headers=admin,json={'name':'跨公司','asset_tag':'OTHER','employee_id':99})
 assert r.status_code==404
 assert 99 not in [e['id'] for e in client.get('/api/employees',headers=admin).json()]
 assert client.get('/api/system/backup',headers=admin).status_code==409
 with Session() as s:s.delete(s.get(Employee,99));s.commit()
def test_scan_and_closure(admin):
 assert client.post('/api/actions/scan',headers=admin).status_code==200
 issues=client.get('/api/issues',headers=admin).json()
 assert {'renewal','idle','duplicate','departed','compliance'} <= {i['kind'] for i in issues}
 i=issues[0]
 assert client.put(f"/api/issues/{i['id']}",headers=admin,json={'status':'resolved','note':'已核实预算并安排续费','owner_id':1}).status_code==200
 client.post('/api/actions/scan',headers=admin)
 assert next(x for x in client.get('/api/issues',headers=admin).json() if x['id']==i['id'])['status']=='resolved'
def test_offboard_tasks_revocation_and_idempotence(admin):
 login=client.post('/api/login',json={'email':'employee03@example.com','password':'EmployeeDemo2026!'}).json()
 r=client.post('/api/employees/3/offboard',headers=admin,json={})
 assert r.status_code==200 and r.json()['created']==4
 assert client.get('/api/me',headers={'Authorization':'Bearer '+login['token']}).status_code==401
 assert client.post('/api/employees/3/offboard',headers=admin,json={}).json()['created']==0
 tasks=[x for x in client.get('/api/tasks',headers=admin).json() if x['employee_id']==3]
 assert any('密码' in t['title'] for t in tasks)
 t=tasks[0];payload={k:t[k] for k in ['title','employee_id','account_id','device_id','owner_id','receiver_id','status','note']};payload['status']='done'
 assert client.put(f"/api/tasks/{t['id']}",headers=admin,json=payload).status_code==422
 payload['note']='已在第三方管理后台完成回收并核实';payload['receiver_id']=2
 assert client.put(f"/api/tasks/{t['id']}",headers=admin,json=payload).status_code==200
 assert client.get('/api/subscriptions',headers=admin).json()[0]['status']=='active'
def test_onboarding_template(admin):
 r=client.post('/api/employees/4/onboard',headers=admin,json={'template_id':2})
 assert r.status_code==200 and r.json()['created']==3
def test_csv_backup_and_audit(admin):
 r=client.get('/api/export/accounts',headers=admin);assert r.status_code==200 and 'identifier' in r.text
 assert 'password_hash' not in client.get('/api/export/employees',headers=admin).text
 r=client.get('/api/system/backup',headers=admin);assert r.status_code==200 and r.content.startswith(b'SQLite format 3')
 logs=client.get('/api/audits',headers=admin).json();assert any(x['action']=='offboard' and x['before'] for x in logs)
def test_schema_rejects_secrets_and_bad_dates(admin):
 assert client.post('/api/accounts',headers=admin,json={'password':'secret'}).status_code==422
 assert client.post('/api/subscriptions',headers=admin,json={'name':'X','plan':'P','tools':['X'],'amount_cents':-1,'currency':'USD','renewal':'bad'}).status_code==422

def test_rounding_multiple_devices_and_duplicate_entitlement(admin):
 with Session() as s:
  sub=Subscription(name='分钱测试',plan='test',tools=['A','B','C'],amount_cents=101,currency='EUR',renewal='2099-01-01');s.add(sub);s.flush()
  a=Account(name='测试',identifier='round@example.com',subscription_id=sub.id,registrant_id=1,kind='shared',compliance='allowed');s.add(a);s.flush()
  d=Device(name='额外设备',asset_tag='EXTRA',employee_id=1);s.add(d);s.flush()
  uses=[Usage(account_id=a.id,employee_id=1,device_id=1),Usage(account_id=a.id,employee_id=1,device_id=d.id),Usage(account_id=a.id,employee_id=2,device_id=2)]
  s.add_all(uses);s.commit()
  result=client.get('/api/reports/costs',headers=admin).json()['EUR']
  assert result['total_cents']==101 and result['people']=={'1':51,'2':50}
  assert sorted(result['tools'].values())==[33,34,34]
  for x in uses:s.delete(x)
  s.flush();s.delete(a);s.flush();s.delete(sub);s.delete(d);s.commit()

def test_csv_formula_injection(admin):
 payload={'name':'=HYPERLINK("bad")','items':['test']}
 r=client.post('/api/templates',headers=admin,json=payload);assert r.status_code==200
 exported=client.get('/api/export/templates',headers=admin).text
 assert "'=HYPERLINK" in exported
 client.delete('/api/templates/'+str(r.json()['id']),headers=admin)

def test_account_duplicate_identity_and_archive_keeps_billing(admin):
 a=client.get('/api/accounts',headers=admin).json()[0]
 payload={k:v for k,v in a.items() if k not in ['id','company']}
 assert client.post('/api/accounts',headers=admin,json=payload).status_code==409
 before=client.get('/api/reports/costs',headers=admin).json()
 payload['status']='archived'
 assert client.put('/api/accounts/'+str(a['id']),headers=admin,json=payload).status_code==200
 assert client.get('/api/reports/costs',headers=admin).json()==before
 payload['status']='active';client.put('/api/accounts/'+str(a['id']),headers=admin,json=payload)
