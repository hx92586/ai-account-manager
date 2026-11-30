import os, json, secrets, hashlib, hmac, csv, io, sqlite3, tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from collections import defaultdict
import jwt
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import Response, FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask
from sqlalchemy import create_engine, Column, Integer, String, Boolean, ForeignKey, JSON, event, select
from sqlalchemy.orm import declarative_base, sessionmaker
from pydantic import BaseModel, ConfigDict, Field

ROOT=Path(__file__).resolve().parent
DB=os.getenv('DATABASE_URL',f'sqlite:///{ROOT / "manager.db"}')
engine=create_engine(DB,connect_args={'check_same_thread':False})
@event.listens_for(engine,'connect')
def fk(conn,_): conn.execute('PRAGMA foreign_keys=ON')
Session=sessionmaker(bind=engine)
Base=declarative_base()
class Employee(Base):
 __tablename__='employees'
 id=Column(Integer,primary_key=True); company=Column(Integer,default=1); name=Column(String); email=Column(String,unique=True); department=Column(String); job=Column(String); status=Column(String,default='active'); role=Column(String,default='employee'); password_hash=Column(String)
class Device(Base):
 __tablename__='devices'
 id=Column(Integer,primary_key=True); company=Column(Integer,default=1); name=Column(String); asset_tag=Column(String,unique=True); employee_id=Column(Integer,ForeignKey('employees.id')); status=Column(String,default='active')
class Subscription(Base):
 __tablename__='subscriptions'
 id=Column(Integer,primary_key=True); company=Column(Integer,default=1); name=Column(String); plan=Column(String); tools=Column(JSON); amount_cents=Column(Integer); currency=Column(String); renewal=Column(String); status=Column(String,default='active'); reminder_days=Column(Integer,default=7)
class Account(Base):
 __tablename__='accounts'
 id=Column(Integer,primary_key=True); company=Column(Integer,default=1); name=Column(String); identifier=Column(String); subscription_id=Column(Integer,ForeignKey('subscriptions.id')); registrant_id=Column(Integer,ForeignKey('employees.id')); kind=Column(String); compliance=Column(String); status=Column(String,default='active'); provider_workspace=Column(String,default='组织空间待核实'); isolation_note=Column(String,default='使用独立浏览器配置文件；核对组织及账号后操作')
class Usage(Base):
 __tablename__='usages'
 id=Column(Integer,primary_key=True); company=Column(Integer,default=1); account_id=Column(Integer,ForeignKey('accounts.id')); employee_id=Column(Integer,ForeignKey('employees.id')); device_id=Column(Integer,ForeignKey('devices.id')); profile_label=Column(String,default='独立浏览器配置文件待登记'); confirmed_at=Column(String,nullable=True); needed=Column(Boolean,default=True)
class Template(Base):
 __tablename__='templates'
 id=Column(Integer,primary_key=True); company=Column(Integer,default=1); name=Column(String); items=Column(JSON)
class Task(Base):
 __tablename__='tasks'
 id=Column(Integer,primary_key=True); company=Column(Integer,default=1); title=Column(String); employee_id=Column(Integer,ForeignKey('employees.id')); account_id=Column(Integer,ForeignKey('accounts.id'),nullable=True); device_id=Column(Integer,ForeignKey('devices.id'),nullable=True); owner_id=Column(Integer,ForeignKey('employees.id')); receiver_id=Column(Integer,ForeignKey('employees.id'),nullable=True); status=Column(String,default='pending'); note=Column(String,default='')
class Issue(Base):
 __tablename__='issues'
 id=Column(Integer,primary_key=True); company=Column(Integer,default=1); fingerprint=Column(String,unique=True); title=Column(String); kind=Column(String); status=Column(String,default='pending'); note=Column(String,default=''); present=Column(Boolean,default=True); owner_id=Column(Integer,ForeignKey('employees.id'),nullable=True)
class Audit(Base):
 __tablename__='audits'
 id=Column(Integer,primary_key=True); company=Column(Integer,default=1); actor_id=Column(Integer); at=Column(String); action=Column(String); entity=Column(String); entity_id=Column(Integer); before=Column(JSON); after=Column(JSON)
Base.metadata.create_all(engine)
secret=os.getenv('JWT_SECRET')
if not secret:
 path=ROOT/'.secret'
 if not path.exists():
  fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,'w') as f:f.write(secrets.token_hex(32))
 secret=path.read_text()
def password_hash(p):
 salt=secrets.token_hex(16);return salt+':'+hashlib.scrypt(p.encode(),salt=salt.encode(),n=16384,r=8,p=1).hex()
def verify(p,encoded):
 salt,want=encoded.split(':');return hmac.compare_digest(hashlib.scrypt(p.encode(),salt=salt.encode(),n=16384,r=8,p=1).hex(),want)
def data(o):return {c.name:getattr(o,c.name) for c in o.__table__.columns if c.name!='password_hash'}
def db():
 s=Session()
 try:yield s
 finally:s.close()
app=FastAPI(title='AI Account Manager',version='1.0.0')
bearer=HTTPBearer()
def current(auth:HTTPAuthorizationCredentials=Depends(bearer),s=Depends(db)):
 try:
  payload=jwt.decode(auth.credentials,secret,algorithms=['HS256']);u=s.get(Employee,int(payload['sub']))
  if not u or u.status!='active' or payload['company']!=u.company:raise ValueError()
  return u
 except Exception:raise HTTPException(401,'登录已失效')
def admin(u=Depends(current)):
 if u.role!='admin':raise HTTPException(403,'仅管理员可操作')
 return u
def scoped(s,model,id,u):
 o=s.get(model,id)
 if not o or o.company!=u.company:raise HTTPException(404,'记录不存在')
 return o
def audit(s,u,action,kind,id,before,after):s.add(Audit(company=u.company,actor_id=u.id,at=datetime.now(timezone.utc).isoformat(),action=action,entity=kind,entity_id=id,before=before,after=after))
class Strict(BaseModel):model_config=ConfigDict(extra='forbid')
class Login(Strict):email:str;password:str
@app.post('/api/login')
def login(v:Login,s=Depends(db)):
 u=s.scalar(select(Employee).where(Employee.email==v.email))
 if not u or u.status!='active' or not verify(v.password,u.password_hash):raise HTTPException(401,'邮箱或密码错误')
 return {'token':jwt.encode({'sub':str(u.id),'company':u.company,'exp':datetime.now(timezone.utc)+timedelta(hours=8)},secret,algorithm='HS256'),'user':data(u)}
@app.get('/api/me')
def me(u=Depends(current)):return data(u)
class EmployeeIn(Strict):
 name:str=Field(min_length=1,max_length=100);email:str=Field(pattern=r'^[^@\s]+@[^@\s]+\.[^@\s]+$');department:str;job:str;status:str=Field(default='active',pattern='^(active|departed)$');role:str=Field(default='employee',pattern='^(employee|admin)$')
class DeviceIn(Strict):
 name:str=Field(min_length=1);asset_tag:str=Field(min_length=1);employee_id:int;status:str=Field(default='active',pattern='^(active|returned|retired)$')
class SubscriptionIn(Strict):
 name:str=Field(min_length=1);plan:str;tools:list[str]=Field(min_length=1);amount_cents:int=Field(ge=0,le=100000000);currency:str=Field(pattern='^(CNY|USD|EUR|GBP)$');renewal:date;status:str=Field(default='active',pattern='^(active|cancelled|paused)$');reminder_days:int=Field(default=7,ge=0,le=90)
class AccountIn(Strict):
 name:str=Field(min_length=1);identifier:str=Field(min_length=1);subscription_id:int;registrant_id:int;kind:str=Field(pattern='^(personal|shared)$');compliance:str=Field(default='review',pattern='^(allowed|prohibited|review)$');status:str=Field(default='active',pattern='^(active|archived)$');provider_workspace:str=Field(default='组织空间待核实',min_length=1);isolation_note:str='使用独立浏览器配置文件；核对组织及账号后操作'
class UsageIn(Strict):account_id:int;employee_id:int;device_id:int;profile_label:str=Field(default="独立浏览器配置文件待登记",min_length=1)
class TemplateIn(Strict):name:str=Field(min_length=1);items:list[str]=Field(min_length=1)
class TaskIn(Strict):
 title:str;employee_id:int;account_id:int|None=None;device_id:int|None=None;owner_id:int;receiver_id:int|None=None;status:str=Field(default='pending',pattern='^(pending|in_progress|done)$');note:str=''
class IssueIn(Strict):
 status:str=Field(pattern='^(pending|in_progress|resolved)$');note:str=Field(min_length=1);owner_id:int|None=None
MODELS={'employees':Employee,'devices':Device,'subscriptions':Subscription,'accounts':Account,'usages':Usage,'templates':Template,'tasks':Task,'issues':Issue,'audits':Audit}
SCHEMAS={'employees':EmployeeIn,'devices':DeviceIn,'subscriptions':SubscriptionIn,'accounts':AccountIn,'usages':UsageIn,'templates':TemplateIn,'tasks':TaskIn,'issues':IssueIn}
def rows(s,model,u):return s.scalars(select(model).where(model.company==u.company)).all()
def validate_links(s,v,u,kind,existing=None):
 for key,model in [('employee_id',Employee),('registrant_id',Employee),('owner_id',Employee),('receiver_id',Employee),('subscription_id',Subscription),('account_id',Account),('device_id',Device)]:
  if v.get(key) is not None:scoped(s,model,v[key],u)
 if kind=='usages':
  d=scoped(s,Device,v['device_id'],u);a=scoped(s,Account,v['account_id'],u);e=scoped(s,Employee,v['employee_id'],u)
  if d.employee_id!=e.id or d.status!='active' or e.status!='active' or a.status!='active':raise HTTPException(422,'员工、设备归属或账号状态不匹配，拒绝串号关联')
  for x in rows(s,Usage,u):
   if existing and x.id==existing.id:continue
   if (x.account_id,x.employee_id,x.device_id)==(a.id,e.id,d.id):raise HTTPException(409,'使用关联已存在')
   if a.kind=='personal' and x.account_id==a.id and x.employee_id!=e.id:raise HTTPException(422,'个人账号不能分配给多人')
 if kind=='devices' and existing and v['employee_id']!=existing.employee_id and any(x.device_id==existing.id for x in rows(s,Usage,u)):raise HTTPException(409,'请先移除设备的账号关联再交接设备')
 if kind=='accounts':
  v['identifier']=v['identifier'].strip().lower()
  if any(a.identifier.lower()==v['identifier'] and a.id!=(existing.id if existing else None) for a in rows(s,Account,u)):raise HTTPException(409,'相同账号标识已登记，请复用原账号并关联使用人')
 if kind=='accounts' and existing and v['kind']=='personal' and len({x.employee_id for x in rows(s,Usage,u) if x.account_id==existing.id})>1:raise HTTPException(409,'多人关联未解除，不能改为个人账号')
 if kind=='tasks' and v['status']=='done' and not v['note'].strip():raise HTTPException(422,'完成任务必须填写实际处理说明')
 if kind=='subscriptions':
  v['tools']=list(dict.fromkeys(t.strip() for t in v['tools'] if t.strip()))
  if not v['tools']:raise HTTPException(422,'至少一个工具权益')
@app.get('/api/{kind}')
def listing(kind:str,s=Depends(db),u=Depends(current)):
 if kind not in MODELS:raise HTTPException(404)
 if u.role!='admin' and kind not in ['accounts','devices','usages','employees']:raise HTTPException(403)
 result=rows(s,MODELS[kind],u)
 if u.role!='admin':
  mine=[x for x in rows(s,Usage,u) if x.employee_id==u.id]
  if kind=='accounts':result=[x for x in result if x.id in {m.account_id for m in mine}]
  elif kind=='devices':result=[x for x in result if x.employee_id==u.id]
  elif kind=='usages':result=mine
  else:result=[u]
 return [data(x) for x in result]
@app.post('/api/{kind}')
def create(kind:str,body:dict,s=Depends(db),u=Depends(admin)):
 if kind not in SCHEMAS or kind=='issues':raise HTTPException(404)
 return save(kind,None,body,s,u)
@app.put('/api/{kind}/{id}')
def update(kind:str,id:int,body:dict,s=Depends(db),u=Depends(admin)):return save(kind,id,body,s,u)
def save(kind,id,body,s,u):
 if kind not in SCHEMAS:raise HTTPException(404)
 try:v=SCHEMAS[kind].model_validate(body).model_dump(mode='json')
 except Exception as e:raise HTTPException(422,str(e))
 obj=scoped(s,MODELS[kind],id,u) if id else MODELS[kind](company=u.company)
 before=data(obj) if id else None
 if kind=='employees' and id==u.id and (v['role']!='admin' or v['status']!='active'):raise HTTPException(409,'不能撤销自己的管理权限')
 validate_links(s,v,u,kind,obj if id else None)
 for k,value in v.items():setattr(obj,k,value)
 if kind=='employees' and not id:obj.password_hash=password_hash(secrets.token_urlsafe(32))
 try:
  s.add(obj);s.flush();audit(s,u,'update' if id else 'create',kind,obj.id,before,data(obj));s.commit()
 except Exception:s.rollback();raise HTTPException(409,'唯一标识冲突或关联约束不满足')
 return data(obj)
@app.delete('/api/{kind}/{id}')
def delete(kind:str,id:int,s=Depends(db),u=Depends(admin)):
 if kind not in ['employees','devices','usages','templates']:raise HTTPException(405,'账号请归档；订阅请记录取消状态')
 obj=scoped(s,MODELS[kind],id,u)
 if kind=='employees' and id==u.id:raise HTTPException(409,'不能删除自己')
 before=data(obj)
 try:s.delete(obj);s.flush();audit(s,u,'delete',kind,id,before,None);s.commit()
 except Exception:s.rollback();raise HTTPException(409,'存在关联记录，请先解除关联或保留离职历史')
 return {'ok':True}
class Confirm(Strict):needed:bool
@app.post('/api/usages/{id}/confirm')
def confirm(id:int,v:Confirm,s=Depends(db),u=Depends(current)):
 o=scoped(s,Usage,id,u)
 if u.role!='admin' and o.employee_id!=u.id:raise HTTPException(404)
 before=data(o);o.needed=v.needed;o.confirmed_at=date.today().isoformat();audit(s,u,'confirm','usages',id,before,data(o));s.commit();return data(o)
class ResetPassword(Strict):password:str=Field(min_length=12,max_length=128)
@app.post('/api/employees/{id}/password')
def reset_password(id:int,v:ResetPassword,s=Depends(db),u=Depends(admin)):
 o=scoped(s,Employee,id,u);o.password_hash=password_hash(v.password);audit(s,u,'reset_password','employees',id,None,{'password':'[REDACTED]'});s.commit();return {'ok':True}
def costs(s,u):
 result={}
 accounts=rows(s,Account,u);uses=rows(s,Usage,u)
 for sub in rows(s,Subscription,u):
  if sub.status!='active':continue
  c=result.setdefault(sub.currency,{'total_cents':0,'people':{},'tools':{}});c['total_cents']+=sub.amount_cents
  ids={a.id for a in accounts if a.subscription_id==sub.id}
  people=sorted({x.employee_id for x in uses if x.account_id in ids}) or [0]
  for key,targets in [('people',people),('tools',sorted(set(sub.tools)))]:
   q,r=divmod(sub.amount_cents,len(targets))
   for i,target in enumerate(targets):c[key][str(target)]=c[key].get(str(target),0)+q+(i<r)
 return result
@app.get('/api/reports/costs')
def report(s=Depends(db),u=Depends(admin)):return costs(s,u)
def scan(s,u):
 found={};subs={x.id:x for x in rows(s,Subscription,u)};emps={x.id:x for x in rows(s,Employee,u)};uses=rows(s,Usage,u);today=date.today();dupes=defaultdict(set)
 def add(key,kind,title):found[key]=(kind,title)
 for sub in subs.values():
  if sub.status=='active' and (date.fromisoformat(sub.renewal)-today).days<=sub.reminder_days:add(f'renewal:{sub.id}:{sub.renewal}','renewal',f'{sub.name} 续费日期 {sub.renewal}（含逾期）')
 for a in rows(s,Account,u):
  sub=subs[a.subscription_id]
  if sub.status!='active':continue
  au=[x for x in uses if x.account_id==a.id]
  if not any(x.needed and x.confirmed_at and (today-date.fromisoformat(x.confirmed_at)).days<=30 for x in au):add(f'idle:{a.id}','idle',f'{a.name} 疑似闲置：无近期需要确认')
  if a.kind=='shared' and a.compliance!='allowed':add(f'compliance:{a.id}','compliance',f'{a.name} 共享规则需核实，建议独立成员席位')
  for x in au:
   if emps[x.employee_id].status=='departed':add(f'departed:{a.id}:{x.employee_id}','departed',f'{emps[x.employee_id].name} 已离职，{a.name} 订阅仍有效，需核实扣费')
   for t in sub.tools:dupes[(x.employee_id,t)].add(sub.id)
 for (eid,t),ids in dupes.items():
  if len(ids)>1:add(f'duplicate:{eid}:{t}','duplicate',f'{emps[eid].name} 拥有 {len(ids)} 份 {t} 订阅权益')
 old={i.fingerprint:i for i in rows(s,Issue,u)}
 for key,(kind,title) in found.items():
  if key not in old:s.add(Issue(company=u.company,fingerprint=key,kind=kind,title=title))
  else:
   item=old[key]
   if not item.present:item.status='pending';item.note='异常再次出现；请重新核实'
   item.present=True
 for key,item in old.items():
  if key not in found:item.present=False
 audit(s,u,'scan','issues',0,None,{'detected':len(found)});s.commit()
 return {'detected':len(found)}
@app.post('/api/actions/scan')
def scan_api(s=Depends(db),u=Depends(admin)):return scan(s,u)
class Workflow(Strict):template_id:int|None=None
@app.post('/api/employees/{id}/{flow}')
def workflow(id:int,flow:str,v:Workflow,s=Depends(db),u=Depends(admin)):
 e=scoped(s,Employee,id,u)
 if flow not in ['onboard','offboard']:raise HTTPException(404)
 before=data(e);tasks=[]
 if flow=='onboard':
  if e.status!='active':raise HTTPException(409,'离职员工不能生成入职清单')
  template=scoped(s,Template,v.template_id or 1,u)
  tasks=[(f'入职：{x}',None,None) for x in template.items]
 else:
  if e.id==u.id:raise HTTPException(409,'不能为自己执行离职')
  e.status='departed'
  aids={x.account_id for x in rows(s,Usage,u) if x.employee_id==id}
  for aid in aids:
   a=scoped(s,Account,aid,u)
   titles=['回收共享访问权限','提醒修改共享密码（外部操作后确认）','确认账号交接'] if a.kind=='shared' else ['核实停用个人订阅（外部操作后确认）','确认账号交接']
   tasks.extend((f'{title}：{a.name}',aid,None) for title in titles)
  tasks.extend((f'回收设备：{d.asset_tag}',None,d.id) for d in rows(s,Device,u) if d.employee_id==id)
 existing={(t.title,t.employee_id) for t in rows(s,Task,u)}
 count=0
 for title,aid,did in tasks:
  if (title,id) not in existing:s.add(Task(company=u.company,title=title,employee_id=id,account_id=aid,device_id=did,owner_id=u.id));count+=1
 audit(s,u,flow,'employees',id,before,{'employee':data(e),'tasks_created':count});s.commit();return {'created':count}
@app.get('/api/export/{kind}')
def export(kind:str,s=Depends(db),u=Depends(admin)):
 if kind not in MODELS:raise HTTPException(404)
 items=[data(x) for x in rows(s,MODELS[kind],u)];out=io.StringIO();writer=csv.writer(out)
 headers=[c.name for c in MODELS[kind].__table__.columns if c.name!='password_hash'];writer.writerow(headers)
 def safe(x):
  v=json.dumps(x,ensure_ascii=False) if isinstance(x,(dict,list)) else str(x if x is not None else '')
  return "'"+v if v.lstrip().startswith(('=','+','-','@','\t','\r')) else v
 for item in items:writer.writerow([safe(item[k]) for k in headers])
 audit(s,u,'export',kind,0,None,{'rows':len(items)});s.commit()
 return Response('\ufeff'+out.getvalue(),media_type='text/csv',headers={'Content-Disposition':f'attachment; filename="{kind}.csv"'})
@app.get('/api/system/backup')
def backup(s=Depends(db),u=Depends(admin)):
 # One company per database. Never export another tenant's rows through a physical backup.
 if len(set(s.scalars(select(Employee.company)).all()))>1:raise HTTPException(409,'多公司数据库禁止整库备份；请使用公司级导出')
 audit(s,u,'backup','database',0,None,{});s.commit()
 fd,path=tempfile.mkstemp(suffix='.db');os.close(fd)
 source=sqlite3.connect(engine.url.database);target=sqlite3.connect(path)
 try:source.backup(target)
 finally:source.close();target.close()
 return FileResponse(path,filename='ai-account-manager.db',background=BackgroundTask(os.unlink,path))

def seed():
 with Session() as s:
  if s.scalar(select(Employee.id).limit(1)):return
  names=['林晓','陈宇','王悦','李然','张晨','刘宁','周航','吴桐','徐佳','孙逸','赵可','胡杨','朱琳','高远','郭安','何川','罗欣','郑言','梁一','宋晴']
  for i,name in enumerate(names,1):s.add(Employee(id=i,name=name,email='admin@example.com' if i==1 else f'employee{i:02}@example.com',department=['研发','设计','产品','运营'][(i-1)%4],job='工程师' if i%2 else '产品经理',status='departed' if i==20 else 'active',role='admin' if i==1 else 'employee',password_hash=password_hash('AdminDemo2026!' if i==1 else 'EmployeeDemo2026!')))
  s.flush()
  for i in range(1,21):s.add(Device(id=i,name=f'工作电脑 {i:02}',asset_tag=f'MAC-{i:03}',employee_id=i))
  s.flush()
  specs=[('OpenAI 团队权益',['ChatGPT','Codex'],6000,'USD',3),('Claude 研发',['Claude'],3000,'USD',6),('ChatGPT 个人',['ChatGPT','Codex'],2000,'USD',21),('Claude 备用',['Claude'],2000,'USD',-2),('离职遗留订阅',['Cursor'],2000,'USD',4),('国产工具团队',['通义灵码'],19900,'CNY',18)]
  for i,(name,ts,c,cur,days) in enumerate(specs,1):s.add(Subscription(id=i,name=name,plan='团队月付' if i in [1,2,6] else '个人月付',tools=ts,amount_cents=c,currency=cur,renewal=(date.today()+timedelta(days=days)).isoformat()))
  s.flush()
  for i in range(1,7):s.add(Account(id=i,name=specs[i-1][0],identifier=f'demo-{i}@example.com',subscription_id=i,registrant_id=20 if i==5 else 1,kind='shared' if i in [1,2,6] else 'personal',compliance='review' if i==1 else 'allowed'))
  s.flush()
  for aid,eids in [(1,[1,2,3,4]),(2,[5,6,7]),(3,[2]),(5,[20]),(6,list(range(8,20)))]:
   for eid in eids:s.add(Usage(account_id=aid,employee_id=eid,device_id=eid,confirmed_at=(date.today()-timedelta(days=60 if eid==20 else 3)).isoformat(),needed=True))
  s.add_all([Template(name='工程师',items=['分配独立开发工具席位','登记工作设备和浏览器配置文件','确认组织空间与代码权限']),Template(name='产品经理',items=['分配文档与分析工具席位','登记工作设备','确认数据隔离规范'])]);s.commit();scan(s,s.get(Employee,1))
if os.getenv('SEED_DEMO','1')=='1':seed()
static=ROOT.parent/'frontend/dist'
if static.exists():app.mount('/',StaticFiles(directory=static,html=True),name='frontend')
