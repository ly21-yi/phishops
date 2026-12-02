from fastapi.testclient import TestClient
from backend import main
import secrets

def test_workflow(tmp_path,monkeypatch):
 monkeypatch.setattr(main,'DB',str(tmp_path/'test.db'))
 with main.db() as c:
  for name in ['admin','viewer']:
   salt=secrets.token_hex(16);c.execute('INSERT INTO users VALUES(?,?,?,?)',(name,salt,main.digest('test-password-123',salt),name))
 client=TestClient(main.app)
 assert client.get('/api/cases').status_code==401
 def auth(name):
  r=client.post('/api/login',json={'username':name,'password':'test-password-123'});assert r.status_code==200
  return {'Authorization':'Bearer '+r.json()['token']}
 a=auth('admin');v=auth('viewer')
 payload={'raw':'From: a@example.org\nSubject: Urgent\n\nVerify your password immediately at http://example.org/login'}
 assert client.post('/api/cases',json=payload,headers=v).status_code==403
 r=client.post('/api/cases',json=payload,headers=a);assert r.status_code==200
 d=r.json();assert d['score']>=30
 assert client.get('/api/cases',headers=v).json()[0]['id']==d['id']
 assert client.patch('/api/cases/'+str(d['id']),headers=a,json={'status':'Closed','disposition':'True positive','notes':'Reviewed'}).status_code==200
 assert client.get('/api/audit',headers=v).status_code==403
 assert 'admin:' in client.get('/api/audit',headers=a).json()[0]['event']
 assert client.post('/api/logout',headers=a).status_code==200
 assert client.get('/api/cases',headers=a).status_code==401
