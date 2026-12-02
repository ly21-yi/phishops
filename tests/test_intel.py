import httpx
from backend import intel,main

def test_provider_requests(monkeypatch):
 for key in ['VT_API_KEY','ABUSEIPDB_API_KEY','URLHAUS_API_KEY']: monkeypatch.setenv(key,'test')
 seen=[]
 def handler(req):
  seen.append(req.url.host)
  if req.url.host=='www.virustotal.com': return httpx.Response(200,json={'data':{'attributes':{'last_analysis_stats':{'malicious':2}}}})
  if req.url.host=='api.abuseipdb.com': return httpx.Response(200,json={'data':{'abuseConfidenceScore':90,'totalReports':3}})
  return httpx.Response(200,json={'query_status':'ok','url_count':2})
 original=httpx.Client
 monkeypatch.setattr(intel.httpx,'Client',lambda **kw:original(transport=httpx.MockTransport(handler),**kw))
 out=intel.enrich_indicators([{'type':'domain','value':'example.org'},{'type':'ip','value':'8.8.8.8'},{'type':'ip','value':'192.0.2.1'}])
 assert out[0]['reputation']['VirusTotal']['malicious']==2
 assert out[1]['reputation']['AbuseIPDB']['abuseConfidenceScore']==90
 assert out[2]['reputation']['VirusTotal']=='Non-public IP skipped'
 assert set(seen)=={'www.virustotal.com','api.abuseipdb.com','urlhaus-api.abuse.ch'}

def test_privacy_and_attachment():
 d=main.analyze('From: a@example.org\nSubject: Test\n\nhttps://example.org/private?token=secret')
 assert any(i['value']=='https://example.org' for i in d['indicators'])
 assert 'secret' not in str(d)
 d=main.analyze('Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="test.bin"\nContent-Transfer-Encoding: base64\n\nYWJj')
 assert d['attachments'][0]['sha256']=='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
