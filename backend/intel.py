import os,ipaddress,base64
from urllib.parse import quote
import httpx

def enrich_indicators(indicators):
 keys={p:os.getenv(k) for p,k in [('VirusTotal','VT_API_KEY'),('AbuseIPDB','ABUSEIPDB_API_KEY'),('URLhaus','URLHAUS_API_KEY')]}
 blocked=set(); counts={p:0 for p in keys}
 with httpx.Client(timeout=8,follow_redirects=False) as client:
  for x in indicators:
   t,v=x['type'],x['value']; results={}
   for p,key in keys.items():
    if p=='AbuseIPDB' and t!='ip' or p=='URLhaus' and t!='domain': continue
    if t=='ip' and not ipaddress.ip_address(v).is_global: results[p]='Non-public IP skipped'; continue
    if not key: results[p]='Not configured'; continue
    if p in blocked or counts[p]>=4: results[p]='Request budget exhausted'; continue
    counts[p]+=1
    try:
     if p=='VirusTotal':
      kind={'hash':'files','domain':'domains','ip':'ip_addresses','url':'urls'}[t]
      value=base64.urlsafe_b64encode(v.encode()).decode().rstrip('=') if t=='url' else v
      r=client.get('https://www.virustotal.com/api/v3/'+kind+'/'+quote(value,safe=''),headers={'x-apikey':key})
     elif p=='AbuseIPDB': r=client.get('https://api.abuseipdb.com/api/v2/check',params={'ipAddress':v,'maxAgeInDays':90},headers={'Key':key,'Accept':'application/json'})
     else: r=client.post('https://urlhaus-api.abuse.ch/v1/host/',data={'host':v},headers={'Auth-Key':key})
     if r.status_code==429: blocked.add(p)
     if r.status_code!=200: results[p]=f'Unavailable ({r.status_code})'; continue
     data=r.json()
     if p=='VirusTotal': results[p]=data['data']['attributes'].get('last_analysis_stats','Unknown')
     elif p=='AbuseIPDB': results[p]={'abuseConfidenceScore':data['data']['abuseConfidenceScore'],'totalReports':data['data']['totalReports']}
     else: results[p]={'query_status':data.get('query_status'),'url_count':data.get('url_count')}
    except (httpx.HTTPError,ValueError,KeyError,TypeError): results[p]='Lookup failed'
   x['reputation']=results
 return indicators
