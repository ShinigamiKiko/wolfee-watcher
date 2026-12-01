#!/usr/bin/env python3
"""Verify the new Kubernetes installation without touching the Podman hub."""
import http.client
import json
from pathlib import Path
import subprocess
import time

NS = 'wolfee-watcher'
ROOT = Path('/opt/wolfee-releases/20261128-delivery')

def kube(*args):
    return subprocess.check_output(['kubectl','-n',NS,*args], text=True).strip()

def service(name):
    return json.loads(kube('get','svc',name,'-o','json'))['spec']['clusterIP']

def request(host, method, path, data=None, headers=None):
    conn = http.client.HTTPConnection(host, timeout=30)
    try:
        body = None if data is None else json.dumps(data).encode()
        conn.request(method,path,body,{'Content-Type':'application/json',**(headers or {})})
        response = conn.getresponse()
        return response.status,dict(response.getheaders()),response.read()
    finally:
        conn.close()

def count(marker):
    sql = "SELECT count(*) FROM runtime_events WHERE data->>'pod'='%s'"%marker
    return int(kube('exec','postgres-0','--','psql','-U','wolfee-watcher','-d','wolfee-watcher','-Atc',sql))

def wait_count(marker, expected):
    until = time.monotonic()+300
    while time.monotonic() < until:
        try:
            found = count(marker)
            if found == expected:
                return found
        except subprocess.CalledProcessError:
            pass
        time.sleep(2)
    raise RuntimeError('expected %d distinct persisted events for %s'%(expected,marker))

def send(bridge, marker, ports):
    stamp = time.time_ns()
    events = [{'timestamp':stamp+i,'hostName':'delivery-verification-node','processId':17,'hostProcessId':17,
               'processName':'delivery-probe','containerId':'synthetic-delivery-probe',
               'podName':marker,'podNamespace':'delivery-verification','eventName':'connect',
               'args':[{'name':'addr','type':'sockaddr','value':{'sa_family':'AF_INET','sin_addr':'192.0.2.123','sin_port':str(port)}}]}
              for i,port in enumerate(ports)]
    status,_,_ = request(bridge+':8080','POST','/tracee/event',events)
    if status != 200:
        raise RuntimeError('bridge failed durable acceptance: HTTP %d'%status)
    return events

report = {'checkedAt':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}
bridge = service('tracee-bridge')
marker = 'delivery-probe-'+str(time.time_ns())
events = send(bridge,marker,[80,443,8080])
report['distinctPortsPersisted'] = wait_count(marker,3)
# Ambiguous acknowledgements may cause an identical source batch to be resent.
status,_,_ = request(bridge+':8080','POST','/tracee/event',events)
assert status == 200
time.sleep(3)
report['countAfterDuplicateBatch'] = count(marker)
assert report['countAfterDuplicateBatch'] == 3

outage_marker = marker+'-outage'
try:
    kube('scale','statefulset/postgres','--replicas=0')
    kube('wait','--for=delete','pod/postgres-0','--timeout=120s')
    send(bridge,outage_marker,list(range(18000,18025)))
    # Allow the consumer to hit PostgreSQL failure while new input is accepted.
    time.sleep(5)
finally:
    kube('scale','statefulset/postgres','--replicas=1')
    kube('rollout','status','statefulset/postgres','--timeout=180s')
report['persistedAfterPostgresOutage'] = wait_count(outage_marker,25)

ui = service('kvisior-ui')
credentials = json.loads((ROOT/'credentials.json').read_text())
status,headers,_ = request(ui,'POST','/auth/login',{'username':credentials['username'],'password':credentials['password']})
if status != 200:
    raise RuntimeError('UI login failed: HTTP %d'%status)
cookie = headers.get('Set-Cookie',headers.get('set-cookie','')).split(';')[0]
if not cookie:
    raise RuntimeError('UI did not issue a session cookie')
status,_,body = request(ui,'GET','/v1/events?since=0&limit=7',headers={'Cookie':cookie})
assert status == 200
page = json.loads(body)
status,_,body = request(ui,'GET','/v1/events?since='+page['lastId']+'&limit=7',headers={'Cookie':cookie})
assert status == 200
next_page = json.loads(body)
assert not ({e['id'] for e in page['events']} & {e['id'] for e in next_page['events']})
report['authenticatedHistoryPagination'] = True
hub = json.loads(subprocess.check_output(['podman','inspect','wolfee-hub_kvisior_1'],text=True))[0]
before = json.loads((ROOT/'backups/hub-before.json').read_text())
report['hubUnchanged'] = hub['Id']==before['id'] and hub['State']['StartedAt']==before['started'] and hub['State']['Running']
assert report['hubUnchanged']
(ROOT/'verification-report.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
