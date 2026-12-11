#!/usr/bin/env python3
"""Prepare private values for this server without printing credentials."""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
from urllib.parse import quote

root = Path.cwd().resolve()
if root != Path('/opt/wolfee-releases/20261128-delivery'):
    raise SystemExit('Run from the isolated delivery release directory')
tag = os.environ.get('DELIVERY_RELEASE_TAG','delivery-20261128-2')
path = root / 'release-values.json'
if path.exists():
    values = json.loads(path.read_text())
    values.setdefault('ui', {}).setdefault('ingress', {})['enabled'] = False
    for name in ['centralMigrate','traceeBridge','sensor','anomalyDetector','sentryAudit','honeyOperator','auditRunner','scannerAgent','certServer','forensicWatcher','ui']:
        values[name]['image']['tag'] = tag
    values.setdefault('honeyOperator',{})['honeypotImage'] = 'localhost/wolfee-watcher/honeypot:'+tag
    path.write_text(json.dumps(values,indent=2))
    print('Reused existing private values; configured the immutable honeypot image.')
    raise SystemExit(0)
secret = json.loads(subprocess.check_output(['kubectl','-n','wolfee-watcher','get','secret','postgres-credentials','-o','json']))
password = base64.b64decode(secret['data']['password']).decode()
service_passwords = {name:secrets.token_urlsafe(32) for name in ['ui','traceeBridge','anomaly']}
admin_password = secrets.token_urlsafe(24)
push_secret = secrets.token_hex(32)
values = {
 'namespace': {'create':False},
 'global': {'namespace':'wolfee-watcher','internalPushSecret':push_secret,
            'postgresDSN':'postgres://wolfee-watcher:'+quote(password,safe='')+'@postgres.wolfee-watcher.svc.cluster.local:5432/wolfee-watcher?sslmode=disable'},
 'postgres': {'password':password, 'serviceCredentials':{
     name:{'user':{'ui':'ww_ui','traceeBridge':'ww_tracee_bridge','anomaly':'ww_anomaly'}[name], 'password':pwd}
     for name,pwd in service_passwords.items()}},
 # Reuse the previous three-broker installation and its existing PVCs unchanged.
 'kafka': {'replicaCount':3, 'replicationFactor':3, 'minIsr':2, 'partitions':12, 'retentionHours':24,
           'brokers':','.join('kafka-%d.kafka-headless.wolfee-watcher.svc.cluster.local:9092'%i for i in range(3)),
           'heapOpts':'-Xms128m -Xmx384m'},
 'networkPolicy':{'nodeCIDRs':['62.109.31.6/32']},
 'ui':{'secureCookie':'true', 'ingress':{'enabled':False, 'host':'wolfee-events.62.109.31.6.sslip.io','denyInternalPaths':False,
        'annotations':{'nginx.ingress.kubernetes.io/ssl-redirect':'true'}}},
 'centralMigrate':{'adminBootstrapPassword':admin_password},
 'honeyOperator':{'honeypotImage':'localhost/wolfee-watcher/honeypot:'+tag},
}
for name in ['centralMigrate','traceeBridge','sensor','anomalyDetector','sentryAudit','honeyOperator','auditRunner','scannerAgent','certServer','forensicWatcher','ui']:
    values.setdefault(name,{})['image']={'tag':tag,'pullPolicy':'Never'}
os.umask(0o077)
path.write_text(json.dumps(values,indent=2))
(root/'credentials.json').write_text(json.dumps({'url':'https://wolfee-events.62.109.31.6.sslip.io','username':'admin','password':admin_password},indent=2))
print('Private Helm values and admin credentials saved under the release directory (mode 600).')
