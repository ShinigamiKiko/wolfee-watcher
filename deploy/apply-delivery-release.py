#!/usr/bin/env python3
"""Deploy the reviewed release, then check each workload (no Helm --wait)."""
import json
import os
from pathlib import Path
import subprocess

root = Path.cwd().resolve()
if root != Path('/opt/wolfee-releases/20261128-delivery'):
    raise SystemExit('Run from the isolated delivery release directory')
values = json.loads((root/'release-values.json').read_text())
tag = values['ui']['image']['tag']
images = subprocess.check_output(['ctr','-n','k8s.io','images','ls','-q'],text=True).splitlines()
required = ['central-migrate','tracee-bridge','sensor','anomaly-detector','sentry-audit','honey-operator','honeypot','audit-runner','scanner-agent','cert-server','forensic-watcher','kvisior8']
missing = [name for name in required if 'localhost/wolfee-watcher/'+name+':'+tag not in images]
if missing:
    raise SystemExit('Images are not imported: '+', '.join(missing))

def secret_values(value):
    result=[]
    if isinstance(value,dict):
        for key,item in value.items():
            if isinstance(item,str) and any(word in key.lower() for word in ['password','secret','dsn']):
                result.append(item)
            result.extend(secret_values(item))
    elif isinstance(value,list):
        for item in value:
            result.extend(secret_values(item))
    return result

def redact(text):
    for secret in secret_values(values):
        if secret:
            text=text.replace(secret,'[redacted]')
    return text

os.umask(0o077)
command=['helm','upgrade','--install','wolfee-watcher','helm','-n','wolfee-watcher','-f','release-values.json','--take-ownership','--timeout','10m']
with (root/'helm-install.log').open('w') as log:
    result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT)
if result.returncode:
    print(redact((root/'helm-install.log').read_text()[-12000:]),flush=True)
    raise SystemExit(result.returncode)
print('Helm release applied: '+tag,flush=True)
for workload in ['statefulset/postgres','statefulset/kafka','deployment/cert-server','deployment/tracee-bridge','deployment/kvisior-ui','deployment/sensor','deployment/anomaly-detector','deployment/sentry-audit','deployment/scanner-agent','deployment/honey-operator','deployment/audit-runner','daemonset/tracee','daemonset/forensic-watcher']:
    print('Checking '+workload,flush=True)
    result=subprocess.run(['kubectl','-n','wolfee-watcher','rollout','status',workload,'--timeout=300s'],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    print(redact(result.stdout),flush=True)
    if result.returncode:
        raise SystemExit(result.returncode)
print('All application workloads are ready.',flush=True)
