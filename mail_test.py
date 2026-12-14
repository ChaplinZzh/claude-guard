import json,tempfile,runpy,plistlib,subprocess
from pathlib import Path
d=runpy.run_path('relay.py')
def reject(fn):
 try:fn()
 except RuntimeError:return
 raise AssertionError('should have refused')
for path,ident in d['FF_TARGETS'].items():
 subprocess.run(['/usr/bin/codesign','--verify','--strict','-R=anchor apple generic and certificate leaf[subject.OU] = "43AQ936H96" and identifier "'+ident+'"',path],check=True)
print('Mozilla signatures PASS')
with tempfile.TemporaryDirectory() as tmp:
 p=Path(tmp).resolve()/'mail'
 args=lambda:d['firefox_args'](p,'http://127.0.0.1:18443')
 cmd=args()
 assert cmd==args() and cmd[-1].startswith('https://mail.google.com/') and '-no-remote' in cmd
 assert p.stat().st_mode&0o077==0
 cfg=p/'user.js'
 prefs=dict(json.loads('['+line[10:-2]+']') for line in cfg.read_text().splitlines())
 assert prefs['network.proxy.ssl_port']==18443 and prefs['network.proxy.ssl']=='127.0.0.1'
 assert not prefs['media.peerconnection.enabled'] and not prefs['network.proxy.failover_direct']
 reject(lambda:d['firefox_args'](p,'http://127.0.0.1:1082'))
 (p/'cookies.sqlite').symlink_to(p/'other')
 reject(args)
 (p/'cookies.sqlite').unlink()
 cfg.write_text('changed')
 reject(args)
 print('Gmail, profile, prefs and tamper refusal PASS')
o=['null']
def val(x):
 o.append(x);return plistlib.UID(len(o)-1)
entries=[]
for path,key in d['FF_TARGETS'].items():
 for a in (0,1):
  e=dict(path=val(path),key=val(key+':Developer ID Application: Mozilla Corporation (43AQ936H96)'),action=val(a),endpointAddr=val('127.0.0.1' if a else '*'),endpointPort=val('18443' if a else '*'))
  entries.append(e);o.append(e)
d['mail_rules'](o)
for e in entries:
 e['isDisabled']=val(True)
 reject(lambda:d['mail_rules'](o))
 del e['isDisabled']
entries[-1]['endpointPort']=val('1082')
reject(lambda:d['mail_rules'](o))
print('incomplete, disabled, incorrect port refusal PASS')
