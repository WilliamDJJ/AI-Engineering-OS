"""Port of the preserved RCA fixture: real owner/admission/read/write consumers.
All authority, service boundaries and clocks are synthetic; never native health
acceptance. APFS metadata, operation locking, SQLite reads, status publication and
observer decisions are real. Caller owns and collects every thread and fixture.
"""
import datetime as dt,hashlib,json,os,sqlite3,sys,threading,time,traceback
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from bridge.mac_local import fs_identity as F,lifecycle as L,runner as R,health as H,evolution as E
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.local import Rejected,strict_json
from bridge.mac_local.protocol.rendering import canonical_json_bytes as enc,content_sha256 as sha

class Fixture:
 def __init__(self,base,legacy=False):
  self.base=base;self.base.mkdir(mode=0o700)
  self.root=self.base/'domain';self.root.mkdir(mode=0o700);self.tree=OwnedTree(self.root)
  self.mono=1000.;self.wall=1700000000.;self.operations=[]
  self.tree.write('runner.lock',b'SYNTHETIC writer identity; no live writer')
  self.tree.write('service-control.lock',b'')
  self.tree.mkdir('observations');self.tree.mkdir('artifacts')
  c={'domain_id':'11111111-1111-4111-8111-111111111111','generation':1,'revision':1,
     'root':str(self.root),'source_sha256':'SYNTHETIC_NOT_AUTHORITY','deployment_mode':'NATIVE_MAC_NEW_REQUESTS',
     'config_path':str(self.base/'synthetic-config.json'),'review':{'sha256':sha(b'SYNTHETIC_NOT_REVIEW')}}
  root_identity=F.persistent(self.root);legacy_identity=F.runtime(self.root)
  if legacy:c['identity_contract']={'objects':{str(self.root):{'persistent':root_identity,'legacy':[legacy_identity]}}}
  old={**c,'revision':0};old_sha=E.digest(old);c['predecessor']={'config_sha256':old_sha}
  contract=E.preservation_contract(c)
  plan={'schema_version':1,'operation_id':'22222222-2222-4222-8222-222222222222','before_revision':0,'after_revision':1,
        'before_config_sha256':old_sha,'after_config_core_sha256':E.digest({k:v for k,v in c.items() if k!='review'}),
        'before':{},'before_state_manifest_sha256':E.digest({}),'preservation_contract':contract,
        'preservation_contract_sha256':E.digest(contract),'owner_before':{},'config_path':c['config_path']}
  self.tree.write('state.sqlite3',b'')
  self.db=sqlite3.connect(self.root/'state.sqlite3',check_same_thread=False)
  self.db.executescript('CREATE TABLE requests(id TEXT); CREATE TABLE effects(disposition TEXT);'+E.EXTENSION)
  review=enc({'content':'SYNTHETIC_NOT_REVIEW'})
  for cfg,pred,p in [(old,None,None),(c,old_sha,plan)]:
   raw=enc(cfg);pr=enc(p);hashes=[sha(raw),sha(review),sha(pr)]
   for data,digest in zip([raw,review,pr],hashes):self.tree.write('artifacts/'+digest,data)
   self.db.execute('INSERT INTO admission_revisions VALUES(?,?,?,?,?,?,?)',(cfg['revision'],pred,E.digest(cfg),*hashes,'SYNTHETIC'))
  self.db.commit();self.tree.write('domain.json',enc({'admission_sha256':old_sha}))
  agents=self.base/'LaunchAgents';agents.mkdir(mode=0o700)
  plist=agents/L.platform.filename(c);plist.write_bytes(b'SYNTHETIC inert plist bytes, never loaded');plist.chmod(0o600)
  self.config=c;self.permit=SimpleNamespace(config=c,test=True,evolved=True,sha=E.digest(c),applicability={})
  owner={'domain_id':c['domain_id'],'root_identity':legacy_identity if legacy else root_identity,'label':L.platform.label(c),
         'revision':1,'config_sha256':self.permit.sha,'plist':str(plist),'plist_sha256':sha(plist.read_bytes())}
  self.tree.write('service-owner.json',enc(owner))
  self.manager=object.__new__(L.Lifecycle);self.manager.tree=self.tree;self.manager.permit=self.permit
  self.manager.service={'launchagents':str(agents)};self.manager.label=owner['label'];self.manager.domain=None
  self.manager.boundary=SimpleNamespace(production=False,call=self.boundary)
  self.domain=SimpleNamespace(tree=self.tree,envelope={k:c[k] for k in ['domain_id','generation']},
    lock_identity=F.runtime(self.root/'runner.lock'),admission=self.permit,mode='TEST_ONLY',
    store=SimpleNamespace(db=self.db),stopping=False,closed=False)
  self.runner=object.__new__(R.Runner);self.runner.domain=self.domain;self.runner.stopping=False
  self.runner.process_start='SYNTHETIC_PROCESS';self.runner.boot_identity='SYNTHETIC_BOOT'
  self.runner.health_at=None;self.runner.last_error=None;self.runner.next_retry=0
  self.runner.health=H.Session(self.domain,lambda:False,lambda:None)
  self.instance=self.runner.health.instance
  self.initial_db_sha=sha((self.root/'state.sqlite3').read_bytes())
  self.initial_root_identity=F.persistent(self.root);self.initial_lock_identity=F.persistent(self.root/'runner.lock')
 def boundary(self,op,target):
  assert op=='print' and target==self.manager.label
  self.operations.append({'operation':op,'target':'SYNTHETIC_LABEL','production':False})
  return {'returncode':0,'pid':os.getpid()}
 def now(self):return dt.datetime.fromtimestamp(self.wall,dt.timezone.utc).isoformat()
 def publish(self):
  h=self.runner.health;h.progress=self.mono;h.progress_at=self.now();h.sequence+=1
  h.success=self.mono;h.success_at=self.now();h.dependency_history.update(first_success_mono=1000.,last_success_mono=self.mono,max_gap_seconds=10.);h.check={'state':'SUCCESS','instance_id':h.instance}
  self.runner.health_at=self.now();return self.runner._status([],True)
 def sleep(self,seconds):self.mono+=seconds;self.wall+=seconds;self.publish()
 def clocks(self,stack):
  stack.enter_context(patch.object(time,'monotonic',side_effect=lambda:self.mono))
  stack.enter_context(patch.object(time,'time',side_effect=lambda:self.wall))
  stack.enter_context(patch.object(R,'now',side_effect=self.now))
  stack.enter_context(patch.object(H,'now',side_effect=self.now))
 def saved(self):
  paths=list((self.root/'observations').glob('*.json'));assert len(paths)==1
  d=strict_json(paths[0].read_bytes());return {'path':str(paths[0]),'result':d['result'],'elapsed_seconds':d['elapsed_seconds'],
    'samples':len(d['samples']),'minimum_seconds':d['minimum_seconds'],'mode':d['mode'],'login_reboot':d['login_reboot'],'rejected_sample':d.get('rejected_sample')}
 def preservation(self):
  return {'db_bytes_unchanged':self.initial_db_sha==sha((self.root/'state.sqlite3').read_bytes()),
    'root_persistent_unchanged':self.initial_root_identity==F.persistent(self.root),
    'writer_lock_persistent_unchanged':self.initial_lock_identity==F.persistent(self.root/'runner.lock')}
 def close(self):self.db.close()
