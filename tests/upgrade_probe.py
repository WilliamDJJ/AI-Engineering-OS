"""Second immutable installed environment; synthetic reviewed 5-to-6 evolution."""
import copy,json,sys
from pathlib import Path
from bridge.mac_local import evolution as E,identity_upgrade as U
from bridge.mac_local.deployment import Deployment
from bridge.mac_local.admission import Layout
from bridge.mac_local.domain import source_identity,candidate_source_identity
from bridge.mac_local.installation import record,argv
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha
sys.path.insert(0,str(Path(__file__).parent))
from native_fixture import Evidence,Boundary
base=Path(sys.argv[1]);oldpath=Path(sys.argv[2]);dep=Deployment.load(base/'deployment.json');reader=Evidence(dep);reader.rows=E.read(base/'evidence-rows.json');old=E.read(oldpath)
root=Path(old['root']);before=E.snapshot(root,old['identity_contract'],deployment=dep)
folder=base/'configs/revision-6';folder.mkdir();path=folder/'config-v6.json';c=copy.deepcopy(old)
c.update(revision=old['revision']+1,review=None,config_path=str(path),evolution_plan=str(folder/'evolution-plan.json'),source_sha256=source_identity(),candidate_source_sha256=candidate_source_identity(),predecessor={'path':str(oldpath),'file_sha256':sha(oldpath.read_bytes()),'config_sha256':E.digest(old),'runtime_source_sha256':old['source_sha256'],'candidate_source_sha256':old['candidate_source_sha256'],'review':old['review']})
c['installation']=record(wheel_sha256='e'*64,release_manifest=Path(old['installation']['release_manifest']['path']))
c['service'].update(interpreter=c['installation']['interpreter'],interpreter_sha256=c['installation']['files'][c['installation']['interpreter']],program='bridge.mac_local.runner');c['service_transition']={'kind':'INSTALLED_RUNTIME'}
b=Boundary();plan=E.prepare(c,reader,boundary=b,deployment=dep);Path(c['evolution_plan']).write_bytes(encode(plan));c['review']=reader.add('AIEB-INSTALL-EVOLUTION-V1',E.review_binding(c,plan,deployment=dep));path.write_bytes(encode(c))
# Any enrollment call at this already enrolled revision must take its read-only reuse branch.
from unittest.mock import patch
with patch.object(U,'build',side_effect=AssertionError('Must not re-enroll')):
    result=E.apply(c,plan,reader,test=True,boundary=b,deployment=dep)
assert c['revision']==6 and c['identity_contract']==old['identity_contract']
assert result==E.apply(c,plan,reader,test=True,boundary=b,deployment=dep)
E.check_preserved(before,root,contract=c['identity_contract'],deployment=dep)
assert not (root/'evolution'/plan['operation_id']/'identity-backup.sqlite3').exists()
print(json.dumps({'revision':6,'prior_enrollment_unchanged':True,'new_backup':False,'result':result,'argv':argv(c)}))
