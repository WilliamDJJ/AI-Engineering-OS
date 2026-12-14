"""Write complete SYNTHETIC inputs to an absent directory. No account or service calls."""
from pathlib import Path
import argparse,json,uuid,hashlib

def templates(output,platform="macos"):
    if output.exists() or output.is_symlink():raise ValueError('Template output must be absent')
    output.mkdir(mode=0o700)
    base=output.resolve();desktop=base/'Desktop';config=base/'configs';evidence=base/'evidence'
    for p in (desktop,desktop/'Ideas',config,evidence,base/'operations',base/'service',base/'LaunchAgents'):p.mkdir(mode=0o700)
    def write(p,v):p.write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
    authority=evidence/'authorization.txt';authority.write_text('SYNTHETIC TEMPLATE ONLY. Replace with exact explicit source authority.\n')
    h=hashlib.sha256(authority.read_bytes()).hexdigest();write(evidence/'authority.json',{'source_kind':'explicit_user_attachment','sha256':h,'provenance':'SYNTHETIC_NOT_ACTUAL_AUTHORITY'})
    names=('workspace','squad','lead','architect','builder','reviewer','runtime','daemon','human','coordination_project','coordination_issue','coordination_resource')
    deployment={'schema':1,'mode':'NATIVE_LINUX' if platform=='linux' else 'NATIVE_MAC','system':str(base),'scratch':str(base/'scratch'),'state':str(base/'domain'),'evidence_root':str(evidence),'operation_root':str(base/'operations'),'config_root':str(config),'legacy_config_root':str(config),'native_evidence_root':str(evidence),'desktop':str(desktop),'incubator':str(desktop/'Ideas'),'bindings':{k:str(uuid.uuid5(uuid.NAMESPACE_URL,'https://synthetic.invalid/'+k)) for k in names},'profile':'REPLACE_WITH_EXPLICIT_APPROVED_PROFILE','endpoint':'https://synthetic.invalid','authorities':{'original':{'path':str(authority),'sha256':h}},'fixture_policy':{},'service_paths':{'cwd':str(base/'service'),'logs':str(base/'service/logs'),'launchagents':str(base/'LaunchAgents')}}
    dp=base/'deployment.json';write(dp,deployment)
    spec={'schema':1,'domain_id':str(uuid.uuid4()),'deployment':{'path':str(dp),'sha256':hashlib.sha256(dp.read_bytes()).hexdigest()},'service':{'interpreter':str(base/'venv/bin/python3.12'),'interpreter_sha256':'REPLACE_SHA256','program':'bridge.mac_local.runner','cli':str(base/'multica'),'cli_sha256':'REPLACE_SHA256','profile':deployment['profile'],**deployment['service_paths']},'authority_decision':None,'service_install':False}
    write(base/'fresh-input.json',spec)
    write(base/'review-reference.example.json',{'issue_id':deployment['bindings']['coordination_issue'],'comment_id':'REPLACE_WITH_ACTUAL_COMMENT_UUID','sha256':'REPLACE_WITH_EXACT_FULL_COMMENT_SHA256'})
    print(json.dumps({'templates':str(base),'synthetic':True,'effects':0,'next':'Read docs/NATIVE-SETUP.md; replace every synthetic binding, pin installation, consume actual authority/review.'}))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);p.add_argument('--platform',choices=('macos','linux'),default='macos');a=p.parse_args();templates(a.output,a.platform)
