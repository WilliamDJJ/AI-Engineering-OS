"""Create inert chat-first examples, using the installed package's identity reader."""
import argparse,json,subprocess,uuid,hashlib
from pathlib import Path

def encode(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def main():
 p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--cli',default='ai-engineering-os');a=p.parse_args()
 if a.output.exists():raise ValueError('Output must be absent; preserve previous examples')
 result=subprocess.run([a.cli,'project-identity','--root',str(a.root)],check=True,capture_output=True,timeout=20)
 identity=json.loads(result.stdout);origin={'schema':1,'surface':'CODEX_LOCAL','conversation_id':'SYNTHETIC_NOT_REAL_ORIGIN','turn_id':None,'item_id':None,'project':identity,'route':'ACTIVE_TURN'}
 discussion={'title':'Synthetic scoped requirement','goal':'Demonstrate inert summary only','constraints':['No live effects'],'acceptance_criteria':['Readable immutable documents'],'non_goals':['Production submission'],'decisions':['Synthetic local fixture'],'open_questions':[]}
 agreed={'discussion':discussion,'outline':['Save agreed documents','Inspect exact hashes']}
 source={'schema':1,'kind':'ACTIVE_TURN_ATTESTATION','role':'user','content':'SYNTHETIC_NOT_AUTHORITY','message_id':None,'capture_id':str(uuid.uuid4()),'explicit_command':'aios-submit','origin_sha256':hashlib.sha256(encode(origin)).hexdigest(),'host_readback':None}
 capture={'input':agreed,'intent_id':str(uuid.uuid4()),'plan_id':None,'expected_revision':None,'expected_spec_sha256':None,'expected_plan_sha256':None}
 submission={'schema':1,'submission_id':str(uuid.uuid4()),'origin':origin,'source':source,'capture':capture,'target':{'mode':'registered','root':str(a.root),'project_id':None,'folder':None},'actions':['publish'],'limits':{'objects':None,'runs':None}}
 a.output.mkdir(mode=0o700)
 for n,v in [('agreed',agreed),('origin',origin),('submission-INERT',submission)]:(a.output/(n+'.json')).write_bytes(encode(v))
 print(json.dumps({'status':'INERT_EXAMPLES','output':str(a.output),'effects':0}))
if __name__=='__main__':main()
