"""Actual sealed-bootstrap/installed chat entries; isolated files and no member calls."""
import json,subprocess,sys,tempfile,unittest,uuid
from pathlib import Path
from bridge.mac_local import conversation as C
from bridge.mac_local.fixtures import discussion
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode

@unittest.skipUnless(sys.platform=='darwin' and sys.prefix!=sys.base_prefix,'Copied installed Mac artifact required')
class InstalledChat(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.base=Path(self.tmp.name).resolve();self.root=self.base/'Project';self.root.mkdir();self.cli=Path(sys.prefix)/'bin/ai-engineering-os'
  self.origin={'schema':1,'surface':'CODEX_LOCAL','conversation_id':'synthetic-installed-original','turn_id':None,'item_id':None,'project':C.persistent(self.root),'route':'ACTIVE_TURN'};self.origin_file=self.base/'origin.json';self.origin_file.write_bytes(encode(self.origin));self.input=self.base/'input.json';self.input.write_bytes(encode({'discussion':discussion(),'outline':['Synthetic agreed work']}))
 def run_cli(self,*args):return subprocess.run([str(self.cli),*map(str,args)],capture_output=True,text=True,cwd=self.base,timeout=30)
 def test_installed_summary_both_entries_replay_and_templates(self):
  pid=str(uuid.uuid4());args=('chat','summary','--root',self.root,'--input',self.input,'--origin',self.origin_file,'--intent-id',pid)
  a=self.run_cli(*args);b=self.run_cli('--desktop-local',*args);self.assertEqual(a.returncode,0,a.stderr);self.assertEqual(b.returncode,0,b.stderr);self.assertEqual(json.loads(a.stdout),json.loads(b.stdout));self.assertFalse(list(self.root.rglob('*.sqlite3')))
  import bridge.mac_local,hashlib
  tool=Path(bridge.mac_local.__file__).parent/'data/entry/conversation_templates.py';out=self.base/'templates'
  p=self.run_cli('run-script','--path',tool,'--sha256',hashlib.sha256(tool.read_bytes()).hexdigest(),'--root',self.root,'--output',out,'--cli',self.cli);self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(json.loads(p.stdout)['effects'],0)
  cp=self.run_cli('chat','summary','--root',self.root,'--input',out/'agreed.json','--origin',out/'origin.json','--intent-id',str(uuid.uuid4()));self.assertEqual(cp.returncode,0,cp.stderr)
 def test_desktop_local_rejects_every_effectful_chat_verb_before_config(self):
  for verb in ('submit','resume','cancel'):
   p=self.run_cli('--desktop-local','chat',verb,'--config',self.base/'missing');self.assertEqual(p.returncode,2);self.assertIn('no native admission authority',p.stderr)
 def test_task_context_cannot_open_config_or_decision_transport(self):
  import os
  for verb in ('submit','resume','cancel'):
   extra={'submit':['--submission',self.input,'--submission-sha256','0'*64], 'resume':['--submission-id',str(uuid.uuid4()),'--origin',self.origin_file], 'cancel':['--submission-id',str(uuid.uuid4()),'--source',self.input,'--source-sha256','0'*64]}[verb]
   # An explicit synthetic task marker adds denial; no inherited context is stripped.
   args=[str(self.cli),'chat',verb,'--root',str(self.root),'--config',str(self.base/'absent.json'),*map(str,extra)]
   p=subprocess.run(args,env={**os.environ,'MULTICA_TASK_ID':'synthetic-task-context'},capture_output=True,text=True,timeout=20)
   self.assertEqual(p.returncode,2);self.assertIn('Task context',p.stderr)
 def test_wrong_origin_malformed_duplicate_json_and_inert_skill_data(self):
  p=self.run_cli('chat','summary','--root',self.root,'--input',self.input,'--origin',self.origin_file,'--intent-id',str(uuid.uuid4()));self.assertEqual(p.returncode,0)
  self.input.write_text('{"discussion":{},"discussion":{}}');p=self.run_cli('chat','summary','--root',self.root,'--input',self.input,'--origin',self.origin_file,'--intent-id',str(uuid.uuid4()));self.assertEqual(p.returncode,2)
  import bridge.mac_local
  package=Path(bridge.mac_local.__file__).parent
  contract=package/'data/contracts/conversation.md'
  self.assertTrue(contract.is_file());self.assertIn('Bounded supervision and outcome classification',contract.read_text())
  data=package/'data/skills'
  for name in ('aios-summary','aios-submit'):
   self.assertTrue((data/name/'SKILL.md').is_file());self.assertIn('bridge/mac_local/data/contracts/conversation.md',(data/name/'SKILL.md').read_text());self.assertIn('allow_implicit_invocation: false',(data/name/'agents/openai.yaml').read_text())
