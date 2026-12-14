"""Actual installed version entry, owned isolated children, no real CLI/auth."""
import contextlib,io,json,os,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import desktop as D,desktop_setup as S
from bridge.mac_local.local import Rejected
from bridge.mac_local.health import budget,HealthFailure
class CodexVersion(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(prefix='aieb-version-');self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve();self.tool=self.root/'codex'
 def script(self,body):self.tool.write_text('#!/bin/sh\n'+body+'\n');self.tool.chmod(0o700)
 def entry(self,path=None):
  out=io.StringIO()
  with contextlib.redirect_stdout(out):rc=D.main(['codex-version','--cli',str(path or self.tool)])
  self.assertEqual(rc,0);return json.loads(out.getvalue())
 def test_real_version_warning_nonzero_and_malformed_entries(self):
  for script,state,version in [('echo codex-cli 0.159.2','AVAILABLE','0.159.2'),("echo codex-cli 0.159.2; echo 'PATH warning: synthetic' >&2",'AVAILABLE_WITH_WARNING','0.159.2'),('echo codex-cli 0.159.2; exit 7','EXIT_NONZERO',None),('echo other-tool 1.2.3','MALFORMED',None)]:
   with self.subTest(state=state):
    self.script(script);v=self.entry();self.assertEqual(v['state'],state);self.assertEqual(v['version'],version);self.assertFalse(v['account_lookup']);self.assertFalse(v['installation'])
    if state=='AVAILABLE_WITH_WARNING':self.assertEqual(v['warning'],'PATH_WARNING');self.assertGreater(v['warning_bytes'],0);self.assertEqual(len(v['warning_sha256']),64)
 def test_missing_alias_hardlink_wrong_name_and_relative_no_spawn(self):
  self.assertEqual(self.entry()['state'],'MISSING');self.script('echo codex-cli 1.2.3');alias=self.root/'alias';alias.symlink_to(self.tool);hard=self.root/'hard';os.link(self.tool,hard)
  with patch.object(S.OwnedChild,'run',side_effect=AssertionError('must not spawn')):
   for path in (alias,self.tool,Path('codex'),self.root):self.assertEqual(self.entry(path)['state'],'REJECTED_INPUT')
  hard.unlink();self.assertEqual(self.entry()['state'],'AVAILABLE')
 def test_executable_replacement_and_byte_mutation_reject_actual_postcheck(self):
  for replace in (False,True):
   self.script('echo codex-cli 1.2.3')
   def run(*a,**kw):
    if replace:self.tool.rename(self.root/'retained')
    self.script('echo codex-cli 9.9.9');return 0,b'codex-cli 1.2.3\n',b''
   with patch.object(S.OwnedChild,'run',side_effect=run),self.assertRaises(Rejected):S.codex_version(self.tool)
 def test_actual_timeout_and_cumulative_cancellation_budget_reap_owned_child(self):
  for seconds in (None,.15):
   pidfile=self.root/('pid-full' if seconds is None else 'pid-short');self.script('echo $$ > '+str(pidfile)+'\nexec /bin/sleep 30');start=time.monotonic()
   if seconds:
    with self.assertRaises(HealthFailure):
     with budget(seconds=seconds):v=self.entry()
   else:v=self.entry()
   elapsed=time.monotonic()-start;self.assertEqual(v['state'],'INTERRUPTED');self.assertLess(elapsed,11 if seconds is None else 3);pid=int(pidfile.read_text())
   with self.assertRaises(ProcessLookupError):os.kill(pid,0)
 def test_bounded_output_cleanup_and_healthy_followup(self):
  pidfile=self.root/'pid-output';self.script('echo $$ > '+str(pidfile)+'\nwhile :; do echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; done')
  with self.assertRaises(Rejected):S.codex_version(self.tool)
  pid=int(pidfile.read_text())
  with self.assertRaises(ProcessLookupError):os.kill(pid,0)
  self.script('echo codex-cli 1.2.3');self.assertEqual(self.entry()['state'],'AVAILABLE')
 def test_failure_fd_ownership_and_fixed_argv(self):
  self.script('echo codex-cli 1.2.3');before=len(os.listdir('/dev/fd')) if sys.platform=='darwin' else None
  with patch.object(S.OwnedChild,'run',side_effect=OSError('injected spawn failure')):
   with self.assertRaises(OSError):S.codex_version(self.tool)
  if before is not None:self.assertEqual(len(os.listdir('/dev/fd')),before)
  with patch.object(S.OwnedChild,'run',return_value=(0,b'codex-cli 1.2.3\n',b'')) as run:
   self.assertEqual(self.entry()['state'],'AVAILABLE');args,kw=run.call_args;self.assertEqual(args[0],[str(self.tool),'--version']);self.assertEqual(kw,{'timeout':8,'output_limit':8192})
if __name__=='__main__':unittest.main()
