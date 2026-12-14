"""Installed bounded recovery bytes; actual objects and owned-close injections."""
import hashlib,json,os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import maintenance_recovery as R,fs_identity as F
from bridge.mac_local.health import budget
from bridge.mac_local.local import Rejected
@unittest.skipUnless(sys.platform=='darwin','Mac opened-object diagnostic')
class ReferenceReads(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.path=self.root/'bound.json';self.path.write_bytes(b'{"bound":true}');self.ref=R.file_obligation(self.path)
 def read(self):
  with budget(seconds=15):return R.obligation_bytes(self.ref)
 def test_exact_object_path_hash_links_size_and_replacement(self):
  self.assertEqual(self.read(),b'{"bound":true}')
  with patch.dict(self.ref,sha256='0'*64),self.assertRaises(Rejected):self.read()
  with patch.dict(self.ref,path=str(self.root/'BOUND.json')),self.assertRaises(Rejected):self.read()
  saved=self.root/'preserved';self.path.rename(saved);self.path.symlink_to(saved)
  with self.assertRaises(Rejected):self.read()
  self.path.unlink();os.link(saved,self.path)
  with self.assertRaises(Rejected):self.read()
  self.path.unlink();self.path.write_bytes(saved.read_bytes())
  with self.assertRaises(Rejected):self.read()
  self.path.write_bytes(b'x'*(1048576+1))
  with self.assertRaises(Rejected):R.file_obligation(self.path)
 def test_wait_mutation_short_deadline_and_full_close_attempts(self):
  original=F.os.close;opened=[];closed=[];realopen=F.os.open;withheld=[]
  def op(*a,**kw):fd=realopen(*a,**kw);opened.append(fd);return fd
  def close(fd):
   closed.append(fd)
   if not withheld:withheld.append(fd);raise OSError('FINITE_OPENED_CLOSE_REFUSAL')
   return original(fd)
  with patch.object(F.os,'open',op),patch.object(F.os,'close',close):
   with self.assertRaisesRegex(RuntimeError,'FINITE_PRIMARY') as caught:
    with F.opened(self.path,exact_names=True):raise RuntimeError('FINITE_PRIMARY')
  self.assertIn('OPENED_CLOSE',str(caught.exception.__notes__))
  self.assertEqual(set(opened),set(closed));self.assertEqual(len(withheld),1)
  self.assertGreaterEqual(os.fstat(withheld[0]).st_ino,1);original(withheld[0])
  with self.assertRaises(Rejected),budget(seconds=0):R.obligation_bytes(self.ref)
  calls=[0];poll=R.poll
  def mutate():
   calls[0]+=1
   if calls[0]==1:self.path.write_bytes(b'{"bound":false}')
   poll()
  with patch.object(R,'poll',mutate),self.assertRaises(Rejected):self.read()
 def command_folder(self):
  folder=self.root/'commands';folder.mkdir()
  for name in ('command-intent.json','receipt.json','stdout','stderr','command-result.json'):(folder/name).write_bytes(b'{"finite":true}')
  return folder,F.persistent(folder)
 def test_command_segment_exact_identity_mutation_and_links(self):
  folder,identity=self.command_folder();actual,refs,raws=R.terminal_command_snapshot(folder,identity)
  self.assertEqual(actual,identity);self.assertEqual(len(refs),5)
  realread=os.read;count=[0]
  def mutate(fd,n):
   count[0]+=1
   if count[0]==3:(folder/'command-intent.json').write_bytes(b'{"finite":false}')
   return realread(fd,n)
  with patch.object(R.os,'read',mutate),self.assertRaisesRegex(Rejected,'changed during read'):R.terminal_command_snapshot(folder,identity)
  path=folder/'stdout';saved=self.root/'retained';path.rename(saved);os.link(saved,path)
  with self.assertRaises(Rejected):R.terminal_command_snapshot(folder,identity)
  path.unlink();path.symlink_to(saved)
  with self.assertRaises(OSError):R.terminal_command_snapshot(folder,identity)
  path.unlink();path.write_bytes(b'x'*1048577)
  with self.assertRaises(Rejected):R.terminal_command_snapshot(folder,identity)
  with self.assertRaises(Rejected):R.terminal_command_snapshot(folder.with_name('COMMANDS'),identity)
 def test_command_segment_primary_and_all_descriptor_closes(self):
  folder,identity=self.command_folder();realopen=os.open;realclose=os.close;opened=[];closed=[];withheld=[]
  def op(*a,**kw):fd=realopen(*a,**kw);opened.append(fd);return fd
  def close(fd):
   closed.append(fd)
   if not withheld:withheld.append(fd);raise OSError('FINITE_COMMAND_CLOSE')
   return realclose(fd)
  with patch.object(R.os,'open',op),patch.object(R.os,'close',close),patch.object(R.os,'read',side_effect=RuntimeError('FINITE_READ_PRIMARY')):
   with self.assertRaisesRegex(RuntimeError,'FINITE_READ_PRIMARY') as caught:R.terminal_command_snapshot(folder,identity)
  self.assertIn('TERMINAL_CLOSE',str(caught.exception.__notes__))
  self.assertEqual(set(opened),set(closed));self.assertEqual(len(withheld),1)
  realclose(withheld[0])

 def test_inventory_exact_bytes_poll_mutation_and_root_replacement(self):
  from bridge.mac_local.domain import OwnedTree
  root=self.root/'native';root.mkdir();folder=root/'containment';folder.mkdir();p=folder/'one.json';p.write_bytes(b'one');tree=OwnedTree(root)
  polls=[];original=R.poll
  def mutate():
   polls.append(True)
   if len(polls)==1:p.write_bytes(b'two')
   original()
  with patch.object(R,'poll',mutate),budget(seconds=15),self.assertRaisesRegex(Rejected,'across callback'):R.command_inventory(tree)
  self.assertEqual(len(polls),1)
  with budget(seconds=15):values=R.command_inventory(tree)
  self.assertEqual(values,{'containment/one.json':hashlib.sha256(b'two').hexdigest()})
  link=folder/'two.json';os.link(p,link)
  with budget(seconds=15),self.assertRaises(Rejected):R.command_inventory(tree)
  link.unlink();alias=folder/'alias.json';alias.symlink_to(p)
  with budget(seconds=15),self.assertRaises(Rejected):R.command_inventory(tree)
  alias.unlink();root.rename(self.root/'old-native');root.mkdir();(root/'containment').mkdir();(root/'containment/one.json').write_bytes(b'two')
  with budget(seconds=15),self.assertRaises(Rejected):R.command_inventory(tree)

 def test_directory_inventory_mutation_is_not_reused(self):
  real_list=os.listdir;root_inode=self.root.stat().st_ino;changed=[]
  def listing(fd):
   values=real_list(fd)
   if isinstance(fd,int) and os.fstat(fd).st_ino==root_inode and not changed:
    changed.append(True);(self.root/'concurrent-name').write_bytes(b'new')
   return values
  with patch.object(F.os,'listdir',listing),self.assertRaisesRegex(Rejected,'namespace changed'):self.read()
  self.assertEqual(len(changed),1)
  # A later read must acquire a new inventory, never inherit a saved result.
  self.assertEqual(self.read(),b'{"bound":true}')
  read=os.read;changes=[]
  def during_read(fd,size):
   value=read(fd,size)
   if not changes:changes.append(True);(self.root/'later-name').write_bytes(b'later')
   return value
  with patch.object(F.os,'read',during_read):self.assertEqual(self.read(),b'{"bound":true}')
