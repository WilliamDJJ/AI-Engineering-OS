"""Owned-object guards and installed observer/writer interleavings.

Portable tests exercise actual descriptors and namespace edits. APFS tests use
real metadata/atomic status writes, synthetic time and inert service boundaries;
no native elapsed observation, live service or business provider is used.
"""
import errno,json,os,stat,sys,tempfile,threading,unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from bridge.mac_local import fs_identity as F,lifecycle as L,health as H
from bridge.mac_local.domain import OwnedTree
from bridge.mac_local.local import Rejected
from observer_fixture import Fixture,enc

class OpenedGuards(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name).resolve();self.root=self.base/'private';self.root.mkdir(mode=0o700)
        self.file=self.root/'file';self.file.write_bytes(b'private-content');self.file.chmod(0o600)
    def test_directory_child_insertion_and_removal_keep_same_object(self):
        before=F.runtime(self.root)
        with F.opened(self.root): (self.root/'child').write_bytes(b'new')
        with F.opened(self.root): (self.root/'child').unlink()
        with F.opened(self.root): (self.root/'subdir').mkdir()
        with F.opened(self.root): (self.root/'subdir').rmdir()
        self.assertEqual(before,F.runtime(self.root))
    def test_regular_file_hardlink_growth_unlink_and_replacement_rejected(self):
        for mutation in ('link','unlink','replace'):
            p=self.root/mutation;p.write_bytes(b'same')
            with self.subTest(mutation=mutation),self.assertRaises(F.IdentityViolation) as caught:
                with F.opened(p):
                    if mutation=='link':os.link(p,p.with_suffix('.linked'))
                    elif mutation=='unlink':p.unlink()
                    else:
                        new=p.with_suffix('.new');new.write_bytes(b'same');os.replace(new,p)
            self.assertIn('file_links',caught.exception.diagnostic['changed_fields'])
            self.assertEqual(caught.exception.diagnostic['phase'],'exit')
        with self.assertRaises(F.IdentityViolation):
            with F.opened(self.root/'link'):pass
    def test_root_and_ancestor_replacement_are_not_child_changes(self):
        for target in (self.root,self.base):
            moved=target.with_name(target.name+'-old')
            try:
                with self.subTest(target=target.name),self.assertRaises(F.IdentityViolation) as caught:
                    with F.opened(self.root):
                        target.rename(moved);target.mkdir(mode=0o700)
                self.assertEqual(caught.exception.diagnostic['phase'],'namespace')
            finally:target.rmdir();moved.rename(target)
    def test_alias_and_special_object_denials(self):
        alias=self.base/'alias';alias.symlink_to(self.root)
        with self.assertRaises(Rejected):
            with F.opened(alias):pass
        fifo=self.root/'fifo';os.mkfifo(fifo)
        with self.assertRaises(F.IdentityViolation):
            with F.opened(fifo):pass
    def test_private_directory_permissions_rechecked_at_exit(self):
        try:
            with self.assertRaises(F.IdentityViolation) as caught:
                with F.opened(self.root):self.root.chmod(0o777)
            self.assertEqual(caught.exception.diagnostic['changed_fields'],['directory_permissions'])
        finally:self.root.chmod(0o700)
        self.root.chmod(0o775)
        with self.assertRaises(F.IdentityViolation):
            with F.opened(self.root):pass
        self.root.chmod(0o700)
    def test_device_inode_owner_type_changes_reject_and_close_fd(self):
        # Deterministic post-yield fstat injection; no chown or native remount.
        real=os.fstat
        for field,value in [('st_dev',0),('st_ino',0),('st_uid',os.getuid()+1),('st_mode',stat.S_IFREG|0o600)]:
            seen=[]
            def changed(fd):
                st=real(fd)
                if seen and fd==seen[0]:
                    values={n:getattr(st,n) for n in ('st_dev','st_ino','st_uid','st_mode','st_nlink')};values[field]=value
                    return SimpleNamespace(**values)
                return st
            with self.subTest(field=field),self.assertRaises(F.IdentityViolation):
                with patch.object(os,'fstat',side_effect=changed):
                    with F.opened(self.root) as fd:seen.append(fd)
            with self.assertRaises(OSError):real(seen[0])
    def test_primary_failure_preserved_and_all_descriptors_closed(self):
        real=os.open;fds=[];error=RuntimeError('injected operation failure')
        def opened(*a,**kw):
            fd=real(*a,**kw);fds.append(fd);return fd
        with patch.object(os,'open',side_effect=opened),self.assertRaises(RuntimeError) as caught:
            with F.opened(self.file):raise error
        self.assertIs(caught.exception,error)
        for fd in fds:
            with self.assertRaises(OSError):os.fstat(fd)

@unittest.skipUnless(sys.platform=='darwin','Requires real APFS opened-object metadata')
class ObserverPublication(unittest.TestCase):
    def setUp(self):
        self.assertTrue(hasattr(sys,'_aieb_verified_entry'),'Use the verified installed entry')
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.base=Path(self.tmp.name).resolve();self.n=0
    def fixture(self,legacy=False):
        self.n+=1;f=Fixture(self.base/str(self.n),legacy=legacy);self.addCleanup(f.close);return f
    def observe(self,f,*,sleep=None):
        return f.manager.observe('recovery',clock=lambda:f.mono,sleep=sleep or f.sleep,interval=10)
    def test_actual_publication_insert_remove_persistent_and_enrolled_owners(self):
        for legacy in (False,True):
            for direction in ('insert','remove'):
                with self.subTest(legacy=legacy,direction=direction):self.interleave(legacy,direction)
    def interleave(self,legacy,direction):
        f=self.fixture(legacy);ready=threading.Event();release=threading.Event();workers=[];errors=[];stats=[];armed=False
        real_replace=os.replace;real_metadata=F.persistent_fd
        def replace(src,dst,*args,**kw):
            if Path(dst)==f.root/'runner-status.json' and threading.current_thread().name=='test-status-publisher':
                ready.set()
                if not release.wait(5):raise AssertionError('bounded publisher wait expired')
            return real_replace(src,dst,*args,**kw)
        def writer():
            try:f.publish()
            except BaseException as error:errors.append(error)
        def start():
            t=threading.Thread(target=writer,name='test-status-publisher');workers.append(t);t.start()
            self.assertTrue(ready.wait(5),'actual writer never reached replace')
        def finish():
            release.set()
            for t in workers:t.join(5);self.assertFalse(t.is_alive())
            self.assertEqual(errors,[])
        def metadata(fd,path):
            nonlocal armed
            identity=real_metadata(fd,path)
            if Path(path)==f.root and f.mono==1010 and not armed:
                armed=True;stats.append(os.fstat(fd).st_nlink)
                if direction=='insert':start()
                else:finish()
                stats.append(os.fstat(fd).st_nlink)
                self.assertEqual(identity,real_metadata(fd,path))
            return identity
        def sleep(seconds):
            if workers:finish()
            f.sleep(seconds)
            if direction=='remove' and f.mono==1010:start()
        try:
            with ExitStack() as stack:
                f.clocks(stack);f.publish()
                stack.enter_context(patch.object(os,'replace',side_effect=replace))
                stack.enter_context(patch.object(F,'persistent_fd',side_effect=metadata))
                result=self.observe(f,sleep=sleep)
                finish()
            self.assertTrue(armed);self.assertEqual(stats[1]-stats[0],1 if direction=='insert' else -1)
            self.assertEqual((result['result'],len(result['samples']),result['elapsed_seconds']),('PASS',91,900))
            self.assertEqual(result['mode'],'TEST_ONLY');self.assertEqual(result['login_reboot'],'NOT_RUN')
            self.assertTrue(all(f.preservation().values()));self.assertTrue(all(x['operation']=='print' for x in f.operations))
        finally:finish()
    def test_identity_diagnostics_after_prior_sample_are_bounded_and_specific(self):
        f=self.fixture();real=F.persistent_fd;armed=False
        def metadata(fd,path):
            nonlocal armed
            value=real(fd,path)
            if Path(path)==f.root and f.mono==1010 and not armed:armed=True;f.root.chmod(0o777)
            return value
        try:
            with ExitStack() as stack:
                f.clocks(stack);f.publish();stack.enter_context(patch.object(F,'persistent_fd',side_effect=metadata))
                with self.assertRaises(F.IdentityViolation) as caught:self.observe(f)
            row=f.saved();diag=row['rejected_sample']['identity_failure']
            self.assertEqual(row['samples'],1);self.assertEqual(diag,caught.exception.diagnostic)
            self.assertEqual(diag['changed_fields'],['directory_permissions']);self.assertEqual(diag['phase'],'exit')
            self.assertLess(len(json.dumps(diag)),512);self.assertNotIn(str(f.root),json.dumps(diag))
            self.assertEqual(row['rejected_sample']['failed_fields'],['STATUS_READ_FAILED'])
        finally:f.root.chmod(0o700)
    def test_control_contention_is_separate_and_not_retried(self):
        f=self.fixture()
        with ExitStack() as stack:
            f.clocks(stack);f.publish();stack.enter_context(f.tree.lock('service-control.lock'))
            with self.assertRaisesRegex(Rejected,'Another local operation holds the lock'):self.observe(f)
        row=f.saved();self.assertEqual(row['samples'],0);self.assertEqual(f.operations,[])
        self.assertEqual(row['rejected_sample'],{'failed_fields':['STATUS_READ_FAILED'],'read_failure':'CONTROL_LOCK_BUSY'})
    def test_malformed_oversize_and_unsafe_status_reject_after_good_sample(self):
        for mode in ('json','oversize','hardlink','symlink','fifo'):
            with self.subTest(mode=mode):
                f=self.fixture()
                def sleep(seconds):
                    f.sleep(seconds);p=f.root/'runner-status.json'
                    if mode=='json':p.write_bytes(b'not json')
                    elif mode=='oversize':p.write_bytes(b'x'*(1024*1024+1))
                    elif mode=='hardlink':os.link(p,f.root/'other-link')
                    elif mode=='symlink':p.rename(f.root/'original');p.symlink_to(f.root/'original')
                    else:p.unlink();os.mkfifo(p)
                with ExitStack() as stack:
                    f.clocks(stack);f.publish()
                    with self.assertRaises((Rejected,ValueError,OSError)):self.observe(f,sleep=sleep)
                row=f.saved();self.assertEqual(row['samples'],1);self.assertEqual(row['result'],'FAILED')
    def test_real_leaf_atomic_replacement_reads_whole_old_snapshot(self):
        tree=OwnedTree(self.base);tree.write('sample.json',b'{"value":1}');real=os.fdopen;done=False
        def opened(fd,*a,**kw):
            nonlocal done
            if not done and a and a[0]=='rb':done=True;tree.write('sample.json',b'{"value":2}',replace=True)
            return real(fd,*a,**kw)
        with patch.object(os,'fdopen',side_effect=opened):raw=tree.read('sample.json')
        self.assertEqual(raw,b'{"value":1}');self.assertEqual(tree.read('sample.json'),b'{"value":2}')
    def test_health_identity_holds_unknown_and_deadline_limits_unchanged(self):
        cases=[('DOMAIN_IDENTITY',lambda s,f:s.update(source_sha256='different')),
               ('DOMAIN_IDENTITY',lambda s,f:s.update(lock_identity=[0,0])),
               ('heartbeat',lambda s,f:s['health'].update(sample_mono=f.mono-21)),
               ('dependency',lambda s,f:s['health'].update(dependency_success_mono=f.mono-46)),
               ('operation_deadline',lambda s,f:s['health'].update(operation={'state':'INCOMPLETE','start_mono':f.mono-15})),
               ('control_held',lambda s,f:s['health'].update(control_held=True)),
               ('CORE_HELD',lambda s,f:s.update(unknown=1))]
        for field,mutate in cases:
            with self.subTest(field=field):
                f=self.fixture()
                def sleep(seconds):
                    f.sleep(seconds);s=json.loads(f.tree.read('runner-status.json'));mutate(s,f);f.tree.write('runner-status.json',enc(s),replace=True)
                with ExitStack() as stack:
                    f.clocks(stack);f.publish()
                    with self.assertRaises(Rejected):self.observe(f,sleep=sleep)
                row=f.saved();self.assertEqual(row['samples'],1);self.assertIn(field,row['rejected_sample']['failed_fields'])
        self.assertEqual((H.HEARTBEAT_LIMIT,H.DEPENDENCY_LIMIT,H.OPERATION_LIMIT),(20,45,15))

    def test_registered_domain_and_writer_probe_keep_real_identity_checks(self):
        from native_fixture import Fixture as NativeFixture
        from bridge.mac_local import evolution as E
        f=NativeFixture();self.addCleanup(f.close);f.apply();domain=f.reopen()
        root=domain.tree.root;real=F.persistent_fd;seen=[]
        def metadata(fd,path):
            value=real(fd,path)
            if Path(path)==root and not seen:
                seen.append(value);(root/'isolated-child-publication').write_bytes(b'inert')
            return value
        with patch.object(F,'persistent_fd',side_effect=metadata):domain.check()
        self.assertTrue(seen);domain.close()
        with E.writer_probe(root):pass
        lock=root/'runner.lock';before=lock.read_bytes();moved=root/'original-lock';lock.rename(moved);lock.write_bytes(before);lock.chmod(0o600)
        try:
            with self.assertRaises(Rejected):f.reopen()
        finally:lock.unlink();moved.rename(lock)
        f.reopen().check()

    def test_lock_identity_failure_after_health_assessment_cannot_record_healthy(self):
        f=self.fixture();real_runtime=L.runtime;real_stat=os.fstat;lock=f.root/'runner.lock';inode=lock.stat().st_ino;calls=0
        def runtime(path):
            def stated(fd):
                nonlocal calls
                value=real_stat(fd)
                if f.mono==1010 and value.st_ino==inode:
                    calls+=1
                    if calls==3:os.link(lock,f.root/'retained-lock-link')
                return value
            with patch.object(os,'fstat',side_effect=stated):return real_runtime(path)
        with ExitStack() as stack:
            f.clocks(stack);f.publish();stack.enter_context(patch.object(L,'runtime',side_effect=runtime))
            with self.assertRaises(F.IdentityViolation):self.observe(f)
        row=f.saved();rejected=row['rejected_sample']
        self.assertEqual(row['samples'],1);self.assertFalse(rejected['healthy'])
        self.assertIn('OBJECT_IDENTITY',rejected['failed_fields'])
        self.assertEqual(rejected['identity_failure']['changed_fields'],['file_links'])
