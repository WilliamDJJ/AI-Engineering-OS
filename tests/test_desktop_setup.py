"""Isolated optional-setup provider; zero real member/profile effects."""
import copy,tempfile,unittest,uuid
from pathlib import Path
from unittest.mock import patch
from bridge.mac_local import desktop_setup as S
from bridge.mac_local.local import Rejected
class Fake:
    profile=None;sha='a'*64
    def __init__(self):
        self.squad=str(uuid.uuid4());self.workspace=str(uuid.uuid4());self.runtime=str(uuid.uuid4());self.calls=[];self.fail_after=False
        self.agents={str(uuid.uuid4()):{'role':r} for r in S.ROLES}
        for k,a in self.agents.items():a.update(id=k,name=a['role'],workspace_id=self.workspace,runtime_id=self.runtime,model='observed-fixture',thinking_level='high',service_tier='default',max_concurrent_tasks=2)
    def call(self,args):
        self.calls.append(args)
        if args==['daemon','status']:return {'cli_version':'synthetic-local-daemon','status':'running','os':'darwin','workspaces':[{'id':self.workspace,'runtimes':[self.runtime]}]}
        if args==['runtime','profile','list']:return []
        if args==['squad','list']:return [{'id':self.squad,'name':'Synthetic squad','workspace_id':self.workspace}]
        if args==['runtime','list']:return [{'id':self.runtime,'name':'Synthetic Mac','status':'online','workspace_id':self.workspace}]
        if args==['squad','get',self.squad]:return {'id':self.squad,'workspace_id':self.workspace}
        if args==['squad','member','list',self.squad]:return [{'id':str(uuid.uuid4()),'squad_id':self.squad,'member_id':k,'member_type':'agent','role':a['role']} for k,a in self.agents.items()]
        if args[:2]==['agent','get']:return copy.deepcopy(self.agents[args[2]])
        if args[:2]==['agent','update']:
            self.agents[args[2]]['max_concurrent_tasks']=1
            if self.fail_after:raise TimeoutError('possible update')
            return copy.deepcopy(self.agents[args[2]])
        raise AssertionError(args)
    @property
    def mutations(self):return [x for x in self.calls if x[:2]==['agent','update']]
class SetupTests(unittest.TestCase):
    def setUp(self):
        self.f=Fake();self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve()
        p=patch.object(S,'task_context',return_value=False);p.start();self.addCleanup(p.stop)
    def proposal(self,mode='recommended'):return S.propose(self.f,self.f.squad,mode)
    def apply(self,p):return S.apply(self.f,p['proposal'],p['sha256'],self.root)
    def test_minimal_read_only_inspection(self):
        r=S.discover(self.f);self.assertEqual(len(r['squads']),1);self.assertEqual(self.f.mutations,[]);self.assertIn('UNAVAILABLE',r['model_catalog'])
    def test_unavailable_auth_does_not_login(self):
        with patch.object(self.f,'call',side_effect=Rejected('no login')):self.assertEqual(S.discover(self.f)['authentication'],'NOT_CHECKED')
    def test_reuse_no_updates(self):
        p=self.proposal('reuse');self.assertEqual(p['proposal']['changes'],[]);self.apply(p);self.assertEqual(self.f.mutations,[])
    def test_exact_diff_and_identical_reentry(self):
        p=self.proposal();self.assertEqual(len(p['proposal']['changes']),4);self.assertEqual(self.apply(p)['state'],'CONFIRMED');self.assertEqual(self.apply(p)['state'],'RECONCILED');self.assertEqual(len(self.f.mutations),4)
    def test_task_denial_before_journal(self):
        p=self.proposal()
        with patch.object(S,'task_context',return_value=True),self.assertRaises(Rejected):self.apply(p)
        self.assertFalse((self.root/'.ai').exists());self.assertEqual(self.f.mutations,[])
    def test_wrong_hash_or_widened_diff(self):
        p=self.proposal();p['sha256']='b'*64
        with self.assertRaises(Rejected):self.apply(p)
        p['proposal']['changes'][0]['after']['model']='unreviewed';p['sha256']=S.digest(p['proposal'])
        with self.assertRaises(Rejected):self.apply(p)
        self.assertEqual(self.f.mutations,[])
    def test_stale_runtime_and_ambiguous_roles(self):
        p=self.proposal();next(iter(self.f.agents.values()))['runtime_id']=str(uuid.uuid4())
        with self.assertRaises(Rejected):self.apply(p)
        next(iter(self.f.agents.values()))['role']='reviewer'
        with self.assertRaises(Rejected):self.proposal()
        self.assertEqual(self.f.mutations,[])
    def test_partial_interruption_no_blind_retry(self):
        p=self.proposal();self.f.fail_after=True
        with self.assertRaises(TimeoutError):self.apply(p)
        self.f.fail_after=False
        with self.assertRaisesRegex(Rejected,'OUTCOME_UNKNOWN'):self.apply(p)
        self.assertEqual(len(self.f.mutations),1)
    def test_missing_result_reconciles(self):
        p=self.proposal();old=S.Tree.write
        def cut(tree,rel,raw,*a,**kw):
            if rel.endswith('/result.json'):raise InterruptedError('result cut')
            return old(tree,rel,raw,*a,**kw)
        with patch.object(S.Tree,'write',cut),self.assertRaises(InterruptedError):self.apply(p)
        self.assertEqual(self.apply(p)['state'],'RECONCILED');self.assertEqual(len(self.f.mutations),4)

class ProvisionFake(Fake):
    def __init__(self):
        super().__init__();self.actor=str(uuid.uuid4());self.created={};self.squads={};self.members={};self.writes=[];self.cut=None
    def call(self,args):
        if args[:3]==['user','profile','get']:return {'id':self.actor}
        if args[:2]==['runtime','get']:return {'id':self.runtime,'workspace_id':self.workspace}
        if args==['agent','list']:return list(self.created.values())
        if args==['squad','list']:return list(self.squads.values())
        if args[:2] in (['agent','create'],['squad','create']):
            flags=dict(zip(args[2::2],args[3::2]));ident=str(uuid.uuid4());self.writes.append(args)
            if args[0]=='agent':
                a={k[2:].replace('-','_'):v for k,v in flags.items()};a.update(id=ident,owner_id=self.actor,workspace_id=self.workspace,max_concurrent_tasks=1);self.created[ident]=a
            else:
                self.squads[ident]={'id':ident,'name':flags['--name'],'description':flags['--description'],'creator_id':self.actor,'workspace_id':self.workspace}
                self.members[ident]=[{'id':str(uuid.uuid4()),'squad_id':ident,'member_id':flags['--leader'],'member_type':'agent','role':'leader'}]
            if self.cut==args[:2]:raise TimeoutError('possible creation')
            return {'id':ident}
        if args[:2]==['agent','get'] and args[2] in self.created:return copy.deepcopy(self.created[args[2]])
        if args[:2]==['squad','get'] and args[2] in self.squads:return copy.deepcopy(self.squads[args[2]])
        if args[:3]==['squad','member','list'] and args[3] in self.members:return copy.deepcopy(self.members[args[3]])
        if args[:3]==['squad','member','add']:
            self.writes.append(args);flags=dict(zip(args[4::2],args[5::2]));r={'id':str(uuid.uuid4()),'squad_id':args[3],'member_id':flags['--member-id'],'member_type':'agent','role':flags['--role']};self.members[args[3]].append(r);return r
        return super().call(args)

class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.f=ProvisionFake();self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve()
        p=patch.object(S,'task_context',return_value=False);p.start();self.addCleanup(p.stop)
    def proposal(self):return S.creation_proposal(self.f,self.root,self.f.runtime,'Synthetic squad',model='explicit-fixture-model',thinking='high',frontend='Work Cloud')
    def apply(self,p):return S.apply(self.f,p['proposal'],p['sha256'],self.root)
    def test_four_roles_exact_runtime_model_frontend_and_reentry(self):
        p=self.proposal();r=self.apply(p);self.assertEqual(r['new_runs'],0);self.assertEqual(r['model_execution'],'NOT_RUN');self.assertEqual(r['frontend_delivery'],'UNVERIFIED_LOCAL_FILE_FALLBACK')
        self.assertEqual(len(self.f.created),4);self.assertEqual(len(self.f.squads),1);self.assertEqual(len(self.f.writes),8)
        self.assertEqual(self.apply(p),r);self.assertEqual(len(self.f.writes),8)
    def test_possible_creation_is_not_repeated(self):
        p=self.proposal();self.f.cut=['agent','create']
        with self.assertRaises(TimeoutError):self.apply(p)
        self.f.cut=None
        with self.assertRaisesRegex(Rejected,'OUTCOME_UNKNOWN'):self.apply(p)
        self.assertEqual(len(self.f.created),1);self.assertEqual(len(self.f.writes),1)
    def test_saved_response_continues_after_readback_interruption(self):
        p=self.proposal();old=self.f.call;cut=[True]
        def call(args):
            if args[:2]==['agent','get'] and self.f.created and cut[0]:cut[0]=False;raise OSError('readback interruption')
            return old(args)
        with patch.object(self.f,'call',call),self.assertRaises(OSError):self.apply(p)
        self.assertEqual(self.apply(p)['state'],'CONFIRMED');self.assertEqual(len(self.f.created),4)
    def test_existing_collision_and_task_context_deny(self):
        p=self.proposal();self.f.created['x']={'id':str(uuid.uuid4()),'name':'Synthetic squad — leader'}
        with self.assertRaises(Rejected):self.apply(p)
        self.assertEqual(self.f.writes,[])
        with patch.object(S,'task_context',return_value=True),self.assertRaises(Rejected):self.apply(p)
    def test_actor_or_project_replacement_rejects(self):
        p=self.proposal();self.f.actor=str(uuid.uuid4())
        with self.assertRaises(Rejected):self.apply(p)
        self.assertEqual(self.f.writes,[])
    def test_dotted_profile_only_with_synthetic_genuine_context(self):
        cli=self.root/'multica';cli.write_text('#!/bin/sh\nexit 0\n');cli.chmod(0o700)
        self.assertEqual(S.CLI(cli,'synthetic.example.test').profile,'synthetic.example.test')
        with patch.object(S,'task_context',return_value=True),self.assertRaises(Rejected):S.CLI(cli,'synthetic.example.test')
        self.assertEqual(S.CLI(cli).profile,None)
