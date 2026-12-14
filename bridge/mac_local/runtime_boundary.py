"""Exact successor-consumer containment of an immutable installed predecessor.

This is system containment only. It neither validates the old runtime for
restart nor writes the business database. Ordinary evolution remains separate.
"""
from pathlib import Path
import copy
from contextlib import contextmanager
from . import evolution as E, installation as I, lifecycle as L, platform_service as P
from . import maintenance_recovery as R, fs_identity as F
from .admission import Layout, configured_reader, document_marker, digest
from .deployment import Deployment
from .domain import OwnedTree, checked_path
from .health import Budget, CURRENT
from .local import Rejected, strict_json, fields
from .health import poll,remaining
from .protocol.rendering import canonical_json_bytes as encode, content_sha256

MARKER = 'AIEB-INSTALLED-CONTAINMENT-V1'

def operation_budget():
    from .health import deadline_scope
    return deadline_scope(seconds=15, category='INSTALLED_PREDECESSOR_CONTAINMENT')


def validate_observation(value, argv, plistpath, *, absent=None, process_args=None):
    """Normalized bounded original observation, never a raw platform dictionary."""
    fields(value,{'status','process'})
    status=value['status']
    fields(status,{'returncode','absent','pid','plist_path','program','arguments'})
    if type(status['returncode']) is not int or type(status['absent']) is not bool:
        raise Rejected('Malformed containment status')
    if absent is not None and status['absent'] is not absent:
        raise Rejected('Containment absence differs')
    if status['absent']:
        if status['returncode']==0 or any(status[k] is not None for k in ('pid','plist_path','program','arguments')) or value['process'] is not None:
            raise Rejected('Contradictory absent containment status')
    else:
        if status['returncode']!=0 or (status['plist_path'],status['program'],status['arguments'])!=(str(plistpath),argv[0],argv):
            raise Rejected('Loaded predecessor does not match owned entry')
        pid=status['pid']
        if pid is None:
            if value['process'] is not None:raise Rejected('Unexpected containment process')
        elif (type(pid) is not int or pid<=1 or not isinstance(value['process'],str)
              or not value['process'].endswith(' '.join(process_args or argv)) or len(value['process'])>65536):
            raise Rejected('Invalid containment process identity')
    return value


def validate_intent(value, expected, review, label, argv, plistpath, process_args=None):
    fields(value,{'schema','kind','label','scope','review','before',
                  'application_control_success','business_admitted','old_runtime_restart_permit'})
    if (type(value['schema']) is not int or value['schema']!=1 or
        value['kind']!='EXACT_INSTALLED_PREDECESSOR_SYSTEM_STOP' or
        value['label']!=label or value['scope']!=expected or value['review']!=review or
        any(value[k] is not False for k in ('application_control_success','business_admitted','old_runtime_restart_permit'))):
        raise Rejected('Conflicting installed containment intent')
    validate_observation(value['before'],argv,plistpath,process_args=process_args)
    return value


def validate_result(value, intent, label, argv, plistpath, process_args=None):
    fields(value,{'schema','kind','scope_sha256','intent_sha256','label','before','effect','after',
                  'application_control_success','business_admitted','old_runtime_restart_permit'})
    if (type(value['schema']) is not int or value['schema']!=1 or value['kind']!='SYSTEM_CONTAINMENT'
        or value['scope_sha256']!=digest(intent['scope']) or value['intent_sha256']!=digest(intent)
        or value['label']!=label or value['before']!=intent['before']
        or any(value[k] is not False for k in ('application_control_success','business_admitted','old_runtime_restart_permit'))):
        raise Rejected('Conflicting installed containment result')
    validate_observation(value['after'],argv,plistpath,absent=True)
    effect=value['effect'];fields(effect,{'operation','disposition','returncode'})
    if intent['before']['status']['absent']:
        valid=effect=={'operation':'NONE','disposition':'ALREADY_ABSENT','returncode':None}
    else:
        valid=(effect['operation']=='bootout' and
            ((effect['disposition']=='RETURNED_AND_ABSENT' and type(effect['returncode']) is int and effect['returncode']==0)
             or (effect['disposition']=='RECONCILED_ABSENCE' and effect['returncode'] is None)))
    if not valid:raise Rejected('Invalid containment effect disposition')
    return value


def read_record(tree, base, name):
    """The immutable digest companion commits the complete original bytes.

    Partial publication is retained and refused, never silently completed.
    This detects changed local proof; it is not a signature or source admission.
    """
    value=E.read(tree.path(base+'/'+name+'.json'))
    proof=E.read(tree.path(base+'/'+name+'-proof.json'))
    fields(proof,{'schema','kind','sha256'})
    if type(proof['schema']) is not int or proof!={'schema':1,'kind':'CONTAINMENT_RECORD_BYTES','sha256':digest(value)}:
        raise Rejected('Changed immutable containment record')
    return value


def publish_record(tree,base,name,value):
    from .health import poll
    poll()
    tree.write(base+'/'+name+'.json',encode(value))
    poll()
    tree.write(base+'/'+name+'-proof.json',encode({'schema':1,'kind':'CONTAINMENT_RECORD_BYTES','sha256':digest(value)}))
    poll()
    if read_record(tree,base,name)!=value:raise Rejected('Containment record publication differs')


def proof(successor, old, *, deployment):
    """Exact source/input-review tuple; no effect or cached validation."""
    root=Path(old['root']);tree=OwnedTree(root)
    owner_path=tree.path('service-owner.json');owner=E.read(owner_path)
    plist=Path(old['service']['launchagents'])/P.filename(old)
    files=[Path(successor['predecessor']['path']),owner_path,plist]
    refs={str(p):R.file_obligation(p) for p in files}
    objects={str(p):F.persistent(p) for p in
             (root,deployment.path('system'),tree.path('runner.lock'),
              tree.path('service-control.lock'),tree.path('fault-control.lock'))}
    return {'result':'CONTAINMENT_SOURCE_PASS','operation':'EXACT_PREDECESSOR_SYSTEM_STOP_ONLY',
            'successor_core_sha256':digest({k:v for k,v in successor.items() if k!='review'}),
            'consumer_installation_sha256':digest(successor['installation']),
            'predecessor_config_sha256':digest(old),'domain_id':old['domain_id'],
            'generation':old['generation'],'root':old['root'],'revision':old['revision'],
            'objects':objects,'files':refs}


def run(successor, review, *, stop=False, reader=None, layout=None, boundary=None,
        deployment=None, checkpoint=lambda _:None):
    # This scope includes source/runtime verification, reads and platform waits.
    with operation_budget():
        I.verify(successor)
        deployment=Deployment.from_config(successor,deployment or getattr(reader,'deployment',None))
        if successor.get('schema_version')!=4 or successor.get('service_transition')!={'kind':'INSTALLED_RUNTIME'}:
            raise Rejected('Exact installed successor containment required')
        old=E.validate_successor(successor,deployment=deployment)
        layout=layout or Layout.native(deployment)
        root=Path(old['root']);tree=OwnedTree(root)
        if root!=layout.domain_root or checked_path(Path(old['config_path']))!=E.configuration_path(old,layout.system,deployment=deployment):
            raise Rejected('Foreign predecessor containment root/config')
        reader=reader or configured_reader(successor,deployment=deployment)
        boundary=boundary or P.boundary(old)
        if bool(boundary.production)==layout.test or bool(reader.production)!=bool(boundary.production):
            raise Rejected('Containment evidence/platform boundary differs')
        # Historical review authenticates the old config, never its failed runtime.
        expected=proof(successor,old,deployment=deployment)
        E.historical(old,reader,deployment=deployment)
        row=E.evidence({**successor,'review':review},reader,deployment=deployment)
        if document_marker(row['content'],MARKER)!=expected:
            raise Rejected('Installed containment source/input review mismatch')
        # No old installation.verify/service_settings/open/admission entrance here.
        # Verify only the exact old service tuple and persisted owner.
        owner=E.read(tree.path('service-owner.json'))
        contract=old.get('identity_contract')
        if not F.matches(root,old['genesis']['root_identity'],contract) or not F.matches(root,owner.get('root_identity'),contract):
            raise Rejected('Predecessor root ownership changed')
        for p in (layout.system,tree.path('runner.lock')):
            if not contract or not F.matches(p,contract['objects'][str(p)]['persistent']):
                raise Rejected('Predecessor system/writer object changed')
        service=old['service'];label=P.label(old);plistpath=Path(service['launchagents'])/P.filename(old)
        if service['launchagents']!=str(layout.system/'LaunchAgents' if layout.test else Path(deployment.value['service_paths']['launchagents'])):
            raise Rejected('Predecessor service directory changed')
        raw=R.obligation_bytes(expected['files'][str(plistpath)]);plist=P.decode(old,raw)
        argv=I.argv(old,Path(old['config_path']));process_args=I.process_argv(old,Path(old['config_path']))
        if (owner.get('domain_id'),owner.get('label'),owner.get('config_sha256'),owner.get('revision'),owner.get('plist'),owner.get('plist_sha256'))!=(
                old['domain_id'],label,digest(old),old['revision'],str(plistpath),content_sha256(raw)):
            raise Rejected('Predecessor owner/plist/config mismatch')
        if (plist.get('Label'),plist.get('ProgramArguments'),plist.get('WorkingDirectory'),
            plist.get('StandardOutPath'),plist.get('StandardErrorPath'))!=(
                label,argv,service['cwd'],str(Path(service['logs'])/'stdout.log'),str(Path(service['logs'])/'stderr.log')):
            raise Rejected('Foreign predecessor service entry')
        def fresh():
            R.poll()
            current=E.read(successor['config_path'])
            if {k:v for k,v in current.items() if k!='review'}!={k:v for k,v in successor.items() if k!='review'}:
                raise Rejected('Successor changed during containment')
            if proof(successor,old,deployment=deployment)!=expected:
                raise Rejected('Predecessor containment objects changed')
        def target():
            fresh();poll()
            status=boundary.call('print',label,timeout=remaining(15))
            poll();fresh()
            absent=status.get('absent') is True
            process=None
            if absent:
                value={'status':{'returncode':status.get('returncode'),'absent':True,'pid':status.get('pid'),
                                'plist_path':None,'program':None,'arguments':None},'process':None}
            else:
                if status.get('pid') is not None:
                    process=L.process_identity(status['pid'],timeout=remaining(5))
                    poll();fresh()
                value={'status':{k:status.get(k) for k in ('returncode','pid','plist_path','program','arguments')},
                       'process':process}
                value['status']['absent']=False
            poll()
            return validate_observation(value,argv,plistpath,process_args=process_args)
        before=target()
        diagnosis={'kind':'INSTALLED_PREDECESSOR_DIAGNOSIS','scope_sha256':digest(expected),
                   'predecessor_config_sha256':digest(old),'before':before,
                   'business_permit':False,'old_runtime_restart_permit':False}
        if not stop:
            poll();return diagnosis
        L.coordinator_mutation(boundary);poll()
        with tree.lock('service-control.lock'),E.writer_probe(root):
            fresh();R.reject_ordinary(tree)
            base='containment/installed-'+digest(expected)
            intentpath=tree.path(base+'/intent.json');resultpath=tree.path(base+'/result.json')
            current=target()
            # All waits above finish before the locked publication admission.
            with R.ordinary_admission(tree):
                fresh();poll()
                any_intent=intentpath.exists() or tree.path(base+'/intent-proof.json').exists()
                any_result=resultpath.exists() or tree.path(base+'/result-proof.json').exists()
                if any_intent:
                    intent=validate_intent(read_record(tree,base,'intent'),expected,review,label,argv,plistpath,process_args)
                    if current['status']['absent'] is not True:
                        raise Rejected('Installed containment outcome unknown; never repeat')
                    if any_result:
                        result=validate_result(read_record(tree,base,'result'),intent,label,argv,plistpath,process_args)
                        poll()
                        # Preserve original result observation; current absence was
                        # freshly verified above and is not substituted into it.
                        return result
                    effect=({'operation':'NONE','disposition':'ALREADY_ABSENT','returncode':None}
                            if intent['before']['status']['absent'] else
                            {'operation':'bootout','disposition':'RECONCILED_ABSENCE','returncode':None})
                    new=False
                else:
                    if any_result or current!=before:raise Rejected('Containment target/intent changed')
                    intent={'schema':1,'kind':'EXACT_INSTALLED_PREDECESSOR_SYSTEM_STOP',
                            'label':label,'scope':expected,'review':copy.deepcopy(review),'before':before,
                            'application_control_success':False,'business_admitted':False,'old_runtime_restart_permit':False}
                    validate_intent(intent,expected,review,label,argv,plistpath,process_args)
                    publish_record(tree,base,'intent',intent);new=True
            if new:
                checkpoint('containment-intent');poll()
                if target()!=before:raise Rejected('Containment instance changed before platform call')
                with R.ordinary_admission(tree):
                    fresh();poll()
                    if read_record(tree,base,'intent')!=intent:raise Rejected('Original containment intent changed')
                    if before['status']['absent']:
                        effect={'operation':'NONE','disposition':'ALREADY_ABSENT','returncode':None}
                    else:
                        # Admission and exact fault lock remain owned for the one
                        # bounded external effect. Cancellation cannot pass this
                        # linearization point without obtaining that same lock.
                        raw=boundary.call('bootout',label,timeout=remaining(15))
                        poll()
                        if type(raw.get('returncode')) is not int or raw['returncode']!=0:
                            raise Rejected('System containment outcome unconfirmed')
                        effect={'operation':'bootout','disposition':'RETURNED_AND_ABSENT','returncode':0}
                checkpoint('containment-effect');poll()
            after=target()
            validate_observation(after,argv,plistpath,absent=True)
            with R.ordinary_admission(tree):
                fresh();poll()
                if read_record(tree,base,'intent')!=intent:raise Rejected('Original containment intent changed')
                result={'schema':1,'kind':'SYSTEM_CONTAINMENT','scope_sha256':digest(expected),
                        'intent_sha256':digest(intent),'label':label,'before':intent['before'],
                        'effect':effect,'after':after,'application_control_success':False,
                        'business_admitted':False,'old_runtime_restart_permit':False}
                validate_result(result,intent,label,argv,plistpath,process_args)
                publish_record(tree,base,'result',result)
            checkpoint('containment-result');poll()
            return result
