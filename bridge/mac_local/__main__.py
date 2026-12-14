"""Local drafts and mock workflows; native operations require reviewed installation."""
import argparse
import json
import platform
import sqlite3
import sys
from pathlib import Path
from . import __version__
from .local import Rejected,strict_json,Tree,save_draft,prepare_preview,TRIGGER
from .protocol.rendering import canonical_json_bytes


def parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version',action='version',version='%(prog)s '+__version__)
    commands=p.add_subparsers(dest='command',required=True)
    commands.add_parser('help')
    commands.add_parser('doctor')
    commands.add_parser('recovery',help='Separate finite recovery plan/arm/run/status/withdraw; recovery --help')
    commands.add_parser('maintenance-local',help='Scoped local maintenance status/cancel; maintenance-local --help')
    commands.add_parser('version')
    commands.add_parser('chat',help='Explicit active-conversation workflow; chat --help')
    commands.add_parser('desktop',help='Local plans and optional setup; desktop --help')
    commands.add_parser('desktop-native',help='Admitted read views and separate member decisions; desktop-native --help')
    init=commands.add_parser('init');init.add_argument('--mode',choices=('mock',),required=True);init.add_argument('--root',type=Path,required=True)
    for name in ('demo','draft','preview','prepare','approval','publish','execute','readback'):
        sub=commands.add_parser(name);sub.add_argument('--workspace',type=Path,required=True);sub.add_argument('--request-id')
        if name=='draft':sub.add_argument('--input',type=Path,required=True)
        if name=='approval':
            sub.add_argument('action',choices=('publish','execute'));sub.add_argument('--confirm-mock-decision',action='store_true',required=True)
    ident=commands.add_parser('project-identity');ident.add_argument('--root',type=Path,required=True)
    project=commands.add_parser('project-draft');project.add_argument('--root',type=Path,required=True);project.add_argument('--input',type=Path,required=True);project.add_argument('--request-id')
    preview=commands.add_parser('project-preview');preview.add_argument('--root',type=Path,required=True);preview.add_argument('--request-id',required=True);preview.add_argument('--project-id',required=True);preview.add_argument('--planning-reference',required=True)
    fresh=commands.add_parser('fresh').add_subparsers(dest='verb',required=True)
    for verb,operands in {'contract':('input',),'prepare':('input','config','installation'),
                          'bind-review':('config','review-reference'),'validate':('config',),'admit':('config',)}.items():
        sub=fresh.add_parser(verb)
        for operand in operands:sub.add_argument('--'+operand,type=Path,required=True)
    native=commands.add_parser('native');native.add_argument('action',choices=('submit',));native.add_argument('--config',type=Path,required=True)
    native.add_argument('--operation',choices=('inspect','register','publish','bind-execution','execute','capture','promote','register-project','chat-control'),required=True)
    native.add_argument('--input-relative',required=True)
    native.add_argument('--input-sha256');native.add_argument('--config-sha256');native.add_argument('--project-root')
    evo=commands.add_parser('evolution');evo.add_argument('verb',choices=('prepare','apply','inspect','diagnose-predecessor','contain-predecessor'));evo.add_argument('--config',type=Path,required=True);evo.add_argument('--review-relative');evo.add_argument('--output-relative')
    svc=commands.add_parser('service');svc.add_argument('verb',choices=('diagnose','safe-stop','install','start','status','stop','reconcile','second-instance','fault-stop','retire-legacy-control','observe','rollback'))
    svc.add_argument('--config',type=Path,required=True);svc.add_argument('--milestones-relative');svc.add_argument('--kind',choices=('final','recovery'));svc.add_argument('--interval',type=float,default=10);svc.add_argument('--signal',choices=('KILL',));svc.add_argument('--require-idle',action='store_true')
    canary=commands.add_parser('canary-draft');canary.add_argument('--config',type=Path,required=True);canary.add_argument('--request-id',required=True);canary.add_argument('--input-relative',required=True)
    install=commands.add_parser('installation-record');install.add_argument('--wheel-sha256',required=True);install.add_argument('--release-manifest',type=Path,required=True)
    return p


def _run(args):
    if args.command=='version':return {'version':__version__}
    if args.command=='doctor':
        from .package_identity import verify
        return {'version':__version__,'mode':'READ_ONLY','python':platform.python_version(),'platform':sys.platform,'prefix':sys.prefix,'base_prefix':sys.base_prefix,'isolated':bool(sys.flags.isolated),'package':verify(),'account_lookup':False,'native_acceptance':False}
    if args.command=='installation-record':
        from .installation import record
        return record(wheel_sha256=args.wheel_sha256,release_manifest=args.release_manifest)
    if args.command=='init':
        from .mock import MockWorkspace
        return MockWorkspace.create(args.root)
    if args.command in ('demo','draft','preview','prepare','approval','publish','execute','readback'):
        from .mock import MockWorkspace
        with MockWorkspace(args.workspace) as w:
            if args.command=='draft':return w.draft(strict_json(args.input.read_bytes()),args.request_id)
            if args.command in ('preview','prepare'):return w.preview(args.request_id)
            if args.command=='approval':return w.approval(args.action,args.request_id)
            if args.command=='demo':return w.demo()
            return getattr(w,args.command)(args.request_id)
    if args.command=='project-identity':
        from .fs_identity import persistent
        return persistent(args.root)
    if args.command=='project-draft':return save_draft(args.root,strict_json(args.input.read_bytes()),request_id=args.request_id)
    if args.command=='project-preview':return prepare_preview(args.root,args.request_id,args.project_id,human_trigger=TRIGGER,approval_ref=args.planning_reference)
    if args.command=='fresh':
        from . import fresh
        from .installation import require_entry
        require_entry()
        if args.verb=='contract':return fresh.contract(strict_json(args.input.read_bytes()))
        if args.verb=='prepare':return fresh.prepare(strict_json(args.input.read_bytes()),args.config,strict_json(args.installation.read_bytes()))
        if args.verb=='bind-review':return fresh.bind_review(args.config,strict_json(args.review_reference.read_bytes()))
        if args.verb=='validate':
            p=fresh.validate(args.config);return {'valid':True,'config_sha256':p.sha,'effects':0}
        return fresh.admit(args.config)
    from .evolution import read
    from .deployment import Deployment
    from .domain import OwnedTree
    from .installation import isolated_entry
    cfg=read(args.config);deployment=Deployment.from_config(cfg)
    isolated_entry(cfg,sys.argv[1:])
    root=OwnedTree(deployment.path('operation_root'))
    if args.command=='native':
        from .native import run_command
        return run_command(args.config,args.operation,args.input_relative,submit_mode=True,deployment=deployment,expected_input_sha256=args.input_sha256,expected_config_sha256=args.config_sha256,expected_project_root=args.project_root)
    if args.command=='canary-draft':
        from .admission import load_admission
        from .operations import canary_draft
        return canary_draft(load_admission(args.config,deployment=deployment),args.request_id,args.input_relative)
    if args.command=='service':
        from .lifecycle import service_command
        milestones=strict_json(root.read(args.milestones_relative)) if args.milestones_relative else None
        return service_command(args.config,args.verb,milestones=milestones,kind=args.kind,interval=args.interval,require_idle=args.require_idle,signal_name=args.signal,deployment=deployment)
    from .evolution import prepare,apply,inspect
    from .admission import configured_reader
    if args.verb=='inspect':return inspect(cfg,deployment=deployment)
    reader=configured_reader(cfg,deployment=deployment)
    if args.verb in ('diagnose-predecessor','contain-predecessor'):
        from .runtime_boundary import run as contain
        if not args.review_relative:raise Rejected('Exact containment source/input review required')
        return contain(cfg,read(root.path(args.review_relative)),reader=reader,
                       stop=args.verb=='contain-predecessor',deployment=deployment)
    if args.verb=='prepare':
        result=prepare(cfg,reader,deployment=deployment)
        if args.output_relative is None or root.path(args.output_relative)!=Path(cfg['evolution_plan']):raise Rejected('Exact reviewed plan destination required')
        from .maintenance_recovery import ordinary_admission
        from .health import poll
        from .evolution import writer_probe,check_preserved
        tree=OwnedTree(Path(cfg['root']))
        with tree.lock('service-control.lock'),writer_probe(tree.root),ordinary_admission(tree):
            check_preserved(result['before'],tree.root,exact=True,contract=cfg.get('identity_contract'),deployment=deployment)
            poll();root.write(args.output_relative,canonical_json_bytes(result));poll()
        return result
    if not args.review_relative or read(root.path(args.review_relative))!=cfg['review']:raise Rejected('Genuine review reference must match config')
    return apply(cfg,read(cfg['evolution_plan']),reader,deployment=deployment)


def run(args):
    # The real public dispatcher owns this scope before its first config read.
    if args.command == 'evolution':
        from .health import deadline_scope
        with deadline_scope(seconds=35, category='INSTALLED_EVOLUTION_ENTRY'):
            return _run(args)
    return _run(args)


def _main():
    if len(sys.argv)>1 and sys.argv[1]=='recovery':
        from .maintenance_recovery import main as recovery_main
        try:
            status=recovery_main(sys.argv[2:])
        except (Rejected,sqlite3.DatabaseError,OSError) as error:
            # The first error survives even if emitting the public disposition fails.
            try:
                print(canonical_json_bytes({'result':'REJECTED','reason':type(error).__name__+': '+str(error)[:512],
                    'next_action':'Preserve exact inputs and intents; no automatic retry.'}).decode(),end='',file=sys.stderr)
            except BaseException as secondary:
                error.add_note('Recovery error report failed: '+repr(secondary))
                raise error from secondary
            raise SystemExit(2)
        raise SystemExit(status)
    if len(sys.argv)>1 and sys.argv[1]=='maintenance-local':
        from .maintenance_admission import main as maintenance_main
        raise SystemExit(maintenance_main(sys.argv[2:]))
    if len(sys.argv)>1 and sys.argv[1]=='chat':
        from .conversation import main as chat_main
        raise SystemExit(chat_main(sys.argv[2:]))
    if len(sys.argv)>1 and sys.argv[1]=='desktop-native':
        from .desktop_workflow import main as workflow_main
        raise SystemExit(workflow_main(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == 'desktop':
        from .desktop import main as desktop_main
        raise SystemExit(desktop_main(sys.argv[2:]))
    p=parser()
    args=p.parse_args()
    if args.command=='help':p.print_help();return
    try:
        result=run(args)
    except (Rejected,sqlite3.DatabaseError,OSError,ValueError,KeyError,TypeError) as error:
        # Provider diagnostics and credentials are never forwarded here.
        print(canonical_json_bytes({'result':'REJECTED','reason':type(error).__name__+': '+str(error)[:512],
              'next_action':'Preserve inputs; use readback or service diagnose. Do not blindly repeat an unknown effect.'}).decode(),end='',file=sys.stderr)
        raise SystemExit(2)
    from .health import poll
    encoded=canonical_json_bytes(result).decode();poll()
    print(encoded,end='');poll()

def main():
    if len(sys.argv)>1 and sys.argv[1]=='evolution':
        from .health import deadline_scope
        with deadline_scope(seconds=35,category='PUBLIC_INSTALLED_EVOLUTION'):
            return _main()
    return _main()

if __name__=='__main__':main()
