"""Installed, local mock workflows. This entry cannot dispatch native operations."""
import argparse,json,sqlite3,sys
from pathlib import Path
from .mock import MockWorkspace as OfflineWorkspace

def main():
    from . import __version__
    from .__main__ import run
    from .local import Rejected
    from .package_identity import verify
    from .health import deadline_scope,poll
    p=argparse.ArgumentParser(prog='ai-engineering-os-mock',description=__doc__)
    p.add_argument('--version',action='version',version='%(prog)s '+__version__)
    sub=p.add_subparsers(dest='command',required=True)
    for name in ('help','doctor','version'):sub.add_parser(name)
    init=sub.add_parser('init');init.add_argument('--mode',choices=('mock',),required=True);init.add_argument('--root',type=Path,required=True)
    for name in ('demo','draft','preview','prepare','approval','publish','execute','readback'):
        c=sub.add_parser(name);c.add_argument('--workspace',type=Path,required=True);c.add_argument('--request-id')
        if name=='draft':c.add_argument('--input',type=Path,required=True)
        if name=='approval':c.add_argument('action',choices=('publish','execute'));c.add_argument('--confirm-mock-decision',action='store_true',required=True)
    args=p.parse_args()
    if args.command=='help':p.print_help();return 0
    try:
        with deadline_scope(seconds=3,category='INSTALLED_OFFLINE_MOCK'):
            identity=verify(installed=True)
            result=run(args);poll()
            print(json.dumps({'scope':'INSTALLED_OFFLINE_MOCK','native_authority':False,'production_effects':0,'package':identity,'result':result},sort_keys=True,separators=(',',':')));poll()
        return 0
    except (Rejected,OSError,ValueError,KeyError,TypeError,sqlite3.DatabaseError) as error:
        print(json.dumps({'result':'REJECTED','scope':'INSTALLED_OFFLINE_MOCK','reason':type(error).__name__+': '+str(error)[:512],'native_authority':False},separators=(',',':')),file=sys.stderr)
        return 2
