"""Build only enumerated original sources; never export the private checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import zipfile

TOP=('README.zh-CN.md','README.md','LICENSE','NOTICE','pyproject.toml','MANIFEST.in','bridge/__init__.py')
CORE=('metadata_gate','isolated_runner','verification_acquisition','verification_namespace','runtime_boundary','predecessor_read','completed_unit','__init__','__main__','conversation','native_comments','maintenance_admission','maintenance_recovery','admission','deployment','desktop','desktop_setup','desktop_workflow','desktop_decisions','domain','evolution','fault_control','fixtures','fs_identity','linux_platform','platform_service','health','identity_upgrade','initializer','installation','lifecycle','local','mock','native','operations','package_identity','provider','runner','scope','store','testing','workflow','offline','fresh')
CORE += ('native_credentials', 'native_runtime', 'native_setup', 'keychain_backend', 'relay', 'relay_admission', 'relay_commands', 'relay_connection', 'relay_crypto', 'relay_pairing', 'relay_provisioning', 'relay_responses', 'relay_session', 'relay_site', 'relay_transport', 'synthetic_site', 'work_client', 'relay_dependencies')
PROTOCOL=('__init__','errors','records','rendering','handoff','state_machine')

SOURCE_FILE_MODE = 0o644

def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()

def allowlist(root):
    files=list(TOP)+['bridge/mac_local/'+x+'.py' for x in CORE]+['bridge/mac_local/protocol/'+x+'.py' for x in PROTOCOL]
    for prefix,pattern in [('docs','*.md'),('tools','*.py'),('tests','*.py'),('tests','*.js'),('tests','*.json'),('bridge/mac_local/data','*')]:
        files += [str(p.relative_to(root)) for p in sorted((root/prefix).rglob(pattern)) if p.is_file() and '__pycache__' not in p.parts]
    files += ['desktop/' + name for name in ('AppMain.swift','CoreInspection.swift','SourceDelivery.swift','DeliveryView.swift','PlansView.swift','OperationsView.swift','WorkflowPresentation.swift','UIVerification.swift','RuntimeEntry.swift','ReviewedEnvironment.swift','PlanViewTests.swift','WorkflowUsabilityTests.swift','CorePanelRejectionTests.swift','InspectionTests.swift','DeliveryTests.swift','README.md','build_preview.py','build_app.py','wheel_identity.py','verify_app.py')]
    files += [str(p.relative_to(root)) for p in sorted((root/'.agents/skills').rglob('*')) if p.is_file()]
    for rel in files:
        p=root/rel
        if not p.is_file() or p.is_symlink() or p.stat().st_nlink!=1:raise ValueError('Missing/unsafe allowlisted source '+rel)
    return sorted(set(files))


def build(root,output):
    import tomllib,ast
    metadata=tomllib.loads((root/'pyproject.toml').read_text())['project']['version']
    module=ast.parse((root/'bridge/mac_local/__init__.py').read_text())
    runtime=next(ast.literal_eval(n.value) for n in module.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='__version__' for t in n.targets))
    if metadata!=runtime or runtime!='1.1.61':raise ValueError('Release version mismatch')
    if __package__:
        from .release_docs import check_release_docs
    else:
        from release_docs import check_release_docs
    check_release_docs(root, runtime)
    if output.exists():raise ValueError('Output must be absent; preserve previous artifacts')
    output.mkdir(mode=0o700)
    # The backend records permissions on its generated wheel metadata. Fix its
    # file-creation mask inside this dedicated process and private output tree.
    previous_mask = os.umask(0o022)
    try:
        return _build_artifacts(root, output, runtime)
    finally:
        os.umask(previous_mask)


def _build_artifacts(root, output, runtime):
    if __package__:
        from .release_sdist import RELEASE_EPOCH, write_release_tar
        from .verify_release import scan_source
    else:
        from release_sdist import RELEASE_EPOCH, write_release_tar
        from verify_release import scan_source
    source=output/'source';source.mkdir()
    generated = root / 'bridge/mac_local/package-files.json'
    if generated.exists() and stat.S_IMODE(generated.stat().st_mode) != SOURCE_FILE_MODE:
        raise ValueError('Public source file must have mode 0644: bridge/mac_local/package-files.json')
    for rel in allowlist(root):
        original = root / rel
        if stat.S_IMODE(original.stat().st_mode) != SOURCE_FILE_MODE:
            raise ValueError(f'Public source file must have mode 0644: {rel}')
        target = source / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(original, target)
    mapping={str(p.relative_to(source/'bridge')):sha(p.read_bytes()) for p in sorted((source/'bridge').rglob('*')) if p.is_file()}
    (source/'bridge/mac_local/package-files.json').write_bytes(canonical(mapping))
    scan_source(source)
    dist=output/'dist';dist.mkdir()
    # The pure Python backend runs in this same bounded build process.
    # No hidden backend child is created. Build dependencies are preinstalled.
    old_cwd=os.getcwd();old_epoch=os.environ.get('SOURCE_DATE_EPOCH')
    try:
        os.chdir(source);os.environ['SOURCE_DATE_EPOCH']=str(RELEASE_EPOCH)
        import setuptools.build_meta as backend
        backend.build_wheel(str(dist));backend.build_sdist(str(dist))
    finally:
        os.chdir(old_cwd)
        if old_epoch is None:os.environ.pop('SOURCE_DATE_EPOCH',None)
        else:os.environ['SOURCE_DATE_EPOCH']=old_epoch
    # Build-generated directories do not belong in the reviewed source export.
    audited=allowlist(source)+['bridge/mac_local/package-files.json']
    z=output/f'ai-engineering-os-{runtime}-source.zip';t=output/f'ai-engineering-os-{runtime}-source.tar.gz'
    with zipfile.ZipFile(z,'w',compression=zipfile.ZIP_DEFLATED) as out:
        for rel in audited:
            info=zipfile.ZipInfo(f'ai-engineering-os-{runtime}/'+rel,date_time=(2026,9,30,0,0,0));info.create_system=3;info.external_attr=(stat.S_IFREG | SOURCE_FILE_MODE)<<16
            out.writestr(info,(source/rel).read_bytes())
    write_release_tar(t, source, f'ai-engineering-os-{runtime}', audited)
    manifest={'schema':1,'version':runtime,'package_source_sha256':sha(canonical(mapping)),
              'package_manifest_sha256':sha(canonical(mapping)),
              'source_files':{rel:sha((source/rel).read_bytes()) for rel in audited},
              'artifacts':{str(p.relative_to(output)):sha(p.read_bytes()) for p in [*sorted(dist.iterdir()),z,t]}}
    (output/'release-manifest.json').write_bytes(canonical(manifest))
    return manifest

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    result=build(Path(__file__).resolve().parents[1],args.output.absolute())
    print(json.dumps(result['artifacts'],indent=2))
