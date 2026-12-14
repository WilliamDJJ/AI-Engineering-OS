"""Build a new isolated Mac app with a source-verified matching wheel and an explicitly selected external runtime.

Explicit local runtime input; no download, install, provider, service or auth action.
No CPython binary, stdlib or third-party runtime is redistributed.
"""
import argparse, hashlib, json, os, pathlib, plistlib, time, zipfile
import ast, base64, csv, email.parser, io, re, stat, sys, tomllib, unicodedata


def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def build_deadlines():
    from bridge.mac_local.health import CURRENT, CHECK_LIMIT, OPERATION_LIMIT, HealthFailure
    scope = CURRENT.get()
    require(scope is not None, 'Use the installed run-script budget for the App build')
    scope.poll()
    start = scope.started
    native = getattr(sys, '_aieb_native_prestart', None)
    if native is not None:
        start = min(start, native['started'])
    outer = min(scope.deadline, start + CHECK_LIMIT)
    work = min(start + OPERATION_LIMIT, outer - 1)
    if time.monotonic() >= work:
        raise HealthFailure('APP_BUILD_WORK_DEADLINE')
    return work, outer


def run(args):
    from bridge.mac_local.provider import OwnedChild
    work, outer = build_deadlines()
    argv = [str(x) for x in args]
    code, stdout, stderr = OwnedChild().run(argv, pathlib.Path.cwd(), work_end=work,
                                           collect_end=outer, output_limit=262144)
    if code:
        raise ValueError(f'App build step {pathlib.Path(argv[0]).name} exited {code}')
    build_deadlines()
    return stdout.decode('utf-8')


MEMBER_LIMIT = 16 * 1024 * 1024
TOTAL_LIMIT = 64 * 1024 * 1024
MAP = 'bridge/mac_local/package-files.json'
SWIFT = ('CoreInspection.swift', 'SourceDelivery.swift', 'DeliveryView.swift', 'PlansView.swift',
         'OperationsView.swift', 'WorkflowPresentation.swift', 'UIVerification.swift', 'ReviewedEnvironment.swift')
DESKTOP = (*SWIFT, 'RuntimeEntry.swift', 'AppMain.swift', 'build_app.py', 'wheel_identity.py')


def require(value, message):
    if not value:
        raise ValueError(message)


def object_value(value, label):
    require(isinstance(value, dict), label + ' must be a JSON object')
    return value


def path_field(mapping, key, label):
    value = mapping.get(key)
    require(isinstance(value, str) and value and chr(0) not in value, label + ' requires a path for ' + key)
    path = pathlib.Path(value)
    require(path.is_absolute() and str(path) == value and '..' not in path.parts, label + ' requires a canonical absolute ' + key)
    return path


def digest_value(value, label):
    require(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value), label + ' requires a SHA-256 digest')
    return value


def reference_bytes(value, label, limit):
    reference = object_value(value, label)
    require(set(reference) == {'path', 'sha256'}, label + ' requires path and sha256')
    return owned_bytes(path_field(reference, 'path', label), limit, digest_value(reference['sha256'], label))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    def unique(items):
        result = dict(items)
        require(len(result) == len(items), 'Duplicate JSON field')
        return result
    try:
        return json.loads(data, object_pairs_hook=unique)
    except RecursionError as error:
        raise ValueError('JSON nesting exceeds the supported depth') from error


def owned_bytes(path, limit, expected):
    """Retain bytes from one canonical, single-link owned file."""
    digest_value(expected, 'Selected input')
    try:
        canonical = path.resolve()
    except RuntimeError as error:
        raise ValueError('Canonical input path required') from error
    require(path.is_absolute() and canonical == path, 'Canonical input path required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and before.st_nlink == 1
                and not before.st_mode & 0o022 and 0 < before.st_size <= limit, 'Unsafe or oversized input')
        data = bytearray()
        while len(data) < before.st_size:
            block = os.read(fd, min(65536, before.st_size - len(data)))
            require(block, 'Input ended early')
            data.extend(block)
        def identity(s):
            return (s.st_dev, s.st_ino, s.st_uid, s.st_nlink, s.st_mode, s.st_size, s.st_ctime_ns, s.st_mtime_ns)
        require(identity(before) == identity(os.fstat(fd)) == identity(path.lstat()), 'Input changed during read')
    finally:
        os.close(fd)
    require(isinstance(expected, str) and digest(data) == expected, 'Input differs from selected digest')
    return bytes(data)


def inspect_payload(wheel, install, manifest, source):
    """Data verification only. The calling entry separately authenticates installation and review."""
    manifest = object_value(manifest, 'Release manifest')
    version = manifest.get('version')
    require(isinstance(version, str) and re.fullmatch(r'[0-9]{1,4}[.][0-9]{1,4}[.][0-9]{1,4}', version), 'Invalid release version')
    require(wheel.name == f'ai_engineering_os-{version}-py3-none-any.whl', 'Wheel filename and release differ')
    whash = digest_value(install.get('wheel_sha256'), 'Installation wheel')
    artifacts = object_value(manifest.get('artifacts'), 'Release manifest artifacts')
    require(artifacts.get('dist/' + wheel.name) == whash, 'Reviewed release and installation wheel differ')
    payload = owned_bytes(wheel, MEMBER_LIMIT, whash)
    sources = object_value(manifest.get('source_files'), 'Release manifest source_files')
    selected = {name: owned_bytes(source / 'desktop' / name, MEMBER_LIMIT, sources.get('desktop/' + name))
                for name in DESKTOP}
    for name in ('LICENSE', 'NOTICE', 'pyproject.toml', 'bridge/mac_local/__init__.py'):
        selected[name] = owned_bytes(source / name, MEMBER_LIMIT, sources.get(name))
    project = object_value(tomllib.loads(selected['pyproject.toml'].decode()).get('project'), 'Extracted project metadata')
    require(project.get('version') == version, 'Extracted source version differs')
    package = {}
    with zipfile.ZipFile(io.BytesIO(payload)) as z:
        infos = z.infolist()
        names = {i.filename for i in infos}
        require(len(names) == len(infos) <= 20000, 'Duplicate or excessive wheel members')
        require(sum(i.file_size for i in infos) <= TOTAL_LIMIT, 'Wheel expanded size bound')
        for i in infos:
            path = pathlib.PurePosixPath(i.filename)
            require(str(path) == i.filename and not path.is_absolute() and ".." not in path.parts
                    and chr(92) not in i.filename and not i.is_dir() and not i.flag_bits & 1 and 0 <= i.file_size <= MEMBER_LIMIT
                    and stat.S_IFMT(i.external_attr >> 16) in (0, stat.S_IFREG), 'Unsafe wheel member')
        folded = {unicodedata.normalize('NFD', n).casefold() for n in names}
        require(len(folded) == len(names) and not any(str(parent) in folded for n in folded
                for parent in pathlib.PurePosixPath(n).parents), 'Wheel path collision')
        record = f'ai_engineering_os-{version}.dist-info/RECORD'
        require(record in names and z.getinfo(record).file_size <= 2 * 1024 * 1024, 'Wheel RECORD required')
        rows = list(csv.reader(io.StringIO(z.read(record).decode('utf-8'))))
        require(len(rows) == len(names) and all(len(r) == 3 for r in rows)
                and {r[0] for r in rows} == names, 'Wheel RECORD membership differs')
        for name, claimed, size in rows:
            if name == record:
                require(claimed == size == '', 'Wheel RECORD self entry differs')
                continue
            raw = z.read(name)
            encoded = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b'=').decode('ascii')
            require(claimed == 'sha256=' + encoded and size == str(len(raw)), 'Wheel RECORD member differs')
            if name.startswith('bridge/'):
                package[name] = raw
        metadata = [n for n in names if n.endswith('.dist-info/METADATA')]
        require(metadata == [f'ai_engineering_os-{version}.dist-info/METADATA'], 'Ambiguous wheel metadata')
        require(z.getinfo(metadata[0]).file_size <= 131072, 'Wheel metadata bound')
        meta = email.parser.BytesParser().parsebytes(z.read(metadata[0]))
        require(meta.get_all('Name') == ['ai-engineering-os'] and meta.get_all('Version') == [version], 'Wheel metadata and release differ')
    require(MAP in package and len(package[MAP]) <= 131072, 'Missing or oversized package manifest')
    map_hash = digest(package[MAP])
    require(map_hash == install.get('package_manifest_sha256') == manifest.get('package_manifest_sha256'), 'Installation package manifest differs')
    members = {n.removeprefix('bridge/'): digest(raw) for n, raw in package.items() if n != MAP}
    require(decode(package[MAP]) == members, 'Full wheel package map differs')
    canonical = (json.dumps(members, sort_keys=True, separators=(',', ':')) + chr(10)).encode()
    require(digest(canonical) == install.get('source_sha256') == manifest.get('package_source_sha256'), 'Installed package source differs')
    require({k:v for k,v in sources.items() if k.startswith('bridge/')} == {'bridge/'+k:v for k,v in members.items()} | {MAP:map_hash}, 'Release package membership differs')
    init = 'bridge/mac_local/__init__.py'
    require(package.get(init) == selected[init], 'Extracted and wheel package versions differ')
    versions = [ast.literal_eval(n.value) for n in ast.parse(package[init]).body if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == '__version__' for t in n.targets)]
    require(versions == [version], 'Installed package version literal differs')
    return version, package, selected


def validate_inputs(output, wheel, descriptor, config_path, config_sha256):
    require(not os.path.lexists(output), 'Absent output required')
    require(config_path is not None and config_sha256 is not None, 'Select the independently reviewed schema-4 installation config and its digest')
    config = decode(owned_bytes(config_path, 4 * 1024 * 1024, config_sha256))
    require(isinstance(config, dict) and config.get('schema_version') == 4 and config.get('config_path') == str(config_path)
            and isinstance(config.get('deployment'), dict) and 'isolated_runner' not in config, 'Current reviewed native Mac installation config required')
    dep = object_value(decode(reference_bytes(config['deployment'], 'Deployment reference', 131072)), 'Deployment document')
    require(dep.get('mode') == 'NATIVE_MAC', 'Current reviewed native Mac deployment required')
    install = object_value(config.get('installation'), 'Installation record')
    require(install.get('schema') == 2 and isinstance(config.get('review'), dict) and config['review']
            and digest_value(install.get('source_sha256'), 'Installation source') == config.get('source_sha256'),
            'Native installation-record and independent review reference required')
    native = object_value(install.get('native_prestart'), 'Installation native_prestart')
    recorded_descriptor = path_field(native, 'descriptor', 'Installation native_prestart')
    launcher = path_field(native, 'launcher', 'Installation native_prestart')
    venv = path_field(install, 'venv', 'Installation record')
    require(descriptor == recorded_descriptor == venv.parent / 'entry/runtime.prestart'
            and launcher == descriptor.with_name('ai-engineering-os'), 'Selected descriptor or launcher differs from installation')
    owned_bytes(descriptor, MEMBER_LIMIT, digest_value(native.get('descriptor_sha256'), 'Installed descriptor'))
    manifest = decode(reference_bytes(install.get('release_manifest'), 'Installation release reference', 4 * 1024 * 1024))
    version, package, sources = inspect_payload(wheel, install, manifest, pathlib.Path(__file__).absolute().parents[1])
    require(sys.flags.isolated and sys.flags.no_site and getattr(sys, '_aieb_verified_entry', {}).get('mode') == 'installed'
            and getattr(sys, '_aieb_native_prestart', {}).get('descriptor') == str(descriptor),
            'Use the selected installation native run-script entry for authentic review and current revision')
    require(sys._aieb_native_prestart['sha256'] == native['descriptor_sha256']
            and sys._aieb_verified_entry['manifest_sha256'] == install['package_manifest_sha256'],
            'Executing descriptor or installed package manifest differs')
    from bridge.mac_local.installation import require_entry, launch_argv
    from bridge.mac_local.admission import load_admission
    from bridge.mac_local.evolution import chain
    from bridge.mac_local import __version__
    require_entry()
    require(launch_argv(install, ['run-script'])[0] == native['launcher'], 'Installation launcher differs')
    permit = load_admission(config_path)
    require(permit.config == config and not permit.test and not permit.historical and permit.reader.production
            and permit.deployment.value['mode'] == 'NATIVE_MAC' and __version__ == version, 'Current reviewed installation and release required')
    chain(config['root'], permit.config)
    owned_bytes(config_path, 4 * 1024 * 1024, config_sha256)
    return version, package, sources, native['descriptor_sha256'], install['wheel_sha256']


def build(output, wheel, descriptor, config_path, config_sha256):
    version, package, sources, descriptor_hash, wheel_hash = validate_inputs(output, wheel, descriptor, config_path, config_sha256)
    build_deadlines()
    output.mkdir(parents=True)
    app=output/'AI Engineering OS.app';contents=app/'Contents';binary=contents/'MacOS/AIEngineeringOS';binary.parent.mkdir(parents=True)
    resources=contents/'Resources';resources.mkdir();core=resources/'core';(core/'bin').mkdir(parents=True)
    site=core/'site';site.mkdir()
    for name, raw in package.items():
        dest = site / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
    helper=(site/'bridge/mac_local/data/native/NativePrestart.swift').read_text().replace('@DESCRIPTOR_SHA@',descriptor_hash).replace('@OWNER_UID@',str(os.getuid()))
    (output/'NativePrestart.swift').write_text(helper)
    (output/'main.swift').write_bytes(sources['RuntimeEntry.swift'])
    run(['/usr/bin/xcrun','swiftc','-swift-version','5','-target','arm64-apple-macosx13.0','-module-cache-path',str(output/'module-cache'),output/'NativePrestart.swift',output/'main.swift','-o',core/'bin/ai-engineering-os'])
    owned_bytes(descriptor, MEMBER_LIMIT, descriptor_hash)
    doctor=json.loads(run([core/'bin/ai-engineering-os','--descriptor',descriptor,'doctor']))
    if doctor['version']!=version or doctor['python']!='3.12.14':raise ValueError('Core version differs')
    (resources/'CORE-BINDING.json').write_text(json.dumps({'wheel_sha256':wheel_hash,'version':version,'package_manifest_sha256':sha(site/'bridge/mac_local/package-files.json'),'descriptor_sha256':descriptor_hash,'runtime':'Explicit reviewed installation selection; shared native pre-start guard; no runtime redistribution or native admission from desktop-local'},indent=2)+'\n')
    for name in ('LICENSE','NOTICE'):(resources/name).write_bytes(sources[name])
    info={'CFBundleExecutable':'AIEngineeringOS','CFBundleIdentifier':'org.aiengineeringos.desktop.candidate','CFBundleName':'AI Engineering OS','CFBundlePackageType':'APPL','CFBundleShortVersionString':version,'CFBundleVersion':'1','LSMinimumSystemVersion':'13.0','NSHighResolutionCapable':True,'NSPrincipalClass':'NSApplication'}
    (contents/'Info.plist').write_bytes(plistlib.dumps(info))
    (output/'main.swift').write_bytes(sources['AppMain.swift'])
    names = list(SWIFT)
    for name in names:
        (output / name).write_bytes(sources[name])
    argv=['/usr/bin/xcrun','swiftc','-swift-version','5','-target','arm64-apple-macosx13.0','-module-cache-path',str(output/'module-cache'),*[str(output/n) for n in names],str(output/'main.swift'),'-o',str(binary)]
    run(argv)
    run(['/usr/bin/codesign','--force','--deep','--sign','-','--timestamp=none',app])
    run(['/usr/bin/codesign','--verify','--deep','--strict',app])
    result={'version':version,'app':str(app),'wheel_sha256':wheel_hash,'source_sha256':{n:digest(sources[n]) for n in names+['AppMain.swift','RuntimeEntry.swift','build_app.py','wheel_identity.py']},'files':{str(p.relative_to(app)):sha(p) for p in sorted(app.rglob('*')) if p.is_file()},'build_argv':argv,'doctor':doctor,'signing':'Ad-hoc local resource seal; no Developer ID or notarization','platform':'arm64; deployment target13.0, actual older-OS testing NOT_RUN','native_ui':'NOT_RUN'}
    build_deadlines()
    (output/'app-manifest.json').write_text(json.dumps(result,indent=2)+'\n');return app
if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--wheel', type=pathlib.Path, required=True)
    parser.add_argument('--descriptor', type=pathlib.Path, required=True)
    parser.add_argument('--config', type=pathlib.Path, help='Selected current schema-4 native installation configuration')
    parser.add_argument('--config-sha256', help='Exact config file digest from the independent admission')
    parser.add_argument('--check-inputs', action='store_true',
                        help='Check operands without creating output or starting a native job')
    args = parser.parse_args()
    operands = (args.output.absolute(), args.wheel.absolute(), args.descriptor.absolute(),
                args.config.absolute() if args.config else None, args.config_sha256)
    try:
        if args.check_inputs:
            print(validate_inputs(*operands)[0])
        else:
            print(build(*operands))
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.exit(2, str(error) + chr(10))
