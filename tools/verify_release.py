"""Audit complete offline Python payloads; native checks require separate admission."""
import argparse
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import stat
import sys
import tarfile
import tempfile
import zipfile
import zlib


def literal_hits(data, identifiers):
    """Bounded exact-literal screen; not a comprehensive secret detector.

    Real deployment values are supplied privately, never embedded in releases.
    """
    if type(data) is not bytes or type(identifiers) is not dict or len(identifiers)>64:
        raise ValueError('Literal scan bounds')
    if any(type(k) is not str or type(v) is not bytes or not 1<=len(v)<=256 for k,v in identifiers.items()):
        raise ValueError('Literal scan inputs')
    return sorted(k for k,v in identifiers.items() if v in data)


def scan_source(root, *, license_check=True, private_identifiers=None):
    forbidden=(b'/Users/',b'.ai/setup/',b'MULTICA_PROFILE=',b'mention://agent/',b'MULTICA_TOKEN=',b'BEGIN PRIVATE KEY',b'BEGIN OPENSSH PRIVATE KEY')
    for p in root.rglob('*'):
        if not p.is_file():continue
        rel=p.relative_to(root)
        if private_identifiers and literal_hits(p.read_bytes(),private_identifiers):
            raise ValueError('Selected private identifier in '+str(rel))
        if any(x in ('.git','.ai','vendor','__pycache__') for x in rel.parts) or p.suffix in ('.sqlite3','.db','.pyc','.plist','.zip'):
            raise ValueError('Forbidden export path '+str(rel))
        if p.suffix in ('.py','.js','.md','.json','.toml',''):
            data=p.read_bytes()
            # This scanner's literal signatures are not leaked private data.
            if str(rel)=='tools/verify_release.py':continue
            if any(x in data for x in forbidden):raise ValueError('Private material signature in '+str(rel))
    if license_check:
        for name in ('LICENSE','NOTICE'):
            if not (root/name).is_file():raise ValueError('Missing license disposition')


def release_tar_members(archive):
    """Check effective members and every physical header before writing a payload."""
    members = archive.getmembers()
    names = set()
    files = set()
    offset = 0
    for member in members:
        name = member.name
        path = PurePosixPath(name)
        if (not path.parts or path.is_absolute() or path.as_posix() != name
                or '..' in path.parts or '\\' in name or ':' in name or not name.isprintable()
                or name in names or member.type not in (tarfile.REGTYPE, tarfile.DIRTYPE)
                or member.linkname or member.size < 0 or (member.isdir() and member.size)):
            raise ValueError('Unsafe or duplicate TAR member')
        names.add(name)
        if member.isfile():
            files.add(path)
        if (member.uid != 0 or member.gid != 0 or member.uname or member.gname
                or set(member.pax_headers) - {'path', 'size'}):
            raise ValueError('Unapproved TAR ownership or extended metadata')

        # getmembers() applies PAX overrides and hides the extension header itself.
        # Reconstruct the permitted on-disk headers. This also checks shadowed names,
        # duplicate PAX keys, global headers and metadata after a NUL terminator.
        expected = tarfile.TarInfo(name)
        expected.type = member.type
        expected.mode = member.mode
        expected.size = member.size
        expected.mtime = member.mtime
        header = expected.tobuf(tarfile.PAX_FORMAT, 'utf-8', 'strict')
        if member.offset != offset or member.offset_data != offset + len(header):
            raise ValueError('Noncanonical TAR header layout')
        archive.fileobj.seek(offset)
        if archive.fileobj.read(len(header)) != header:
            raise ValueError('Noncanonical physical TAR metadata')
        payload_end = member.offset_data + member.size
        padding = -member.size % tarfile.BLOCKSIZE
        archive.fileobj.seek(payload_end)
        if archive.fileobj.read(padding) != bytes(padding):
            raise ValueError('Invalid TAR payload padding')
        offset = payload_end + padding

    if any(parent in files for name in names for parent in PurePosixPath(name).parents):
        raise ValueError('TAR member descends through a file')
    archive.fileobj.seek(offset)
    tail_size = 0
    while chunk := archive.fileobj.read(64 * 1024):
        if any(chunk):
            raise ValueError('Unexpected data after TAR members')
        tail_size += len(chunk)
    if tail_size < 2 * tarfile.BLOCKSIZE or tail_size % tarfile.BLOCKSIZE:
        raise ValueError('Incomplete TAR end markers')
    return members


def check_release_gzip(path):
    """Require one gzip member with no filename, comment or extra metadata."""
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    with path.open('rb') as source:
        if source.read(4) != b'\x1f\x8b\x08\x00':
            raise ValueError('Unapproved gzip header or optional metadata')
        source.seek(0)
        while chunk := source.read(64 * 1024):
            while chunk:
                decoder.decompress(chunk, 64 * 1024)
                if decoder.eof:
                    if decoder.unused_data or source.read(1):
                        raise ValueError('Additional gzip member or trailing data')
                    return
                chunk = decoder.unconsumed_tail
    raise ValueError('Incomplete gzip member')


def unpack(path,dest):
    if path.suffix in ('.zip','.whl'):
        with zipfile.ZipFile(path) as z:
            entries=z.infolist()
            for m in entries:
                q=PurePosixPath(m.filename)
                if q.is_absolute() or '..' in q.parts or (m.external_attr>>16)&0o170000==0o120000:raise ValueError('Unsafe zip member')
            if len({m.filename for m in entries})!=len(entries):raise ValueError('Duplicate archive member')
            dest.mkdir()
            z.extractall(dest)
    else:
        compressed = path.suffix == '.gz'
        if compressed:
            check_release_gzip(path)
        with tarfile.open(path, 'r:gz' if compressed else 'r:') as t:
            entries = release_tar_members(t)
            dest.mkdir()
            t.extractall(dest,members=entries,filter='data')


def check_source_archive_modes(path, names):
    """Validate the archive headers before the extraction umask can hide a mismatch."""
    if path.suffix == '.zip':
        with zipfile.ZipFile(path) as archive:
            actual = {}
            for member in archive.infolist():
                mode = member.external_attr >> 16
                if member.create_system != 3 or not stat.S_ISREG(mode):
                    raise ValueError(f'Expected a POSIX source file: {member.filename}')
                if member.filename in actual:
                    raise ValueError(f'Duplicate source file: {member.filename}')
                actual[member.filename] = stat.S_IMODE(mode)
    else:
        with tarfile.open(path, 'r:gz') as archive:
            actual = {}
            for member in archive:
                if not member.isfile() or member.name in actual:
                    raise ValueError(f'Expected a unique regular source file: {member.name}')
                actual[member.name] = member.mode
    if actual.keys() != names:
        raise ValueError('Source archive membership differs from the release manifest')
    for name, mode in actual.items():
        if mode != 0o644:
            raise ValueError(f'Invalid public source file mode {mode:04o}: {name}')


def installed_checks(*args,**kwargs):
    raise RuntimeError('NATIVE_CHECKS_REQUIRE_SEPARATELY_ADMITTED_STAGE_COMMAND')

def python_payload_checks(source,version):
    import ast
    module=ast.parse((source/'bridge/mac_local/__init__.py').read_bytes())
    actual=next(ast.literal_eval(n.value) for n in module.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='__version__' for t in n.targets))
    if actual!=version:raise ValueError('Payload version mismatch')
    for p in (source/'bridge').rglob('*.py'):ast.parse(p.read_bytes())
    mapping=json.loads((source/'bridge/mac_local/package-files.json').read_bytes())
    for name,digest in mapping.items():
        if hashlib.sha256((source/'bridge'/name).read_bytes()).hexdigest()!=digest:raise ValueError('Package data mismatch')
    return {'python_syntax':'PASS','version':actual,'package_files':len(mapping),'native_execution':0}


def verify(root,archive,output):
    manifest=json.loads((root/'release-manifest.json').read_bytes())
    for rel,h in manifest['artifacts'].items():
        if hashlib.sha256((root/rel).read_bytes()).hexdigest()!=h:raise ValueError('Artifact changed')
    if __package__:
        from .release_docs import check_core_metadata, check_release_docs
    else:
        from release_docs import check_core_metadata, check_release_docs
    version = manifest['version']
    base_name = f'ai_engineering_os-{version}'
    expected = {f'dist/{base_name}-py3-none-any.whl', f'dist/{base_name}.tar.gz',
                f'ai-engineering-os-{version}-source.zip', f'ai-engineering-os-{version}-source.tar.gz'}
    if set(manifest['artifacts']) != expected:
        raise ValueError('Expected the four documented release artifacts')
    readme_digest = manifest['source_files']['README.md']
    metadata_files = []
    project = None
    results=[]
    if output.exists():raise ValueError('Absent output required; retain failed materializations')
    output.mkdir(mode=0o700)
    if True:
        base=output
        for i,(rel,h) in enumerate(manifest['artifacts'].items()):
            path=root/rel;case=base/str(i);case.mkdir()
            if rel in (f'ai-engineering-os-{version}-source.zip', f'ai-engineering-os-{version}-source.tar.gz'):
                names = {f'ai-engineering-os-{version}/'+name for name in manifest['source_files']}
                check_source_archive_modes(path, names)
            unpack(path,case/'unpacked')
            if path.suffix=='.whl':
                scan_source(case/'unpacked',license_check=False)
                if not list((case/'unpacked').glob('*.dist-info/licenses/LICENSE')) or not list((case/'unpacked').glob('*.dist-info/licenses/NOTICE')):raise ValueError('Wheel license/notice missing')
                source=case/'unpacked'
            else:
                source=next((case/'unpacked').iterdir());scan_source(source)
            if path.suffix == '.whl':
                metadata, = source.glob('*.dist-info/METADATA')
                metadata_files.append(metadata)
            else:
                current = check_release_docs(source, version)
                if project is not None and current != project:
                    raise ValueError('Source artifacts disagree on project metadata')
                project = current
                if hashlib.sha256((source/'README.md').read_bytes()).hexdigest() != readme_digest:
                    raise ValueError('Source artifact README differs from the release manifest')
                if rel == f'dist/{base_name}.tar.gz':
                    metadata_files.append(source/'PKG-INFO')
            result=python_payload_checks(source,manifest['version']);results.append({'artifact':rel,**result})
    if project is None or len(metadata_files) != 2:
        raise ValueError('Missing source, wheel or sdist metadata')
    for metadata in metadata_files:
        check_core_metadata(metadata, project, readme_digest)
    return {'result':'PASS','payloads':results,'release_docs':'PASS','network_or_native_effects':0,'scope':'Four offline Python payload checks only; native staging and installed entry NOT_RUN'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('release',type=Path);p.add_argument('--archive',type=Path);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    print(json.dumps(verify(a.release.resolve(),a.archive.resolve() if a.archive else None,a.output.absolute()),indent=2))
