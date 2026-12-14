"""Bounded static version agreement; no builder, doctor, compiler or execution."""
import ast,email.parser,hashlib,json,re,zipfile

def version_literal(raw):
 if len(raw)>65536:raise ValueError('Version source bound')
 values=[ast.literal_eval(n.value) for n in ast.parse(raw).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='__version__' for t in n.targets)]
 if len(values)!=1 or type(values[0]) is not str or not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}',values[0]):raise ValueError('Ambiguous package version')
 return values[0]

def inspect_version(wheel,expected):
 with zipfile.ZipFile(wheel) as z:
  members=z.infolist();names=[x.filename for x in members]
  if len(names)>20000 or len(set(names))!=len(names):raise ValueError('Ambiguous wheel members')
  metadata=[n for n in names if re.fullmatch(r'ai_engineering_os-[0-9.]+\.dist-info/METADATA',n)]
  if len(metadata)!=1 or len([n for n in names if n.endswith('.dist-info/METADATA')])!=1:raise ValueError('Ambiguous wheel metadata')
  def read(name,cap):
   info=z.getinfo(name)
   if info.file_size>cap or info.is_dir() or (info.external_attr>>16)&0o170000 not in (0,0o100000):raise ValueError('Metadata member bound/type')
   with z.open(info) as f:raw=f.read(cap+1)
   if len(raw)!=info.file_size or len(raw)>cap:raise ValueError('Metadata length')
   return raw
  raw=read(metadata[0],131072);m=email.parser.BytesParser().parsebytes(raw)
  if m.get_all('Name')!=['ai-engineering-os'] or len(m.get_all('Version',[]))!=1:raise ValueError('Ambiguous metadata fields')
  init=read('bridge/mac_local/__init__.py',65536);v=version_literal(init)
  if m['Version']!=v or v!=expected or metadata[0]!=f'ai_engineering_os-{v}.dist-info/METADATA':raise ValueError('Wheel/package/source version mismatch')
  def pairs(items):
   d={}
   for k,value in items:
    if k in d:raise ValueError('Duplicate package mapping')
    d[k]=value
   return d
  mapping=json.loads(read('bridge/mac_local/package-files.json',131072),object_pairs_hook=pairs)
  if mapping.get('mac_local/__init__.py')!=hashlib.sha256(init).hexdigest():raise ValueError('Package map version mismatch')
  return v

def source_version(source):
    import tomllib
    expected = tomllib.loads((source / 'pyproject.toml').read_text())['project']['version']
    if version_literal((source / 'bridge/mac_local/__init__.py').read_bytes()) != expected:
        raise ValueError('App source version mismatch')
    return expected

def select_wheel(directory, source):
    import stat
    version = source_version(source)
    matches = directory.glob(f'ai_engineering_os-{version}-*.whl')
    candidate = next(matches, None)
    if candidate is None or next(matches, None) is not None:
        raise ValueError('Expected exactly one wheel matching this source version')
    if candidate.name != f'ai_engineering_os-{version}-py3-none-any.whl' or not stat.S_ISREG(candidate.lstat().st_mode):
        raise ValueError('Expected the regular portable release wheel')
    inspect_version(candidate, version)
    return candidate.absolute()

if __name__ == '__main__':
    import argparse
    from pathlib import Path
    parser = argparse.ArgumentParser(description='Select the reviewed release wheel matching this extracted source.')
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    try:
        print(select_wheel(args.directory, Path(__file__).resolve().parents[1]))
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        parser.exit(2, str(error) + chr(10))
