"""Bilingual source documents and runnable command equivalence, not prose snapshots."""
import re,unittest,json,subprocess,sys,tempfile,shlex,shutil
from pathlib import Path
from bridge.mac_local import __version__

class Documentation(unittest.TestCase):
    def test_readmes_links_language_toggle_and_matching_commands(self):
        root=Path(__file__).resolve().parents[1];docs=[root/'README.md',root/'README.zh-CN.md']
        code=[]
        for p in docs:
            raw=p.read_text();self.assertTrue(raw.startswith('[English](README.md) | [简体中文](README.zh-CN.md)'))
            for url in re.findall(r'\]\(([^)]+)\)',raw):
                if url.startswith(('https:','#')):continue
                self.assertTrue((root/url.split('#')[0]).is_file(),url)
            code.append(re.findall(r'```sh\n(.*?)```',raw,re.S))
        self.assertEqual(code[0],code[1]);self.assertIn(__version__,docs[0].read_text())
    def test_public_links_and_stable_product_guidance(self):
        root=Path(__file__).resolve().parents[1]
        for p in [root/'README.md',root/'README.zh-CN.md',*sorted((root/'docs').glob('*.md'))]:
            raw=p.read_text()
            for url in re.findall(r'\]\(([^)]+)\)',raw):
                if url.startswith(('https:','http:','#')):continue
                self.assertTrue((p.parent/url.split('#')[0]).is_file(),str(p)+': '+url)
            for temporary in ['final acceptance pending',"coordinator's isolated Linux worker",'NOT_RUN','94-to-93','revision5-to6','1.0.0 candidate']:
                self.assertNotIn(temporary,raw,str(p))

    @unittest.skip('Historical pip-only construction is incompatible with1.1.5; use native four-payload verifier and separately registered actual command controls')
    def test_wheel_only_readme_commands_and_extracted_example(self):
        root=Path(__file__).resolve().parents[1]
        english=re.findall(r'```sh\n(.*?)```',(root/'README.md').read_text(),re.S)
        chinese=re.findall(r'```sh\n(.*?)```',(root/'README.zh-CN.md').read_text(),re.S)
        self.assertEqual(english,chinese)
        wheel=root.parent/('dist/ai_engineering_os-'+__version__+'-py3-none-any.whl')
        self.assertTrue(wheel.is_file(),'Run through built artifact verifier with original wheel')
        with tempfile.TemporaryDirectory(prefix='aieb-wheel-only-') as tmp:
            cwd=Path(tmp).resolve();local=cwd/wheel.name;shutil.copyfile(wheel,local)
            self.assertEqual(list(cwd.iterdir()),[local])
            script=english[0].replace('python3.12 -m venv',shlex.quote(sys._base_executable)+' -m venv',1).replace('/absolute/audited/'+wheel.name,shlex.quote(str(local)))
            cp=subprocess.run(['/bin/sh','-eu','-c',script],cwd=cwd,capture_output=True,text=True,timeout=60)
            self.assertEqual(cp.returncode,0,cp.stderr)
            doctor=json.loads((cwd/'doctor.json').read_bytes());self.assertFalse(doctor['account_lookup']);self.assertEqual(doctor['version'],__version__)
            self.assertTrue(Path(doctor['package']['package_root']).is_relative_to(cwd/'venv'))
            sample=json.loads((cwd/'discussion.json').read_bytes());self.assertTrue(sample['goal']);self.assertEqual(len(sample['constraints']),3)
            remote=cwd/'mock-workspace/mock-provider/remote.json';before=remote.read_bytes()
            daily=english[1].replace('/absolute/owned/ExistingProject',shlex.quote(str(cwd/'mock-workspace/project')))
            cp=subprocess.run(['/bin/sh','-eu','-c',daily],cwd=cwd,capture_output=True,text=True,timeout=20)
            self.assertEqual(cp.returncode,0,cp.stderr);self.assertIn('request_id',cp.stdout);self.assertEqual(remote.read_bytes(),before)
            self.assertFalse((cwd/'bridge').exists());self.assertFalse((cwd/'source').exists())

    @unittest.skip('Historical pip-only construction is incompatible with1.1.5; use native four-payload verifier and separately registered actual command controls')
    def test_packaged_install_commands_in_clean_directory(self):
        root=Path(__file__).resolve().parents[1]
        script=re.findall(r'```sh\n(.*?)```',(root/'docs/INSTALL.md').read_text(),re.S)[0]
        wheel=root.parent/('dist/ai_engineering_os-'+__version__+'-py3-none-any.whl')
        self.assertTrue(wheel.is_file())
        with tempfile.TemporaryDirectory(prefix='aieb-install-doc-') as tmp:
            cwd=Path(tmp).resolve();local=cwd/wheel.name;shutil.copyfile(wheel,local)
            command=script.replace('python3.12 -m venv',shlex.quote(sys._base_executable)+' -m venv').replace('/absolute/versioned/venv',str(cwd/'venv')).replace('/absolute/audited/'+wheel.name,str(local))
            cp=subprocess.run(['/bin/sh','-eu','-c',command],cwd=cwd,capture_output=True,text=True,timeout=60)
            self.assertEqual(cp.returncode,0,cp.stderr)
            cli=cwd/'venv/bin/ai-engineering-os';doctor=json.loads(subprocess.check_output([str(cli),'doctor'],cwd=cwd))
            self.assertEqual(doctor['version'],__version__);self.assertFalse(doctor['account_lookup']);self.assertIn('desktop-native',subprocess.check_output([str(cli),'help'],cwd=cwd,text=True))
