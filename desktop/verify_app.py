"""Exercise a built macOS app's explicit isolated verification entry points.

Requires the current graphical login and no other instance of this application.
Uses only synthetic fixtures and local child processes. Preferences are restored.
Processes stay foreground-owned until exit; this harness never force-kills them.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import time


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--descriptor', type=Path, required=True)
    args = parser.parse_args()
    app = args.app.absolute()
    out = args.output.absolute()
    assert app.resolve() == app and app.is_dir(), 'Canonical app required'
    assert out.resolve() == out and not out.exists(), 'Absent canonical output required'
    process_check = subprocess.run(['/usr/bin/pgrep', '-x', 'AIEngineeringOS'], capture_output=True)
    assert process_check.returncode == 1 and not process_check.stdout, 'Another app or unavailable process check'
    out.mkdir(mode=0o700)
    executable = app / 'Contents/MacOS/AIEngineeringOS'
    core = app / 'Contents/Resources/core/bin/ai-engineering-os'
    domain = 'org.aiengineeringos.desktop.candidate'
    commands, cases = [], []

    def save(name, value):
        (out / name).write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')

    def defaults(*values):
        result = subprocess.run(['/usr/bin/defaults', *map(str, values)], capture_output=True)
        assert result.returncode == 0, result.stderr
        return result.stdout

    original = defaults('export', domain, '-')
    (out / 'preferences-before.plist').write_bytes(original)
    saved = plistlib.loads(original)
    save('binding.json', {'app': str(app), 'executable_sha256': digest(executable),
                         'core_sha256': digest(core), 'test_source_sha256': digest(Path(__file__)),
                         'descriptor_sha256': digest(args.descriptor), 'provider_effects': 0})

    def invoke(name, *operands, expected):
        argv = [str(executable), *map(str, operands)]
        begin = time.time()
        with (out / (name + '.stdout')).open('wb') as stdout, (out / (name + '.stderr')).open('wb') as stderr:
            child = subprocess.Popen(argv, stdout=stdout, stderr=stderr)
            save('active-process.json', {'pid': child.pid, 'argv': argv, 'state': 'RUNNING', 'started': begin})
            status = child.wait()
        row = {'name': name, 'pid': child.pid, 'argv': argv, 'exit': status,
               'started': begin, 'ended': time.time(), 'state': 'COLLECTED'}
        commands.append(row)
        save('commands.json', commands)
        save('active-process.json', row)
        assert status == expected, row
        return row

    try:
        defaults('write', domain, 'selectedCore', '-string', core)
        defaults('write', domain, 'reviewedDescriptorPath', '-string', args.descriptor)
        defaults('write', domain, 'language', '-string', 'en')
        for flag in ['--verify-ui', '--verify-language']:
            invoke(flag[2:] + '-missing', flag, expected=2)
            invoke(flag[2:] + '-extra', flag, out / 'unused', 'extra', expected=2)
        assert not (out / 'unused').exists()
        cases.append('both verification entries reject missing/extra operands before creating output')

        existing = out / 'existing-root'
        existing.mkdir()
        sentinel = existing / 'ui-result.json'
        sentinel.write_bytes(b'preserve this earlier test result\n')
        before = digest(sentinel)
        invoke('existing-root', '--verify-ui', existing, expected=1)
        assert digest(sentinel) == before and list(existing.iterdir()) == [sentinel]
        cases.append('existing UI root and result remain byte-identical after nonzero rejection')

        alias = out / 'alias'
        alias.symlink_to(existing, target_is_directory=True)
        invoke('alias-root', '--verify-ui', alias, expected=1)
        invoke('alias-parent', '--verify-ui', alias / 'escape', expected=1)
        assert digest(sentinel) == before and not (existing / 'escape').exists()
        cases.append('symlink root and aliased parent reject without writing through them')

        language = out / 'existing-language.json'
        language.write_bytes(b'preserve earlier language result\n')
        before_language = digest(language)
        invoke('existing-language', '--verify-language', language, expected=1)
        assert digest(language) == before_language
        invoke('language-alias-parent', '--verify-language', alias / 'language.json', expected=1)
        assert not (existing / 'language.json').exists()
        invoke('language-failed', '--verify-language', out / 'language-failed.json', expected=1)
        assert json.loads((out / 'language-failed.json').read_text())['result'] == 'FAILED'
        cases.append('language rejection preserves existing output and reports false assertions as nonzero')

        invoke('full-ui', '--verify-ui', out / 'full-ui', expected=0)
        ui = json.loads((out / 'full-ui/ui-result.json').read_text())
        assert ui['result'] == 'PASS_ISOLATED_UI_CONTROLS' and ui['count'] == 21, ui
        cases.append('21 actual own-App UI groups including completed-output identity and metadata negatives')
        invoke('language-relaunch', '--verify-language', out / 'language-relaunch.json', expected=0)
        assert json.loads((out / 'language-relaunch.json').read_text())['result'] == 'PASS'
        cases.append('Chinese choice persists into a separate successful App process')

        # Make the first synthetic setup read exceed the UI wait. This core-owned
        # request deliberately preserves completion rather than signalling its
        # outer core. Failure must wait for natural cleanup without force-killing.
        slow = out / 'slow-core'
        slow.mkdir()
        slow_core = slow / 'ai-engineering-os'
        slow_core.write_text('''#!/usr/bin/python3
import json,os,signal,time
from pathlib import Path
root=Path(__file__).parent
began=time.time();end=began+24
(root/'started.json').write_text(json.dumps({'pid':os.getpid(),'at':began}))
def stop(signum,frame):
 global end
 (root/'term.json').write_text(json.dumps({'at':time.time(),'signal':signum}))
 end=time.time()+2
signal.signal(signal.SIGTERM,stop)
while time.time()<end:time.sleep(.02)
(root/'cleanup.json').write_text(json.dumps({'at':time.time(),'pid':os.getpid()}))
''')
        slow_core.chmod(0o700)
        defaults('write', domain, 'selectedCore', '-string', slow_core)
        row = invoke('pending-child', '--verify-ui', out / 'pending-child', expected=1)
        failed = json.loads((out / 'pending-child/ui-result.json').read_text())
        started = json.loads((slow / 'started.json').read_text())
        cleanup = json.loads((slow / 'cleanup.json').read_text())
        assert failed['result'] == 'FAILED' and 'timeout' in failed['error'].lower()
        assert not (slow / 'term.json').exists(), 'Core-owned cleanup was signalled'
        assert cleanup['at'] - started['at'] >= 23.8 and row['ended'] >= cleanup['at']
        assert cleanup['at'] - (out / 'pending-child/ui-result.json').stat().st_mtime >= 2
        try:
            os.kill(cleanup['pid'], 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError('Owned child still present after App exit')
        cases.append('failed App waits for real owned-child cooperative cleanup before exit1')
        save('RESULT.json', {'result': 'PASS', 'cases': cases, 'case_groups': len(cases),
                             'app_invocations': len(commands), 'ui_groups': 21,
                             'human_picker_visual_accessibility': 'NOT_RUN', 'provider_effects': 0})
    finally:
        current = plistlib.loads(defaults('export', domain, '-'))
        defaults('import', domain, out / 'preferences-before.plist')
        for key in current.keys() - saved.keys():
            defaults('delete', domain, key)
        assert plistlib.loads(defaults('export', domain, '-')) == saved
        save('preferences-restored.json', {'exact_original_dictionary_restored': True})


if __name__ == '__main__':
    main()
