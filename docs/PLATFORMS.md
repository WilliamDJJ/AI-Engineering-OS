# Platform requirements and capability limits

## Portable Linux mock

The installed ai-engineering-os-mock console runs the local mock workflow with Python 3.12. Use a new isolated virtual environment with pip already available and a local wheel verified against its reviewed release manifest. From the wheel directory, use the environment’s Python and console.

```sh
python -I -m pip --isolated --require-virtualenv install --no-index --no-deps --no-build-isolation --no-compile --disable-pip-version-check --no-cache-dir ./ai_engineering_os-1.1.61-py3-none-any.whl
ai-engineering-os-mock --help
ai-engineering-os-mock doctor
ai-engineering-os-mock init --mode mock --root "$PWD/mock-workspace"
ai-engineering-os-mock demo --workspace "$PWD/mock-workspace"
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace"
```

Use an absent mock-workspace for init. Readback of a completed demo reports one mock create, one assign and one execute. To qualify the sdist, prepare a second clean environment with pip and the local build tools pinned in `pyproject.toml`. Verify the sdist's digest, use `./ai_engineering_os-1.1.61.tar.gz` as the file in the same pip command, and run the same console commands. Record the actual OS, architecture and Python version with the results. Mac execution covers the portable commands on that Mac. Linux execution needs its own host evidence. [English quick start](../README.md#offline-mock-quick-start) · [中文快速开始](../README.zh-CN.md#离线-mock-快速开始)

## Native platform prerequisites

The shipped native pre-start and staging path targets macOS. Native macOS uses APFS and launchd. A Linux native installation needs a separately reviewed pre-start launcher, descriptor, copied CPython 3.12.14, runtime identity, direct ext4 and a systemd user manager. Native lifecycle and login/reboot need actual host observations. Windows is unsupported.

## Linux filesystem and process contract

Native Linux state, installation and project objects require a directly mounted ext4 filesystem, a 64-bit ABI, readable procfs and kernel support for `FS_IOC_GETFSUUID` plus `name_to_handle_at(AT_EMPTY_PATH)`. UUID and opaque generation-bearing file handle come from the same already opened FD. The returned mount ID is correlated with fdinfo/mountinfo and used only for current-mount validation; device/inode remain runtime evidence. Canonical path, owner, type, hardlink restrictions and every namespace edge are still checked. No disk-device access, mount operation, UUID fabrication or fallback to path/content/inode is used. Overlayfs, tmpfs, network filesystems, bind-mounted subtrees and missing UUID/handle support fail closed. Ordinary mock mode remains separate.

The Linux UAPI defines the 17-byte `fsuuid2` structure and generic ioctl; its implementation retrieves UUID from the opened file's superblock. The file-handle API accepts an existing descriptor with an empty pathname. See the [kernel UAPI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/fs.h), [kernel ioctl implementation](https://github.com/torvalds/linux/blob/master/fs/ioctl.c) and [Linux file-handle manual](https://www.man7.org/linux/man-pages/man2/open_by_handle_at.2.html). Administrative filesystem clones preserving UUID and object generation, compromised same-user code, namespace administrators and malicious kernels remain outside the guarantee. No claim of distinguishing an administrator-created identical filesystem clone is made.

Directory publication uses `renameat2(RENAME_NOREPLACE)` and refuses unsupported kernels/filesystems. It never falls back to replacing POSIX rename. See [rename(2)](https://www.man7.org/linux/man-pages/man2/rename.2.html). Process observations bind boot ID, `/proc/PID/stat` start ticks, same-user credentials, executable and literal argv through an opened proc directory, with a second start check. See [proc_pid_stat(5)](https://www.man7.org/linux/man-pages/man5/proc_pid_stat.5.html). Paths/argv with whitespace or systemd expansion characters are deliberately unsupported by this narrow Linux service renderer. Select explicit canonical paths instead of relaxing parsing.

## Fresh Linux preparation and service ownership

Generate synthetic inputs with `python3.12 tools/native_templates.py --platform linux --output /absolute/owned/absent/inputs`. Then follow [fresh setup](NATIVE-SETUP.md). `NATIVE_LINUX` permits only fresh reviewed native admission; it cannot import a Mac enrollment or history. Configured IDs, authentication, actual human source and independent review remain required.

The legacy configuration key `service_paths.launchagents` means the explicitly reviewed service-entry directory on either platform. For Linux choose the canonical current user's systemd user-unit directory (usually `$HOME/.config/systemd/user`); the template directory is synthetic, not an installed manager path. The actual file is `ai.engineeringos.linuxbridge.<domain-id>.service`, with Type=exec, literal ExecStart, private WorkingDirectory/logs, Restart=always, RestartSec=30, TimeoutStopSec=15, KillMode=control-group, KillSignal=SIGTERM, SendSIGKILL=no and SendSIGHUP=no.

The Linux boundary uses `/usr/bin/systemctl --user`, validates Id, FragmentPath, literal loaded ExecStart, absence of drop-ins and MainPID, the loaded cooperative-stop directives and the exact current-user app.slice cgroup, then uses shared process/unknown-intent checks. Stopped confirmation requires inactive/failed, zero MainPID, a proven empty cgroup-v2 subtree and a released original business writer; manager/bus errors are not absence. Unsupported output formats, cgroup mounts or nonstandard user-unit slices fail closed. A bounded same-manager observation brackets the empty-cgroup read. The kernel cgroup.events populated field includes descendants; see the [kernel cgroup-v2 contract](https://cdn.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html). Installing/removing a file does not automatically reload, enable, enable lingering or change the login manager. After actual review, a genuine owner may explicitly reload and enable only the reviewed unit:

```sh
systemctl --user daemon-reload
systemctl --user enable ai.engineeringos.linuxbridge.EXACT_DOMAIN_UUID.service
```

These host commands are documented only; neither task tests nor the package run them. The normal `service start`, `status`, `stop`, `reconcile`, `install` and `rollback` entries retain admission and exact ownership gates. After rollback retains domain/projects/history, the genuine owner can explicitly disable the exact unit and reload the user manager. Inspect an unknown control outcome before any repeat. Ordinary stop never escalates to SIGKILL. If children or the writer remain, the intent stays unresolved and a new start is denied. Linux restart is explicitly stop, exact original-intent reconciliation if needed, then separate start after full ownership release; the direct restart/kickstart verb is rejected. This enforces the no-escalation policy described by the [systemd kill contract](https://github.com/systemd/systemd/blob/main/man/systemd.kill.xml). Linux native SIGKILL injection is explicitly closed: the current reviewed abnormal-exit proof is Darwin-specific and must not pretend a successful signal syscall proves abnormal termination. Linux native acceptance must declare this limitation and assess its required host recovery checks.

## Native checks on a separately admitted host

Use the verified installed launcher’s run-script only after that host has a reviewed native installation and authority for the selected check. The launcher takes the exact absolute script path and its digest from the reviewed source manifest. The current test helper takes --tests and a required --pattern. For example, an admitted host with the imported source tree and reviewed digest can select a single test file.

```sh
"$reviewed_launcher" run-script --path "$source_root/tools/run_tests.py" --sha256 "$reviewed_test_helper_sha256" --tests "$source_root/tests" --pattern 'test_linux_checker.py'
```

On a separately admitted Linux host the capability helper takes no arguments of its own. Its launcher operands select tools/check_linux.py and the matching reviewed digest. It requires real Linux procfs, scratch space and read access to user-manager status. Its report records the kernel, Python, actual filesystem result, process exit and user-manager reachability. Unsupported filesystem identity is reported as UNAVAILABLE_FAIL_CLOSED. Linux service, graphical login and reboot each require separate observations.

Earlier capability and archive results remain specific to their tested versions and hosts. Portable mock execution uses the installed mock console above. Native Linux pre-start, copied installation, systemd lifecycle and host login/reboot remain unverified for this release.

## Dated release verification

The table records results for the identified distribution bytes. For later builds, match the SHA-256 of the asset to its own verification record.

| Verified on | Release and assets | Portable workflow and recovery on arm64 macOS | Four fresh 35-second Mac cases | Offline Linux installation and mock workflow |
|---|---|---|---|---|
| 2026-12-02 | 1.1.52 wheel and sdist listed below | Passed for both forms | Scheduler and current inventory passed. Future/unknown and active-successor reached the deadline. | Passed for both forms on Ubuntu 24.04.5 arm64 |
| 2026-12-03 | 1.1.53 wheel and sdist | Passed for both forms | Scheduler, inventory and future/unknown passed. Active-successor reached 35.040 seconds. | 28 commands passed on Ubuntu 24.04.5 arm64 |

The 1.1.59 wheel and sdist passed offline mock validation on Ubuntu arm64. Three of that version’s four fresh macOS cases completed within 35 seconds. The active-successor case reached the deadline. Platform verification for 1.1.61 requires matching its own artifacts.

The verified 1.1.52 wheel SHA-256 was `5742fede71d050eb47168aa8779908324bf664245fe1807c73ff8efee0add9e5`. The sdist SHA-256 was `73f4e9cf5b5d032e11d03eaa428d32b78cdc940c2aee5640a3f4322fdec39b6d`. Native deployment, login and reboot recovery, GUI and authenticated conversation delivery have separate acceptance records.

The verified 1.1.53 wheel SHA-256 was `4e63c525dc2845575c4cfc4940e2e3addaf9d343d79a935a35bb0b419d42ff80`. The sdist SHA-256 was `c42c5e3446238cb2557a97fa003d0da322fe44d558218e7ad4020cf6e900822d`.
