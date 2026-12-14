# Offline mock installation and conditional native installation

Use a separate clean Python 3.12 virtual environment for each offline mock installation. The wheel requires only the pinned local pip. The sdist also requires the local build tools pinned in `pyproject.toml`. Check the selected artifact's SHA-256 against the trusted release manifest. For the sdist, pass `./ai_engineering_os-1.1.61.tar.gz` to the same `python -I -m pip` command shown for the wheel. With `--no-index --no-deps --no-build-isolation`, pip builds the sdist through PEP 517 using the installed tools and installs the result. Both 1.1.56 Mac checks used existing local prerequisites without `ensurepip` or network downloads. [English quick start](../README.md#offline-mock-quick-start) · [中文快速开始](../README.zh-CN.md#离线-mock-快速开始)

The standalone ai-engineering-os-mock entry cannot authorize a native installation or provider effect. All native commands below are conditional maintainer templates, not permission or a runnable quick start. Trusted runtime provenance, installed linker effects and private source bindings remain separate prerequisites. Earlier source testing covered a manufactured full-size layout.

> The native staging and ordinary test commands run on macOS. Earlier Linux coverage included portable library checks and archived verification fixtures. The current Linux native CLI requires a reviewed prestart, descriptor and runtime identity implementation. Its installation, systemd supervision and behavior after login or reboot remain unverified. Use the guarded native entry for native commands.

# Installation, compatibility and discovery

Native pre-start staging in this release requires macOS/APFS and an owned runtime; Linux staging is deferred. Native Linux lifecycle and reboot behavior remain unverified; portable mock results do not establish native capability. See [platform requirements](PLATFORMS.md) for explicit fail-closed limits. Windows and network filesystems are unsupported. Package metadata accepts Python 3.12 only; native installation pins copied CPython 3.12.14. The runtime needs no third-party dependencies.

Use the local wheel, source archives and release-manifest.json from the same reviewed release. The [bilingual desktop guide](../desktop/README.md) selects the unique matching wheel from dist/ using the extracted source version and checks its metadata. Verify the release manifest and artifact digests before use.

The current [archive-free materialization route](integrated-staging.md) requires a previously reviewed complete existing-runtime manifest, provenance, the exact wheel and separately reviewed link effects. Its observation retains a descriptor and a runtime-materialization.json. Native installation, an installation record and a new App each require separate evidence and authority. A separately authorized operator runs installation-record through the final copied environment's verified native launcher, binds the result to schema-4 fresh admission or a preserving installation evolution, and selects the current committed configuration. The desktop builder and input check consume that configuration, reviewed release and exact installed descriptor. The older archive-based staging contracts retain their historical evidence. [Desktop operands](../desktop/README.md#desktop-install)

当前路径使用预先独立审查的现有运行时清单、来源证明、匹配的 wheel 及链接效果证据。观测记录不能代替安装准入。离线模拟、原生安装、构建 App 及真实前台操作各有独立条件。

On this release's macOS route, the wrapper executes the compiled native guard before any candidate Python. The guard is built from the wheel's included NativePrestart.swift, with the externally selected descriptor digest embedded at construction. The wheel is portable source and contains no compiled helper. The machine-specific helper exists only in the staged bundle and matching App. Xcode command line tools and a separately trusted CPython construction environment are required; staging does not execute candidate Python or pip. Linux native staging is deferred and refuses here.

Use `install/bin/ai-engineering-os` or `entry/ai-engineering-os`; service ProgramArguments bind the latter. After native verification, the process executes the copied interpreter with `-I -B -S` and the immutable bootstrap. PID checks bind those post-exec arguments, separately from launch arguments. Direct Python bootstrap/module invocation is unsupported and refuses native admission. Caches anywhere in the finite runtime/installation inventory reject before Python, even though post-start application source verification remains mandatory. Generic pip installs cannot substitute for reviewed staging and their wrapper refuses without the native entry. See [trust and materialization](RUNTIME-TRUST.md).

Run installation-record through the console as shown in NATIVE-SETUP.md. Its binding includes copied interpreter, base runtime/stdlib, console/entry, package closure, current platform-specific persistent objects and release artifact. The environment must not move after review. Paths must be canonical; on macOS the `/tmp` alias is resolved to `/private/tmp` before use. APFS volume/object identity and per-instance FD/device/lock checks remain distinct. Content-identical copies are different objects; administrative clones or same-user modification of the trusted runtime are outside the guarantee.

## Native desktop app

Use the matching whole App with its source-verified bundled local core. Select the exact reviewed runtime.prestart in Environment; no CPython runtime is redistributed. The local bundle supports plans and inert drafts without an account. Native decisions and workflow operations require the separately admitted matching immutable copied environment and configuration; selecting an older core is not compatible. See [the bilingual desktop guide](../desktop/README.md).

The arm64 app targets macOS 13; older-host testing is not established. Its ad-hoc resource seal is not Developer ID signing/notarization. Use ordinary macOS permission prompts; no TCC, Gatekeeper or interpreter-prefix shortcut is supported. Remove the app independently of project history or an installed service.

## Existing authentication and runtime discovery

A genuine coordinator may use the following read-only commands after checking the actual CLI's `--help`. Substitute explicit existing values; no credential or profile file is read/copied by this package. Agent tasks retain supplied task credentials and must not run these with a member profile. Do not unset task variables or move a task into an unmarked directory to impersonate a coordinator.

```sh
command -v multica
multica version
multica --profile APPROVED_PROFILE auth status
multica --profile APPROVED_PROFILE --server-url APPROVED_HTTPS_ENDPOINT --workspace-id WORKSPACE_UUID daemon status --output json
multica --profile APPROVED_PROFILE --server-url APPROVED_HTTPS_ENDPOINT --workspace-id WORKSPACE_UUID runtime list --output json
multica --profile APPROVED_PROFILE --server-url APPROVED_HTTPS_ENDPOINT --workspace-id WORKSPACE_UUID squad get SQUAD_UUID --output json
multica --profile APPROVED_PROFILE --server-url APPROVED_HTTPS_ENDPOINT --workspace-id WORKSPACE_UUID agent get AGENT_UUID --output json
multica --profile APPROVED_PROFILE --server-url APPROVED_HTTPS_ENDPOINT --workspace-id WORKSPACE_UUID project resource list PROJECT_UUID --output json
```

Read only the authorized workspace/project scope; do not export a raw inventory. Verify four distinct Lead/Architect/Builder/Reviewer IDs, exact squad membership, runtime, daemon and independent directory resources. An unselected profile is not an approved fallback. Missing authentication requires the user's normal supported Multica sign-in outside this workflow, not credential copying or `setup`/daemon restart by the package.

Codex Local is the demonstrated frontend. No Codex API/SDK/model dependency is embedded in this package. Each engineering role's model, reasoning effort and service tier remain explicitly configured in Multica and must be reviewed through actual agent settings. Use the supported choices exposed by that installation; this release neither selects a cheaper substitute nor changes accounts, quota or model settings. Configured model values are not observed per-run metadata, and unavailable cost/tier/effort fields remain unknown. General Chat/attachment transfer has not been validated; Dot integration is unimplemented.

## Desktop privacy and supervision

Choose actual owned Desktop and idea-root directories in deployment configuration. A human may need to grant the relevant local app/runner access in macOS System Settings > Privacy & Security > Files and Folders. If blocked, stop and record the exact denial; do not bypass it with another identity, Full Disk Access by default, sudo, symlink relocation or permission changes. A task agent never grants permissions or requests logout/reboot. Place service stdout/stderr under the reviewed private service working directory, not a protected Desktop location that launchd cannot open before exec. Native login/reboot and continuous-health evidence must be collected on the accepted installed version after genuine human action; mock tests do not establish it.

See [fresh setup](NATIVE-SETUP.md), [daily workflows](WORKFLOWS.md), [preserving upgrades](UPGRADES.md), [lifecycle/recovery](RECOVERY.md) and [offline validation](TESTING.md).

## Model, effort and speed options

The exercised CLI exposes the following explicit agent options (`multica agent update --help` is the local authoritative contract). The package never applies them automatically:

| Option | Meaning |
| --- | --- |
| `--model MODEL_ID` | Select an exact identifier offered by that runtime's model catalog. An empty value clears the selection and inherits the runtime default; do not clear it unintentionally. |
| `--thinking-level LEVEL` | Select a level supported by the exact runtime/model pair. Available levels are model-specific and validated by the daemon; a generic list is not a compatibility guarantee. |
| `--service-tier default` | Explicit Standard when supported by the installed runtime. |
| `--service-tier priority` | Explicit Fast when offered by the runtime catalog. An empty value inherits local configuration. |

After separate owner authorization, configure each approved role deliberately, then read it back. Use the existing role UUID and approved catalog values; never put `--model` in custom_args for providers that reject it.

```sh
multica --profile APPROVED_PROFILE --workspace-id WORKSPACE_UUID agent update AGENT_UUID --model APPROVED_MODEL_ID --thinking-level APPROVED_LEVEL --service-tier default --output json
multica --profile APPROVED_PROFILE --workspace-id WORKSPACE_UUID agent get AGENT_UUID --output json
```

These commands mutate agent settings and require separate owner authorization. Per-run model/effort/tier and cost cannot be inferred solely from current agent settings. Missing execution fields remain unknown. Stop on unavailable quota rather than changing an approved model or account to continue. This POSIX command/lock implementation does not provide a Windows CLI entry, including for mock mode.


Version 1.1.36 uses a new immutable copied environment. The reviewed entry binds both interpreter path/object and package location to that environment. Reusing a previously permitted interpreter with a different package root is not a supported shortcut. A new exact `python3.12` may prompt for Desktop access; only the human can approve that specific prompt. Permission inheritance is not claimed. Preserve an old accepted environment and its private release manifest for deliberate recovery; never install over it. `ai-engineering-os version`, `--version` and `doctor` report the installed release version.

The historical archive route retains its [staging admission contract](STAGING-ADMISSION.md). For this source release use the [archive-free observation](integrated-staging.md) and the separate reviewed installation requirements above.
