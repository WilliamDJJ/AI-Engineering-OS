[English](README.md) | [简体中文](README.zh-CN.md)

# AI Engineering OS

A local engineering workflow for durable project drafts, separate publication and execution decisions, and independently reviewed handoffs. It is for people who need request history and explicit authority before external work.

**Version:** 1.1.61 · **License:** MIT for original code · **Runtime:** Python 3.12

The standalone mock console works with owned synthetic workspaces and no real provider, account lookup or native operation. Native installation, App/GUI, service recovery and login/reboot are separate reviewed gates. Changed releases require their own Linux installed-entry validation; source portability is not Linux native acceptance.

[Desktop wheel selection and App inputs](desktop/README.md#desktop-install)

## Offline mock quick start

For the wheel, start in a **new, clean Python 3.12 virtual environment with pip already available**. Verify the local wheel's SHA-256 against its trusted release manifest and use that environment's `python`.

```sh
python -I -m pip --isolated --require-virtualenv install --no-index --no-deps --no-build-isolation --no-compile --disable-pip-version-check --no-cache-dir ./ai_engineering_os-1.1.61-py3-none-any.whl
ai-engineering-os-mock --help
ai-engineering-os-mock doctor
ai-engineering-os-mock init --mode mock --root "$PWD/mock-workspace"
ai-engineering-os-mock demo --workspace "$PWD/mock-workspace"
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace"
```

The console must come from that same environment. `init` requires an absent target and never resets an existing workspace. `demo` records exactly one synthetic create, assign and execute effect, followed by a validated handoff; it is not human acceptance. `readback` reports the saved request and mock effect counts. Mock doctor checks the portable installed package, not a native installation or desktop App.

For 1.1.61, verify the local build with the commands under [Source tests and packaging](#source-tests-and-packaging). To check the sdist, verify its digest, prepare a second clean environment with the local build tools pinned in `pyproject.toml`, and use `./ai_engineering_os-1.1.61.tar.gz` in the same install command. With `--no-build-isolation`, pip uses the PEP 517 backend in that environment. The offline macOS installation checks that ran without `ensurepip` used the 1.1.56 wheel and sdist.

[Installation and prerequisites](docs/INSTALL.md) · [Workflow commands](docs/WORKFLOWS.md) · [Release notes](docs/RELEASE-NOTES.md) · [Platform limits](docs/PLATFORMS.md)

## Capabilities and boundaries

- Keep discussion, local draft, Backlog publication, execution approval and human completion separate.
- Preserve request identity, exact content bindings, immutable receipts and unknown-outcome holds.
- Hold one domain writer and revalidate paths, package contents and effect authority at existing boundaries.
- Return the current runner tick's exact validated handoff; refuse missing, held or mismatched results.
- Use explicit mock decisions without calling a real provider. The mock console has no native or service dispatch.
- Keep private rendered-source bindings in reviewed inputs, outside public defaults.

The ordinary mock work limit remains 3 seconds, with the registered outer and shared limits unchanged. Package verification independently enumerates included files and freshly hashes complete bytes. It prunes only the existing `tests`, `__pycache__` and `vendor` exclusions, and excludes `package-files.json` from its own hash map. There is no cross-call authority cache. Corrupt SQLite data is rejected without resetting or repairing it.

To try the [portable mock workflow](docs/WORKFLOWS.md#portable-mock-workflow), start a fresh mock workspace. The guide locates the discussion JSON in either a source export or the installed package and walks through separate decisions for publication and execution. See [chat-first workflow](docs/conversation.md), [workflow state](docs/WORKFLOW-STATE.md) and [recovery](docs/RECOVERY.md).

Reinstalling the original wheel in the original mock environment can restore access to that workspace. Existing project state stays bound to its original workspace and creating source. App-managed upgrades use reviewed evolution on the original domain. [Upgrade and rollback](docs/UPGRADES.md)

## Maintainer and native routes

The guarded `ai-engineering-os` and `aios` entries intentionally refuse with `REVIEWED_INSTALLATION_REQUIRED` without a reviewed native entry. Do not bypass that guard with source_loader or a direct bootstrap.

Conditional native commands and exact authority, provenance, policy, receipt and deadline requirements belong in [staging admission](docs/STAGING-ADMISSION.md), [integrated staging](docs/integrated-staging.md) and [runtime trust](docs/RUNTIME-TRUST.md). These templates are not runnable defaults or execution permission. Runtime provenance, linker/dependency and implicit-signing facts, private source rendering and the complete actual runtime layout must be resolved before selecting a genuine integrated operation.

[Discovery contracts](docs/dependency-discovery.md) and [object observation](docs/object-observation.md) distinguish saved data, synthetic source tests and genuine native results. Cache count/aggregate limits are completed checkpoints; transient peak is not measured. An accepted single object does not establish two-object/link/materialization, installation, ABI, App or GUI acceptance.

## Source tests and packaging

From an audited source export with its local build dependencies already installed:

```sh
python3.12 -B tools/build_release.py --output /absolute/owned/new-build
python3.12 -B tools/verify_release.py /absolute/owned/new-build --output /absolute/owned/new-validation
```

The build emits wheel, sdist, source ZIP/TAR and a release manifest. Source distributions include runnable synthetic Python/JavaScript tests and helpers; the wheel contains the runtime package, data and console entries. It does not contain source-test tools or a Node runtime.

Both TARs use zero owner and group IDs, empty owner and group names, and fixed timestamps. The verifier checks the physical TAR headers before extraction. The testing guide includes the four-artifact rebuild comparison.

Run focused fresh-validation controls using the installed environment's Python:

```sh
python -I /absolute/audited/source/tests/test_fresh_validation.py
```

The [testing guide](docs/TESTING.md) documents registered ordinary-route tests and their pinned Python/Node prerequisites. Required results depend on real collection and complete bound receipts, not exit zero alone. Whole-host tail/later-sink bounds remain qualified unknowns. Privacy screening covers selected literals and patterns; it is not a comprehensive confidentiality guarantee.

## Remaining limits

The mock quick start exercises the portable console on the host where you run it. The 1.1.59 wheel and sdist passed offline mock validation on Ubuntu arm64. Three of its four fresh macOS cases finished within 35 seconds. The active-successor case reached the deadline. The 1.1.61 artifacts require their own platform results. Native App installation, GUI operation, service and login recovery, and authenticated delivery to the original conversation each require separate verification. Windows support, automatic legacy-state import and general Chat attachment transfer remain outside the verified scope. Unknown remote outcomes stay on hold. [Dated release verification](docs/PLATFORMS.md#dated-release-verification)

[MIT license](LICENSE) covers original code. [NOTICE](NOTICE) preserves third-party attribution and exclusions for private evidence, credentials and user content. See [architecture](docs/ARCHITECTURE.md) and the [desktop guide](desktop/README.md).

[Runtime representation](docs/runtime-representation.md) documents the compact source contract, synthetic scale evidence and unchanged byte limits. Native consumer execution remains unverified.
