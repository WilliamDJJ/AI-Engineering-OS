# AI Engineering OS

AI Engineering OS turns a request from an AI coding session into a reviewable task and records what was proposed, what was approved, and what actually ran.

> **1.0 Preview 1 · Offline mock only**
>
> Try the approval workflow on Linux with Python 3.12. All tasks, runs, and review comments are simulated. You need no account, model key, or live service.

[Quick start](#offline-mock-quick-start) · [Commands](#commands-and-examples) · [Verification](#verification-and-limits) · [Docs](#documentation) · [简体中文](README.zh-CN.md)

**What happens if you approve a task but never approve a run?** In the included [reading list example](bridge/mac_local/data/examples/discussion.json), the task enters the backlog with an assignee and **zero runs**. You can close the console, reopen the workspace, and check that record before deciding what happens next.

<details>
<summary>Why do the downloads have a different version number?</summary>

**Version:** 1.1.61 is the frozen Python package for [1.0 Preview 1](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.0-preview.1). The filenames and package metadata retain the original build number so you can verify the exact files.

</details>

## Prerequisites

Use a Linux shell, Python 3.12 with `venv` and `pip`, and a new working directory you own on a local Linux filesystem. Download the [wheel](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.0-preview.1/ai_engineering_os-1.1.61-py3-none-any.whl) into that directory. Everything below runs offline.

## Offline mock quick start

From the wheel directory, check the download first. Continue only if you see `OK`.

```bash
echo 'efbfde26fc3645d94b6ff453f557f5328ec5c1cc3b047b1119fd3f39f79aba5b  ai_engineering_os-1.1.61-py3-none-any.whl' | sha256sum -c -
```

Create a fresh virtual environment and keep it active in the same shell.

```bash
python3.12 -m venv .venv
. .venv/bin/activate
```

Install the wheel, check the console, and run one simulated request from draft to handoff.

```sh
python -I -m pip --isolated --require-virtualenv install --no-index --no-deps --no-build-isolation --no-compile --disable-pip-version-check --no-cache-dir ./ai_engineering_os-1.1.61-py3-none-any.whl
ai-engineering-os-mock --help
ai-engineering-os-mock doctor
ai-engineering-os-mock init --mode mock --root "$PWD/mock-workspace"
ai-engineering-os-mock demo --workspace "$PWD/mock-workspace"
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace"
```

Look for `"human_done":false` in the demo result. In the final JSON, `result.mock_effects` should show **one create, one assign, and one execute**. The top-level `production_effects` stays at zero. The demo supplies both mock decisions and a synthetic review. A human still decides whether to accept the work.

`init` only creates a new workspace. To inspect this one again, repeat the last command. For a new demo, use a different, unused workspace path.

Building from the source distribution (`ai_engineering_os-1.1.61.tar.gz`) also requires the [pinned build tools](pyproject.toml) in a separate environment. See [installation](docs/INSTALL.md).

## Commands and examples

To see exactly when execution becomes possible, use the same virtual environment and a second workspace. The sample asks for a design that preserves Unicode book titles. No reading list application is built.

### 1. Save the discussion and inspect the draft

```sh
ws="$PWD/reading-list"
ai-engineering-os-mock init --mode mock --root "$ws"
sample="$(python -I -B -c 'from importlib.resources import files; print(files("bridge.mac_local").joinpath("data", "examples", "discussion.json"))')"
ai-engineering-os-mock draft --workspace "$ws" --input "$sample"
ai-engineering-os-mock preview --workspace "$ws"
```

The preview identifies the request and hashes the specification and task packet. Saving a draft grants no permission to publish or execute it.

### 2. Approve publication and check the backlog

```sh
ai-engineering-os-mock approval publish --confirm-mock-decision --workspace "$ws"
ai-engineering-os-mock publish --workspace "$ws"
ai-engineering-os-mock readback --workspace "$ws"
```

**Pause here.** The task is assigned. The `execute` count is still zero. Publication approval applies to the content you previewed.

### 3. Approve execution separately

```sh
ai-engineering-os-mock approval execute --confirm-mock-decision --workspace "$ws"
ai-engineering-os-mock execute --workspace "$ws"
ai-engineering-os-mock readback --workspace "$ws"
```

This decision also identifies the published issue. Compare the two readbacks.

| Saved mock effects | Create | Assign | Execute |
| --- | ---: | ---: | ---: |
| After publication | 1 | 1 | 0 |
| After execution | 1 | 1 | 1 |

`readback` defaults to the current request. Pass `--request-id` with a saved ID to inspect an earlier one. The step-by-step example stops at execution. Use `demo` in a fresh workspace to see how the workflow checks a simulated reviewer decision and handoff before human review.

## Verification and limits

- **Linux.** The frozen wheel and source distribution underwent offline installation, mock, and recovery checks in an isolated Linux environment. The examples above were also exercised with the wheel on Ubuntu under WSL. These checks cover local mock behavior only.
- **Native Windows is unsupported.** The wheel installed, but the console failed at startup because Windows lacks `fcntl`. WSL runs the Linux build of Python.
- **Outside this preview.** Native deployment, a signed or notarized macOS app, service recovery after login or reboot, in-place upgrades, full rollback, live Work Relay pairing, delivery to a real conversation, and production execution remain unverified. Use disposable test data and keep existing installations separate.

The [release notes and SHA-256 values](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.0-preview.1) identify all four original downloads. The tag preserves the exact source used for the packages. The default branch adds this guide.

## Documentation

| To learn about | Start with |
| --- | --- |
| Requests, approvals, and readback | [Mock walkthrough](docs/WORKFLOWS.md#portable-mock-workflow) · [Workflow state](docs/WORKFLOW-STATE.md) |
| How records and review fit together | [Architecture](docs/ARCHITECTURE.md) · [Conversation contract](docs/conversation.md) |
| Installation and its limits | [Installation](docs/INSTALL.md) · [Platform requirements](docs/PLATFORMS.md) · [Recovery](docs/RECOVERY.md) |
| Reproducing checks | [Testing](docs/TESTING.md) · [Security](docs/SECURITY.md) |

## Contributing

Include the Python version, platform, exact mock command, and expected and observed counts in a bug report. Use synthetic examples and remove private paths and credentials. For code changes, follow the [contribution guide](docs/CONTRIBUTING.md) and test the affected entry point.

## License

Original code is licensed under [MIT](LICENSE). See [NOTICE](NOTICE) for third-party attributions and scope.
