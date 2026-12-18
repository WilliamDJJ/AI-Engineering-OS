<p align="center"><img src="docs/assets/aios-hero.svg" width="100%" alt="AI Engineering OS · Auditable automation for multi-stage AI engineering"></p>

<p align="center">
  <a href="#offline-mock-quick-start"><img src="docs/assets/try.svg" width="164" alt="Try the Offline Demo"></a>
  <a href="https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1"><img src="docs/assets/download.svg" width="156" alt="Download Preview"></a>
  <a href="docs/RESEARCH.md"><img src="docs/assets/research.svg" width="180" alt="Research &amp; Evidence"></a>
  <a href="README.zh-CN.md"><img src="docs/assets/chinese.svg" width="110" alt="简体中文"></a>
</p>

<p align="center">
  <a href="https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1"><img src="docs/assets/version.svg" width="149" alt="1.1.61 Preview 1"></a>
  <a href="#offline-mock-quick-start"><img src="docs/assets/python.svg" width="110" alt="Python 3.12"></a>
  <a href="LICENSE"><img src="docs/assets/license.svg" width="105" alt="MIT license"></a>
  <a href="#verification-and-limits"><img src="docs/assets/offline.svg" width="128" alt="Offline Mock"></a>
</p>

<p align="center"><strong>English</strong> · <a href="README.zh-CN.md">简体中文</a><br>
<a href="#offline-mock-quick-start">Quick start</a> · <a href="https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1">Preview release</a> · <a href="docs/RESEARCH.md">Research &amp; evidence</a> · <a href="#downloads-and-checksums">Downloads</a> · <a href="#verification-and-limits">Verification</a></p>

**AI Engineering OS** investigates how to automate multi-stage AI engineering while keeping decisions, execution, and evidence auditable.

**Version:** 1.1.61 · **Public preview** · Run a synthetic workflow locally with Python 3.12. No model key, account, or live service is required.

## When is it safe for an AI agent to continue?

An agent has started a change. The process stops before it can report back. Should it retry, pick up where it left off, or wait for a person? A missing reply alone cannot tell us whether the action already happened.

**Research scenario.** Suppose an agent may change a parser but must preserve its public API and pass a fixed set of tests. Run a baseline without interruption. Repeat with the same inputs, cutting the run just after it saves a result. An independent reviewer compares the changes, test results, and saved records. The team can then continue, revise the approach, or stop if the evidence conflicts.

![Two tracks. The public mock records approvals and simulated actions. The research design compares a control with an interrupted run before a human decides.](docs/assets/aios-flow.svg)

The **offline demo** shows how the workflow records decisions and checks a simulated handoff. The parser experiment above is a research design. The demo does not modify a codebase or run that experiment. [Explore the research questions and evidence](docs/RESEARCH.md).

## Offline mock quick start

Use Linux or Ubuntu under WSL with **Python 3.12**, `venv`, and `pip`. Put the [preview wheel](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai_engineering_os-1.1.61-py3-none-any.whl) in a fresh directory on the Linux filesystem. Open a terminal there. Everything below runs offline.

**1. Verify the wheel.** Stop if the result is not `OK`.

```bash
echo 'efbfde26fc3645d94b6ff453f557f5328ec5c1cc3b047b1119fd3f39f79aba5b  ai_engineering_os-1.1.61-py3-none-any.whl' | sha256sum -c -
```

**2. Create a clean environment.** Keep it active for the remaining steps.

```bash
python3.12 -m venv .venv
. .venv/bin/activate
```

**3. Run the built-in reading list example.** It supplies a sample specification, two separate approval decisions, and a simulated review. `init` requires an unused directory.

```sh
python -I -m pip --isolated --require-virtualenv install --no-index --no-deps --no-build-isolation --no-compile --disable-pip-version-check --no-cache-dir ./ai_engineering_os-1.1.61-py3-none-any.whl
ai-engineering-os-mock --help
ai-engineering-os-mock doctor
ai-engineering-os-mock init --mode mock --root "$PWD/mock-workspace"
ai-engineering-os-mock demo --workspace "$PWD/mock-workspace"
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace"
```

**Read the result.** One mock run occurred. Production actions stayed at zero and human acceptance remains open. The image shows fields selected from a real offline run, with identifiers omitted.

![Offline reading list. One mock create, assignment and execution. Zero production actions. Human acceptance is false.](docs/assets/aios-demo.png)

<details>
<summary>Print the same fields from your workspace</summary>

```bash
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace" |
  python -c 'import json, sys
r = json.load(sys.stdin)
s = r["result"]
print(s["request"]["data"]["title"])
print("Mock actions", s["mock_effects"])
print("Production actions", r["production_effects"])
print("Human acceptance", s["request"]["handoff"]["human_done"])'
```

</details>

To see where execution waits for permission, follow the [step-by-step mock walkthrough](docs/WORKFLOWS.md#portable-mock-workflow). For a source build from `ai_engineering_os-1.1.61.tar.gz`, use the [pinned build tools](pyproject.toml) in a separate environment.

## Downloads and checksums

| Original attachment | What to use it for |
| --- | --- |
| [Python wheel](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai_engineering_os-1.1.61-py3-none-any.whl) | Run the demo. This is the only file you need to get started. |
| [Source ZIP](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai-engineering-os-1.1.61-source.zip) · [Source TAR](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai-engineering-os-1.1.61-source.tar.gz) | Inspect the frozen implementation, tests, and examples. |
| [Python source distribution](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai_engineering_os-1.1.61.tar.gz) | Build the package locally. |

Compare `sha256sum FILE` with the [four original digests and byte counts](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1). The tag preserves the frozen source. The research guides and new homepage live on `main`.

## Verification and limits

- **Checked with 1.1.61.** The offline wheel demo ran on Ubuntu under WSL with Python 3.12. The [evidence guide](docs/RESEARCH.md) separates this run from controlled interruption and handoff tests.
- **Native Windows is unsupported.** Windows Python could install the wheel but could not import `fcntl`. Use a Linux environment.
- **Still open.** Live Work Relay, production execution, signed or notarized macOS installation, native service recovery, and full rollback remain unverified. Keep the preview separate from working installations.

[Architecture](docs/ARCHITECTURE.md) · [Workflow states](docs/WORKFLOW-STATE.md) · [Testing](docs/TESTING.md) · [Platform limits](docs/PLATFORMS.md) · [Recovery](docs/RECOVERY.md)

## Contributing

A useful experiment report includes the version, environment, expected outcome, control run, interruption point, and what changed on reopening. Use synthetic inputs and remove identifiers and private paths. See [Contributing](docs/CONTRIBUTING.md).

## License

[MIT](LICENSE) covers the original code. See [NOTICE](NOTICE) for third-party acknowledgments.
