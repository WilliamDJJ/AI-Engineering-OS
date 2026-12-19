<p align="center"><img src="docs/assets/aios-integration-hero.svg" width="100%" alt="AI Engineering OS · Multica × Codex Local · From discussion to an implemented project"></p>
<p align="center"><strong>Plan in Codex Local. Build and review in Multica. Check the result in the original conversation.</strong></p>

<p align="center">
  <a href="docs/INTEGRATION-TRACE.md"><img src="docs/assets/view-case.svg" width="168" alt="See the real project"></a>
  <a href="docs/NATIVE-INTEGRATION.md"><img src="docs/assets/setup-integration.svg" width="192" alt="Set up Multica + Codex"></a>
  <a href="#offline-mock-quick-start"><img src="docs/assets/try-offline.svg" width="168" alt="Try the offline demo"></a>
  <a href="README.zh-CN.md"><img src="docs/assets/chinese.svg" width="106" alt="简体中文"></a>
</p>

<p align="center">
<a href="docs/INTEGRATION-TRACE.md">Real project</a> · <a href="docs/NATIVE-INTEGRATION.md">Native setup</a> · <a href="docs/MULTICA-SQUAD-SETUP.md">Squad roles</a> · <a href="#offline-mock-quick-start">Offline demo</a> · <a href="docs/RESEARCH.md">Research &amp; evidence</a> · <a href="#downloads-and-checksums">Downloads</a> · <a href="#verification-and-limits">Verification</a> · <a href="README.zh-CN.md">简体中文</a>
</p>

**AI Engineering OS** studies how to automate multi-stage AI engineering while keeping decisions, execution, and evidence auditable. **Codex Local** holds the original discussion. **Multica** coordinates the agents that build and review the work. **AIOS** links each action to the agreed scope and the evidence it leaves behind.

**Version:** 1.1.61 · The source includes the integration entry points. The [downloadable preview](#offline-mock-quick-start) runs offline.

## A real project from the original Mac workflow

The team built a **UTF-8 text counter**. It had to count lines, words, and Unicode code points, return deterministic JSON, and leave input files untouched. The original Codex Local session then checked the records of what the team delivered.

<p align="center"><img src="docs/assets/aios-integration-flow.svg" alt="Codex Local captures the discussion. AIOS separates publication and execution. Multica builds and reviews. The original session checks the handoff." width="100%"></p>

| Stage | What the historical record shows |
| --- | --- |
| Scope and authorization | The team saved the requirements and previewed the work. The project entered **Backlog with zero runs**. Execution required a separate approval. |
| Implementation | The Multica **Builder** delivered a Python CLI, documentation, and tests. All 11 recorded test methods passed. |
| Independent review | A different Multica **Reviewer** checked the same frozen implementation and found no blocking issues. |
| Return to Codex Local | The original session passed **26/26 local readback checks** against preserved records. The handoff stopped at **In Review**. Only a person could mark it **Done**. |

[Read the case and its evidence limits](docs/INTEGRATION-TRACE.md) · [Explore the interruption experiments](docs/RESEARCH.md)

The 26 checks covered the local return and usage evidence for this case. They did not include a fresh server query, a rerun on 1.1.61, or a Work Cloud callback.

## Connect Multica and Codex Local

Start with the [native integration guide](docs/NATIVE-INTEGRATION.md). This route requires your own authorized macOS environment and Multica resources. Work Cloud Relay is optional and separate.

1. **Identify the workspace.** Check the [authenticated CLI profile, runtime, daemon, and project resource](docs/INSTALL.md#existing-authentication-and-runtime-discovery) before binding anything.
2. **Set up the squad.** Use the [role and handoff rules](docs/MULTICA-SQUAD-SETUP.md) to assign Lead, Architect, Builder, and Reviewer responsibilities. Keep the Builder and Reviewer distinct.
3. **Prepare a new environment.** The [native setup templates](docs/NATIVE-SETUP.md) contain placeholders. A real installation needs verified identities, explicit authorization, and independent review. Existing installations have a [separate upgrade path](docs/UPGRADES.md).
4. **Work from the original conversation.** Follow the [capture and return guide](docs/conversation.md) and [project workflow](docs/WORKFLOWS.md#existing-native-project). Check the backlog before approving execution. If a reply is lost, reconcile the saved operation before retrying.

<details>
<summary>Inspect the source for each stage</summary>

| Stage | Implementation and checks |
| --- | --- |
| Capture | [Summary](.agents/skills/aios-summary/SKILL.md) · [Submit](.agents/skills/aios-submit/SKILL.md) · [Conversation coordinator](bridge/mac_local/conversation.py) |
| Register and preview | [Initialization](bridge/mac_local/initializer.py) · [Specification](bridge/mac_local/local.py) · [Project setup](bridge/mac_local/desktop_workflow.py) |
| Publish and execute | [Multica transport](bridge/mac_local/provider.py) · [Workflow](bridge/mac_local/workflow.py) · [Native operations](bridge/mac_local/native.py) |
| Review | [Review records](bridge/mac_local/native_comments.py) · [Evidence inventory](tests/test_review_inventory.py) · [Review transitions](tests/test_review_transition.py) |
| Read back the result | [Conversation recovery](tests/test_conversation_repair.py) · [Handoff checks](tests/test_native_handoff.py) |
| Prepare a deployment | [Native templates](tools/native_templates.py) · [Conversation templates](tools/conversation_templates.py) · [Recovery](docs/RECOVERY.md) |
| Separate Work Cloud route | [Client](bridge/mac_local/work_client.py) · [Pairing interface](bridge/mac_local/data/entry/pairing_mcp.js) · [Transport](bridge/mac_local/relay_transport.py) · [Scope and limits](docs/WORK-CLIENT.md) |

</details>

## Offline mock quick start

<p align="center">
  <a href="https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1"><img src="docs/assets/version.svg" width="149" alt="1.1.61 Preview 1"></a>
  <a href="#offline-mock-quick-start"><img src="docs/assets/python.svg" width="110" alt="Python 3.12"></a>
  <a href="LICENSE"><img src="docs/assets/license.svg" width="105" alt="MIT license"></a>
  <a href="#verification-and-limits"><img src="docs/assets/offline.svg" width="128" alt="Offline Mock"></a>
</p>

This synthetic reading list example runs without a Multica account, a model key, or a live service. It does not rerun the text counter project.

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

Compare `sha256sum FILE` with the [four original digests and byte counts](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1). The tag preserves the frozen source. The integration guides and case study are on `main`. The original downloads predate these documents.

## Verification and limits

- **Checked with 1.1.61.** The offline wheel demo ran on Ubuntu under WSL with Python 3.12. The [evidence guide](docs/RESEARCH.md) separates this run from controlled interruption and handoff tests.
- **Native Windows is unsupported.** Windows Python could install the wheel but could not import `fcntl`. Use a Linux environment.
- **Still open.** Live Work Relay, production execution, signed or notarized macOS installation, native service recovery, and full rollback remain unverified. Keep the preview separate from working installations.

[Architecture](docs/ARCHITECTURE.md) · [Workflow states](docs/WORKFLOW-STATE.md) · [Testing](docs/TESTING.md) · [Platform limits](docs/PLATFORMS.md) · [Recovery](docs/RECOVERY.md)

## Contributing

A useful experiment report includes the version, environment, expected outcome, control run, interruption point, and what changed on reopening. Use synthetic inputs and remove identifiers and private paths. See [Contributing](docs/CONTRIBUTING.md).

## License

[MIT](LICENSE) covers the original code. See [NOTICE](NOTICE) for third-party acknowledgments.
