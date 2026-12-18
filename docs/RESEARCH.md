# When can an AI agent safely resume work?

[AI Engineering OS](../README.md) · [简体中文](RESEARCH.zh-CN.md) · [Run the offline demo](../README.md#offline-mock-quick-start)

A tool can finish an action and lose the reply. If the next stage treats silence as failure, retrying might duplicate the work. If it assumes success, it may approve a result nobody has checked. AI Engineering OS studies what evidence a workflow needs at each boundary and where a person should intervene.

## A proposed experiment

Consider an agent changing a parser. A maintainer defines the files it may edit, a public interface it must preserve, and a fixed test suite. Keep the initial revision, inputs, allowed tools, and test conditions the same across runs.

| Run | Intervention | Independent check |
| --- | --- | --- |
| Control | Allow the workflow to finish. | Inspect the diff, test output, and saved decision. Confirm the changes stay within scope. |
| Interruption | Stop after the tool saves a result but before the next stage acknowledges it. Reopen the same workspace. | Compare saved and observed state. Check for duplicate actions and missing results. |
| Conflicting evidence | Supply a review associated with a different result. | Check that the workflow withholds completion and preserves enough evidence to investigate. |

**Continue** only when the verified result matches the authorized change. **Revise** the plan and seek fresh approval if the scope changes. **Stop** when the outcome remains uncertain. A human decides whether to accept the work.

This is an experimental design. The public demo simulates the workflow around a reading list. It does not edit a parser, commission a real reviewer, or measure how well a model writes code.

## Evidence from the public preview

The following checks used the [1.1.61 wheel and frozen source](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1) on Ubuntu 26.04 LTS under WSL, x86-64, CPython 3.12.16, with a clean virtual environment, local synthetic workspaces, and no live provider. Each observation describes a specific test condition.

| Check | Observation | What it establishes |
| --- | --- | --- |
| [Installed mock demo](../bridge/mac_local/mock.py) and [readback](../README.md#offline-mock-quick-start) | One create, one assignment, one simulated execution. Zero production actions. Human acceptance remained false. | The example records separate stages and returns a reviewable handoff. |
| [Lost reply and interrupted save](../tests/test_workflow_v1.py) | Both tests passed. The mock withheld a repeat action while the outcome was unknown. After reopening, it reused the saved identity without a duplicate creation. | These specific interruption points have regression coverage. |
| [Handoff checks](../tests/test_demo_handoff.py) | The normal case returned the checked result. Missing and mismatched handoffs were refused. Stopping before an action left the counts unchanged. An injected failure while saving the handoff returned no successful result. | A simulated review can be checked for consistency. Reviewer independence in live engineering remains a separate question. |

### Repeat the focused checks

After the [quick start](../README.md#offline-mock-quick-start), keep the same virtual environment active. Change to the root of the verified source ZIP or TAR. Use a fresh copy with no `handoff-*` workspaces. These are optional source tests. The wheel alone contains the runtime.

```bash
python -I -B -m unittest discover -s tests -p test_workflow_v1.py -v
for mode in normal missing wrong_identity stop_before_effect projection_failure
do
  workspace="$PWD/handoff-$mode"
  ai-engineering-os-mock init --mode mock --root "$workspace" &&
    python -I -B tests/test_demo_handoff.py --mode "$mode" --workspace "$workspace" || break
done
```

Look for two passing unit tests and `"PASS":true` in each of the five handoff reports. In the injected cases, rejecting an invalid result is the expected behavior. The [test code](../tests/test_demo_handoff.py) names each injected change.

## Open research questions

- **Recovery.** Preserving the old state before a commit and repairing the new state after a commit require different evidence. Neither establishes full rollback of an installed system. See [recovery](RECOVERY.md) and [upgrade behavior](UPGRADES.md).
- **Repeatability.** A successful isolated run cannot establish latency across cold starts, different machines, or competing loads. Report timeouts alongside successes and keep repeated trials of one candidate distinct from independent versions.
- **Real-world authority.** A synthetic reviewer, a local installation check, and an authenticated result returned to the original conversation each test different properties. Live Work Relay, production runs, signed or notarized macOS installation, and native Windows operation are outside this preview.

For a reproducible report, include the build hash, environment, starting state, intervention, expected outcome, observed result, and unresolved uncertainty. Use synthetic examples and redact identifiers. [Contributing](CONTRIBUTING.md) · [Testing](TESTING.md)
