# From discussion to an implemented project

AI Engineering OS studies how an engineering team can carry a request from discussion through implementation and independent review without losing its constraints or its evidence. **Multica** provides the actual role-based execution environment. **Codex Local** provides the original project conversation and local readback. **AIOS** binds the agreed work, the authorized operations, and the evidence those operations leave behind.

![The native workflow from Codex Local through Multica to local readback](assets/aios-integration-flow.svg)

## A real project: the local UTF-8 text counter

The brief asked for a small offline command-line program that counts lines, whitespace-separated words, and Unicode code points. Inputs were to be read as data, never executed or modified. Deterministic JSON, documented exit behavior, and UTF-8 error handling were part of the brief.

| Step | What the historical Mac case actually records |
| --- | --- |
| Discuss and capture | Saved structured requirements and a planning preview. A fresh Codex CLI Local session read project state and made a local challenge. |
| Promote and publish | The project was promoted into a dedicated registered directory. The publication was observed in Backlog with zero runs before a separate execution decision. |
| Build | The actual Mac Builder implemented a Python CLI, a README, and tests. Its recorded suite ran 11 methods successfully. |
| Independently review | A distinct Mac Reviewer accepted the frozen product and local disk-return contract, with 11 test methods and no blocking findings. Additional oracle and CLI checks overlap, so their counts should not be summed. |
| Return and hand off | The native handoff reached In Review. The same Codex CLI Local session recorded a bounded readback, 26 of 26 checks. Human Done was not asserted. |

The case demonstrates a real project outcome and bounded local return. It is **not** a rerun of the latest frozen package, a native installation certification, or proof of a Work Cloud callback. The local readback used coordinator-preserved server records, not a new remote query. No overall M3/M4 judgment is reissued here.

## The native implementation and the offline entry

See [native integration](NATIVE-INTEGRATION.md) for the actual entry points, account and workspace prerequisites, and the difference between local and Work Cloud routes. See [daily workflow](WORKFLOWS.md) for the offline demonstration. The mock is a way to explore the workflow without platform accounts, not the system's live execution path.
