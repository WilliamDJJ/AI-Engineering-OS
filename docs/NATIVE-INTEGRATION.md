# Native integration: Multica × Codex Local

This is the original integration route, separate from the offline demo and the managed Work Cloud relay. It uses an owned macOS project root, an explicitly enrolled native runtime, an authorized Multica workspace/squad/resource, and a real Codex Local context. Registration and execution are not unconditionally automatic: the coordinator and independent Reviewer operate within genuine authorization.

See the [portable Multica squad policy](MULTICA-SQUAD-SETUP.md) for the role transitions and a template grounded in the archived policy.

## Configure an isolated project

1. Start with [installation and read-only discovery](INSTALL.md). Discover your own authenticated Multica CLI profile, workspace, runtime, daemon, squad and registered project resource. Verify distinct Lead, Architect, Builder, and Reviewer roles. This repository does not ship credentials, enroll a remote account, or configure the reader's Multica workspace automatically.
2. Use the scoped template generator linked in [fresh native setup](NATIVE-SETUP.md). Its output is synthetic and inert. Replace placeholders only with your own authorized bindings. Verify the exact installation and use your real setup authorization and independent review. Do not apply a fresh template to an existing installed domain.
3. In an owned Codex Local workspace, follow [the original-conversation interface](conversation.md). Explicitly invoke the locally discovered and approved summary/submit skill. Capture the agreed plan and retain the originating context; keep project registration/promotion, issue publication, execution, and final human acceptance distinct.
4. Use the project-scoped status, readback, and reconciled return paths documented there. On interruption, preserve saved identities and inspect the exact operation before retrying. A missing response is not permission to dispatch again.
5. Use [the recovery guide](RECOVERY.md) for failure handling. Signing/notarization, full downgrade rollback, platform portability, and managed Work Cloud pairing are not implied by the historical case.

## Where the implementation lives

| Capability | Starting point |
| --- | --- |
| Origin-aware capture and exact plan submission | `bridge/mac_local/conversation.py` and the local `aios-summary` / `aios-submit` skills |
| Project scaffold, registered scope, and preview | `initializer.py`, `local.py`, `desktop_workflow.py` in the same package |
| Actual Multica CLI transport and guarded execution | `provider.py`, `native.py`, `workflow.py` |
| Exact source-run and independent-review evidence | `native_comments.py` and the reviewed workflow paths |
| Native setup templates | `tools/native_templates.py` and `tools/conversation_templates.py` |
| Separate Work Cloud interface | [Work client](WORK-CLIENT.md); the managed live relay is not part of this verified local path |

The verified historical case is described in [the integration trace](INTEGRATION-TRACE.md). The 1.1.61 source contains these interfaces; it has not been represented as a signed one-click installer or as a freshly verified Work Cloud deployment.
