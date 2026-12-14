> This maintenance interface supports preparation and local status. Recovery activation requires an independent review and a separate, current recovery decision for the exact installation. Preserve historical timing failures when evaluating a new installation.

# Local GUI-upgrade maintenance

This local cancellation/status interface is limited to the separately reviewed GUI-upgrade maintenance workflow. Ordinary project publication and execution continue to require their existing native decisions. The interface cannot create an approval, admit a maintenance request, stop a service, or install an upgrade.

In the Workflow panel select the reviewed control core, then use **Select maintenance configuration** for the exact installed predecessor configuration. This separate selection verifies the predecessor binding without changing ordinary project/core selection. **Maintenance status** reads the owned local record. **Cancel maintenance** records an irreversible request through the same installed CLI, independently of another active workflow child. The matching commands are:

```
ai-engineering-os maintenance-local status --config /absolute/configuration.json
ai-engineering-os maintenance-local cancel --config /absolute/configuration.json
```

Preparation is not approval or admission. A separately reviewed private coordinator entry must validate the complete native history, exact completed Reviewer provenance, current member decision and immutable source/input/target before it publishes the local admission. Its maximum preparation lifetime is ten minutes; owned reads remain bounded and cancellation is checked between reads. The ordinary effectful control entry retains its cumulative 35-second limit. Status/cancel is separately bounded to 15 seconds. No phase restarts an inherited shorter deadline.

Once local admission commits, that exact receipt, the original approval expiry and local cancellation govern this operation. Later native-comment edits or deletion do not automatically revoke it. This deliberate policy is specific to this workflow; it is not an atomic provider snapshot or general business approval cache. A later competing comment cannot replace the committed local authority.

Status distinguishes not admitted, preparing, admitted, cancelled, expired, pending reconciliation and completed. Cancellation while preparation is collecting a child, or after an effect might have begun, retains pending reconciliation. It does not certify child cleanup, application success, backup success or service health. An uncollected child, partial publication, missing/replaced receipt or unknown effect remains held. Do not delete state or reissue an operation to clear it.

Cancellation can be recorded before preparation starts and cannot be undone by reentry. Journal-lock contention is reported as not recorded. The journal lock can span provider dispatch and has no fixed release-time promise; preserve the unrecorded request and check status after that exact lock is released before deciding on any further request. Long-held execution ownership does not block the separate cancellation entrance. Restart reads the same owned journal and receipt; neither admission nor restart renews the approval expiry. Completion may be reported only by a separately validated final outcome; proposal creation alone is not completion.

This candidate grants no maintenance interval or activation. Matching independent source/input review and a genuine exact maintenance decision are required before any real admission. Existing expired decisions stay expired.

## Retained completion evidence

Public local status reports stored completion evidence as unverified and pending. A dictionary or saved success flag is not proof of an upgrade. Retained evidence still blocks new effects. The exact reviewed private collector must freshly validate the installed stage, final review, plan, evolution and admission chain before reporting a verified observation. Service health and historical unknown obligations remain separate.

本地状态将保存的完成证据显示为尚未验证、待核对。保存的成功标记不能证明升级成功，也不能恢复操作权限。必须由确切的已审查采集入口重新验证完整证据链；服务健康与历史未知义务仍需分别确认。

The runner execution lock and fault-journal lock are distinct. The latter may span provider dispatch. If it is busy, cancellation is unrecorded; no fixed release time or automatic retry is promised.


## Separately consented recovery

Forward cancellation and recovery withdrawal are different decisions. Cancel closes future upgrade work permanently. If a separate, current recovery decision was admitted before stop, the exact prearmed helper may still resume the unchanged predecessor before commit or finish the exact committed successor afterward. Cancellation never grants those actions. The old maintenance receipt and a prepared descriptor grant no recovery authority.

The installed coordinator interface is `recovery plan|arm|run|worker|status|withdraw|reconcile`. `plan`, `arm`, `run`, `worker` and `reconcile` require `--envelope /absolute/reviewed-envelope.json`; `status` and `withdraw` require `--config /absolute/predecessor.json`. There are no renew, force, replacement-root or arbitrary-PID options. These entries require exact reviewed private controller bytes, source and current-input reviews, an actual prospective member decision, and bounded local receipt/identity checks. A managed engineering task cannot invoke genuine lifecycle recovery.

`plan` is evidence-only preparation, up to 600 seconds. `arm` performs only separately consented helper installation after the actual installed predecessor passes cold-entry/no-new-work and cooperative ingress checks. It reports armed only after the exact helper process publishes its owned readiness receipt. `run` requests that one helper's forward operation; it does not start another controller. Each control phase remains bounded to 35 seconds and inherits any shorter deadline. Existing 15/20/45/35/15 limits remain intact.

Use `recovery status` to read the retained projection. `recovery withdraw` irreversibly withdraws remaining cleanup permission without stopping, starting or removing any process. Withdrawal can leave a service held. `recovery reconcile` is an evidence-only entrance; a stored success flag is not a new execution grant. No command deletes an unknown intent or automatically repeats a native effect.

Ordinary legacy commands must be suspended by the genuine user and accounted for by the sole coordinator before arming. Older installed submit code ignores the new recovery record. Six empty engineering queues or a new flag therefore cannot prove exclusion. Unknown or outstanding domain mutation commands hold stop closed.

取消升级与撤回恢复授权是两个不同决定。取消永久关闭后续升级操作；若停止服务前已另行准入仍有效的恢复授权，确切的预备辅助进程仍可能在提交前恢复原实例，或在提交后完成同一版本的后续恢复。取消本身不授予任何恢复权限。`recovery withdraw` 只记录撤回剩余恢复授权，服务可能继续处于待核对状态。不要删除记录、重复停止/启动、恢复旧数据库或延长到期时间。存活、写锁、业务空闲、依赖成功、长期健康和登录/重启验证必须分别报告。

The current engineering candidate requires recovery annex schema 2 for new effects, with explicit `stopped_policy.total_seconds`, `recovery_reserve_seconds`, and every `phase_minimum_seconds` value. No values are defaulted into an old decision. Source, current-input and final technical reviews remain distinct. Recovery `reconcile` observes existing evidence only, including after expiry; it cannot renew permission or launch a missing command. The genuine implementation hold remains closed pending actual review and later separately consented coordinator inputs.


During a pending, exactly bound recovery, the running service may observe only its configured routing dependencies: the admitted squad, its membership, the four configured roles and resources for already admitted projects. This observation cannot select ordinary requests or publish provider effects. Each response is checked again against the current journal, source, configuration and writer after waiting. Unknown operations remain held.

A terminal recovery label is insufficient to reopen ordinary work. The complete retained proof must identify the original start, fresh readiness, every command and its resources, helper collection and native history. A helper may still have a failed execution even when separately authorized compensation restored availability. Its original error and exit remain recorded; a distinct, exact recovery disposition can establish that effect only after all physical resources and reporting obligations are resolved. Later ordinary submit and service resume follow the original native command lineage and still require their own publication and execution authority.

## Unreleased 1.1.24 acquisition contract

The private successor uses `AIEB-OWN-PREPARATION-READ/2`. Invocation-local file
segments may reuse bytes only for the same canonical path and held persistent
object. Roles remain separate. Boot subprocesses, authentication/transport,
lock/status/process waits, arbitrary callbacks, writes and process/thread
boundaries end a segment. The session-backed algorithm stays independent.
Physical reads, allocations and chunk-poll counts differ. This is neither an
atomic multi-file snapshot nor identical scheduling. Every actual read, logical
consume and successful aggregate return remains polled against the real Budget.

Finite request plans precede opens: at most 4096 requests, 256 directories and
32 shared leaf descriptors; 64 MiB per streamed file, 1 MiB per raw input,
16 MiB retained raw input and 512 MiB total planned reads. Additional repeated
members receive full independent reads. Overflow rejects the segment; it never
omits a member. Held and named objects, metadata, names, final inventories and
all cleanup attempts qualify every returned result.

Timeout, cancellation, secondary failure, interruption or possible commit yields
HELD diagnostics without a witness or retry permission. Only an uncomplicated
exact Rejected before commit with original time remaining may attempt the
unchanged strict witness proof. Phase flags do not prove absence of effects.
Native35/local15 and shorter ends include setup and implicit exit. Complete
maintenance timing, foreground GUI, recovery, lifecycle and actual independent
review remain separate requirements.


The unreleased /2 correction propagates interruption, cancellation and allocation
uncertainty immediately from hashing. Only synchronous ordinary hash failures
are deferred; their exact references remain attached if a later read, identity,
namespace, poll or close failure wins precedence. Leaf and directory release
attempts finish before optional diagnostic formatting. Reporting failure retains
the original primary and makes witness proof ineligible. These bounded finite
injection guarantees do not claim arbitrary OOM or asynchronous safety.
