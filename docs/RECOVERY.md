> This engineering candidate supports local planning and reviewed maintenance. Native deployment, full recovery and foreground GUI acceptance remain open. Native actions require a verified runtime, independent source review and authorization for the specific maintenance operation.

# Recovery and containment

To recover a standalone mock project after a package version change, reinstall its exact original wheel in the original private environment and reopen the original workspace. Keep the original state, approvals and unresolved operation identities. Read back and reconcile pending effects before retrying. Keep a copied workspace as backup evidence. Run native recovery on the enrolled original domain. Once a native evolution commits, finish that revision's projection with its original operation and review. [Preserving upgrades](UPGRADES.md)

Preserve failed and uncertain results. A missing process does not prove non-dispatch; a status acknowledgment is not engineering completion. Use exact request/operation IDs and saved responses. Never delete a database, lock, journal, WAL/SHM, genesis or admission to get a clean run.

`service diagnose --config CONFIG` validates independently owned source/config/plist/label/current process before reading business state. Corrupt SQLite rejects startup/business effects but exact owned `service safe-stop` may contain the service without a DB audit write. Its receipt is system containment, not application transaction success. Foreign/uncertain ownership and reused PIDs reject before platform calls. An uncertain stop is reconciled by exact absence, never blindly repeated.

Reviewed normal stop/new-instance recovery clears a held instance by ending that instance, not by reviving its cancelled command. Task agents must not activate, signal, enroll or evolve a live domain. Native windows and a real human reboot/login remain separate from fixture tests and ordinary process restart.

Owned uninstall is `service rollback` after confirmed stop. It preserves projects, state, history, backup and immutable removal evidence. Remove a versioned package environment only after it is no longer referenced by an owned service or active plan. There is no broad directory cleanup command.

## Deliberate service lifecycle

Only the genuine coordinator, after matching independent installed acceptance, uses these actual commands:

```sh
ai-engineering-os service install --config ABSOLUTE_CONFIG
ai-engineering-os service start --config ABSOLUTE_CONFIG
ai-engineering-os service status --config ABSOLUTE_CONFIG
ai-engineering-os service second-instance --config ABSOLUTE_CONFIG
ai-engineering-os service stop --config ABSOLUTE_CONFIG
ai-engineering-os service rollback --config ABSOLUTE_CONFIG
```

Legacy admitted deployments also require `--milestones-relative FILE` with their genuine milestone references. Fresh admission uses its separately reviewed service-install choice; it does not fabricate legacy milestone evidence. `rollback` is owned uninstall, not database rollback. Reinstall is another deliberate install command and preserves original removal evidence. Never remove a foreign or uncertain label.

`service reconcile` resolves only an exactly provable pending lifecycle effect. An unresolved start cannot be inferred successful from absence. `service safe-stop` first proves label/plist/source/config/root/current-process identity independently of business readiness. Normal stop and a new admitted instance recover a PREPARING-held instance; cancelling/expiring its signal request never resumes interrupted business work. Limits remain 15 seconds for control, 20 seconds for heartbeat and 45 seconds for complete dependency success.

A required recovery observation is `service observe --kind recovery --interval 10 --config ABSOLUTE_CONFIG` (at least 900 seconds); a final continuous window is `--kind final` (at least 1800 seconds). A new version's actual OS login/reboot evidence is separate and cannot be replaced by process restart. Preserve unknown outcomes and original fault receipts. Do not blindly replay canaries or invoke `fault-stop`; destructive fault testing needs its exact independent acceptance and scoped authority.


Ordinary `service stop` sends at most one bootout and observes the exact owned entry for up to 15 seconds. A delayed absence is confirmed without another stop. A nonzero subprocess return, read failure, target change, interruption or timeout leaves the original intent unresolved; inspect the immutable control effect/failure records, then use `service reconcile` only after exact absence. It preserves native stdout/stderr and distinguishes reconciled system state from application transactions. Never replace that intent or turn normal stop into a raw kill.

Dependency checks are due five seconds after the last complete success, independently of request backoff. The single writer rotates through admitted requests one atomic unit at a time, with fresh authority on every visit. A slow atomic unit or dependency can still fail the unchanged 20/45/15-second limits. Status includes bounded phase durations/read counts and in-instance dependency-gap history. Continuous observations require that history; a later success cannot erase a gap over 45 seconds inside the window. Historical gaps before a new observation remain visible. A new process or interrupted observer requires a new window; synthetic tests do not satisfy 900/1800-second native acceptance.

## Review inventory and maintenance adoption

The complete review-run inventory has a 4,194,304-byte ceiling, at most 32 nested containers, 65,536 keys/values/containers, and 4,096 rows. These finite limits apply only to `NativeEvidenceReader.verify_review_run`; comments and local documents retain their 1,048,576-byte limit. The reader validates every row before selecting one exact completed Reviewer task with the configured author, issue and runtime. It rejects incomplete transport, invalid JSON, duplicate IDs and absent or conflicting evidence; it never truncates history or reuses an old acceptance. The public `service diagnose --config CONFIG` reports bounded rejection reasons.

A rejected inventory does not prove a remote outage. Preserve the exact error and original effect identity. Do not delete history, switch to active-only lists or repeat a possible effect. This correction is a source change and does not repair an already installed older reader.

The older normal stop and safe-stop paths both authenticate historical review evidence before any platform stop. If that reader rejects the inventory, neither stop has succeeded. A successor cannot run an old configuration as though its source and installation were accepted. Preserving evolution can use the corrected reader, but still requires a conclusively stopped predecessor, a free writer, consistent before-state, the exact chain tip, resolved effects and genuine independent review bound to the new installation/configuration/plan. The separately reviewed installed-successor containment entrance below is the conditional system-only route when the old reader/runtime blocks those paths. It still requires exact current ownership, source/input review and maintenance authority.

Use a new immutable copied environment only after those prerequisites. A new executable identity may require an actual OS permission decision; permission reuse is not guaranteed. Startup, dependency health, continuous recovery observation and login/reboot acceptance must be collected for the new admitted instance. Package tests do not establish them.


## Control-hold diagnosis in 1.1.2

A control hold remains closed even when its request is cancelled or expires after
PREPARING. A transient journal lock conflict is counted separately and does not
create a hold. Rejected control identity/shape and filesystem read/write failures
retain the conservative hold; a later successful read does not resume it.

The existing runner status `health` schema remains 1. Its additive `diagnostics`
object has its own schema 1: `first_failure` (earliest in this instance),
`control_failure` (earliest control failure, independent of earlier dependency
errors), `latest_failure`, at most four `secondary` errors, and a saturating
`contention_count`. Entries contain UTC/monotonic observation time, classification,
operation, traversal phase, numeric errno when available, and a bounded child
operation snapshot. They contain no exception messages, paths, argv or provider
output. `operation.phase` identifies spawn/setup/poll/wait/postcheck; `launched`
is an observation, never permission to retry an effect. `group_unresolved` retains
its existing ownership meaning. A classification does not establish the underlying
OS cause. `STATE_REJECTED` does not distinguish every possible identity or data
contradiction. Diagnostics are informational and never make a held sample healthy.

`health.assess` includes the same diagnostic object in the read-only native GUI
status projection. Older samples return null diagnostics: absence is unobserved,
not proof of no failure. The existing GUI health labels and guards are unchanged;
raw structured status carries the additive data. No new dialog or lifecycle action
is part of this correction. Samples persist through the existing status writer;
if that writer fails, the first failure stays in memory and up to four secondary
errors can appear in a later successful sample. This is not crash-durable logging
when no sample can be written, and a new instance cannot reconstruct a lost cause.

Recovery remains a distinct reviewed coordinator operation. Preserve the original
sample, exact admitted installation, service owner, configuration, held requests
and unresolved effects. Use only matching accepted owned-stop or containment code,
reconcile any pending same-target intent, and distinguish confirmed system absence
from application transaction success. Prove writer freedom before an admitted new
instance. If ownership remains unresolved, stop the transition; do not clear holds,
reuse process IDs, delete SQLite sidecars or infer group exit from leader exit.
A new candidate needs matching independent review, immutable installation,
stopped consistent backup, preserving evolution and fresh health observation.
Installing these diagnostic bytes alone neither resolves an old hold nor proves
that a service is healthy.

The App may show conditional Desktop Folder guidance on an unconfirmed or timed-out inspection. Check only a current request attributed to that App. Preserve its operation until child exit is confirmed before normal inspection readback. Permission UI does not establish runtime readiness or authorize service recovery.


## GUI maintenance recovery candidate

See [LOCAL-MAINTENANCE.md](LOCAL-MAINTENANCE.md) for the separately consented finite recovery contract. Before the actual SQLite revision commit, only the exact source-specific idle predecessor is eligible for one compensating start. After commit, only the same reviewed successor revision may finish its owned owner/plist/result tail and exact native start. Neither an outer exit nor a missing result determines which branch committed. The existing SQLite transaction and immutable chain do.

An operation-specific supervisor must be ready before stop. Its reviewed job is one-shot (`KeepAlive=false`), so an expired, withdrawn or changed-boot startup cannot cause automatic relaunch. A separately invoked observation may inspect original evidence; it cannot adopt a new helper as the old readiness proof. A process or storage failure can leave HELD. Finite policy selects recovery; it cannot guarantee macOS availability by an absolute time. Do not repeat a start or replace a namespace to clear an unknown result.

A verified stable process is not writer readiness or dependency health. Release control before observing the actual runner's fresh instance, writer lock and dependency result. A single healthy sample does not complete a required observation window or human login/reboot evidence.

Prospective recovery annex schema 2 binds explicit total stopped time, per-phase minimum budgets and a separately reserved recovery tail. Historical schema 1 remains evidence-only. A phase inherits the shorter existing parent deadline and the fixed cleanup and stopped bounds; these requested bounds are not a measured downtime guarantee.

Evidence reconciliation can authenticate original receipts after expiry or cancellation without reserving another stop, start or commit. A hot SQLite journal remains pending during evidence-only observation. Exact collected stdout and receipt bytes can reconstruct a missing command result; missing or contradictory collection evidence stays pending. HELD history is retained. Late readiness can close an already reserved start only for its original boot and generation. Stored completion alone does not reopen ordinary mutation: current process, writer, dependency health, original chain and helper absence must be verified.


## Installed successor containment

The two predecessor commands in [Upgrades](UPGRADES.md) run through a verified
successor installation. Diagnosis checks the old service identity without
opening its business DB. A loaded or spawn-scheduled owner without a PID is
loaded, not absent. A returned PID must match the exact owned process/arguments.

Containment takes service-control, writer, then fault-control admission in that
order. Fault admission is reacquired after identity/platform waits and retained
across the dependent local publication or single bounded stop. Lock contention,
new preparation/cancellation, changed source/object identity or expiry rejects
before a new effect. System containment does not require a DB audit write and
does not claim application transaction success.

The retained original intent and complete result have exact schemas and
immutable byte-digest companions. All application, business and old-runtime
restart authority flags remain false. Partial or changed records reject;
do not edit, heal or replace them. Fresh absence is checked separately from the
original observation stored in the result.

If the one bootout may have committed but its response was lost, preserve that
same intent and use the same contain-predecessor command solely to reconcile
current exact absence. A still-loaded uncertain owner forbids another stop.
Reconciled absence does not invent a successful original OS return. Cancellation
or other unresolved obligations may keep reconciliation/publication held.
Preserve the residual records and escalate the exact disposition, not a new ID.

Only conclusive stopped ownership, a free writer, consistent preserved SQLite
history/effects, exact final review and resolved maintenance permit ordinary
evolution. A corrupt DB may be contained but cannot be declared healthy from
that stop. Never restore DB bytes after a committed revision or restart an
invalid predecessor. A committed successor finishes its original preserving
tail; uncommitted/unknown outcomes require exact history reconciliation.
