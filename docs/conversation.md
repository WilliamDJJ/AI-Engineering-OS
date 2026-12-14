# Explicit original-conversation workflow (1.1.24)

The two instruction packages are `.agents/skills/aios-summary` and `aios-submit`.
Their exact copies are also wheel data at `bridge/mac_local/data/skills`. They are
inert until the genuine host discovers and explicitly invokes an approved local
copy. Do not overwrite an existing skill or install to a global location.

`$aios-summary` saves agreed requirements. `$aios-submit` may save the agreed
requirements internally and submit them in that single user invocation. A separate
summary command or GUI planning click is not required. A normal assistant suggestion,
plan file, assistant/tool message or implicit skill selection grants no authority.
Configured member decisions attest the original active user's command; they are
not a host-signed transcript or proof of a manual human click.

Use `ai-engineering-os chat --help` for exact operands. The CLI accepts absolute
owned inputs bounded to 1 MiB. For a source checkout, generate synthetic examples with:

```sh
python tools/conversation_templates.py --root /absolute/owned/project --output /absolute/absent/examples
ai-engineering-os chat capabilities --root /absolute/owned/project --origin /absolute/absent/examples/origin.json
ai-engineering-os chat summary --root /absolute/owned/project --input /absolute/absent/examples/agreed.json --origin /absolute/absent/examples/origin.json --intent-id 11111111-1111-4111-8111-111111111111
```

The examples say **synthetic**, confer no authority and must not be used for live
submission. Replace origin and source only with actual original-context observations,
not a task agent's context. Supported origins are CODEX_LOCAL, CODEX_CLI or WORK_LOCAL
with actual local tools and ACTIVE_TURN return. Ordinary Chat, disconnected callbacks
and arbitrary URLs are unavailable. HOST_READBACK is rejected until an actual exact
host item reader exists. Do not scrape private history or start a daemon to invent it.

A summary input has exactly `discussion` (the existing seven-field discussion
contract) and a nonempty `outline` list of agreed implementation steps. Origin has
exactly `schema:1`, `surface`, `conversation_id`, nullable `turn_id`/`item_id`, the
actual `project-identity` object and `route:ACTIVE_TURN`. New summaries use a retained
UUID intent. Edits supply plan ID, expected revision and both saved document hashes.
Outline-only changes append a revision. A→B→A yields a third request identity.
Interrupted identical intent reentry repairs only exact missing projections.

The capture submission template includes `schema:1`, retained `submission_id`,
`origin`, `source`, `capture`, `target`, `actions`, and `limits`. The adapter performs
summary and freezes actual domain/admission/runtime and document hashes before any
member decision. Alternatively supply its saved full envelope on identical reentry.
`source` has `schema:1`, `kind:ACTIVE_TURN_ATTESTATION`, `role:user`, exact `content`,
nullable observed `message_id`, a separately labelled UUID `capture_id`,
`explicit_command:aios-submit`, canonical `origin_sha256`, and `host_readback:null`.
`capture` holds `input`, `intent_id`, nullable `plan_id`, `expected_revision`,
`expected_spec_sha256`, `expected_plan_sha256`. Target explicitly selects
`registered`, `existing_project`, or `new_idea`, with root, nullable project ID and
nullable folder. Existing registration needs an observed project ID. Idea promotion
needs one exact independent destination folder. Actions explicitly contain publication
and optional registration/promotion and execution; publication never implies execution.
Limits contain `objects` and `runs`, actual supplied positive numbers or null. They
record source limits, not a claim that the remote squad supports a global run budget.
The adapter releases at most one request once; a required remote run ceiling must be
enforced by the genuine coordinator's existing squad policy before real submission.

The genuine coordinator, after matching installed review and admission, uses:

```sh
ai-engineering-os chat submit --config /absolute/accepted/config.json --root /absolute/owned/project --submission /absolute/approved/submission.json --submission-sha256 EXACT_FILE_SHA256
ai-engineering-os chat inspect --root /absolute/owned/project --submission-id RETAINED_UUID --origin /absolute/approved/origin.json
ai-engineering-os chat watch --root /absolute/owned/project --submission-id RETAINED_UUID --origin /absolute/approved/origin.json --timeout 30
ai-engineering-os chat resume --config /absolute/accepted/config.json --root /absolute/owned/project --submission-id RETAINED_UUID --origin /absolute/approved/origin.json
ai-engineering-os chat cancel --config /absolute/accepted/config.json --root /absolute/owned/project --submission-id RETAINED_UUID --source /absolute/approved/cancel-source.json --source-sha256 EXACT_FILE_SHA256
ai-engineering-os chat return-accept --root /absolute/owned/project --return-id RETURN_UUID --payload-sha256 EXACT_PAYLOAD_SHA256 --origin /absolute/approved/origin.json
```

Cancellation source uses the same source contract with explicit `aios-cancel` and
new exact user-message bytes. It serializes withdrawal, not raw process termination.
A pending cancellation file prevents new steps while the existing controller acquires
its writer. Already-started remote engineering may continue. No REMOTE_CANCELLED is
claimed. Terminal cancellation cannot resume; a separately approved successor is
required. Do not delete the old intent, reset the store or change the return target.

The SQLite `CHAT_EFFECT_START` commit is the effect-start **linearization point**.
The exact shared plan flock protects head validation and this durable possible-effect
reservation. A prior edit/cancel blocks the old call. A subsequent edit/cancel does
not undo that possible call; its exact identity is reconciled read-only. An ephemeral
invocation claim connects the workflow and independent provider gate. Restart never
reconstructs permission to launch from an old reservation. The single business writer,
PREPARING obligation, health/control checks and 20/45/15/35-second limits remain.

Returns bind the exact origin/revision/request/handoff and immutable Markdown.
PENDING means local bytes exist. ACCEPTED means the original active frontend consumed
them; it does not prove display or final response delivery. After response/disconnect
without exact original-destination receipt, delivery remains UNKNOWN. This release
has no destination readback transport, so it never asserts DELIVERED. Explicit resume
may redisplay the same return; it does not trigger a callback or duplicate business work.
Only actual core-validated independent handoff yields READY_FOR_HUMAN_REVIEW. Done is
human-controlled. A real human blocker must name the failed observation, last commit,
unresolved attempt, required action, actor and exact resume command.

The sealed graphical App and its bundled local core remain separate historical bytes.
This successor changes the external operational core and requires its own installed
review/admission. Prior service observations cannot qualify this changed core. Real
skill invocation and original-conversation return are coordinator acceptance gates;
synthetic installed tests cannot pass those gates.

A fresh scoped resume decision for a nonterminal checkpoint can supply `--source`
and `--source-sha256` to `chat resume`, using explicit `aios-resume`. The serialized
control records the new instruction but clears no unknown effect, fault/PREPARING
obligation, stale revision or terminal cancellation. Ordinary interruption reentry
without new scope uses the original source. Stale control sequences reject.

An explicit `objects` ceiling counts remote project/resource/issue creation (one
issue, or three objects for a new idea); it cannot be lower than the requested
flow. A supplied total remote `runs` ceiling with execution currently **rejects**:
this adapter has no supported enforcing squad contract. It does not silently ignore
that limit or claim one release bounds the squad's internal runs. Null limits mean
no number was supplied, while the exact one-request operation scope remains bounded.
The genuine coordinator must resolve a required finite remote ceiling with its
existing approved policy before a real fixture. This is a stated capability limit,
not permission to invent a budget or broaden source authority.

A clean wheel-only installation also carries the same template producer as data.
Use its audited installed location (no source checkout or account):

```sh
TEMPLATE_SCRIPT="$(python3.12 -I -B -c "from importlib.metadata import distribution; print(distribution('ai-engineering-os').locate_file('bridge/mac_local/data/entry/conversation_templates.py'))")"
TEMPLATE_SHA="$(shasum -a 256 "$TEMPLATE_SCRIPT" | cut -d ' ' -f 1)"
ai-engineering-os run-script --path "$TEMPLATE_SCRIPT" --sha256 "$TEMPLATE_SHA" --root /absolute/owned/project --output /absolute/absent/examples
```

The installed entry verifies the package before this no-effect producer executes.
Its synthetic origin is explicitly not a real host observation or member decision.

## Bounded supervision and outcome classification

`chat watch` reads local immutable projections only. It does not fetch newer Multica
results, prove an active run, or make a service heartbeat evidence of engineering
progress. During the original active conversation, release Direct and native locks,
then invoke the same `chat resume` after the native work can be read. Each resume
reconciles the saved operation IDs, captures the eligible handoff, and performs one
bounded scoped run/issue read if capture is pending. No new wakeup, trigger, watcher,
background service or disconnected callback is created. A bounded call returning
pending is a checkpoint; it is not permission to abandon authorized engineering.
The active original coordinator continues through its existing foreground mechanism.

Outcome meanings:

- PUBLISHED_BACKLOG: the publication is committed, the issue is still Backlog and the scoped run inventory is empty. Execution is not authorized by this submission.
- RUNNING: a fresh scoped native read observed an active run; the returned run IDs
  and statuses describe that observation, not a promise of later success.
- REPAIR_REQUIRED: no allowed active run remains and a native run failed, or all observed runs completed without an
  eligible handoff. The coordinator investigates the exact execution; no automatic
  new run or release is authorized. Later resume can capture an eligible handoff.
- RECONCILIATION_REQUIRED: a guard, unavailable owned state, missing confirmed run,
  or contradictory lifecycle needs exact coordinator reconciliation.
- RETRYABLE_ERROR: an ordinary scoped observation timed out and available local
  state shows no unresolved effect. Preserve IDs and resume; do not repost.
- OUTCOME_UNKNOWN: the exact possible effect remains unresolved. A timeout after
  a mutation is not an ordinary read timeout. Readback and saved response may resolve
  it; absence or an exception never permits another mutation.
- HELD: an existing control/health obligation still applies; chat cannot clear it.
- HUMAN_BLOCKER: this adapter infers this only from an observed change to the
  submitted plan revision, which requires explicit authorization of the new scope
  in a new submission. Generic Rejected/OSError is not a human-only requirement.

Private diagnostic bytes remain in the exact local submission with a digest. Returns
contain safe categories, operation ID/input digest, effect dispositions, last commit
and next actor/action. Programming exceptions are not converted into human blockers.
Terminal cancellation, stale approval and late-result limits are unchanged.

The provider consumes the invocation claim exactly once immediately before the
transport call. The shared object remains consumed across reentry and copied contexts,
and is revoked on scope exit, including an exception before use. It is bound to the
reserving writer thread; no concurrent SQLite writer is introduced. A lost response
never restores a claim. The durable reservation remains the possible-effect
linearization point; one reservation cannot admit two provider invocations.

The lifecycle controller preserves its immutable first operation-result and appends
content-addressed observations when capture or execution readback advances. Its
existing latest result pointer names the exact observation digest. Reentry repairs
an interrupted observation/pointer projection from the same native command/result
history. Ancestor replay requires the first result, latest pointer and selected
observation to have been present at the exact accepted evolution boundary; newly
added or changed records cannot borrow old authority. No result, DB or old intent
is reset or overwritten to turn pending capture into success.

The complete matching contract is also installed as inert package data at
`bridge/mac_local/data/contracts/conversation.md`. The verified `doctor` command's
`package.package_root` identifies the installed `bridge` directory; append
`mac_local/data/contracts/conversation.md`. Both explicit skills refer to that
packaged contract, so a wheel-only directory does not need a source checkout.


## Public return capability before release

Run this read-only command with the exact caller-observed origin before submitting:

```sh
ai-engineering-os chat capabilities --root /absolute/owned/project --origin /absolute/approved/origin.json
ai-engineering-os --desktop-local chat capabilities --root /absolute/owned/project --origin /absolute/approved/origin.json
```

Both entries read only the origin/project identity, create no project metadata and
need no account/config/provider. With `origin.route: ACTIVE_TURN`, they report
`LOCAL_CLI_STDOUT_ONLY`: command output is available to the invoking active host.
`host_invocation: NOT_VERIFIED_BY_CLI` and caller-attested IDs are deliberate
qualifications, not proof that an arbitrary Codex/Chat/Work host can invoke or display
this output. Genuine discovery, exact source and same-session display need actual
host evidence. A parent-assisted dot reply demonstrates only that parent's reply.

When the user requires unattended/disconnected notification, record the requested
route as `UNATTENDED` in the same origin shape. The capability command rejects it
with `UNATTENDED_RETURN_UNAVAILABLE`: no authorized return connection exists and no
exact callback target is verified. Submit and resume enforce this before config
admission/member preparation or any provider mutation; they never silently replace
that request with ACTIVE_TURN. Unknown routes/surfaces, missing origin fields and
foreign project identity reject. The original source still binds the exact origin.
No CLI/skill schema can infer the user's delivery intent from arbitrary prose: the
invoking host must preserve that explicit intent and never label it active-only to
get past the gate. A supported active flow must be deliberately chosen instead.

The capabilities command confers no source, publication or execution authority.
Task contexts still reject member operations first; `--desktop-local` still rejects
all effectful verbs. No private parent tools, OAuth, callback server/listener,
guessed sockets, private chat database, credential copying or alternate chat/email
route is included. No disconnected delivery proof is claimed by return-accept.

Public host candidates for later genuine testing are repository-local explicit
skills and an authorized Codex CLI active session's output. The official
[skill documentation](https://learn.chatgpt.com/docs/build-skills) describes local
`.agents/skills` discovery and invocation policy. The official
[non-interactive documentation](https://learn.chatgpt.com/docs/non-interactive-mode)
describes stdout final messages and JSONL session events. Those interfaces do not
establish this product's host invocation or delivery into another existing thread.
No host model run or skill installation is part of the isolated package validation.

## Whole scoped execution inventory

Supervision retains every allowed scoped run, including historical failures. An
active queued/dispatched/running successor takes precedence over those old failures;
`waiting_local_directory` is supported and reported as
`NATIVE_RUN_WAITING_LOCAL_DIRECTORY` when all active runs are waiting. It is also a
valid initial causal execution receipt when all original attribution, time, actor,
issue/runtime and intent checks pass. It is not permission to repeat release.
Missing confirmed runs, foreign/duplicate identities, unknown statuses and held
issue state still fail closed. With no active run, failure or missing eligible
handoff requires coordinator reconciliation. The existing original submission can
later capture a genuinely eligible handoff; no replacement dispatch is introduced.

## Current returns, cancellation recovery and operation identity

A stored handoff is immutable history. Current READY_FOR_HUMAN_REVIEW requires a
fresh scoped In Review observation, complete matching author/content inventory,
confirmed execution inventory with no active runs and at least one completed run.
A reopened or blocked issue, unavailable confirmed run or contradictory inventory
cannot borrow the historical return. Restoring the same eligible state may return
the same immutable payload; this does not manufacture delivery evidence.

Local cancellation withdraws unstarted work immediately. If interrupted before
native control projection, resume validates the saved source, exact member
content hash, original envelope and control sequence from that same confirmed
marker. It finishes only that missing tail, without another decision or business
release. A late eligible handoff may still be captured as LATE_AFTER_CANCEL;
CANCELLED never proves remote work stopped or resolves an unknown effect.

Every native entry checks operation-ID/input compatibility before authoritative
binding or control changes. A schema-2 input reservation preserves this identity
across an interruption before NATIVE_COMMAND. Different input cannot reuse it;
identical recovery still observes source authority, holds and possible effects.

## Readback after verified recovery

A repeated capture, execution observation, or inspection of a completed native command reads the current admitted state. A `CURRENT_NATIVE_READBACK` record binds the original lifecycle receipt, terminal recovery proof, and current observation digest. The service writer projects eligible handoffs. If a current handoff still awaits that projection, chat resume returns a reconciliation state. A later resume checks the same operation again.
