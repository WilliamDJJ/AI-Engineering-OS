# Daily workflow

Discussion and draft capture are inert. An existing project retains its registered root/context. A new idea stays in its own incubator directory until explicit promotion into a separate formal peer directory. Never bind the whole Desktop or Home. Promotion, publication, execution, independent review and human Done are separate decisions.

## Portable mock workflow

Use the clean Python 3.12 environment from the offline quick start. Its `python` and `ai-engineering-os-mock` must be on your path. Start in a directory you own where `mock-workspace` does not exist. Initialize it once.

```sh
ai-engineering-os-mock init --mode mock --root "$PWD/mock-workspace"
```

Choose one source for the shipped reading-list discussion. For an audited source export, set `SOURCE_ROOT` to the absolute path of its unpacked top-level directory.

```sh
DISCUSSION_JSON="$SOURCE_ROOT/bridge/mac_local/data/examples/discussion.json"
```

For an installed package, use the active environment’s interpreter to locate the same file.

```sh
DISCUSSION_JSON="$(python -I -B -c 'from importlib.resources import files; print(files("bridge.mac_local").joinpath("data", "examples", "discussion.json"))')"
```

Run these commands in order in the same shell. The first readback follows publication. It reports one mock create, one assign and zero executes. The publication receipt records zero runs. Confirm the separate execution decision before continuing to the final readback. It reports one create, one assign and one execute.

```sh
ai-engineering-os-mock draft --workspace "$PWD/mock-workspace" --input "$DISCUSSION_JSON"
ai-engineering-os-mock preview --workspace "$PWD/mock-workspace"
ai-engineering-os-mock approval publish --confirm-mock-decision --workspace "$PWD/mock-workspace"
ai-engineering-os-mock publish --workspace "$PWD/mock-workspace"
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace"
ai-engineering-os-mock approval execute --confirm-mock-decision --workspace "$PWD/mock-workspace"
ai-engineering-os-mock execute --workspace "$PWD/mock-workspace"
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace"
```

Commands resolve the saved current draft; `--request-id` selects an older one explicitly. Draft with the same ID/content is replay-safe, including interrupted writes; changed content under that ID rejects. A changed admitted spec requires a new draft. `prepare` aliases `preview`. Mock decisions are labeled simulated and never represent a real user or Reviewer.

For reviewed native work, the coordinator supplies a hash-bound operation file to `native submit --config CONFIG --operation OPERATION --input-relative FILE`. Fresh domains require the basename `OPERATION_UUID.json` beneath operation_root; historical domains retain their configured operations_relative prefix. This uses the real registration/publication/execution consumers and serializes controller/writer ownership. There is no automatic publication from discussion and no execution from Backlog. Native operations use genuine author-attributed decision evidence and exact registered IDs; the public examples grant none.

`demo` adds a synthetic handoff only inside the mock provider. Readback preserves exact UTF-8 bytes and rejects comment identity/version drift. Done remains human-controlled.

## Existing native project

After accepted installation and domain admission, preserve the project's existing resource/root. The following local commands create only inert draft/preview files; they do not approve publication:

```sh
ai-engineering-os project-identity --root /absolute/Desktop/MyProject
ai-engineering-os project-draft --root /absolute/Desktop/MyProject --input /absolute/discussion.json
ai-engineering-os project-preview --root /absolute/Desktop/MyProject --request-id REQUEST_UUID --project-id PROJECT_UUID --planning-reference EXPLICIT_PLANNING_DECISION
```

First registration uses `register-project`, with an operation JSON saved beneath the configured `operation_root`. It has `schema_version: 1`, a new `operation_id`, `operation: "register-project"`, `registration`, and `decision`. The complete registration fields are:

| Field | Existing project value |
| --- | --- |
| project_key | New stable registration UUID, retained on reentry |
| domain | Exact `{domain_id, generation}` from accepted config |
| revision | Current accepted revision |
| mode | `existing_project` |
| root | Canonical independent Desktop peer |
| idea_root, idea_identity, packet, materials | JSON null |
| project_id, resource_id | Existing exact approved paired UUIDs |
| root_identity | Exact output from `project-identity` |
| daemon_id | Approved configured daemon UUID |
| execution_mode | `in_place` |

The genuine member decision must contain `AIEB-PROJECT-APPROVAL-V1` with `{"action":"register","binding":REGISTRATION}`. `decision` is its exact issue/comment/full-content SHA reference. Then run:

```sh
ai-engineering-os native submit --config ABSOLUTE_CONFIG --operation register-project --input-relative REGISTRATION_OPERATION_UUID.json
```

`publish` input contains schema/version operation UUID, `operation: "publish"`, `project_key`, `request_id`, and a separate actual `decision`. Its `AIEB-APPROVAL-V1` binding is `{envelope, request_id, project_key, project_id, resource_id, packet_sha256, spec_sha256}`; the last two values come from the saved planning preview. Read back the resulting Backlog issue with zero runs. Execution uses a **different** `AIEB-APPROVAL-V1` action `execute` with the same binding plus the actual `issue_id`. Submit `bind-execution` with request ID/decision; it returns `approval_sha256`. Submit `execute` with that hash and request ID only after explicit execution approval. Submit `capture` with request ID to validate independent review and immutable handoff bytes. All operation files include their stable schema-1 operation UUID and exact verb. Reuse the identical file on reconciliation; never allocate another UUID to hide uncertainty.

```sh
ai-engineering-os native submit --config ABSOLUTE_CONFIG --operation publish --input-relative PUBLICATION_OPERATION_UUID.json
ai-engineering-os native submit --config ABSOLUTE_CONFIG --operation bind-execution --input-relative BIND_OPERATION_UUID.json
ai-engineering-os native submit --config ABSOLUTE_CONFIG --operation execute --input-relative EXECUTION_OPERATION_UUID.json
ai-engineering-os native submit --config ABSOLUTE_CONFIG --operation capture --input-relative CAPTURE_OPERATION_UUID.json
```

## Idea promotion

Keep each idea under the configured incubator until an actual promotion decision. Use `register-project` with mode `new_idea`, destination root an **absent** independent Desktop peer, `project_id/resource_id/root_identity: null`, exact existing `idea_root/idea_identity`, and a validated promotion `packet`. The packet fields are `schema_version:1`, stable UUID `request_id` equal to project_key, `action:"promote_idea"`, the preserved workflow trigger, created_at UTC, `formal_project:{title,folder_name}`, `initial_issue:{title,planning_summary}`, and `bundle:{origin_handoff_relative_path,initial_spec_relative_path}`. Bundle values name distinct `materials/*.md` files under this idea only. Registration `materials` maps those same two keys to actual file SHA-256. The human `AIEB-PROJECT-APPROVAL-V1` action is `promote`, binding the entire registration. The initializer creates only the approved destination, preserves original materials, registers exact remote bindings and holds uncertain responses rather than duplicating them. Publication/execution still use separate decisions above. Do not read all sibling ideas or bind the whole incubator.

The preserved trigger value is part of the existing wire contract, not English prose or automatic authority. Use the local preview producer or the included synthetic fixture grammar instead of translating wire fields. Handoff pointers are locators; verify the immutable hash and actual versioned author-attributed comment. Human acceptance remains separate from engineering completion.

A complete inert packet is shipped at `bridge/mac_local/data/examples/promotion.json`. Replace its synthetic UUID, timestamp, project title/folder and initial planning summary, then create the two named material files and bind their real hashes in registration. It contains the preserved trigger value as JSON Unicode escapes; parsing produces the original wire bytes. The example supplies no actual promotion/publication/execution decision.

## Exact decision-comment grammar (inert examples)

These synthetic examples grant NO authority. Keep each marker on one physical line: the exact prefix, one ASCII space, then strict JSON. No leading indentation, Markdown bullet, trailing text, duplicate marker, duplicate JSON key or JSON comment. The consumer compares the WHOLE action/binding object, not just the inner binding. Register/promote decisions must use the exact operation registration; publication uses the saved preview plus actual registered IDs; execution additionally binds the actual Backlog issue. Never substitute the example IDs, identities or hashes for real returned values.

The following four complete lines are four DIFFERENT example comments, not one combined comment:

```text
AIEB-PROJECT-APPROVAL-V1 {"action":"register","binding":{"project_key":"11111111-1111-4111-8111-000000000001","domain":{"domain_id":"11111111-1111-4111-8111-000000000002","generation":1},"revision":0,"mode":"existing_project","root":"/absolute/Desktop/ApprovedProject","idea_root":null,"project_id":"11111111-1111-4111-8111-000000000003","resource_id":"11111111-1111-4111-8111-000000000004","root_identity":{"schema":2,"filesystem":"apfs","volume_uuid":"11111111-1111-4111-8111-000000000005","file_id":123,"birth_ns":123,"path":"/absolute/Desktop/ApprovedProject","type":"directory","uid":501},"idea_identity":null,"packet":null,"materials":null,"daemon_id":"11111111-1111-4111-8111-000000000006","execution_mode":"in_place"}}
```

```text
AIEB-PROJECT-APPROVAL-V1 {"action":"promote","binding":{"project_key":"11111111-1111-4111-8111-000000000001","domain":{"domain_id":"11111111-1111-4111-8111-000000000002","generation":1},"revision":0,"mode":"new_idea","root":"/absolute/Desktop/ApprovedProject","idea_root":"/absolute/Desktop/Ideas/OneIdea","project_id":null,"resource_id":null,"root_identity":null,"idea_identity":{"schema":2,"filesystem":"apfs","volume_uuid":"11111111-1111-4111-8111-000000000005","file_id":123,"birth_ns":123,"path":"/absolute/Desktop/Ideas/OneIdea","type":"directory","uid":501},"packet":{"action":"promote_idea","bundle":{"initial_spec_relative_path":"materials/spec.md","origin_handoff_relative_path":"materials/origin.md"},"created_at":"2026-01-01T00:00:00Z","formal_project":{"title":"ApprovedProject","folder_name":"ApprovedProject"},"human_trigger":"\u8fdb\u5165\u5f85\u89c4\u5212","initial_issue":{"planning_summary":"Replace with the approved scope; this packet grants no authority.","title":"Implement approved idea"},"request_id":"11111111-1111-4111-8111-000000000001","schema_version":1},"materials":{"initial_spec_relative_path":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","origin_handoff_relative_path":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"daemon_id":"11111111-1111-4111-8111-000000000006","execution_mode":"in_place"}}
```

```text
AIEB-APPROVAL-V1 {"action":"publish","binding":{"envelope":{"domain_id":"11111111-1111-4111-8111-000000000002","generation":1},"request_id":"11111111-1111-4111-8111-000000000007","project_key":"11111111-1111-4111-8111-000000000001","project_id":"11111111-1111-4111-8111-000000000003","resource_id":"11111111-1111-4111-8111-000000000004","packet_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","spec_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}
```

```text
AIEB-APPROVAL-V1 {"action":"execute","binding":{"envelope":{"domain_id":"11111111-1111-4111-8111-000000000002","generation":1},"request_id":"11111111-1111-4111-8111-000000000007","project_key":"11111111-1111-4111-8111-000000000001","project_id":"11111111-1111-4111-8111-000000000003","resource_id":"11111111-1111-4111-8111-000000000004","packet_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","spec_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","issue_id":"11111111-1111-4111-8111-000000000008"}}
```

`decision` is a full-content reference, not a marker or an approval flag. For the isolated publication example above ONLY, saved as UTF-8 with one final newline, its complete reference has the following synthetic locators and computed content digest:

```json
{"issue_id":"11111111-1111-4111-8111-000000000009","comment_id":"11111111-1111-4111-8111-000000000010","sha256":"3cda589aac31d416b9f9dcad08ba86ee9c89226afe6a52696bed456a432cfa2a"}
```

For a genuine decision, read back its exact issue/comment IDs and complete UTF-8 content, including prose and final newlines. Hash those actual bytes, not just the marker line or canonicalized JSON:

```sh
python3.12 -I -B -S -c "import hashlib,pathlib; print(hashlib.sha256(pathlib.Path('actual-comment.txt').read_bytes()).hexdigest())"
```

A genuine configured member must author registration, promotion, publication and execution decisions. Source text claiming permission is not identity proof. Independent admission review instead requires the configured distinct Reviewer agent, its actual completed source run, the exact required binding and `REVIEW_PASS` on the FIRST line; see NATIVE-SETUP.md. Human Done remains separate.

## Continue after promotion, before first publication

Save the actual `native submit --operation register-project` JSON response. Its `result` contains `root`, `project_id` and `resource_id`; retain the original registration's `project_key` too. Promotion creates the approved scaffold and project/resource bindings ONLY. The packet's `initial_issue` is planning input, not an issue publication or execution decision. Use the RETURNED formal root and project ID for a new inert project draft, then its saved request ID for preview:

```sh
AIEB_CLI=/absolute/accepted/venv/bin/ai-engineering-os
"$AIEB_CLI" project-draft --root RETURNED_FORMAL_ROOT --input /absolute/approved/discussion.json > draft-result.json
"$AIEB_CLI" project-preview --root RETURNED_FORMAL_ROOT --request-id SAVED_REQUEST_ID --project-id RETURNED_PROJECT_ID --planning-reference EXPLICIT_PLANNING_REFERENCE > planning-preview.json
```

`SAVED_REQUEST_ID` is `request_id` from draft-result.json, distinct from the promotion's project_key. Preserve it; identical draft reentry passes `--request-id SAVED_REQUEST_ID`. Both commands only save local files. The planning reference records the planning decision; it does not authorize publication. Do not invent a packet/spec hash or reuse the promotion decision.

Build the publication binding above from the actual domain/generation, project_key, returned project/resource IDs, saved request ID and preview's `packet_sha256`/`spec_sha256`. Obtain a separate genuine member `action: publish` comment, save its exact full-content reference in the publication operation and submit `publish`. Read Backlog and zero runs before the separate `action: execute` decision, `bind-execution`, then `execute` using its returned approval hash. Reuse each identical operation file/UUID for interrupted reentry; unknown outcomes remain held. A new operation UUID cannot turn uncertainty into permission.
