# Fresh native setup

Fresh setup is for a deliberately new empty domain. It is separate from upgrading an existing domain. Never use this route to replace a failed installation, import old state, or bypass an unresolved effect. The release's existing deployment must use its preserving successor package; these examples create no extra production domain there.

Use one genuine coordinator outside agent task context, an existing authenticated Multica CLI/profile, and distinct independent Builder and Reviewer identities. A task may read evidence with its supplied credentials; it must never load a member profile, remove task variables/markers or copy credentials. No command here creates a remote project, agent, squad or resource. Discover and verify existing exact IDs first using the commands in INSTALL.md.

Generate complete synthetic templates from the audited source export:

```sh
python3.12 tools/native_templates.py --output /absolute/owned/absent/setup-inputs
```

The files are intentionally inert. Replace **every** synthetic binding and placeholder before real review. `deployment.json` contains all required path, UUID, account endpoint and profile fields. `fresh-input.json` references its exact file hash and the exact CLI/interpreter hashes. Keep `fixture_policy` empty and `authorities` limited to `original`; fresh setup has no historical fixture or enrollment exception. Select your own canonical Desktop and incubator directories. Existing projects must be immediate independent Desktop children; ideas must be immediate incubator children. State, setup configuration and service working context must be separate from those projects. No symlinks/aliases/hardlinks. The service working directory must have no managed task marker in its ancestors. The real current-user LaunchAgents directory is selected explicitly on macOS. Linux uses `--platform linux` for templates and an explicitly configured systemd user-unit directory; see PLATFORMS.md. Logs default to the separate private service directory.

Preserve the exact human source text as `evidence/authorization.txt`. Its adjacent `authority.json` must identify the source as `explicit_user_attachment`, bind the actual bytes and describe truthful provenance. Do not label the synthetic template as an actual decision. Update the source digest in deployment, then the deployment digest in fresh-input. Use the recorded installed interpreter, not a moving system executable. The supplied profile is a reference to an already authenticated profile, never exported credentials.

Record the actual final copied installation, then request the human's explicit fresh-domain decision:

```sh
AIEB_CLI=/absolute/versioned/venv/bin/ai-engineering-os
"$AIEB_CLI" installation-record --wheel-sha256 ACTUAL_WHEEL_SHA256 --release-manifest /absolute/audited/release-manifest.json > /absolute/setup-inputs/installation.json
"$AIEB_CLI" fresh contract --input /absolute/setup-inputs/fresh-input.json
```

`fresh contract` returns the exact JSON for one `AIEB-SETUP-AUTHORITY-V1` line in a genuine member-authored comment on the configured coordination issue. It binds input hash, domain ID, explicit service-install choice, no publication, no execution and no old-state import. Set `authority_decision` to that actual comment's issue ID, comment ID and SHA-256 of full UTF-8 content. The contract excludes only this reference, so adding it does not change the approved input hash. A string claiming approval is insufficient: admission checks the actual author and bytes through the configured CLI.

```sh
"$AIEB_CLI" fresh prepare --input /absolute/setup-inputs/fresh-input.json --installation /absolute/setup-inputs/installation.json --config /absolute/setup-inputs/configs/config-v0.json
```

Preparation checks installed source/configuration and refuses existing state. It creates an immutable proposal with `review: null`, no domain, service or remote effects. Its output contains the exact required `AIEB-FRESH-ADMISSION-V1` JSON binding. A distinct actual Reviewer inspects the final installation, inputs and affected tests, returns a comment starting `REVIEW_PASS` with that marker, and completes its native run. The coordinator saves only the genuine exact reference as review-reference.json and runs `fresh bind-review --config ABSOLUTE_CONFIG --review-reference ABSOLUTE_REFERENCE`. This verifies the actual author/completed run and changes only config.review. Admission re-fetches full comment identity/content and verifies its completed Reviewer run; synthetic test evidence cannot be used by the native reader.

```sh
"$AIEB_CLI" fresh validate --config /absolute/setup-inputs/configs/config-v0.json
"$AIEB_CLI" fresh admit --config /absolute/setup-inputs/configs/config-v0.json
```

Validation performs read-only admission. Admit requires genuine coordinator context and the absent exact target. It creates only owned local domain/lock/SQLite state, retains a creation intent and completion proof, and starts no provider or service. Complete identical reentry verifies the original opened-object identities and integrity without creating again. An intent without a completed receipt is an explicit unresolved creation hold: preserve all bytes and investigate; do not delete, reset, invent completion or rerun init. Existing foreign state is rejected. Root/lock/database replacement is rejected even with identical file contents.

Service installation is a separate deliberate `service install` command and requires `service_install: true` in the actual reviewed source decision. Start requires another explicit coordinator command. Registration/promotion, Backlog publication and execution still require their own distinct matching human decisions. See WORKFLOWS.md and RECOVERY.md. No default service launch, automatic business acceptance, or automatic Done exists.

A future installed successor uses the same preserving evolution machinery. Retain the initial config/creation receipts and derive the new revision from the actual store, never from a filename. Review the new installation/core/plan before apply. Fresh genesis already stores current persistent platform identities; it does not use an old-state enrollment exception.

## Exact fresh authority and independent review comments

INERT strict-JSON syntax examples only: synthetic IDs/digests confer no permission. Each marker occupies ONE physical line beginning with its exact prefix and a space. Unlike business approvals, fresh setup uses the returned contract directly, with no extra `binding` wrapper. Copy the entire JSON returned by `fresh contract` exactly into the genuine member comment:

```text
AIEB-SETUP-AUTHORITY-V1 {"action":"ADMIT_NEW_EMPTY_NATIVE_DOMAIN","input_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","domain_id":"11111111-1111-4111-8111-000000000002","service_install":false,"business_publication":false,"business_execution":false,"old_state_import":false}
```

Save the actual issue/comment/full-content UTF-8 SHA-256 reference as `authority_decision`, using the complete content hashing procedure in WORKFLOWS.md. The member decision and original attached source have different provenance; both are checked. Do not hash only the marker payload.

For independent review, copy `required_marker` and the entire `required_binding` returned by `fresh prepare`, WITHOUT a business action/binding wrapper. The configured distinct Reviewer must independently inspect the exact proposal/installation, author a comment whose FIRST line is exactly `REVIEW_PASS`, and complete its actual native run. The following is only a shape example, not a usable review:

```text
REVIEW_PASS
AIEB-FRESH-ADMISSION-V1 {"result":"FRESH_ADMISSION_PASS","config_core_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","domain_id":"11111111-1111-4111-8111-000000000002","generation":1,"source_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","installation_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","deployment_sha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","authority_sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","required_native_checks":["exact-entry","single-writer","existing-project-access","normal-stop-restart","human-login-reboot","continuous-health-1800s"]}
```

Save that actual returned issue ID, comment ID and full-content hash in review-reference.json. `fresh bind-review` and admission re-fetch the exact author/content and completed Reviewer source run; pending, foreign or missing runs reject. Preserve every returned required-native-check item; a scoped review marker does not claim those native checks already passed. One exact marker only; omitted wrappers for business decisions, added wrappers for fresh bindings, malformed JSON, duplicate markers, changed action/content, wrong author and a displaced first-line review verdict all reject. Synthetic examples/tests never substitute for genuine member or Reviewer evidence.

Version1.1.24 requires the reviewed native staging route in [INSTALL](INSTALL.md). The schema2 installation record binds the native launcher/descriptor as well as the copied interpreter. Service ProgramArguments begin with the native guard; post-exec PID identity binds the exact Python/bootstrap/runner arguments. An old interpreter-only installation is historical read input, never an executing fallback.
