> This engineering candidate supports local planning and reviewed maintenance. Native deployment, full recovery and foreground GUI acceptance remain open. Native actions require a verified runtime, independent source review and authorization for the specific maintenance operation.

# Preserving upgrades

A package reinstall changes the interpreter environment's installed files. A standalone mock project retains its original workspace, source and filesystem identity. Keep its original environment and location for continued use. Copying the workspace or installing a different wheel does not transfer its approvals or enroll it under the new release. Use a fresh, absent mock workspace to try a different version.

An App-managed project with an admitted native domain follows the preserving evolution below on the original domain. Keep both reviewed environments available through the transition. The App's maintenance status and cancellation controls require the exact predecessor configuration. [Local maintenance and recovery decisions](LOCAL-MAINTENANCE.md)

Installation and admission are separate. Freeze source/artifacts first, stage the final private installation, then obtain an actual independent review bound to its exact source, manifest, wheel, deployment, config core, before-state and plan. Schema 4 uses AIEB-INSTALL-EVOLUTION-V1; historical schema 2/3 records retain their original bytes and markers and are read through an explicit compatibility deployment. They cannot initialize a new operational owner.

A successor derives its revision from the actual chain tip, uses its own immutable config path and retains original domain/generation, genesis, IDs, rows, blobs and request decisions. The installed-runtime transition changes only interpreter/direct-entry/installation bindings while retaining label, user, cwd, logs, CLI and authentication selector. It does not reuse the historical log-placement exception.

The existing one-time current APFS enrollment remains a separately authorized truth about current objects, never a fabricated past UUID. A supported SQLite backup, immutable receipt, intent, enrollment, FULL transaction, owner/plist projection and completion result are distinct stages. Repeat only the identical accepted operation to finish an interrupted stage. A postcommit projection failure closes business/start admission until that projection completes; it never rolls back committed history or adopts current state automatically.

The coordinator uses the installed `ai-engineering-os evolution prepare`, actual review binding, then `evolution apply` and `evolution inspect` from the exact installed environment. The reviewed deployment plan must supply the exact immutable paths and review bindings. Source changes after acceptance invalidate that acceptance. Backups are preserved evidence, not an automatic reset path.


GUI recovery never restores prior database bytes after a committed successor. The exact reviewed SQLite revision controls forward recovery, even when owner/plist/result publication failed. A separately consented precommit predecessor start cannot be used after commit. See LOCAL-MAINTENANCE.md for the finite helper and withdrawal boundary.


## Invalid predecessor runtime: installed successor route

Use a new schema4 successor installation with an explicit INSTALLED_RUNTIME
transition. Preserve the old config, environment, source/history, original
genesis/root/domain, enrollment and contiguous revision. Never run the invalid
old entry, overwrite its hashes, or create a replacement domain.

The following are command shapes for a separately approved synthetic or genuine
maintenance plan; placeholders do not authorize execution:

    ai-engineering-os evolution diagnose-predecessor --config /absolute/owned/config-v6.json --review-relative reviews/containment.json
    ai-engineering-os evolution contain-predecessor --config /absolute/owned/config-v6.json --review-relative reviews/containment.json
    ai-engineering-os evolution prepare --config /absolute/owned/config-v6.json --output-relative successor/evolution-plan.json
    ai-engineering-os evolution apply --config /absolute/owned/config-v6.json --review-relative reviews/final-plan.json
    ai-engineering-os evolution inspect --config /absolute/owned/config-v6.json

The deployment's operation root resolves relative operands; the plan destination
must exactly match the successor config. Source/input review authenticates the
exact old owner/plist/lock objects and successor core. Final-plan review is a
separate exact binding after stopped-owner preparation. Synthetic evidence
never authorizes a real domain. Ordinary prepare/publication and commit recheck
maintenance while holding its fault-control lock; cancellation and retained
preparation cannot become renewed forward authority.

The real public evolution entry owns one cumulative parent35-second deadline
before config/deployment/runtime acquisition. Containment adds local15, capped by
any shorter inherited scope. External waits receive remaining time; a late
return rejects before dependent publication/effects. Cooperative checks cannot
hard-interrupt an arbitrary hung external implementation. No timeout grants
another operation or resets an original deadline.

See [containment and reconciliation](RECOVERY.md#installed-successor-containment)
and [runtime materialization and notices](RUNTIME-TRUST.md).

The1.1.5 pre-start transition changes the service launch entry to the reviewed native guard and preserves the separate post-exec Python identity tuple. Use a new installation record, source review, descriptor and matching App binding; never rewrite an old installation/config. The prospective compensation helper must bind its native launcher and descriptor references, retain exact installed bootstrap/interpreter/source tuple and original inherited recovery budget. Its actual definition/authentication/startup and preserving effect path need separately authorized affected validation before adoption.
