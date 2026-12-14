# Security boundaries

This is a cooperative single-user system. It does not defend against a malicious administrator replacing code, credentials or filesystem metadata with privilege. Native APFS support is deliberately narrow; clone/admin limits and base-runtime dependencies remain visible. Unknown outcomes hold; exactly-once remote execution or billing is not promised.

Keep deployment and state private. Public export must exclude credentials, actual authority IDs, account profiles, databases, service locks, receipts, comments, screenshots and historical archives. A text scan is supporting evidence, not proof that every secret is detectable. Inspect the explicit file allowlist and archive paths as well.

Mock mode performs no profile/account discovery. Real provider and service entry require actual independent acceptance and the genuine coordinator's context. Never remove task context, grant permissions or switch accounts to bypass a rejection. Do not include raw provider diagnostics in reports. Report a discovered problem privately to the project owner; this local release does not advertise a public support or disclosure endpoint.
