# Explicit staged native route

The current [archive-free staging route](integrated-staging.md) consumes independently reviewed existing runtime contents and provenance, the selected wheel and exact link-effect evidence. Its result is a bounded observation. Native installation and a fresh foreground App require their own decisions and evidence. 当前无归档路径与真实安装及前台验收各自独立。

## Historical archive-based staged contracts

The public `tools/stage_native.py` entry supports two distinct contracts. The
default single-command route retains source work 3 / outer 5 seconds and its
existing admission schema. The staged route uses `NATIVE_STAGE_ADMISSION/2` and
exactly three sequential jobs: `native_object`, `main_object`, and `link`.
There is one operation child and at most one command child alive at a time;
the cumulative maximum is four children. No job may fork descendants.

Use `--compiler-route staged`. The default `--execution-profile source` still
caps work/collection at 3/5 seconds. A separately admitted native execution
uses `--execution-profile native15`, capped at 15/35 seconds. Both profiles
intersect the original absolute submission/work/batch ends and ambient parent
end, preserving a one-second collection reserve. Changing a profile or supplying
later timestamps cannot extend an earlier inherited end. Source qualification
does not select native execution or establish native timing fit.

The recipe prepares its descriptor and two Swift sources from pinned archive,
wheel and recipe bytes. The staged callback issues direct frontend primary-file
object commands, then a direct linker command. It never executes the logical
`xcrun swiftc` request on this route. The prescribed frontend arguments and
closed linker argument grammar are in `stage_jobs.py`; complete installed job
semantics must be bound by separate graph evidence before admission.

An admission contains exact frontend/linker/SDKSettings/target-info pins, all
three job argv/image/input/output records, the profile and a pinned complete
graph-evidence record with no unresolved obligations. Unknown target information,
linker options or file effects must remain absent rather than synthetic. The
linker tail is restricted to library, framework and observed runtime-path
arguments; argument syntax alone is not evidence of a correct link recipe.

The existing owner binds each ordinal, plan identity, argv and image set. It
waits/reaps, observes both output EOFs and group absence, closes both command
streams once, and returns the current job receipt before admitting another job.
The operation rechecks generated inputs and object digests, required output,
saved stdout/stderr and the collected receipt before the next request. A failed
job, missing result, unknown release or publication failure holds continuation.
An existing attempt or non-absent output blocks replay across a fresh process.

New generated-source snapshots are capped at 1 MiB per Swift input, compile intent
at 64 KiB, and each object/launcher snapshot at 16 MiB. Stream 262144, transport
131072 and channel 800000 caps remain unchanged. These output checks do not
constitute a filesystem quota: concrete compiler cache/file effects still need
their separately reviewed finite graph and scope. An unexpected fork or image
is refusal/UNKNOWN, not permission to broaden supervision.

Staged materialization manifests use schema 2. `requested_compiler_argv` records
the logical recipe request, `compiled_argv` is null, and `compiled_jobs` carries
the actual staged argv, input/output digests and collection records. Legacy
single-command schema 1 return compatibility remains. The complete manifest
stays on disk; public output remains a bounded exact-size/digest reference.

Historical archive operands are recorded for compatibility. The current selection uses the archive-free route above.

Native compilation, materialization and installed execution require their actual
selection and results. A target-info observation, source fixture or private
callback cannot establish an installed launcher, descriptor, APFS identity,
focused regression, GUI, lifecycle or human acceptance. Application cleanup
beyond concrete assertions and later host sink/self-release remain unproved.
