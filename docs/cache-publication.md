# Declared publication and failed jobs (1.1.24 candidate)

`OWNED_CACHE_NAMESPACE/2` retains its fixed precreated namespace and at most one
mutable file. It is not implicit module generation. `/3` explicitly selects
`declared_publication`; a `/2` admission cannot acquire this meaning.

The `/3` resolved-input contract carries the same complete cache declaration as
the registered compiler boundary. Only declared directories are created by the
materializer's compiler callback. Final PCM names start absent. Each family has
an exact module name/final path, selected source evidence, compiler job indices,
and closed temporary, lock and timestamp templates. Unknown names are denied.
The two compiler jobs receive their own finite path permissions; link receives
no cache write permission. Hardlink operations are restricted to the stable and unique lock names of at most one family per compiler phase; final PCM and timestamp names have no hardlink permission. This excludes simultaneous multi-family lock protocols until separately supported. No subtree write rule, compiler flag, ambient cache,
or second supervisor is added. Loader and same-user isolation assumptions remain.

| Guarantee | Mechanism and scope |
| --- | --- |
| 64 objects; 16 MiB aggregate | Six mandatory checkpoints; **not a peak quota** |
| Depth 4 | Declared directory grammar and descriptor-relative scans |
| 16 MiB per file | Existing command RLIMIT_FSIZE plus stable read validation |
| Descriptor limit | Existing command limit; not a total object count |
| Transient count/aggregate peak | **NOT_MEASURED** |
| Directory identity | Fixed root/directory identities across all phases |
| Final file content | No-follow stable read, single link, size/hash and generating-job context |
| Semantic validity | **STRUCTURAL_ONLY**; synthetic bytes are not native modules |
| Native authority | None from this contract or source/inert controls |

After each collected job, transient/lock files must be absent. Final files may
change only in their declared compiler phase. Fresh pre-job scans reject changes
between jobs, including during the read-only link phase. Each module's generating
context binds invocation, registration, logical argv, generated sources and SDK.
Whole successful staging still requires all three jobs, six checkpoints, current
owner receipt, output publication and collection inside the original ends.

The temporary sibling and lock templates are informed by the upstream LLVM
module-cache and lock-file sources. These moving sources do not attest the
installed Apple implementation. Unsupported name/operation patterns remain
denied; there is no automatic fallback. No third-party implementation is copied.

An authenticated nonzero job is `COMPILER_EXIT_NONZERO`; collection, expiration,
receipt validity and refusal remain separate facets. Invalid receipts cannot
provide trusted diagnostics. Bounded original stderr is saved with exact size,
digest and reference before the operation returns its failure. The existing
occurrence owner preserves primary failure before reporting/release failures.
Saved assessments preserve partial attempted/collected graphs and still refuse
PASS, acceptance or successor effects. Historical failed raw records stay immutable.

This candidate provides source/inert evidence only. Installation, generated
program execution, native compiler compatibility and production readiness remain
separately unaccepted. A later native proposal needs distinct coordinator
selection of this changed guarantee and exact independent safety admission.

The preceding 1.1.20 correction restored the independent `/2` checkpoint calculation: preparation acquisitions apply only to checkpoint zero; later scans use the fixed directory/file counts. The public manifest validates all six `/2` records without interpreting `/3` publication inventory fields. Both empty and fixed-file `/2` remain distinct from `/3`.

## Explicit Swift module publication in /4

The 1.1.24 candidate adds OWNED_CACHE_NAMESPACE/4 and the corresponding
RESOLVED_COMPILER_INPUTS/4. Versions /2 and /3 retain their earlier meanings.
/4 families name a kind (clang_pcm or swift_module) and an existing selected
source_role. The public input producer binds that role's verified canonical
input to the final file; the manifest and saved assessor check the same
registration and source relationships. Swift, Darwin, Foundation and CryptoKit
map to their explicit selected interface roles. Additional module names are
not implied by imports or accepted on failure.

Swift finals may be directly beneath the owned cache root or a declared
directory. Each exact name has the form Module-KEY.swiftmodule, with a literal
registered KEY; this grammar does not compute a valid installed cache key.
Swift publication currently permits direct creation/data/unlink of that exact
final only, during declared compiler jobs. Its temporary, lock and timestamp
settings must all be none. No temporary Swift grammar is inferred from PCM
behavior or moving upstream sources. Unknown backend temporary operations stay
denied. This limitation may prevent a real compiler from publishing and remains
a compatibility question for separately selected work. PCM families retain
the existing closed temporary/lock/timestamp mechanism, with at most one
lock-enabled family per compiler phase.

All finals start absent; no empty module is seeded. A successful collected job
must leave nonempty regular single-link finals, stable bounded content reads,
fixed directory identities and generating job/source/SDK/argv context. Final
replacement is permitted only in that family's compiler phase; no link-phase
cache writes, outside rename destination, incoming aliases or generic subtree
capability is added. Both kinds use the existing six checkpoints, 64 objects,
depth four, 16 MiB aggregate checkpoint limit and kernel per-file limit.
Transient object/aggregate peak remains NOT_MEASURED. Structural hashes do not
prove native module semantics. No native execution authority is created.

The saved denied Swift-2GSPFO919OC4D.swiftmodule name is one observation, not a
transitive dependency graph. Selected interfaces also import other Swift and
Clang modules. Their installed cache names, any additional temporary protocol,
SDK/ABI compatibility and timing remain unresolved. This candidate does not
invoke a compiler, acquire a historical runtime or install anything.
