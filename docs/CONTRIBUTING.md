# Contributing

Use Python 3.12.14 for the current native baseline. Runtime dependencies are standard library only. Run `python -B -m unittest discover -s tests -v` and build/verify the actual artifacts with tools/build_release.py and tools/verify_release.py. Tests use owned temporary directories and mock external providers. APFS cases are macOS-only and must not be represented as portable native validation.

Changes to source or executable package data require a new package map, artifact build and matching review binding. Preserve immutable request/effect and historical evidence. Add tests at affected actual entry points, including valid neighbors and interruption/reentry. Do not mock away ownership, config or admission for a claim about that boundary. No production fault injection belongs in the test suite.
