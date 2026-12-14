# Reproducible offline checks

Use a separately trusted CPython3.12 construction environment with the existing pinned build tools from pyproject.toml. No download, shared cache repair or service action is part of these commands.

```sh
python3.12 -B tools/build_release.py --output /absolute/owned/new-build
python3.12 -B tools/verify_release.py /absolute/owned/new-build --output /absolute/owned/new-validation
```

For the packaging regression, use the same pinned setuptools and wheel in the construction environment. Run the following commands from the audited source. Choose a second, absent output directory so the first build is retained.

```sh
python3.12 -B -m unittest discover -s tests -p test_release_docs.py
python3.12 -B -m unittest discover -s tests -p test_tar_release.py
python3.12 -B tools/build_release.py --output /absolute/owned/second-build
cmp /absolute/owned/new-build/release-manifest.json /absolute/owned/second-build/release-manifest.json
```

The build checks the active English, Chinese and platform quick starts against the package version, along with the installation guide's sdist filename, current release-note heading and nonempty opening status blockquotes of the maintenance guides. A guide may place its title immediately before that blockquote. Artifact verification repeats these checks in each source distribution and compares the wheel and sdist metadata with the release README and project metadata. Historical protocol sections and older release notes keep their original version numbers.

The manifests contain the SHA-256 digest of each of the four archives. For a source-mtime check, run the second build from a separate copy with the same bytes and modes and different modification times. The release recipe selects epoch 1790726400 and fixes the file-creation mask for generated metadata inside its private output directory. The setuptools sdist command writes fresh headers for files and directories and emits only extended records required to represent a member. The regression builds a small sdist through the configured PEP 517 backend under two different umasks. The verifier checks the physical TAR header bytes as well as the effective metadata exposed by the archive reader.

The verifier unpacks the wheel, sdist, source ZIP and source TAR into four fresh directories. It checks all four artifact digests against the release manifest, parses the Python sources, verifies the version and each package-map digest, and checks the source and license material offline. For the installed mock commands, follow the English or Chinese quick start in the root README. Runtime materialization and actual native installation require separate inputs, approval and verification. Earlier archive-based native descriptor and doctor results apply to their recorded releases. [Archive-free staging](integrated-staging.md) · [Native installation](INSTALL.md) · [Desktop operands](../desktop/README.md#desktop-install)

离线验证器在四个新目录中解包 wheel、sdist、源码 ZIP 和源码 TAR，逐项核对发行清单的四个制品摘要，解析 Python 源文件，验证版本和包清单内各项摘要，并检查源码与许可证材料。已安装的模拟命令见根目录中文快速开始。运行时暂存和原生安装另需输入、审核与验证。历史归档方式的原生检查只适用于当时记录的版本。

For a separately selected finite affected test batch, run the exact exported tools/run_tests.py using the native launcher's run-script with its reviewed --path and --sha256, then --tests and explicit --pattern. This validates installed imports and enforces the native pre-start boundary. Do not run historical fixtures that assume unguarded Python, mutation admission, or consumed stop/commit allowances. Tests with real service effects require distinct authority. Component tests and synthetic provider seams do not establish foreground UI, external effects or hostile-host security.

Register injected negatives, exact restoration, source/artifact/argv/roots/deadlines and cleanup before execution. Retain first errors and avoid replacement fixtures after uncertain effects. Account for native overhead inside the original clocks. Descriptor checks and source inspection do not prove race outcomes that were not observed. Record parent reaping, streams, observed groups and any unobserved descendant limitations separately.
