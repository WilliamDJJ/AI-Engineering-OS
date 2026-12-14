[English](README.md) | [简体中文](README.zh-CN.md)

# AI Engineering OS

面向需要保留项目草稿、明确区分发布与执行授权、并由独立审查者核验交接结果的本地工程工作流。请求历史和明确授权先于外部操作。

**版本：** 1.1.61 · **许可证：** 原创代码采用 MIT · **运行环境：** Python 3.12

独立 mock 命令仅处理自有的合成工作区，不读取真实账号、不调用真实 provider，也不执行原生操作。原生安装、App/GUI、服务恢复和登录/重启分别需要独立审核。修改后的版本必须重新验证 Linux 已安装入口；源码可移植性不等于 Linux 原生验收。

[桌面 wheel 选择与 App 输入](desktop/README.md#desktop-install)

## 离线 mock 快速开始

安装 wheel 需要一个**全新、干净且已具备 pip 的 Python 3.12 虚拟环境**。先按可信发布清单核对本地 wheel 的 SHA-256，再使用该环境的 `python`。

```sh
python -I -m pip --isolated --require-virtualenv install --no-index --no-deps --no-build-isolation --no-compile --disable-pip-version-check --no-cache-dir ./ai_engineering_os-1.1.61-py3-none-any.whl
ai-engineering-os-mock --help
ai-engineering-os-mock doctor
ai-engineering-os-mock init --mode mock --root "$PWD/mock-workspace"
ai-engineering-os-mock demo --workspace "$PWD/mock-workspace"
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace"
```

命令入口必须来自同一个虚拟环境。`init` 只接受尚不存在的目标，不会重置已有工作区。`demo` 各记录一次合成的 create、assign 和 execute 效果，再返回经过验证的交接；这不是人工验收。`readback` 读取保存的请求和 mock 效果计数。mock doctor 核查已安装的可移植包，不代表原生安装或桌面 App doctor。

核验 1.1.61 的本地构建，请使用下方源码测试与打包章节的命令。验证 sdist 时，先核对其摘要，在第二个干净环境中准备 `pyproject.toml` 固定的本地构建工具，再将同一安装命令的文件参数换为 `./ai_engineering_os-1.1.61.tar.gz`。使用 `--no-build-isolation` 时，pip 调用该环境中的 PEP 517 后端。历史 macOS 离线安装验证使用的是 1.1.56 的 wheel 和 sdist，均未使用 `ensurepip`。

[安装与前提](docs/INSTALL.md) · [工作流命令](docs/WORKFLOWS.md) · [版本记录](docs/RELEASE-NOTES.md) · [平台限制](docs/PLATFORMS.md)

## 能力与边界

- 区分讨论、本地草稿、Backlog 发布、执行批准和人工完成。
- 保留请求身份、精确内容绑定、不可变回执和未知结果暂停状态。
- 保持单一 domain 写入者，在原有边界重新验证路径、包内容与效果授权。
- 返回当前 runner tick 实际验证的交接；缺失、暂停或不匹配时拒绝。
- 使用明确的 mock 决策，不调用真实 provider；mock 入口不能派发原生或服务操作。
- 私有渲染源码绑定留在审核过的输入中，不进入公共默认值。

普通 mock 工作时限仍为 3 秒，登记的外层与共享时限不变。包验证独立枚举纳入范围的文件，并每次完整读取、计算摘要；仅剪除原有 `tests`、`__pycache__`、`vendor` 排除目录，且不把 `package-files.json` 纳入自身摘要表。不存在跨调用授权缓存。SQLite 损坏会被拒绝，不自动重置或修复。

请在新的模拟工作区中试用[离线模拟工作流](docs/WORKFLOWS.md#portable-mock-workflow)。指南说明如何从源码导出包或已安装的包中找到讨论示例 JSON，并分别确认发布和执行。参见[对话工作流](docs/conversation.md)、[状态说明](docs/WORKFLOW-STATE.md)和[恢复](docs/RECOVERY.md)。

模拟项目更换软件包版本后，可在原环境重新安装原版 wheel，恢复对原工作区的访问。已有项目仍绑定原工作区和创建时的源码。由 App 管理的项目需在原域内按已审核的升级流程保留数据。[升级与回退](docs/UPGRADES.md)

## 维护者与原生路线

没有经过审核的原生入口时，`ai-engineering-os` 和 `aios` 应以 `REVIEWED_INSTALLATION_REQUIRED` 拒绝。不得使用 source_loader 或直接 bootstrap 绕过保护。

条件式原生命令及精确授权、来源、策略、回执和时限要求见[staging admission](docs/STAGING-ADMISSION.md)、[集成 staging](docs/integrated-staging.md)和[运行时信任](docs/RUNTIME-TRUST.md)。这些模板不是可直接运行的默认配置，也不授予执行权限。实际集成操作前，仍须解决运行时来源、链接输入与隐式签名、私有源码渲染和完整真实运行时布局等问题。

[依赖发现](docs/dependency-discovery.md)和[单对象观察](docs/object-observation.md)区分保存的数据、合成源码测试与真实原生结果。缓存数量和总量限制是完成时的检查点，瞬时峰值未测量。单个对象通过不等于双对象、链接、物化、安装、ABI、App 或 GUI 通过。

## 源码测试与打包

在已审核的源码导出中，提前准备好本地构建依赖：

```sh
python3.12 -B tools/build_release.py --output /absolute/owned/new-build
python3.12 -B tools/verify_release.py /absolute/owned/new-build --output /absolute/owned/new-validation
```

构建生成 wheel、sdist、源码 ZIP/TAR 和发布清单。源码发行包包含可运行的合成 Python/JavaScript 测试及辅助文件；wheel 仅包含运行包、数据和命令入口，不携带源码测试工具或 Node 运行时。

两份 TAR 的用户和组 ID 均为零，用户和组名均为空，时间戳固定。验证器会在解包前检查原始 TAR 头。测试指南包含四件制品的重建比对方法。

使用已安装环境的 Python 运行聚焦的重新验证测试：

```sh
python -I /absolute/audited/source/tests/test_fresh_validation.py
```

[测试说明](docs/TESTING.md)列出登记的普通入口测试及固定 Python/Node 前提。成功需要真实进程回收和完整绑定回执，不能只依据退出码 0。整个宿主尾部及后续输出接收边界仍有已说明的未知项。隐私筛查仅覆盖选定字面值和模式，不是全面保密保证。

## 仍待验证

mock 快速开始在实际运行命令的主机上验证便携控制台。1.1.59 的 wheel 和 sdist 通过了 Ubuntu arm64 离线 mock 验证。该版本的四个 macOS 全新状态用例中，三个在 35 秒内完成，活动后继任务用例达到时限。1.1.61 需要针对本版本制品单独进行平台验证。原生 App 安装、GUI 操作、服务与登录恢复、到原对话的认证交付均需分别核验。Windows、自动导入旧状态及普通 Chat 附件传递仍在已验证范围之外。远程结果未知时保持暂停。[按日期查看版本验证表](docs/PLATFORMS.md#dated-release-verification)

原创代码采用 [MIT](LICENSE)；[NOTICE](NOTICE)保留第三方署名及私有证据、凭据和用户内容的排除说明。另见[架构](docs/ARCHITECTURE.md)和[桌面指南](desktop/README.md)。

[运行时表示](docs/runtime-representation.md)说明紧凑源码契约、合成规模证据和不变的字节限制；原生消费者执行仍未验证。
