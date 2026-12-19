<p align="center"><img src="docs/assets/aios-integration-hero.svg" width="100%" alt="AI Engineering OS · Multica × Codex Local · 从讨论到实际交付"></p>
<p align="center"><strong>从原会话提出需求，交给小队实现和独立审查，再把证据带回原会话。</strong></p>

<p align="center">
  <a href="docs/INTEGRATION-TRACE.zh-CN.md"><img src="docs/assets/view-case.svg" width="168" alt="查看真实案例"></a>
  <a href="docs/NATIVE-INTEGRATION.md"><img src="docs/assets/setup-integration.svg" width="192" alt="设置 Multica 与 Codex"></a>
  <a href="#离线-mock-快速开始"><img src="docs/assets/try-offline.svg" width="168" alt="试用离线演示"></a>
  <a href="README.md"><img src="docs/assets/english.svg" width="106" alt="English"></a>
</p>

<p align="center">
<a href="docs/INTEGRATION-TRACE.zh-CN.md">真实案例</a> · <a href="docs/NATIVE-INTEGRATION.md">原生接入</a> · <a href="docs/MULTICA-SQUAD-SETUP.md">小队配置</a> · <a href="#离线-mock-快速开始">离线演示</a> · <a href="docs/RESEARCH.zh-CN.md">研究与证据</a> · <a href="#下载与校验">下载</a> · <a href="#验证范围">验证范围</a> · <a href="README.md">English</a>
</p>

**AI Engineering OS** 研究如何让 AI 自动推进多阶段工程工作，同时让人能核对批准了什么、实际执行了什么、独立审查验证了什么。**Codex Local** 保留项目原会话，**Multica** 负责小队分工与执行，**AIOS** 把项目规格、每次授权和执行证据关联起来。

**版本：** 1.1.61 · 源码包含原生集成入口。[公开预览包](#离线-mock-快速开始)提供离线模拟体验。

## 真实案例：一个在 Mac 上完成开发的 UTF-8 文本计数器

需求是制作一个本地命令行工具，统计行数、按空白分隔的单词数和 Unicode 码点数，输出稳定的 JSON，且不得修改输入文件。小队交付了程序、说明和测试，原 Codex Local 会话随后核对了交付记录。

<p align="center"><img src="docs/assets/aios-integration-flow.svg" alt="原生流程示意。Codex Local 保存讨论，AIOS 区分发布与执行批准，Multica 小队负责实现和复核，结果由原会话读回。" width="100%"></p>

| 阶段 | 历史记录显示的结果 |
| --- | --- |
| 需求与授权 | 保存需求并预览任务。项目进入 **Backlog 时运行数为零**，之后再单独批准执行。 |
| 实现与测试 | Multica 的 **Builder** 交付 Python 命令行工具、README 和测试。记录中的 11 个测试方法全部通过。 |
| 独立审查 | 由另一位 **Reviewer** 复核同一份冻结成果，未发现阻塞问题。 |
| 回到原会话 | 原 Codex Local 会话的 **26/26 项本地读回检查通过**。交接停在 **In Review**，尚未由人验收并标记为 **Done**。 |

[查看案例与证据范围](docs/INTEGRATION-TRACE.zh-CN.md) · [查看中断与恢复实验](docs/RESEARCH.zh-CN.md)

这 26 项只覆盖该案例的本地读回和使用情况检查。当时读回的是协调者保存的服务端记录。本次没有重新查询远端、用 1.1.61 重跑该项目或验证 Work Cloud 回传。

## 接入 Multica 与 Codex Local

先读[原生接入指南](docs/NATIVE-INTEGRATION.md)。这条路线需要你有权使用的 macOS 环境和 Multica 资源。Codex Local 本地接入无需开启 Work Cloud Relay。

1. **确认工作区。** 按[身份与运行环境核对指南](docs/INSTALL.md#existing-authentication-and-runtime-discovery)检查已登录的 CLI 配置、工作区、运行时、守护进程和项目资源。
2. **配置小队。** 按[角色分工与交接规则](docs/MULTICA-SQUAD-SETUP.md)分配 Lead、Architect、Builder 和 Reviewer。实现与独立审查必须由不同角色承担。
3. **准备新环境。** [原生配置模板](docs/NATIVE-SETUP.md)使用占位信息。真实安装需要核实身份、明确授权和独立审查。已有安装请走[升级流程](docs/UPGRADES.md)。
4. **从原会话推进工作。** 参照[会话接入与读回](docs/conversation.md)和[已有项目工作流](docs/WORKFLOWS.md#existing-native-project)。先核实 Backlog 状态，再单独批准执行。若响应丢失，先核对原操作结果，再决定是否重试。

<details>
<summary>逐环查看实现与测试入口</summary>

| 环节 | 源码与检查 |
| --- | --- |
| 保存讨论 | [保存共识](.agents/skills/aios-summary/SKILL.md) · [提交计划](.agents/skills/aios-submit/SKILL.md) · [会话协调](bridge/mac_local/conversation.py) |
| 注册与预览 | [初始化](bridge/mac_local/initializer.py) · [规格生成](bridge/mac_local/local.py) · [项目配置](bridge/mac_local/desktop_workflow.py) |
| 发布与执行 | [Multica 通信](bridge/mac_local/provider.py) · [工作流](bridge/mac_local/workflow.py) · [原生操作](bridge/mac_local/native.py) |
| 独立审查 | [审查记录](bridge/mac_local/native_comments.py) · [证据清单](tests/test_review_inventory.py) · [状态转换](tests/test_review_transition.py) |
| 读回与交接 | [会话恢复](tests/test_conversation_repair.py) · [交接检查](tests/test_native_handoff.py) |
| 准备部署 | [原生模板](tools/native_templates.py) · [会话模板](tools/conversation_templates.py) · [恢复指南](docs/RECOVERY.md) |
| 单独的 Work Cloud 路线 | [客户端](bridge/mac_local/work_client.py) · [配对接口](bridge/mac_local/data/entry/pairing_mcp.js) · [通信实现](bridge/mac_local/relay_transport.py) · [适用范围](docs/WORK-CLIENT.md) |

</details>

## 离线 mock 快速开始

<p align="center">
  <a href="https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1"><img src="docs/assets/version.svg" width="149" alt="1.1.61 Preview 1"></a>
  <a href="#离线-mock-快速开始"><img src="docs/assets/python.svg" width="110" alt="Python 3.12"></a>
  <a href="LICENSE"><img src="docs/assets/license.svg" width="105" alt="MIT license"></a>
  <a href="#验证范围"><img src="docs/assets/offline.svg" width="128" alt="Offline Mock"></a>
</p>

这是合成的阅读清单示例。它不连接 Multica，不需要模型密钥或平台账号，也不会重跑上面的文本计数器项目。

使用 Linux 或 WSL 中的 Ubuntu，准备好 **Python 3.12**、`venv` 和 `pip`。把 [预览版 wheel](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai_engineering_os-1.1.61-py3-none-any.whl) 放进 Linux 文件系统上的一个新目录，在该目录打开终端。后续步骤均可离线完成。

**1. 校验下载文件。** 只有显示 `OK` 才继续。

```bash
echo 'efbfde26fc3645d94b6ff453f557f5328ec5c1cc3b047b1119fd3f39f79aba5b  ai_engineering_os-1.1.61-py3-none-any.whl' | sha256sum -c -
```

**2. 创建独立环境。** 后续命令都在同一个终端执行。

```bash
python3.12 -m venv .venv
. .venv/bin/activate
```

**3. 运行内置的离线阅读清单示例。** 演示会准备示例规格，分别模拟发布和执行批准，再检查模拟审查结果。`init` 需要一个尚不存在的工作区目录。

```sh
python -I -m pip --isolated --require-virtualenv install --no-index --no-deps --no-build-isolation --no-compile --disable-pip-version-check --no-cache-dir ./ai_engineering_os-1.1.61-py3-none-any.whl
ai-engineering-os-mock --help
ai-engineering-os-mock doctor
ai-engineering-os-mock init --mode mock --root "$PWD/mock-workspace"
ai-engineering-os-mock demo --workspace "$PWD/mock-workspace"
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace"
```

**怎样看结果？** 这次模拟执行了一次，生产操作数为零，人工验收仍未完成。下图来自实际离线运行，只显示选定字段，省略了路径和身份信息。

![离线阅读清单实录。模拟创建、指派和执行各一次，生产操作为零，人工验收为否。](docs/assets/aios-demo.png)

<details>
<summary>从自己的工作区打印图中的字段</summary>

```bash
ai-engineering-os-mock readback --workspace "$PWD/mock-workspace" |
  python -c 'import json, sys
r = json.load(sys.stdin)
s = r["result"]
print(s["request"]["data"]["title"])
print("Mock actions", s["mock_effects"])
print("Production actions", r["production_effects"])
print("Human acceptance", s["request"]["handoff"]["human_done"])'
```

</details>

想观察任务在哪一步等待授权，可以跟着[分步演示](docs/WORKFLOWS.md#portable-mock-workflow)分别批准发布和执行。若要从 `ai_engineering_os-1.1.61.tar.gz` 构建，请在另一套独立环境中准备[指定版本的构建工具](pyproject.toml)。

## 下载与校验

| 原始附件 | 用途 |
| --- | --- |
| [Python wheel](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai_engineering_os-1.1.61-py3-none-any.whl) | 运行演示。首次体验只需要这一个文件。 |
| [源码 ZIP](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai-engineering-os-1.1.61-source.zip) · [源码 TAR](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai-engineering-os-1.1.61-source.tar.gz) | 阅读冻结版本的实现、测试和示例。 |
| [Python 源码发行包](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/download/v1.1.61-preview.1/ai_engineering_os-1.1.61.tar.gz) | 在本地构建 Python 包。 |

运行 `sha256sum 文件名`，对照[四件原始附件的 SHA-256 和字节数](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1)。两个预发布均保留冻结源码。集成指南和案例收录在 `main` 分支，原下载包不含这些新增文档。

## 验证范围

- **已核查**　1.1.61 wheel 的离线演示已在 WSL Ubuntu 和 Python 3.12 环境运行。[证据说明](docs/RESEARCH.zh-CN.md)分别列出这次演示、中断对照和交接测试的条件及局限。
- **原生 Windows 暂不支持**　原生 Windows Python 能安装 wheel，但启动时无法导入 `fcntl`。请使用 Linux 环境。
- **仍待验证**　真实 Work Relay、生产执行、macOS 签名或公证安装、原生服务恢复及完整回滚均未完成验收。请使用独立的测试环境。

[架构](docs/ARCHITECTURE.md) · [工作流状态](docs/WORKFLOW-STATE.zh-CN.md) · [测试](docs/TESTING.md) · [平台限制](docs/PLATFORMS.md) · [恢复](docs/RECOVERY.md)

## 参与研究

欢迎提供可复查的实验记录。请说明版本、环境、预期结果、正常对照、中断位置，以及重新打开工作区后观察到的差异。使用合成数据，移除身份信息和私有路径。详见[贡献指南](docs/CONTRIBUTING.md)。

## 许可证

原创代码采用 [MIT 许可证](LICENSE)。第三方声明见 [NOTICE](NOTICE)。
