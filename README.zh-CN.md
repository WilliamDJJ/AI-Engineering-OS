<p align="center"><img src="docs/assets/aios-hero.zh-CN.svg" width="100%" alt="AI Engineering OS · 多阶段 AI 工程自动化与可复核决策"></p>

<p align="center">
  <a href="#离线-mock-快速开始"><img src="docs/assets/try.svg" width="164" alt="Try the Offline Demo"></a>
  <a href="https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1"><img src="docs/assets/download.svg" width="156" alt="Download Preview"></a>
  <a href="docs/RESEARCH.zh-CN.md"><img src="docs/assets/research.svg" width="180" alt="Research &amp; Evidence"></a>
  <a href="README.md"><img src="docs/assets/english.svg" width="110" alt="English"></a>
</p>

<p align="center">
  <a href="https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1"><img src="docs/assets/version.svg" width="149" alt="1.1.61 Preview 1"></a>
  <a href="#离线-mock-快速开始"><img src="docs/assets/python.svg" width="110" alt="Python 3.12"></a>
  <a href="LICENSE"><img src="docs/assets/license.svg" width="105" alt="MIT license"></a>
  <a href="#验证范围"><img src="docs/assets/offline.svg" width="128" alt="Offline Mock"></a>
</p>

<p align="center"><a href="README.md">English</a> · <strong>简体中文</strong><br>
<a href="#离线-mock-快速开始">运行演示</a> · <a href="https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1">预发布页</a> · <a href="docs/RESEARCH.zh-CN.md">研究与证据</a> · <a href="#下载与校验">下载与校验</a> · <a href="#验证范围">验证范围</a></p>

**AI Engineering OS** 研究如何让 AI 在明确的约束下自动推进多阶段工程工作，并让人能复查每个决定、实际执行的操作和支持结论的证据。

**版本：** 1.1.61 · **公开预览** · 使用 Python 3.12 在本地体验离线模拟流程，无需模型密钥、账号或线上服务。

## AI 在什么情况下可以继续工作？

假设 AI 已经开始修改代码，进程却在返回结果前中断了。应该重试、从上次进度继续，还是停下来等人判断？仅凭一条缺失的回复，无法确定操作是否已经发生。

**研究场景**　只允许 AI 修改解析器，要求对外接口保持不变，并通过一组预先确定的测试。先让流程完整运行一次作为对照，再用相同输入重跑，在保存结果后立即中断。由独立审查者对比两次的代码差异、测试结果和保存的执行记录。团队据此决定继续、调整方案，或在证据矛盾时停止。

![两条流程。公开模拟演示记录授权和模拟操作。研究方案对比正常运行与中断运行，由人根据独立复核结果决定下一步。](docs/assets/aios-flow.zh-CN.svg)

**离线演示**可以让你查看系统如何记录决策、检查模拟交接结果。上面的解析器实验是研究设计，演示不会修改你的项目或自动完成这项实验。[查看研究问题与证据](docs/RESEARCH.zh-CN.md)

## 离线 mock 快速开始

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

运行 `sha256sum 文件名`，对照[四件原始附件的 SHA-256 和字节数](https://github.com/WilliamDJJ/AI-Engineering-OS/releases/tag/v1.1.61-preview.1)。标签保留了冻结源码，最新首页和研究概览位于 `main` 分支。

## 验证范围

- **已核查**　1.1.61 wheel 的离线演示已在 WSL Ubuntu 和 Python 3.12 环境运行。[证据说明](docs/RESEARCH.zh-CN.md)分别列出这次演示、中断对照和交接测试的条件及局限。
- **原生 Windows 暂不支持**　原生 Windows Python 能安装 wheel，但启动时无法导入 `fcntl`。请使用 Linux 环境。
- **仍待验证**　真实 Work Relay、生产执行、macOS 签名或公证安装、原生服务恢复及完整回滚均未完成验收。请使用独立的测试环境。

[架构](docs/ARCHITECTURE.md) · [工作流状态](docs/WORKFLOW-STATE.zh-CN.md) · [测试](docs/TESTING.md) · [平台限制](docs/PLATFORMS.md) · [恢复](docs/RECOVERY.md)

## 参与研究

欢迎提供可复查的实验记录。请说明版本、环境、预期结果、正常对照、中断位置，以及重新打开工作区后观察到的差异。使用合成数据，移除身份信息和私有路径。详见[贡献指南](docs/CONTRIBUTING.md)。

## 许可证

原创代码采用 [MIT 许可证](LICENSE)。第三方声明见 [NOTICE](NOTICE)。
