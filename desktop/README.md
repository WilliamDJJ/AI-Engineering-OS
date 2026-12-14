# AI Engineering OS · macOS desktop / macOS 桌面

## Presentation and confirmed results / 展示与已确认结果

A confirmed local input rejection asks for a title, goal and at least one acceptance criterion, retaining the entered fields. Check the selected project and saved revision as well. An unconfirmed helper result is different: keep the original input and reconcile the same operation before trying again. Raw private diagnostics are never displayed. Cancellation keeps the window responsible for its owned process group. While that group is running or unconfirmed, wait for it to settle; after exit, an unknown operation result still requires readback and never authorizes another effect.

Language changes re-render confirmed workflow labels from the retained structured response without a new helper/provider call; technical identifiers, values and raw JSON stay unchanged. Changing a relevant project, core, configuration, setup option, source or delivery destination clears stale presentation and output/proposal bindings. It does not delete durable plans, pending core intents or retained output folders. Busy input controls stay locked to the current operation. **New plan · unsaved** is a separate selector entry; saved rows continue to name their exact revisions.

Refreshing project status or preparing a selected decision preserves its exact request/decision identity when the returned choices still contain it. Removed or ambiguous selections clear preparation and require a fresh selection; old operation files remain intact. Confirmation is available only when the displayed request, action and prepared decision match. Reordering choices or translating labels does not change that binding.

本地输入明确被拒绝时，会提示填写标题、目标和至少一条验收标准，并保留已输入字段；还需检查所选项目与已保存版本。辅助程序结果未确认是另一种状态：保留原输入，重试前核对同一操作。界面不显示原始私密诊断。取消后，窗口仍负责所属进程组的安全收尾；进程组仍在运行或退出未确认时请等待，退出后仍未知的操作结果必须回读，不授权重复效果。

切换语言时，已确认工作流的标签根据保留的结构化结果重新呈现，不再调用辅助程序或 provider；技术标识、数值和原始 JSON 不变。更改相关项目、核心、配置、配置选项、源码或交付目标会清除过期展示及输出或提案绑定，但不会删除持久计划、核心待定意图或已保留的输出目录。忙碌时输入控件仍绑定当前操作。**新计划 · 未保存** 是独立选择项；已保存行继续标明确切版本。

刷新项目状态或准备所选决策时，若返回选项仍包含确切请求及决策，则保留它们的身份。选项消失或存在歧义时会清除准备状态，要求重新选择；原操作文件保持不变。只有显示的请求、动作与已准备决策一致时才可确认。选项重排和标签翻译不会改变绑定。

Focused presentation regression: on macOS, compile `PlanViewTests.swift` as the test executable's `main.swift` with `CoreInspection.swift`, `SourceDelivery.swift`, `DeliveryView.swift`, `PlansView.swift` `OperationsView.swift` and `WorkflowPresentation.swift`. Pass an absent fixture directory and a clean installed `ai-engineering-os` entry. These historical checks used a separately reviewed installed bundle. See the installation requirements below. These tests drive actual AppKit views and owned children, use real local planning and delivery entries, and substitute only remote workflow/setup responses. They do not mutate the existing App or preferences, or establish external picker, accessibility automation, native service or elapsed health-window acceptance.

This native AppKit application includes the matching source-verified Python core for local planning and inert draft preparation. Existing installations and their project history remain separate until a preserving upgrade is independently reviewed and admitted.

<a id="desktop-install"></a>

## Install and open / 安装与打开

Start in the root of the extracted source. The [English offline mock quick start](../README.md#offline-mock-quick-start) and [中文离线模拟快速开始](../README.zh-CN.md#离线-mock-快速开始) use the portable wheel and a clean Python 3.12 environment. The four release artifacts contain source and a wheel. A ready-to-open App requires a separate build.

Archive-free staging produces entry/runtime.prestart and the observation entry/runtime-materialization.json. Preserve that observation. For either supported staging method, a separately authorized operator must run installation-record through the verified native pre-start launcher in the final copied environment. The schema-2 record binds the descriptor and launcher objects, copied interpreter, package, wheel and release manifest. Select the current schema-4 config containing that record and the exact file digest from the independent admission. Fresh installations require the human decision and completed independent fresh review. Preserving upgrades require the approved installation evolution and its committed revision.

无归档暂存生成 entry/runtime.prestart 及观测记录 entry/runtime-materialization.json。请保留原记录。无论暂存方式如何，操作员都须另获授权，通过最终复制环境中已验证的原生启动入口运行 installation-record。该记录绑定描述文件、启动器对象、解释器、软件包、wheel 及发行清单。选择包含该记录的现行 schema-4 配置，并从独立准入记录取得配置文件摘要。新安装需要人工决定和独立审阅，保留原状态的升级需要已审阅、已提交的安装修订。

From the extracted source root, supply the independently selected paths and digests below. The preliminary selector checks the filename, metadata, package version and its single map entry. Both desktop commands verify the whole wheel, all mapped package members and the extracted build inputs. They run through the selected installed launcher to authenticate the actual review and the current revision. The input check leaves the output directory absent. A staging observation or the historical two-hash materialization.json cannot supply this admission.

在解压的源码根目录中填写以下路径和独立审阅所给的摘要。初选只检查文件名、元数据、版本及该版本文件的清单项。两个桌面命令都会验证整个 wheel、全部软件包文件及构建源码输入，并通过已选安装的启动器验证实际审阅与现行修订。输入检查保留空缺的输出路径。暂存观测或旧版双摘要文件均不足以准入。

```sh
release_dir='/absolute/reviewed release'
installed_entry='/absolute/reviewed installation/entry/ai-engineering-os'
descriptor='/absolute/reviewed installation/entry/runtime.prestart'
config='/absolute/reviewed config/config-v0.json'
config_sha='replace with the independently selected config file SHA-256'
builder_sha='replace with desktop/build_app.py SHA-256 from the reviewed release manifest'
builder="$PWD/desktop/build_app.py"
app_output='/absolute/new app build'
wheel="$(python3.12 -B desktop/wheel_identity.py "$release_dir/dist")" || exit 1
"$installed_entry" run-script --path "$builder" --sha256 "$builder_sha" --check-inputs --output "$app_output" --wheel "$wheel" --descriptor "$descriptor" --config "$config" --config-sha256 "$config_sha" || exit 1
```

A real App build separately requires approval for its compiler, core doctor and ad hoc signing and verification. All five steps share the installed run-script deadline. The build limits work to 15 seconds and collection to the remaining original outer window of at most 35 seconds. An expired or failed step stops the sequence. Actual compiler descendants and signing still need independent native evidence.

另行批准实际 App 构建后方可执行下列命令。该构建运行编译器、核心 doctor 及临时签名与验证。五个步骤共用已安装的 run-script 入口时限。工作上限为 15 秒，收尾限于原有最长 35 秒外层窗口的剩余时间。任一步骤超时或失败即停止后续步骤。真实编译器子进程与签名行为仍需独立原生验证。

```sh
"$installed_entry" run-script --path "$builder" --sha256 "$builder_sha" --output "$app_output" --wheel "$wheel" --descriptor "$descriptor" --config "$config" --config-sha256 "$config_sha"
```

For an admitted foreground run, open the whole App in Finder and select its exact reviewed runtime.prestart under Environment. The arm64 target is macOS 13. Older hardware/OS compatibility, this release's foreground session, Linux installation, service health and human login/reboot each require their own evidence. Use ordinary macOS permission prompts.

独立获准后，在 Finder 打开整个 App，在“环境”选择确切的已审阅 runtime.prestart。arm64 部署目标为 macOS 13。旧硬件与系统、本版前台会话、Linux 安装、服务健康及真实登录或重启均需各自的证据。

The builder copies only the matching wheel's `bridge` package, original-code LICENSE/NOTICE and a compiled local runtime selector. No CPython executable, standard library or third-party runtime is copied; the construction Python is an already trusted administrative input only. It neither installs nor starts a service. `app-manifest.json` records all final app files, source inputs and wheel identity. Moving an app does not transfer an existing admitted service's installation identity; native operations need the exact separately reviewed installed core selected in Environment.

### Verify a built app

In an active macOS graphical login, close other instances of this application and run:

```sh
python3.12 desktop/verify_app.py \
  --app '/absolute/new-app-build/AI Engineering OS.app' \
  --output /absolute/new-verification-directory \
  --descriptor /absolute/versioned/bundle/entry/runtime.prestart
```

The output directory must be new, with an existing canonical owned parent. This offline batch drives the actual App and its bundled core, uses synthetic local tools, and restores the original application preference dictionary. It retains each process result and waits for owned children to finish; an unresolved child remains supervised rather than forcibly killed. The tests cover explicit verification argument errors, existing-result preservation, alias rejection, repeated completed deliveries, bilingual relaunch and failure during cooperative child cleanup. Finder's ordinary `.DS_Store` is distinguished from completed delivery directories; unexpected files, aliases and invalid completion manifests still fail. Verification failures return nonzero. No account, service or business-provider action is performed.

Own-App control tests do not establish human picker selection, visual readability or external Accessibility/VoiceOver acceptance. Check those separately on the final app. Verification output can contain local paths and is private test evidence, not a public screenshot or release payload.

## Project, plan and business workflow

1. Select the exact independent project directory with the native picker. The canonical path stays visible. The bundled core is selected automatically on first launch. Environment → Inspect core verifies its installed source entry without reading an account.
2. Read or save a plan. Review & approve binds the saved project, revision and specification hash. Unsaved edits cannot be approved. Change creates a fresh draft revision. Cancel/resume preserves history and requires new planning approval.
3. Prepare inert request converts the exact approved plan to an idempotent local project draft. It does **not** publish an issue or authorize execution. Workflow shows the actual returned request ID and planning reference.
4. Select the matching independently admitted installed core in Environment and its configuration once in Workflow. **Read project, runs and handoff** resolves the selected root; no manual project UUID or registration JSON is needed. Status and inert preparation work while the normal domain writer is active. Service sample age, process liveness, completed dependency success, progress and unresolved effects are separate facts.
5. Select the saved request and **Prepare selected action**. **Review and record separate decision** displays the exact binding and effect: publication to Backlog, or a separate execution decision for a published request. Confirming records one scoped comment as the configured authenticated member and reads it back exactly. It does not submit work. Existing matching decisions can be reused. **Review native operation** is the later submission confirmation; the core revalidates current identity, input, configuration and genuine authority. Missing responses hold the same intent for readback, never a new write. Task credentials cannot create member decisions. New decisions use canonical submitted bytes with no terminal newline. A pending legacy decision remains readback-only: its original intent and body are retained, and only its exact original content or that exact body with one terminal LF removed can reconcile under the same admission. The returned reference hashes the actual full authoritative content. A missing body, changed admission, conflicting author/content or duplicate requires an explicit hold; never delete the intent or repost it.
6. For an existing unregistered Desktop project, **Find / reuse existing project** lists minimal workspace project summaries. Choose the exact project, then **Prepare selected project registration**; its one exact existing local directory resource must match the selected root, daemon and Direct mode. If already registered it is reused. Missing or ambiguous resources require separate setup and cannot be inferred.
7. For an idea, choose its existing owned directory beneath the configured incubator and keep discussion in Plans. Local discussion stays inert. Once its exact plan revision is approved, **Prepare inert request** carries that revision into Workflow. Enter the independent formal folder name and choose **Prepare idea promotion from selected plan**. Review/record a separate promotion decision, then submit separately. Approved materials and idea memory remain unchanged; the returned formal root and project ID are authoritative. Use **Select returned formal project** to continue there with new plans/drafts, preview, publication and execution. Promotion creates no business issue or engineering run.
8. Capture and open the verified local handoff using the returned content hash. Codex Local file handoff is the known baseline. Chat, Work Local, Work Cloud and dots remain capability-labelled local-file fallbacks; there is no private chat database, fabricated callback or hosted relay. Advanced JSON input remains optional.

The foreground result panel retains the actual response and next decision. A failed or cancelled operation is not permission to repeat a possible effect. Re-read the same durable input/intent. Cancellation stops new UI work. For effectful core operations it does not forcibly terminate the core's nested writer/provider cleanup; the window remains open until ownership settles. Unknown effects and PREPARING holds are retained by the core. Normal service stop remains a separate reviewed lifecycle operation, never raw kill.

## Optional environment setup

Choose Multica's installed executable. Inspect reads supported squad/runtime summaries without forcing login or changing configuration. A missing/unavailable account remains a useful explicit state. An explicit existing profile reference may contain dots; no credential bytes are copied. Task contexts cannot select member profiles or apply setup.

Only runtimes bound to the running local macOS daemon/workspace are eligible; unknown or foreign runtime bindings reject setup. Select a discovered exact squad for reuse or review a concurrency-1 diff for its four distinct existing Lead/Architect/Builder/Reviewer roles. Existing model, effort, tier and runtime are preserved. Alternatively choose a discovered runtime, a new squad name, explicit model/effort (empty inherits runtime defaults), the current project root and desired frontend; preview creation of four private roles and their squad. Standard/default tier only. Names are display labels; returned IDs and fresh exact readbacks govern every write. The supported CLI exposes configured model values, not a model capability catalog. Successful configuration readback is not proof that a later model execution will work.

Apply requires the displayed proposal digest and fresh identity readback. Create/update intents and saved responses remain under the selected project's private `.ai/setup-decisions/`. Reentry uses saved responses; an unresolved possible creation/update is held and never blindly repeated. This setup does not create a business project/resource/request, start an agent run, alter login settings, create credentials or deploy a service. Remote provisioning and adversarial mutation tests use isolated providers; actual live configuration is not changed by candidate validation.

## Source delivery and accessibility

Choose separate source and destination folders. Each run creates a new exclusive output. Tests/docs/examples and the delivery report are visible options; the report does not include operational results, logs or chats. Secret scanning is mandatory. Hidden/private state, sessions, databases and marked previous outputs are excluded. Reserved metadata collisions, aliases, hard links, replaced directories and input changes reject delivery. Writes use retained directory descriptors, including final completion metadata. Incomplete outputs remain labelled and must not be shared as complete. Pattern scanning cannot prove that every possible private fact is absent; inspect the result before sharing.

Use Open output explicitly. Changing project/core is disabled while any view owns work. Late results cannot replace another project's view. English/Chinese selection persists; native controls have accessibility identifiers and keyboard focus. Tabs scroll at smaller window sizes. Native view capture and internal AppKit control tests are different from external accessibility automation; report any unverified OS permission separately.

Remove the app to uninstall it. Projects, planning history, setup intents, outputs and any separately installed core/service remain untouched. Remove those only through their own explicit workflow. No automatic Done.

## Offline package verification and historical UI checks / 离线制品核验与历史界面检查

```sh
python3.12 -m unittest tests.test_desktop_plans tests.test_desktop_setup -v
python3.12 tools/build_release.py --output /absolute/new-core-build
python3.12 tools/verify_release.py /absolute/new-core-build --output /absolute/new-core-validation
```

The following separate foreground check requires its own admitted installed App and graphical login. 以下前台检查另需已准入的 App 及图形登录。

```sh
'/absolute/new-app-build/AI Engineering OS.app/Contents/MacOS/AIEngineeringOS' \
  --verify-ui /absolute/absent-ui-fixture
```

After a successful UI check leaves Chinese selected, relaunch the same final app with `--verify-language /absolute/absent-language-result.json` to verify persistence in a new process. External file-picker confirmation and OS accessibility automation remain separate checks.

The UI verifier drives the actual app and bundled core in an exclusive synthetic folder. It displays/cancels the real out-of-process pickers and injects synthetic selections into the same consumer; genuine user picker selection remains a separate required check. It opens only its own output, never selects real native configuration or a real provider, and records actual rendered AppKit output. Preserve failing attempts. Independent native review is still required.

---

# macOS 桌面使用说明

本 AppKit 应用内含与发行版匹配的纯 Python 核心；请在环境中选择已审阅安装的 runtime.prestart，原生入口在 Python 前核验完整清单，不分发 Python 或其静态依赖，可离线规划和准备惰性草稿，无需源码目录、账号或网络。现有安装及项目历史保持独立，只有保留历史的升级经独立审阅并准入后才可替换。整个 `.app` 可移动，单独移动可执行文件不受支持。当前为 arm64、macOS 13 部署目标，只声明实际记录的主机测试；更旧系统尚未验证。签名是本地临时资源封印，不是 Developer ID 或公证；不要绕过系统权限。

选择确切项目目录，保存并审阅计划版本。批准只针对所见的根目录、版本和 SHA-256；修改后需重新批准。取消/恢复保留历史。准备惰性请求会返回稳定的请求 ID，不发布业务、不授权执行。在工作流中选择与本版匹配的已准入核心和配置，即可读取确切项目、请求、运行和交接，无需手动传递项目 UUID 或注册 JSON。服务运行时也可只读查看状态和准备惰性操作，采样新鲜度、存活、依赖成功和进度分别显示。

发布或执行前，选择请求并准备动作，通过“审阅并记录独立决策”确认确切绑定。应用使用已配置真实成员记录并回读决策，稍后还需单独确认提交。响应丢失保留同一意图，只回读不盲目重写。新决策在记录意图前生成无末尾换行的规范字节。旧意图与正文保持原样；仅同一准入下的原文或恰好移除一个末尾 LF 的原文可通过明确的同操作回读协调，返回实际完整权威正文的哈希。正文缺失、准入变更、作者或内容冲突及重复记录必须保留待处理状态，不能删除意图或重新发布。现有项目可按名称发现并核对确切目录资源；已注册项目直接复用。想法保持在孵化目录内，批准确切计划后，填写正式文件夹名并准备升级，单独确认晋升决策和提交；升级不创建业务事项。使用“选择返回的正式项目”继续保存草稿、预览、分别批准发布和执行。确认窗口展示动作和完整摘要，核心再次校验配置/输入、真实成员决策、独立准入与当前状态。计划批准不能代替业务批准。已部署服务必须使用其确切已审阅安装，不能用内置本地核心冒充。交接通过真实采集入口返回并校验本地文件；其他聊天入口未验证时明确回退到本地文件，不读取私有聊天数据库或伪造回调。

可选配置先只读发现确切团队/运行时，再选择复用、现有四角色的并发差异，或新建四个私有角色及团队。可选择明确模型、思考级别、项目根目录和前端；空模型/级别表示继承默认。CLI 未暴露模型能力目录，配置成功不等于执行能力已验证。带点的现有 profile 名称受支持；不复制凭据，任务身份禁止载入成员 profile 或应用配置。所有写入先保存确切意图并回读，部分/未知结果不自动重试，不创建业务项目或请求、不启动运行或服务。

源码交付始终扫描密钥和私有内容，输出为新的独立目录；测试/文档/示例/结果说明为显式选项。结果说明不包含私有日志、会话、数据库或业务回执。目录替换、符号链接、硬链接、完成标记碰撞和输入变化会拒绝操作。未完成输出保留并明确标注；任何扫描都不能保证发现所有私密信息，分享前仍须检查。

界面提供进度、已测量的计数和未知总量提示。取消不会抹去可能发生的效果，也不会强杀仍负责安全收尾的核心。中文/英文选择持久化，小窗口可滚动，控件具有键盘焦点和辅助功能标识。外部辅助功能自动化的权限状态需单独报告。卸载只删除应用；项目、历史和独立服务保留。最终 Done 由人控制。



## Dependency observations and official guidance / 依赖观测与官方指南

Environment reports the bundle identifier and version from the explicitly known application at `/Applications/ChatGPT.app`. Its filename does not identify a CLI or prove another application is present. The summary does not infer a Codex CLI version from the app. In **Optional setup**, choose a trusted owned `codex` executable and select **Inspect Codex version only**. The installed core runs only `--version`, with an eight-second deadline and an 8 KiB output limit; it pins and rechecks the opened executable. Valid version plus stderr is AVAILABLE_WITH_WARNING; missing, rejected, malformed, nonzero and interrupted results remain distinct. Warning length and SHA-256 are retained without reflecting arbitrary private stderr. Optional setup reports the selected Multica CLI version and observed daemon version separately. Unavailable metadata means unavailable evidence, not a failed login or an absent product. No account scan, install, download or browser opening occurs automatically.

环境只显示已知应用路径的包标识和版本；文件名不能证明 CLI 或另一个应用的身份。摘要不从应用推断 Codex CLI 版本；请在**可选配置**中选择自有的可信 `codex` 可执行文件，再点击**仅检查 Codex 版本**。已安装核心只运行 `--version`，限时八秒、输出限额 8 KiB，并固定及复核已打开的可执行对象。有效版本伴随警告仍报告可用；缺失、身份拒绝、格式不符、非零退出和中断分别呈现。保留警告长度及 SHA-256，不显示任意私有诊断正文。可选配置分别记录 Multica CLI 和守护进程版本。缺失元数据只代表观测不可用，不能推断账号失败或产品不存在。不会自动查询账号、安装、下载或打开网页。

Use only the entry needed for a missing dependency / 仅按缺失依赖选择对应官方入口：

- [Multica CLI installation / CLI 安装](https://www.multica.ai/docs/cli)
- [Multica Desktop installation / 桌面安装](https://www.multica.ai/docs/desktop-app)
- [Multica coding tools / 编码工具配置](https://www.multica.ai/docs/install-agent-runtime)
- [OpenAI Codex CLI installation / Codex CLI 安装](https://developers.openai.com/codex/cli)
- [OpenAI Codex quickstart / 快速入门](https://developers.openai.com/codex/quickstart)
- [Python downloads / Python 下载](https://www.python.org/downloads/)

These links are installation guidance, not permission to replace an existing runtime or daemon. The local core currently validates exactly Python 3.12.14; the newest download is not automatically compatible. Select an owned compatible installation. Use the installed CLI's help for its actual supported flags. Keep existing authenticated setup; this application never copies credentials or asks task agents to sign in as a member.

链接仅提供安装指导，不授权替换已有运行时或守护进程。本地核心当前严格校验 Python 3.12.14，最新下载版本不自动兼容；请选择自有且匹配的安装。实际支持参数以本机 CLI 帮助为准。保留已有认证配置，不复制凭据，也不要求任务代理使用成员身份登录。

For an equivalent explicit installed inspection / 对应的已安装检查命令：

```sh
ai-engineering-os desktop codex-version --cli /absolute/trusted/bin/codex
```

The current-user cooperative filesystem boundary also applies here; this is not a sandbox against a malicious administrator replacing executable code during launch. Cancellation retains the outer core until its bounded child cleanup finishes. / 此处同样遵循当前用户协作式文件系统边界，不宣称防御恶意管理员在启动瞬间替换代码；取消会保留外层核心直至受限子进程收尾完成。


Workspace-scoped optional setup / 工作区限定的可选配置

Run `aios environment --cli /absolute/path/to/multica` to discover the running
local Mac daemon's workspace/runtime IDs. One local workspace is selected
explicitly in the result; several produce `SELECTION_REQUIRED` without remote
inventory reads. In the App choose the returned workspace, then discover its
squads/runtimes. CLI users pass that returned ID via `--workspace-id` to
`environment`, `setup-propose`, `setup-create-propose`, and `setup-apply`.
A configured member may add their explicit existing `--profile` reference;
task contexts cannot load that profile or apply setup. No global default changes.

Discovery distinguishes local scope availability, inventory transport failure,
and successful configured/task reads. A transport failure alone does not prove
that credentials are absent. Proposals bind the selected workspace and local
runtime set; apply and reentry revalidate them, plus exact returned object scope.
Changed local bindings require a fresh review; possibly applied old intents stay
held. Legacy unscoped proposals/intents remain immutable and are not automatically
upgraded or repeated. Preserve them for explicit original-operation reconciliation.

运行上述 `environment` 命令发现本机 Mac daemon 的工作区与运行时。只有一个工作区时结果明确绑定它；多个时返回 `SELECTION_REQUIRED`，不读取远端清单。App 中先选择返回的工作区，再发现团队/运行时；CLI 的四个配置入口均支持 `--workspace-id`。成员可明确引用现有 `--profile`，任务身份不能加载成员 profile 或应用配置，不修改全局默认值。缺失范围与传输失败分别报告，不能把传输失败当作凭据缺失。提案、意图、应用及重入都绑定并重新核对相同工作区和本机运行时。旧的未绑定意图保留原样，等待原操作的明确核对，不自动升级或重发。

Planning, setup configuration, publication and execution remain separate decisions.
The genuine coordinator checks real discovery and exact existing-squad empty-diff
apply/reentry in an isolated journal before affected independent review. New-role
provisioning is not authorized by that empty-diff check. Real setup mutation,
production activation and human GUI acceptance remain separate gates.
本地规划、配置、发布与执行仍是独立决策；真实协调者先验证发现及现有团队空差异应用/重入，随后才进行受影响的独立审阅。该检查不授权新建角色、生产激活或代替人工界面验收。


The workflow panel summarizes only the selected request. Issue titles come from the already fetched exact issue; short request references are fallbacks. Local completion, remote Backlog/review, independent handoff and human acceptance remain separate. Full IDs, classifications, bindings and returned JSON remain in Details. The handoff button uses the selected row and rechecks the existing local file hash before opening it.

Runtime information is a frozen timestamped snapshot. Running and processing paused can coexist; the last complete successful dependency observation is separate from that sample's current failure. Missing/invalid status does not mean stopped or healthy. Language changes only render the retained response again.

An explicitly selected schema4 configuration can be remembered for the exact installed core wrapper and package manifest. The owned canonical bounded JSON reader verifies the configuration and byte hashes before restore and again before configuration-dependent operations. Changed, missing, aliased, malformed or mismatched inputs require reselection. Preferences contain local paths and hashes only, never admission, decisions or credentials. Older schema2/3 inputs remain manual session selections, because they lack the schema4 installed-wrapper association. The normal core still performs complete admission and identity checks; restoring a selection executes no command. Invalidating presentation leaves durable plans, intents and history untouched.

Focused GUI maintenance checks: compile `WorkflowUsabilityTests.swift` as `main.swift` with `CoreInspection.swift`, `OperationsView.swift` and `WorkflowPresentation.swift`, then pass one absent owned output directory. The program uses a unique defaults suite, actual AppKit controls and finite synthetic status children. It saves per-case receipts and English/Chinese view renders, including minimum-window scroll/focus. These internal controls are not external picker or production relaunch acceptance.

Inspection recovery: if an unconfirmed or timed-out inspection coincides with a current macOS Desktop Folder request for this App, inspect that request. Preserve the existing operation until child exit is confirmed, then use normal Inspect core readback. A timeout alone does not diagnose TCC; do not retry while busy or request Full Disk Access. Runtime held_requests is retained for compatibility and rendered as aggregate hold/error conditions, not a count of requests.

Local GUI-upgrade maintenance status and irreversible cancellation use an independent owned invocation while ordinary work is busy. See [the scoped maintenance contract](../docs/LOCAL-MAINTENANCE.md). These controls cannot issue authority, install, or stop a service.


## Historical 1.1.31 installation selection / 1.1.31 历史安装选择

Version1.1.31 uses Environment → Select reviewed installation → the exact runtime.prestart file. The compiled App core checks the same complete native descriptor/inventory as the installed entry before Python. The App binds its matching wheel and descriptor at build time; a different installation needs a separately built/reviewed matching App. Selection is read-only verification, not runtime/service admission. A successful selection persists its path through the normal human UI; failed/cancelled selection preserves context. Interpreter-only preferences remain stored and explicitly refused until a reviewed descriptor is selected. No manual hash transfer or silent migration.

1.1.31 请在“环境 → 选择已审阅安装”中选取确切的 runtime.prestart。内置原生核心与已安装入口执行同一完整校验，然后才启动 Python。App 在构建时绑定匹配的 wheel 和描述文件；换安装需另行构建审阅匹配 App。选取不代表运行时或服务准入。失败或取消保留上下文；旧解释器设置保留但不能自动升级为信任。无需在视图间传递哈希。

The App includes matching application source for delivery/binding, and executes the external reviewed installed bootstrap in desktop-local mode. That mode cannot enter native admission or arbitrary run-script. The whole App is movable; the reviewed external bundle is not. Linux staging, foreground GUI behavior on this candidate, human lifecycle/recovery observation and genuine activation remain unestablished.

Preparation containment and disposition

Installed finite commands retain the original native deadline through context construction and all nested operations. Full fresh inventories observe the original local deadline; no successful check is cached. Failed-before-admission collection preserves PREPARING history, grants no authority and is not upgrade success. Cancellation, expiry and uncertain collection take precedence. Foreground App acceptance and full recovery readiness still require separate evidence.

安装命令保留原始截止时间；完整实时验证不缓存成功结果。准入前失败且证据已采集的状态保留 PREPARING 历史，不授予权限，不代表升级成功。取消、到期和未确认的采集优先显示。前台应用验收和完整恢复仍需独立证据。

`CorePanelRejectionTests.swift` is a bounded offscreen error-path control. Compile it as `main.swift` with the matching CoreInspection, OperationsView and WorkflowPresentation sources; pass a new isolated output directory and the final App core executable. It exercises native/generic refusals and collection without opening a window, changing preferences or accepting foreground GUI behavior.


Static build metadata now requires one matching wheel METADATA version, package version literal and generated package map, equal to the selected source version. The doctor check, bundle version, core binding and App manifest use that same value. The historical builder used a per-command timeout of 180 seconds for this sequence.

静态构建版本必须由同一个 wheel 的唯一元数据、包版本及生成清单共同确认，并匹配选定源码版本；doctor 对照、bundle、核心绑定与 App 清单使用同一值。历史版 driver/compiler/doctor/签名流程曾为每个命令设置 180 秒时限。
