import AppKit
import CryptoKit
import Darwin

enum Language: String { case en, zh }
enum Phase { case idle, running, completed, failed, cancelled }

enum EnvironmentMetadata {
    // A bundle filename, bundle identity and CLI version are separate facts.
    static func application(_ info: [String:Any]?, language: Language) -> String {
        guard let info = info else { return language == .en ? "Application at ChatGPT.app: not found; CLI not inspected" : "ChatGPT.app 路径下的应用：未找到；未检查 CLI" }
        guard let id = info["CFBundleIdentifier"] as? String, !id.isEmpty,
              let version = info["CFBundleShortVersionString"] as? String, !version.isEmpty else {
            return language == .en ? "Application at ChatGPT.app: incomplete bundle metadata; CLI not inspected" : "ChatGPT.app 路径下的应用：包元数据不完整；未检查 CLI"
        }
        return (language == .en ? "Application at ChatGPT.app: " : "ChatGPT.app 路径下的应用：") + id + " · " + version
    }
    static func deferredCLI(_ language: Language) -> String {
        language == .en ? "Codex CLI: NOT_INSPECTED here (not inferred from the app). Optional setup → Choose trusted Codex CLI → Inspect Codex version only. No account query or install." : "Codex CLI：此处未检查（不从应用推断）。请在可选配置中选择可信 Codex CLI，再仅检查 Codex 版本；不查询账号或安装软件。"
    }
}

final class DesktopDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private var language = Language(rawValue: UserDefaults.standard.string(forKey: "language") ?? "en") ?? .en
    private var window: NSWindow!
    private let languagePicker = NSPopUpButton(), projectButton = NSButton(), coreButton = NSButton()
    private let runtimeButton = NSButton()
    private let inspectButton = NSButton(), cancelButton = NSButton(), openButton = NSButton()
    private let projectPath = NSTextField(wrappingLabelWithString: "")
    private let corePath = NSTextField(wrappingLabelWithString: "")
    private let titleLabel = NSTextField(labelWithString: "AI Engineering OS")
    private let scopeLabel = NSTextField(wrappingLabelWithString: "")
    private let statusLabel = NSTextField(wrappingLabelWithString: "")
    private let results = NSTextField(wrappingLabelWithString: "")
    private let progress = NSProgressIndicator()
    private let tabs = NSTabView(), plansView = PlansView(), deliveryView = DeliveryView(), workflowView = WorkflowView(), setupView = SetupView()
    private var childBusy: Bool { plansView.busy || deliveryView.busy || workflowView.busy || setupView.busy }
    private let setupMode = NSPopUpButton(), advancedButton = NSButton(checkboxWithTitle: "", target: nil, action: nil)
    private let environmentLabel = NSTextField(wrappingLabelWithString: ""), setupPreview = NSTextField(wrappingLabelWithString: "")
    private var project: URL?, core: URL?, cancellation: InspectionCancellation?
    private var phase = Phase.idle, started: Date?, timer: Timer?, result: CoreSummary?, error: InspectionError?
    private var verificationExitCode: Int32?, verificationTerminationTimer: Timer?

    private func text(_ en: String, _ zh: String) -> String { language == .en ? en : zh }
    private func button(_ button: NSButton, action: Selector, identifier: String) {
        button.target = self; button.action = action; button.bezelStyle = .rounded
        button.setAccessibilityIdentifier(identifier)
    }
    func applicationDidFinishLaunching(_ notification: Notification) {
        let menu = NSMenu(), applicationMenu = NSMenu(), root = NSMenuItem()
        root.submenu = applicationMenu; menu.addItem(root)
        applicationMenu.addItem(withTitle: "Quit AI Engineering OS", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        NSApp.mainMenu = menu
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 940),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "AI Engineering OS"
        window.delegate = self
        window.minSize = NSSize(width: 760, height: 620)
        titleLabel.font = .systemFont(ofSize: 24, weight: .semibold)
        languagePicker.addItems(withTitles: ["English", "简体中文"])
        languagePicker.selectItem(at: language == .en ? 0 : 1)
        languagePicker.target = self; languagePicker.action = #selector(changeLanguage)
        languagePicker.setAccessibilityIdentifier("language")
        button(projectButton, action: #selector(selectProject), identifier: "select-project")
        button(runtimeButton, action: #selector(selectRuntime), identifier: "select-runtime")
        button(coreButton, action: #selector(selectCore), identifier: "select-core")
        button(inspectButton, action: #selector(inspectCore), identifier: "inspect-core")
        button(cancelButton, action: #selector(cancel), identifier: "cancel-inspection")
        button(openButton, action: #selector(openProject), identifier: "open-project")
        setupMode.addItems(withTitles: ["Inspect only", "Reuse an existing squad", "Configure recommended roles"])
        setupMode.target = self; setupMode.action = #selector(modeChanged); setupMode.setAccessibilityIdentifier("setup-mode")
        advancedButton.target = self; advancedButton.action = #selector(modeChanged)
        advancedButton.setAccessibilityIdentifier("environment-advanced")
        for field in [projectPath, corePath, results] { field.isSelectable = true }
        progress.style = .spinning; progress.isIndeterminate = true; progress.isDisplayedWhenStopped = false
        let top = NSStackView(views: [titleLabel, languagePicker]); top.orientation = .horizontal; top.distribution = .fill
        let projectRow = NSStackView(views: [projectButton, openButton]); projectRow.orientation = .horizontal
        let actions = NSStackView(views: [inspectButton, cancelButton, progress]); actions.orientation = .horizontal
        let environment = NSStackView(views: [runtimeButton, coreButton, corePath, actions, statusLabel, results, setupMode, advancedButton, environmentLabel, setupPreview])
        environment.orientation = .vertical; environment.alignment = .leading; environment.spacing = 12; environment.translatesAutoresizingMaskIntoConstraints = false
        let environmentPage = NSView(); environmentPage.addSubview(environment)
        NSLayoutConstraint.activate([environment.leadingAnchor.constraint(equalTo: environmentPage.leadingAnchor, constant: 20),environment.trailingAnchor.constraint(equalTo: environmentPage.trailingAnchor, constant: -20),environment.topAnchor.constraint(equalTo: environmentPage.topAnchor, constant: 20),environment.bottomAnchor.constraint(lessThanOrEqualTo: environmentPage.bottomAnchor, constant: -20)])
        for view in [corePath, statusLabel, results, environmentLabel, setupPreview] { view.widthAnchor.constraint(equalTo: environment.widthAnchor).isActive = true }
        for (identifier, view) in [("plans", plansView as NSView),("workflow",workflowView as NSView),("delivery", deliveryView as NSView),("environment", environmentPage),("setup",setupView as NSView)] {
            let scroll = NSScrollView();scroll.hasVerticalScroller = true;scroll.drawsBackground = false
            view.translatesAutoresizingMaskIntoConstraints = false;scroll.documentView = view
            NSLayoutConstraint.activate([view.leadingAnchor.constraint(equalTo:scroll.contentView.leadingAnchor),view.topAnchor.constraint(equalTo:scroll.contentView.topAnchor),view.widthAnchor.constraint(equalTo:scroll.contentView.widthAnchor),view.heightAnchor.constraint(greaterThanOrEqualToConstant:identifier == "setup" ? 1100 : 780)])
            let item = NSTabViewItem(identifier: identifier); item.label = identifier; item.view = scroll; tabs.addTabViewItem(item)
        }
        tabs.translatesAutoresizingMaskIntoConstraints = false
        let stack = NSStackView(views: [top, scopeLabel, projectRow, projectPath, tabs])
        stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        window.contentView!.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: window.contentView!.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: window.contentView!.trailingAnchor, constant: -24),
            stack.topAnchor.constraint(equalTo: window.contentView!.topAnchor, constant: 20),
            stack.bottomAnchor.constraint(equalTo: window.contentView!.bottomAnchor, constant: -20),
            scopeLabel.widthAnchor.constraint(equalTo: stack.widthAnchor),
            projectPath.widthAnchor.constraint(equalTo: stack.widthAnchor),
            tabs.widthAnchor.constraint(equalTo: stack.widthAnchor),
            tabs.heightAnchor.constraint(greaterThanOrEqualToConstant: 360)
        ])
        if let path = UserDefaults.standard.string(forKey: "recentProject") {
            let url = URL(fileURLWithPath: path)
            if url.resolvingSymlinksInPath().path == path, FileManager.default.fileExists(atPath: path) { project = url; plansView.project = url; deliveryView.useProject(url); workflowView.project = url; setupView.project = url }
        }
        if let path = UserDefaults.standard.string(forKey: "selectedCore") { core = URL(fileURLWithPath: path); plansView.core = core; workflowView.core = core; setupView.core = core }
        if core == nil, let bundled = Bundle.main.resourceURL?.appendingPathComponent("core/bin/ai-engineering-os"), FileManager.default.isExecutableFile(atPath:bundled.path) {
            core = bundled;plansView.core = bundled;workflowView.core = bundled;setupView.core = bundled
        }
        workflowView.restoreConfigurationSelection()
        plansView.requestDraft = { [weak self] id,revision,hash in guard let s = self else { return };s.tabs.selectTabViewItem(at:1);s.workflowView.fromPlan(id,revision,hash) }
        workflowView.useReturnedProject={ [weak self] root in self?.useProjectSelection(root) }
        workflowView.busyChanged = { [weak self] in self?.refresh() };setupView.busyChanged = { [weak self] in self?.refresh() }
        plansView.canBegin = { [weak self] in guard let s = self else { return false };return s.phase != .running && !s.deliveryView.busy && !s.workflowView.busy && !s.setupView.busy }
        deliveryView.canBegin = { [weak self] in guard let s = self else { return false };return s.phase != .running && !s.plansView.busy && !s.workflowView.busy && !s.setupView.busy }
        workflowView.canBegin = { [weak self] in guard let s = self else { return false };return s.phase != .running && !s.plansView.busy && !s.deliveryView.busy && !s.setupView.busy }
        setupView.canBegin = { [weak self] in guard let s = self else { return false };return s.phase != .running && !s.plansView.busy && !s.deliveryView.busy && !s.workflowView.busy }
        plansView.busyChanged = { [weak self] in self?.refresh() }; deliveryView.busyChanged = { [weak self] in self?.refresh() }
        refresh(); window.center(); window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--verify-language" {
            _ = Timer.scheduledTimer(withTimeInterval:0.2,repeats:false) { _ in
                let output = URL(fileURLWithPath:CommandLine.arguments[2])
                let value:[String:Any] = ["result":self.language == .zh && self.scopeLabel.stringValue.contains("独立决策") ? "PASS" : "FAILED","language":self.language.rawValue,"visible_window":self.window.isVisible,"pid":getpid(),"provider_effects":0]
                var code: Int32 = value["result"] as? String == "PASS" ? 0 : 1
                do {
                    let parent=output.deletingLastPathComponent();var parentStat=stat()
                    guard output.path==output.standardizedFileURL.path,parent.resolvingSymlinksInPath().path==parent.path,
                          lstat(parent.path,&parentStat)==0,parentStat.st_mode & S_IFMT == S_IFDIR,parentStat.st_uid==getuid() else {
                        throw NSError(domain:"Canonical owned language output parent required",code:1)
                    }
                    try JSONSerialization.data(withJSONObject:value,options:[.prettyPrinted,.sortedKeys]).write(to:output,options:.withoutOverwriting)
                }
                catch { code = 1; FileHandle.standardError.write(Data("LANGUAGE_CHECK_FAILED\n".utf8)) }
                self.finishVerification(code)
            }
        }
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--verify-ui" {
            UIVerification.run(window,root:URL(fileURLWithPath:CommandLine.arguments[2]),selectProject:{ self.useProjectSelection($0) },selectDestination:{ self.deliveryView.useDestinationSelection($0) },finish:{ self.finishVerification($0) })
        }
    }
    @objc private func changeLanguage() {
        language = languagePicker.indexOfSelectedItem == 0 ? .en : .zh
        UserDefaults.standard.set(language.rawValue, forKey: "language"); refresh()
    }
    @objc private func modeChanged() { refresh() }
    private func useProjectSelection(_ url:URL) {
        guard phase != .running,!childBusy,url.resolvingSymlinksInPath().path == url.path else { return }
        project = url;plansView.project = url;deliveryView.useProject(url);workflowView.project = url;setupView.project = url
        UserDefaults.standard.set(url.path,forKey:"recentProject");refresh()
    }
    @objc private func selectProject() {
        guard phase != .running, !childBusy else { return }
        let panel = NSOpenPanel(); panel.canChooseDirectories = true; panel.canChooseFiles = false
        panel.allowsMultipleSelection = false; panel.prompt = text("Select project", "选择项目")
        panel.beginSheetModal(for: window) { response in
            if response == .OK, self.phase != .running, !self.childBusy, let url = panel.url {
                self.useProjectSelection(url)
            }; self.refresh()
        }
    }
    @objc private func selectRuntime() {
        guard phase != .running,!childBusy,let executable=core else { return }
        let panel=NSOpenPanel();panel.canChooseFiles=true;panel.canChooseDirectories=false;panel.showsHiddenFiles=true
        panel.prompt=text("Select reviewed installation","选择已审阅安装")
        panel.beginSheetModal(for:window) { response in
            guard response == .OK,self.phase != .running,!self.childBusy,let url=panel.url else {return}
            let token=InspectionCancellation();self.cancellation=token;self.phase = .running;self.started=Date();self.error=nil;self.refresh()
            self.timer=Timer.scheduledTimer(withTimeInterval:0.25,repeats:true) { _ in
                if case .stopUnconfirmed? = self.error,!token.hasRunningChild {
                    self.error = .stopped(token.reason ?? .readFailure);self.phase = .failed;token.complete()
                    self.cancellation=nil;self.timer?.invalidate();self.timer=nil
                };self.refresh()
            }
            DispatchQueue.global(qos:.userInitiated).async {
                var accepted=false;var failure:InspectionError = .invalidResponse
                do { accepted=ReviewedEnvironment.selected(try CoreInvocation.run(executable,request:.prestart(url),cancellation:token),path:url.path) } catch let e as InspectionError { failure=e } catch { failure = .invalidResponse }
                DispatchQueue.main.async {
                    if !token.hasRunningChild {self.timer?.invalidate();self.timer=nil}
                    if accepted && !token.hasRunningChild {
                        UserDefaults.standard.set(url.path,forKey:"reviewedDescriptorPath")
                        self.phase = .idle;self.cancellation=nil;self.inspectCore()
                    } else {
                        self.phase = token.hasRunningChild ? .running : .failed
                        self.error = token.hasRunningChild ? .stopUnconfirmed : failure
                        if !token.hasRunningChild {self.cancellation=nil}
                        self.refresh()
                    }
                }
            }
        }
    }
    @objc private func selectCore() {
        guard phase != .running, !childBusy else { return }
        let panel = NSOpenPanel(); panel.canChooseDirectories = false; panel.canChooseFiles = true
        panel.allowsMultipleSelection = false; panel.showsHiddenFiles = true
        panel.prompt = text("Select trusted core", "选择可信核心")
        panel.beginSheetModal(for: window) { response in
            if response == .OK, self.phase != .running, !self.childBusy, let url = panel.url {
                if self.core != url { self.result = nil; self.error = nil; self.phase = .idle }
                self.core = url; self.plansView.core = url; self.workflowView.core = url; self.setupView.core = url; UserDefaults.standard.set(url.path, forKey: "selectedCore")
            }; self.refresh()
        }
    }
    @objc private func inspectCore() {
        guard phase != .running, !childBusy, let executable = core else { return }
        let token = InspectionCancellation(); cancellation = token; started = Date(); phase = .running
        result = nil; error = nil; refresh(); progress.startAnimation(nil)
        timer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { _ in
            if case .stopUnconfirmed? = self.error, !token.hasRunningChild {
                self.error = .stopped(token.reason ?? .readFailure); self.phase = .failed; token.complete()
                self.cancellation = nil; self.timer?.invalidate(); self.timer = nil; self.progress.stopAnimation(nil)
            }; self.refresh()
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome: Result<CoreSummary, InspectionError>
            do { outcome = .success(try CoreInspection.run(executable, cancellation: token)) }
            catch let error as InspectionError { outcome = .failure(error) }
            catch { outcome = .failure(.invalidResponse) }
            DispatchQueue.main.async {
                if !token.hasRunningChild { self.timer?.invalidate(); self.timer = nil; self.progress.stopAnimation(nil) }
                switch outcome {
                case .success(let value): self.result = value; self.phase = .completed
                case .failure(let value):
                    self.error = value
                    if token.hasRunningChild { self.phase = .running }
                    else if case .stopped(.cancelled) = value { self.phase = .cancelled } else { self.phase = .failed }
                }
                if !token.hasRunningChild { self.cancellation = nil }; self.refresh()
            }
        }
    }
    @objc private func cancel() { cancellation?.request(); refresh() }
    @objc private func openProject() { if let project = project { NSWorkspace.shared.open(project) } }
    private func refresh() {
        window?.title = text("AI Engineering OS", "AI Engineering OS")
        NSApp.mainMenu?.items.first?.submenu?.items.first?.title = text("Quit AI Engineering OS", "退出 AI Engineering OS")
        scopeLabel.stringValue = text("Plans · projects · separate decisions · reviewed handoff · source delivery. Version 1.1.4.", "计划 · 项目 · 独立决策 · 审阅交接 · 源码交付。版本 1.1.4。")
        plansView.language = language; deliveryView.language = language; workflowView.language = language; setupView.language = language
        tabs.tabViewItems[0].label = text("Project & plans", "项目与计划"); tabs.tabViewItems[1].label = text("Workflow & handoff", "工作流与交接");tabs.tabViewItems[2].label = text("Source delivery", "源码交付"); tabs.tabViewItems[3].label = text("Environment", "环境");tabs.tabViewItems[4].label = text("Optional setup", "可选配置")
        let mode = setupMode.indexOfSelectedItem
        setupMode.removeAllItems(); setupMode.addItems(withTitles: [text("Inspect only", "仅检查"),text("Reuse an existing squad", "复用现有团队"),text("Configure recommended roles", "配置推荐角色")]); setupMode.selectItem(at: max(0, mode))
        advancedButton.title = text("Show setup details", "显示配置详情")
        environmentLabel.isHidden = advancedButton.state != .on; setupPreview.isHidden = advancedButton.state != .on
        let app = Bundle(url: URL(fileURLWithPath: "/Applications/ChatGPT.app"))
        let appState = EnvironmentMetadata.application(app?.infoDictionary, language: language)
        let multicaPath = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin/multica").path
        let multicaState = FileManager.default.isExecutableFile(atPath: multicaPath) ? text("Executable found; login/runtime not queried", "发现可执行文件；尚未查询登录和运行时") : text("Not detected at the user-local location", "用户本地位置未检测到")
        environmentLabel.isSelectable = true
        environmentLabel.setAccessibilityIdentifier("environment-observations")
        environmentLabel.stringValue = "\(appState)\n\(EnvironmentMetadata.deferredCLI(language))\nMultica: \(multicaState)\n" + text("CLI/daemon versions: use Optional setup → Inspect; observations remain separate. Other chat surfaces use an unverified local-file fallback. Official dependency guides (copy a needed link; nothing opens automatically):", "CLI/守护进程版本：在可选配置中检查，分别记录。其他聊天入口使用尚未验证的本地文件回退。官方依赖指南（按需复制链接；不会自动打开）：") + "\nhttps://www.multica.ai/docs/cli\nhttps://developers.openai.com/codex/cli\nhttps://www.python.org/downloads/"
        setupPreview.stringValue = mode == 0 ? text("Inspect only: no configuration changes.", "仅检查：不改变配置。") : mode == 1 ? text("Reuse preview: discover and select exact existing squad, role and runtime IDs before applying. No remote discovery or changes have been performed from this view.", "复用预览：应用前须发现并选择确切的现有团队、角色和运行时 ID。此页面尚未进行远程发现或修改。") : text("Recommendation preview: Lead, Architect & Investigator, Builder, Reviewer; Astra / xhigh / default. These are proposed settings, not detected configuration. Use Optional setup for discovered identities and a bounded reviewed diff.", "推荐配置预览：Lead、Architect & Investigator、Builder、Reviewer；Astra / xhigh / default。以上是建议设置，不是已检测到的配置。请在可选配置页面发现身份并审阅范围受限的差异。")
        runtimeButton.title = text("Select reviewed installation…", "选择已审阅安装…");runtimeButton.isEnabled = phase != .running && !childBusy
        projectButton.title = text("Select project…", "选择项目…"); coreButton.title = text("Select installed core…", "选择已安装核心…")
        inspectButton.title = text("Inspect core", "检查核心"); cancelButton.title = text("Cancel", "取消")
        openButton.title = text("Open project folder", "打开项目目录")
        projectPath.stringValue = project?.path ?? text("No project selected; inputs will not be modified.", "尚未选择项目；不会改动输入。")
        corePath.stringValue = core?.path ?? text("Choose the trusted installed ai-engineering-os executable.", "请选择可信安装中的 ai-engineering-os 可执行文件。")
        inspectButton.isEnabled = core != nil && phase != .running && !childBusy; cancelButton.isEnabled = phase == .running
        projectButton.isEnabled = phase != .running && !childBusy; coreButton.isEnabled = phase != .running && !childBusy; openButton.isEnabled = project != nil
        switch phase {
        case .idle:
            let settings=UserDefaults.standard
            if settings.string(forKey:"reviewedDescriptorPath")==nil {
                statusLabel.stringValue=ReviewedEnvironment.message("REVIEWED_INSTALLATION_REQUIRED",language:language.rawValue)
            } else {statusLabel.stringValue = text("Ready — read-only inspection", "就绪 — 只读检查")}
        case .running:
            let elapsed = Int(Date().timeIntervalSince(started ?? Date()))
            statusLabel.stringValue = cancellation?.reason == nil
                ? text("Inspecting installed core · elapsed \(elapsed)s · total unknown", "正在检查已安装核心 · 已用 \(elapsed) 秒 · 总量未知")
                : text("Stop requested; waiting for this child to exit · \(elapsed)s", "已请求停止；等待该子进程退出 · \(elapsed) 秒")
        case .completed: statusLabel.stringValue = text("Inspection complete", "检查完成")
        case .cancelled: statusLabel.stringValue = text("Cancelled after confirmed child exit", "子进程退出已确认，检查已取消")
        case .failed: statusLabel.stringValue = text("Inspection failed", "检查失败")
        }
        if let value = result {
            results.stringValue = text("Core \(value.version) · Python \(value.python)\nIsolated package check passed. This does not establish native deployment acceptance.", "核心 \(value.version) · Python \(value.python)\n隔离包检查通过；这不代表原生部署验收通过。")
        } else if let value = error {
            switch value {
            case .rejected(let reason): results.stringValue = ReviewedEnvironment.message(reason,language:language.rawValue)
            case .stopUnconfirmed: results.stringValue = text("The owned child has not confirmed exit. The interface remains responsive; retain this window until it exits. No forced kill was issued.", "尚未确认本应用启动的子进程退出。界面仍可响应，请保留窗口等待退出；没有强制杀死进程。")
            case .invalidExecutable: results.stringValue = text("Select an owned, regular, executable ai-engineering-os file without aliases or hard links.", "请选择当前用户拥有、无别名及硬链接的普通 ai-engineering-os 可执行文件。")
            case .launchFailed: results.stringValue = text("The selected core could not start. Check its installation and permissions.", "无法启动所选核心。请检查安装和权限。")
            case .stopped(.timeout): results.stringValue = text("Inspection exceeded its time limit; the child has exited. Preserve the installation and inspect the cause.", "检查超过时限，子进程已退出。请保留安装并检查原因。")
            case .stopped(.cancelled): results.stringValue = text("No project or service operation was requested.", "没有请求项目或服务操作。")
            case .stopped: results.stringValue = text("Diagnostic output could not be safely read. No raw error output is displayed.", "无法安全读取诊断输出，不显示原始错误内容。")
            case .exit(let code): results.stringValue = text("Core returned exit code \(code). Use its trusted diagnostic entry; do not reset state.", "核心返回退出码 \(code)。请使用其可信诊断入口，不要重置状态。")
            case .invalidResponse: results.stringValue = text("The core did not return the required isolated read-only diagnostic contract.", "核心未返回所需的隔离、只读诊断协议。")
            }
            let guidance = InspectionRecoveryGuidance.text(value, language: language)
            if !guidance.isEmpty { results.stringValue += "\n\n" + guidance }
        } else { results.stringValue = "" }
    }
    private func finishVerification(_ code: Int32) {
        verificationExitCode = max(verificationExitCode ?? 0, code)
        // Use ordinary termination first. The existing delegate requests safe
        // cancellation and refuses termination while any owned work remains.
        NSApp.terminate(nil)
        if verificationTerminationTimer == nil {
            verificationTerminationTimer = Timer.scheduledTimer(withTimeInterval:0.2,repeats:true) { [weak self] timer in
                guard let self = self else { timer.invalidate(); return }
                if !self.childBusy && self.phase != .running {
                    timer.invalidate(); self.verificationTerminationTimer = nil
                    NSApp.terminate(nil)
                }
            }
        }
    }
    func applicationWillTerminate(_ notification: Notification) {
        // Reached only after applicationShouldTerminate permits normal shutdown.
        // Verification failures must not look successful to a shell or CI runner.
        if let code = verificationExitCode {
            let saved = UserDefaults.standard.synchronize()
            if code != 0 || !saved { Darwin.exit(code != 0 ? code : 1) }
        }
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if childBusy { plansView.requestStop(); deliveryView.requestStop(); workflowView.requestStop(); setupView.requestStop(); return .terminateCancel }
        if phase == .running { cancellation?.request(); refresh(); return .terminateCancel }
        return .terminateNow
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if childBusy { plansView.requestStop(); deliveryView.requestStop(); workflowView.requestStop(); setupView.requestStop(); return false }
        if phase == .running { cancellation?.request(); refresh(); return false }
        return true
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { window.makeKeyAndOrderFront(nil) }
        return true
    }
}

if CommandLine.arguments.count > 1,
   ["--verify-ui", "--verify-language"].contains(CommandLine.arguments[1]),
   CommandLine.arguments.count != 3 {
    FileHandle.standardError.write(Data("Verification requires one explicit output path.\n".utf8))
    Darwin.exit(2)
}
let application = NSApplication.shared
let delegate = DesktopDelegate()
application.delegate = delegate
application.setActivationPolicy(.regular)
application.run()
