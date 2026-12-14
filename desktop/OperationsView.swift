import AppKit
import CryptoKit

func fileHash(_ data: Data) -> String { SHA256.hash(data: data).map { String(format:"%02x",$0) }.joined() }
func checkedJSON(_ url: URL) throws -> (Data, [String:Any]) {
    guard url.path == url.standardizedFileURL.path, url.resolvingSymlinksInPath().path == url.path,
          let a = try? FileManager.default.attributesOfItem(atPath: url.path),
          a[.type] as? FileAttributeType == .typeRegular,
          (a[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
          (a[.referenceCount] as? NSNumber)?.intValue == 1,
          (a[.size] as? NSNumber)?.intValue ?? Int.max <= 1_048_576 else { throw InspectionError.invalidResponse }
    let raw = try Data(contentsOf: url)
    guard raw.count <= 1_048_576, let value = try JSONSerialization.jsonObject(with: raw) as? [String:Any] else { throw InspectionError.invalidResponse }
    return (raw,value)
}

// One foreground operation, with local views derived from confirmed core responses.
class CorePanel: NSView {
    var language = Language.en { didSet { refresh() } }
    private var generation = 0
    var core: URL? { didSet { if core != oldValue { invalidatePresentation(); projectChanged(); refresh() } } }
    var project: URL? { didSet { if project != oldValue { invalidatePresentation(); projectChanged(); refresh() } } }
    func projectChanged() {}
    private(set) var confirmedResponse: [String:Any]?
    private var disposition: (String,String)?
    private var awaitingOwnedExit = false
    func invalidatePresentation() {
        generation += 1; confirmedResponse = nil; disposition = nil; output.string = ""; status.stringValue = ""
    }
    func notice(_ en:String,_ zh:String) { disposition = (en,zh); renderStatus() }
    func operationBegan() {}
    private func renderStatus() {
        if token != nil {
            if awaitingOwnedExit { status.stringValue = text("The owned helper group is still running or its exit is unconfirmed. Keep this window open; wait for it to settle before readback.","本应用启动的辅助进程组仍在运行或尚未确认退出。请保留窗口，等待安全收尾后再回读。") }
            else { status.stringValue = text("Core working · total unknown · ","核心处理中 · 总量未知 · ") + "\(Int(Date().timeIntervalSince(started)))s" + (token?.reason == nil ? "" : text(" · cancellation requested; waiting for the owned group"," · 已请求取消，正在等待所属进程组")) }
        } else if let message = disposition { status.stringValue = text(message.0,message.1) }
        else { status.stringValue = "" }
    }
    var busyChanged: (() -> Void)?, canBegin: (() -> Bool)?
    let stack = NSStackView(), status = NSTextField(wrappingLabelWithString:""), output = NSTextView()
    private var token: InspectionCancellation?, timer: Timer?, started = Date()
    var busy: Bool { token != nil }
    func text(_ en: String,_ zh: String) -> String { language == .en ? en : zh }
    override init(frame: NSRect) {
        super.init(frame:frame); stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false; addSubview(stack)
        NSLayoutConstraint.activate([stack.leadingAnchor.constraint(equalTo:leadingAnchor,constant:20),stack.trailingAnchor.constraint(equalTo:trailingAnchor,constant:-20),stack.topAnchor.constraint(equalTo:topAnchor,constant:18),stack.bottomAnchor.constraint(lessThanOrEqualTo:bottomAnchor,constant:-12)])
        output.isEditable = false;output.setAccessibilityElement(true);output.setAccessibilityRole(.textArea);output.setAccessibilityLabel("Core result / 核心结果"); output.font = .monospacedSystemFont(ofSize:12,weight:.regular); output.setAccessibilityIdentifier("core-result")
    }
    required init?(coder:NSCoder) { fatalError() }
    func addOutput() {
        let scroll = NSScrollView();scroll.hasVerticalScroller = true;scroll.documentView = output
        stack.addArrangedSubview(status);stack.addArrangedSubview(scroll)
        status.widthAnchor.constraint(equalTo:stack.widthAnchor).isActive = true
        scroll.widthAnchor.constraint(equalTo:stack.widthAnchor).isActive = true;scroll.heightAnchor.constraint(equalToConstant:220).isActive = true
    }
    func addButton(_ en:String,_ selector:Selector,_ id:String) -> NSButton {
        let b = NSButton(title:en,target:self,action:selector);b.bezelStyle = .rounded;b.setAccessibilityIdentifier(id);stack.addArrangedSubview(b);return b
    }
    func pick(available: (() -> Bool)? = nil, _ completion:@escaping (URL)->Void) {
        let permitted = available ?? { !self.busy && self.canBegin?() != false }
        guard permitted(), let window = window else { return }
        let selectedCore = core, selectedProject = project
        let panel = NSOpenPanel();panel.canChooseFiles = true;panel.canChooseDirectories = false;panel.allowsMultipleSelection = false;panel.showsHiddenFiles = true
        panel.beginSheetModal(for:window) { response in if response == .OK,permitted(),self.core == selectedCore,self.project == selectedProject,let url = panel.url { completion(url) } }
    }
    func requestStop() { token?.request(); renderStatus() }
    func run(_ request:CoreRequest, completed: @escaping ([String:Any])->Void = {_ in}) {
        guard !busy,canBegin?() != false,let core = core else { return }
        let context = generation
        confirmedResponse = nil; disposition = nil; output.string = ""; awaitingOwnedExit = false; operationBegan()
        let t = InspectionCancellation();token = t;started = Date();busyChanged?();refresh()
        timer = Timer.scheduledTimer(withTimeInterval:0.2,repeats:true) { _ in self.renderStatus() }
        DispatchQueue.global(qos:.userInitiated).async {
            let result:Result<[String:Any],Error>
            do { result = .success(try CoreInvocation.run(core,request:request,cancellation:t,timeout:request.isEffectful ? 120 : 45)) }
            catch { result = .failure(error) }
            DispatchQueue.main.async {
                func finish() {
                    self.timer?.invalidate();self.timer = nil;self.token = nil;self.awaitingOwnedExit = false;self.busyChanged?();self.refresh()
                    guard self.generation == context else { self.notice("Selection changed; previous result withheld. Read the current project again.","选择已变化，先前结果未应用，请重新读取当前项目。");return }
                    switch result {
                    case .success(let value):
                        self.confirmedResponse = value
                        self.output.string = String(data:(try? JSONSerialization.data(withJSONObject:value,options:[.prettyPrinted,.sortedKeys])) ?? Data(),encoding:.utf8) ?? ""
                        self.notice("Confirmed core response. Review its authority, disposition and next decision.","已收到核心确认响应，请查看权限、结果状态与下一步决策。")
                        completed(value)
                    case .failure(let error):
                        if case InspectionError.rejected(let code)=error {
                            let messages:[String:(String,String)] = ["DESKTOP_TIMEOUT":("The read deadline elapsed; no complete fresh view. Check provider availability and refresh. Preserve pending decision intents and reconcile before resubmitting.","读取已超时，未取得完整的新鲜视图。请检查 provider 可用性并刷新。保留待定决策意图，核对结果后再提交。"),"DESKTOP_INTERRUPTED":("The read was interrupted; no complete fresh view. Preserve pending decisions and reconcile the same operation before another submission.","读取已中断，未取得完整的新鲜视图。请保留待定决策，核对同一操作的结果后再提交。"),"DEPENDENCY":("In Environment, select runtime.prestart from the exact reviewed installation, then choose Inspect core. Preserve pending decisions and read back the same operation before resubmitting.","请在环境中选择确切已审阅安装的 runtime.prestart，然后选择“检查核心”。保留待定决策，再次提交前回读同一操作。"),"LOCAL_INPUT":("Check the project, current plan revision and required fields. Preserve partial local files.","请检查项目、当前计划版本与必填字段，保留局部本地文件。"),"SETUP_CONTEXT":("Check CLI, configured profile and exact local runtime. Task identities cannot apply setup. Preserve pending intents; never blindly retry.","请检查 CLI、已配置 profile 和确切本机运行时。任务身份不能应用配置；保留待定意图，不盲目重试。"),"ADMISSION_OR_DECISION":("Use matching admitted core/configuration and registered project. Invalid identity or a missing exact decision holds this action; never reset state.","请使用匹配的已准入核心、配置与已注册项目。身份无效或缺失确切决策会暂停此操作，请勿重置状态。")]
                            if let m=messages[code] { self.notice(m.0,m.1) }
                            else { let m=Self.nativeRejectionMessage(code); self.notice(m.0,m.1) }
                        } else if t.reason != nil {
                            self.notice("The owned helper group has exited after cancellation or interruption, but its result is unconfirmed. Read back the same operation before retrying; do not submit a new decision or repeat possible effects.","取消或中断后，所属辅助进程组已退出，但操作结果未确认。重试前请回读同一操作；不要提交新决策或重复可能已发生的效果。")
                        } else {
                            self.notice("No confirmed result. Preserve the input and read back the same operation before retrying. Private diagnostics are not displayed.","未取得已确认结果。请保留输入，重试前回读同一操作；不显示私密诊断内容。")
                        }
                    }
                }
                if t.hasRunningChild {
                    self.awaitingOwnedExit = true; self.renderStatus()
                    self.timer?.invalidate()
                    self.timer = Timer.scheduledTimer(withTimeInterval:0.25,repeats:true) { _ in
                        self.renderStatus()
                        if !t.hasRunningChild { finish() }
                    }
                } else { finish() }
            }
        }
    }
    // Do not display raw private diagnostics or infer effects from a reason.
    // Every rejection leaves a visible recovery path in either language.
    static func nativeRejectionMessage(_ code:String) -> (String,String) {
        let recovery = (" Keep the current input and selection. In Environment, select runtime.prestart from the exact reviewed installation and choose Inspect core. Preserve pending decisions and read back the same operation before resubmitting.", " 请保留当前输入与选择。在环境中选择确切已审阅安装的 runtime.prestart，再选择“检查核心”。保留待定决策，再次提交前回读同一操作。")
        let reason:(String,String)
        switch code {
        case "REVIEWED_INSTALLATION_REQUIRED": reason=("A reviewed installation is required.","需要已审阅的安装。")
        case "PRESTART_TIMEOUT": reason=("Installation verification timed out.","安装校验超时。")
        case "INSTALLATION_BINDING_CHANGED": reason=("The installation binding changed.","安装绑定已变化。")
        case "RUNTIME_INVENTORY_CHANGED": reason=("The runtime file inventory changed.","运行时文件清单已变化。")
        case "UNSAFE_RUNTIME_OBJECT": reason=("A runtime object failed verification.","运行时对象未通过校验。")
        case "RUNTIME_CHANGED_DURING_READ": reason=("The runtime changed during verification.","校验期间运行时发生变化。")
        default: reason=("No confirmed result was returned. Private diagnostics are not displayed.","未取得已确认结果；不显示私密诊断内容。")
        }
        return (reason.0+recovery.0,reason.1+recovery.1)
    }
    func refresh() { renderStatus() }
}

final class WorkflowView: CorePanel, NSTextFieldDelegate {
    private var maintenanceToken:InspectionCancellation?, maintenanceTimer:Timer?
    private var maintenanceRead:NSButton!, maintenanceCancel:NSButton!, maintenanceSelect:NSButton!
    private var maintenanceConfig:URL?, maintenanceBinding:[String:String]?
    private let maintenanceStatus=NSTextField(wrappingLabelWithString:"")
    private var maintenancePresentation:(String,String) = ("", "")
    private var maintenanceStarted:Date?, maintenanceCollecting=false
    private func maintenanceNotice(_ en:String,_ zh:String) {
        maintenancePresentation=(en,zh);renderMaintenance()
    }
    private func renderMaintenance() {
        maintenanceStatus.stringValue=text(maintenancePresentation.0,maintenancePresentation.1)
        if let started=maintenanceStarted,maintenanceToken != nil {
            maintenanceStatus.stringValue += " · \(Int(Date().timeIntervalSince(started)))s"
            if maintenanceToken?.reason != nil {
                maintenanceStatus.stringValue += text(" · Helper interruption requested; durable cancellation is unconfirmed"," · 已请求中断辅助进程；持久取消尚未确认")
            }
        }
    }
    override func requestStop() {
        super.requestStop();maintenanceToken?.request();renderMaintenance()
    }
    override var busy:Bool { super.busy || maintenanceToken != nil }
    private func bindMaintenance(_ value:URL,core:URL) throws -> [String:String] {
        let (_,raw)=try checkedJSON(value)
        guard let installation=raw["installation"] as? [String:Any],let prefix=installation["venv"] as? String else{throw InspectionError.invalidResponse}
        // Bind the selected predecessor using the unchanged installed-config
        // checks. The separate control executable may be the reviewed successor.
        var binding=try ConfigurationSelectionMemory.binding(value,core:URL(fileURLWithPath:prefix).appendingPathComponent("bin/ai-engineering-os"))
        try CoreInvocation.validateExecutable(core)
        binding["control_core"]=core.path;binding["control_sha256"]=fileHash(try Data(contentsOf:core))
        return binding
    }
    func useMaintenanceConfiguration(_ value:URL) {
        guard maintenanceToken == nil,let core=core else{return}
        do {maintenanceBinding=try bindMaintenance(value,core:core);maintenanceConfig=value
            maintenanceNotice("Maintenance configuration selected; admission is not implied.","已选择维护配置；这不代表准入。")
        } catch {maintenanceConfig=nil;maintenanceBinding=nil
            maintenanceNotice("Select the exact installed configuration for local maintenance.","请选择本地维护对应的确切已安装配置。")}
        refresh()
    }
    @objc private func selectMaintenanceConfiguration() {
        let selected=maintenanceConfig, binding=maintenanceBinding
        pick(available: { self.maintenanceToken == nil && self.core != nil && self.maintenanceConfig == selected && self.maintenanceBinding == binding }) {self.useMaintenanceConfiguration($0)}
    }
    @objc private func readMaintenance() { maintenanceControl("status") }
    @objc private func cancelMaintenance() { maintenanceControl("cancel") }
    private func maintenanceControl(_ verb:String) {
        // A separate owned control request remains reachable while the normal
        // workflow owns its child. It never cancels that child or waits its lock.
        guard maintenanceToken == nil,let config=maintenanceConfig,let core=core,let binding=maintenanceBinding else{return}
        do {guard try bindMaintenance(config,core:core)==binding else{throw InspectionError.invalidResponse}}
        catch {maintenanceNotice("Maintenance selection changed; reselect before another request.","维护选择已变化；再次请求前请重新选择。");return}
        let token=InspectionCancellation();maintenanceToken=token;maintenanceStarted=Date();maintenanceCollecting=false;busyChanged?();refresh()
        maintenanceTimer=Timer.scheduledTimer(withTimeInterval:0.2,repeats:true){ _ in self.renderMaintenance() }
        maintenanceNotice("Checking local maintenance control…","正在检查本地维护控制…")
        DispatchQueue.global(qos:.userInitiated).async {
            let result:Result<[String:Any],Error>
            do {result = .success(try CoreInvocation.run(core,request:.maintenanceLocal(config,verb),cancellation:token,timeout:15))}
            catch {result = .failure(error)}
            DispatchQueue.main.async {
                func finish() {
                    self.maintenanceTimer?.invalidate();self.maintenanceTimer=nil;self.maintenanceToken=nil;self.maintenanceStarted=nil;self.maintenanceCollecting=false;self.busyChanged?();self.refresh()
                    guard self.maintenanceConfig==config,self.core==core else {
                        self.maintenanceNotice("Selection changed; refresh local maintenance status.","选择已变化，请刷新本地维护状态。");return
                    }
                    guard token.reason == nil else {
                        self.maintenanceNotice("Helper interrupted; maintenance disposition is unconfirmed. Read local status before another action.","辅助进程已中断；维护结果尚未确认。再次操作前请读取本地状态。");return
                    }
                    switch result {
                    case .success(let value):
                        let label=WorkflowPresentation.maintenance(value)
                        self.maintenanceNotice(label.0,label.1)
                    case .failure:
                        self.maintenanceNotice("No confirmed control result. Refresh status before another request; a cancellation request is not cleanup confirmation.","控制结果未确认。再次请求前请刷新状态；请求取消不代表清理已完成。")
                    }
                }
                if token.hasRunningChild {
                    self.maintenanceNotice("Control result unconfirmed; collecting the owned helper. Do not repeat the request.","控制结果未确认；正在收集所属辅助进程。请勿重复请求。")
                    self.maintenanceTimer?.invalidate();self.maintenanceCollecting=true
                    self.maintenanceTimer=Timer.scheduledTimer(withTimeInterval:0.25,repeats:true){ _ in self.renderMaintenance();if !token.hasRunningChild {finish()} }
                } else {finish()}
            }
        }
    }

    private enum Summary {
        case status([String:Any]), operationPrepared, bindingPrepared, registered, registrationPrepared
        case decision(String), formal(String,String)
    }
    private var summaryState:Summary?
    private var statusSnapshot:[String:Any]?
    private var selectionMemory=ConfigurationSelectionMemory(.standard)
    private var selectionBinding:[String:String]?
    private var selectionNotice:(String,String)?
    convenience init(frame:NSRect,preferences:UserDefaults) { self.init(frame:frame);selectionMemory=ConfigurationSelectionMemory(preferences) }
    func restoreConfigurationSelection() {
        guard !busy,canBegin?() != false,let core=core,selectionMemory.hasSelection else{return}
        do {
            if let url=try selectionMemory.restore(core:core) {
                config=url;selectionBinding=try ConfigurationSelectionMemory.binding(url,core:core)
                selectionNotice=("Configuration selection restored; admission is checked by the core on each operation.","已恢复配置选择；每次操作仍由核心检查准入。")
            }
        } catch {
            config=nil;selectionBinding=nil;selectionMemory.forget()
            selectionNotice=("Saved configuration/core changed or is unavailable. Reselect the exact configuration; history is retained.","保存的配置或核心已变化或不可用。请重新选择确切配置；历史保留不变。")
        }
        refresh()
    }
    private func validateSelection() -> Bool {
        guard let config=config,let core=core else{return false}
        do {
            if let binding=selectionBinding {
                guard try ConfigurationSelectionMemory.binding(config,core:core)==binding else{throw InspectionError.invalidResponse}
            } else { _ = try checkedJSON(config) }
            return true
        } catch {
            self.config=nil;selectionBinding=nil;selectionMemory.forget();invalidatePresentation();projectChanged()
            selectionNotice=("Configuration/core changed or is unavailable. Reselect before continuing; saved plans and intents are retained.","配置或核心已变化或不可用。继续前请重新选择；已保存的计划和意图保留不变。")
            refresh();return false
        }
    }
    override func run(_ request:CoreRequest,completed:@escaping ([String:Any])->Void = {_ in}) {
        switch request {
        case .workflowStatus,.workflowPrepare,.workflowTyped,.native,.diagnose:guard validateSelection() else{return}
        default:break
        }
        super.run(request,completed:completed)
    }
    private func selectedHandoff() {
        handoff=nil;handoffHash=nil
        guard let root=project,let value=statusSnapshot,let id=requests.selectedItem?.representedObject as? String,
              let row=(value["requests"] as? [[String:Any]])?.first(where:{$0["request_id"] as? String==id}),
              row["review"] as? String=="INDEPENDENT_HANDOFF_CAPTURED",
              let h=row["handoff"] as? [String:Any],let hash=h["sha256"] as? String,
              hash.count==64,hash.allSatisfy({"0123456789abcdef".contains($0)}) else{return}
        let file=root.appendingPathComponent(".ai/bridge/outbox/handoffs/"+hash+".md")
        if file.resolvingSymlinksInPath().path==file.path,let bytes=try? Data(contentsOf:file),bytes.count<=1_048_576,fileHash(bytes)==hash {handoff=file;handoffHash=hash}
    }
    override func operationBegan() { handoff=nil;handoffHash=nil;statusSnapshot=nil; summaryState = nil; summary.stringValue = "" }
    private func renderSummary() {
        switch summaryState {
        case .status(let value):
            summary.stringValue = WorkflowPresentation.summary(value,selected:requests.selectedItem?.representedObject as? String,language:language)
            for (index,item) in requests.itemArray.enumerated() {
                if let id=item.representedObject as? String,let row=((value["requests"] as? [[String:Any]] ?? [])+(value["drafts"] as? [[String:Any]] ?? [])).first(where:{$0["request_id"] as? String==id}) {
                    item.title=String(index+1)+" · "+WorkflowPresentation.title(row,language)+" · "+String(id.prefix(8))
                }
            }
        case .operationPrepared: summary.stringValue = text("Exact operation prepared. Review the next confirmation before submission; preparation has no business effect.","已生成确切操作。提交前请审阅下一确认框；准备本身无业务效果。")
        case .bindingPrepared: summary.stringValue = text("Review this exact binding, then record a separate member decision here or reuse an existing matching decision. Recording a decision does not submit business work.","请审阅确切绑定，然后在此记录独立成员决策，或复用匹配的现有决策。记录决策不会提交业务工作。")
        case .registered: summary.stringValue = text("This exact project is already registered. Read its drafts and requests; no registration is repeated.","当前确切项目已注册，请读取草稿与请求；不重复注册。")
        case .registrationPrepared: summary.stringValue = text("Review registration/promotion separately. No business issue or execution has been created.","请单独审阅注册/升级决策；尚未创建业务事项或执行。")
        case .decision(let disposition): summary.stringValue = disposition == "CONFIRMED" ? text("Member decision read back exactly. Review the separate operation submission next.","成员决策已确切回读；下一步请单独审阅操作提交。") : text("Decision outcome unknown. Repeat only this same confirmation to read back the same intent; no new write is allowed.","决策结果未知。仅重复相同确认以回读同一意图；不允许重新写入。")
        case .formal(let root,let id): summary.stringValue = text("Confirmed formal project: ","已确认正式项目：") + root + "\n" + id + text("\nSelect this returned root to plan/draft, preview, then approve publication and execution separately.","\n请选择返回的根目录以计划/保存草稿、预览，再分别批准发布与执行。")
        case nil: summary.stringValue = ""
        }
        for item in decisions.itemArray { if let hash = item.representedObject as? String { item.title = text("Genuine member decision · ","真实成员决策 · ") + String(hash.prefix(16)) } }
    }
    private let requests = NSPopUpButton(), actions = NSPopUpButton(), decisions = NSPopUpButton(), summary = NSTextField(wrappingLabelWithString:"")
    private let existingProjects = NSPopUpButton(), formalFolder = NSTextField()
    private var existingButton:NSButton!, registerButton:NSButton!, promoteButton:NSButton!, confirmButton:NSButton!
    private var prepared:[String:Any]?, preparedFields:[String:String]=[:], preparedConfigHash:String?, planFields:[String:String]=[:]
    private var preparedDecision:String?
    // Popup rebuilding does not send target/action. Bind the displayed selection
    // independently of those manual notifications, including confirmation time.
    @discardableResult private func selectExact(_ value:String?,in menu:NSPopUpButton)->Bool {
        let matches=menu.itemArray.filter { value != nil && $0.representedObject as? String == value }
        guard matches.count==1 else {menu.select(nil);return false}
        menu.select(matches[0]);return true
    }
    private var preparedSelectionMatches:Bool {
        guard let id=preparedFields["request-id"] else{return true} // registration or explicit JSON entry
        guard requests.selectedItem?.representedObject as? String == id,
              requests.itemArray.filter({$0.representedObject as? String == id}).count==1,
              preparedFields["action"]==chosenAction else{return false}
        guard let decision=preparedDecision else{return true}
        return decisions.selectedItem?.representedObject as? String == decision &&
            decisions.itemArray.filter({$0.representedObject as? String == decision}).count==1
    }
    private func clearPreparation() {
        prepared=nil;preparedFields=[:];preparedConfigHash=nil;preparedDecision=nil;input=nil;operationRoot=nil
    }
    var useReturnedProject:((URL)->Void)?
    private var returnedProject:URL?
    private var returnedButton:NSButton!
    private var operationRoot:URL?
    private var readButton:NSButton!, prepareButton:NSButton!, decisionButton:NSButton!
    private var config: URL?, input: URL?, draftID: String?, registration: URL?, planningRef = "EXPLICIT_LOCAL_PREVIEW", handoff:URL?, handoffHash:String?
    private let selectionLabel = NSTextField(wrappingLabelWithString:"")
    private let explanation = NSTextField(wrappingLabelWithString:""), paths = NSTextField(wrappingLabelWithString:"")
    private var configButton:NSButton!, inputButton:NSButton!, draftButton:NSButton!, inspectButton:NSButton!, submitButton:NSButton!, stopButton:NSButton!, registrationButton:NSButton!, previewButton:NSButton!, handoffButton:NSButton!
    override init(frame:NSRect) {
        super.init(frame:frame);stack.addArrangedSubview(explanation)
        configButton = addButton("",#selector(selectConfig),"workflow-config")
        selectionLabel.setAccessibilityIdentifier("workflow-selection-notice");stack.addArrangedSubview(selectionLabel);selectionLabel.widthAnchor.constraint(equalTo:stack.widthAnchor).isActive=true
        readButton = addButton("",#selector(readProject),"workflow-read")
        requests.setAccessibilityIdentifier("workflow-requests");actions.setAccessibilityIdentifier("workflow-actions");decisions.setAccessibilityIdentifier("workflow-decisions")
        actions.addItems(withTitles:["Publication / 发布","Bind execution decision / 绑定执行决策","Execute / 执行","Capture handoff / 采集交接"])
        stack.addArrangedSubview(requests)
        summary.setAccessibilityIdentifier("workflow-summary");stack.addArrangedSubview(summary);summary.widthAnchor.constraint(equalTo:stack.widthAnchor).isActive = true
        for v in [actions,decisions] {stack.addArrangedSubview(v)}
        prepareButton = addButton("",#selector(prepareAction),"workflow-prepare")
        decisionButton = addButton("",#selector(prepareDecision),"workflow-decision")
        confirmButton = addButton("",#selector(confirmDecision),"workflow-confirm-decision")
        existingButton = addButton("",#selector(existingProjectsRead),"workflow-existing")
        existingProjects.setAccessibilityIdentifier("workflow-existing-projects");stack.addArrangedSubview(existingProjects)
        registerButton = addButton("",#selector(prepareRegistration),"workflow-register")
        formalFolder.delegate=self;existingProjects.target=self;existingProjects.action=#selector(selectionChanged)
        formalFolder.placeholderString="Formal project folder / 正式项目文件夹";formalFolder.setAccessibilityIdentifier("workflow-formal-folder")
        (NSAccessibility.unignoredDescendant(of:formalFolder) as? NSAccessibilityProtocol)?.setAccessibilityLabel("Formal project folder / 正式项目文件夹")
        stack.addArrangedSubview(formalFolder)
        promoteButton = addButton("",#selector(preparePromotion),"workflow-promote")
        actions.target=self;actions.action=#selector(selectionChanged)
        requests.target=self;requests.action=#selector(selectionChanged)
        decisions.target=self;decisions.action=#selector(decisionChanged)
        inputButton = addButton("",#selector(selectInput),"workflow-input")
        stack.addArrangedSubview(paths)
        draftButton = addButton("",#selector(draft),"workflow-draft")
        registrationButton = addButton("",#selector(selectRegistration),"workflow-registration")
        previewButton = addButton("",#selector(preview),"workflow-preview")
        inspectButton = addButton("",#selector(inspect),"workflow-status")
        submitButton = addButton("",#selector(submit),"workflow-submit")
        stopButton = addButton("",#selector(cancel),"workflow-cancel")
        maintenanceSelect=addButton("",#selector(selectMaintenanceConfiguration),"maintenance-local-configuration")
        maintenanceRead=addButton("",#selector(readMaintenance),"maintenance-local-status")
        maintenanceCancel=addButton("",#selector(cancelMaintenance),"maintenance-local-cancel")
        maintenanceStatus.setAccessibilityIdentifier("maintenance-local-result")
        stack.addArrangedSubview(maintenanceStatus)
        maintenanceStatus.widthAnchor.constraint(equalTo:stack.widthAnchor).isActive=true

        handoffButton = addButton("",#selector(openHandoff),"workflow-handoff")
        returnedButton=addButton("",#selector(selectReturnedProject),"workflow-returned-project")
        stack.removeArrangedSubview(handoffButton);handoffButton.removeFromSuperview();stack.insertArrangedSubview(handoffButton,at:stack.arrangedSubviews.firstIndex(of:summary)!+1)
        let details=NSTextField(labelWithString:"");details.setAccessibilityIdentifier("workflow-details-label");stack.addArrangedSubview(details)
        addOutput();for v in [explanation,paths] { v.widthAnchor.constraint(equalTo:stack.widthAnchor).isActive = true };refresh()
    }
    required init?(coder:NSCoder) { fatalError() }
    override func projectChanged() { statusSnapshot=nil;if config != nil {_ = validateSelection()};summaryState=nil;clearPreparation();returnedProject=nil;planFields=[:];existingProjects.removeAllItems();draftID = nil;handoff = nil;handoffHash = nil;registration = nil;requests.removeAllItems();decisions.removeAllItems();summary.stringValue="";refresh() }
    func fromPlan(_ id:String,_ revision:Int,_ hash:String) {
        guard !busy,canBegin?() != false,let root = project else { return }
        planFields=["plan-id":id,"revision":String(revision),"spec-sha256":hash]
        run(.planRequest(root,id,revision,hash)) { value in self.draftID = value["request_id"] as? String;self.planningRef = value["planning_reference"] as? String ?? "EXPLICIT_LOCAL_PREVIEW";self.refresh() }
    }
    @objc private func readProject() {
        guard !busy,canBegin?() != false,let config=config,let root=project else{return}
        let selectedRequest=requests.selectedItem?.representedObject as? String
        run(.workflowStatus(config,root)) { value in
            self.requests.removeAllItems();self.handoff=nil;self.handoffHash=nil;var seen=Set<String>()
            for row in (value["requests"] as? [[String:Any]] ?? []) + (value["drafts"] as? [[String:Any]] ?? []) {
                guard let id=row["request_id"] as? String else{continue}
                if seen.insert(id).inserted {self.requests.addItem(withTitle:String(self.requests.numberOfItems+1)+" · "+WorkflowPresentation.title(row,self.language)+" · "+String(id.prefix(8)));self.requests.lastItem?.representedObject=id}

            }
            if selectedRequest != nil {self.selectExact(selectedRequest,in:self.requests)}
            if !self.preparedSelectionMatches {
                self.clearPreparation();self.decisions.removeAllItems()
                self.notice("Selection is no longer available. Select a request and prepare it again.","原选择已不可用。请选择请求并重新准备。")
            }
            self.statusSnapshot=value;self.summaryState = .status(value);self.selectedHandoff()
            self.notice("Read-only snapshot received. Current readiness and authority are not inferred.","已收到只读快照；不据此推断当前就绪状态或权限。")
            self.refresh()
        }
    }
    private var chosenAction:String { ["publish","bind-execution","execute","capture"][max(0,actions.indexOfSelectedItem)] }
    private func prepare(_ decision:String?) {
        guard !busy,canBegin?() != false,let config=config,let root=project,let id=requests.selectedItem?.representedObject as? String else{return}
        let action=chosenAction
        guard let (bytes,_)=try? checkedJSON(config) else{return}
        let selectedDecision=decision ?? decisions.selectedItem?.representedObject as? String
        clearPreparation();preparedFields=["request-id":id,"action":action];preparedConfigHash=fileHash(bytes);preparedDecision=decision
        run(.workflowPrepare(config,root,id,action,decision)) { value in
            self.prepared=value;self.operationRoot=root
            self.decisions.removeAllItems()
            let choices=value["decisions"] as? [[String:Any]] ?? []
            for row in choices {
                self.decisions.addItem(withTitle:self.text("Genuine member decision · ","真实成员决策 · ")+String((row["sha256"] as? String ?? "").prefix(16)));self.decisions.lastItem?.representedObject=row["sha256"]
            }
            if selectedDecision != nil {self.selectExact(selectedDecision,in:self.decisions)}
            // NSPopUpButton can coalesce identical titles; ambiguity must be
            // checked in the response, before relying on the displayed menu.
            guard self.preparedSelectionMatches,
                  decision == nil || choices.filter({$0["sha256"] as? String == decision}).count==1 else {
                self.decisions.select(nil)
                self.clearPreparation();self.summaryState=nil
                self.notice("Selection changed or is no longer available. Prepare the current selection again.","选择已更改或不可用。请重新准备当前选择。")
                self.refresh();return
            }
            if let path=value["input_path"] as? String {self.input=URL(fileURLWithPath:path);self.summaryState = .operationPrepared}
            else {self.summaryState = .bindingPrepared}
            self.refresh()
        }
    }
    @objc private func prepareAction(){prepare(nil)}
    @objc private func prepareDecision(){if let hash=decisions.selectedItem?.representedObject as? String{prepare(hash)}}
    @objc private func selectionChanged(){guard !busy,canBegin?() != false else{return};
        let snapshot=statusSnapshot
        invalidatePresentation();clearPreparation();decisions.removeAllItems();returnedProject=nil
        if let value=snapshot {summaryState = .status(value);output.string=String(data:(try? JSONSerialization.data(withJSONObject:value,options:[.prettyPrinted,.sortedKeys])) ?? Data(),encoding:.utf8) ?? ""}
        else {summaryState=nil}
        selectedHandoff();refresh()
    }
    @objc private func decisionChanged(){guard !busy,canBegin?() != false else{return};invalidatePresentation();summaryState=nil;clearPreparation();refresh()}
    func controlTextDidChange(_ obj:Notification) { selectionChanged() }
    @objc private func existingProjectsRead(){
        guard !busy,canBegin?() != false,let config=config,let root=project else{return}
        clearPreparation()
        run(.workflowTyped(config,root,"projects",[:])) { v in
            self.existingProjects.removeAllItems()
            for row in v["choices"] as? [[String:Any]] ?? [] {self.existingProjects.addItem(withTitle:"\(row["title"] ?? "")");self.existingProjects.lastItem?.representedObject=row["project_id"]}
            if v["registered"] as? Bool == true {self.summaryState = .registered}
            self.refresh()
        }
    }
    private func registrationPrepare(_ fields:[String:String]){
        guard !busy,canBegin?() != false,let config=config,let root=project,let (bytes,_)=try? checkedJSON(config) else{return}
        clearPreparation();preparedFields=fields;preparedConfigHash=fileHash(bytes)
        run(.workflowTyped(config,root,"registration",fields)) {v in
            self.prepared=v
            if let action=v["action"] as? String {self.preparedFields["action"]=action}
            if let path=v["root"] as? String {self.operationRoot=URL(fileURLWithPath:path)}
            self.summaryState = .registrationPrepared
            self.refresh()
        }
    }
    @objc private func prepareRegistration(){if let id=existingProjects.selectedItem?.representedObject as? String{registrationPrepare(["project-id":id])}}
    @objc private func preparePromotion(){
        guard !planFields.isEmpty,!formalFolder.stringValue.isEmpty else{return}
        var fields=planFields;fields["folder"]=formalFolder.stringValue;registrationPrepare(fields)
    }
    @objc private func confirmDecision(){
        guard !busy,canBegin?() != false,preparedSelectionMatches,let config=config,let root=project,let core=core,let value=prepared,let hash=value["binding_sha256"] as? String,let configHash=preparedConfigHash,let window=window else{return}
        let fields=preparedFields
        guard let action=fields["action"],["publish","bind-execution","register","promote"].contains(action) else{return}
        let effects:[String:(String,String)]=[
          "publish":("Authorize one exact request to be published as Backlog; execution is a separate decision.","授权将一个确切请求发布到 Backlog；执行仍需独立决策。"),
          "bind-execution":("Authorize execution of this exact published request by the configured engineering squad.","授权已配置工程团队执行这个确切的已发布请求。"),
          "register":("Authorize linking this exact existing project and directory resource. No business issue is created.","授权绑定这个确切的现有项目与目录资源；不创建业务事项。"),
          "promote":("Authorize creating this formal project from the exact approved idea materials. Publication and execution remain separate.","授权根据确切批准的想法材料创建正式项目；发布和执行仍需独立决策。")]
        let effect=effects[action]!
        let alert=NSAlert();alert.messageText=text("Record this separate member decision?","记录这个独立的成员决策？")
        alert.informativeText=text(effect.0,effect.1)+"\n"+(operationRoot?.path ?? root.path)+"\nSHA-256: "+hash+"\n"+text("Posts one exact decision as the configured authenticated member. Planning approval alone is not authority. Submission is a later confirmation; response loss holds this same intent.","使用配置的真实成员身份记录一个确切决策。计划批准本身不是业务权限。提交需稍后单独确认；响应丢失时保留同一意图。")
        alert.addButton(withTitle:text("Record decision","记录决策"));alert.addButton(withTitle:text("Back","返回"))
        alert.beginSheetModal(for:window){response in
            guard response == .alertFirstButtonReturn,self.preparedSelectionMatches,self.config==config,self.project==root,self.core==core,self.prepared?["binding_sha256"] as? String==hash,self.preparedFields==fields else{return}
            var args=fields;args["confirm-binding-sha256"]=hash;args["config-sha256"]=configHash
            self.run(.workflowTyped(config,root,"decide",args)){v in
                if let path=v["input_path"] as? String {self.input=URL(fileURLWithPath:path)}
                self.summaryState = .decision(v["disposition"] as? String ?? "UNKNOWN")
                self.refresh()
            }
        }
    }
    @objc private func selectRegistration() { pick { self.invalidatePresentation();self.summaryState=nil;self.registration = $0;self.refresh() } }
    @objc private func preview() {
        guard let registration = registration,let root = project,let id = draftID else { return }
        do {
            let (_,raw) = try checkedJSON(registration);let record = raw["result"] as? [String:Any] ?? raw
            guard record["root"] as? String == root.path,let projectID = record["project_id"] as? String else { throw InspectionError.invalidResponse }
            run(.projectPreview(root,id,projectID,planningRef))
        } catch { notice("Choose the actual registration result for this exact project root.","请选择与当前项目根目录完全对应的实际注册结果。") }
    }
    @objc private func openHandoff() {
        guard let handoff = handoff, handoff.resolvingSymlinksInPath().path == handoff.path,let data = try? Data(contentsOf:handoff),data.count <= 1_048_576,fileHash(data) == handoffHash else { return };NSWorkspace.shared.open(handoff)
    }
    func useConfiguration(_ value:URL){
        guard !busy,canBegin?() != false,let core=core else{return}
        do {
            let (_,raw)=try checkedJSON(value)
            guard let schema=raw["schema_version"] as? Int,[2,3,4].contains(schema),raw["service"] is [String:Any],raw["deployment"] is [String:Any] else{throw InspectionError.invalidResponse}
            let binding = schema==4 ? try ConfigurationSelectionMemory.binding(value,core:core) : nil
            config=nil;selectionBinding=nil;invalidatePresentation();projectChanged()
            config=value;selectionBinding=binding
            if binding != nil {try selectionMemory.remember(value,core:core);selectionNotice=("Selection remembered for this exact core and file. This is not admission or approval.","已记住此核心与文件的确切选择。这不代表准入或批准。")}
            else {selectionMemory.forget();selectionNotice=("Selected for this session; this older configuration has no restorable installed-core binding.","已在本次会话中选择；旧配置不具有可恢复的安装核心绑定。")}
        } catch {
            config=nil;selectionBinding=nil;selectionMemory.forget();invalidatePresentation();projectChanged()
            selectionNotice=("Invalid or mismatched local configuration. Reselect the exact file and core.","本地配置无效或不匹配。请重新选择确切文件与核心。")
        }
        refresh()
    }
    @objc private func selectConfig() { pick { self.useConfiguration($0) } }
    @objc private func selectReturnedProject(){if !busy,let root=returnedProject{useReturnedProject?(root)}}
    @objc private func selectInput() { pick { self.selectionChanged();self.input = $0;self.draftID = nil;self.refresh() } }
    @objc private func draft() { guard !busy,canBegin?() != false else{return};if let input = input,let root = project { if draftID == nil { draftID = UUID().uuidString.lowercased() };run(.draft(root,input,draftID!)) { value in self.draftID = value["request_id"] as? String;self.refresh() } } }
    @objc private func inspect() { if let config = config { run(.diagnose(config)) } }
    @objc private func cancel() { requestStop() }
    @objc private func submit() {
        guard !busy,preparedSelectionMatches,let config = config,let input = input,let selectedProject = operationRoot ?? project,let window = window else { return }
        do {
            let (configBytes,c) = try checkedJSON(config), (inputBytes,op) = try checkedJSON(input)
            guard let verb = op["operation"] as? String,["publish","bind-execution","execute","capture","promote","register-project","register","inspect"].contains(verb),
                  let ref = c["deployment"] as? [String:Any],let path = ref["path"] as? String else { throw InspectionError.invalidResponse }
            let (deploymentBytes,deployment) = try checkedJSON(URL(fileURLWithPath:path))
            guard ref["sha256"] as? String == fileHash(deploymentBytes) else { throw InspectionError.invalidResponse }
            let fresh = c["fresh_setup"] != nil
            guard let base = deployment[fresh ? "operation_root" : "system"] as? String,input.path.hasPrefix(base + "/") else { throw InspectionError.invalidResponse }
            let relative = String(input.path.dropFirst(base.count+1))
            let reviewedProject = project, reviewedCore = core
            let alert = NSAlert();alert.messageText = text("Submit this exact native operation?","提交这个确切的原生操作？")
            alert.informativeText = "\(verb)\n\(input.path)\nSHA-256: \(fileHash(inputBytes))\n" + text("Planning approval gives no business authority. The core must verify genuine decisions, independent admission and current identity. Submission may serialize and resume its owned service. Cancellation does not erase possible effects.","计划批准不授予业务权限。核心仍须验证真实决策、独立准入与当前身份；提交可能串行停止并恢复其服务。取消不会抹去可能发生的效果。")
            alert.addButton(withTitle:text("Submit to reviewed core","提交给已审阅核心"));alert.addButton(withTitle:text("Back","返回"))
            alert.beginSheetModal(for:window) { response in
                guard response == .alertFirstButtonReturn,self.preparedSelectionMatches,self.config == config,self.input == input,self.project == reviewedProject,self.core == reviewedCore else { return }
                self.run(.native(config,verb,relative,fileHash(inputBytes),fileHash(configBytes),selectedProject)) { value in
                    let record = value["result"] as? [String:Any] ?? value
                    if verb == "register-project",let root=record["root"] as? String,let id=record["project_id"] as? String {
                        self.returnedProject=URL(fileURLWithPath:root)
                        self.summaryState = .formal(root,id)
                    }
                    if verb == "capture",let root = self.project,record["root"] as? String == root.path,
                       let rel = record["body_relative"] as? String, rel.hasPrefix(".ai/bridge/outbox/handoffs/"),!rel.split(separator:"/").contains(".."),
                       let digest = (record["handoff"] as? [String:Any])?["sha256"] as? String {
                        let file = root.appendingPathComponent(rel)
                        if file.resolvingSymlinksInPath().path == file.path,let data = try? Data(contentsOf:file), data.count <= 1_048_576,fileHash(data) == digest { self.handoff = file; self.handoffHash = digest }
                    };self.refresh()
                }
            }
        } catch { notice("Invalid input/config binding. Choose the exact prepared native files.","输入与配置绑定无效，请选择确切准备的原生文件。") }
    }
    override func refresh() {
        renderMaintenance()
        super.refresh(); guard configButton != nil else { return };renderSummary()
        if let label=stack.arrangedSubviews.first(where:{$0.accessibilityIdentifier()=="workflow-details-label"}) as? NSTextField {label.stringValue=text("Details · full IDs, bindings, classifications and JSON","详情 · 完整标识、绑定、分类与 JSON")}
        let labels=[text("Publication","发布"),text("Bind execution decision","绑定执行决策"),text("Execute","执行"),text("Capture handoff","采集交接")]
        for (index,item) in actions.itemArray.enumerated() {item.title=labels[index]}
        formalFolder.placeholderString=text("Formal project folder","正式项目文件夹")
        for item in [requests,actions,decisions,existingProjects] { item.isEnabled = !busy };formalFolder.isEnabled = !busy
        explanation.stringValue = text("Read this project with the matching core and configuration. Publication and execution require separate decisions. Full evidence and advanced inputs remain below.","使用匹配的核心与配置读取当前项目。发布和执行需要独立决策。下方保留完整证据与高级输入。")
        readButton.title=text("Read project, runs and handoff","读取项目、运行与交接");prepareButton.title=text("Prepare selected action / discover decisions","准备所选操作 / 读取决策");decisionButton.title=text("Use selected genuine decision","使用所选真实决策")
        readButton.isEnabled = !busy && config != nil && project != nil && core != nil
        prepareButton.isEnabled = readButton.isEnabled && requests.selectedItem != nil
        decisionButton.isEnabled = prepareButton.isEnabled && decisions.selectedItem != nil

        returnedButton.title=text("Select returned formal project","选择返回的正式项目");returnedButton.isEnabled = !busy && returnedProject != nil
        confirmButton.title=text("Review and record separate decision…","审阅并记录独立决策…")
        existingButton.title=text("Find / reuse existing project","查找 / 复用现有项目")
        registerButton.title=text("Prepare selected project registration","准备所选项目注册")
        promoteButton.title=text("Prepare idea promotion from selected plan","从所选计划准备想法升级")
        confirmButton.isEnabled = !busy && preparedSelectionMatches && prepared?["binding_sha256"] != nil && preparedConfigHash != nil
        existingButton.isEnabled=readButton.isEnabled
        registerButton.isEnabled=readButton.isEnabled && existingProjects.numberOfItems>0
        promoteButton.isEnabled=readButton.isEnabled && !planFields.isEmpty
        configButton.title = text("Choose reviewed configuration…","选择已审阅配置…");inputButton.title = text("Choose discussion / operation JSON…","选择讨论 / 操作 JSON…")
        draftButton.title = text("Save inert project draft","保存惰性项目草稿");inspectButton.title = text("Read native diagnosis / status","读取原生诊断 / 状态")
        submitButton.title = text("Review native operation…","审阅原生操作…");stopButton.title = text("Request cancellation","请求取消")
        registrationButton.title = text("Choose returned project registration…","选择返回的项目注册结果…");previewButton.title = text("Prepare inert publication preview","准备惰性发布预览");handoffButton.title = text("Read handoff","查看交接")
        registrationButton.isEnabled = !busy;previewButton.isEnabled = !busy && registration != nil && draftID != nil;handoffButton.isEnabled = !busy && handoff != nil
        selectionLabel.stringValue=selectionNotice.map{text($0.0,$0.1)} ?? text("Select an exact configuration; selection gives no authority.","请选择确切配置；选择本身不授予权限。")
        paths.stringValue = (selectionNotice.map{text($0.0,$0.1)+"\n"} ?? "") + (config?.path ?? text("No native configuration","未选择原生配置")) + "\n" + (input?.path ?? text("No input selected","未选择输入"))
        for b in [configButton,inputButton,draftButton,inspectButton,submitButton] { b?.isEnabled = !busy }
        draftButton.isEnabled = !busy && input != nil && project != nil && core != nil
        inspectButton.isEnabled = !busy && config != nil && core != nil;submitButton.isEnabled = !busy && preparedSelectionMatches && config != nil && input != nil && core != nil;stopButton.isEnabled = busy
        maintenanceSelect.title=text("Select maintenance configuration","选择维护配置")
        maintenanceSelect.isEnabled = maintenanceToken == nil && core != nil
        maintenanceRead.title=text("Local maintenance status","本地维护状态")
        maintenanceCancel.title=text("Cancel forward maintenance","取消后续升级操作")
        maintenanceRead.isEnabled = maintenanceToken == nil && maintenanceConfig != nil && core != nil
        maintenanceCancel.isEnabled = maintenanceRead.isEnabled

    }
}

final class SetupView: CorePanel, NSTextFieldDelegate {
    private var codex:URL?, codexResult:[String:Any]?
    private var codexSelect:NSButton!,codexInspect:NSButton!
    private let codexLabel=NSTextField(wrappingLabelWithString:"")
    private var cli:URL?, snapshot:[String:Any]?, proposal:[String:Any]?, proposalHash:String?
    private var snapshotProfile:String?
    private let workspaces = NSPopUpButton()
    private let profile = NSTextField(), squads = NSPopUpButton(), mode = NSPopUpButton(), runtimes = NSPopUpButton(), frontend = NSPopUpButton(), newName = NSTextField(), model = NSTextField(), thinking = NSTextField(), explanation = NSTextField(wrappingLabelWithString:"")
    private var selectButton:NSButton!, discoverButton:NSButton!, proposalButton:NSButton!, applyButton:NSButton!, cancelButton:NSButton!, createButton:NSButton!
    override init(frame:NSRect) {
        super.init(frame:frame);stack.addArrangedSubview(explanation)
        codexSelect=addButton("",#selector(selectCodex),"setup-codex-select")
        codexInspect=addButton("",#selector(inspectCodex),"setup-codex-inspect")
        codexLabel.setAccessibilityIdentifier("setup-codex-result");stack.addArrangedSubview(codexLabel)
        selectButton = addButton("",#selector(selectCLI),"setup-cli")
        profile.delegate=self
        profile.placeholderString = "Explicit CLI profile (optional / 可选)";profile.setAccessibilityIdentifier("setup-profile");stack.addArrangedSubview(profile)
        discoverButton = addButton("",#selector(discover),"setup-discover");workspaces.setAccessibilityIdentifier("setup-workspace");workspaces.target=self;workspaces.action=#selector(workspaceChanged);stack.addArrangedSubview(workspaces);stack.addArrangedSubview(squads);stack.addArrangedSubview(mode)
        proposalButton = addButton("",#selector(propose),"setup-propose");applyButton = addButton("",#selector(apply),"setup-apply");cancelButton = addButton("",#selector(cancel),"setup-cancel")
        for (field,label,id) in [(newName,"New squad name / 新团队名称","setup-new-name"),(model,"Explicit model; empty = runtime default / 模型，空为默认","setup-model"),(thinking,"Explicit effort; empty = default / 思考级别，空为默认","setup-thinking")] {
            field.delegate=self;field.placeholderString = label;(NSAccessibility.unignoredDescendant(of:field) as? NSAccessibilityProtocol)?.setAccessibilityLabel(label);field.setAccessibilityIdentifier(id);stack.addArrangedSubview(field)
        }
        runtimes.setAccessibilityIdentifier("setup-runtime");frontend.setAccessibilityIdentifier("setup-frontend")
        frontend.addItems(withTitles:["Codex Local","Chat","Work Local","Work Cloud","dots"])
        stack.addArrangedSubview(runtimes);stack.addArrangedSubview(frontend)
        createButton = addButton("",#selector(createProposal),"setup-create-proposal")
        mode.addItems(withTitles:["Reuse / 复用","Recommended concurrency / 推荐并发设置"])
        for item in [squads,mode,runtimes,frontend] { item.target=self;item.action=#selector(proposalInputChanged) }
        addOutput();explanation.widthAnchor.constraint(equalTo:stack.widthAnchor).isActive = true;refresh()
    }
    required init?(coder:NSCoder) { fatalError() }
    private var selectedProfile:String? { profile.stringValue.isEmpty ? nil : profile.stringValue }
    func useCodex(_ url:URL){guard !busy,canBegin?() != false else{return};if codex != url {codex=url;codexResult=nil;invalidateProposal()};refresh()}
    @objc private func selectCodex(){pick{self.useCodex($0)}}
    @objc private func inspectCodex(){guard let codex=codex else{return};run(.codexVersion(codex)){self.codexResult=$0;self.refresh()}}
    func useCLI(_ url:URL) { guard !busy,canBegin?() != false else{return};if cli != url {cli=url;clearDiscovery()};refresh() }
    private func invalidateProposal() { invalidatePresentation();proposal=nil;proposalHash=nil }
    private func clearDiscovery() { invalidateProposal();snapshot=nil;snapshotProfile=nil;workspaces.removeAllItems();squads.removeAllItems();runtimes.removeAllItems() }
    override func projectChanged() { clearDiscovery();codexResult=nil;refresh() }
    @objc private func proposalInputChanged() { guard !busy,canBegin?() != false else{return};invalidateProposal();refresh() }
    func controlTextDidChange(_ obj:Notification) {
        guard !busy,canBegin?() != false else{return}
        if (obj.object as? NSTextField) === profile { clearDiscovery() } else { invalidateProposal() };refresh()
    }
    private var selectedWorkspace:String? { workspaces.selectedItem?.representedObject as? String }
    private var freshSelection:Bool { snapshot?["workspace_id"] as? String == selectedWorkspace && selectedWorkspace != nil && snapshotProfile == selectedProfile }
    @objc private func selectCLI() { pick { self.useCLI($0) } }
    @objc private func workspaceChanged() { guard !busy,canBegin?() != false else{return};invalidateProposal();snapshot=nil;squads.removeAllItems();runtimes.removeAllItems();refresh();discover() }
    @objc private func discover() {
        guard let cli = cli else { return }
        let inspectedProfile=selectedProfile
        run(.environment(cli,inspectedProfile,selectedWorkspace)) { value in
            self.snapshotProfile=inspectedProfile
            self.workspaces.removeAllItems()
            self.workspaces.addItem(withTitle:self.text("Choose local workspace…","选择本机工作区…"))
            for row in value["workspaces"] as? [[String:Any]] ?? [] {
                self.workspaces.addItem(withTitle:row["id"] as? String ?? "")
                self.workspaces.lastItem?.representedObject=row["id"]
                if row["id"] as? String == value["workspace_id"] as? String {self.workspaces.select(self.workspaces.lastItem)}
            }
            self.snapshot = value;self.proposal = nil;self.proposalHash = nil;self.squads.removeAllItems()
            for row in value["squads"] as? [[String:Any]] ?? [] {
                self.squads.addItem(withTitle:"\(row["name"] ?? "") · \(row["id"] ?? "")");self.squads.lastItem?.representedObject = row["id"]
            }
            self.runtimes.removeAllItems()
            for row in value["runtimes"] as? [[String:Any]] ?? [] {
                self.runtimes.addItem(withTitle:"\(row["name"] ?? "") · \(row["id"] ?? "")");self.runtimes.lastItem?.representedObject = row["id"]
            };self.refresh()
        }
    }
    @objc private func createProposal() {
        guard freshSelection,let cli = cli, let root = project, let runtime = runtimes.selectedItem?.representedObject as? String else { return }
        run(.setupCreate(cli,selectedProfile,root,runtime,newName.stringValue,model.stringValue,thinking.stringValue,frontend.titleOfSelectedItem ?? "Codex Local",selectedWorkspace)) { value in
            self.proposal = value["proposal"] as? [String:Any];self.proposalHash = value["sha256"] as? String;self.refresh()
        }
    }
    @objc private func propose() {
        guard freshSelection,let cli = cli,let id = squads.selectedItem?.representedObject as? String else { return }
        run(.setupProposal(cli,selectedProfile,id,mode.indexOfSelectedItem == 0 ? "reuse" : "recommended",selectedWorkspace)) { value in
            self.proposal = value["proposal"] as? [String:Any];self.proposalHash = value["sha256"] as? String;self.refresh()
        }
    }
    @objc private func apply() {
        guard freshSelection,let cli = cli,let proposal = proposal,let hash = proposalHash,let project = project,let window = window else { return }
        let reviewedProfile = selectedProfile, reviewedWorkspace = selectedWorkspace
        let alert = NSAlert();alert.messageText = text("Apply exactly the displayed setup diff?","仅应用所显示的配置差异？")
        alert.informativeText = hash + "\n" + text("Apply only the displayed existing-role diff or four-role creation plan. No business requests, service, credentials or model availability claims. Possible writes are never automatically repeated.","仅应用所显示的现有角色差异或四角色创建计划。不创建业务请求、服务或凭据，不宣称模型可用性；可能已发生的写入不自动重试。")
        alert.addButton(withTitle:text("Apply this diff","应用此差异"));alert.addButton(withTitle:text("Back","返回"))
        alert.beginSheetModal(for:window) { response in
            guard response == .alertFirstButtonReturn,self.cli == cli,self.selectedWorkspace == reviewedWorkspace,self.freshSelection,self.selectedProfile == reviewedProfile,self.proposalHash == hash,self.project == project else { return }
            do {
                let dir = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("aios-setup-"+UUID().uuidString)
                try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
                let file = dir.appendingPathComponent("proposal.json")
                try JSONSerialization.data(withJSONObject:proposal,options:[.sortedKeys]).write(to:file,options:.withoutOverwriting)
                self.run(.setupApply(cli,reviewedProfile,file,hash,project,reviewedWorkspace))
            } catch { self.notice("Cannot preserve the reviewed setup input.","无法保留已审阅的配置输入。") }
        }
    }
    @objc private func cancel() { requestStop() }
    override func refresh() {
        super.refresh();guard selectButton != nil else { return }
        codexSelect.title=text("Choose trusted Codex CLI…","选择可信 Codex CLI…");codexInspect.title=text("Inspect Codex version only","仅检查 Codex 版本")
        codexSelect.isEnabled = !busy;codexInspect.isEnabled = !busy && codex != nil && core != nil
        let state=codexResult?["state"] as? String ?? "NOT_INSPECTED"
        let meanings:[String:(String,String)]=["NOT_INSPECTED":("Not inspected","未检查"),"AVAILABLE":("Version observed","已观测版本"),"AVAILABLE_WITH_WARNING":("Version observed with warning; warning count/hash retained","已观测版本但有警告；保留警告长度和哈希"),"MISSING":("Selected executable missing","所选可执行文件不存在"),"REJECTED_INPUT":("Executable identity rejected","可执行文件身份被拒绝"),"EXIT_NONZERO":("Version command failed","版本命令失败"),"MALFORMED":("Unrecognized version response","版本响应格式不受支持"),"INTERRUPTED":("Inspection interrupted or timed out","检查中断或超时")]
        let message=meanings[state] ?? ("Unconfirmed result","结果未确认")
        codexLabel.stringValue="Codex CLI: " + text(message.0,message.1) + " · " + (codexResult?["version"] as? String ?? "—") + "\n" + (codex?.path ?? text("Choose explicitly; no account query or automatic install.","请明确选择；不查询账号或自动安装。"))
        explanation.stringValue = text("Optional setup: inspect without login or mutation; choose an exact local workspace when several are discovered, then select its exact squad ID. Missing workspace is not an authentication failure. Reuse keeps all settings. Recommended setup sets concurrency 1 for its four existing roles while preserving observed model, effort, tier and runtime. New four-role setup uses the selected discovered runtime and explicit model/effort choices (blank inherits defaults). Configuration readback does not prove model execution availability. Frontends use a local handoff fallback until verified. No credentials are copied.","可选配置：不强制登录或修改即可检查，发现多个本机工作区时先明确选择，再选择该工作区的确切团队 ID。缺失工作区不代表身份验证失败。复用保留全部设置；推荐设置只把现有四角色并发设为 1，保留已配置模型、思考级别、服务层级与运行时。新建四角色可选择已发现运行时和明确的模型/思考级别（空为继承默认）。配置回读不证明模型执行可用性；入口未验证时使用本地交接，不复制凭据。")
        selectButton.title = text("Choose Multica CLI…","选择 Multica CLI…");discoverButton.title = text("Discover read-only","只读发现");proposalButton.title = text("Preview exact diff","预览确切差异");applyButton.title = text("Review & apply…","审阅并应用…");cancelButton.title = text("Cancel","取消")
        selectButton.isEnabled = !busy;discoverButton.isEnabled = !busy && cli != nil && core != nil;proposalButton.isEnabled = !busy && freshSelection && squads.selectedItem != nil;applyButton.isEnabled = !busy && freshSelection && proposal != nil && project != nil
        createButton.title = text("Preview new four-role setup…","预览新四角色配置…");createButton.isEnabled = !busy && freshSelection && runtimes.selectedItem != nil && project != nil
        for field in [newName,model,thinking] { field.isEnabled = !busy };runtimes.isEnabled = !busy;frontend.isEnabled = !busy
        workspaces.isEnabled = !busy;profile.isEnabled = !busy;squads.isEnabled = !busy;mode.isEnabled = !busy;cancelButton.isEnabled = busy
    }
}
