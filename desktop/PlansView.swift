import AppKit

final class PlansView: NSView, NSTextFieldDelegate {
    var language = Language.en { didSet { refresh() } }
    var project: URL? { didSet { contextGeneration += 1; rows = []; selected = nil; pendingID = nil; message = nil; failureCode = nil; list.removeAllItems(); titleField.stringValue = ""; goalField.stringValue = ""; criteriaField.stringValue = ""; refresh() } }
    var core: URL? { didSet { if core != oldValue { contextGeneration += 1; message = nil; failureCode = nil }; refresh() } }
    var requestDraft: ((String,Int,String)->Void)?
    var canBegin: (() -> Bool)?
    var busyChanged: (() -> Void)?
    private var contextGeneration = 0
    private let explanation = NSTextField(wrappingLabelWithString: ""), status = NSTextField(wrappingLabelWithString: "")
    private let list = NSPopUpButton(), titleField = NSTextField(), goalField = NSTextField(), criteriaField = NSTextField()
    private let titleLabel = NSTextField(labelWithString: ""), goalLabel = NSTextField(labelWithString: ""), criteriaLabel = NSTextField(labelWithString: "")
    private let reloadButton = NSButton(), newButton = NSButton(), saveButton = NSButton(), changeButton = NSButton(), approveButton = NSButton(), cancelButton = NSButton(), resumeButton = NSButton(), requestButton = NSButton()
    private var rows: [[String: Any]] = [], selected: [String: Any]?, token: InspectionCancellation?, timer: Timer?
    private var started: Date?, pendingID: String?, message: String?, failureCode: Int32?
    private var pendingInput: URL?
    var busy: Bool { token != nil }
    private func text(_ en: String, _ zh: String) -> String { language == .en ? en : zh }
    func requestStop() { token?.request(); refresh() }
    override init(frame: NSRect) {
        super.init(frame: frame)
        for field in [titleField, goalField, criteriaField] { field.delegate=self;field.maximumNumberOfLines = 3; field.lineBreakMode = .byWordWrapping }
        titleField.setAccessibilityIdentifier("plan-title"); goalField.setAccessibilityIdentifier("plan-goal"); criteriaField.setAccessibilityIdentifier("plan-criteria")
        list.target = self; list.action = #selector(selectPlan); list.setAccessibilityIdentifier("plan-list")
        let actions: [(NSButton, Selector, String)] = [(reloadButton,#selector(reload),"plan-reload"),(newButton,#selector(newPlan),"plan-new"),(saveButton,#selector(save),"plan-save"),(changeButton,#selector(change),"plan-change"),(approveButton,#selector(approve),"plan-approve"),(cancelButton,#selector(cancel),"plan-cancel"),(resumeButton,#selector(resume),"plan-resume"),(requestButton,#selector(prepareRequest),"plan-request")]
        for (button, action, identifier) in actions { button.target = self; button.action = action; button.bezelStyle = .rounded; button.setAccessibilityIdentifier(identifier) }
        let choose = NSStackView(views: [list, reloadButton, newButton]); choose.spacing = 8
        let edit = NSStackView(views: [saveButton, changeButton, approveButton]); edit.spacing = 8
        let controls = NSStackView(views: [cancelButton, resumeButton, requestButton]); controls.spacing = 8
        let stack = NSStackView(views: [explanation, choose, titleLabel, titleField, goalLabel, goalField, criteriaLabel, criteriaField, edit, controls, status])
        stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 9; stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 20),stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -20),stack.topAnchor.constraint(equalTo: topAnchor, constant: 20),stack.bottomAnchor.constraint(lessThanOrEqualTo: bottomAnchor, constant: -20)])
        for view in [explanation, titleField, goalField, criteriaField, status] { view.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true }
        status.isSelectable = true; refresh()
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) is unsupported") }
    private func discussion() -> [String: Any] {
        var value = selected?["discussion"] as? [String: Any] ?? ["constraints": [], "non_goals": [], "decisions": [], "open_questions": []]
        value["title"] = titleField.stringValue; value["goal"] = goalField.stringValue
        value["acceptance_criteria"] = criteriaField.stringValue.components(separatedBy: ";").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        return value
    }
    private func input() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("aios-plan-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let file = directory.appendingPathComponent("discussion.json")
        try JSONSerialization.data(withJSONObject: discussion(), options: [.sortedKeys]).write(to: file, options: .withoutOverwriting)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        pendingInput = file; return file
    }
    @objc private func newPlan() {
        guard !busy else { return }; selected = nil; pendingID = nil
        titleField.stringValue = ""; goalField.stringValue = ""; criteriaField.stringValue = ""; message = nil; failureCode = nil; refresh()
    }
    @objc private func selectPlan() {
        guard !busy else { return }
        if list.indexOfSelectedItem == 0 { newPlan(); return }
        guard list.indexOfSelectedItem > 0, list.indexOfSelectedItem <= rows.count else { return }
        selected = rows[list.indexOfSelectedItem - 1]; pendingID = nil; message = nil
        let value = selected?["discussion"] as? [String: Any] ?? [:]
        titleField.stringValue = value["title"] as? String ?? ""; goalField.stringValue = value["goal"] as? String ?? ""
        criteriaField.stringValue = (value["acceptance_criteria"] as? [String] ?? []).joined(separator: "; "); refresh()
    }
    @objc private func reload() { if let project = project { run(.plans(project)) } }
    @objc private func save() {
        guard let project = project, !busy else { return }
        if pendingID == nil { pendingID = UUID().uuidString.lowercased() }
        do { run(.createPlan(project, try input(), pendingID!)) }
        catch { message = "input-failed"; refresh() }
    }
    @objc private func change() { act("change") }
    @objc private func cancel() { if busy { requestStop() } else { act("cancel") } }
    @objc private func resume() { act("resume") }
    @objc private func prepareRequest() {
        guard !busy, canBegin?() != false, let selected = selected, selected["state"] as? String == "PLANNING_APPROVED",
              let id = selected["plan_id"] as? String,let revision = selected["revision"] as? Int,let hash = selected["spec_sha256"] as? String else { return }
        requestDraft?(id,revision,hash)
    }
    @objc private func approve() {
        guard let selected = selected, let window = window else { return }
        // Approval binds the saved bytes, not the currently unsaved form values.
        guard NSDictionary(dictionary: discussion()).isEqual(to: selected["discussion"] as? [String: Any] ?? [:]) else { message = "unsaved"; refresh(); return }
        let reviewedProject = project; let reviewedGeneration = contextGeneration
        let alert = NSAlert(); alert.messageText = text("Approve this plan revision?", "批准当前计划版本？")
        alert.informativeText = text("This records planning approval only. Publication, execution and human acceptance remain separate.\n", "这里只记录计划批准。发布、执行和最终人工验收仍是独立步骤。\n") + "\(selected["plan_id"] ?? "") · r\(selected["revision"] ?? "")\nSHA-256: \(selected["spec_sha256"] ?? "")"
        alert.addButton(withTitle: text("Approve planning", "批准计划")); alert.addButton(withTitle: text("Back", "返回"))
        alert.beginSheetModal(for: window) { response in if response == .alertFirstButtonReturn { self.approveExact(selected, project: reviewedProject, generation: reviewedGeneration) } }
    }
    private func approveExact(_ reviewed: [String:Any], project root: URL?, generation: Int) {
        guard !busy, generation == contextGeneration, root == project,
              let root = root, let id = reviewed["plan_id"] as? String,
              let revision = reviewed["revision"] as? Int, let hash = reviewed["spec_sha256"] as? String,
              selected?["plan_id"] as? String == id, selected?["revision"] as? Int == revision,
              selected?["spec_sha256"] as? String == hash else { message = "reconcile"; refresh(); return }
        run(.approvePlan(root, id, revision, hash))
    }
    private func act(_ verb: String) {
        guard !busy, let project = project, let selected = selected, let id = selected["plan_id"] as? String, let revision = selected["revision"] as? Int else { return }
        do { run(.planAction(verb, project, id, revision, verb == "change" ? try input() : nil)) }
        catch { message = "input-failed"; refresh() }
    }
    private func run(_ request: CoreRequest) {
        guard !busy, canBegin?() != false, let core = core else { return }
        let generation = contextGeneration; let initiatingProject = project
        let token = InspectionCancellation(); self.token = token; busyChanged?(); started = Date(); message = nil; failureCode = nil
        timer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { _ in
            if self.message == "unresolved" && !token.hasRunningChild {
                token.complete(); self.token = nil; self.busyChanged?(); self.timer?.invalidate(); self.timer = nil; self.message = "reconcile"
            }; self.refresh()
        }; refresh()
        DispatchQueue.global(qos: .userInitiated).async {
            let result: Result<[String: Any], Error>
            do { result = .success(try CoreInvocation.run(core, request: request, cancellation: token)) }
            catch { result = .failure(error) }
            DispatchQueue.main.async {
                if token.hasRunningChild { self.message = "unresolved"; self.refresh(); return }
                self.timer?.invalidate(); self.timer = nil; self.token = nil; self.busyChanged?()
                guard generation == self.contextGeneration, initiatingProject == self.project else { self.message = "reconcile"; self.refresh(); return }
                switch result {
                case .success(let value):
                    if let plans = value["plans"] as? [[String: Any]] { self.rows = plans }
                    else if value["plan_id"] is String {
                        self.rows.removeAll { $0["plan_id"] as? String == value["plan_id"] as? String }; self.rows.append(value); self.selected = value
                    } else { self.message = "invalid" }
                    self.list.removeAllItems(); self.list.addItem(withTitle:self.text("New plan · unsaved", "新计划 · 未保存"))
                    for row in self.rows { let discussion = row["discussion"] as? [String: Any] ?? [:]; self.list.addItem(withTitle: "\(discussion["title"] ?? "Plan") · r\(row["revision"] ?? "")") }
                    if let selected = self.selected, let index = self.rows.firstIndex(where: { $0["plan_id"] as? String == selected["plan_id"] as? String }) { self.list.selectItem(at: index + 1); self.selected = self.rows[index] }
                    else if !self.rows.isEmpty { self.list.selectItem(at: 1); self.selectPlan() }
                    if let pending = self.pendingInput { try? FileManager.default.removeItem(at: pending); try? FileManager.default.removeItem(at: pending.deletingLastPathComponent()); self.pendingInput = nil }
                case .failure(let error):
                    if case InspectionError.exit(let code) = error { self.failureCode = code }
                    if case InspectionError.rejected("LOCAL_INPUT") = error { self.message = "local-input" }
                    else { self.message = "reconcile" }
                }
                self.refresh()
            }
        }
    }
    func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
        let ordered=[titleField,goalField,criteriaField]
        guard let index=ordered.firstIndex(where:{$0 === control}) else{return false}
        if commandSelector == #selector(NSResponder.insertTab(_:)),index+1<ordered.count {return window?.makeFirstResponder(ordered[index+1]) ?? false}
        if commandSelector == #selector(NSResponder.insertBacktab(_:)),index>0 {return window?.makeFirstResponder(ordered[index-1]) ?? false}
        return false
    }
    private func refresh() {
        explanation.stringValue = text("Save and review versioned plans in the selected project. These files retain planning knowledge; the reviewed native core and Multica remain authoritative for publication, execution and results.", "在所选项目中保存并审阅版本化计划。这些文件保存规划知识；发布、执行和结果仍由已审阅的原生核心与 Multica 管理。")
        for (field,id,label) in [(titleField,"plan-title",text("Plan title","计划标题")),(goalField,"plan-goal",text("Plan goal","计划目标")),(criteriaField,"plan-criteria",text("Acceptance criteria","验收标准"))] {
            let element = NSAccessibility.unignoredDescendant(of:field) as? NSAccessibilityProtocol
            element?.setAccessibilityIdentifier(id);element?.setAccessibilityLabel(label)
        }
        titleField.nextKeyView = goalField;goalField.nextKeyView = criteriaField
        titleLabel.stringValue = text("Title", "标题"); goalLabel.stringValue = text("Goal", "目标"); criteriaLabel.stringValue = text("Acceptance criteria · separate with semicolons", "验收标准 · 用英文分号分隔")
        reloadButton.title = text("Read plans", "读取计划"); newButton.title = text("New plan", "新建计划"); saveButton.title = text("Save new plan", "保存新计划")
        changeButton.title = text("Save new revision", "保存新版本"); approveButton.title = text("Review & approve…", "审阅并批准…"); cancelButton.title = busy ? text("Stop helper", "停止辅助进程") : text("Cancel planning", "取消计划"); resumeButton.title = text("Resume as draft", "恢复为草稿")
        requestButton.title = text("Prepare inert request","准备惰性请求");requestButton.isEnabled = !busy && selected?["state"] as? String == "PLANNING_APPROVED"
        if list.numberOfItems == 0 { list.addItem(withTitle:text("New plan · unsaved", "新计划 · 未保存")) }
        list.item(at:0)?.title = text("New plan · unsaved", "新计划 · 未保存")
        if selected == nil { list.selectItem(at:0) }
        let ready = !busy && project != nil && core != nil
        reloadButton.isEnabled = ready; newButton.isEnabled = !busy; saveButton.isEnabled = ready && selected == nil
        changeButton.isEnabled = ready && selected != nil; approveButton.isEnabled = ready && selected != nil
        cancelButton.isEnabled = busy || (ready && selected != nil); resumeButton.isEnabled = ready && selected?["state"] as? String == "CANCELLED"
        list.isEnabled = !busy; for field in [titleField, goalField, criteriaField] { field.isEnabled = !busy }
        if let message = message {
            switch message {
            case "local-input": status.stringValue = text("Input rejected. Enter a title, a goal and at least one acceptance criterion. Check the selected project and saved revision; your entered fields are preserved.","输入已被拒绝。请填写标题、目标和至少一条验收标准，并检查所选项目与已保存版本；已输入的字段会保留。")
            case "unsaved": status.stringValue = text("Save the changed form as a new revision before approving.", "请先把修改后的内容保存为新版本，再批准。")
            case "unresolved": status.stringValue = text("Stop requested; the owned helper is still running. Keep this window open. Its outcome is unresolved.", "已请求停止，但本应用启动的辅助进程仍在运行。请保留窗口；结果尚未确认。")
            case "input-failed": status.stringValue = text("Could not save the private input. Check available space and permissions.", "无法保存私有输入，请检查空间和权限。")
            default: status.stringValue = text("Operation did not return a confirmed result. Read plans to reconcile before retrying. Use the candidate 1.1 core for these commands.", "操作未返回已确认结果。重试前先读取计划核对；这些命令需要候选版 1.1 核心。") + (failureCode.map { " (\($0))" } ?? "")
            }
        } else if busy { status.stringValue = text("Working · total unknown · ", "处理中 · 总量未知 · ") + "\(Int(Date().timeIntervalSince(started ?? Date())))s" }
        else if let selected = selected {
            let state = selected["state"] as? String ?? "DRAFT"
            let stateText = state == "DRAFT" ? text("Draft", "草稿") : state == "CANCELLED" ? text("Cancelled", "已取消") : text("Planning approved", "计划已批准")
            status.stringValue = "\(stateText) · r\(selected["revision"] ?? "")\n\(selected["plan_id"] ?? "")\n" + text("Publication / execution: no authority granted by this view.", "发布 / 执行：此页面不授予相应权限。")
        } else { status.stringValue = text("Choose a project and the candidate 1.1 core, then read or create plans.", "选择项目和候选版 1.1 核心，然后读取或创建计划。") }
    }
}
