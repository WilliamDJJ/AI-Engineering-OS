import AppKit

final class DeliveryView: NSView {
    var language = Language.en { didSet { refresh() } }
    private let sourceButton = NSButton(), destinationButton = NSButton(), runButton = NSButton(), cancelButton = NSButton(), openButton = NSButton()
    private let sourceLabel = NSTextField(wrappingLabelWithString: ""), destinationLabel = NSTextField(wrappingLabelWithString: "")
    private let explanation = NSTextField(wrappingLabelWithString: ""), status = NSTextField(wrappingLabelWithString: "")
    private let tests = NSButton(checkboxWithTitle: "", target: nil, action: nil), docs = NSButton(checkboxWithTitle: "", target: nil, action: nil)
    private let examples = NSButton(checkboxWithTitle: "", target: nil, action: nil), report = NSButton(checkboxWithTitle: "", target: nil, action: nil)
    private let progress = NSProgressIndicator()
    private var source: URL?, destination: URL?, output: URL?
    private var cancellation: DeliveryCancellation?, started: Date?, timer: Timer?
    private var current: DeliveryProgress?, outcome: DeliveryResult?, failure: Error?
    var canBegin: (() -> Bool)?
    var busyChanged: (() -> Void)?
    var busy: Bool { cancellation != nil }
    func requestStop() { cancellation?.request(); refresh() }
    private func invalidateResult() { output = nil; outcome = nil; failure = nil; current = nil; progress.doubleValue = 0 }
    func useProject(_ url: URL?) { guard !busy, canBegin?() != false else { return }; if source != url { source = url; invalidateResult() }; refresh() }
    private func text(_ en: String, _ zh: String) -> String { language == .en ? en : zh }
    override init(frame: NSRect) {
        super.init(frame: frame)
        for item in [tests, docs, examples, report] { item.state = .on; item.target = self; item.action = #selector(optionsChanged) }
        let actions: [(NSButton, Selector, String)] = [(sourceButton,#selector(selectSource),"delivery-source"),(destinationButton,#selector(selectDestination),"delivery-destination"),(runButton,#selector(run),"delivery-run"),(cancelButton,#selector(cancel),"delivery-cancel"),(openButton,#selector(openOutput),"delivery-open")]
        for (button, action, identifier) in actions { button.target = self; button.action = action; button.bezelStyle = .rounded; button.setAccessibilityIdentifier(identifier) }
        progress.style = .bar; progress.isIndeterminate = true
        sourceLabel.isSelectable = true; destinationLabel.isSelectable = true; status.isSelectable = true
        let options = NSStackView(views: [tests, docs, examples, report]); options.spacing = 16
        let buttons = NSStackView(views: [runButton, cancelButton, openButton]); buttons.spacing = 8
        let stack = NSStackView(views: [explanation, sourceButton, sourceLabel, destinationButton, destinationLabel, options, buttons, progress, status])
        stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 12; stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 20),stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -20),stack.topAnchor.constraint(equalTo: topAnchor, constant: 20),stack.bottomAnchor.constraint(lessThanOrEqualTo: bottomAnchor, constant: -20)])
        for view in [explanation, sourceLabel, destinationLabel, progress, status] { view.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true }
        refresh()
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) is unsupported") }
    private func pick(_ completion: @escaping (URL) -> Void) {
        guard !busy, canBegin?() != false, let window = window else { return }
        let panel = NSOpenPanel(); panel.canChooseDirectories = true; panel.canChooseFiles = false; panel.allowsMultipleSelection = false
        panel.prompt = text("Select folder", "选择目录")
        panel.beginSheetModal(for: window) { response in if response == .OK, !self.busy, self.canBegin?() != false, let url = panel.url { completion(url) } }
    }
    @objc private func selectSource() { pick { self.useProject($0) } }
    @objc private func optionsChanged() { guard !busy, canBegin?() != false else { return }; invalidateResult(); refresh() }
    func useDestinationSelection(_ url:URL) { guard !busy, canBegin?() != false else { return };if destination != url { destination = url; invalidateResult() };refresh() }
    @objc private func selectDestination() { pick { self.useDestinationSelection($0) } }
    @objc private func cancel() { requestStop() }
    @objc private func openOutput() {
        var identity = stat()
        if let output = output, let result = outcome, lstat(output.path,&identity) == 0,identity.st_dev == result.device,identity.st_ino == result.inode, output.resolvingSymlinksInPath().path == output.path,
           FileManager.default.fileExists(atPath: output.appendingPathComponent(SourceDelivery.marker).path) {
            NSWorkspace.shared.open(output)
        } else { status.stringValue = text("Output identity is unavailable; inspect the retained path.", "输出身份不可用，请检查保留的路径。") }
    }
    @objc private func run() {
        guard !busy, canBegin?() != false, let source = source, let destination = destination else { return }
        let token = DeliveryCancellation(); cancellation = token; busyChanged?(); started = Date(); failure = nil; outcome = nil; output = nil; current = nil
        let options = DeliveryOptions(tests: tests.state == .on, docs: docs.state == .on, examples: examples.state == .on, report: report.state == .on)
        timer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { _ in self.refresh() }; refresh()
        DispatchQueue.global(qos: .userInitiated).async {
            let result: Result<DeliveryResult, Error>
            do { result = .success(try SourceDelivery.run(source: source, destination: destination, options: options, cancellation: token) { value in DispatchQueue.main.async { self.current = value; self.refresh() } }) }
            catch { result = .failure(error) }
            DispatchQueue.main.async {
                self.timer?.invalidate(); self.timer = nil; self.cancellation = nil; self.busyChanged?()
                switch result {
                case .success(let value): self.outcome = value; self.output = value.folder
                case .failure(let error):
                    self.failure = error
                    self.output = nil // Failed namespace is displayed, never opened as an owned output.
                }
                self.refresh()
            }
        }
    }
    private func refresh() {
        explanation.stringValue = text("Deliver source into a new exclusive folder. Secret scanning is always on. Hidden/private state, databases, logs and binary files are excluded. Review the result before sharing; pattern scans cannot prove the absence of all private information.", "把源码交付到全新独立目录。密钥扫描始终开启；排除隐藏或私有状态、数据库、日志和二进制文件。分享前仍需检查，模式扫描不能保证发现所有私密信息。")
        sourceButton.title = text("Choose source…", "选择源码…"); destinationButton.title = text("Choose destination…", "选择输出位置…")
        runButton.title = text("Create source delivery", "生成源码交付"); cancelButton.title = text("Cancel", "取消"); openButton.title = text("Open output", "打开输出目录")
        tests.title = text("Tests", "测试"); docs.title = text("Documentation", "文档"); examples.title = text("Examples", "示例"); report.title = text("Delivery report", "交付结果说明")
        sourceLabel.stringValue = source?.path ?? text("No source selected", "尚未选择源码")
        destinationLabel.stringValue = destination?.path ?? text("Choose a destination outside the source tree", "请选择源码目录之外的输出位置")
        runButton.isEnabled = !busy && source != nil && destination != nil; cancelButton.isEnabled = busy && cancellation?.requested != true; openButton.isEnabled = !busy && output != nil
        for button in [sourceButton, destinationButton, tests, docs, examples, report] { button.isEnabled = !busy }
        if busy {
            let elapsed = Int(Date().timeIntervalSince(started ?? Date()))
            if let current = current, let total = current.total {
                progress.isIndeterminate = false; progress.maxValue = Double(total); progress.doubleValue = Double(current.completed)
            } else { progress.isIndeterminate = true; progress.startAnimation(nil) }
            let stage = current?.stage == "copy" ? text("Copying", "复制中") : text("Scanning", "检查中")
            let count = current?.total.map { "\(current!.completed)/\($0)" } ?? text("total unknown", "总量未知")
            status.stringValue = (cancellation?.requested == true ? text("Stopping at the next safe file boundary", "正在安全文件边界停止") : stage) + " · \(count) · \(elapsed)s\n" + (current?.item ?? "")
        } else {
            progress.stopAnimation(nil)
            if let outcome = outcome {
                status.stringValue = (outcome.complete ? text("Delivery complete", "交付完成") : text("Cancelled — incomplete output retained", "已取消 — 保留未完成输出")) + " · \(outcome.copied) " + text("files", "个文件") + "\n" + outcome.folder.path
            } else if let error = failure {
                if let partial = error as? DeliveryInterrupted {
                    status.stringValue = text("Delivery stopped. Incomplete output retained; it is not ready to share.", "交付已停止，未完成输出已保留，不能作为完整交付分享。") + "\n\(partial.copied) " + text("files copied", "个文件已复制") + "\n" + partial.folder.path
                } else if let reason = error as? DeliveryFailure {
                    switch reason {
                    case .secretDetected: status.stringValue = text("Stopped: possible secret detected. No source bytes were exported. Remove private material from a separate staging copy and retry; do not disable scanning.", "已停止：检测到可能的密钥，未导出源码内容。请在单独的暂存副本中移除私密信息后重试；不能关闭扫描。")
                    case .cancelled: status.stringValue = text("Cancelled during inspection; no output created.", "检查阶段已取消，没有创建输出。")
                    case .unsafePath: status.stringValue = text("Unsafe or overlapping paths. Choose two separate owned directories without aliases or symbolic links.", "路径不安全或互相包含。请选择互不包含、属于当前用户且没有别名或符号链接的目录。")
                    case .noFiles: status.stringValue = text("No supported source files found.", "没有找到支持的源码文件。")
                    default: status.stringValue = text("Delivery stopped because an input changed, exceeded limits or was unsafe. Preserve any incomplete output and inspect the source before retrying.", "输入发生变化、超出限制或不安全，交付已停止。请保留可能存在的未完成输出，检查源码后再重试。")
                    }
                } else { status.stringValue = text("Filesystem operation failed. Check the selected folders and available space; preserve incomplete output.", "文件操作失败。请检查所选目录和可用空间，并保留未完成输出。") }
            } else { status.stringValue = text("Ready. A repeated run creates a different output folder.", "就绪。重复运行将创建另一个输出目录。") }
        }
    }
}
