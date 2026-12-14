import AppKit

// Pure projection of the returned snapshot. It performs no reads or authority decisions.
enum WorkflowPresentation {
    static func maintenance(_ value:[String:Any]) -> (String,String) {
        let unknown=("Unconfirmed maintenance state; refresh status before another action.","维护状态未确认；再次操作前请刷新状态。")
        let state=value["state"] as? String ?? "UNKNOWN"
        let names:[String:(String,String)]=[
            "NOT_ADMITTED":("Not admitted","尚未准入"),"PREPARING":("Preparing approval; not admitted","正在准备审批；尚未准入"),
            "ADMITTED":("Locally admitted; original expiry applies","已本地准入；原到期时间仍有效"),
            "CANCELLED":("Cancellation recorded; forward maintenance closed. Separately approved recovery may continue","取消已记录；后续升级操作已关闭。另行批准的恢复仍可能继续"),
            "EXPIRED":("Approval expired; retained obligations still require reconciliation","审批已到期；保留的义务仍需核对"),
            "PENDING_RECONCILIATION":("Pending reconciliation; no operation is automatically repeated","待核对；不会自动重复操作"),
            "COMPLETED":("Upgrade evidence collected; service health remains a separate check","升级证据已采集；服务健康仍需另行检查")]
        if value["collection_state"] as? String == "UNVERIFIED" {
            return ("Completion evidence is retained but unverified; no upgrade success or new action is authorized. Retained obligations still need reconciliation.","完成证据已保留但尚未验证；不代表升级成功，也不授权新操作。保留的义务仍需核对。")
        }
        if value["pending_reconciliation"] as? Bool == true {
            let label=names[state] ?? unknown
            let cancelled=value["cancellation_recorded"] as? Bool == true
            return (label.0+(cancelled ? " · Cancellation recorded; cleanup is not confirmed" : " · Retained obligations still need verification; cleanup is not confirmed"),label.1+(cancelled ? " · 取消已记录；清理尚未确认" : " · 保留的义务仍需验证；清理尚未确认"))
        }
        if value["cancellation_recorded"] as? Bool == true || state == "CANCELLED" { return names["CANCELLED"]! }
        if value["expired"] as? Bool == true || state == "EXPIRED" { return names["EXPIRED"]! }
        if let disposition=value["preparation_disposition"],!(disposition is NSNull) {
            // Explicit disposition is current truth; PREPARING remains immutable history.
            guard disposition as? String == "FAILED_BEFORE_ADMISSION_COLLECTED",
                  state == "PREPARING", value["request_state"] as? String == "PREPARING",
                  value["preparation_pending"] as? Bool == false,
                  value["pending_reconciliation"] as? Bool == false,
                  value["observation_clock_changed"] as? Bool == false,
                  value["cancellation_recorded"] as? Bool == false,
                  value["expired"] as? Bool == false,
                  value["authority"] as? Bool == false,
                  value["upgrade_succeeded"] as? Bool == false,
                  value["application_control_success"] as? Bool == false,
                  value["collection_state"] as? String == "PENDING" else {return unknown}
            return ("Preparation failed before admission; child evidence collected. Original history is preserved. No upgrade succeeded and no authority was granted.","准备在准入前失败；子进程证据已采集。原始历史保留不变。升级未成功，也未授予权限。")
        }
        if state == "PREPARING" && value["preparation_pending"] as? Bool != true {return unknown}
        return names[state] ?? unknown
    }

    static func title(_ row:[String:Any], _ language:Language) -> String {
        for key in ["issue_title","title"] {
            if let value=row[key] as? String,!value.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty { return String(value.prefix(160)) }
        }
        return (language == .en ? "Request " : "请求 ") + String((row["request_id"] as? String ?? "?").prefix(8))
    }
    static func summary(_ value:[String:Any], selected:String?, language:Language) -> String {
        func t(_ en:String,_ zh:String)->String { language == .en ? en : zh }
        func state(_ code:String)->String {
            let labels:[String:(String,String)] = ["backlog":("Backlog","待办"),"in_review":("In review","审阅中"),"in_progress":("In progress","进行中"),"completed":("Completed","已完成"),"running":("Running","运行中"),"failed":("Failed","失败"),"cancelled":("Cancelled","已取消"),"queued":("Queued","排队中"),"pending":("Pending","等待中")]
            return labels[code.lowercased()].map{t($0.0,$0.1)} ?? t("Unrecognized state (see details)","未识别的状态（查看详情）")
        }
        let rows=(value["requests"] as? [[String:Any]] ?? []) + (value["drafts"] as? [[String:Any]] ?? [])
        // A tracked request takes precedence over its retained draft.
        let row=rows.first { selected != nil && $0["request_id"] as? String == selected }
        var lines=[String]()
        if let row=row {
            lines.append(title(row,language))
            let local=row["publication"] as? String
            lines.append(local == "COMPLETED" ? t("Local request steps completed","本地请求步骤已完成") : local == "NOT_PUBLISHED" ? t("Local draft; not published","本地草稿；尚未发布") : t("Local request state: see details","本地请求状态：查看详情"))
            lines.append(t("Remote issue: ","远程事项：") + ((row["issue_status"] as? String).map{state($0)} ?? t("Not observed","尚未观察")))
            if let runs=row["runs"] as? [[String:Any]] {
                let groups=Dictionary(grouping:runs,by:{$0["status"] as? String ?? "UNKNOWN"})
                lines.append(t("Runs: ","运行：") + String(runs.count) + (runs.isEmpty ? t("; engineering execution not observed","；尚未观察到工程执行") : " · " + groups.keys.sorted().map{state($0)+" "+String(groups[$0]!.count)}.joined(separator:", ")))
            } else { lines.append(t("Runs: not observed","运行：尚未观察")) }
            switch row["review"] as? String {
            case "INDEPENDENT_HANDOFF_CAPTURED":lines.append(t("Reviewed handoff available","已有审阅交接"))
            case "NOT_CAPTURED":lines.append(t("No reviewed handoff yet","尚无审阅交接"))
            default:lines.append(t("Reviewed handoff: not established","审阅交接：尚未确认"))
            }
            let effects=row["effects"] as? [[String:Any]]
            let unknown=effects?.contains{$0["disposition"] as? String != "COMMITTED"} == true || row["next_decision"] as? String == "RECONCILE_UNKNOWN"
            if unknown { lines.append(t("Reconciliation required; do not retry possible effects","需要核对结果；不要重试可能已发生的效果")) }
            else if row["next_decision"] as? String == "READ_HANDOFF",row["review"] as? String == "INDEPENDENT_HANDOFF_CAPTURED" { lines.append(t("Next: Read handoff","下一步：查看交接")) }
            else { lines.append(t("Next: inspect the separate decision or capture a reviewed handoff","下一步：检查独立决策或采集审阅交接")) }
            lines.append(t("Local completion and remote status do not grant execution or human acceptance.","本地完成与远程状态不授予执行权限或代表人工验收。"))
        } else { lines.append(t("No request selected. Select a saved request or draft.","尚未选择请求。请选择已保存的请求或草稿。")) }
        lines.append("")
        guard let runtime=value["runtime"] as? [String:Any],let health=runtime["health"] as? [String:Any],let stamp=runtime["sample_at"] as? String,let failures=health["failed_fields"] as? [String],!failures.contains("SAMPLE_UNAVAILABLE_OR_INVALID") else {
            lines.append(t("Status unavailable; liveness and readiness are not established.","状态不可用；尚未确认服务存活与就绪。"));return lines.joined(separator:"\n")
        }
        let live=runtime["liveness_confirmed"] as? Bool == true
        let held=(runtime["held_requests"] as? Int ?? 0)>0
        let unknown=(runtime["unresolved_effects"] as? Int ?? 0)>0
        let healthy=health["healthy"] as? Bool == true && failures.isEmpty && !held && !unknown && runtime["held_requests"] as? Int == 0 && runtime["unresolved_effects"] as? Int == 0
        lines.append(live ? (healthy ? t("Running; healthy at sample","服务运行中；采样时健康") : t("Running; processing paused","服务运行中；处理已暂停")) : t("Liveness not confirmed; readiness unavailable","未确认服务存活；就绪状态不可用"))
        lines.append(t("Snapshot: ","快照：")+stamp)
        if !Set(failures).isDisjoint(with:["heartbeat","dependency","core_progress","wall_clock","clock_fault"]) { lines.append(t("Stale or invalid observation timing; refresh before assessing readiness.","观察时间已过期或无效；判断就绪前请重新读取。")) }
        lines.append(t("Last complete successful dependency observation: ","最近完整成功的依赖观察：")+(health["last_success_at"] as? String ?? t("Not observed","尚未观察")))
        lines.append(t("Unresolved effects: ","未确认效果：")+((runtime["unresolved_effects"] as? Int).map(String.init) ?? t("Unknown","未知"))+t(" · Hold/error conditions: "," · 暂停或错误条件：")+((runtime["held_requests"] as? Int).map(String.init) ?? t("Unknown","未知")))
        if !failures.isEmpty { lines.append(t("Current sample has failures; exact classifications are in details.","当前采样存在失败；确切分类保留在详情中。")) }
        lines.append(t("Frozen snapshot, not current health. Read again to refresh.","这是固定快照，不代表当前健康状态。请重新读取以更新。"))
        return lines.joined(separator:"\n")
    }
}

// Preferences remember only a local selection, never admission or a decision.
// Schema4 provides an exact installed-wrapper/package association. Older inputs
// continue through the explicit core entrance but are not automatically restored.
final class ConfigurationSelectionMemory {
    private let preferences:UserDefaults
    private let key="reviewedConfigurationSelectionV1"
    init(_ preferences:UserDefaults) { self.preferences=preferences }
    var hasSelection:Bool { preferences.object(forKey:key) != nil }
    func forget() { preferences.removeObject(forKey:key) }
    static func binding(_ config:URL,core:URL) throws -> [String:String] {
        try CoreInvocation.validateExecutable(core)
        let (bytes,c)=try checkedJSON(config)
        guard c["schema_version"] as? Int == 4,let revision=c["revision"] as? Int,revision>=0,
              let source=c["source_sha256"] as? String,source.count==64,
              let installation=c["installation"] as? [String:Any],installation["schema"] as? Int == 1,
              let venv=installation["venv"] as? String,core.deletingLastPathComponent().deletingLastPathComponent().path==venv,
              let wrappers=installation["wrappers"] as? [String:String],let expected=wrappers[core.path],
              installation["source_sha256"] as? String == source,
              let package=installation["package_root"] as? String,package.hasPrefix(venv+"/lib/"),
              let service=c["service"] as? [String:Any],service["interpreter"] as? String == installation["interpreter"] as? String,
              c["config_path"] as? String == config.path else {throw InspectionError.invalidResponse}
        let attrs=try FileManager.default.attributesOfItem(atPath:core.path)
        guard (attrs[.size] as? NSNumber)?.intValue ?? Int.max <= 16_777_216 else {throw InspectionError.invalidExecutable}
        let coreHash=fileHash(try Data(contentsOf:core));guard coreHash==expected else{throw InspectionError.invalidExecutable}
        let (manifest,_)=try checkedJSON(URL(fileURLWithPath:package).appendingPathComponent("mac_local/package-files.json"))
        guard fileHash(manifest)==source,installation["package_manifest_sha256"] as? String==source else {throw InspectionError.invalidResponse}
        return ["config":config.path,"config_sha256":fileHash(bytes),"core":core.path,"core_sha256":coreHash,"package_sha256":source]
    }
    func remember(_ config:URL,core:URL) throws { preferences.set(try Self.binding(config,core:core),forKey:key) }
    func restore(core:URL) throws -> URL? {
        guard hasSelection else{return nil}
        guard let saved=preferences.dictionary(forKey:key) as? [String:String],let path=saved["config"],saved["core"]==core.path else{throw InspectionError.invalidResponse}
        let url=URL(fileURLWithPath:path)
        guard try Self.binding(url,core:core)==saved else{throw InspectionError.invalidResponse}
        return url
    }
}

// Conditional usability guidance only; it does not classify a timeout as TCC.
enum InspectionRecoveryGuidance {
    static func text(_ error:InspectionError, language:Language) -> String {
        switch error {
        case .stopUnconfirmed, .stopped(.timeout):
            return language == .en
                ? "If macOS currently shows a Desktop Folder request for this App, inspect that request. Preserve this operation until child exit is confirmed, then use the normal Inspect core readback. A timeout alone does not establish a permission failure."
                : "如果 macOS 当前显示此应用的桌面文件夹访问请求，请查看该请求。保留现有操作，直到确认子进程退出，然后通过正常的‘检查核心’入口重新读取。仅超时不能确定权限失败。"
        default: return ""
        }
    }
}
