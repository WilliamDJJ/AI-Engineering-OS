// Run as main.swift with the final App's CoreInspection, OperationsView and
// WorkflowPresentation sources. Every file/defaults suite is newly owned.
import AppKit
import Foundation
enum Language:String {case en,zh}
let app=NSApplication.shared
app.setActivationPolicy(.accessory)
let fm=FileManager.default
let root=URL(fileURLWithPath:CommandLine.arguments[1]).standardizedFileURL
precondition(root.resolvingSymlinksInPath()==root && !fm.fileExists(atPath:root.path))
try fm.createDirectory(at:root,withIntermediateDirectories:false)
let suite="org.aiengineeringos.usability.tests."+UUID().uuidString
let preferences=UserDefaults(suiteName:suite)!
defer{preferences.removePersistentDomain(forName:suite)}
var cases=[[String:Any]]()
func check(_ id:String,_ passed:Bool) throws {
    cases.append(["id":id,"pass":passed])
    try JSONSerialization.data(withJSONObject:cases,options:[.prettyPrinted,.sortedKeys]).write(to:root.appendingPathComponent("methods.json"))
    if !passed {throw NSError(domain:id,code:1)}
}
func reflected<T>(_ object:Any,_ name:String,_ type:T.Type)->T {
    var mirror:Mirror?=Mirror(reflecting:object)
    while let m=mirror {if let v=m.children.first(where:{$0.label==name}) {return v.value as! T};mirror=m.superclassMirror};fatalError(name)
}
func field(_ view:Any,_ name:String)->NSTextField {reflected(view,name,NSTextField.self)}
func popup(_ view:Any,_ name:String)->NSPopUpButton {reflected(view,name,NSPopUpButton.self)}
func button(_ view:Any,_ name:String)->NSButton {reflected(view,name,NSButton.self)}
func wait(_ f:()->Bool) throws {let end=Date().addingTimeInterval(15);while !f() && Date()<end{RunLoop.current.run(until:Date().addingTimeInterval(0.02))};if !f(){throw NSError(domain:"Bounded fixture wait",code:2)}}
func write(_ value:Any,_ url:URL) throws {try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys]).write(to:url)}
func rejects(_ body:()throws->Void)->Bool {do{try body();return false}catch{return true}}
let venv=root.appendingPathComponent("installed"),bin=venv.appendingPathComponent("bin"),package=venv.appendingPathComponent("lib/python3.12/site-packages/bridge")
try fm.createDirectory(at:bin,withIntermediateDirectories:true);try fm.createDirectory(at:package.appendingPathComponent("mac_local"),withIntermediateDirectories:true)
let manifest=package.appendingPathComponent("mac_local/package-files.json");try write(["synthetic":"binding"],manifest)
let source=fileHash(try Data(contentsOf:manifest)),core=bin.appendingPathComponent("ai-engineering-os")
let response=root.appendingPathComponent("response.json"),calls=root.appendingPathComponent("calls.jsonl")
try ("#!/usr/bin/python3\nimport json,time,sys\nfrom pathlib import Path\np=Path("+String(reflecting:root.path)+")\nwith (p/'calls.jsonl').open('a') as f:f.write(json.dumps(sys.argv[1:])+'\\n')\ntime.sleep(.18)\nprint((p/'response.json').read_text())\n").write(to:core,atomically:false,encoding:.utf8)
try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:core.path)
let config=root.appendingPathComponent("configuration.json")
let c:[String:Any] = ["schema_version":4,"revision":1,"config_path":config.path,"source_sha256":source,"deployment":[:],"service":["interpreter":bin.appendingPathComponent("python3.12").path],"installation":["schema":1,"venv":venv.path,"source_sha256":source,"package_manifest_sha256":source,"package_root":package.path,"interpreter":bin.appendingPathComponent("python3.12").path,"wrappers":[core.path:fileHash(try Data(contentsOf:core))]]]
try write(c,config);let configBytes=try Data(contentsOf:config)
let memory=ConfigurationSelectionMemory(preferences)
try memory.remember(config,core:core)
try check("memory.unchanged_exact_restore",try memory.restore(core:core)==config && !fm.fileExists(atPath:calls.path))
let second=ConfigurationSelectionMemory(UserDefaults(suiteName:suite)!)
try check("memory.new_reader_same_suite",try second.restore(core:core)==config)
try check("memory.changed_core_selection",rejects{_ = try memory.restore(core:root.appendingPathComponent("different/ai-engineering-os"))})
try (configBytes+Data(" ".utf8)).write(to:config)
try check("memory.changed_config_bytes",rejects{_ = try memory.restore(core:core)})
try configBytes.write(to:config);try fm.moveItem(at:config,to:root.appendingPathComponent("saved.json"))
try check("memory.missing_config",rejects{_ = try memory.restore(core:core)})
try fm.moveItem(at:root.appendingPathComponent("saved.json"),to:config)
let alias=root.appendingPathComponent("alias.json");try fm.createSymbolicLink(at:alias,withDestinationURL:config)
try check("memory.aliased_selection",rejects{try memory.remember(alias,core:core)})
try Data("[]".utf8).write(to:config)
try check("memory.invalid_json_object",rejects{_ = try memory.restore(core:core)})
try configBytes.write(to:config)
var bad=c;bad["source_sha256"]=String(repeating:"0",count:64);try write(bad,config)
try check("memory.mismatched_package",rejects{try memory.remember(config,core:core)})
try configBytes.write(to:config)
let bytes=try Data(contentsOf:core);try (bytes+Data("# changed\n".utf8)).write(to:core)
try check("memory.changed_core_bytes",rejects{_ = try memory.restore(core:core)})
try bytes.write(to:core)
try check("memory.no_invocation_or_effect",!fm.fileExists(atPath:calls.path))
let project=root.appendingPathComponent("Project");try fm.createDirectory(at:project,withIntermediateDirectories:false)
let r1=UUID().uuidString.lowercased(),r2=UUID().uuidString.lowercased()
let body=Data("Synthetic reviewed handoff\n".utf8),hash=fileHash(body)
let outbox=project.appendingPathComponent(".ai/bridge/outbox/handoffs");try fm.createDirectory(at:outbox,withIntermediateDirectories:true);try body.write(to:outbox.appendingPathComponent(hash+".md"))
let first:[String:Any] = ["request_id":r1,"issue_id":UUID().uuidString,"issue_title":"Improve the sample report","publication":"COMPLETED","issue_status":"backlog","runs":[],"review":"NOT_CAPTURED","next_decision":"SEPARATE_EXECUTION_DECISION_OR_CAPTURE","effects":[]]
let reviewed:[String:Any] = ["request_id":r2,"issue_id":UUID().uuidString,"issue_title":"Review the sample export","publication":"COMPLETED","issue_status":"in_review","runs":[["status":"completed","agent_id":UUID().uuidString]],"review":"INDEPENDENT_HANDOFF_CAPTURED","handoff":["sha256":hash],"next_decision":"READ_HANDOFF","effects":[]]
var runtime:[String:Any] = ["sample_at":"2026-01-01T00:00:00Z","liveness_confirmed":true,"held_requests":1,"unresolved_effects":0,"health":["healthy":false,"failed_fields":["control_held","check_failed"],"last_success_at":"2025-12-31T23:59:40Z","core_sequence":7]]
// The legacy field is an aggregate runner error count, never a request count.
for language in [Language.en, .zh] {
    for (name,count) in [("global-no-request",1 as Any),("request-errors",3 as Any),("zero",0 as Any),("unknown",NSNull() as Any),("invalid","unknown" as Any)] {
        var sample=runtime;sample["held_requests"]=count
        let rendered=WorkflowPresentation.summary(["runtime":sample],selected:nil,language:language)
        let label=language == .en ? "Hold/error conditions: " : "暂停或错误条件："
        let number=(count as? Int).map(String.init) ?? (language == .en ? "Unknown" : "未知")
        try check("presentation.aggregate.\(language.rawValue).\(name)",rendered.contains(label+number) && !rendered.contains("Held requests") && !rendered.contains("暂停请求"))
    }
    var missing=runtime;missing.removeValue(forKey:"held_requests")
    let rendered=WorkflowPresentation.summary(["runtime":missing],selected:nil,language:language)
    try check("presentation.aggregate.\(language.rawValue).absent",rendered.contains(language == .en ? "Hold/error conditions: Unknown" : "暂停或错误条件：未知"))
    for (name,error) in [("unconfirmed",InspectionError.stopUnconfirmed),("timeout",InspectionError.stopped(.timeout))] {
        let text=InspectionRecoveryGuidance.text(error,language:language)
        try check("presentation.permission.\(language.rawValue).\(name)",text.contains(language == .en ? "If macOS currently" : "如果 macOS 当前") && text.contains(language == .en ? "until child exit is confirmed" : "直到确认子进程退出") && text.contains(language == .en ? "does not establish" : "不能确定"))
    }
    try check("presentation.permission.\(language.rawValue).not_universal",InspectionRecoveryGuidance.text(.invalidResponse,language:language).isEmpty)
}
var value:[String:Any] = ["requests":[first,reviewed],"drafts":[],"runtime":runtime,"business_effects":0]
try write(value,response)
let view=WorkflowView(frame:.zero,preferences:preferences);view.core=core;view.project=project;view.restoreConfigurationSelection()
try check("controls.restored_configuration_visible",field(view,"paths").stringValue.contains("restored") && button(view,"readButton").isEnabled && !fm.fileExists(atPath:calls.path))
view.perform(NSSelectorFromString("readProject"));try wait{!view.busy}
let menu=popup(view,"requests"),summary=field(view,"summary")
try check("controls.selected_title_backlog_local_complete_zero_runs",summary.stringValue.contains("Improve the sample report") && summary.stringValue.contains("Backlog") && summary.stringValue.contains("Local request steps completed") && summary.stringValue.contains("Runs: 0") && summary.stringValue.contains("No reviewed handoff yet") && !summary.stringValue.contains(r2))
try check("controls.held_liveness_snapshot_no_success_banner",summary.stringValue.contains("Running; processing paused") && summary.stringValue.contains("Last complete successful dependency observation") && summary.stringValue.contains("Frozen snapshot") && !view.status.stringValue.contains("success") && !summary.stringValue.contains("liveness: 1"))
try check("controls.selected_handoff_not_other_row",!button(view,"handoffButton").isEnabled)
let callBytes=try Data(contentsOf:calls),raw=view.output.string
view.language = .zh
try check("controls.chinese_rerender_no_query",summary.stringValue.contains("待办") && summary.stringValue.contains("本地请求步骤已完成") && summary.stringValue.contains("服务运行中；处理已暂停") && popup(view,"actions").itemTitles==["发布","绑定执行决策","执行","采集交接"] && (try Data(contentsOf:calls))==callBytes && view.output.string==raw)
func select(_ id:String?) {menu.select(menu.itemArray.first{$0.representedObject as? String==id});view.perform(NSSelectorFromString("selectionChanged"))}
select(r2)
try check("controls.reviewed_handoff_selected_exact_file",summary.stringValue.contains("已有审阅交接") && summary.stringValue.contains("查看交接") && button(view,"handoffButton").isEnabled && reflected(view,"handoffHash",String?.self)==hash)
select(nil)
try check("controls.missing_selection_no_handoff",summary.stringValue.contains("尚未选择请求") && !button(view,"handoffButton").isEnabled && !button(view,"prepareButton").isEnabled)
select(r1);view.language = .en
func render(_ name:String,_ size:NSSize) throws {
    let window=NSWindow(contentRect:NSRect(origin:.zero,size:size),styleMask:[.titled,.resizable],backing:.buffered,defer:false)
    window.title="AI Engineering OS · Synthetic workflow snapshot"
    let scroll=NSScrollView(frame:window.contentView!.bounds);scroll.autoresizingMask=[.width,.height];scroll.hasVerticalScroller=true;scroll.documentView=view;window.contentView!.addSubview(scroll)
    view.translatesAutoresizingMaskIntoConstraints=false
    NSLayoutConstraint.activate([view.leadingAnchor.constraint(equalTo:scroll.contentView.leadingAnchor),view.topAnchor.constraint(equalTo:scroll.contentView.topAnchor),view.widthAnchor.constraint(equalTo:scroll.contentView.widthAnchor),view.heightAnchor.constraint(greaterThanOrEqualToConstant:780)])
    window.makeKeyAndOrderFront(nil);window.contentView!.layoutSubtreeIfNeeded();RunLoop.current.run(until:Date().addingTimeInterval(0.08))
    view.scrollToVisible(NSRect(x:0,y:view.bounds.height-1,width:1,height:1));scroll.reflectScrolledClipView(scroll.contentView);window.contentView!.layoutSubtreeIfNeeded()
    let content=window.contentView!;let bitmap=content.bitmapImageRepForCachingDisplay(in:content.bounds)!;content.cacheDisplay(in:content.bounds,to:bitmap)
    try bitmap.representation(using:.png,properties:[:])!.write(to:root.appendingPathComponent(name+".png"))
    let target=button(view,"handoffButton");view.scrollToVisible(target.frame);window.makeFirstResponder(menu)
    try check("render."+name+".scroll_focus",scroll.documentView!.bounds.height>scroll.contentView.bounds.height && window.firstResponder===menu)
    window.orderOut(nil);view.removeFromSuperview()
}
try render("English-held-minimum",NSSize(width:712,height:398));view.language = .zh
try render("Chinese-held-minimum",NSSize(width:712,height:398))
view.language = .en
var unknown=first;unknown["effects"]=[["disposition":"UNKNOWN"]];unknown["next_decision"]="READ_HANDOFF"
value["requests"]=[unknown];try write(value,response);view.perform(NSSelectorFromString("readProject"));try wait{!view.busy}
try check("controls.unknown_overrides_next_action",summary.stringValue.contains("Reconciliation required") && !button(view,"handoffButton").isEnabled && view.output.string.contains("UNKNOWN"))
value["requests"]=[reviewed];try write(value,response);view.perform(NSSelectorFromString("readProject"));try wait{!view.busy};select(r2)
try render("English-reviewed",NSSize(width:852,height:740));view.language = .zh;try render("Chinese-reviewed",NSSize(width:852,height:740));view.language = .en
var fallback=first;fallback.removeValue(forKey:"issue_title");try check("projection.short_reference_fallback",WorkflowPresentation.title(fallback,.en)=="Request "+String(r1.prefix(8)))
runtime["health"]=["healthy":false,"failed_fields":["heartbeat","wall_clock"],"last_success_at":"2025-12-31T23:59:40Z"];value["runtime"]=runtime
try check("projection.stale_sample",WorkflowPresentation.summary(value,selected:r1,language:.en).contains("Stale or invalid observation timing"))
value["runtime"]=["health":["healthy":false,"failed_fields":["SAMPLE_UNAVAILABLE_OR_INVALID"]],"liveness_confirmed":false]
try check("projection.invalid_sample_not_stopped",WorkflowPresentation.summary(value,selected:r1,language:.en).contains("Status unavailable") && !WorkflowPresentation.summary(value,selected:r1,language:.en).contains("Stopped"))
value.removeValue(forKey:"runtime");value["requests"]=[];try write(value,response);view.perform(NSSelectorFromString("readProject"));try wait{!view.busy}
try render("English-missing",NSSize(width:852,height:740));view.language = .zh;try render("Chinese-missing",NSSize(width:852,height:740));view.language = .en
try check("projection.missing_sample",WorkflowPresentation.summary(value,selected:r1,language:.zh).contains("状态不可用"))
runtime["health"]=["healthy":true,"failed_fields":[],"last_success_at":"2026-01-01T00:00:00Z"];runtime["held_requests"]=0;value["runtime"]=runtime;value["requests"]=[first]
try write(value,response);view.perform(NSSelectorFromString("readProject"));try wait{!view.busy}
select(r1)
try check("projection.healthy_is_sample_only",summary.stringValue.contains("healthy at sample") && summary.stringValue.contains("not current health"))
try render("English-healthy",NSSize(width:852,height:740));view.language = .zh;try render("Chinese-healthy",NSSize(width:852,height:740))
// Identical visible titles and short prefixes must retain both full identities.
var collision=first;let otherID=String(r1.prefix(8))+"-0000-4000-8000-000000000001";collision["request_id"]=otherID
value["requests"]=[first,collision];try write(value,response);view.perform(NSSelectorFromString("readProject"));try wait{!view.busy}
try check("controls.colliding_titles_preserve_distinct_ids",menu.numberOfItems==2 && Set(menu.itemArray.compactMap{$0.representedObject as? String})==Set([r1,otherID]))
select(otherID);view.language = .en;view.language = .zh
try check("controls.colliding_titles_language_keeps_selection",menu.selectedItem?.representedObject as? String==otherID && menu.numberOfItems==2)
// The local control selection is independent from ordinary business selection.
view.language = .en
view.useMaintenanceConfiguration(config)
try check("maintenance.selection_no_admission",field(view,"maintenanceStatus").stringValue.contains("not implied"))
try write(["state":"PREPARING","authority":false],response)
view.perform(NSSelectorFromString("readProject"));let ordinary=reflected(view,"token",InspectionCancellation?.self)
view.canBegin={false};view.refresh()
try check("maintenance.available_while_busy",ordinary != nil && button(view,"maintenanceCancel").isEnabled)
view.perform(NSSelectorFromString("readMaintenance"))
try check("maintenance.independent_controller",reflected(view,"maintenanceToken",InspectionCancellation?.self) !== ordinary)
try wait{!view.busy};try check("maintenance.preparing_is_not_admitted",field(view,"maintenanceStatus").stringValue.contains("not admitted"))
try write(["state":"PENDING_RECONCILIATION","authority":false,"cancellation_recorded":true,"pending_reconciliation":true],response)
view.perform(NSSelectorFromString("cancelMaintenance"));try wait{!view.busy}
try check("maintenance.cancel_not_cleanup",field(view,"maintenanceStatus").stringValue.contains("cleanup is not confirmed"))
view.canBegin=nil;view.language = .zh;try write(value,response)
// Cancel a finite single child read; no inheritance, host scan or live process probe.
view.perform(NSSelectorFromString("readProject"));let token=reflected(view,"token",InspectionCancellation?.self);let saved=reflected(view,"config",URL?.self)
view.useConfiguration(alias);view.perform(NSSelectorFromString("selectionChanged"));view.requestStop()
try check("controls.busy_preserves_selection_and_token",view.busy && reflected(view,"config",URL?.self)==saved && reflected(view,"token",InspectionCancellation?.self)===token)
try wait{!view.busy};try check("controls.cancel_no_late_success",view.output.string.isEmpty && !button(view,"handoffButton").isEnabled && token?.hasRunningChild==false)
view.perform(NSSelectorFromString("readProject"));view.project=root;try wait{!view.busy}
try check("controls.stale_project_completion_withheld",view.output.string.isEmpty && summary.stringValue.isEmpty)
try (configBytes+Data(" ".utf8)).write(to:config)
let before=try Data(contentsOf:calls);view.perform(NSSelectorFromString("readProject"))
try check("controls.changed_config_blocks_before_child",!view.busy && (try Data(contentsOf:calls))==before && !button(view,"readButton").isEnabled && field(view,"paths").stringValue.contains("重新选择"))
try render("Chinese-reselection",NSSize(width:852,height:740))
try check("controls.no_authority_or_business_commands",String(data:before,encoding:.utf8)!.split(separator:"\n").allSatisfy{($0.contains("status") || ($0.contains("maintenance-local") && $0.contains("cancel"))) && !$0.contains("submit") && !$0.contains("decide")})
if CommandLine.arguments.count == 4 {
    let actual=WorkflowView(frame:.zero,preferences:preferences)
    actual.language = .en
    actual.core=URL(fileURLWithPath:CommandLine.arguments[2]);actual.canBegin={false}
    actual.useMaintenanceConfiguration(URL(fileURLWithPath:CommandLine.arguments[3]))
    try check("maintenance.actual_installed_target_selected",button(actual,"maintenanceRead").isEnabled)
    actual.perform(NSSelectorFromString("readMaintenance"));try wait{!actual.busy}
    try check("maintenance.actual_installed_not_admitted",field(actual,"maintenanceStatus").stringValue=="Not admitted")
    actual.perform(NSSelectorFromString("cancelMaintenance"));try wait{!actual.busy}
    try check("maintenance.actual_installed_cancel",field(actual,"maintenanceStatus").stringValue.contains("Cancellation recorded"))
    actual.perform(NSSelectorFromString("readMaintenance"));try wait{!actual.busy}
    try check("maintenance.actual_restart_status",field(actual,"maintenanceStatus").stringValue.contains("Cancellation recorded"))
}
try write(["result":"PASS_ISOLATED_APPKIT","methods":cases.count,"external_picker_acceptance":"NOT_RUN","production_effects":0],root.appendingPathComponent("result.json"))
print("PASS",cases.count)
