// Compile as main.swift with the final CoreInspection, OperationsView and
// WorkflowPresentation. No window, activation, preferences or real effect.
import AppKit
import Foundation
import Darwin
enum Language:String {case en,zh}
let app=NSApplication.shared
app.setActivationPolicy(.prohibited)
let fm=FileManager.default
let root=URL(fileURLWithPath:CommandLine.arguments[1])
precondition(!fm.fileExists(atPath:root.path))
try fm.createDirectory(at:root,withIntermediateDirectories:true)
var rows=[[String:Any]]()
func check(_ name:String,_ condition:Bool) throws {
    rows.append(["case":name,"pass":condition])
    try JSONSerialization.data(withJSONObject:rows,options:[.prettyPrinted,.sortedKeys]).write(to:root.appendingPathComponent("results.json"))
    if !condition {throw NSError(domain:name,code:1)}
}
func wait(_ panel:CorePanel) throws {
    let end=ProcessInfo.processInfo.systemUptime+10
    while panel.busy && ProcessInfo.processInfo.systemUptime<end {RunLoop.current.run(until:Date().addingTimeInterval(0.01))}
    try check("owned-return",!panel.busy)
}
let native=["REVIEWED_INSTALLATION_REQUIRED","PRESTART_TIMEOUT","INSTALLATION_BINDING_CHANGED","RUNTIME_INVENTORY_CHANGED","UNSAFE_RUNTIME_OBJECT","RUNTIME_CHANGED_DURING_READ"]
let generic=["DEPENDENCY","LOCAL_INPUT","SETUP_CONTEXT","ADMISSION_OR_DECISION","DESKTOP_TIMEOUT","DESKTOP_INTERRUPTED"]
let panel=CorePanel(frame:.zero)
panel.project=root;panel.output.string="old private result"
var completed=0
for language in [Language.en,.zh] {
    panel.language=language
    for (index,code) in (native+generic+["UNEXPECTED_PRIVATE_CODE"]).enumerated() {
        let dir=root.appendingPathComponent("\(language.rawValue)-\(index)")
        try fm.createDirectory(at:dir,withIntermediateDirectories:false)
        let entry=dir.appendingPathComponent("ai-engineering-os"),pidFile=dir.appendingPathComponent("pid")
        let classification=native.contains(code) ? "DEPENDENCY" : code
        let diagnostic=String(data:try JSONSerialization.data(withJSONObject:["result":"REJECTED","classification":classification,"reason":code],options:.sortedKeys),encoding:.utf8)!
        // Finite external transport seam only; actual executable validation,
        // spawn, pipes, parser, generation guard and CorePanel completion run.
        try Data(("#!/bin/sh\necho $$ > '"+pidFile.path+"'\nprintf '%s\\n' '"+diagnostic+"' >&2\nexit 2\n").utf8).write(to:entry)
        try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:entry.path)
        panel.core=entry
        panel.run(.doctor){_ in completed+=1}
        try wait(panel)
        let status=panel.status.stringValue
        try check("\(language.rawValue)-\(code)-visible",!status.isEmpty && !status.contains("UNEXPECTED_PRIVATE_CODE") && panel.output.string.isEmpty && panel.confirmedResponse==nil && panel.project==root && panel.core==entry)
        if native.contains(code) {try check("native-recovery",status.contains("runtime.prestart") && !status.contains("Python"))}
        let pid=pid_t(try String(contentsOf:pidFile).trimmingCharacters(in:.whitespacesAndNewlines))!
        try check("owned-pid-group-collected",kill(pid,0) == -1 && errno == ESRCH && kill(-pid,0) == -1 && errno == ESRCH)
    }
}
let fallback=CorePanel.nativeRejectionMessage("/private/secret\nunknown")
try check("unexpected-rejected-safe-fallback",!fallback.0.isEmpty && !fallback.1.isEmpty && !fallback.0.contains("secret") && !fallback.1.contains("secret"))
let installed=URL(fileURLWithPath:CommandLine.arguments[2])
for language in [Language.en,.zh] {
    panel.language=language;panel.core=installed
    panel.run(.prestart(root.appendingPathComponent("absent-runtime.prestart")))
    try wait(panel)
    try check("actual-final-app-native-panel-\(language.rawValue)",panel.status.stringValue.contains("runtime.prestart") && panel.confirmedResponse==nil && panel.output.string.isEmpty && panel.project==root && panel.core==installed)
}
panel.run(.prestart(root.appendingPathComponent("absent-runtime.prestart")))
panel.project=root.appendingPathComponent("changed-selection")
try wait(panel)
try check("generation-withholds-old-result",panel.status.stringValue.contains("选择已变化") && panel.confirmedResponse==nil)
try check("no-success-callback",completed==0)
print("PASS actual CorePanel rejection route; no window or foreground acceptance")
