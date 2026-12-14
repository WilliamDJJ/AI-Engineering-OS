import AppKit
import Foundation
enum Language:String { case en,zh }
let fm=FileManager.default
let suite="org.aiengineeringos.tests."+UUID().uuidString
let preferences=UserDefaults(suiteName:suite)!
defer { preferences.removePersistentDomain(forName:suite) }
let root=URL(fileURLWithPath:CommandLine.arguments[1]).standardizedFileURL
try fm.createDirectory(at:root,withIntermediateDirectories:false)
let core=root.appendingPathComponent("ai-engineering-os")
try "#!/usr/bin/python3\nimport json,time\ntime.sleep(0.3)\nprint(json.dumps({'plans':[{'plan_id':'00000000-0000-4000-8000-000000000001','revision':1,'project':{'path':'PROJECT-A'},'discussion':{'title':'Plan A','goal':'Goal A','acceptance_criteria':['A']},'state':'DRAFT'}]}))\n".write(to:core,atomically:false,encoding:.utf8)
try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:core.path)
func reflected<T>(_ object:Any,_ name:String,_ type:T.Type)->T {
    var mirror:Mirror? = Mirror(reflecting:object)
    while let current = mirror { if let value = current.children.first(where:{$0.label==name}) { return value.value as! T };mirror = current.superclassMirror }
    fatalError("Missing test reflection field: " + name)
}
func wait(_ ready:()->Bool) { let end=Date().addingTimeInterval(5);while !ready() && Date()<end { RunLoop.current.run(until:Date().addingTimeInterval(0.02)) };precondition(ready()) }
let a=root.appendingPathComponent("A"),b=root.appendingPathComponent("B")
let view=PlansView(frame:.zero);view.project=a;view.core=core
var notifications=[Bool]();view.busyChanged={notifications.append(view.busy)}
view.perform(NSSelectorFromString("reload"));precondition(view.busy);view.project=b;wait{!view.busy}
let rows:[[String:Any]]=reflected(view,"rows",[[String:Any]].self)
precondition(rows.isEmpty && notifications == [true,false])
let status:NSTextField=reflected(view,"status",NSTextField.self)
precondition(status.stringValue.contains("did not return"))
view.perform(NSSelectorFromString("reload"));wait{!view.busy}
let valid:[[String:Any]]=reflected(view,"rows",[[String:Any]].self);precondition(valid.count==1)
let panel=CorePanel(frame:.zero);panel.project=a;panel.core=core
var callback=false;panel.run(.plans(a)){_ in callback=true};precondition(panel.busy);panel.project=b;wait{!panel.busy}
precondition(!callback && panel.output.string.isEmpty && panel.status.stringValue.contains("Selection changed"))

// Presentation regressions use these real AppKit views and CoreInvocation.
// Planning goes through a clean installed artifact. Only remote workflow/setup
// responses are substituted by isolated, bounded owned child executables.
precondition(CommandLine.arguments.count == 3, "Pass an absent fixture root and clean installed ai-engineering-os entry")
let installed=URL(fileURLWithPath:CommandLine.arguments[2]).standardizedFileURL
var cases:[[String:Any]] = [
    ["name":"original delayed project result withheld","pass":true],
    ["name":"parent busy start/finish notifications","pass":true],
    ["name":"same-selection valid result remains usable","pass":true],
    ["name":"shared workflow/setup panel rejects stale completion","pass":true]]
func check(_ name:String,_ pass:Bool) { cases.append(["name":name,"pass":pass]);try! JSONSerialization.data(withJSONObject:cases,options:[.prettyPrinted,.sortedKeys]).write(to:root.appendingPathComponent("presentation-progress.json")) }
func field(_ object:Any,_ name:String)->NSTextField { reflected(object,name,NSTextField.self) }
func popup(_ object:Any,_ name:String)->NSPopUpButton { reflected(object,name,NSPopUpButton.self) }
func button(_ object:Any,_ name:String)->NSButton { reflected(object,name,NSButton.self) }
func invoke(_ object:NSObject,_ selector:String) { object.perform(NSSelectorFromString(selector)) }
func bytes(_ url:URL)->Data { (try? Data(contentsOf:url)) ?? Data() }
func tree(_ url:URL)->[String:String] {
    var result=[String:String]()
    for case let f as URL in fm.enumerator(at:url,includingPropertiesForKeys:[.isRegularFileKey])! {
        if (try? f.resourceValues(forKeys:[.isRegularFileKey]).isRegularFile)==true { result[String(f.path.dropFirst(url.path.count))]=fileHash(bytes(f)) }
    };return result
}
func helper(_ name:String,_ body:String)throws->URL {
    let directory=root.appendingPathComponent(name);try fm.createDirectory(at:directory,withIntermediateDirectories:false)
    let f=directory.appendingPathComponent("ai-engineering-os")
    try ("#!/usr/bin/python3\n"+body+"\n").write(to:f,atomically:false,encoding:.utf8)
    try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:f.path);return f
}
let project=root.appendingPathComponent("Local Project 空格"),other=root.appendingPathComponent("Other Project")
try fm.createDirectory(at:project,withIntermediateDirectories:false);try fm.createDirectory(at:other,withIntermediateDirectories:false)
let plans=PlansView(frame:.zero);plans.core=installed;plans.project=project
let originalFiles=tree(project)
invoke(plans,"save");wait{!plans.busy}
check("installed empty plan produces confirmed required-field rejection",field(plans,"status").stringValue.contains("Input rejected") && field(plans,"status").stringValue.contains("title") && field(plans,"status").stringValue.contains("goal") && field(plans,"status").stringValue.contains("acceptance criterion"))
check("installed invalid plan has no persistent file effect",tree(project)==originalFiles)
field(plans,"titleField").stringValue="Entered title survives"
field(plans,"goalField").stringValue="Entered goal survives"
invoke(plans,"save");wait{!plans.busy}
plans.language = .zh
check("confirmed input error rerenders in Chinese and retains entered fields",field(plans,"status").stringValue.contains("输入已被拒绝") && field(plans,"titleField").stringValue=="Entered title survives" && field(plans,"goalField").stringValue=="Entered goal survives")
field(plans,"criteriaField").stringValue="Real local result; No publication"
invoke(plans,"save");wait{!plans.busy}
let savedRows:[[String:Any]]=reflected(plans,"rows",[[String:Any]].self)
check("installed valid neighboring plan saves revision1",savedRows.count==1 && savedRows[0]["revision"] as? Int==1 && savedRows[0]["state"] as? String=="DRAFT")
field(plans,"goalField").stringValue="Revision two goal"
invoke(plans,"change");wait{!plans.busy}
let revisedRows:[[String:Any]]=reflected(plans,"rows",[[String:Any]].self)
check("saved revision2 remains one exact plan row",revisedRows.count==1 && revisedRows[0]["revision"] as? Int==2 && revisedRows[0]["plan_id"] as? String==savedRows[0]["plan_id"] as? String)
let afterSave=tree(project),planList=popup(plans,"list")
invoke(plans,"newPlan")
check("new plan has explicit unsaved popup without losing saved rows",planList.titleOfSelectedItem?.contains("未保存")==true && reflected(plans,"rows",[[String:Any]].self).count==1 && field(plans,"titleField").stringValue.isEmpty)
plans.language = .en
check("unsaved selector translates without changing saved plan bytes",planList.titleOfSelectedItem=="New plan · unsaved" && tree(project)==afterSave)
let savedIndex=planList.itemTitles.firstIndex{$0.contains("Entered title survives")}!
planList.selectItem(at:savedIndex);invoke(plans,"selectPlan")
check("saved selector still selects exact revision and fields",field(plans,"titleField").stringValue=="Entered title survives" && field(plans,"goalField").stringValue=="Revision two goal" && reflected(plans,"selected",[String:Any]?.self)?["revision"] as? Int==2 && reflected(plans,"selected",[String:Any]?.self)?["plan_id"] as? String == savedRows[0]["plan_id"] as? String)
invoke(plans,"newPlan");invoke(plans,"save");wait{!plans.busy};plans.project=other
check("project change clears prior plan error",!field(plans,"status").stringValue.contains("rejected") && !field(plans,"status").stringValue.contains("did not return"))
let privateMessage="PRIVATE_DIAGNOSTIC_MUST_NOT_DISPLAY"
let unknown=try helper("unknown-diagnostic","import sys\nprint("+String(reflecting:privateMessage)+",file=sys.stderr)\nsys.exit(2)")
plans.core=unknown;invoke(plans,"save");wait{!plans.busy}
check("unstructured failure stays unknown and hides private diagnostic",field(plans,"status").stringValue.contains("did not return") && !field(plans,"status").stringValue.contains(privateMessage))
plans.core=installed
check("core change clears stale plan failure",!field(plans,"status").stringValue.contains("did not return"))
for (name,payload) in [("unknown-code","{\"result\":\"REJECTED\",\"classification\":\"PRIVATE_DIAGNOSTIC_MUST_NOT_DISPLAY\"}"),("wrong-envelope","{\"result\":\"OTHER\",\"classification\":\"LOCAL_INPUT\"}")] {
    let bad=try helper(name,"import sys\nprint("+String(reflecting:payload)+",file=sys.stderr)\nsys.exit(2)")
    plans.core=bad;invoke(plans,"save");wait{!plans.busy}
    check(name+" cannot claim confirmed input rejection",field(plans,"status").stringValue.contains("did not return") && !field(plans,"status").stringValue.contains(privateMessage))
}
let fixture:[String:Any] = ["requests":[["request_id":"request-fixture","issue_id":"issue-fixture","title":"Technical title 保持","publication":"COMPLETED","issue_status":"in_review","runs":[["status":"completed","agent_id":"agent-fixture"]],"review":"PASS_SCOPED","next_decision":"HUMAN_REVIEW"]],"runtime":["liveness_confirmed":true,"sample_at":"fixture-time","unresolved_effects":0,"held_requests":0,"health":["healthy":true,"failed_fields":[],"last_success_at":"fixture-success","core_sequence":19,"core_progress_at":"fixture-progress"]]]
let workflowDir=root.appendingPathComponent("workflow-fixture");try fm.createDirectory(at:workflowDir,withIntermediateDirectories:false)
let response=workflowDir.appendingPathComponent("response.json"),calls=workflowDir.appendingPathComponent("calls")
try JSONSerialization.data(withJSONObject:fixture,options:[.sortedKeys]).write(to:response)
let workflowCore=try helper("workflow-core","from pathlib import Path\nwith Path("+String(reflecting:calls.path)+").open('a') as f:f.write('call\\n')\nprint(Path("+String(reflecting:response.path)+").read_text())")
let config=workflowDir.appendingPathComponent("config.json");try Data(#"{"schema_version":3,"service":{},"deployment":{}}"#.utf8).write(to:config)
let workflow=WorkflowView(frame:.zero,preferences:preferences);workflow.project=project;workflow.core=workflowCore;workflow.useConfiguration(config);workflow.language = .zh
invoke(workflow,"readProject");wait{!workflow.busy}
let raw=workflow.output.string,callBytes=bytes(calls)
check("actual workflow read renders Chinese confirmed structured data",field(workflow,"summary").stringValue.contains("远程事项：审阅中") && workflow.status.stringValue.contains("已收到只读快照"))
workflow.language = .en
check("workflow summary and confirmation rerender English without calls",field(workflow,"summary").stringValue.contains("Remote issue: In review") && field(workflow,"summary").stringValue.contains("Last complete successful dependency observation: fixture-success") && workflow.status.stringValue.contains("Read-only snapshot received") && bytes(calls)==callBytes)
check("language retains raw JSON and technical values",workflow.output.string==raw && popup(workflow,"requests").selectedItem?.representedObject as? String=="request-fixture" && workflow.output.string.contains("core_sequence"))
workflow.language = .zh
check("language roundtrip is pure presentation",workflow.output.string==raw && bytes(calls)==callBytes && field(workflow,"summary").stringValue.contains("审阅交接：尚未确认"))
workflow.useConfiguration(config.appendingPathExtension("changed"))
check("workflow config invalidates result summary request and operation bindings",workflow.output.string.isEmpty && workflow.status.stringValue.isEmpty && field(workflow,"summary").stringValue.isEmpty && popup(workflow,"requests").numberOfItems==0 && !button(workflow,"confirmButton").isEnabled)
workflow.useConfiguration(config);invoke(workflow,"readProject");wait{!workflow.busy};workflow.core=installed
check("workflow core change clears derived result",workflow.output.string.isEmpty && field(workflow,"summary").stringValue.isEmpty)
workflow.core=workflowCore;invoke(workflow,"readProject");wait{!workflow.busy};workflow.project=other
check("workflow project change clears derived result",workflow.output.string.isEmpty && field(workflow,"summary").stringValue.isEmpty)
workflow.project=project;invoke(workflow,"readProject");wait{!workflow.busy}
popup(workflow,"actions").selectItem(at:1);invoke(workflow,"selectionChanged")
check("workflow action change clears confirmed presentation",!workflow.output.string.isEmpty && workflow.status.stringValue.isEmpty && !field(workflow,"summary").stringValue.isEmpty && !button(workflow,"confirmButton").isEnabled)
let decisionFixture:[String:Any] = ["binding_sha256":String(repeating:"c",count:64),"decisions":[["sha256":String(repeating:"a",count:64)],["sha256":String(repeating:"b",count:64)]],"input_path":root.appendingPathComponent("inert-operation.json").path]
try JSONSerialization.data(withJSONObject:decisionFixture,options:[.sortedKeys]).write(to:response)
invoke(workflow,"prepareAction");wait{!workflow.busy}
let choices=popup(workflow,"decisions"),decisionCalls=bytes(calls)
choices.selectItem(at:1);NSApp.sendAction(choices.action!,to:choices.target,from:choices)
check("decision selection clears old operation but retains exact choices without a call",workflow.output.string.isEmpty && !button(workflow,"confirmButton").isEnabled && reflected(workflow,"input",URL?.self)==nil && choices.numberOfItems==2 && choices.selectedItem?.representedObject as? String==String(repeating:"b",count:64) && bytes(calls)==decisionCalls)
invoke(workflow,"prepareDecision");wait{!workflow.busy};let preparedRaw=workflow.output.string,preparedCalls=bytes(calls);workflow.language = .en
check("new decision preparation remains usable and locally translates",field(workflow,"summary").stringValue.contains("Exact operation prepared") && preparedRaw==workflow.output.string && choices.selectedItem?.title.contains("Genuine member decision")==true && bytes(calls)==preparedCalls)
try JSONSerialization.data(withJSONObject:fixture,options:[.sortedKeys]).write(to:response)
// GUI-USABILITY-004/R1: response rebuilding must preserve exact represented
// identities, not popup indices. Only transport replies are substituted; these
// are the actual WorkflowView actions, CoreInvocation and AppKit selectors.
let repDir=root.appendingPathComponent("repopulation");try fm.createDirectory(at:repDir,withIntermediateDirectories:false)
let repResponse=repDir.appendingPathComponent("response.json"),repCalls=repDir.appendingPathComponent("calls.jsonl")
let repCore=try helper("repopulation-core","import json,sys,time\nfrom pathlib import Path\np=Path("+String(reflecting:repDir.path)+")\nwith (p/'calls.jsonl').open('a') as f:f.write(json.dumps(sys.argv[1:])+'\\n')\nif (p/'delay').exists():time.sleep(0.3)\nif (p/'fail').exists():sys.exit(2)\nprint((p/'response.json').read_text())")
let rep=WorkflowView(frame:.zero,preferences:preferences);rep.project=project;rep.core=repCore;rep.useConfiguration(config)
let rr=popup(rep,"requests"),rd=popup(rep,"decisions"),ra=popup(rep,"actions")
let r1="11111111-1111-4111-8111-111111111111",r2="22222222-2222-4222-8222-222222222222",da=String(repeating:"a",count:64),db=String(repeating:"b",count:64)
let op=repDir.appendingPathComponent("operation-B.json")
let opValue:[String:Any] = ["schema_version":1,"operation":"publish","request_id":r2,"decision":["sha256":db]]
try JSONSerialization.data(withJSONObject:opValue,options:[.sortedKeys]).write(to:op)
let opBytes=bytes(op)
func repReply(_ v:[String:Any])throws {try JSONSerialization.data(withJSONObject:v,options:[.sortedKeys]).write(to:repResponse)}
func repStatus(_ ids:[String])throws {try repReply(["requests":ids.map{["request_id":$0,"title":$0,"publication":"COMPLETED"]},"drafts":[],"business_effects":0])}
func repPreparation(_ ds:[String],operation:Bool=true)throws {
    var v:[String:Any] = ["action":"publish","binding_sha256":String(repeating:"c",count:64),"binding":["request_id":r2],"decisions":ds.map{["sha256":$0]},"business_effects":0]
    if operation {v["operation"]=opValue;v["input_path"]=op.path}
    try repReply(v)
}
func choose(_ menu:NSPopUpButton,_ id:String) {menu.select(menu.itemArray.first{$0.representedObject as? String==id});NSApp.sendAction(menu.action!,to:menu.target,from:menu)}
func repReady()throws {
    try repStatus([r1,r2]);invoke(rep,"readProject");wait{!rep.busy};choose(rr,r2)
    try repPreparation([da,db],operation:false);invoke(rep,"prepareAction");wait{!rep.busy};choose(rd,db)
    try repPreparation([da,db]);invoke(rep,"prepareDecision");wait{!rep.busy}
}
func repEmpty()->Bool {reflected(rep,"input",URL?.self)==nil && reflected(rep,"prepared",[String:Any]?.self)==nil && !button(rep,"submitButton").isEnabled && !button(rep,"confirmButton").isEnabled}
try repReady()
check("R1 decision response retains second exact decision B and R2 operation",rd.selectedItem?.representedObject as? String==db && rr.selectedItem?.representedObject as? String==r2 && reflected(rep,"preparedFields",[String:String].self)["request-id"]==r2 && reflected(rep,"input",URL?.self)==op && button(rep,"submitButton").isEnabled)
let repLog=String(data:bytes(repCalls),encoding:.utf8)!
check("R1 actual preparation argv binds R2 and B with no submit",repLog.contains(r2) && repLog.contains("--decision-sha256") && repLog.contains(db) && !repLog.contains("\"submit\"") && !repLog.contains("\"decide\""))
try repStatus([r1,r2]);invoke(rep,"readProject");wait{!rep.busy}
check("R1 fresh status retains R2 B selection and matching usable input",rr.selectedItem?.representedObject as? String==r2 && rd.selectedItem?.representedObject as? String==db && reflected(rep,"input",URL?.self)==op && button(rep,"submitButton").isEnabled && rep.output.string.contains(r1))
try repStatus([r2,r1]);invoke(rep,"readProject");wait{!rep.busy}
try repPreparation([db,da]);invoke(rep,"prepareDecision");wait{!rep.busy}
check("R1 reordered request and decision rows preserve identities rather than indices",rr.indexOfSelectedItem==0 && rd.indexOfSelectedItem==0 && rr.selectedItem?.representedObject as? String==r2 && rd.selectedItem?.representedObject as? String==db && button(rep,"submitButton").isEnabled)
let repRaw=rep.output.string,repCallBytes=bytes(repCalls);rep.language = .zh;rep.language = .en
check("R1 selected preparation translates without calls or changing technical data",bytes(repCalls)==repCallBytes && rep.output.string==repRaw && rd.selectedItem?.representedObject as? String==db && button(rep,"submitButton").isEnabled)
// Programmatic drift without target/action cannot enable either confirmation.
rr.select(rr.itemArray.first{$0.representedObject as? String==r1});rep.refresh()
check("R1 request mismatch independently disables binding and operation confirmation",!button(rep,"confirmButton").isEnabled && !button(rep,"submitButton").isEnabled)
rr.select(rr.itemArray.first{$0.representedObject as? String==r2});rd.select(rd.itemArray.first{$0.representedObject as? String==da});rep.refresh()
check("R1 decision mismatch independently disables both confirmations",!button(rep,"confirmButton").isEnabled && !button(rep,"submitButton").isEnabled)
rd.select(rd.itemArray.first{$0.representedObject as? String==db});ra.selectItem(at:1);rep.refresh()
check("R1 action mismatch independently disables both confirmations",!button(rep,"confirmButton").isEnabled && !button(rep,"submitButton").isEnabled)
ra.selectItem(at:0);rep.refresh()
check("R1 matching context remains usable without another provider call",button(rep,"submitButton").isEnabled && button(rep,"confirmButton").isEnabled && bytes(repCalls)==repCallBytes)
try repStatus([r1]);invoke(rep,"readProject");wait{!rep.busy}
check("R1 removed request clears preparation and requires explicit selection",repEmpty() && rr.selectedItem==nil && rd.numberOfItems==0 && !button(rep,"prepareButton").isEnabled && bytes(op)==opBytes)
try repStatus([r1,r2]);invoke(rep,"readProject");wait{!rep.busy}
check("R1 reappearing request cannot resurrect discarded preparation",repEmpty() && bytes(op)==opBytes)
try repReady();try repPreparation([da]);invoke(rep,"prepareDecision");wait{!rep.busy}
check("R1 missing returned decision clears preparation despite returned operation",repEmpty() && rd.selectedItem==nil && !button(rep,"decisionButton").isEnabled && rep.output.string.contains(op.lastPathComponent) && bytes(op)==opBytes)
rep.language = .zh
check("R1 missing-selection disposition rerenders without private diagnostics",rep.status.stringValue.contains("重新准备"));rep.language = .en
try repReady();try repPreparation([da,db,db]);invoke(rep,"prepareDecision");wait{!rep.busy}
check("R1 ambiguous returned decision rejects prepared action",repEmpty() && rd.selectedItem==nil && bytes(op)==opBytes)
try repReady();let repBeforeManual=bytes(repCalls);choose(rd,da)
check("R1 manual decision action still clears prepared context without calls",repEmpty() && rd.selectedItem?.representedObject as? String==da && bytes(repCalls)==repBeforeManual)
try repReady();let repBeforeRequest=bytes(repCalls);choose(rr,r1)
check("R1 manual request action clears binding without calls",repEmpty() && bytes(repCalls)==repBeforeRequest)
try repReady();try repPreparation([da,db],operation:false);invoke(rep,"prepareAction");wait{!rep.busy}
check("R1 binding-only response cannot retain prior operation input",reflected(rep,"input",URL?.self)==nil && !button(rep,"submitButton").isEnabled && button(rep,"confirmButton").isEnabled)
try repReady();let failed=repDir.appendingPathComponent("fail");try Data().write(to:failed)
invoke(rep,"prepareDecision");wait{!rep.busy};try fm.removeItem(at:failed)
check("R1 failed preparation cannot reenable a previous operation",repEmpty() && rep.status.stringValue.contains("No confirmed result") && bytes(op)==opBytes)
try repReady();let delay=repDir.appendingPathComponent("delay");try Data().write(to:delay)
try repPreparation([da,db]);invoke(rep,"prepareDecision")
let repToken=reflected(rep,"token",InspectionCancellation?.self),repBusyFields=reflected(rep,"preparedFields",[String:String].self)
invoke(rep,"readProject");invoke(rep,"selectionChanged");invoke(rep,"decisionChanged")
check("R1 busy read and selection actions preserve exact ownership and context",rep.busy && !rr.isEnabled && !rd.isEnabled && reflected(rep,"token",InspectionCancellation?.self) === repToken && reflected(rep,"preparedFields",[String:String].self)==repBusyFields)
rr.select(rr.itemArray.first{$0.representedObject as? String==r1})
wait{!rep.busy};try fm.removeItem(at:delay)
check("R1 late mismatching presentation cannot publish a prepared input",repEmpty() && bytes(op)==opBytes)
try repReady()
check("R1 fresh explicit preparation recovers after invalidation",button(rep,"submitButton").isEnabled && rd.selectedItem?.representedObject as? String==db && !rep.busy)
let allRepCalls=String(data:bytes(repCalls),encoding:.utf8)!.split(separator:"\n").map{try! JSONSerialization.jsonObject(with:Data($0.utf8)) as! [String]}
check("R1 all owned helper calls are inert status or preparation with durable file retained",allRepCalls.allSatisfy{$0.first=="desktop-native" && ["status","prepare"].contains($0[1])} && bytes(op)==opBytes && !rep.busy)
// Effectful reads preserve core completion; the owned helper runs beyond the
// cancellation grace period. No service or real provider is involved.
let slow=try helper("slow-owned-core","import time,json,os\nfrom pathlib import Path\np=Path(__file__).parent\n(p/'started').write_text(str(os.getpid()))\ntime.sleep(3.8)\n(p/'ended').write_text('complete')\nprint(json.dumps({'late':'must not become confirmed'}))")
workflow.core=slow;invoke(workflow,"readProject");wait{fm.fileExists(atPath:slow.deletingLastPathComponent().appendingPathComponent("started").path)}
let owned=reflected(workflow as CorePanel,"token",InspectionCancellation?.self)!
workflow.requestStop()
let configBefore=reflected(workflow,"config",URL?.self)
workflow.useConfiguration(config.appendingPathExtension("blocked"));invoke(workflow,"selectionChanged")
check("busy workflow controls reject context actions and retain exact token",workflow.busy && reflected(workflow,"config",URL?.self)==configBefore && reflected(workflow as CorePanel,"token",InspectionCancellation?.self) === owned && !popup(workflow,"actions").isEnabled)
wait{workflow.status.stringValue.contains("still running") || workflow.status.stringValue.contains("仍在运行")}
check("cancelled group remains owned with clear waiting disposition",workflow.busy && owned.hasRunningChild && !workflow.status.stringValue.contains("stopUnconfirmed"))
workflow.language = .zh
check("running cancellation rerenders Chinese",workflow.status.stringValue.contains("进程组") && !workflow.status.stringValue.contains("stopUnconfirmed"))
wait{!workflow.busy};let childPID=Int32(String(data:bytes(slow.deletingLastPathComponent().appendingPathComponent("started")),encoding:.utf8)!)!
check("exited cancellation remains unconfirmed with same-operation next step",workflow.status.stringValue.contains("已退出") && workflow.status.stringValue.contains("同一操作") && workflow.output.string.isEmpty && !owned.hasRunningChild && kill(childPID,0) == -1 && errno == ESRCH)
workflow.language = .en
check("late helper success is never promoted after cancellation",workflow.status.stringValue.contains("group has exited") && workflow.status.stringValue.contains("unconfirmed") && workflow.output.string.isEmpty && bytes(slow.deletingLastPathComponent().appendingPathComponent("ended"))==Data("complete".utf8))
workflow.core=workflowCore;invoke(workflow,"readProject");wait{!workflow.busy}
check("fresh explicit read recovers after exact child exit",workflow.status.stringValue.contains("Read-only snapshot received") && workflow.output.string.contains("request-fixture"))
// Optional setup context changes invalidate only derived UI bindings, not files.
let setup=SetupView(frame:.zero);setup.project=project;setup.core=workflowCore;setup.useCLI(root.appendingPathComponent("synthetic-multica"))
let setupResponse:[String:Any] = ["workspace_id":"workspace-fixture","workspaces":[["id":"workspace-fixture"]],"squads":[["id":"squad-fixture","name":"Synthetic squad"]],"runtimes":[["id":"runtime-fixture","name":"Synthetic runtime"]]]
func setResponse(_ value:[String:Any]) throws {try JSONSerialization.data(withJSONObject:value,options:[.sortedKeys]).write(to:response)}
func setupProposal() throws {
    try setResponse(setupResponse);invoke(setup,"discover");wait{!setup.busy}
    try setResponse(["proposal":["fixture":"no provider mutation"],"sha256":String(repeating:"a",count:64)])
    invoke(setup,"propose");wait{!setup.busy}
    precondition(button(setup,"applyButton").isEnabled)
}
try setupProposal();let setupRaw=setup.output.string,setupCalls=bytes(calls);setup.language = .zh
check("setup confirmation rerenders without another helper call",setup.output.string==setupRaw && bytes(calls)==setupCalls && setup.status.stringValue.contains("已收到只读快照"))
for name in ["mode","squads","runtimes","frontend"] {
    try setupProposal();let selectedOption=popup(setup,name);NSApp.sendAction(selectedOption.action!,to:selectedOption.target,from:selectedOption)
    check("setup "+name+" change invalidates proposal through wired action",popup(setup,name).action==NSSelectorFromString("proposalInputChanged") && !button(setup,"applyButton").isEnabled && setup.output.string.isEmpty && setup.status.stringValue.isEmpty)
}
for name in ["newName","model","thinking","profile"] {
    try setupProposal();let f=field(setup,name);f.stringValue="changed";setup.controlTextDidChange(Notification(name:NSText.didChangeNotification,object:f))
    check("setup "+name+" edit invalidates proposal",!button(setup,"applyButton").isEnabled && setup.output.string.isEmpty)
    f.stringValue="";setup.controlTextDidChange(Notification(name:NSText.didChangeNotification,object:f))
}
try setupProposal();setup.project=other
check("setup project context invalidates derived proposal",!button(setup,"applyButton").isEnabled && setup.output.string.isEmpty)
try setupProposal();setup.core=installed
check("setup core context invalidates derived discovery/proposal",!button(setup,"applyButton").isEnabled && popup(setup,"workspaces").numberOfItems==0 && setup.output.string.isEmpty)
setup.core=workflowCore;try setupProposal();setup.useCLI(root.appendingPathComponent("different-multica"))
check("setup CLI change clears derived results and workspace",setup.output.string.isEmpty && !button(setup,"applyButton").isEnabled && popup(setup,"workspaces").numberOfItems==0)
setup.core=workflowCore;try setupProposal();invoke(setup,"workspaceChanged");wait{!setup.busy}
check("workspace selection discards previous proposal before rediscovery",!button(setup,"applyButton").isEnabled && reflected(setup,"proposalHash",String?.self)==nil)
try setupProposal();setup.useCodex(root.appendingPathComponent("synthetic-codex"))
check("Codex selection invalidates the displaced proposal presentation",setup.output.string.isEmpty && !button(setup,"applyButton").isEnabled)
setup.core=slow;invoke(setup,"discover");precondition(setup.busy)
let setupCLI=reflected(setup,"cli",URL?.self),setupToken=reflected(setup,"token",InspectionCancellation?.self)
setup.useCLI(root.appendingPathComponent("blocked-cli"));setup.useCodex(root.appendingPathComponent("blocked-codex"));invoke(setup,"proposalInputChanged")
check("busy setup preserves exact CLI and owned token",setup.busy && reflected(setup,"cli",URL?.self)==setupCLI && reflected(setup,"token",InspectionCancellation?.self) === setupToken && !field(setup,"profile").isEnabled && !popup(setup,"workspaces").isEnabled)
wait{!setup.busy}
// Real source delivery, real files, with retained output identity.
let source=root.appendingPathComponent("Delivery source"),dest=root.appendingPathComponent("Delivery target"),dest2=root.appendingPathComponent("New target")
for p in [source,dest,dest2] { try fm.createDirectory(at:p,withIntermediateDirectories:false) }
try Data("A public synthetic example\n".utf8).write(to:source.appendingPathComponent("README.md"))
let delivery=DeliveryView(frame:.zero);delivery.useProject(source);delivery.useDestinationSelection(dest)
invoke(delivery,"run");wait{!delivery.busy}
let retained=reflected(delivery,"output",URL?.self)!,retainedTree=tree(retained)
check("actual source delivery valid completion",button(delivery,"openButton").isEnabled && field(delivery,"status").stringValue.contains("Delivery complete"))
delivery.useDestinationSelection(dest2)
check("destination invalidates old completion and open-output binding",!button(delivery,"openButton").isEnabled && !field(delivery,"status").stringValue.contains("complete") && tree(retained)==retainedTree)
delivery.useDestinationSelection(source);invoke(delivery,"run");wait{!delivery.busy}
check("actual overlap remains rejected",field(delivery,"status").stringValue.contains("Unsafe or overlapping"))
delivery.useProject(other)
check("source/project change clears old overlap failure",!field(delivery,"status").stringValue.contains("Unsafe") && !button(delivery,"openButton").isEnabled)
delivery.useProject(source);delivery.useDestinationSelection(dest);invoke(delivery,"run");wait{!delivery.busy}
let second=reflected(delivery,"output",URL?.self)!,secondTree=tree(second)
button(delivery,"docs").performClick(nil)
check("actual options action invalidates derived output without deleting either delivery",!button(delivery,"openButton").isEnabled && tree(retained)==retainedTree && tree(second)==secondTree)
// Busy state is synchronous before the worker result reaches the main loop.
invoke(delivery,"run");let sourceBefore=reflected(delivery,"source",URL?.self),destinationBefore=reflected(delivery,"destination",URL?.self)
delivery.useProject(other);delivery.useDestinationSelection(dest2);invoke(delivery,"optionsChanged")
check("delivery busy guards preserve exact selected inputs",delivery.busy && reflected(delivery,"source",URL?.self)==sourceBefore && reflected(delivery,"destination",URL?.self)==destinationBefore && !button(delivery,"docs").isEnabled)
wait{!delivery.busy}
check("durable plans remain exact after presentation-only operations",tree(project)==afterSave)
let result:[String:Any]=["result":cases.allSatisfy{$0["pass"] as? Bool == true} ? "PASS":"FAILED","cases":cases,"count":cases.count,"external_picker":"NOT_RUN","real_service_provider_effects":0,"fixture_boundary":"Actual AppKit views and CoreInvocation; installed local planning and real source delivery; workflow/setup provider replies are isolated executable fixtures. No preferences or existing App touched."]
FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject:result,options:[.prettyPrinted,.sortedKeys]))
if cases.contains(where:{$0["pass"] as? Bool != true}) { exit(1) }
