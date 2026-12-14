import AppKit
import Darwin

// Offline UI verification is explicit, uses a newly created isolated directory,
// and never selects a native configuration, real CLI, service or business provider.
// It drives the same installed controls and bundled core, not a replacement UI.
enum UIVerification {
    static func typedWorkflow(_ window:NSWindow, root:URL) throws -> [String] {
        func views(_ v:NSView)->[NSView]{[v]+v.subviews.flatMap(views)}
        func item(_ id:String)->NSView{views(window.contentView!).first{$0.accessibilityIdentifier()==id}!}
        func wait(_ f:()->Bool) throws {let end=Date().addingTimeInterval(15);while !f() && Date()<end{RunLoop.current.run(until:Date().addingTimeInterval(0.02))};if !f(){throw NSError(domain:"Typed UI timeout",code:20)}}
        func click(_ id:String) throws {let b=item(id) as! NSButton;guard b.isEnabled else{throw NSError(domain:"Disabled "+id,code:21)};b.performClick(nil)}
        func answer(_ label:String) throws {try wait{window.attachedSheet != nil};let b=views(window.attachedSheet!.contentView!).compactMap{$0 as? NSButton}.first{$0.title==label}!;b.performClick(nil);try wait{window.attachedSheet == nil}}
        let view=views(window.contentView!).first{$0 is WorkflowView} as! WorkflowView
        let savedCore=view.core,savedProject=view.project
        defer{view.core=savedCore;view.project=savedProject}
        let fixture=root.appendingPathComponent("typed-ui");try FileManager.default.createDirectory(at:fixture,withIntermediateDirectories:false)
        let core=fixture.appendingPathComponent("ai-engineering-os"),log=fixture.appendingPathComponent("calls.jsonl"),config=fixture.appendingPathComponent("config.json")
        try Data(#"{"schema_version":3,"service":{},"deployment":{}}"#.utf8).write(to:config)
        // Only this UI test transport is synthetic; installed core entry tests separately
        // exercise real admission/read-view/decision/provider wiring with isolated state.
        let script="""
        #!/usr/bin/python3
        import sys,json,time
        from pathlib import Path
        a=sys.argv[1:];base=Path(__file__).parent
        with (base/'calls.jsonl').open('a') as f:f.write(json.dumps(a)+'\\n')
        def flag(k,default=''):
            return a[a.index('--'+k)+1] if '--'+k in a else default
        verb=a[1];rid='11111111-1111-4111-8111-111111111111';action=flag('action','publish');binding={'request_id':rid,'revision':1}
        time.sleep(.1)
        if verb=='status':v={'requests':[{'request_id':rid,'title':'Synthetic request','publication':'DRAFT'}]}
        elif verb=='projects':v={'registered':False,'choices':[{'title':'Synthetic existing project','project_id':rid}]}
        elif verb=='registration':v={'action':'register' if flag('project-id') else 'promote','binding':binding,'binding_sha256':'a'*64,'root':flag('root')}
        elif verb=='request':v={'request_id':rid,'planning_reference':'SYNTHETIC_LOCAL_ONLY'}
        elif verb=='prepare':v={'action':action,'binding':binding,'binding_sha256':'b'*64,'decisions':[]}
        elif verb=='decide':
            p=base/'decision-readback';prior=p.exists();p.write_text('same-intent')
            v={'disposition':'CONFIRMED' if prior else 'OUTCOME_UNKNOWN','decision_intent':'same-intent','business_effects':0}
        else:v={'result':'REJECTED'}
        print(json.dumps(v))
        """
        try script.write(to:core,atomically:false,encoding:.utf8);try FileManager.default.setAttributes([.posixPermissions:0o700],ofItemAtPath:core.path)
        view.core=core;view.project=savedProject;view.useConfiguration(config)
        let tabs=views(window.contentView!).first{$0 is NSTabView} as! NSTabView;tabs.selectTabViewItem(at:1)
        try click("workflow-read");try wait{!view.busy}
        try click("workflow-prepare");try wait{!view.busy}
        try click("workflow-confirm-decision");try answer("Back")
        var calls=try String(contentsOf:log,encoding:.utf8);guard !calls.contains("decide") else{throw NSError(domain:"Cancelled decision sent",code:22)}
        try click("workflow-confirm-decision");try answer("Record decision");try wait{!view.busy}
        guard view.output.string.contains("OUTCOME_UNKNOWN") else{throw NSError(domain:"Unknown hidden",code:23)}
        try click("workflow-confirm-decision");try answer("Record decision");try wait{!view.busy}
        guard view.output.string.contains("CONFIRMED") else{throw NSError(domain:"Readback absent",code:24)}
        let actions=item("workflow-actions") as! NSPopUpButton;actions.selectItem(at:1);NSApp.sendAction(actions.action!,to:actions.target,from:actions)
        guard !(item("workflow-confirm-decision") as! NSButton).isEnabled else{throw NSError(domain:"Stale decision enabled",code:25)}
        try click("workflow-prepare");try wait{!view.busy}
        try click("workflow-confirm-decision");try wait{window.attachedSheet != nil}
        view.project=fixture;try answer("Record decision");try wait{!view.busy}
        calls=try String(contentsOf:log,encoding:.utf8)
        let writes=calls.components(separatedBy:"\n").filter{$0.contains("\"decide\"")}
        guard writes.count==2,writes[0]==writes[1],writes[0].contains("confirm-binding-sha256"),writes[0].contains(fileHash(Data(#"{"schema_version":3,"service":{},"deployment":{}}"#.utf8))) else{throw NSError(domain:"Stale project / binding / repeated-intent",code:26)}
        view.project=savedProject
        try click("workflow-existing");try wait{!view.busy};try click("workflow-register");try wait{!view.busy}
        guard view.output.string.contains("register") else{throw NSError(domain:"Typed registration",code:27)}
        view.fromPlan("11111111-1111-4111-8111-111111111111",1,String(repeating:"c",count:64));try wait{!view.busy}
        (item("workflow-formal-folder") as! NSTextField).stringValue="Formal-Project"
        try click("workflow-promote");try wait{!view.busy}
        guard view.output.string.contains("promote") else{throw NSError(domain:"Typed idea",code:28)}
        // Exact structured timeout classification; private diagnostics never become copy.
        let timeoutScript="#!/usr/bin/python3\nimport sys,json\nprint(json.dumps({'result':'REJECTED','classification':'DESKTOP_TIMEOUT','private':'DO_NOT_DISPLAY_PRIVATE'}),file=sys.stderr)\nsys.exit(2)\n"
        try timeoutScript.write(to:core,atomically:false,encoding:.utf8)
        let languagePicker=item("language") as! NSPopUpButton
        for lang in [Language.en,Language.zh] {
            languagePicker.selectItem(at:lang == .en ? 0 : 1);NSApp.sendAction(languagePicker.action!,to:languagePicker.target,from:languagePicker)
            try click("workflow-read");try wait{!view.busy}
            guard view.status.stringValue.contains(lang == .en ? "read deadline elapsed" : "读取已超时"),!view.status.stringValue.contains("DO_NOT_DISPLAY_PRIVATE") else{throw NSError(domain:"Timeout recovery text",code:29)}
        }
        languagePicker.selectItem(at:0);NSApp.sendAction(languagePicker.action!,to:languagePicker.target,from:languagePicker)
        return ["typed decision actual controls: cancel produces no call; explicit confirmation exposes unknown; identical reentry retains binding", "action change invalidates confirmation and project change during sheet rejects stale submission", "typed existing-project choices and exact-plan idea promotion through actual controls (synthetic transport; zero genuine mutations)", "structured deadline error has useful English/Chinese recovery with private diagnostics suppressed"]
    }

    static func run(_ window:NSWindow, root:URL, selectProject:@escaping(URL)->Void, selectDestination:@escaping(URL)->Void, finish:@escaping(Int32)->Void) {
        _ = Timer.scheduledTimer(withTimeInterval:0.1,repeats:false) { _ in
            var cases=[String]()
            let fm=FileManager.default
            var fixtureFD: Int32 = -1
            defer { if fixtureFD >= 0 { close(fixtureFD) } }
            func writeResult(_ result:[String:Any]) throws {
                var opened=stat(),named=stat()
                guard fixtureFD >= 0, fstat(fixtureFD,&opened)==0, lstat(root.path,&named)==0,
                      named.st_mode & S_IFMT == S_IFDIR, named.st_uid==getuid(),
                      opened.st_dev==named.st_dev, opened.st_ino==named.st_ino else {
                    throw NSError(domain:"Owned verification directory unavailable",code:30)
                }
                let bytes=try JSONSerialization.data(withJSONObject:result,options:[.prettyPrinted,.sortedKeys])
                let fd=openat(fixtureFD,"ui-result.json",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600)
                guard fd >= 0 else { throw NSError(domain:"Exclusive verification result required",code:31) }
                defer { close(fd) }
                try bytes.withUnsafeBytes { buffer in
                    var offset=0
                    while offset < buffer.count {
                        let count=Darwin.write(fd,buffer.baseAddress!.advanced(by:offset),buffer.count-offset)
                        if count < 0 && errno == EINTR { continue }
                        guard count > 0 else { throw NSError(domain:"Verification result write failed",code:32) }
                        offset += count
                    }
                }
                guard fsync(fd)==0, fsync(fixtureFD)==0 else { throw NSError(domain:"Verification result sync failed",code:33) }
            }
            func completedOutputs(_ destination:URL, expected:[String:String]) throws -> [String:Data] {
                var found=[String:Data]()
                for output in try fm.contentsOfDirectory(at:destination,includingPropertiesForKeys:nil) {
                    var entry=stat()
                    guard lstat(output.path,&entry)==0,entry.st_uid==getuid() else { throw NSError(domain:"Unexpected delivery entry",code:34) }
                    if output.lastPathComponent == ".DS_Store" {
                        guard entry.st_mode & S_IFMT == S_IFREG,entry.st_nlink==1 else { throw NSError(domain:"Unexpected Finder metadata object",code:35) }
                        continue
                    }
                    guard output.lastPathComponent.hasPrefix("AIOS-Delivery-"),entry.st_mode & S_IFMT == S_IFDIR else { throw NSError(domain:"Unexpected delivery entry",code:34) }
                    let manifest=output.appendingPathComponent("COMPLETE.json")
                    var metadata=stat()
                    guard lstat(manifest.path,&metadata)==0,metadata.st_mode & S_IFMT == S_IFREG,metadata.st_uid==getuid(),metadata.st_nlink==1 else { throw NSError(domain:"Completed delivery manifest required",code:36) }
                    let bytes=try Data(contentsOf:manifest)
                    let value=try JSONSerialization.jsonObject(with:bytes) as? [String:Any]
                    guard value?["state"] as? String == "COMPLETE",value?["mandatory_secret_scan"] as? Bool == true,
                          value?["copied_files"] as? Int == expected.count,value?["source_hashes"] as? [String:String] == expected else { throw NSError(domain:"Delivery manifest differs",code:37) }
                    for (name,hash) in expected {
                        let file=output.appendingPathComponent(name);var actual=stat()
                        guard lstat(file.path,&actual)==0,actual.st_mode & S_IFMT == S_IFREG,actual.st_uid==getuid(),actual.st_nlink==1,
                              fileHash(try Data(contentsOf:file))==hash else { throw NSError(domain:"Delivered content differs",code:38) }
                    }
                    found[output.lastPathComponent]=bytes
                }
                return found
            }
            func wait(_ condition:()->Bool, _ seconds:Double=20) throws {
                let end=Date().addingTimeInterval(seconds)
                while !condition() && Date()<end { RunLoop.current.run(until:Date().addingTimeInterval(0.02)) }
                if !condition() { throw NSError(domain:"UI verification timeout",code:1) }
            }
            func views(_ view:NSView)->[NSView] { [view]+view.subviews.flatMap(views) }
            func control(_ id:String)->NSView? { views(window.contentView!).first { $0.accessibilityIdentifier()==id } }
            func click(_ id:String) throws {
                guard let b=control(id) as? NSButton,b.isEnabled else { throw NSError(domain:"Unavailable control "+id,code:2) };b.performClick(nil)
            }
            func choose(_ id:String,_ folder:URL) throws {
                try click(id);try wait({window.attachedSheet is NSOpenPanel})
                let panel=window.attachedSheet as! NSOpenPanel
                panel.directoryURL=folder
                window.endSheet(panel,returnCode:.cancel)
                try wait({window.attachedSheet == nil})
                if id == "select-project" { selectProject(folder) } else { selectDestination(folder) }
            }
            func labelContains(_ text:String)->Bool { views(window.contentView!).contains { ($0 as? NSTextField)?.stringValue.contains(text)==true } }
            do {
                // Resolving an absent leaf does not reliably resolve its existing
                // parent on macOS. Validate that parent separately before mkdir.
                let parent=root.deletingLastPathComponent()
                var parentStat=stat()
                guard root.path==root.standardizedFileURL.path,root.resolvingSymlinksInPath().path==root.path,
                      parent.resolvingSymlinksInPath().path==parent.path,
                      lstat(parent.path,&parentStat)==0,parentStat.st_mode & S_IFMT == S_IFDIR,parentStat.st_uid==getuid(),
                      !fm.fileExists(atPath:root.path) else { throw NSError(domain:"Absent canonical fixture root required",code:3) }
                guard mkdir(root.path,0o700)==0 else { throw NSError(domain:"Exclusive fixture directory required",code:3) }
                fixtureFD=open(root.path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
                guard fixtureFD >= 0 else { throw NSError(domain:"Owned fixture directory could not open",code:3) }
                let project=root.appendingPathComponent("Project 空格"),dest=root.appendingPathComponent("Deliveries")
                try fm.createDirectory(at:project,withIntermediateDirectories:false);try fm.createDirectory(at:dest,withIntermediateDirectories:false)
                try Data("print('synthetic UI fixture')\n".utf8).write(to:project.appendingPathComponent("main.py"))
                guard window.isVisible,window.windowNumber>0 else { throw NSError(domain:"No native window",code:4) }
                cases.append("real visible native window")
                let languageControl=control("language") as! NSPopUpButton
                languageControl.selectItem(at:0);NSApp.sendAction(languageControl.action!,to:languageControl.target,from:languageControl)
                let environmentTabs=views(window.contentView!).first { $0 is NSTabView } as! NSTabView
                environmentTabs.selectTabViewItem(at:3)
                if let details=control("environment-advanced") as? NSButton,details.state != .on { details.performClick(nil) }
                for lang in [Language.en,Language.zh] {
                    let missing=EnvironmentMetadata.application(nil,language:lang)
                    let invalid=EnvironmentMetadata.application(["CFBundleIdentifier":17],language:lang)
                    let valid=EnvironmentMetadata.application(["CFBundleIdentifier":"synthetic.application","CFBundleShortVersionString":"2.3.4"],language:lang)
                    guard missing.contains(lang == .en ? "not found" : "未找到"),invalid.contains(lang == .en ? "incomplete" : "不完整"),valid.contains("synthetic.application · 2.3.4"),!valid.contains("Codex CLI"),EnvironmentMetadata.deferredCLI(lang).contains(lang == .en ? "NOT_INSPECTED" : "未检查") else { throw NSError(domain:"Environment provenance",code:30) }
                    languageControl.selectItem(at:lang == .en ? 0 : 1);NSApp.sendAction(languageControl.action!,to:languageControl.target,from:languageControl)
                    guard let label=control("environment-observations") as? NSTextField,label.stringValue.contains(EnvironmentMetadata.deferredCLI(lang)),label.stringValue.contains("https://developers.openai.com/codex/cli"),label.stringValue.contains("https://www.multica.ai/docs/cli"),!label.stringValue.contains("ChatGPT/Codex:") else { throw NSError(domain:"Environment displayed provenance",code:31) }
                }
                languageControl.selectItem(at:0);NSApp.sendAction(languageControl.action!,to:languageControl.target,from:languageControl)
                cases.append("actual bilingual Environment labels; missing/invalid/valid bundle fixtures; independent CLI inspection guidance without auto-open")
                environmentTabs.selectTabViewItem(at:4)
                let setup=views(window.contentView!).first{$0 is SetupView} as! SetupView
                let toolRoot=root.appendingPathComponent("version-tool");try fm.createDirectory(at:toolRoot,withIntermediateDirectories:false)
                let tool=toolRoot.appendingPathComponent("codex")
                for (script,expected) in [("#!/bin/sh\necho codex-cli 0.159.2\n","AVAILABLE"),("#!/bin/sh\necho codex-cli 0.159.2\necho 'PATH warning: synthetic' >&2\n","AVAILABLE_WITH_WARNING"),("#!/bin/sh\necho wrong-tool\n","MALFORMED"),("#!/bin/sh\nexit 7\n","EXIT_NONZERO")] {
                    try script.write(to:tool,atomically:false,encoding:.utf8);try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:tool.path)
                    setup.useCodex(tool);try click("setup-codex-inspect");try wait({!setup.busy})
                    guard setup.output.string.contains(expected) else {throw NSError(domain:"Actual installed Codex version state",code:32)}
                }
                setup.useCodex(toolRoot.appendingPathComponent("missing/codex"));try click("setup-codex-inspect");try wait({!setup.busy})
                guard setup.output.string.contains("MISSING") else {throw NSError(domain:"Missing Codex executable",code:33)}
                let alias=toolRoot.appendingPathComponent("alias");try fm.createSymbolicLink(at:alias,withDestinationURL:tool)
                setup.useCodex(alias);try click("setup-codex-inspect");try wait({!setup.busy})
                guard setup.output.string.contains("REJECTED_INPUT") else {throw NSError(domain:"Aliased Codex executable",code:34)}
                for lang in [Language.en,Language.zh] {
                    languageControl.selectItem(at:lang == .en ? 0 : 1);NSApp.sendAction(languageControl.action!,to:languageControl.target,from:languageControl)
                    guard (control("setup-codex-result") as? NSTextField)?.stringValue.contains(lang == .en ? "identity rejected" : "身份被拒绝")==true else {throw NSError(domain:"Bilingual Codex failure",code:35)}
                }
                languageControl.selectItem(at:0);NSApp.sendAction(languageControl.action!,to:languageControl.target,from:languageControl)
                cases.append("Codex version actual installed core and UI: valid/warning/malformed/nonzero/missing/alias, bounded real isolated children; bilingual result")
                let setupTool=toolRoot.appendingPathComponent("multica")
                let workspaceScript = """
                #!/bin/sh
                case "$*" in
                  --version) echo 'multica version 0.5.3';;
                  'daemon status --output json') echo '{"status":"running","os":"darwin","cli_version":"0.6.1","workspaces":[{"id":"11111111-1111-4111-8111-111111111111","runtimes":["22222222-2222-4222-8222-222222222222"]},{"id":"33333333-3333-4333-8333-333333333333","runtimes":["44444444-4444-4444-8444-444444444444"]}]}';;
                  '--workspace-id 11111111-1111-4111-8111-111111111111 squad list --output json'|'--workspace-id 11111111-1111-4111-8111-111111111111 runtime list --output json'|'--workspace-id 11111111-1111-4111-8111-111111111111 runtime profile list --output json') echo '[]';;
                  *) exit 5;;
                esac
                """
                try (workspaceScript+"\n").write(to:setupTool,atomically:false,encoding:.utf8);try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:setupTool.path)
                setup.useCLI(setupTool);try click("setup-discover");try wait({!setup.busy})
                guard setup.output.string.contains("SELECTION_REQUIRED"),let workspace=control("setup-workspace") as? NSPopUpButton,workspace.numberOfItems==3,workspace.indexOfSelectedItem==0 else {throw NSError(domain:"Workspace selection required",code:36)}
                workspace.selectItem(at:1);NSApp.sendAction(workspace.action!,to:workspace.target,from:workspace);try wait({!setup.busy})
                let selected=try JSONSerialization.jsonObject(with:Data(setup.output.string.utf8)) as? [String:Any]
                let isTask=["MULTICA_TASK_ID","MULTICA_AGENT_ID","MULTICA_TOKEN"].contains { !(ProcessInfo.processInfo.environment[$0] ?? "").isEmpty }
                let expectedAuthentication=isTask ? "TASK_READ_ONLY" : "CONFIGURED_CLI_READ_SUCCEEDED"
                guard selected?["inventory_state"] as? String == "AVAILABLE",
                      selected?["workspace_state"] as? String == "SELECTED",
                      selected?["workspace_id"] as? String == "11111111-1111-4111-8111-111111111111",
                      selected?["authentication"] as? String == expectedAuthentication,
                      workspace.indexOfSelectedItem==1 else {throw NSError(domain:"Installed workspace serialization",code:37)}
                workspace.selectItem(at:2);NSApp.sendAction(workspace.action!,to:workspace.target,from:workspace);try wait({!setup.busy})
                guard setup.output.string.contains("UNVERIFIED_TRANSPORT_FAILURE"),(control("setup-apply") as? NSButton)?.isEnabled==false else {throw NSError(domain:"Workspace change invalidation",code:38)}
                cases.append("actual SetupView + bundled entry: ambiguous local workspaces, explicit scoped selection, rejected neighboring scope and stale apply denial; isolated child only")
                environmentTabs.selectTabViewItem(at:0)
                try choose("select-project",project)
                guard labelContains(project.path) else { throw NSError(domain:"Picker selected a different project",code:5) }
                cases.append("actual picker display/cancel; Unicode/space selection injected into the same consumer (user selection NOT_RUN)")
                let tabs=views(window.contentView!).first { $0 is NSTabView } as! NSTabView
                tabs.selectTabViewItem(at:3)
                try click("inspect-core");try wait({labelContains("Inspection complete")})
                try click("inspect-core");try wait({labelContains("Inspection complete")})
                cases.append("repeated bundled installed-core inspection")
                tabs.selectTabViewItem(at:0)
                try click("plan-reload");try wait({(control("plan-save") as? NSButton)?.isEnabled==true})
                for (id,value) in [("plan-title","Synthetic UI plan"),("plan-goal","Exercise actual controls without a business effect"),("plan-criteria","Keep publication separate; Preserve history")] {
                    (control(id) as! NSTextField).stringValue=value
                }
                let title=control("plan-title") as! NSTextField
                let focused=window.makeFirstResponder(title)
                let accessible=NSAccessibility.unignoredDescendant(of:title) as? NSAccessibilityProtocol
                let role=accessible?.accessibilityRole()?.rawValue ?? "nil"
                if let image=window.contentView!.bitmapImageRepForCachingDisplay(in:window.contentView!.bounds) {
                    window.contentView!.cacheDisplay(in:window.contentView!.bounds,to:image)
                    try image.representation(using:.png,properties:[:])!.write(to:root.appendingPathComponent("keyboard-view.png"))
                }
                try JSONSerialization.data(withJSONObject:["focused":focused,"role":role,"enabled":title.isEnabled,"editable":title.isEditable,"frame":NSStringFromRect(title.frame),"first_responder":String(describing:window.firstResponder)],options:[.prettyPrinted,.sortedKeys]).write(to:root.appendingPathComponent("keyboard.json"))
                guard focused, accessible?.isAccessibilityElement()==true,accessible?.accessibilityIdentifier()=="plan-title",accessible?.accessibilityLabel()=="Plan title",
                      title.currentEditor() === window.firstResponder,(title.currentEditor() as? NSTextView)?.delegate === title,
                      [NSAccessibility.Role.textField.rawValue,NSAccessibility.Role.textArea.rawValue].contains(role) else { throw NSError(domain:"Keyboard/accessibility",code:6) }
                title.currentEditor()?.doCommand(by:#selector(NSResponder.insertTab(_:)))
                let goal=control("plan-goal") as! NSTextField
                guard goal.currentEditor() === window.firstResponder,(goal.currentEditor() as? NSTextView)?.delegate === goal else { throw NSError(domain:"Next field focus",code:6) }
                cases.append("native unignored accessibility cell labels/identifiers; real field editor and next-field focus")
                try click("plan-save");try wait({labelContains("Draft · r1")})
                try click("plan-approve");try wait({window.attachedSheet != nil})
                let approval=views(window.attachedSheet!.contentView!).compactMap{$0 as? NSButton}.first{$0.title=="Approve planning"}!
                approval.performClick(nil);try wait({labelContains("Planning approved · r1")})
                cases.append("actual create and exact saved-revision planning approval")
                try click("plan-request");try wait({labelContains("Confirmed core response")})
                let drafts=try fm.contentsOfDirectory(at:project.appendingPathComponent(".ai/drafts"),includingPropertiesForKeys:nil).filter{ !$0.lastPathComponent.hasPrefix(".") }
                guard drafts.count==1 else { throw NSError(domain:"Draft conversion",code:7) }
                cases.append("approved plan to actual inert installed project draft")
                cases += try typedWorkflow(window,root:root)
                tabs.selectTabViewItem(at:0);try click("plan-cancel");try wait({labelContains("Cancelled · r1")})
                try click("plan-resume");try wait({labelContains("Draft · r1")})
                cases.append("cancel/resume invalidates planning approval")
                tabs.selectTabViewItem(at:2)
                try choose("delivery-destination",dest);try click("delivery-run");try wait({labelContains("Delivery complete")})
                let expected=["main.py":fileHash(try Data(contentsOf:project.appendingPathComponent("main.py")))]
                let first=try completedOutputs(dest,expected:expected)
                guard first.count==1 else { throw NSError(domain:"Delivery",code:8) }
                try click("delivery-open");cases.append("explicit output opening through NSWorkspace")
                // Finder metadata is nondeterministic; seed the exact ordinary
                // metadata entry only when absent so this boundary always runs.
                let finderMetadata=dest.appendingPathComponent(".DS_Store")
                if !fm.fileExists(atPath:finderMetadata.path) { try Data("synthetic Finder metadata fixture\n".utf8).write(to:finderMetadata,options:.withoutOverwriting) }
                try click("delivery-run");try wait({labelContains("Delivery complete")})
                let outputs=try completedOutputs(dest,expected:expected)
                guard outputs.count==2,first.allSatisfy({outputs[$0.key]==$0.value}) else { throw NSError(domain:"Repeated delivery",code:9) }
                cases.append("native delivery controls, exclusive repetition, private .ai exclusion")
                let unexpected=dest.appendingPathComponent("unexpected.txt")
                try Data("unexpected test entry\n".utf8).write(to:unexpected,options:.withoutOverwriting)
                var rejected=false
                do { _=try completedOutputs(dest,expected:expected) } catch { rejected=true }
                try fm.removeItem(at:unexpected)
                guard rejected else { throw NSError(domain:"Unexpected output entry accepted",code:39) }
                let outputAlias=dest.appendingPathComponent("AIOS-Delivery-alias")
                try fm.createSymbolicLink(at:outputAlias,withDestinationURL:project)
                rejected=false
                do { _=try completedOutputs(dest,expected:expected) } catch { rejected=true }
                try fm.removeItem(at:outputAlias)
                guard rejected else { throw NSError(domain:"Aliased output accepted",code:40) }
                let invalid=root.appendingPathComponent("invalid-output-objects")
                try fm.createDirectory(at:invalid,withIntermediateDirectories:false)
                let invalidMetadata=invalid.appendingPathComponent(".DS_Store")
                for kind in ["directory","symlink","hardlink"] {
                    if kind == "directory" { try fm.createDirectory(at:invalidMetadata,withIntermediateDirectories:false) }
                    else if kind == "symlink" { try fm.createSymbolicLink(at:invalidMetadata,withDestinationURL:project.appendingPathComponent("main.py")) }
                    else { try fm.linkItem(at:project.appendingPathComponent("main.py"),to:invalidMetadata) }
                    rejected=false
                    do { _=try completedOutputs(invalid,expected:expected) } catch { rejected=true }
                    try fm.removeItem(at:invalidMetadata)
                    guard rejected else { throw NSError(domain:"Unsafe Finder metadata accepted",code:41) }
                }
                let invalidOutput=invalid.appendingPathComponent("AIOS-Delivery-invalid")
                try fm.createDirectory(at:invalidOutput,withIntermediateDirectories:false)
                let invalidManifest=invalidOutput.appendingPathComponent("COMPLETE.json")
                try Data("invalid JSON\n".utf8).write(to:invalidManifest,options:.withoutOverwriting)
                rejected=false
                do { _=try completedOutputs(invalid,expected:expected) } catch { rejected=true }
                guard rejected else { throw NSError(domain:"Malformed completion accepted",code:42) }
                try first.values.first!.write(to:invalidManifest)
                try Data("changed payload\n".utf8).write(to:invalidOutput.appendingPathComponent("main.py"),options:.withoutOverwriting)
                rejected=false
                do { _=try completedOutputs(invalid,expected:expected) } catch { rejected=true }
                guard rejected else { throw NSError(domain:"Changed completed payload accepted",code:43) }
                cases.append("exact regular Finder metadata tolerance; unknown/alias entries, unsafe metadata, malformed manifest and changed payload reject; earlier output preserved")
                try Data("password = 'synthetic-secret'\n".utf8).write(to:project.appendingPathComponent("secret.py"))
                try click("delivery-run");try wait({labelContains("possible secret detected")})
                try fm.removeItem(at:project.appendingPathComponent("secret.py")) // only this test's own fixture
                try click("delivery-run");try wait({labelContains("Delivery complete")})
                cases.append("actual UI secret failure and safe recovery")
                for i in 0..<1000 { try Data(String(repeating:"# synthetic source\n",count:100).utf8).write(to:project.appendingPathComponent("case-\(i).py")) }
                try click("delivery-run");try click("delivery-cancel")
                try wait({labelContains("Cancelled")})
                cases.append("responsive cancellation through actual UI controls")
                window.setContentSize(NSSize(width:760,height:620));window.contentView!.layoutSubtreeIfNeeded()
                guard tabs.frame.height>=350,tabs.frame.width>500 else { throw NSError(domain:"Window scaling",code:10) }
                cases.append("small-window scrollable layout and backing scale \(window.backingScaleFactor)")
                let picker=control("language") as! NSPopUpButton;picker.selectItem(at:1);NSApp.sendAction(picker.action!,to:picker.target,from:picker)
                guard labelContains("源码"),UserDefaults.standard.string(forKey:"language")=="zh" else { throw NSError(domain:"Language",code:11) }
                cases.append("Chinese labels/progress state and persisted language")
                window.setContentSize(NSSize(width:1000,height:940));tabs.selectTabViewItem(at:0);window.contentView!.layoutSubtreeIfNeeded()
                if let image=window.contentView!.bitmapImageRepForCachingDisplay(in:window.contentView!.bounds) {
                    window.contentView!.cacheDisplay(in:window.contentView!.bounds,to:image)
                    try image.representation(using:.png,properties:[:])!.write(to:root.appendingPathComponent("native-view.png"))
                }
                let result:[String:Any]=["result":"PASS_ISOLATED_UI_CONTROLS","picker_user_selection":"NOT_RUN; out-of-process picker requires external interaction","cases":cases,"count":cases.count,"pid":getpid(),"window_number":window.windowNumber,"provider_effects":0,"fixture_root":root.path,"capture":"actual AppKit rendered own view; not external screen capture","external_accessibility_automation":"NOT_PROVEN","relaunch_language":"pending second launch"]
                try writeResult(result)
                finish(0)
            } catch {
                // Never write to a rejected existing root, follow a substituted
                // root, or overwrite an earlier result while reporting failure.
                if fixtureFD >= 0 { try? writeResult(["result":"FAILED","completed_cases":cases,"error":String(describing:error)]) }
                FileHandle.standardError.write(Data("UI_VERIFICATION_FAILED \(error)\n".utf8))
                // Ordinary app delegate owns any outstanding cancellation; never force an exit.
                finish(1)
            }
        }
    }
}
