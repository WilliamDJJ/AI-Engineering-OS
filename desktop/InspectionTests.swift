import Foundation

let root = URL(fileURLWithPath: CommandLine.arguments[1]).standardizedFileURL
let installed = URL(fileURLWithPath: CommandLine.arguments[2]).standardizedFileURL
let fm = FileManager.default
try fm.createDirectory(at: root, withIntermediateDirectories: false)
var passed: [String] = []
func executable(_ name: String, _ body: String) throws -> URL {
    let directory = root.appendingPathComponent(name)
    try fm.createDirectory(at: directory, withIntermediateDirectories: false)
    let path = directory.appendingPathComponent("ai-engineering-os")
    try ("#!/usr/bin/python3\n" + body + "\n").write(to: path, atomically: false, encoding: .utf8)
    try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path.path)
    return path
}
func expectError(_ name: String, _ path: URL, token: InspectionCancellation = InspectionCancellation(),
                 timeout: TimeInterval = 2, check: (InspectionError) -> Bool) {
    do { _ = try CoreInspection.run(path, cancellation: token, timeout: timeout); fatalError("Unexpected success: \(name)") }
    catch let error as InspectionError { precondition(check(error), "Unexpected error in \(name): \(error)"); passed.append(name) }
    catch { fatalError("Unbounded error: \(error)") }
}

let good = try executable("Unicode 空格", "import json,sys\nassert sys.argv[1:]==['doctor']\nprint(json.dumps({'version':'fixture','python':'3.12','account_lookup':False,'isolated':True,'native_acceptance':False,'package':{}}))")
let summary = try CoreInspection.run(good, cancellation: InspectionCancellation())
precondition(summary.version == "fixture"); passed.append("real child argv, UTF-8 and spaces")
let original = try Data(contentsOf: good)
_ = try CoreInspection.run(good, cancellation: InspectionCancellation())
let afterRepeat = try Data(contentsOf: good)
precondition(afterRepeat == original); passed.append("repeat inspection preserves input bytes")

let alias = root.appendingPathComponent("alias")
try fm.createSymbolicLink(at: alias, withDestinationURL: good.deletingLastPathComponent())
expectError("symlink alias rejected", alias.appendingPathComponent("ai-engineering-os")) {
    if case .invalidExecutable = $0 { return true }; return false
}
let bad = try executable("invalid-json", "print('not-json')")
expectError("malformed response rejected", bad) { if case .invalidResponse = $0 { return true }; return false }
let rejected = try executable("failed", "import sys\nprint('private diagnostic must not escape',file=sys.stderr)\nsys.exit(2)")
expectError("failed child retains bounded exit code only", rejected) { if case .exit(2) = $0 { return true }; return false }
let excess = try executable("large-output", "import sys\nsys.stdout.write('x'*100000)\nsys.stdout.flush()")
expectError("output limit drains and stops owned child", excess) { if case .stopped(.outputLimit) = $0 { return true }; return false }
let slow = try executable("slow", "import time\ntime.sleep(20)")
expectError("timeout confirms child exit", slow, timeout: 0.15) { if case .stopped(.timeout) = $0 { return true }; return false }
let cancel = InspectionCancellation()
DispatchQueue.global().asyncAfter(deadline: .now() + 0.15) { cancel.request() }
expectError("cancel running owned child", slow, token: cancel) { if case .stopped(.cancelled) = $0 { return true }; return false }
let beforeStart = InspectionCancellation(); beforeStart.request()
expectError("cancel before launch", good, token: beforeStart) { if case .stopped(.cancelled) = $0 { return true }; return false }
let lateMarker = root.appendingPathComponent("late-effect")
let descendant = try executable("descendant", "import os,time,json\nif os.fork()==0:\n time.sleep(1.8)\n open(" + String(reflecting: lateMarker.path) + ", 'w').write('late')\n os._exit(0)\nprint(json.dumps({'version':'fixture','python':'3.12','account_lookup':False,'isolated':True,'native_acceptance':False,'package':{}}),flush=True)\nos._exit(0)")
let descendantToken = InspectionCancellation()
expectError("leader exit retains descendant group and cancels it", descendant, token: descendantToken) { if case .stopped(.readFailure) = $0 { return true }; return false }
Thread.sleep(forTimeInterval: 1.9)
precondition(!descendantToken.hasRunningChild && !fm.fileExists(atPath: lateMarker.path))
let held = try executable("held-descendant", "import os,signal,time\nif os.fork()==0:\n signal.signal(signal.SIGTERM,signal.SIG_IGN)\n time.sleep(3.5)\n os._exit(0)\nos._exit(0)")
let heldToken = InspectionCancellation()
expectError("unresolved descendant retains ownership", held, token: heldToken, timeout: 5) { if case .stopUnconfirmed = $0 { return true }; return false }
precondition(heldToken.hasRunningChild)
let deadline = Date().addingTimeInterval(3)
while heldToken.hasRunningChild && Date() < deadline { Thread.sleep(forTimeInterval: 0.02) }
precondition(!heldToken.hasRunningChild)
let actual = try CoreInspection.run(installed, cancellation: InspectionCancellation())
precondition(actual.version == "1.1.3" && actual.python == "3.12.14")
passed.append("actual installed 1.1.3 core doctor")
let result: [String: Any] = ["result": "PASS", "count": passed.count, "cases": passed,
                           "actual_core_version": actual.version, "gui_interactions": "NOT_RUN",
                           "new_provider_effects": 0, "production_mutations": 0]
let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
FileHandle.standardOutput.write(data); FileHandle.standardOutput.write(Data([10]))
