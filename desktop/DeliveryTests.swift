import Foundation

let root = URL(fileURLWithPath: CommandLine.arguments[1]).standardizedFileURL
let fm = FileManager.default
try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
var passed = [String]()
func fixture(_ name: String, _ files: [String: String]) throws -> (URL, URL) {
    let base = root.appendingPathComponent(name), source = base.appendingPathComponent("Source 空格"), destination = base.appendingPathComponent("Destination")
    try fm.createDirectory(at: source, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    try fm.createDirectory(at: destination, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    for (name, text) in files { let file = source.appendingPathComponent(name); try fm.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true); try Data(text.utf8).write(to: file) }
    return (source, destination)
}
func run(_ source: URL, _ destination: URL, options: DeliveryOptions = DeliveryOptions(), cancellation: DeliveryCancellation = DeliveryCancellation(), progress: @escaping (DeliveryProgress) -> Void = { _ in }) throws -> DeliveryResult {
    return try SourceDelivery.run(source: source, destination: destination, options: options, cancellation: cancellation, progress: progress)
}
func rejected(_ name: String, _ body: () throws -> Void) {
    do { try body(); fatalError("Expected rejection: \(name)") }
    catch is DeliveryFailure { passed.append(name) }
    catch is DeliveryInterrupted { passed.append(name) }
    catch { fatalError("Unexpected unclassified error: \(name): \(error)") }
}
let (source, destination) = try fixture("ordinary", ["src/hello.py":"print('你好')\n","README.md":"# Example\n","tests/test_example.py":"assert 2 + 2 == 4\n","docs/usage.md":"Usage\n","examples/sample.py":"print('sample')\n",".env":"private fixture", "state.sqlite3":"private fixture", "logs/debug.txt":"private fixture"])
var observed = [DeliveryProgress]()
let first = try run(source, destination) { observed.append($0) }
precondition(first.complete && first.copied == 5)
precondition(observed.contains { $0.total == 5 && $0.completed == 5 })
precondition(fm.fileExists(atPath: first.folder.appendingPathComponent("COMPLETE.json").path))
precondition(!fm.fileExists(atPath: first.folder.appendingPathComponent(".env").path))
precondition(!fm.fileExists(atPath: first.folder.appendingPathComponent("state.sqlite3").path))
passed.append("Unicode/space source, measured progress and mandatory private-state exclusions")
let original = try Data(contentsOf: source.appendingPathComponent("src/hello.py"))
let second = try run(source, destination)
precondition(first.folder != second.folder)
let unchanged = try Data(contentsOf: source.appendingPathComponent("src/hello.py"))
precondition(original == unchanged); passed.append("repeated output exclusive and input bytes unchanged")
let reduced = try run(source, destination, options: DeliveryOptions(tests: false, docs: false, examples: false, report: false))
precondition(reduced.copied == 2 && !fm.fileExists(atPath: reduced.folder.appendingPathComponent("DELIVERY-RESULT.txt").path)); passed.append("optional source groups and report selection")
let (secretSource, secretDestination) = try fixture("secret", ["main.py":"api_" + "key = 'sk-" + String(repeating: "A", count: 24) + "'\n"])
rejected("mandatory secret rejection before output") { _ = try run(secretSource, secretDestination) }
let secretOutputs = try fm.contentsOfDirectory(atPath: secretDestination.path)
precondition(secretOutputs.isEmpty)
let (keySource, keyDestination) = try fixture("key", ["key.txt":"-----BEGIN " + "PRIVATE KEY-----\nsynthetic\n"])
rejected("private key rejection") { _ = try run(keySource, keyDestination) }
let (linkSource, linkDestination) = try fixture("link", ["main.py":"print(1)\n"])
try fm.createSymbolicLink(at: linkSource.appendingPathComponent("alias.py"), withDestinationURL: linkSource.appendingPathComponent("main.py"))
rejected("input symlink rejection") { _ = try run(linkSource, linkDestination) }
rejected("output under source rejected") { _ = try run(source, source.appendingPathComponent("docs")) }
rejected("source under destination rejected") { _ = try run(source, source.deletingLastPathComponent()) }
rejected("previous output cannot be source") { _ = try run(first.folder, root) }
let before = DeliveryCancellation(); before.request()
rejected("cancel before scanning creates nothing") { _ = try run(source, destination, cancellation: before) }
let stop = DeliveryCancellation()
let partial = try run(source, destination, cancellation: stop) { value in if value.stage == "copy" { stop.request() } }
precondition(!partial.complete && partial.copied == 1 && !fm.fileExists(atPath: partial.folder.appendingPathComponent("COMPLETE.json").path)); passed.append("cancel after actual first copy retains incomplete output")
let (changeSource, changeDestination) = try fixture("change", ["a.py":"print(1)\n","b.py":"print(2)\n"])
do {
    _ = try run(changeSource, changeDestination) { value in if value.stage == "copy" && value.completed == 1 { try! Data("print(3)\n".utf8).write(to: changeSource.appendingPathComponent("b.py")) } }
    fatalError("Changed input accepted")
} catch let error as DeliveryInterrupted {
    precondition(error.copied == 1 && error.reason == .changedInput)
    precondition(!fm.fileExists(atPath: error.folder.appendingPathComponent("COMPLETE.json").path)); passed.append("mid-copy input modification rejected with exact partial location")
}
let (hardSource, hardDestination) = try fixture("hardlink", ["a.py":"print(1)\n"])
try fm.linkItem(at: hardSource.appendingPathComponent("a.py"), to: hardSource.appendingPathComponent("b.py"))
rejected("hard-linked source rejected") { _ = try run(hardSource, hardDestination) }
let (largeSource, largeDestination) = try fixture("oversize", ["a.txt":String(repeating: "a", count: 1_048_577)])
rejected("bounded file size") { _ = try run(largeSource, largeDestination) }
let (oldSource, oldDestination) = try fixture("old-output", ["main.py":"print(1)\n","previous/" + SourceDelivery.marker:"{}", "previous/do-not-copy.py":"print(2)\n"])
let old = try run(oldSource, oldDestination); precondition(old.copied == 1); passed.append("marked prior outputs excluded recursively")
let (oneSource, oneDestination) = try fixture("last-cancel", ["a.py":"print(1)\n"])
let lastStop = DeliveryCancellation()
let last = try run(oneSource, oneDestination, cancellation: lastStop) { value in if value.stage == "copy" { lastStop.request() } }
precondition(!last.complete && !fm.fileExists(atPath: last.folder.appendingPathComponent("COMPLETE.json").path)); passed.append("cancellation before completion record is not success")
let (collisionSource, collisionDestination) = try fixture("marker-collision", ["COMPLETE.json":"{\"state\":\"COMPLETE\"}","main.py":"print(1)"])
rejected("copied completion record rejected before output") { _ = try run(collisionSource, collisionDestination) }
let collisionOutputs = try fm.contentsOfDirectory(atPath: collisionDestination.path)
precondition(collisionOutputs.isEmpty)
let (swapSource, swapDestination) = try fixture("output-swap", ["main.py":"print(1)"])
rejected("last-copy directory replacement cannot write into source") {
    _ = try run(swapSource, swapDestination) { value in
        if value.stage == "copy" {
            let output = try! fm.contentsOfDirectory(at: swapDestination, includingPropertiesForKeys: nil).first!
            try! fm.moveItem(at: output, to: output.appendingPathExtension("held"))
            try! fm.createSymbolicLink(at: output, withDestinationURL: swapSource)
        }
    }
}
for name in [SourceDelivery.marker,"COMPLETE.json","DELIVERY-RESULT.txt"] { precondition(!fm.fileExists(atPath: swapSource.appendingPathComponent(name).path)) }
let (shortSource, shortDestination) = try fixture("short-secret", ["settings.py":"password = 'hunter2'"])
rejected("short password remains private") { _ = try run(shortSource, shortDestination) }
let (awsSource, awsDestination) = try fixture("aws-secret", ["settings.py":"AWS_SECRET_ACCESS_KEY = 'synthetic-private-value'"])
rejected("AWS secret alias remains private") { _ = try run(awsSource, awsDestination) }
let (sessionSource, sessionDestination) = try fixture("private-session", ["main.py":"print(1)","state/session.json":"{\"refresh_token\":\"synthetic\",\"private_request\":\"private discussion\"}"])
let sessionResult = try run(sessionSource, sessionDestination)
precondition(sessionResult.copied == 1 && !fm.fileExists(atPath: sessionResult.folder.appendingPathComponent("state").path)); passed.append("private state/session tree excluded")
let (tokenSource, tokenDestination) = try fixture("private-content", ["sample.json":"{\"refresh_token\":\"synthetic\"}"])
rejected("private token outside excluded tree rejected") { _ = try run(tokenSource, tokenDestination) }
let data = try JSONSerialization.data(withJSONObject: ["result":"PASS","count":passed.count,"cases":passed,"native_ui":"NOT_RUN"], options: [.prettyPrinted,.sortedKeys])
FileHandle.standardOutput.write(data); FileHandle.standardOutput.write(Data([10]))
