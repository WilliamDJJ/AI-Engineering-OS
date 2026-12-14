// Development preparation. Real integration is closed; --synthetic-fd never
// constructs LoginItems. No Keychain lookup, item access or UI in that route.
import Foundation
import Security
import CryptoKit
import AppKit
import Darwin

// The builder substitutes the digest of this original packaged source before
// compiling. The executable digest is computed separately at runtime.
let compiledSourceSHA256 = "BUILD_SOURCE_SHA256"

enum Failure: String, Error {
    case invalid = "INVALID_INPUT", binding = "BINDING_MISMATCH", disabled = "INTEGRATION_DISABLED"
    case denied = "DENIED", locked = "LOCKED_OR_INTERACTION_REQUIRED", unavailable = "UNAVAILABLE"
    case missing = "NOT_FOUND", duplicate = "DUPLICATE", conflict = "OPERATION_CONFLICT"
    case unknown = "OUTCOME_UNKNOWN", deadline = "DEADLINE_EXPIRED", cancelled = "CANCELLED"
    case stale = "CHALLENGE_STALE", revoked = "REMOVED_RECONCILE_REQUIRED"
    case consent = "CONSENT_REQUIRED", expired = "CONSENT_EXPIRED", used = "CONSENT_CONSUMED"
}
func require(_ ok: Bool, _ error: Failure = .invalid) throws { if !ok { throw error } }
func sha(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
func wire(_ value: Any) throws -> Data {
    try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
}
func object(_ v: Any?) throws -> [String:Any] { guard let v = v as? [String:Any] else { throw Failure.invalid }; return v }
func text(_ v: Any?) throws -> String { guard let v = v as? String else { throw Failure.invalid }; return v }
func fields(_ v: [String:Any], _ names: [String]) throws { try require(Set(v.keys) == Set(names)) }
func match(_ s: String, _ pattern: String) -> Bool { s.range(of: pattern, options: .regularExpression) != nil }
func number(_ v: Any?) throws -> Int64 {
    guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), String(cString:n.objCType) != "d",
          n.int64Value >= 0, n.int64Value <= 9007199254740991 else { throw Failure.invalid }
    return n.int64Value
}
func uuid(_ v: Any?) throws -> String {
    let s = try text(v); try require(match(s,"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")); return s
}
func bytes(_ s: String, _ length: Int) throws -> Data {
    guard let d = Data(base64Encoded:s), d.count == length, d.base64EncodedString() == s else { throw Failure.invalid }; return d
}
func canonical(_ raw: Data) throws -> [String:Any] {
    try require(raw.count > 0 && raw.count <= 32768)
    let v = try object(JSONSerialization.jsonObject(with:raw)); try require(try wire(v) == raw); return v
}

struct Binding {
    let value: [String:Any]
    let account: String
    init(_ v: [String:Any]) throws {
        try fields(v,["uid","site_id","site_origin","owner_id","device_id"])
        try require(try number(v["uid"]) == Int64(getuid()) && getuid() == geteuid(), .binding)
        for k in ["site_id","owner_id","device_id"] { try require(match(try text(v[k]),"^[A-Za-z0-9_-]{1,128}$"), .binding) }
        let origin = try text(v["site_origin"])
        try require(origin.utf8.count <= 253 && match(origin,"^https://[a-z0-9]+([.-][a-z0-9]+)*$"), .binding)
        value = v; account = "v1:" + sha(try wire(v))
    }
    func check() throws { try require(try number(value["uid"]) == Int64(getuid()) && getuid() == geteuid(), .binding) }
    func service(_ purpose: String) throws -> String {
        try require(["site-gate","device-signing"].contains(purpose)); return "org.ai-engineering-os.relay." + purpose + ".v1"
    }
}

// Data is an encoded record inside the protected item, never an ordinary output.
protocol Items: AnyObject {
    func read(_ purpose: String) throws -> Data?
    func add(_ purpose: String, _ data: Data) throws
    func update(_ purpose: String, _ data: Data) throws
    func remove(_ purpose: String) throws
}
func status(_ code: OSStatus) throws {
    switch code {
    case errSecSuccess: return
    case errSecItemNotFound: throw Failure.missing
    case errSecDuplicateItem: throw Failure.duplicate
    case errSecInteractionNotAllowed: throw Failure.locked
    case errSecAuthFailed, errSecUserCanceled: throw Failure.denied
    default: throw Failure.unavailable
    }
}

// Not a default-search-list query. The selector is derived from passwd for the
// same real/effective UID, never HOME, a request path or an arbitrary keychain.
// This constructor can only be reached after the separate live gate and UI.
final class LoginItems: Items {
    let binding: Binding
    let keychain: SecKeychain
    init(_ binding: Binding) throws {
        try binding.check()
        // Classic per-process interaction policy. SecItem's Data Protection
        // authentication-UI flags do not guarantee this for legacy items.
        try status(SecKeychainSetUserInteractionAllowed(false))
        guard let pw = getpwuid(getuid()), let home = pw.pointee.pw_dir else { throw Failure.unavailable }
        let directory = String(cString:home) + "/Library/Keychains"
        let path = directory + "/login.keychain-db"
        // Reject redirected homes/keychain selectors. Never create/unlock one.
        try require(URL(fileURLWithPath:path).resolvingSymlinksInPath().path == path, .binding)
        var keychain: SecKeychain?
        try status(SecKeychainOpen(path, &keychain))
        guard let selected = keychain else { throw Failure.unavailable }
        var length: UInt32 = 4096; var buffer = [CChar](repeating:0,count:4096)
        try status(SecKeychainGetPath(selected, &length, &buffer))
        try require(String(cString:buffer) == path, .binding)
        var state: SecKeychainStatus = 0
        try status(SecKeychainGetStatus(selected, &state))
        try require(state & kSecUnlockStateStatus != 0, .locked)
        self.binding = binding; self.keychain = selected
    }
    func query(_ purpose: String) throws -> [String:Any] {
        try binding.check()
        return [kSecClass as String:kSecClassGenericPassword,
                kSecAttrService as String:try binding.service(purpose),
                kSecAttrAccount as String:binding.account,
                kSecMatchSearchList as String:[keychain]]
    }
    func read(_ purpose: String) throws -> Data? {
        var q = try query(purpose); q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?; let code = SecItemCopyMatching(q as CFDictionary, &result)
        if code == errSecItemNotFound { return nil }; try status(code)
        guard let data = result as? Data, data.count <= 8192 else { throw Failure.unavailable }; return data
    }
    func add(_ purpose: String, _ data: Data) throws {
        var q = try query(purpose); q.removeValue(forKey:kSecMatchSearchList as String)
        var access: SecAccess?
        // nil trusted list means only the creating native helper; not all apps.
        try status(SecAccessCreate("AI Engineering OS " + purpose as CFString, nil, &access))
        guard let access = access else { throw Failure.unavailable }
        q[kSecUseKeychain as String] = keychain; q[kSecAttrAccess as String] = access; q[kSecValueData as String] = data
        let code = SecItemAdd(q as CFDictionary,nil)
        if code == errSecDuplicateItem { throw Failure.duplicate }
        if code == errSecUserCanceled || code == errSecAuthFailed { throw Failure.denied }
        if code == errSecInteractionNotAllowed { throw Failure.locked }
        if code != errSecSuccess { throw Failure.unknown }
    }
    func update(_ purpose: String, _ data: Data) throws {
        let code = SecItemUpdate(try query(purpose) as CFDictionary,[kSecValueData as String:data] as CFDictionary)
        if code == errSecItemNotFound { throw Failure.missing }
        if code == errSecAuthFailed || code == errSecUserCanceled { throw Failure.denied }
        if code == errSecInteractionNotAllowed { throw Failure.locked }
        if code != errSecSuccess { throw Failure.unknown }
    }
    func remove(_ purpose: String) throws {
        let code = SecItemDelete(try query(purpose) as CFDictionary)
        if code == errSecItemNotFound { throw Failure.missing }
        if code == errSecAuthFailed || code == errSecUserCanceled { throw Failure.denied }
        if code == errSecInteractionNotAllowed { throw Failure.locked }
        if code != errSecSuccess { throw Failure.unknown }
    }
}

final class MemoryItems: Items {
    var values = [String:Data](); var fault = "none"; var reads = 0; var writes = 0
    var checkpoint: (() throws -> Void)?
    func before() throws {
        if fault == "denied" { throw Failure.denied }
        if fault == "locked" { throw Failure.locked }
        if fault == "unavailable" { throw Failure.unavailable }
        if fault == "cancelled" { throw Failure.cancelled }
        if fault == "slow" { Thread.sleep(forTimeInterval:11); throw Failure.deadline }
    }
    func after() throws {
        let lost = fault == "lost_write"; if lost { fault = "none" }
        try checkpoint?() // The actual mutation/counter commits before reply loss.
        if lost { throw Failure.unknown }
    }
    func read(_ p: String) throws -> Data? { try before(); if fault == "read_delay" { Thread.sleep(forTimeInterval:0.08) }; reads += 1; return values[p] }
    func add(_ p: String, _ d: Data) throws { try before(); if values[p] != nil { throw Failure.duplicate }; values[p] = d; writes += 1; try after() }
    func update(_ p: String, _ d: Data) throws { try before(); if values[p] == nil { throw Failure.missing }; values[p] = d; writes += 1; try after() }
    func remove(_ p: String) throws { try before(); if values[p] == nil { throw Failure.missing }; values.removeValue(forKey:p); writes += 1; try after() }
}

// Explicit synthetic backing: an anonymous owner-only file descriptor supplied
// only to a synthetic child. Never a Keychain selector, secret getter or service.
// It retains native committed state/counters across serial bounded invocations.
final class SyntheticBacking {
    let fd: Int32; let handle: FileHandle
    init(_ value: Any?) throws {
        let n = try number(value); try require(n > 2 && n <= Int32.max)
        fd = Int32(n); var info = stat()
        try require(fstat(fd,&info) == 0 && info.st_uid == getuid() && info.st_nlink == 0 &&
                    info.st_mode & S_IFMT == S_IFREG && info.st_mode & 0o777 == 0o600 && info.st_size <= 32768)
        handle = FileHandle(fileDescriptor:fd,closeOnDealloc:false)
    }
    func load(_ session: Session) throws {
        guard let memory = session.items as? MemoryItems, let keys = session.keys as? PublishedKeys else { throw Failure.invalid }
        try handle.seek(toOffset:0); let raw = try handle.readToEnd() ?? Data()
        if raw.isEmpty { return }
        let v = try canonical(raw)
        try fields(v,["schema","binding","source","helper","values","reads","writes","generations","pending","removed","cancelled"])
        try require(try number(v["schema"]) == 1 && wire(v["binding"]!) == wire(session.binding.value) &&
                    text(v["source"]) == compiledSourceSHA256 && text(v["helper"]) == sha(Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[0]))),.binding)
        for (purpose,value) in try object(v["values"]) {
            _ = try session.binding.service(purpose)
            let r = try object(value); let secret = try text(r["value"])
            try require(purpose == "device-signing" ? secret == "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=" : secret.hasPrefix("SYNTHETIC_ONLY_"))
            memory.values[purpose] = try wire(r)
            _ = try session.record(purpose)
        }
        memory.reads = Int(try number(v["reads"])); memory.writes = Int(try number(v["writes"])); keys.generations = Int(try number(v["generations"]))
        for (purpose,id) in try object(v["pending"]) { _ = try session.binding.service(purpose); session.pending[purpose] = try uuid(id) }
        guard let removed = v["removed"] as? [String], let cancelled = v["cancelled"] as? Bool else { throw Failure.invalid }
        for purpose in removed { _ = try session.binding.service(purpose) }
        session.removed = Set(removed); session.cancelled = cancelled
    }
    func save(_ session: Session) throws {
        guard let memory = session.items as? MemoryItems, let keys = session.keys as? PublishedKeys else { throw Failure.invalid }
        var values = [String:Any]()
        for (purpose,raw) in memory.values {
            let r = try canonical(raw); let value = try text(r["value"])
            try require(purpose == "device-signing" ? value == "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=" : purpose == "site-gate" && value.hasPrefix("SYNTHETIC_ONLY_"))
            values[purpose] = r
        }
        let raw = try wire(["schema":1,"binding":session.binding.value,"source":compiledSourceSHA256,
            "helper":sha(Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[0]))),"values":values,
            "reads":memory.reads,"writes":memory.writes,"generations":keys.generations,"pending":session.pending,
            "removed":session.removed.sorted(),"cancelled":session.cancelled])
        try require(raw.count <= 32768); try handle.seek(toOffset:0); try handle.write(contentsOf:raw)
        try handle.truncate(atOffset:UInt64(raw.count)); try require(fsync(fd) == 0,.unknown)
    }
}

// A real local modal action decision, never a caller-provided consent boolean.
// Not invoked in this development artifact: admission remains closed first.
func localConsent(_ binding: Binding, _ action: String, _ purpose: String, plan: [String:Any]) throws {
    try binding.check(); try require(Thread.isMainThread)
    let alert = NSAlert(); alert.messageText = "AI Engineering OS credential action"
    alert.informativeText = "Approve one \(action) of \(purpose) for local UID \(getuid())?\nSite: \(try text(binding.value["site_id"]))\nOrigin: \(try text(binding.value["site_origin"]))\nOwner: \(try text(binding.value["owner_id"]))\nDevice: \(try text(binding.value["device_id"]))\nService: \(try binding.service(purpose))\nAccount: \(binding.account)\nThis does not enroll a device or authorize engineering."
    alert.addButton(withTitle:"Cancel"); alert.addButton(withTitle:"Approve this action")
    alert.informativeText += "\nOperation: \(try text(plan["operation_id"]))\nHelper: \(try text(plan["helper_sha256"]))\nSource: \(try text(plan["source_sha256"]))\nRequest commitment: \(try text(plan["request_sha256"]))\nP1 reference: \(try text(plan["p1_reference_sha256"]))\nRemoval affects this local item only; it does not revoke a remote device or recall effects."
    if let use = plan["public_action_input"] as? [String:Any], !use.isEmpty {
        alert.informativeText += "\nTransport use only; fixed Site endpoints, no callback forwarding or business execution.\nKey operation: \(try text(use["key_operation_id"]))\nSite item operation: \(try text(use["gate_operation_id"]))\nUse duration (ms): \(try number(use["duration_ms"]))"
        if let authority = use["authority"] as? [String:Any] {
            alert.informativeText += "\nAutomatic short-lease renewal is limited to this approved scope: \(try text(authority["authority_id"]))\nScope commitment: \(try text(authority["scope_sha256"]))\nAuthority expires (UTC milliseconds): \(try number(authority["expires_at"]))\nCancellation, completion, changed scope or revocation stops renewal."
        }
    }
    let start = ProcessInfo.processInfo.systemUptime
    let remaining = min(10,end-start); try require(remaining > 0,.deadline)
    let timer = Timer(timeInterval:remaining,repeats:false) { _ in NSApplication.shared.abortModal() }
    RunLoop.main.add(timer,forMode:.modalPanel)
    defer { timer.invalidate() }
    try require(alert.runModal() == .alertSecondButtonReturn, .denied)
    try require(ProcessInfo.processInfo.systemUptime - start < remaining, .deadline); try binding.check()
}
// Foreground-only private input. The value stays in the helper and is committed
// into the subsequent exact action plan before the separate one-shot decision.
func localPrivateInput(_ binding: Binding, _ action: String) throws -> String {
    try requireLiveAdmission(); try binding.check(); try require(Thread.isMainThread)
    let alert = NSAlert(); alert.messageText = "Site access item: " + action
    alert.informativeText = "Enter the Site access token for \(try text(binding.value["site_origin"])) only. This does not enroll or authorize engineering. Cancel leaves the item unchanged."
    let input = NSSecureTextField(frame:NSRect(x:0,y:0,width:360,height:24))
    alert.accessoryView = input; alert.addButton(withTitle:"Cancel"); alert.addButton(withTitle:"Prepare exact action")
    let remaining = min(10,end-ProcessInfo.processInfo.systemUptime); try require(remaining > 0,.deadline)
    let timer = Timer(timeInterval:remaining,repeats:false) { _ in NSApplication.shared.abortModal() }
    RunLoop.main.add(timer,forMode:.modalPanel); defer { timer.invalidate(); input.stringValue = "" }
    try require(alert.runModal() == .alertSecondButtonReturn,.cancelled)
    try require(ProcessInfo.processInfo.systemUptime < end,.deadline)
    return input.stringValue // No stdout, pasteboard, file or Python result.
}
// Build-time pins bind the dedicated helper to one installed controller closure.
// Ad-hoc rebuild changes this identity. This is not protection against all code
// running as the same user, and does not substitute independent OS acceptance.
let controllerPython = "BUILD_CONTROLLER_PYTHON"
let controllerPythonSHA = "BUILD_CONTROLLER_PYTHON_SHA"
let controllerEntry = "BUILD_CONTROLLER_ENTRY"
let controllerEntrySHA = "BUILD_CONTROLLER_ENTRY_SHA"
let controllerManifest = "BUILD_CONTROLLER_MANIFEST"
let controllerManifestSHA = "BUILD_CONTROLLER_MANIFEST_SHA"
var reviewedContext: [String:Any]?
// Read only this helper's immediate controller identity. No process search,
// credential discovery or environment parsing. Real OS trust remains subject
// to independent acceptance; synthetic item routes do not execute this API.
func controllerParent() throws {
    let parent = getppid()
    var path = [CChar](repeating:0,count:4096)
    try require(proc_pidpath(parent,&path,UInt32(path.count)) > 0,.binding)
    try require(URL(fileURLWithPath:String(cString:path)).resolvingSymlinksInPath().path == controllerPython,.binding)
    var mib: [Int32] = [CTL_KERN,KERN_PROCARGS2,parent]
    var count = 65536
    var data = [UInt8](repeating:0,count:count)
    try require(sysctl(&mib,u_int(mib.count),&data,&count,nil,0) == 0 && count > 4 && count <= data.count,.binding)
    let argc = data.withUnsafeBytes { $0.loadUnaligned(as:Int32.self) }
    try require(argc >= 6 && argc <= 128,.binding)
    var i = 4
    func string() throws -> String {
        let start = i
        while i < count && data[i] != 0 { i += 1 }
        try require(i < count,.binding)
        guard let value = String(bytes:data[start..<i],encoding:.utf8) else { throw Failure.binding }
        i += 1; return value
    }
    _ = try string() // Kernel executable path, then padding before argv.
    while i < count && data[i] == 0 { i += 1 }
    var args = [String]()
    for _ in 0..<argc { args.append(try string()) }
    try require(URL(fileURLWithPath:args[0]).resolvingSymlinksInPath().path == controllerPython,.binding)
    try require(Array(args[1...3]) == ["-I","-B","-S"] && URL(fileURLWithPath:args[4]).standardizedFileURL.path == controllerEntry,.binding)
    // The verified bootstrap dispatches these installed consumers. It never
    // evaluates caller Python code, and no arbitrary module can act as broker.
    let command = args[5]
    try require(["chat","native","runner"].contains(command),.binding)
    if command == "chat" {
        try require(args.count > 6 && ["credential-ingress","credential-setup-apply","credential-scope","relay-cycle"].contains(args[6]),.binding)
    }
}
func routeCheck() throws {
    let environment = ProcessInfo.processInfo.environment
    try require(!["MULTICA_TASK_ID","MULTICA_AGENT_ID","MULTICA_TOKEN","AIOS_TASK_CONTEXT_PRESENT"].contains { !(environment[$0] ?? "").isEmpty },.denied)
    try require(getuid() == geteuid(),.denied)
}
func requireLiveAdmission() throws {
    try routeCheck()
    guard let v = reviewedContext else { throw Failure.disabled }
    try controllerParent()
    try require(ProcessInfo.processInfo.systemUptime < end,.deadline)
    let now = Int64(Date().timeIntervalSince1970 * 1000)
    try require(now >= number(v["created_at"]) && now < number(v["expires_at"]),.expired)
}
func verifyContext(_ value: [String:Any], binding: Binding, mode: String) throws {
    try routeCheck()
    try fields(value,["schema","nonce","config","stage","binding","admission_sha256","envelope","scope_id","action","parent_pid","created_at","expires_at"])
    try require(try number(value["parent_pid"]) == Int64(getppid()),.binding)
    let b = try object(value["binding"])
    try require(try wire(b["binding"]!) == wire(binding.value) && text(b["source_sha256"]) == compiledSourceSHA256,.binding)
    try require(try text(b["helper_sha256"]) == sha(Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[0]))),.binding)
    try require(try (mode == "LOCAL_USE" ? ["worker","return"] : ["setup"]).contains(text(value["stage"])),.binding)
    for (path,hash) in [(controllerPython,controllerPythonSHA),(controllerEntry,controllerEntrySHA),(controllerManifest,controllerManifestSHA)] {
        let url = URL(fileURLWithPath:path)
        try require(url.resolvingSymlinksInPath().path == path && sha(Data(contentsOf:url)) == hash,.binding)
    }
    // The helper never trusts a caller's reviewed=true or receipt JSON. The
    // pinned installed validator independently authenticates current evidence.
    let process = Process(), input = Pipe(), output = Pipe()
    process.executableURL = URL(fileURLWithPath:controllerPython)
    process.arguments = ["-I","-B","-S",controllerEntry,"chat","credential-context-check"]
    process.environment = [:]; process.currentDirectoryURL = URL(fileURLWithPath:"/")
    process.standardInput = input; process.standardOutput = output; process.standardError = FileHandle.nullDevice
    try process.run()
    defer {
        input.fileHandleForWriting.closeFile(); output.fileHandleForReading.closeFile()
        if process.isRunning { process.terminate() }
        let until = ProcessInfo.processInfo.systemUptime + 0.5
        while process.isRunning && ProcessInfo.processInfo.systemUptime < until { usleep(1000) }
        if process.isRunning { kill(process.processIdentifier,SIGKILL) }
        process.waitUntilExit()
    }
    try writeFrame(input.fileHandleForWriting.fileDescriptor,value)
    let result = try readFrame(output.fileHandleForReading.fileDescriptor)
    try fields(result,["context_sha256","nonce","status","execution_authority"])
    // Python digest uses canonical JSON with a final LF; wire signing does not.
    try require(try text(result["context_sha256"]) == sha(wire(value) + Data([10])) && text(result["nonce"]) == text(value["nonce"]) && text(result["status"]) == "VALIDATED",.binding)
    try require(result["execution_authority"] as? Bool == false,.binding)
    reviewedContext = value; try requireLiveAdmission()
}

// Selection is made by the native dispatcher, never by a credential field.
// Tests construct PublishedKeys only. SystemKeys.make is compiled, not run.
protocol DeviceKeys: AnyObject { func make() throws -> Curve25519.Signing.PrivateKey }
final class SystemKeys: DeviceKeys {
    func make() throws -> Curve25519.Signing.PrivateKey { Curve25519.Signing.PrivateKey() }
}
final class PublishedKeys: DeviceKeys {
    var generations = 0; var checkpoint: (() throws -> Void)?
    func make() throws -> Curve25519.Signing.PrivateKey {
        generations += 1; try checkpoint?()
        return try Curve25519.Signing.PrivateKey(rawRepresentation:bytes("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=",32))
    }
}

// Defers even the login-Keychain reference lookup until an approved action.
final class DeferredLoginItems: Items {
    let binding: Binding; var selected: LoginItems?
    init(_ binding: Binding) { self.binding = binding }
    func backend() throws -> LoginItems {
        try requireLiveAdmission()
        if let selected = selected { return selected }
        let value = try LoginItems(binding); selected = value; return value
    }
    func read(_ p: String) throws -> Data? { try backend().read(p) }
    func add(_ p: String, _ d: Data) throws { try backend().add(p,d) }
    func update(_ p: String, _ d: Data) throws { try backend().update(p,d) }
    func remove(_ p: String) throws { try backend().remove(p) }
}

let paths: Set<String> = Set(["claim","ack","reconcile","heartbeat","events","events/reconcile","deliveries/reconcile","deliveries/claim","deliveries/report"].map { "/api/agent/v1/" + $0 })
let referenceKeys = ["site_id","site_origin","owner_binding","agent_id","public_key","device_label","scope"]
func proofMessage(_ c: [String:Any], _ ref: [String:Any], _ binding: Binding, _ publicKey: String, _ at: Int64) throws -> Data {
    try fields(ref,referenceKeys)
    try fields(c,referenceKeys + ["pairing_version","action","challenge_id","nonce","public_key_fingerprint","created_at","expires_at"])
    for k in referenceKeys { try require(try text(c[k]) == text(ref[k]), .binding) }
    for (a,b) in [("site_id","site_id"),("site_origin","site_origin"),("owner_binding","owner_id"),("agent_id","device_id")] {
        try require(try text(ref[a]) == text(binding.value[b]), .binding)
    }
    try require(try text(ref["public_key"]) == publicKey, .binding)
    let label = try text(ref["device_label"])
    let spaces = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn:"\u{feff}"))
    try require(!label.isEmpty && label.utf16.count <= 80 && label.trimmingCharacters(in:spaces) == label && !label.unicodeScalars.contains { $0.value < 32 || $0.value == 127 })
    try require(try text(c["scope"]) == "executor_transport_v1" && text(c["pairing_version"]) == "1" && text(c["action"]) == "enroll")
    try require(try text(c["public_key_fingerprint"]) == sha(Data(publicKey.utf8)))
    _ = try uuid(c["challenge_id"]); _ = try uuid(c["nonce"])
    let created = try number(c["created_at"]), expiry = try number(c["expires_at"])
    try require(expiry == created + 300000); try require(created <= at && at < expiry, .stale)
    return Data("relay-pairing-v1\n".utf8) + (try wire(c))
}

final class Session {
    let binding: Binding; let items: Items; let synthetic: Bool
    let keys: DeviceKeys
    let p1Reference: [String:Any]?
    var cancelled = false; var removed = Set<String>(); var pending: [String:String] = [:]
    var effectGate: (() throws -> Void)?
    init(_ binding: Binding, _ items: Items, synthetic: Bool, reference: [String:Any]?) {
        self.binding = binding; self.items = items; self.synthetic = synthetic; self.p1Reference = reference
        self.keys = synthetic ? PublishedKeys() : SystemKeys()
    }
    func record(_ purpose: String) throws -> [String:Any]? {
        guard let data = try items.read(purpose) else { return nil }
        let v = try canonical(data); try fields(v,["binding","purpose","operation_id","value","request_sha256"] + (v["use_grant"] == nil ? [] : ["use_grant"]) + (v["use_authority"] == nil ? [] : ["use_authority"]))
        try require(try wire(v["binding"]!) == wire(binding.value) && text(v["purpose"]) == purpose, .binding)
        _ = try uuid(v["operation_id"]); _ = try secret(try text(v["value"]),purpose)
        try require(match(try text(v["request_sha256"]),"^[0-9a-f]{64}$")); return v
    }
    func secret(_ value: String, _ purpose: String) throws -> Data {
        if purpose == "device-signing" { return try bytes(value,32) }
        try require(!value.isEmpty && value.utf8.count <= 2041 && value.utf8.allSatisfy { $0 >= 33 && $0 <= 126 })
        return Data(value.utf8)
    }
    func key() throws -> Curve25519.Signing.PrivateKey {
        try require(!removed.contains("device-signing"), .revoked)
        guard let r = try record("device-signing") else { throw Failure.missing }
        return try Curve25519.Signing.PrivateKey(rawRepresentation:secret(try text(r["value"]),"device-signing"))
    }
    func authority(_ a: [String:Any], helper: String) throws -> [String:Any] {
        try fields(a,["schema","authority_id","scope_sha256","envelope_sha256","admission_sha256","domain_id","root_sha256","job_sha256","binding","helper_sha256","source_sha256","key_operation_id","gate_operation_id","public_key","lease_ms","expires_at","return_until","endpoints","execution_authority"])
        try require(try number(a["schema"]) == 1 && wire(a["binding"]!) == wire(binding.value),.binding)
        _ = try uuid(a["authority_id"]); _ = try uuid(a["key_operation_id"]); _ = try uuid(a["gate_operation_id"])
        for k in ["scope_sha256","envelope_sha256","admission_sha256","root_sha256","job_sha256"] { try require(match(text(a[k]),"^[0-9a-f]{64}$"),.binding) }
        try require(try text(a["helper_sha256"]) == helper && text(a["source_sha256"]) == compiledSourceSHA256,.binding)
        _ = try bytes(text(a["public_key"]),32)
        try require(a["execution_authority"] as? Bool == false && Set(a["endpoints"] as? [String] ?? []) == paths,.binding)
        let lease = try number(a["lease_ms"]), now = Int64(Date().timeIntervalSince1970 * 1000)
        try require(lease > 0 && lease <= 900000 && now < number(a["expires_at"]) && number(a["return_until"]) >= number(a["expires_at"]),.expired)
        return a
    }
    func grant(_ expected: String, helper: String) throws -> [String:Any] {
        try require(!cancelled && pending.isEmpty && removed.isEmpty,.unknown)
        guard let keyRecord = try record("device-signing"), let gate = try record("site-gate"),
              let g = keyRecord["use_grant"] as? [String:Any] else { throw Failure.consent }
        try fields(g,["operation_id","request_sha256","binding","key_operation_id","gate_operation_id","public_key","helper_sha256","source_sha256","created_at","expires_at","started_uptime_ms","revoked","scope","execution_authority"] + (g["revocation"] == nil ? [] : ["revocation"]) + (g["authority_id"] == nil ? [] : ["authority_id","authority_sha256","generation"]))
        try require(g["execution_authority"] as? Bool == false && text(g["scope"]) == "fixed_site_transport_only",.binding)
        try require(try uuid(g["operation_id"]) == expected && text(g["helper_sha256"]) == helper && text(g["source_sha256"]) == compiledSourceSHA256,.binding)
        try require(try wire(g["binding"]!) == wire(binding.value),.binding)
        try require(g["revoked"] as? Bool == false,.revoked)
        try require(try text(g["key_operation_id"]) == text(keyRecord["operation_id"]) && text(g["gate_operation_id"]) == text(gate["operation_id"]),.binding)
        let now = Int64(Date().timeIntervalSince1970 * 1000), mono = Int64(ProcessInfo.processInfo.systemUptime * 1000)
        let created = try number(g["created_at"]), started = try number(g["started_uptime_ms"]), expires = try number(g["expires_at"])
        try require(expires > created && expires-created <= 900000,.expired)
        try require(now >= created && now < expires && mono >= started && mono-started < expires-created,.expired)
        // Monotonic age survives helper restart. Wall/uptime disagreement fails
        // closed on reboot or a clock jump; neither can renew a use grant.
        try require(abs((now-created)-(mono-started)) < 1000,.expired)
        let pub = try key().publicKey.rawRepresentation.base64EncodedString()
        try require(try text(g["public_key"]) == pub,.binding)
        if g["authority_id"] != nil { _ = try authority(try object(keyRecord["use_authority"]),helper:helper); try require(try text(g["authority_sha256"]) == sha(wire(keyRecord["use_authority"]!)),.binding) }
        return g
    }
    func use(_ request: [String:Any], helper: String) throws -> [String:Any] {
        try fields(request,["schema","binding","action","purpose","operation_id","arguments"])
        try require(try number(request["schema"]) == 1 && wire(request["binding"]!) == wire(binding.value),.binding)
        _ = try uuid(request["operation_id"])
        let args = try object(request["arguments"]), action = try text(request["action"])
        try fields(args,["grant_id","request"]); let id = try uuid(args["grant_id"])
        let inner = try object(args["request"])
        try require(action == "use-credential",.invalid)
        try require(["site-access","sign-site"].contains(try text(inner["action"])))
        _ = try grant(id,helper:helper)
        let old = effectGate; effectGate = { _ = try self.grant(id,helper:helper) }
        defer { effectGate = old }
        return try apply(inner)
    }
    func apply(_ request: [String:Any]) throws -> [String:Any] {
        try fields(request,["schema","binding","action","purpose","operation_id","arguments"])
        try require(try number(request["schema"]) == 1); try binding.check()
        try require(try wire(request["binding"]!) == wire(binding.value), .binding)
        let action = try text(request["action"]), purpose = try text(request["purpose"])
        _ = try binding.service(purpose); let id = try uuid(request["operation_id"]); var args = try object(request["arguments"])
        if action == "cancel" { try fields(args,[]); cancelled = true; return ["status":"CANCELLED"] }
        try require(!cancelled, .cancelled)
        if action == "fault" {
            try require(synthetic); try fields(args,["kind"])
            let kind = try text(args["kind"]); try require(["none","denied","locked","unavailable","cancelled","slow","lost_write","read_delay"].contains(kind))
            (items as? MemoryItems)?.fault = kind; return ["status":"SYNTHETIC_FAULT_SET"]
        }
        if action == "revoke-status" {
            try fields(args,[]); guard let r = try record("device-signing"), let g = r["use_grant"] as? [String:Any], let rev = g["revocation"] as? [String:Any] else { throw Failure.missing }
            let matched = try text(rev["operation_id"]) == id && g["revoked"] as? Bool == true
            if matched { pending.removeValue(forKey:"device-signing") }
            return ["status":"USE_REVOKED","operation_matches":matched,"committed_request_sha256":rev["request_sha256"]!]
        }
        if action == "grant-status" {
            try fields(args,[]); guard let r = try record("device-signing"), let g = r["use_grant"] as? [String:Any] else { throw Failure.missing }
            if try text(g["operation_id"]) == id { pending.removeValue(forKey:"device-signing") }
            return ["status":"PRESENT","operation_matches":try text(g["operation_id"]) == id,
                    "committed_request_sha256":g["request_sha256"]!,"grant":g,"authority":r["use_authority"] ?? NSNull()]
        }
        if ["grant-use","grant-scope","renew-use"].contains(action) {
            let originalArgs = args
            let commitment = sha(try wire(["action":action,"purpose":purpose,"operation_id":id,"arguments":originalArgs]))
            try require(purpose == "device-signing" && removed.isEmpty,.unknown)
            guard var r = try record(purpose), let gate = try record("site-gate") else { throw Failure.missing }
            if let old = r["use_grant"] as? [String:Any], try text(old["operation_id"]) == id {
                try require(try text(old["request_sha256"]) == commitment,.conflict)
                try require(old["revoked"] as? Bool == false,.revoked)
                pending.removeValue(forKey:purpose)
                return ["status":"EXACT_REPLAY","operation_id":id,"grant":old,"authority":r["use_authority"] ?? NSNull()]
            }
            try require(pending.isEmpty,.unknown)
            if action == "renew-use" {
                try fields(args,["authority_id","previous_grant_id","scope_sha256","authority_sha256"])
                let a = try authority(object(r["use_authority"]),helper:sha(Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[0]))))
                try require(try text(args["authority_id"]) == text(a["authority_id"]) && text(args["scope_sha256"]) == text(a["scope_sha256"]) && text(args["authority_sha256"]) == sha(wire(a)),.binding)
                guard let old = r["use_grant"] as? [String:Any] else { throw Failure.consent }
                try require(old["revoked"] as? Bool == false,.revoked)
                try require(try text(args["previous_grant_id"]) == text(old["operation_id"]),.conflict)
                args = ["key_operation_id":a["key_operation_id"]!,"gate_operation_id":a["gate_operation_id"]!,"public_key":a["public_key"]!,"duration_ms":a["lease_ms"]!,"previous_grant_id":args["previous_grant_id"]!]
            } else {
                try fields(args,["key_operation_id","gate_operation_id","public_key","duration_ms"] + (args["previous_grant_id"] == nil ? [] : ["previous_grant_id"]) + (action == "grant-scope" ? ["authority"] : []))
                if action == "grant-scope" {
                    let a = try authority(object(args["authority"]),helper:sha(Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[0]))))
                    try require(r["use_authority"] == nil,.conflict)
                    for k in ["key_operation_id","gate_operation_id","public_key"] { try require(try text(args[k]) == text(a[k]),.binding) }
                    try require(try number(args["duration_ms"]) == number(a["lease_ms"]),.binding)
                    r["use_authority"] = a
                } else { try require(r["use_authority"] == nil,.conflict) }
            }
            try require(try uuid(args["key_operation_id"]) == text(r["operation_id"]) && uuid(args["gate_operation_id"]) == text(gate["operation_id"]),.binding)
            let pub = try key().publicKey.rawRepresentation.base64EncodedString()
            try require(try text(args["public_key"]) == pub,.binding)
            let duration = try number(args["duration_ms"]); try require(duration > 0 && duration <= 900000)
            if let old = r["use_grant"] as? [String:Any] {
                if try text(old["operation_id"]) == id {
                    try require(try text(old["request_sha256"]) == commitment,.conflict)
                    try require(old["revoked"] as? Bool == false,.revoked)
                    return ["status":"EXACT_REPLAY","operation_id":id,"grant":old]
                }
                try require(try uuid(args["previous_grant_id"]) == text(old["operation_id"]),.conflict)
            } else { try require(args["previous_grant_id"] == nil,.conflict) }
            let now = Int64(Date().timeIntervalSince1970 * 1000)
            var g: [String:Any] = ["operation_id":id,"request_sha256":commitment,"binding":binding.value,
                "key_operation_id":args["key_operation_id"]!,"gate_operation_id":args["gate_operation_id"]!,"public_key":pub,
                "helper_sha256":sha(try Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[0]))),"source_sha256":compiledSourceSHA256,
                "created_at":now,"expires_at":now+duration,"started_uptime_ms":Int64(ProcessInfo.processInfo.systemUptime * 1000),
                "revoked":false,"scope":"fixed_site_transport_only","execution_authority":false]
            if let a = r["use_authority"] as? [String:Any] {
                let generation = (r["use_grant"] as? [String:Any])?["generation"] as? Int64 ?? 0
                g["authority_id"] = a["authority_id"]; g["authority_sha256"] = sha(try wire(a)); g["generation"] = generation + 1
                g["expires_at"] = min(now+duration,try number(a["expires_at"]))
            }
            r["use_grant"] = g; pending[purpose] = id
            do { try effectGate?(); try items.update(purpose,wire(r)) } catch { throw Failure.unknown }
            pending.removeValue(forKey:purpose); return ["status":"USE_GRANTED","operation_id":id,"grant":g,"authority":r["use_authority"] ?? NSNull()]
        }
        if action == "revoke-use" {
            try fields(args,["previous_operation_id"])
            guard var r = try record("device-signing"), var g = r["use_grant"] as? [String:Any] else { throw Failure.missing }
            try require(try uuid(args["previous_operation_id"]) == text(g["operation_id"]),.binding)
            if let rev = g["revocation"] as? [String:Any] {
                try require(try text(rev["operation_id"]) == id,.conflict)
                return ["status":"USE_REVOKED","operation_id":id]
            }
            g["revocation"] = ["operation_id":id,"request_sha256":sha(try wire(["action":action,"purpose":purpose,"operation_id":id,"arguments":args]))]
            g["revoked"] = true; r["use_grant"] = g
            pending[purpose] = id
            do { try effectGate?(); try items.update(purpose,wire(r)) } catch { throw Failure.unknown }
            pending.removeValue(forKey:purpose); return ["status":"USE_REVOKED","operation_id":id]
        }
        if action == "status" || action == "reconcile" {
            try fields(args,[]); let r = try record(purpose)
            let matched = try r != nil && text(r!["operation_id"]) == id
            if matched { pending.removeValue(forKey:purpose) }
            return ["status":r == nil ? "NOT_FOUND" : "PRESENT","operation_matches":matched,
                    "committed_operation_id":r?["operation_id"] ?? NSNull(),
                    "committed_request_sha256":r?["request_sha256"] ?? NSNull(),"unknown_removal":removed.contains(purpose)]
        }
        if action == "generate" {
            try fields(args,[]); try require(purpose == "device-signing")
            try require(!removed.contains(purpose), .revoked)
            if let unresolved = pending[purpose] { try require(unresolved == id,.conflict); throw Failure.unknown }
            let requestHash = sha(try wire(["action":action,"purpose":purpose,"operation_id":id,"arguments":args]))
            if let old = try record(purpose) {
                try require(try text(old["operation_id"]) == id,.duplicate)
                try require(try text(old["request_sha256"]) == requestHash,.conflict)
                let pub = try key().publicKey.rawRepresentation.base64EncodedString()
                return ["status":"EXACT_REPLAY","operation_id":id,"public_key":pub,"fingerprint":sha(Data(pub.utf8))]
            }
            // Caller journal intent precedes this call. From generation onward,
            // every uncertain result requires reconciliation, never another key.
            pending[purpose] = id
            do {
                try effectGate?()
                let privateKey = try keys.make()
                let data = try wire(["binding":binding.value,"purpose":purpose,"operation_id":id,
                                     "value":privateKey.rawRepresentation.base64EncodedString(),"request_sha256":requestHash])
                try effectGate?(); try items.add(purpose,data)
                let pub = privateKey.publicKey.rawRepresentation.base64EncodedString()
                pending.removeValue(forKey:purpose)
                return ["status":"GENERATED","operation_id":id,"public_key":pub,"fingerprint":sha(Data(pub.utf8))]
            } catch { throw Failure.unknown }
        }
        if action == "store" || action == "replace" {
            try require(synthetic || purpose != "device-signing")
            try fields(args,action == "store" ? ["value"] : ["value","previous_operation_id"])
            let value = try text(args["value"]); _ = try secret(value,purpose)
            if synthetic {
                if purpose == "site-gate" { try require(value.hasPrefix("SYNTHETIC_ONLY_")) }
                else { try require(value == "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=") }
            }
            try require(!removed.contains(purpose), .revoked)
            if let unresolved = pending[purpose] { try require(unresolved == id, .conflict); throw Failure.unknown }
            let requestHash = sha(try wire(["action":action,"purpose":purpose,"operation_id":id,"arguments":args]))
            let old = try record(purpose)
            if let old = old, try text(old["operation_id"]) == id {
                try require(try text(old["value"]) == value && text(old["request_sha256"]) == requestHash, .conflict); return ["status":"EXACT_REPLAY","operation_id":id]
            }
            if action == "store" { try require(old == nil, .duplicate) }
            else { guard let old = old else { throw Failure.missing }; try require(try text(old["operation_id"]) == uuid(args["previous_operation_id"]), .conflict) }
            let data = try wire(["binding":binding.value,"purpose":purpose,"operation_id":id,"value":value,"request_sha256":requestHash])
            pending[purpose] = id
            do { try effectGate?(); if action == "store" { try items.add(purpose,data) } else { try items.update(purpose,data) } }
            catch { if let known = error as? Failure, [.denied,.locked,.missing,.duplicate].contains(known) { pending.removeValue(forKey:purpose); throw known }; throw Failure.unknown }
            pending.removeValue(forKey:purpose)
            return ["status":action == "store" ? "STORED" : "REPLACED","operation_id":id]
        }
        if action == "remove" {
            try fields(args,["previous_operation_id"])
            try require(pending[purpose] == nil, .unknown)
            guard let r = try record(purpose) else { throw Failure.missing }
            try require(try text(r["operation_id"]) == uuid(args["previous_operation_id"]), .conflict)
            pending[purpose] = id; removed.insert(purpose)
            do { try effectGate?(); try items.remove(purpose) } catch { throw Failure.unknown }
            pending.removeValue(forKey:purpose); return ["status":"REMOVED","operation_id":id]
        }
        try require(pending[purpose] == nil, .unknown)
        if action == "site-access" {
            try fields(args,["origin"]); try require(purpose == "site-gate" && !removed.contains(purpose), .revoked)
            try require(try text(args["origin"]) == text(binding.value["site_origin"]), .binding)
            guard let r = try record(purpose) else { throw Failure.missing }
            // Only private inherited socket output. Never stdout/stderr/CLI JSON.
            try effectGate?()
            return ["private_site_header":"Bearer " + (try text(r["value"])),"origin":args["origin"]!]
        }
        try require(purpose == "device-signing")
        if action == "validate-p1" {
            try fields(args,["challenge","reference","at","proof"])
            let ref = try object(args["reference"]), pub = try text(ref["public_key"])
            let message = try proofMessage(object(args["challenge"]),ref,binding,pub,number(args["at"]))
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation:bytes(pub,32))
            try require(try publicKey.isValidSignature(bytes(text(args["proof"]),64),for:message))
            return ["message_sha256":sha(message),"proof_verified":true,"execution_authority":false]
        }
        if action == "public-key" {
            if !args.isEmpty {
                try fields(args,["key_operation_id"])
                guard let r = try record(purpose) else { throw Failure.missing }
                try require(try text(r["operation_id"]) == uuid(args["key_operation_id"]),.binding)
            } else { try require(synthetic) } // Legacy synthetic fixture compatibility only.
            try effectGate?(); let pub = try key().publicKey.rawRepresentation.base64EncodedString()
            return ["public_key":pub,"fingerprint":sha(Data(pub.utf8))]
        }
        let privateKey = try key(); let message: Data
        if action == "sign-p1" {
            try fields(args,synthetic ? ["challenge","reference","at"] : ["challenge","reference"])
            if let approvedReference = p1Reference { try require(try wire(object(args["reference"])) == wire(approvedReference), .binding) }
            let at = synthetic ? try number(args["at"]) : Int64(Date().timeIntervalSince1970 * 1000)
            message = try proofMessage(object(args["challenge"]),object(args["reference"]),binding,privateKey.publicKey.rawRepresentation.base64EncodedString(),at)
        } else if action == "sign-site" {
            try fields(args,["origin","path","timestamp","nonce","body"])
            try require(try text(args["origin"]) == text(binding.value["site_origin"]), .binding)
            let path = try text(args["path"]), timestamp = try number(args["timestamp"]), nonce = try uuid(args["nonce"])
            try require(paths.contains(path)); try require(abs(Int64(Date().timeIntervalSince1970) - timestamp) <= 30, .stale)
            let encoded = try text(args["body"]); guard let body = Data(base64Encoded:encoded), body.count <= 16000, body.base64EncodedString() == encoded else { throw Failure.invalid }
            message = Data("relay-v1\nPOST\n\(path)\n\(timestamp)\n\(nonce)\n\(sha(body))".utf8)
        } else { throw Failure.invalid }
        try effectGate?()
        return ["signature":try privateKey.signature(for:message).base64EncodedString(),"message_sha256":sha(message)]
    }
}

// Receipt JSON is evidence. Authority is the matching, unconsumed entry in
// this process's private registry, minted only after the selected decision
// source. Copying a receipt into a new process cannot grant authority.
final class ActionDispatcher {
    let session: Session; let helperHash: String
    var plans = [String:[String:Any]](), requests = [String:[String:Any]]()
    var receipts = [String:[String:Any]](), starts = [String:Double]()
    var consumed = Set<String>(), cancelled = Set<String>()
    init(_ session: Session) throws {
        self.session = session
        let executable = URL(fileURLWithPath:CommandLine.arguments[0]).resolvingSymlinksInPath()
        helperHash = sha(try Data(contentsOf:executable))
        try require(match(compiledSourceSHA256,"^[0-9a-f]{64}$"))
    }
    func fresh(_ hash: String) throws {
        try require(ProcessInfo.processInfo.systemUptime < end,.deadline)
        try session.binding.check(); try require(!session.cancelled && !cancelled.contains(hash),.cancelled)
        guard let plan = plans[hash], let start = starts[hash] else { throw Failure.consent }
        let now = Int64(Date().timeIntervalSince1970 * 1000), elapsed = ProcessInfo.processInfo.systemUptime - start
        let created = try number(plan["created_at"]), expires = try number(plan["expires_at"])
        try require(now >= created && now < expires && elapsed >= 0 && elapsed * 1000 < Double(expires-created),.expired)
        // A discontinuous wall clock cannot extend a grant.
        try require(abs(Double(now-created) - elapsed * 1000) < 1000,.expired)
    }
    func validate(_ r: [String:Any]) throws {
        try fields(r,["schema","binding","action","purpose","operation_id","arguments"])
        try require(try number(r["schema"]) == 1 && wire(r["binding"]!) == wire(session.binding.value),.binding)
        _ = try uuid(r["operation_id"])
        if !session.synthetic {
            try requireLiveAdmission()
            let expected = try object(reviewedContext?["action"])
            let expectedAction = try text(expected["action"]), actualAction = try text(r["action"])
            let exactAction = expectedAction == actualAction || (expectedAction == "reconcile" && ["reconcile","grant-status","revoke-status"].contains(actualAction))
            try require(try text(expected["operation_id"]) == text(r["operation_id"]) && exactAction && text(expected["purpose"]) == text(r["purpose"]),.binding)
        }
        let action = try text(r["action"]), purpose = try text(r["purpose"]), args = try object(r["arguments"])
        _ = try session.binding.service(purpose)
        switch action {
        case "generate": try require(purpose == "device-signing"); try fields(args,[])
        case "status","reconcile","grant-status","revoke-status": try fields(args,[])
        case "public-key": try fields(args,["key_operation_id"]); _ = try uuid(args["key_operation_id"])
        case "grant-use","grant-scope":
            try require(purpose == "device-signing")
            try fields(args,["key_operation_id","gate_operation_id","public_key","duration_ms"] + (args["previous_grant_id"] == nil ? [] : ["previous_grant_id"]) + (action == "grant-scope" ? ["authority"] : []))
            if action == "grant-scope" { _ = try session.authority(object(args["authority"]),helper:helperHash) }
            _ = try uuid(args["key_operation_id"]); _ = try uuid(args["gate_operation_id"]); _ = try bytes(text(args["public_key"]),32)
            let n = try number(args["duration_ms"]); try require(n > 0 && n <= 900000)
            if args["previous_grant_id"] != nil { _ = try uuid(args["previous_grant_id"]) }
        case "revoke-use": try fields(args,["previous_operation_id"]); _ = try uuid(args["previous_operation_id"])
        case "remove": try fields(args,["previous_operation_id"]); _ = try uuid(args["previous_operation_id"])
        case "store","replace":
            try require(purpose == "site-gate")
            try fields(args,action == "store" ? ["value"] : ["value","previous_operation_id"])
            _ = try session.secret(text(args["value"]),purpose)
            if session.synthetic { try require(try text(args["value"]).hasPrefix("SYNTHETIC_ONLY_")) }
            if action == "replace" { _ = try uuid(args["previous_operation_id"]) }
        case "sign-p1":
            try require(purpose == "device-signing")
            try fields(args,session.synthetic ? ["challenge","reference","at"] : ["challenge","reference"])
            let ref = try object(args["reference"])
            if let expected = session.p1Reference { try require(try wire(ref) == wire(expected),.binding) }
            let at = session.synthetic ? try number(args["at"]) : Int64(Date().timeIntervalSince1970 * 1000)
            _ = try proofMessage(object(args["challenge"]),ref,session.binding,text(ref["public_key"]),at)
        default: throw Failure.invalid
        }
    }
    func apply(_ outer: [String:Any]) throws -> [String:Any] {
        try fields(outer,["schema","binding","action","purpose","operation_id","arguments"])
        try require(try number(outer["schema"]) == 1 && wire(outer["binding"]!) == wire(session.binding.value),.binding)
        let action = try text(outer["action"]), args = try object(outer["arguments"])
        let id = try uuid(outer["operation_id"]), purpose = try text(outer["purpose"])
        _ = try session.binding.service(purpose); try session.binding.check()
        if action == "cancel" { try fields(args,[]); session.cancelled = true; return ["status":"CANCELLED"] }
        try require(!session.cancelled,.cancelled)
        if action == "fault" && session.synthetic { return try session.apply(outer) }
        if action == "use-credential" { return try session.use(outer,helper:helperHash) }
        if action == "renew-use" || action == "grant-status" { return try session.apply(outer) }
        if action == "reset-decisions" && session.synthetic {
            try fields(args,[]); plans.removeAll(); requests.removeAll(); receipts.removeAll(); starts.removeAll(); consumed.removeAll(); cancelled.removeAll()
            // Equivalent decision-process restart: protected memory items stay,
            // no prior receipt or pending authority becomes a fresh decision.
            session.pending.removeAll(); return ["status":"SYNTHETIC_DECISION_RESTART"]
        }
        if action == "prepare-external-input" {
            try fields(args,["request","lifetime_ms","value"])
            var r = try object(args["request"]); let a = try text(r["action"])
            try require(["store","replace"].contains(a) && text(r["purpose"]) == "site-gate")
            var inner = try object(r["arguments"]); try fields(inner,a == "store" ? [] : ["previous_operation_id"])
            _ = try session.secret(text(args["value"]),"site-gate")
            if session.synthetic { try require(try text(args["value"]).hasPrefix("SYNTHETIC_ONLY_")) }
            inner["value"] = args["value"]; r["arguments"] = inner
            var next = outer; next["action"] = "prepare-action"; next["arguments"] = ["request":r,"lifetime_ms":args["lifetime_ms"]!]
            return try apply(next)
        }
        if action == "prepare-private-input" {
            try fields(args,session.synthetic ? ["request","lifetime_ms","synthetic_value"] : ["request","lifetime_ms"])
            var r = try object(args["request"]); let a = try text(r["action"])
            try require(["store","replace"].contains(a) && purpose == "site-gate")
            var values = try object(r["arguments"]); try fields(values,a == "store" ? [] : ["previous_operation_id"])
            try require(try wire(r["binding"]!) == wire(session.binding.value) && text(r["operation_id"]) == id && text(r["purpose"]) == purpose,.binding)
            values["value"] = session.synthetic ? try text(args["synthetic_value"]) : try localPrivateInput(session.binding,a)
            r["arguments"] = values
            var next = outer; next["action"] = "prepare-action"; next["arguments"] = ["request":r,"lifetime_ms":args["lifetime_ms"]!]
            return try apply(next)
        }
        if action == "prepare-action" {
            try fields(args,["request","lifetime_ms"])
            let r = try object(args["request"]); try validate(r)
            try require(try text(r["operation_id"]) == id && text(r["purpose"]) == purpose,.binding)
            let lifetime = try number(args["lifetime_ms"]); try require(lifetime > 0 && lifetime <= 10000)
            let commitment = sha(try wire(["action":r["action"]!,"purpose":purpose,"operation_id":id,"arguments":r["arguments"]!]))
            for (hash,plan) in plans where try text(plan["operation_id"]) == id && text(plan["action"]) == text(r["action"]) {
                try require(try text(plan["request_sha256"]) == commitment,.conflict)
                try fresh(hash); return ["plan":plan,"plan_sha256":hash]
            }
            let now = Int64(Date().timeIntervalSince1970 * 1000)
            let plan: [String:Any] = ["schema":1,"mode":session.synthetic ? "SYNTHETIC_ONLY" : "LOCAL_CONSENT",
                "binding":session.binding.value,"action":r["action"]!,"purpose":purpose,"operation_id":id,
                "service":try session.binding.service(purpose),"account":session.binding.account,
                "helper_sha256":helperHash,"source_sha256":compiledSourceSHA256,"request_sha256":commitment,
                "p1_reference_sha256":sha(try wire((try object(r["arguments"]))["reference"] ?? session.p1Reference ?? [:])),"created_at":now,"expires_at":now+lifetime,
                "execution_authority":false,
                "public_action_input":try ["grant-use","grant-scope"].contains(text(r["action"])) ? object(r["arguments"]) : [:]]
            let hash = sha(try wire(plan)); plans[hash] = plan; requests[hash] = r; starts[hash] = ProcessInfo.processInfo.systemUptime
            return ["plan":plan,"plan_sha256":hash]
        }
        if action == "decide-action" {
            try fields(args,session.synthetic ? ["plan_sha256","decision"] : ["plan_sha256"])
            let hash = try text(args["plan_sha256"]); try fresh(hash)
            let plan = plans[hash]!
            try require(try text(plan["operation_id"]) == id && text(plan["purpose"]) == purpose,.binding)
            try require(!consumed.contains(hash) && receipts[hash] == nil,.used)
            if session.synthetic {
                let decision = try text(args["decision"])
                try require(["approve","deny","cancel","expire"].contains(decision))
                if decision == "expire" { starts[hash] = ProcessInfo.processInfo.systemUptime - 11; try fresh(hash) }
                if decision != "approve" { cancelled.insert(hash); throw decision == "cancel" ? Failure.cancelled : Failure.denied }
            } else {
                try requireLiveAdmission()
                do { try localConsent(session.binding,text(plan["action"]),purpose,plan:plan) }
                catch { cancelled.insert(hash); throw error }
            }
            try fresh(hash)
            let receipt: [String:Any] = ["schema":1,"receipt_id":UUID().uuidString.lowercased(),"plan_sha256":hash,
                "operation_id":id,"mode":session.synthetic ? "SYNTHETIC_ONLY" : "LOCAL_CONSENT",
                "helper_sha256":helperHash,"source_sha256":compiledSourceSHA256,"execution_authority":false]
            receipts[hash] = receipt; return receipt
        }
        if action == "execute-action" {
            try fields(args,["receipt"]); let receipt = try object(args["receipt"])
            let hash = try text(receipt["plan_sha256"]); try fresh(hash)
            guard let minted = receipts[hash], let plan = plans[hash], let request = requests[hash] else { throw Failure.consent }
            try require(try wire(receipt) == wire(minted),.consent)
            try require(try text(plan["operation_id"]) == id && text(plan["purpose"]) == purpose,.binding)
            try require(!consumed.contains(hash),.used)
            try validate(request); try fresh(hash)
            if !session.synthetic { try requireLiveAdmission() }
            // Consumed before any effect; failure does not reinstate authority.
            // A new status/reconcile plan can observe the original identity.
            consumed.insert(hash)
            session.effectGate = { try self.fresh(hash); if !self.session.synthetic { try requireLiveAdmission() } }
            defer { session.effectGate = nil }
            return try session.apply(request)
        }
        throw Failure.invalid
    }
}

// The inherited socket is private IPC, not a server or a listener. No filesystem
// socket name, network endpoint, stdout secret or helper service is introduced.
let end = ProcessInfo.processInfo.systemUptime + 10
func transfer(_ fd: Int32, _ data: Data?, count: Int) throws -> Data {
    var result = Data(); var sent = 0
    while (data == nil ? result.count : sent) < count {
        let left = end - ProcessInfo.processInfo.systemUptime; try require(left > 0,.deadline)
        var p = pollfd(fd:fd,events:Int16(data == nil ? POLLIN : POLLOUT),revents:0)
        let ready = poll(&p,1,Int32(min(left * 1000,10000)))
        try require(ready > 0,.deadline)
        if let data = data {
            let n = data.withUnsafeBytes { Darwin.write(fd,$0.baseAddress!.advanced(by:sent),count-sent) }
            try require(n > 0,.cancelled); sent += n
        } else {
            var buffer = [UInt8](repeating:0,count:min(count-result.count,32768)); let n = Darwin.read(fd,&buffer,buffer.count)
            try require(n > 0,.cancelled); result.append(contentsOf:buffer.prefix(n))
        }
    }
    return result
}
func readFrame(_ fd: Int32) throws -> [String:Any] {
    let header = try transfer(fd,nil,count:4); let size = header.reduce(0) { ($0 << 8) | Int($1) }
    try require(size > 0 && size <= 32768); return try canonical(transfer(fd,nil,count:size))
}
func writeFrame(_ fd: Int32, _ value: [String:Any]) throws {
    let body = try wire(value); try require(body.count <= 32768)
    var n = UInt32(body.count).bigEndian; var data = withUnsafeBytes(of:&n) { Data($0) }; data.append(body)
    _ = try transfer(fd,data,count:data.count)
}
func main() throws {
    signal(SIGPIPE,SIG_IGN)
    guard CommandLine.arguments.count == 3, let fd = Int32(CommandLine.arguments[2]), fd > 2 else { throw Failure.disabled }
    let route = CommandLine.arguments[1]
    try require(["--synthetic-fd","--synthetic-setup-fd","--synthetic-use-fd","--setup-fd","--use-fd"].contains(route),.disabled)
    let synthetic = route.hasPrefix("--synthetic-")
    if !synthetic { try routeCheck() } // No item or dialog before independent context validation.
    var kind: Int32 = 0; var size = socklen_t(MemoryLayout<Int32>.size)
    try require(getsockopt(fd,SOL_SOCKET,SO_TYPE,&kind,&size) == 0 && kind == SOCK_STREAM)
    var peer = sockaddr(); var peerSize = socklen_t(MemoryLayout<sockaddr>.size)
    try require(getpeername(fd,&peer,&peerSize) == 0 && peer.sa_family == sa_family_t(AF_UNIX))
    defer { close(fd) }
    let initValue = try readFrame(fd)
    let backed = synthetic && route != "--synthetic-fd" && initValue["synthetic_state_fd"] != nil
    try fields(initValue,["schema","mode","binding","p1_reference"] + (backed ? ["synthetic_state_fd"] : []) + (!synthetic ? ["reviewed_context"] : []))
    let mode = synthetic ? "SYNTHETIC_ONLY" : (route == "--use-fd" ? "LOCAL_USE" : "LOCAL_CONSENT")
    try require(try number(initValue["schema"]) == 1 && text(initValue["mode"]) == mode)
    let binding = try Binding(object(initValue["binding"]))
    if !synthetic { try verifyContext(object(initValue["reviewed_context"]),binding:binding,mode:mode) }
    let items: Items = synthetic ? MemoryItems() : DeferredLoginItems(binding)
    let reference = initValue["p1_reference"] is NSNull ? nil : try object(initValue["p1_reference"])
    if let reference = reference { try fields(reference,referenceKeys) }
    let session = Session(binding,items,synthetic:synthetic,reference:reference)
    let backing = backed ? try SyntheticBacking(initValue["synthetic_state_fd"]) : nil
    try backing?.load(session)
    if let backing = backing {
        (items as? MemoryItems)?.checkpoint = { try backing.save(session) }
        (session.keys as? PublishedKeys)?.checkpoint = { try backing.save(session) }
    }
    let dispatcher = route == "--synthetic-fd" ? nil : try ActionDispatcher(session)
    func observations() -> [String:Any] {
        // Exact fixture counts are observable in MemoryItems. Do not invent
        // zero physical effects for an unexercised real API or unknown result.
        guard let memory = items as? MemoryItems, let keys = session.keys as? PublishedKeys else {
            return ["item_reads":NSNull(),"item_writes":NSNull(),"key_generations":NSNull()]
        }
        return ["item_reads":memory.reads,"item_writes":memory.writes,"key_generations":keys.generations]
    }
    try writeFrame(fd,["status":"READY","mode":mode,"execution_authority":false,"keychain_calls":0])
    for _ in 0..<256 {
        let request = try readFrame(fd)
        do {
            let result: [String:Any]
            if route == "--use-fd" || route == "--synthetic-use-fd" {
                // Worker route shows no dialog and may only renew a protected
                // existing authority. Fault injection is memory-route-only.
                let verb = try text(request["action"])
                if verb == "renew-use" || verb == "grant-status" || (synthetic && verb == "fault") { result = try session.apply(request) }
                else { result = try session.use(request,helper:dispatcher!.helperHash) }
            } else { result = try dispatcher == nil ? session.apply(request) : dispatcher!.apply(request) }
            try backing?.save(session)
            try writeFrame(fd,observations().merging(["ok":true,"result":result,"mode":mode,"execution_authority":false]) { _,new in new })
        } catch {
            try backing?.save(session)
            try writeFrame(fd,observations().merging(["ok":false,"code":(error as? Failure)?.rawValue ?? "INVALID_INPUT","execution_authority":false]) { _,new in new })
        }
    }
}
do { try main() } catch {
    // Never print interpolated input, keys, errors, framework text or tracebacks.
    if (error as? Failure) != .cancelled {
        FileHandle.standardError.write(Data("{\"status\":\"REJECTED\",\"code\":\"HELPER_UNAVAILABLE\"}\n".utf8))
    }
    exit(2)
}
