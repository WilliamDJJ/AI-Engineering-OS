import Foundation
import Darwin

enum StopReason: String { case cancelled, timeout, outputLimit, readFailure }
enum InspectionError: Error {
    case rejected(String), invalidExecutable, launchFailed, stopped(StopReason), stopUnconfirmed, exit(Int32), invalidResponse
}

// A spawned session leader is deliberately not reaped until its whole group is gone.
// WNOWAIT reserves the PID/PGID; no external or reusable numeric identity is signalled.
@_silgen_name("proc_listpids") private func groupPIDs(_ type: UInt32, _ info: UInt32, _ buffer: UnsafeMutableRawPointer?, _ size: Int32) -> Int32
final class InspectionCancellation {
    private let lock = NSLock()
    private var pid: pid_t = 0
    private var pipes = [Int32]()
    private var ended = [false, false]
    private var sizes = [0, 0]
    private var stopped: StopReason?
    private var finished = false
    private(set) var output = Data()
    private(set) var diagnostic = Data()
    private(set) var status: Int32 = 0
    private var exitSeen = false
    private var signalOnCancel = true
    func preserveCoreCompletion() { lock.lock(); signalOnCancel = false; lock.unlock() }
    var reason: StopReason? { lock.lock(); defer { lock.unlock() }; return stopped }
    var hasRunningChild: Bool { lock.lock(); defer { lock.unlock() }; pollLocked(); return pid != 0 }
    var leaderExited: Bool { lock.lock(); defer { lock.unlock() }; return exitSeen }
    func attach(_ ownedPID: pid_t, _ ownedPipes: [Int32]) {
        lock.lock(); defer { lock.unlock() }
        precondition(pid == 0 && !finished)
        pid = ownedPID; pipes = ownedPipes
        if stopped != nil && signalOnCancel { _ = Darwin.kill(-pid, SIGTERM) }
    }
    private func stopLocked(_ reason: StopReason) {
        guard !finished else { return }
        if stopped == nil {
            stopped = reason
            if pid != 0 && signalOnCancel { _ = Darwin.kill(-pid, SIGTERM) }
        }
    }
    func request(_ reason: StopReason = .cancelled) {
        lock.lock(); defer { lock.unlock() }; stopLocked(reason)
    }
    func complete() { poll() }
    func poll() { lock.lock(); defer { lock.unlock() }; pollLocked() }
    private func pollLocked() {
        guard pid != 0 else { return }
        var buffer = [UInt8](repeating: 0, count: 8192)
        for i in pipes.indices where !ended[i] {
            let n = Darwin.read(pipes[i], &buffer, buffer.count)
            if n > 0 {
                sizes[i] += n
                if sizes[i] > 65_536 { stopLocked(.outputLimit) }
                else if i == 0 { output.append(contentsOf: buffer.prefix(n)) }
                else { diagnostic.append(contentsOf: buffer.prefix(n)) }
            } else if n == 0 { ended[i] = true }
            else if errno != EAGAIN && errno != EINTR { stopLocked(.readFailure) }
        }
        var info = siginfo_t()
        let waited = waitid(P_PID, id_t(pid), &info, WEXITED | WNOHANG | WNOWAIT)
        guard waited == 0 else { stopLocked(.readFailure); return }
        exitSeen = info.si_pid == pid
        guard exitSeen, ended.allSatisfy({ $0 }) else { return }
        // Bounded native process-group membership. Unknown/truncated results retain ownership.
        var members = [pid_t](repeating: 0, count: 4096)
        let bytes = members.withUnsafeMutableBytes { groupPIDs(2, UInt32(pid), $0.baseAddress, Int32($0.count)) }
        guard bytes > 0, bytes < members.count * MemoryLayout<pid_t>.size,
              bytes % Int32(MemoryLayout<pid_t>.size) == 0 else { return }
        let listed = members.prefix(Int(bytes) / MemoryLayout<pid_t>.size).filter { $0 > 0 }
        guard listed.allSatisfy({ $0 == pid }) else { return }
        guard waitpid(pid, &status, WNOHANG) == pid else { return }
        for fd in pipes { _ = close(fd) }
        pipes.removeAll(); pid = 0; finished = true
    }
}

enum CoreRequest {
    case prestart(URL)
    case codexVersion(URL)
    case maintenanceLocal(URL,String)
    case workflowTyped(URL,URL,String,[String:String])
    case workflowStatus(URL,URL), workflowPrepare(URL,URL,String,String,String?)
    case planRequest(URL,String,Int,String), projectPreview(URL,String,String,String)
    case setupCreate(URL, String?, URL, String, String, String, String, String, String? = nil)
    case environment(URL, String?, String? = nil), setupProposal(URL, String?, String, String, String? = nil), setupApply(URL, String?, URL, String, URL, String? = nil)
    case draft(URL, URL, String), native(URL, String, String, String, String, URL), diagnose(URL)
    var isEffectful: Bool {
        switch self { case .prestart: return false; case .maintenanceLocal,.codexVersion,.workflowTyped,.workflowStatus,.workflowPrepare,.native, .setupApply, .setupCreate, .environment, .setupProposal, .diagnose: return true; default: return false }
    }
    case doctor, plans(URL), createPlan(URL, URL, String), approvePlan(URL, String, Int, String), planAction(String, URL, String, Int, URL?)
    var arguments: [String] {
        switch self {
        case .prestart(let descriptor):return ["--descriptor",descriptor.path,"--prestart-inspect"]
        case .maintenanceLocal(let config,let verb):return ["maintenance-local",verb,"--config",config.path]
        case .codexVersion(let cli):return ["desktop","codex-version","--cli",cli.path]
        case .workflowTyped(let config,let root,let verb,let fields):
            return ["desktop-native",verb,"--config",config.path,"--root",root.path]+fields.keys.sorted().flatMap{["--"+$0,fields[$0]!]}
        case .workflowStatus(let config,let root):return ["desktop-native","status","--config",config.path,"--root",root.path]
        case .workflowPrepare(let config,let root,let id,let action,let decision):return ["desktop-native","prepare","--config",config.path,"--root",root.path,"--request-id",id,"--action",action]+(decision.map{["--decision-sha256",$0]} ?? [])
        case .planRequest(let root,let id,let revision,let hash): return ["desktop","request",id,String(revision),"--root",root.path,"--spec-sha256",hash]
        case .projectPreview(let root,let id,let project,let ref): return ["project-preview","--root",root.path,"--request-id",id,"--project-id",project,"--planning-reference",ref]
        case .setupCreate(let cli,let profile,let root,let runtime,let name,let model,let thinking,let frontend,let workspace): return ["desktop","setup-create-propose","--cli",cli.path,"--root",root.path,"--runtime",runtime,"--name",name,"--model",model,"--thinking-level",thinking,"--service-tier","default","--frontend",frontend] + (profile.map { ["--profile",$0] } ?? []) + (workspace.map { ["--workspace-id",$0] } ?? [])
        case .environment(let cli, let profile, let workspace): return ["desktop","environment","--cli",cli.path] + (profile.map { ["--profile",$0] } ?? []) + (workspace.map { ["--workspace-id",$0] } ?? [])
        case .setupProposal(let cli, let profile, let squad, let mode, let workspace): return ["desktop","setup-propose","--cli",cli.path,"--squad",squad,"--mode",mode] + (profile.map { ["--profile",$0] } ?? []) + (workspace.map { ["--workspace-id",$0] } ?? [])
        case .setupApply(let cli, let profile, let input, let hash, let root, let workspace): return ["desktop","setup-apply","--cli",cli.path,"--input",input.path,"--confirm-sha",hash,"--root",root.path] + (profile.map { ["--profile",$0] } ?? []) + (workspace.map { ["--workspace-id",$0] } ?? [])
        case .draft(let root, let input, let id): return ["project-draft","--root",root.path,"--input",input.path,"--request-id",id]
        case .native(let config, let operation, let relative, let inputHash, let configHash, let project): return ["native","submit","--config",config.path,"--operation",operation,"--input-relative",relative,"--input-sha256",inputHash,"--config-sha256",configHash,"--project-root",project.path]
        case .diagnose(let config): return ["service","diagnose","--config",config.path]
        case .doctor: return ["doctor"]
        case .plans(let root): return ["desktop", "status", "--root", root.path]
        case .createPlan(let root, let input, let id):
            return ["desktop", "plan", "--root", root.path, "--input", input.path, "--plan-id", id]
        case .approvePlan(let root, let id, let revision, let hash): return ["desktop","approve",id,String(revision),"--root",root.path,"--confirm-planning-only","--spec-sha256",hash]
        case .planAction(let verb, let root, let id, let revision, let input):
            var result = ["desktop", verb, id, String(revision), "--root", root.path]
            if verb == "approve" { result += ["--confirm-planning-only"] }
            if let input = input { result += ["--input", input.path] }
            return result
        }
    }
}

enum CoreInvocation {
    static func diagnostics(_ raw: Data, success: Bool, prestartOnly: Bool) throws -> [String:Any]? {
        guard raw.count <= 16_384 else {throw InspectionError.invalidResponse}
        var lines = raw.split(separator: 10).map(Data.init)
        var marker = false
        if let first = lines.first, let value = try? JSONSerialization.jsonObject(with:first) as? [String:Any], value["prestart"] as? String == "EXEC_ATTEMPT" {
            func number(_ key:String) -> Double? {
                guard let n=value[key] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue.isFinite else {return nil}
                return n.doubleValue
            }
            guard Set(value.keys)==Set(["prestart","elapsed","remaining"]), let elapsed=number("elapsed"), let remaining=number("remaining"), elapsed>=0, elapsed<35, remaining>0, remaining<=35, elapsed+remaining<=35.001 else {throw InspectionError.invalidResponse}
            marker=true;lines.removeFirst()
        }
        if success {
            guard lines.isEmpty, prestartOnly ? !marker : marker else {throw InspectionError.invalidResponse}
            return nil
        }
        guard lines.count==1, let value=try? JSONSerialization.jsonObject(with:lines[0]) as? [String:Any], value["result"] as? String == "REJECTED", Set(value.keys).isSubset(of:Set(["result","classification","reason","effects"])), let reason=value["reason"] as? String, reason.count<=256 else {throw InspectionError.invalidResponse}
        if let effects=value["effects"] {guard effects as? String == "NONE" else {throw InspectionError.invalidResponse}}
        return value
    }
    static func validateExecutable(_ executable:URL) throws {
        let normalized = executable.standardizedFileURL, fm = FileManager.default
        guard normalized.path == executable.path,
              normalized.resolvingSymlinksInPath().path == normalized.path,
              normalized.lastPathComponent == "ai-engineering-os", fm.isExecutableFile(atPath: normalized.path),
              let attrs = try? fm.attributesOfItem(atPath: normalized.path),
              attrs[.type] as? FileAttributeType == .typeRegular,
              (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
              (attrs[.referenceCount] as? NSNumber)?.intValue == 1 else { throw InspectionError.invalidExecutable }
    }
    static func run(_ executable: URL, request: CoreRequest, cancellation: InspectionCancellation,
                    timeout: TimeInterval = 15) throws -> [String: Any] {
        if request.isEffectful { cancellation.preserveCoreCompletion() }
        try validateExecutable(executable)
        let normalized = executable.standardizedFileURL
        if case .maintenanceLocal(_,let verb) = request, !["status","cancel"].contains(verb) {throw InspectionError.invalidResponse}
        if case .workflowTyped(_,_,let verb,let fields) = request {
            guard ["projects","registration","decide"].contains(verb),Set(fields.keys).isSubset(of:Set(["request-id","action","confirm-binding-sha256","config-sha256","project-id","plan-id","revision","spec-sha256","folder"])) else {throw InspectionError.invalidResponse}
        }
        if case .planAction(let verb, _, _, _, _) = request,
           !["approve", "change", "resume", "cancel"].contains(verb) { throw InspectionError.invalidResponse }
        if let reason = cancellation.reason { throw InspectionError.stopped(reason) }
        var out = [Int32](repeating: -1, count: 2), err = out
        guard pipe(&out) == 0 else { throw InspectionError.launchFailed }
        guard pipe(&err) == 0 else { out.forEach { _ = close($0) }; throw InspectionError.launchFailed }
        var transferred = false
        defer { if !transferred { (out + err).forEach { _ = close($0) } } }
        for fd in out + err { guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw InspectionError.launchFailed } }
        for fd in [out[0], err[0]] { guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw InspectionError.launchFailed } }
        var actions: posix_spawn_file_actions_t?, attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw InspectionError.launchFailed }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attributes) == 0 else { throw InspectionError.launchFailed }
        defer { posix_spawnattr_destroy(&attributes) }
        guard posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO) == 0,
              posix_spawn_file_actions_adddup2(&actions, err[1], STDERR_FILENO) == 0,
              posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0,
              posix_spawnattr_setpgroup(&attributes, 0) == 0 else { throw InspectionError.launchFailed }
        let argv = ([normalized.path] + request.arguments).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        // This invocation owns its deadline; do not pass a consumed proof pipe
        // or a startup deadline retained by the long-lived GUI process.
        let start = ProcessInfo.processInfo.systemUptime
        var environmentValues=ProcessInfo.processInfo.environment
        for key in ["AIEB_PRESTART_FD","AIEB_PRESTART_DESCRIPTOR","PYTHONPYCACHEPREFIX"] {environmentValues.removeValue(forKey:key)}
        environmentValues["AIEB_PARENT_DEADLINE"]=String(start+min(timeout,35))
        environmentValues["PYTHONDONTWRITEBYTECODE"]="1"
        let env = environmentValues.map { strdup($0.key + "=" + $0.value) } + [nil]
        defer { env.forEach { free($0) } }
        var ownedPID: pid_t = 0
        let spawned = argv.withUnsafeBufferPointer { args in
            env.withUnsafeBufferPointer { environment in
                posix_spawn(&ownedPID, normalized.path, &actions, &attributes, args.baseAddress!, environment.baseAddress!)
            }
        }
        guard spawned == 0 else { throw InspectionError.launchFailed }
        // No throwing acquisition remains between launch and transfer of all owned handles.
        cancellation.attach(ownedPID, [out[0], err[0]])
        _ = close(out[1]); _ = close(err[1]); transferred = true
        var stopAt: TimeInterval?, exitAt: TimeInterval?
        while cancellation.hasRunningChild {
            let now = ProcessInfo.processInfo.systemUptime
            if now - start >= timeout && cancellation.reason == nil { cancellation.request(.timeout) }
            if cancellation.leaderExited {
                if exitAt == nil { exitAt = now }
                if now - exitAt! > 0.5 && cancellation.reason == nil { cancellation.request(.readFailure) }
            }
            if cancellation.reason != nil && stopAt == nil { stopAt = now }
            if let stopAt = stopAt, now - stopAt > 2 { throw InspectionError.stopUnconfirmed }
            Thread.sleep(forTimeInterval: 0.01)
        }
        if let reason = cancellation.reason { throw InspectionError.stopped(reason) }
        let status = cancellation.status
        let success=status & 0x7f == 0 && (status >> 8) & 0xff == 0
        let prestartOnly:Bool
        if case .prestart = request {prestartOnly=true} else {prestartOnly=false}
        let diagnostic=try diagnostics(cancellation.diagnostic,success:success,prestartOnly:prestartOnly)
        guard status & 0x7f == 0, (status >> 8) & 0xff == 0 else {
            if let value=diagnostic,let code=value["classification"] as? String,["DEPENDENCY","LOCAL_INPUT","SETUP_CONTEXT","ADMISSION_OR_DECISION","DESKTOP_TIMEOUT","DESKTOP_INTERRUPTED"].contains(code) {
                let reason=value["reason"] as? String ?? ""
                let native=["REVIEWED_INSTALLATION_REQUIRED","PRESTART_TIMEOUT","INSTALLATION_BINDING_CHANGED","RUNTIME_INVENTORY_CHANGED","UNSAFE_RUNTIME_OBJECT","RUNTIME_CHANGED_DURING_READ"]
                throw InspectionError.rejected(native.contains(reason) ? reason : code)
            }
            throw InspectionError.exit((status >> 8) & 0xff)
        }
        let data = cancellation.output
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw InspectionError.invalidResponse }
        return object
    }
}

struct CoreSummary { let version: String, python: String, executable: String }
enum CoreInspection {
    static func run(_ executable: URL, cancellation: InspectionCancellation,
                    timeout: TimeInterval = 15) throws -> CoreSummary {
        let object = try CoreInvocation.run(executable, request: .doctor, cancellation: cancellation, timeout: timeout)
        guard let version = object["version"] as? String, !version.isEmpty,
              let python = object["python"] as? String, !python.isEmpty,
              object["account_lookup"] as? Bool == false,
              object["isolated"] as? Bool == true,
              object["native_acceptance"] as? Bool == false,
              object["package"] is [String: Any] else { throw InspectionError.invalidResponse }
        return CoreSummary(version: version, python: python, executable: executable.path)
    }
}
