import Foundation
import CryptoKit
import Darwin

enum DeliveryFailure: Error, Equatable {
    case unsafePath, unsafeFile, tooLarge, secretDetected, changedInput, noFiles, cancelled
}

struct DeliveryOptions {
    var tests = true, docs = true, examples = true, report = true
}

struct DeliveryProgress {
    let stage: String, item: String
    let completed: Int, total: Int?
}

struct DeliveryResult {
    let folder: URL
    let copied: Int
    let complete: Bool
    let device: dev_t, inode: ino_t
}

struct DeliveryInterrupted: Error {
    let folder: URL, copied: Int, reason: DeliveryFailure
}

final class DeliveryCancellation {
    private let lock = NSLock()
    private var stopped = false
    func request() { lock.lock(); stopped = true; lock.unlock() }
    var requested: Bool { lock.lock(); defer { lock.unlock() }; return stopped }
}

/// Conservative source-only delivery. No provider calls, operational state or archive extraction.
/// The bounded allowlist is intentional: unsupported files require separate manual review.
enum SourceDelivery {
    static let marker = "AIOS-SOURCE-DELIVERY.json"
    private static let extensions: Set<String> = ["py", "swift", "md", "txt", "toml", "json", "yaml", "yml", "sh", "css", "html", "js", "ts", "tsx", "jsx", "c", "h", "cpp", "rs", "go"]
    private static let names: Set<String> = ["LICENSE", "NOTICE", "Makefile", "Dockerfile", "MANIFEST.in"]
    private static let excluded: Set<String> = ["node_modules", "venv", "__pycache__", "target", "build", "dist", "logs", "receipts", "handoffs", "history", "archives", "screenshots", "results", "state", "sessions", "session", "chats", "conversations", "transcripts", "queue", "queues", "credentials"]
    private static let patterns = [
        #"-----BEGIN (?:[A-Z0-9 ]* )?PRIVATE KEY-----"#,
        #"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"#,
        #"(?im)[\"']?(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|password|client[_-]?secret|aws_secret_access_key|secret[_-]?access[_-]?key|private[_-]?request)[\"']?\s*[:=]\s*[\"']?[^\s\"'\n,}{]{1,}"#,
        #"(?i)https?://[^\s/@:]+:[^\s/@]+@"#
    ]
    private struct Stamp: Equatable {
        let device: dev_t, inode: ino_t, size: off_t, seconds: Int, nanos: Int
        init(_ value: stat) {
            device = value.st_dev; inode = value.st_ino; size = value.st_size
            seconds = value.st_mtimespec.tv_sec; nanos = value.st_mtimespec.tv_nsec
        }
    }
    private struct Entry { let relative: String, digest: String; let stamp: Stamp }
    private static func digest(_ bytes: Data) -> String { SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined() }
    private static func ordinary(_ value: stat) -> Bool {
        value.st_mode & S_IFMT == S_IFREG && value.st_uid == getuid() && value.st_nlink == 1
    }
    private static func root(_ url: URL) throws -> Stamp {
        guard url.isFileURL, url.path == url.standardizedFileURL.path,
              url.resolvingSymlinksInPath().path == url.path else { throw DeliveryFailure.unsafePath }
        var value = stat()
        guard lstat(url.path, &value) == 0, value.st_mode & S_IFMT == S_IFDIR,
              value.st_uid == getuid() else { throw DeliveryFailure.unsafePath }
        return Stamp(value)
    }
    private static func checkRoot(_ url: URL, _ expected: Stamp) throws {
        let actual = try root(url)
        guard actual.device == expected.device, actual.inode == expected.inode else { throw DeliveryFailure.unsafePath }
    }
    // Every file access is relative to a retained directory FD. A namespace swap
    // cannot redirect a metadata write to a source tree or an unrelated directory.
    private final class Directory {
        let fd: Int32, url: URL, stamp: Stamp
        init(_ url: URL) throws {
            self.url = url; stamp = try root(url)
            fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { throw DeliveryFailure.unsafePath }
            var actual = stat()
            guard fstat(fd, &actual) == 0, actual.st_dev == stamp.device, actual.st_ino == stamp.inode else {
                close(fd); throw DeliveryFailure.unsafePath
            }
        }
        deinit { close(fd) }
        func check() throws { try checkRoot(url, stamp) }
        func parent(_ relative: String, create: Bool) throws -> (Int32, String) {
            let parts = relative.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            guard !parts.isEmpty, parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." && !$0.contains("\0") }) else { throw DeliveryFailure.unsafePath }
            try check()
            var current = dup(fd)
            guard current >= 0 else { throw DeliveryFailure.unsafeFile }
            do {
                for part in parts.dropLast() {
                    if create && mkdirat(current, part, 0o700) != 0 && errno != EEXIST { throw DeliveryFailure.unsafePath }
                    let next = openat(current, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                    guard next >= 0 else { throw DeliveryFailure.unsafePath }
                    var value = stat()
                    guard fstat(next, &value) == 0, value.st_uid == getuid(), value.st_dev == stamp.device else {
                        close(next); throw DeliveryFailure.unsafePath
                    }
                    close(current); current = next
                }
                return (current, parts.last!)
            } catch { close(current); throw error }
        }
        func read(_ relative: String) throws -> (Data, Stamp) {
            let (parentFD, name) = try parent(relative, create: false)
            defer { close(parentFD) }
            let file = openat(parentFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard file >= 0 else { throw DeliveryFailure.unsafeFile }
            defer { close(file) }
            var before = stat(), after = stat()
            guard fstat(file, &before) == 0, ordinary(before), before.st_dev == stamp.device, before.st_size <= 1_048_576 else { throw DeliveryFailure.unsafeFile }
            let bytes = try FileHandle(fileDescriptor: file, closeOnDealloc: false).read(upToCount: 1_048_577) ?? Data()
            guard bytes.count <= 1_048_576, fstat(file, &after) == 0, Stamp(before) == Stamp(after), bytes.count == before.st_size else { throw DeliveryFailure.changedInput }
            try check()
            return (bytes, Stamp(after))
        }
        func write(_ data: Data, _ relative: String) throws {
            let (parentFD, name) = try parent(relative, create: true)
            defer { close(parentFD) }
            try check()
            let file = openat(parentFD, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard file >= 0 else { throw DeliveryFailure.unsafePath }
            defer { close(file) }
            try FileHandle(fileDescriptor: file, closeOnDealloc: false).write(contentsOf: data)
            guard fsync(file) == 0, fsync(parentFD) == 0 else { throw DeliveryFailure.unsafeFile }
            try check()
        }
    }
    private static func scan(_ data: Data) throws {
        guard !data.contains(0), let text = String(data: data, encoding: .utf8) else { throw DeliveryFailure.unsafeFile }
        let range = NSRange(text.startIndex..., in: text)
        for pattern in patterns {
            let expression = try NSRegularExpression(pattern: pattern)
            if expression.firstMatch(in: text, range: range) != nil { throw DeliveryFailure.secretDetected }
        }
    }
    static func run(source: URL, destination: URL, options: DeliveryOptions,
                    cancellation: DeliveryCancellation,
                    progress: (DeliveryProgress) -> Void) throws -> DeliveryResult {
        let sourceDirectory = try Directory(source), destinationDirectory = try Directory(destination)
        let sourceStamp = sourceDirectory.stamp, destinationStamp = destinationDirectory.stamp
        guard source.path != destination.path,
              !destination.path.hasPrefix(source.path + "/"),
              !source.path.hasPrefix(destination.path + "/"),
              !FileManager.default.fileExists(atPath: source.appendingPathComponent(marker).path) else { throw DeliveryFailure.unsafePath }
        let fm = FileManager.default
        var entries = [Entry](), totalBytes = 0
        func discover(_ folder: URL, _ relative: String) throws {
            if cancellation.requested { throw DeliveryFailure.cancelled }
            try checkRoot(source, sourceStamp)
            let children = try fm.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).sorted { $0.lastPathComponent < $1.lastPathComponent }
            guard children.count <= 5000 else { throw DeliveryFailure.tooLarge }
            for child in children {
                if cancellation.requested { throw DeliveryFailure.cancelled }
                let name = child.lastPathComponent
                if ["complete.json", "delivery-result.txt"].contains(name.lowercased()) { throw DeliveryFailure.unsafeFile }
                if name.hasPrefix(".") || excluded.contains(name.lowercased()) { continue }
                let rel = relative.isEmpty ? name : relative + "/" + name
                var value = stat()
                guard lstat(child.path, &value) == 0 else { throw DeliveryFailure.changedInput }
                if value.st_mode & S_IFMT == S_IFLNK { throw DeliveryFailure.unsafePath }
                if value.st_mode & S_IFMT == S_IFDIR {
                    if (!options.tests && ["tests", "test"].contains(name.lowercased())) ||
                       (!options.docs && ["docs", "documentation"].contains(name.lowercased())) ||
                       (!options.examples && ["examples", "fixtures"].contains(name.lowercased())) { continue }
                    if fm.fileExists(atPath: child.appendingPathComponent(marker).path) { continue }
                    guard rel.split(separator: "/").count < 24, value.st_uid == getuid() else { throw DeliveryFailure.unsafePath }
                    try discover(child, rel)
                } else if extensions.contains(child.pathExtension.lowercased()) || names.contains(name) {
                    if ["auth.json", "credentials.json", "config.private.json", "secrets.json", "cookies.txt"].contains(name.lowercased()) { continue }
                    progress(DeliveryProgress(stage: "scan", item: rel, completed: entries.count, total: nil))
                    let (bytes, stamp) = try sourceDirectory.read(rel)
                    try scan(bytes)
                    totalBytes += bytes.count
                    guard entries.count < 5000, totalBytes <= 16_777_216 else { throw DeliveryFailure.tooLarge }
                    entries.append(Entry(relative: rel, digest: digest(bytes), stamp: stamp))
                }
            }
        }
        try discover(source, "")
        guard !entries.isEmpty else { throw DeliveryFailure.noFiles }
        if cancellation.requested { throw DeliveryFailure.cancelled }
        try checkRoot(destination, destinationStamp)
        let output = destination.appendingPathComponent("AIOS-Delivery-" + UUID().uuidString)
        guard mkdirat(destinationDirectory.fd, output.lastPathComponent, 0o700) == 0 else { throw DeliveryFailure.unsafePath }
        let outputDirectory = try Directory(output)
        let outputStamp = outputDirectory.stamp
        var copied = 0
        do {
        // The permanent format marker excludes previous outputs. Only COMPLETE.json proves completion.
        try outputDirectory.write(Data("{\"schema\":1,\"completion_record\":\"COMPLETE.json\",\"source_contents_only\":true}\n".utf8), marker)
        for entry in entries {
            if cancellation.requested { return DeliveryResult(folder: output, copied: copied, complete: false, device: outputStamp.device, inode: outputStamp.inode) }
            try checkRoot(source, sourceStamp); try checkRoot(destination, destinationStamp); try checkRoot(output, outputStamp)
            let (bytes, stamp) = try sourceDirectory.read(entry.relative)
            guard stamp == entry.stamp, digest(bytes) == entry.digest else { throw DeliveryFailure.changedInput }
            try scan(bytes)
            try outputDirectory.write(bytes, entry.relative)
            copied += 1
            progress(DeliveryProgress(stage: "copy", item: entry.relative, completed: copied, total: entries.count))
        }
        if cancellation.requested { return DeliveryResult(folder: output, copied: copied, complete: false, device: outputStamp.device, inode: outputStamp.inode) }
        try sourceDirectory.check(); try destinationDirectory.check(); try outputDirectory.check()
        let report: [String: Any] = ["schema": 1, "state": "COMPLETE", "copied_files": copied,
            "mandatory_secret_scan": true, "scan_guarantee": "Conservative patterns and source allowlist; not a proof that all private content is absent.",
            "source_hashes": Dictionary(uniqueKeysWithValues: entries.map { ($0.relative, $0.digest) })]
        let reportData = try JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys])
        if options.report {
            try outputDirectory.write(Data("Source delivery completed. Tests were not run by this operation. No provider or production-state data is included by the results option.\n".utf8), "DELIVERY-RESULT.txt")
        }
        try outputDirectory.write(reportData, "COMPLETE.json")
        try sourceDirectory.check(); try destinationDirectory.check(); try outputDirectory.check()
        progress(DeliveryProgress(stage: "complete", item: "", completed: copied, total: entries.count))
        return DeliveryResult(folder: output, copied: copied, complete: true, device: outputStamp.device, inode: outputStamp.inode)
        } catch {
            throw DeliveryInterrupted(folder: output, copied: copied, reason: error as? DeliveryFailure ?? .unsafeFile)
        }
    }
}
