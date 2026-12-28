import Foundation

struct Job: Sendable {
    let file: String
    let source: String
    let mode: Int32
    static let wasmFiles = ["Routes.O","Geometry.O"]
    static func fixture(_ file: String) -> String? {
        let (ok, value) = Job(file: file, source: file, mode: 5).evaluate()
        return ok ? value : nil
    }
    static func selfTest() -> (Bool, String) {
        let inputs: [(String, String, Int32, String)] = [
            ("O document", Workspace.demo, 0, "Hello, Lee!"),
            ("JavaScript → O", Workspace.poly, 0, "Sum of integers from 1 to 10 = 55"),
            ("O-core loop", Workspace.math, 2, "55"),
            ("ARM64 emission", Workspace.math, 1, "ret"),
            ("JavaScript", Workspace.js, 3, "32"),
            ("Nested shell blocked", "text^(bash^(true)_bash)_text", 0, "unavailable")
        ]
        var lines = [String]()
        var passed = 0
        for (title, text, mode, expected) in inputs {
            let (ok, answer) = Job(file: title, source: text, mode: mode).evaluate()
            let denied = title == "Nested shell blocked"
            let match = (ok != denied) && ((mode == 1 || denied) ? answer.contains(expected) : answer == expected)
            if match { passed += 1 }
            lines.append((match ? "PASS   " : "FAIL   ") + title + (match ? "" : "\n" + String(answer.prefix(180))))
        }
        let reference = Data((fixture("expected.json") ?? "").utf8)
        let expected = (try? JSONDecoder().decode([String:String].self, from: reference)) ?? [:]
        for file in wasmFiles {
            let job = Job(file: file, source: fixture(file) ?? "", mode: 4)
            let start = DispatchTime.now().uptimeNanoseconds
            let (ok, answer) = job.evaluate()
            let ms = Double(DispatchTime.now().uptimeNanoseconds - start) / 1e6
            let actual = answer.components(separatedBy: "\n\nWASM32").first
            let match = ok && actual != nil && actual == expected[file] &&
                answer.contains("6 JS stages") && answer.contains("Wasm fuel used:")
            if match { passed += 1 }
            lines.append("\n" + (match ? "PASS   " : "FAIL   ") + file +
                         String(format: "  ·  %.1f ms\n", ms) + String(answer.prefix(1500)))
        }
        let count = inputs.count + wasmFiles.count
        lines.append("\n\(passed) of \(count) local checks passed.")
        return (passed == count, lines.joined(separator: "\n"))
    }

    func evaluate() -> (Bool, String) {
        guard !source.utf8.contains(0), source.utf8.count <= Workspace.maxBytes else {
            return (false, "Use UTF-8 source without NULs, up to 16 KiB.")
        }
        return source.withCString { input in
            guard let p = ostadix_run(input, mode) else { return (false, "No reply from the local engine.") }
            defer { ostadix_free(p) }
            let s = String(cString: p)
            if s.hasPrefix("OK\n") { return (true, String(s.dropFirst(3))) }
            return (false, s.hasPrefix("ERR\n") ? String(s.dropFirst(4)) : s)
        }
    }
}
enum PadAction { case move(Double, Double), click, scroll(Double) }

@MainActor
final class Workspace {
    #if OSTADIX_UI_TEST
    static let shared = Workspace(root: RenderChecks.folder, defaults: RenderChecks.preferences)
    #else
    static let shared = Workspace()
    #endif
    nonisolated static let maxBytes = 16384
    private let dir: URL
    private let prefs: UserDefaults
    private let fm = FileManager.default
    private var saveWork: DispatchWorkItem?
    private var dirty = false
    private var diskSource: String?
    private(set) var files: [String] = []
    private(set) var name = ""
    private(set) var source = ""
    private(set) var result = ""
    private(set) var status = "Ready"
    private(set) var failed = false
    private(set) var busy = false
    private(set) var docked = false
    private(set) var sideBySide = false
    private(set) var issue: String?
    private(set) var selection = NSRange(location: 0, length: 0)
    var phoneChange: (() -> Void)?
    var monitorChange: (() -> Void)?
    var pad: ((PadAction) -> Void)?
    var focus: (() -> Void)?
    private var outputs: [String: (String, String, Bool)] = [:]
    private var versions: [String: String] = [:]
    private var positions: [String: NSRange] = [:]

    nonisolated static let demo = """
    let who = text^(Lee)_text
    text^(Hello, $who!)_text
    """
    nonisolated static let math = """
    module math;
    fn main() -> u64 {
        let mut i: u64 = 1;
        let mut s: u64 = 0;
        while i <= 10 {
            s += i;
            i += 1;
        }
        return s;
    }
    """
    nonisolated static let poly = """
    let answer = javascript^(
      Array.from({length: 10}, (_, i) => i + 1)
        .reduce((sum, n) => sum + n, 0)
    )_javascript
    text^(Sum of integers from 1 to 10 = $answer)_text
    """
    nonisolated static let js = """
    function dot(a, b) {
      return a.reduce((s, x, i) => s + x * b[i], 0);
    }
    dot([1, 2, 3], [4, 5, 6])
    """
    var isCore: Bool { name.lowercased().hasSuffix(".oc") }
    var isO: Bool { name.lowercased().hasSuffix(".o") }
    var wasmDefault: Bool { Job.wasmFiles.contains(name) }
    var language: String {
        if isCore { return "OCOREC  /  MIR" }
        return name.lowercased().hasSuffix(".js") ? "JavaScript" : (wasmDefault ? "OSTADIX  /  WASM32" : "OSTADIX  /  O")
    }
    var fileURL: URL { dir.appendingPathComponent(name) }
    var detail: String { issue ?? (busy ? "Running locally…" : status) }
    private func notify() { phoneChange?(); monitorChange?() }

    init(root: URL? = nil, defaults: UserDefaults = .standard) {
        prefs = defaults
        dir = root ?? FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
            if !prefs.bool(forKey: "initialFiles") {
                for (file, program) in [("Hello.O", Self.demo), ("Sum.oc", Self.math),
                                        ("Numbers.O", Self.poly), ("Vector.js", Self.js)] {
                    let url = dir.appendingPathComponent(file)
                    if !fm.fileExists(atPath: url.path) {
                        try Data(program.utf8).write(to: url, options: .withoutOverwriting)
                    }
                }
                prefs.set(true, forKey: "initialFiles")
            }
            if !prefs.bool(forKey: "wasmSamplesV1") {
                for file in Job.wasmFiles {
                    let url = dir.appendingPathComponent(file)
                    if !fm.fileExists(atPath: url.path), let program = Job.fixture(file) {
                        try Data(program.utf8).write(to: url, options: .withoutOverwriting)
                    }
                }
                prefs.set(true, forKey: "wasmSamplesV1")
            }
            try scan()
            let last = prefs.string(forKey: "file") ?? "Hello.O"
            if files.isEmpty { create("Untitled.O") }
            else { open(files.contains(last) ? last : files[0]) }
        } catch { issue = error.localizedDescription }
    }
    private func valid(_ s: String) -> Bool {
        !s.hasPrefix(".") && !s.contains("/") && !s.contains(":") &&
        s.utf8.count <= 120 && s.rangeOfCharacter(from: .controlCharacters) == nil &&
        ["o","js","oc"].contains((s as NSString).pathExtension.lowercased())
    }
    private func scan() throws {
        files = try fm.contentsOfDirectory(atPath: dir.path).filter { valid($0) }.sorted()
    }
    private func read(_ url: URL) throws -> String {
        let info = try url.resourceValues(forKeys: [.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey])
        guard info.isRegularFile == true, info.isSymbolicLink != true, (info.fileSize ?? Int.max) <= Self.maxBytes,
              let s = String(data: try Data(contentsOf: url), encoding: .utf8), !s.utf8.contains(0)
        else { throw CocoaError(.fileReadCorruptFile) }
        return s
    }

    func refresh() {
        do {
            try scan()
            if !dirty, files.contains(name), try read(fileURL) != diskSource {
                outputs.removeValue(forKey: name); open(name)
            }
            else { notify() }
        } catch { issue = error.localizedDescription; notify() }
    }
    func create(_ proposed: String, contents: String = "") {
        flush()
        guard !dirty else { return }
        let file = proposed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard valid(file), contents.utf8.count <= Self.maxBytes, !contents.utf8.contains(0) else {
            issue = "Choose a short .O, .oc or .js name and UTF-8 source up to 16 KiB."
            notify(); return
        }
        do {
            try Data(contents.utf8).write(to: dir.appendingPathComponent(file), options: .withoutOverwriting)
            try scan()
            open(file)
        } catch { issue = error.localizedDescription; notify() }
    }
    func open(_ file: String) {
        flush()
        guard !dirty, files.contains(file), valid(file) else { return }
        do {
            let text = try read(dir.appendingPathComponent(file))
            if let last = versions[file], last != text { outputs.removeValue(forKey: file) }
            versions[file] = text
            positions[name] = selection
            name = file; source = text; diskSource = text
            prefs.set(file, forKey: "file")
            selection = positions[file] ?? NSRange(location: 0, length: 0)
            if NSMaxRange(selection) > text.utf16.count { selection = NSRange(location: 0, length: 0) }
            (result, status, failed) = outputs[file] ?? ("", "Ready", false)
            issue = nil
        } catch { issue = "Couldn’t read \(file). Use a UTF-8 file under 16 KiB." }
        notify()
    }
    func next() {
        if let idx = files.firstIndex(of: name) { open(files[(idx + 1) % files.count]) }
        else if let file = files.first { open(file) }
    }
    func update(_ text: String, selection range: NSRange) {
        guard !name.isEmpty else { return }
        selection = range; source = text; dirty = true
        outputs.removeValue(forKey: name)
        status = result.isEmpty ? "Edited" : "Previous output"
        issue = nil
        saveWork?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.flush() }
        saveWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.45, execute: work)
        notify()
    }
    func select(_ range: NSRange, fromMonitor: Bool = false) {
        guard range.location != NSNotFound, NSMaxRange(range) <= source.utf16.count else { return }
        selection = range
        if fromMonitor { phoneChange?(); focus?() }
        monitorChange?()
    }
    func flush() {
        saveWork?.cancel(); saveWork = nil
        guard dirty, !name.isEmpty else { return }
        do {
            guard source.utf8.count <= Self.maxBytes, !source.utf8.contains(0) else {
                issue = "Not saved. Use UTF-8 up to 16 KiB without NULs."; notify(); return
            }
            // Preserve both versions when another editor changed the original.
            if (try? read(fileURL)) != diskSource {
                let copy = "Recovered-" + String(UUID().uuidString.prefix(8)) + "." + fileURL.pathExtension
                try Data(source.utf8).write(to: dir.appendingPathComponent(copy), options: .withoutOverwriting)
                try scan(); name = copy; prefs.set(copy, forKey: "file")
                issue = "Disk file changed. Edits saved to " + copy
            } else {
                try Data(source.utf8).write(to: fileURL, options: .atomic)
                issue = nil
            }
            dirty = false; diskSource = source; versions[name] = source; notify()
        } catch { issue = "Save failed. " + error.localizedDescription; notify() }
    }
    func setDocked(_ active: Bool) { docked = active; notify() }
    func toggleLayout() { sideBySide.toggle(); monitorChange?() }
    func exportOutput(_ proposed: String) {
        guard !busy, !result.isEmpty else { issue = "Run a program before exporting."; notify(); return }
        let file = proposed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !file.hasPrefix("."), !file.contains("/"), !file.contains(":"), file.utf8.count <= 120,
              file.rangeOfCharacter(from: .controlCharacters) == nil,
              ["txt","s","md","html","json","tex"].contains((file as NSString).pathExtension.lowercased()) else {
            issue = "Use a new .txt, .s, .md, .html, .json or .tex file name."
            notify(); return
        }
        do {
            try Data(result.utf8).write(to: dir.appendingPathComponent(file), options: .withoutOverwriting)
            issue = nil
            status = "Exported to Files · " + file
        } catch { issue = "Couldn’t export. Choose a new file name." }
        notify()
    }
    func clear() { outputs.removeValue(forKey: name); result = ""; failed = false; status = "Ready"; notify() }
    func run(assembly: Bool = false, check: Bool = false, wasm: Bool? = nil) {
        guard !busy, !name.isEmpty else { return }
        flush()
        guard !dirty else { return }
        let mode: Int32 = isCore ? (assembly ? 1 : 2) : (isO ? ((wasm ?? wasmDefault) ? 4 : 0) : 3)
        let job = Job(file: name, source: source, mode: mode)
        let start = DispatchTime.now().uptimeNanoseconds
        busy = true; issue = nil; notify()
        Task {
            let (ok, answer) = await Task.detached(priority: .userInitiated) { check ? Job.selfTest() : job.evaluate() }.value
            let ms = Double(DispatchTime.now().uptimeNanoseconds - start) / 1e6
            let label = mode == 4 ? "WASM32" : (mode == 1 ? "ARM64 listing" : "Completed")
            let state = (ok ? (check ? "Local checks" : label) : "Failed") + String(format: "  ·  %.1f ms", ms)
            busy = false
            if outputs.count >= 12 { outputs.removeAll() }
            if name == job.file && source == job.source {
                (result, status, failed) = (answer, state, !ok)
                outputs[name] = (result, status, failed)
            } else if name != job.file && (try? read(dir.appendingPathComponent(job.file))) == job.source {
                outputs[job.file] = (answer, state, !ok)
            }
            notify()
        }
    }
    private(set) var prompt: String?
    func preview(_ text: String?) { prompt = text; monitorChange?() }

    // Commands operate only on this workspace. No shell parsing, subprocesses
    // or network providers. A one-line evaluation never replaces the source.
    func command(_ input: String) {
        guard !busy else { return }
        let line = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = line.split(maxSplits: 1, whereSeparator: { $0.isWhitespace })
        guard let head = parts.first else { return }
        let arg = parts.count == 2 ? String(parts[1]).trimmingCharacters(in: .whitespaces) : ""
        func reply(_ s: String, error: Bool = false) {
            status = "Local console"; failed = error; result = s; notify()
        }
        switch head {
        case "help": reply("""
            ls · open FILE · new FILE · next · save
            run · wasm · native · asm · check · clear · edit · layout
            export FILE.txt        Save output in Files
            o text^(Hello)_text    Evaluate O
            js 6 * 7               Evaluate JavaScript
            """)
        case "ls": refresh(); reply(files.joined(separator: "\n"))
        case "open":
            refresh()
            if files.contains(arg) { open(arg) } else { reply("No such file. Type ls.", error: true) }
        case "new": create(arg)
        case "next": next()
        case "edit": focus?()
        case "layout": toggleLayout()
        case "export": exportOutput(arg)
        case "save": flush(); if issue == nil { reply("Saved " + name) }
        case "run": run()
        case "wasm","native":
            if isO { run(wasm: head == "wasm") } else { reply("Open an .O file first.", error: true) }
        case "asm":
            if isCore { run(assembly: true) } else { reply("Open an .oc file first.", error: true) }
        case "check": run(check: true)
        case "clear": clear()
        case "o", "js":
            guard input.utf8.count <= Self.maxBytes else { reply("16 KiB limit", error: true); return }
            let job = Job(file: name, source: arg, mode: head == "o" ? 0 : 3)
            let original = source
            busy = true; notify()
            Task {
                let (ok, answer) = await Task.detached(priority: .userInitiated) { job.evaluate() }.value
                busy = false
                if job.file == name && original == source {
                    reply("› " + line + "\n" + answer, error: !ok)
                } else { notify() }
            }
        default: reply("Unknown local command. Type help.", error: true)
        }
    }
}
