import Foundation

@main struct SessionChecks {
    @MainActor static func main() async throws {
        let fm = FileManager.default
        let id = "test-" + UUID().uuidString
        let root = fm.temporaryDirectory.appendingPathComponent(id)
        let prefs = UserDefaults(suiteName: id)!
        defer { try? fm.removeItem(at: root); prefs.removePersistentDomain(forName: id) }
        let w = Workspace(root: root, defaults: prefs)
        precondition(w.files.count == 6 && w.name == "Hello.O")
        var redraws = 0
        w.monitorChange = { redraws += 1 }
        let cases = [("Hello.O","Hello, Lee!"), ("Numbers.O","Sum of integers from 1 to 10 = 55"),
                     ("Sum.oc", "55"), ("Vector.js", "32")]
        for (filename, expected) in cases {
            w.open(filename); w.setDocked(true); w.run(); w.setDocked(false)
            try await idle(w)
            print(filename, w.status, w.result)
            precondition(w.result == expected && !w.failed)
        }
        w.run(check: true); try await idle(w)
        print(w.result)
        precondition(!w.failed && w.result.hasSuffix("8 of 8 local checks passed."))
        w.open("Geometry.O")
        let cloud = w.source
        let edited = cloud.replacingOccurrences(of: "[-4,-12,2]", with: "[-4,-12,10]")
        precondition(edited != cloud)
        w.update(edited, selection: NSRange(location: 0, length: 0))
        w.run()
        try await idle(w)
        let saved = try String(contentsOf: w.fileURL, encoding: .utf8)
        precondition(saved == edited && !w.failed && w.result.contains("Centroid  4, -2, 8"))
        precondition(w.status.hasPrefix("WASM32") && w.result.contains("6 JS stages"))
        w.create("Copy.O", contents: cloud)
        w.command("wasm")
        try await idle(w)
        precondition(!w.failed && w.result.contains("Centroid  4, -2, 7"))
        print("Edited Geometry.O and explicit WASM on a renamed copy passed")
        w.open("Sum.oc"); w.run(assembly: true); try await idle(w)
        precondition(w.result.contains("ret") && w.result.contains("main"))
        print("OCOREC assembly OK")
        w.command("export Loop.s")
        let listing = try String(contentsOf: root.appendingPathComponent("Loop.s"), encoding: .utf8)
        precondition(listing == w.result && w.issue == nil)
        w.command("export Loop.s"); precondition(w.issue != nil)
        w.command("export ../outside.txt"); precondition(w.issue != nil)
        w.command("layout"); w.setDocked(false); w.setDocked(true)
        precondition(w.sideBySide && w.result == listing)
        print("Layout state and no-overwrite assembly export OK")
        w.create("Scratch.O", contents: "text^(🚲)_text")
        w.select(NSRange(location: 8, length: 0)); w.setDocked(true); w.setDocked(false)
        precondition(w.selection.location == 8 && !w.docked)
        w.run(); try await idle(w); precondition(w.result == "🚲")
        w.update("text^(edited)_text", selection: NSRange(location: 8, length: 0)); w.flush()
        let again = Workspace(root: root, defaults: prefs)
        precondition(again.name == "Scratch.O" && again.source == "text^(edited)_text")
        w.create("../outside.O"); precondition(w.issue != nil && w.name == "Scratch.O")
        w.create("Scratch.O"); precondition(w.issue != nil && w.source == again.source)
        w.update("text^(preserve)_text", selection: NSRange(location: 0, length: 0))
        try "external".write(to: again.fileURL, atomically: true, encoding: .utf8)
        w.flush()
        let disk = try String(contentsOf: again.fileURL, encoding: .utf8)
        precondition(w.name.hasPrefix("Recovered-") && disk == "external")
        print("Dock state, Unicode, reopening, duplicate protection and recovery OK")
        w.create("Blocked.O", contents: "bash^(true)_bash")
        w.run(); try await idle(w); precondition(w.failed)
        w.create("Timer.js", contents: "for(;;){}")
        w.run()
        w.update("4*10+2", selection: NSRange(location: 6, length: 0)); w.flush()
        try await idle(w); precondition(w.result.isEmpty)
        w.run(); try await idle(w); precondition(w.result == "42" && !w.failed && redraws > 10)
        print("Blocked backend, stale result suppression, recovery OK")
        w.command("ls"); precondition(w.result.contains("Hello.O"))
        w.command("open Hello.O"); precondition(w.name == "Hello.O")
        w.command("o text^(example)_text"); try await idle(w)
        precondition(w.result.hasSuffix("example") && w.source == Workspace.demo)
        w.command("js 3 * 7"); try await idle(w); precondition(w.result.hasSuffix("21"))
        w.command("open ../test.O"); precondition(w.failed && w.name == "Hello.O")
        w.command("new From Console.O"); precondition(w.name == "From Console.O")
        w.command("clear"); precondition(w.result.isEmpty)
        print("Console commands passed")
        print("Session checks passed")
    }
    @MainActor static func idle(_ w: Workspace) async throws {
        for _ in 0..<6000 {
            if !w.busy { return }
            try await Task.sleep(nanoseconds: 5_000_000)
        }
        fatalError("Run did not settle")
    }
}
