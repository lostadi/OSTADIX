import UIKit
import Foundation

@main @MainActor final class RenderChecks: UIResponder, UIApplicationDelegate {
    static let id = "ostadix-test-" + UUID().uuidString
    static let folder = FileManager.default.temporaryDirectory.appendingPathComponent(id)
    static let preferences = UserDefaults(suiteName: id)!
    var window: UIWindow?
    func application(_ app: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey : Any]? = nil) -> Bool {
        Task { @MainActor in
            do { try await run(); exit(0) } catch { print(error); exit(1) }
        }
        return true
    }
    func run() async throws {
        defer {
            try? FileManager.default.removeItem(at: Self.folder)
            Self.preferences.removePersistentDomain(forName: Self.id)
        }
        let w = Workspace.shared
        let phone = PhoneController(), desktop = DesktopController()
        var windows: [UIWindow] = []
        let path = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        func render(_ controller: UIViewController, _ width: Int, _ height: Int, _ output: String) throws {
            let page = controller.view!
            page.frame = CGRect(x: 0, y: 0, width: width, height: height)
            let window = page.window ?? UIWindow(frame: page.frame)
            if window.rootViewController == nil {
                windows.append(window)
                window.rootViewController = controller
            }
            window.frame = CGRect(x: 0, y: 0, width: width, height: height)
            window.setNeedsLayout()
            window.layoutIfNeeded()
            page.setNeedsLayout()
            page.layoutIfNeeded()
            // A detached keyboard guide and a newly connected external display
            // can both have zero frames on this first layout pass.
            guard let first = page.subviews.first, first.frame.height > 0,
                  controller !== phone || first.frame.height > 700 else {
                print("FAIL", output, "collapsed layout")
                exit(2)
            }
            let settings = UIGraphicsImageRendererFormat()
            settings.scale = 1
            let image = UIGraphicsImageRenderer(size: page.bounds.size, format: settings).pngData { context in
                page.layer.render(in: context.cgContext)
            }
            try image.write(to: path.appendingPathComponent(output + ".png"))
            print(output, image.count, "bytes")
        }
        func idle() async throws {
            for _ in 0..<3000 {
                if !w.busy { return }
                try await Task.sleep(nanoseconds: 10_000_000)
            }
            throw CocoaError(.fileReadUnknown)
        }
        w.open("Routes.O")
        w.run()
        try await idle()
        precondition(w.result.contains("14 ms"))
        try render(phone,402,874,"phone")
        w.setDocked(true)
        try render(desktop,1280,720,"desktop")
        try render(phone,402,874,"trackpad")
        w.pad?(.move(-10000,-10000))
        w.pad?(.move(34.375,62.0))
        w.pad?(.click)
        print("Pointer opened",w.name)
        guard w.name == "Hello.O" else { print("FAIL pointer"); exit(3) }
        w.command("open Geometry.O")
        w.command("wasm")
        try await idle()
        precondition(w.result.contains("76.19%"))
        w.toggleLayout()
        try render(desktop,1920,1080,"columns")
        w.setDocked(false)
        precondition(w.name=="Geometry.O")
        print("UIKit probes complete")
    }
}
