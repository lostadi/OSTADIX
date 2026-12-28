import UIKit

// UIKit selects the phone and display delegates from the scene manifest.
@main
@MainActor
final class AppDelegate: UIResponder, UIApplicationDelegate {}

@MainActor
final class PhoneSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    // Keep the iOS 27 registration for the lifetime of the phone scene.
    // The stored property must also be legal on the iOS 17 deployment target.
    private var displayRegistration: AnyObject?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession,
               options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let phone = PhoneController()
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = phone
        self.window = window
        window.makeKeyAndVisible()

        #if DEBUG
        // Only an installer-launched debug session requests this report. A
        // fresh UUID prevents accepting output from a previous installation.
        if let value = ProcessInfo.processInfo.environment["OSTADIX_CHECK_ID"],
           let id = UUID(uuidString: value) {
            let report = FileManager.default.temporaryDirectory
                .appendingPathComponent("ostadix-" + id.uuidString + ".txt")
            let show = ProcessInfo.processInfo.environment["OSTADIX_SHOW_DEMO"] == "1"
            let initial = Workspace.shared.name
            Task.detached(priority: .userInitiated) {
                let (passed, text) = Job.selfTest()
                // Only bundled samples are included in the report.
                try? text.write(to: report, atomically: true, encoding: .utf8)
                if show && passed {
                    await MainActor.run {
                        let w = Workspace.shared
                        guard !w.busy, w.name == initial, w.status == "Ready" else { return }
                        w.open("Routes.O")
                        guard w.name == "Routes.O", w.source == Job.fixture(w.name) else { return }
                        w.run(wasm: true)
                    }
                }
            }
        }
        #endif

        // Stock Xcode 27 ships Swift 6.4. Apps linked with the iOS 26 SDK
        // continue to receive their external scene automatically on iOS 27.
        #if compiler(>=6.4)
        if #available(iOS 27.0, *) {
            let configuration = UISceneConfiguration()
            configuration.delegateClass = DisplaySceneDelegate.self
            let accessory = UISceneAccessory.externalNonInteractive(sceneConfiguration: configuration)
            displayRegistration = phone.registerSceneAccessory(accessory)
        }
        #endif
    }

    func sceneDidEnterBackground(_ scene: UIScene) {
        Workspace.shared.flush()
    }

    func sceneDidDisconnect(_ scene: UIScene) {
        Workspace.shared.flush()
        #if compiler(>=6.4)
        if #available(iOS 27.0, *),
           let registration = displayRegistration as? UISceneAccessoryRegistration {
            window?.rootViewController?.unregisterSceneAccessory(registration)
        }
        #endif
        displayRegistration = nil
        window = nil
    }
}

@MainActor
final class DisplaySceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    // A replacement display can connect before its predecessor disconnects.
    // Track actual scene objects so the old callback cannot undock the new one.
    private static var displays = Set<ObjectIdentifier>()

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession,
               options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = DesktopController()
        self.window = window
        window.isHidden = false  // Leave keyboard focus with the phone.
        if Self.displays.insert(ObjectIdentifier(scene)).inserted, Self.displays.count == 1 {
            Workspace.shared.setDocked(true)
        }
    }

    func sceneDidDisconnect(_ scene: UIScene) {
        window?.isHidden = true
        window = nil
        if Self.displays.remove(ObjectIdentifier(scene)) != nil, Self.displays.isEmpty {
            Workspace.shared.setDocked(false)
        }
    }
}
