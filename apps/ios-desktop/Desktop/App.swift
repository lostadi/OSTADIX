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
        MeshWorker.shared.prepare()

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

    func sceneDidBecomeActive(_ scene: UIScene) { MeshWorker.shared.setActive(true) }
    func sceneWillResignActive(_ scene: UIScene) { MeshWorker.shared.setActive(false) }

    func sceneDidEnterBackground(_ scene: UIScene) {
        Workspace.shared.flush()
    }

    func sceneDidDisconnect(_ scene: UIScene) {
        MeshWorker.shared.setActive(false)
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

// The signing machine is needed only for installation and initial pairing.
// The controller connects directly to the iPhone after that.
@MainActor
final class MeshWorker {
    static let shared = MeshWorker()
    private let fm = FileManager.default
    private let prefs = UserDefaults.standard
    private var root: URL {
        fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("HostedWorker", isDirectory: true)
    }
    private var active = false
    private var bound = ""
    private var poll: Timer?
    private var report: URL?
    private(set) var status = "Off"
    private(set) var lastResult = ""
    var enabled: Bool { prefs.bool(forKey: "HostedV1Enabled") }
    var online: Bool { status.hasPrefix("Online · ") }

    func prepare() {
        #if DEBUG
        // Import only a UUID-named one-time file provisioned into the app's
        // private tmp directory by the paired developer. Never scan Documents.
        if let raw = ProcessInfo.processInfo.environment["OSTADIX_PAIR_ID"],
           let id = UUID(uuidString: raw) {
            let token = id.uuidString
            let file = fm.temporaryDirectory.appendingPathComponent("pair-\(token).json")
            report = fm.temporaryDirectory.appendingPathComponent("net-\(token).txt")
            defer { try? fm.removeItem(at: file) }
            do {
                let data = try Data(contentsOf: file)
                let pair = try JSONDecoder().decode([String:String].self, from: data)
                let names = ["ca.pem", "client.pem", "server.pem", "key.pem", "allow.txt"]
                guard data.count < 65536, names.allSatisfy({ pair[$0]?.isEmpty == false }) else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                if !fm.fileExists(atPath: root.path) {
                    var temp = root.deletingLastPathComponent().appendingPathComponent("new-" + token)
                    try fm.createDirectory(at: temp, withIntermediateDirectories: true,
                                           attributes: [.protectionKey: FileProtectionType.complete])
                    defer { try? fm.removeItem(at: temp) }
                    var attrs = URLResourceValues()
                    attrs.isExcludedFromBackup = true
                    try temp.setResourceValues(attrs)
                    for name in names {
                        try Data(pair[name]!.utf8).write(to: temp.appendingPathComponent(name),
                                                        options: [.withoutOverwriting, .completeFileProtection])
                    }
                    try fm.moveItem(at: temp, to: root)
                }
                guard try String(contentsOf: root.appendingPathComponent("client.pem"), encoding: .utf8) == pair["client.pem"] else {
                    throw CocoaError(.fileWriteFileExists)
                }
                prefs.set(true, forKey: "HostedV1Enabled")
                update("Paired · waiting for foreground")
            } catch {
                update("Pairing failed · \(error.localizedDescription)")
            }
        } else if let raw = ProcessInfo.processInfo.environment["OSTADIX_NET_ID"],
                  let id = UUID(uuidString: raw) {
            report = fm.temporaryDirectory.appendingPathComponent("net-\(id.uuidString).txt")
        }
        #endif
    }
    func setActive(_ value: Bool) {
        active = value
        poll?.invalidate()
        poll = nil
        refresh()
        if value {
            poll = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { _ in
                Task { @MainActor in MeshWorker.shared.refresh() }
            }
        }
    }
    func setEnabled(_ value: Bool) {
        prefs.set(value, forKey: "HostedV1Enabled")
        refresh()
    }
    private func update(_ message: String, result: String = "") {
        guard message != status || (!result.isEmpty && result != lastResult) else { return }
        status = message
        if !result.isEmpty { lastResult = result }
        #if DEBUG
        if let report {
            try? message.write(to: report, atomically: true, encoding: .utf8)
        }
        #endif
        NotificationCenter.default.post(name: Notification.Name("OstadixWorkerChanged"), object: self)
    }
    private func addresses() -> [String] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return [] }
        defer { freeifaddrs(first) }
        var vpn = [String](), lan = [String]()
        var current: UnsafeMutablePointer<ifaddrs>? = first
        while let ptr = current {
            let entry = ptr.pointee
            current = entry.ifa_next
            guard let addr = entry.ifa_addr, Int32(addr.pointee.sa_family) == AF_INET,
                  entry.ifa_flags & UInt32(IFF_UP) != 0 else { continue }
            let name = String(cString: entry.ifa_name)
            var bytes = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(addr, socklen_t(addr.pointee.sa_len), &bytes, socklen_t(bytes.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let ip = String(cString: bytes)
            let parts = ip.split(separator: ".").compactMap { Int($0) }
            guard parts.count == 4 else { continue }
            if name.hasPrefix("utun") && parts[0] == 100 && (64...127).contains(parts[1]) {
                vpn.append(ip)
            } else if name == "en0" && (parts[0] == 10 || (parts[0] == 172 && (16...31).contains(parts[1])) ||
                        (parts[0] == 192 && parts[1] == 168)) {
                lan.append(ip)
            }
        }
        return vpn + lan
    }
    private func read(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "Offline · no worker reply" }
        defer { ostadix_free(ptr) }
        return String(cString: ptr)
    }
    private func stop(_ message: String) {
        if !bound.isEmpty { ostadix_worker_stop(); bound = "" }
        update(message)
    }
    private func refresh() {
        guard enabled else { stop("Off"); return }
        guard active else { stop("Paused · open OSTADIX"); return }
        guard fm.fileExists(atPath: root.path) else { stop("Pair this iPhone with a controller first."); return }
        guard let ip = addresses().first else { stop("Connect Tailscale or private Wi-Fi."); return }
        if ip != bound {
            if !bound.isEmpty { ostadix_worker_stop(); bound = "" }
            let message = root.path.withCString { path in
                ip.withCString { read(ostadix_worker_start(path, $0)) }
            }
            if message.hasPrefix("Online · ") { bound = ip }
            update(message)
        } else {
            let parts = read(ostadix_worker_status()).split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
            let message = parts.first.map(String.init) ?? "Offline"
            if !message.hasPrefix("Online · ") { bound = "" }
            update(message, result: parts.count > 1 ? String(parts[1]) : "")
        }
    }
}
