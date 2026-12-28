import UIKit
import GameController

@MainActor
final class PhoneController: UIViewController, UITextViewDelegate {
    private let w = Workspace.shared
    private let titleBar = Ink.label("◎  OSTADIX", 21, Ink.paper, bold: true)
    private let link = Ink.label("", 12, Ink.mint)
    private let status = Ink.label("", 12, Ink.soft)
    private let code = Ink.code(true), output = Ink.code()
    private let surface = UIView()
    private var keyboardEdge: NSLayoutConstraint!
    private let commandLine = UITextField()
    private let pad = UIView()
    private let hint = Ink.label("Move · tap to click · scroll with two fingers", 12, Ink.soft)
    private let strip = UIStackView()
    private let files = UIButton(type: .system), run = UIButton(type: .system)
    private let arm = UIButton(type: .system), more = UIButton(type: .system)
    private let toggle = UIButton(type: .system)
    private var showingPad = true
    private var shownFiles: [String] = []
    private var shownName = ""
    private var applying = false
    private var previousDock = false
    private var isVisible = false

    override func viewDidLoad() {
        super.viewDidLoad()
        overrideUserInterfaceStyle = .dark
        view.backgroundColor = Ink.base; view.tintColor = Ink.mint
        surface.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(surface)
        let safe = view.safeAreaLayoutGuide
        // A newly attached keyboard guide may first report a zero frame.
        // Keep the whole safe area available until it supplies a real edge.
        let fallback = surface.bottomAnchor.constraint(equalTo: safe.bottomAnchor)
        fallback.priority = .defaultHigh
        keyboardEdge = surface.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor)
        keyboardEdge.priority = UILayoutPriority(749)
        NSLayoutConstraint.activate([
            surface.leadingAnchor.constraint(equalTo: safe.leadingAnchor, constant: 12),
            surface.trailingAnchor.constraint(equalTo: safe.trailingAnchor, constant: -12),
            surface.topAnchor.constraint(equalTo: safe.topAnchor),
            fallback, keyboardEdge
        ])
        for item in [titleBar, link, strip, code, status, output, pad, toggle, commandLine] as [UIView] {
            surface.addSubview(item)
        }
        commandLine.font = .monospacedSystemFont(ofSize: 15, weight: .medium)
        commandLine.textColor = Ink.mint; commandLine.tintColor = Ink.mint
        commandLine.backgroundColor = Ink.rail; commandLine.layer.cornerRadius = 9
        let mark = Ink.label("  › ", 16, Ink.mint)
        mark.sizeToFit(); commandLine.leftView = mark; commandLine.leftViewMode = .always
        commandLine.placeholder = "Local console · type help"
        commandLine.accessibilityLabel = "Local console"
        commandLine.autocorrectionType = .no; commandLine.autocapitalizationType = .none
        commandLine.smartDashesType = .no; commandLine.smartQuotesType = .no
        commandLine.keyboardAppearance = .dark; commandLine.returnKeyType = .go
        commandLine.addTarget(self, action: #selector(submit), for: .editingDidEndOnExit)
        commandLine.addTarget(self, action: #selector(preview), for: [.editingDidBegin, .editingChanged])
        commandLine.addTarget(self, action: #selector(endPreview), for: .editingDidEnd)
        link.textAlignment = .right
        strip.axis = .horizontal; strip.spacing = 7; strip.alignment = .fill
        for b in [files, arm, run, more] {
            strip.addArrangedSubview(b)
            b.layer.cornerRadius = 10; b.backgroundColor = Ink.panel
            b.titleLabel?.font = .systemFont(ofSize: 15, weight: .semibold)
            b.titleLabel?.lineBreakMode = .byTruncatingMiddle
        }
        files.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        files.setContentHuggingPriority(.defaultLow, for: .horizontal)
        files.showsMenuAsPrimaryAction = true
        arm.widthAnchor.constraint(equalToConstant: 68).isActive = true
        arm.setTitle("ARM64", for: .normal); arm.tintColor = Ink.violet
        arm.addTarget(self, action: #selector(assembly), for: .touchUpInside)
        run.widthAnchor.constraint(equalToConstant: 74).isActive = true
        run.setTitle("▶  Run", for: .normal); run.backgroundColor = Ink.mint; run.tintColor = Ink.base
        run.addTarget(self, action: #selector(execute), for: .touchUpInside)
        more.widthAnchor.constraint(equalToConstant: 44).isActive = true
        more.setImage(UIImage(systemName: "ellipsis"), for: .normal)
        more.accessibilityLabel = "Workspace actions"; more.showsMenuAsPrimaryAction = true
        more.menu = UIMenu(children: workerItems + [
            UIAction(title: "New file", image: UIImage(systemName: "doc.badge.plus")) { [weak self] _ in self?.newFile() },
            UIAction(title: "Refresh files", image: UIImage(systemName: "arrow.clockwise")) { [weak self] _ in self?.w.refresh() },
            UIAction(title: "Share source", image: UIImage(systemName: "square.and.arrow.up")) { [weak self] _ in self?.share() },
            UIAction(title: "Copy output", image: UIImage(systemName: "doc.on.doc")) { [weak self] _ in UIPasteboard.general.string = self?.w.result },
            UIAction(title: "Export output", image: UIImage(systemName: "tray.and.arrow.down")) { [weak self] _ in self?.exportResult() },
            UIAction(title: "Switch monitor layout", image: UIImage(systemName: "rectangle.split.2x1")) { [weak self] _ in self?.layout() },
            UIAction(title: "Clear output", image: UIImage(systemName: "eraser")) { [weak self] _ in self?.clearOutput() },
            UIAction(title: "Run offline checks", image: UIImage(systemName: "checkmark.circle")) { [weak self] _ in
                self?.showingPad = false; self?.w.run(check: true)
            },
            UIAction(title: "Controls & languages", image: UIImage(systemName: "questionmark.circle")) { [weak self] _ in self?.guide() }
        ])
        code.delegate = self; code.accessibilityLabel = "Source editor"
        output.accessibilityLabel = "Local output"
        let bar = UIToolbar()
        bar.sizeToFit()
        bar.items = [
            UIBarButtonItem(title: "Indent", style: .plain, target: self, action: #selector(indent)),
            UIBarButtonItem(systemItem: .flexibleSpace),
            UIBarButtonItem(title: "Run", style: .plain, target: self, action: #selector(execute)),
            UIBarButtonItem(systemItem: .flexibleSpace),
            UIBarButtonItem(title: "Done", style: .done, target: self, action: #selector(done))
        ]
        code.inputAccessoryView = bar
        let terminalBar = UIToolbar()
        terminalBar.sizeToFit()
        terminalBar.items = [UIBarButtonItem(title: "Help", style: .plain, target: self, action: #selector(consoleHelp)),
                             UIBarButtonItem(systemItem: .flexibleSpace),
                             UIBarButtonItem(title: "Done", style: .done, target: self, action: #selector(done))]
        commandLine.inputAccessoryView = terminalBar
        toggle.addTarget(self, action: #selector(swap), for: .touchUpInside)
        pad.backgroundColor = Ink.panel; pad.layer.cornerRadius = 14
        pad.layer.borderWidth = 1; pad.layer.borderColor = Ink.border.cgColor
        pad.isMultipleTouchEnabled = true; pad.addSubview(hint); hint.textAlignment = .center
        pad.addGestureRecognizer(UIPanGestureRecognizer(target: self, action: #selector(pan(_:))))
        pad.addGestureRecognizer(UITapGestureRecognizer(target: self, action: #selector(tap)))
        w.phoneChange = { [weak self] in self?.show() }
        w.focus = { [weak self] in self?.code.becomeFirstResponder() }
        NotificationCenter.default.addObserver(self, selector: #selector(active),
                                              name: UIApplication.didBecomeActiveNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(inactive),
                                              name: UIApplication.willResignActiveNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(showConnection),
                                              name: Notification.Name("OstadixWorkerChanged"), object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(connectMouse),
                                              name: .GCMouseDidConnect, object: nil)
        connectMouse()
        show()
    }

    // Use relative movement when iOS exposes a physical mouse to this app.
    // The touchpad stays available even when no mouse events are delivered.
    @objc private func connectMouse() {
        for device in GCMouse.mice() {
            guard let input = device.mouseInput else { continue }
            device.handlerQueue = .main
            input.mouseMovedHandler = { [weak self] _, x, y in
                guard let self, self.w.docked, self.presentedViewController == nil else { return }
                self.w.pad?(.move(Double(x) * 0.46, -Double(y) * 0.46))
            }
            input.leftButton.pressedChangedHandler = { [weak self] _, _, down in
                guard let self, down, self.w.docked, self.presentedViewController == nil else { return }
                self.w.pad?(.click)
            }
            input.scroll.valueChangedHandler = { [weak self] _, _, y in
                guard let self, self.w.docked, self.presentedViewController == nil else { return }
                self.w.pad?(.scroll(Double(y) * 8))
            }
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        let keyboard = view.keyboardLayoutGuide.layoutFrame
        let priority = UILayoutPriority(keyboard.minY > view.safeAreaInsets.top && keyboard.width > 0 ? 751 : 749)
        if keyboardEdge.priority != priority {
            keyboardEdge.priority = priority
            view.setNeedsLayout()
        }
        let size = surface.bounds.size
        let compact = size.height < 300
        titleBar.isHidden = compact; link.isHidden = compact
        titleBar.frame = CGRect(x: 4, y: 0, width: 150, height: 44)
        link.frame = CGRect(x: 156, y: 0, width: max(0, size.width - 160), height: 44)
        strip.frame = CGRect(x: 0, y: compact ? 0 : 45, width: size.width, height: 42)
        let top = strip.frame.maxY + 8
        let commandHeight: CGFloat = 45
        commandLine.frame = CGRect(x: 0, y: max(top,size.height - commandHeight), width: size.width, height: 40)
        let space = max(0, size.height - top - 48 - commandHeight)
        let keyboardOnly = space < 110
        let upper = keyboardOnly ? max(32,space + 38) : space * (w.docked && showingPad ? 0.44 : 0.60)
        code.frame = CGRect(x: 0, y: top, width: size.width, height: upper)
        status.isHidden = keyboardOnly; toggle.isHidden = keyboardOnly || !w.docked
        status.frame = CGRect(x: 4, y: code.frame.maxY, width: max(0,size.width - (w.docked ? 94 : 8)), height: 42)
        toggle.frame = CGRect(x: size.width - 88, y: code.frame.maxY, width: 88, height: 42)
        output.frame = CGRect(x: 0, y: status.frame.maxY, width: size.width, height: max(0,space - upper))
        pad.frame = output.frame
        hint.frame = pad.bounds.insetBy(dx: 12, dy: 0)
        pad.isHidden = keyboardOnly || !w.docked || !showingPad
        output.isHidden = keyboardOnly || !pad.isHidden
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated); isVisible = true; active()
    }
    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated); isVisible = false; inactive()
    }
    @objc private func active() {
        w.refresh()
        showConnection()
    }
    @objc private func inactive() {
        w.flush()
        UIApplication.shared.isIdleTimerDisabled = false
    }
    private var workerItems: [UIMenuElement] {
        #if OSTADIX_UI_TEST
        return []
        #else
        return [UIAction(title: "Mesh worker", image: UIImage(systemName: "network")) { [weak self] _ in
            guard let self, self.presentedViewController == nil else { return }
            self.view.endEditing(true)
            self.present(WorkerPanel(), animated: true)
        }]
        #endif
    }
    @objc private func showConnection() {
        #if OSTADIX_UI_TEST
        let online = false, enabled = false
        #else
        let online = MeshWorker.shared.online, enabled = MeshWorker.shared.enabled
        #endif
        let suffix = w.docked ? " · MONITOR" : ""
        if online {
            link.text = "● MESH" + suffix
        } else if enabled {
            link.text = "◌ WAITING" + suffix
        } else {
            link.text = w.docked ? "● MONITOR" : "● ON DEVICE"
        }
        link.textColor = enabled && !online ? Ink.soft : Ink.mint
        link.accessibilityLabel = (online ? "Mesh worker online" : (enabled ? "Mesh worker waiting" : "On device"))
            + (w.docked ? ", monitor connected" : "")
        let awake = isVisible && (w.docked || online) && UIApplication.shared.applicationState == .active
        if UIApplication.shared.isIdleTimerDisabled != awake {
            UIApplication.shared.isIdleTimerDisabled = awake
        }
    }
    private func show() {
        if previousDock != w.docked {
            previousDock = w.docked
            showingPad = true
        }
        showConnection()
        run.isEnabled = !w.busy && !w.name.isEmpty
        run.alpha = run.isEnabled ? 1 : 0.5
        arm.isHidden = !w.isCore && !w.isO; arm.isEnabled = !w.busy
        arm.setTitle(w.isCore ? "ARM64" : "WASM", for: .normal)
        status.text = w.detail
        status.textColor = w.issue != nil || w.failed ? Ink.rose : Ink.soft
        code.isEditable = !w.name.isEmpty
        if shownName != w.name || shownFiles != w.files {
            shownName = w.name; shownFiles = w.files
            files.setTitle("  " + (w.name.isEmpty ? "Files" : w.name) + "  ▾  ", for: .normal)
            let choices = w.files.map { file in
                UIAction(title: file, state: file == w.name ? .on : .off) { [weak self] _ in self?.w.open(file) }
            }
            files.menu = UIMenu(title: "On My iPhone", children: choices)
        }
        applying = true
        if code.text != w.source { code.text = w.source }
        if code.selectedRange != w.selection {
            code.selectedRange = w.selection
            code.scrollRangeToVisible(w.selection)
        }
        applying = false
        toggle.setTitle(showingPad ? "Output" : "Trackpad", for: .normal)
        output.textColor = w.failed || w.issue != nil ? Ink.rose : (w.result.isEmpty ? Ink.soft : Ink.paper)
        let value = w.issue ?? (w.result.isEmpty && w.status == "Ready" ?
            "Tap Run to execute locally.\n\nChoose a file above, or use ••• to create one. Connect a display to open the desktop." : w.result)
        if output.text != value { output.text = value; output.contentOffset = .zero }
        view.setNeedsLayout()
    }
    func textViewDidChange(_ textView: UITextView) {
        if !applying { w.update(textView.text, selection: textView.selectedRange) }
    }
    func textViewDidChangeSelection(_ textView: UITextView) {
        if !applying && textView.text == w.source { w.select(textView.selectedRange) }
    }
    func textView(_ textView: UITextView, shouldChangeTextIn range: NSRange, replacementText text: String) -> Bool {
        let s = (textView.text as NSString).replacingCharacters(in: range, with: text)
        if s.utf8.count > Workspace.maxBytes || s.utf8.contains(0) {
            status.text = "16 KiB maximum · no NULs"; status.textColor = Ink.rose
            return false
        }
        return true
    }
    @objc private func pan(_ g: UIPanGestureRecognizer) {
        let d = g.translation(in: pad); g.setTranslation(.zero, in: pad)
        if g.numberOfTouches > 1 { w.pad?(.scroll(Double(d.y))) }
        else { w.pad?(.move(Double(d.x), Double(d.y))) }
    }
    @objc private func tap() { w.pad?(.click) }
    @objc private func swap() { showingPad.toggle(); show() }
    @objc private func consoleHelp() { w.command("help") }
    @objc private func preview() { w.preview(commandLine.text ?? "") }
    @objc private func endPreview() { w.preview(nil) }
    @objc private func prompt() { commandLine.becomeFirstResponder() }
    @objc private func submit() {
        guard !w.busy else { return }
        let command = commandLine.text ?? ""
        commandLine.text = ""; w.preview(nil)
        w.command(command)
    }
    @objc private func done() { view.endEditing(true) }
    @objc private func indent() { code.insertText("    ") }
    @objc private func execute() { w.run() }
    @objc private func assembly() {
        if w.isCore { w.run(assembly: true) }
        else if w.isO { w.run(wasm: true) }
    }
    @objc private func save() { w.flush() }
    @objc private func nextFile() { w.next() }
    @objc private func clearOutput() { w.clear() }
    @objc private func edit() { code.becomeFirstResponder() }
    @objc private func layout() { w.toggleLayout() }
    override var canBecomeFirstResponder: Bool { true }
    override var keyCommands: [UIKeyCommand]? {
        let keys: [(String, String, Selector)] = [
            ("r","Run",#selector(execute)), ("b",w.isCore ? "ARM64 listing" : "Run in Wasm",#selector(assembly)),
            ("s","Save",#selector(save)), ("n","New file",#selector(newFile)),
            ("]","Next file",#selector(nextFile)), ("k","Clear output",#selector(clearOutput)),
            ("e","Focus editor",#selector(edit)), ("l","Console",#selector(prompt)),
            ("j","Monitor layout",#selector(layout))
        ]
        return keys.map { k, name, sel in
            let cmd = UIKeyCommand(input: k, modifierFlags: .command, action: sel)
            cmd.title = name; cmd.wantsPriorityOverSystemBehavior = true
            return cmd
        }
    }

    @objc private func newFile() {
        guard presentedViewController == nil else { return }
        let alert = UIAlertController(title: "New local file", message: "Use .O for OSTADIX, .oc for O-core, or .js for JavaScript.", preferredStyle: .alert)
        alert.addTextField { field in
            field.placeholder = "Example.O"; field.autocapitalizationType = .none
            field.autocorrectionType = .no
        }
        alert.addAction(UIAlertAction(title: "Cancel", style: .cancel))
        alert.addAction(UIAlertAction(title: "Create", style: .default) { [weak self, weak alert] _ in
            guard let self else { return }
            let name = alert?.textFields?.first?.text ?? ""
            self.w.create(name)
            if self.w.issue == nil { self.edit() } else { self.showingPad = false; self.show() }
        })
        present(alert, animated: true)
    }
    private func exportResult() {
        guard presentedViewController == nil else { return }
        let alert = UIAlertController(title: "Export output", message: "Save a new file in On My iPhone → OstadixDesktop.", preferredStyle: .alert)
        let suffix = w.status.hasPrefix("ARM64 listing") ? "s" : "txt"
        let suggestion = (w.name as NSString).deletingPathExtension + "." + suffix
        alert.addTextField { field in
            field.text = suggestion
            field.autocapitalizationType = .none
            field.autocorrectionType = .no
        }
        alert.addAction(UIAlertAction(title: "Cancel", style: .cancel))
        alert.addAction(UIAlertAction(title: "Save", style: .default) { [weak self, weak alert] _ in
            self?.w.exportOutput(alert?.textFields?.first?.text ?? "")
        })
        present(alert, animated: true)
    }
    private func share() {
        w.flush()
        guard w.issue == nil && !w.name.isEmpty else { return }
        let sheet = UIActivityViewController(activityItems: [w.fileURL], applicationActivities: nil)
        sheet.popoverPresentationController?.sourceView = more
        present(sheet, animated: true)
    }
    private func guide() {
        let text = """
        The phone owns your files and runs your code. With a display attached, use the pad to move, tap to click and two fingers to scroll. Edit on your phone or use a keyboard.

        ⌘L Console   ⌘E Edit   ⌘R Run   ⌘B WASM / ARM64
        ⌘N New   ⌘] Next   ⌘K Clear
        ⌘S Save   ⌘J Layout   •   Autosave is on

        .O   Tap WASM for local O and JavaScript with data splices. Try Routes.O and Geometry.O. Both use Wasm by default.
        .oc   Run scalar main() in a bounded interpreter or emit an ARM64 listing.
        .js   The last expression is the result.

        Use Files → On My iPhone → OstadixDesktop for UTF-8 files up to 16 KiB. Refresh after copying. Shell and Python are unavailable.

        Use ••• → Mesh worker to manage paired Wasm requests and view their results separately.
        """
        let alert = UIAlertController(title: "Local workspace", message: text, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "Done", style: .default))
        present(alert, animated: true)
    }
}

#if !OSTADIX_UI_TEST
/// A remote job never replaces the current document, cursor or local output.
@MainActor
private final class WorkerPanel: UIViewController {
    private let worker = MeshWorker.shared
    private let availability = UISwitch()
    private let state = Ink.label("", 14, Ink.mint)
    private let result = Ink.code()
    private let copyButton = UIButton(type: .system)
    private var displayed = ""

    override func viewDidLoad() {
        super.viewDidLoad()
        overrideUserInterfaceStyle = .dark
        view.backgroundColor = Ink.base
        view.tintColor = Ink.mint
        let done = UIButton(type: .system)
        done.setTitle("Done", for: .normal)
        done.addTarget(self, action: #selector(close), for: .touchUpInside)
        let title = Ink.label("Mesh worker", 22, Ink.paper, bold: true)
        title.accessibilityTraits.insert(.header)
        let heading = UIStackView(arrangedSubviews: [title, UIView(), done])
        availability.onTintColor = Ink.mint
        availability.accessibilityLabel = "Accept paired Wasm jobs"
        availability.addTarget(self, action: #selector(change), for: .valueChanged)
        let description = Ink.label("Accept paired Wasm jobs", 16, Ink.paper, bold: true)
        let controls = UIStackView(arrangedSubviews: [description, UIView(), availability])
        state.numberOfLines = 0
        let help = UILabel()
        help.text = "Keep OSTADIX in the foreground. The display stays awake while online. If you use Tailscale, keep it connected."
        help.font = .systemFont(ofSize: 14)
        help.textColor = Ink.soft
        help.numberOfLines = 0
        copyButton.setTitle("Copy", for: .normal)
        copyButton.addTarget(self, action: #selector(copyResult), for: .touchUpInside)
        let latest = Ink.label("LAST REMOTE RESULT", 13, Ink.soft)
        let actions = UIStackView(arrangedSubviews: [latest, UIView(), copyButton])
        for row in [heading, controls, actions] { row.alignment = .center; row.spacing = 8 }
        result.accessibilityLabel = "Last remote result"
        let stack = UIStackView(arrangedSubviews: [heading, controls, state, help, actions, result])
        stack.axis = .vertical
        stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        let safe = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: safe.topAnchor, constant: 14),
            stack.bottomAnchor.constraint(equalTo: safe.bottomAnchor, constant: -14),
            stack.leadingAnchor.constraint(equalTo: safe.leadingAnchor, constant: 18),
            stack.trailingAnchor.constraint(equalTo: safe.trailingAnchor, constant: -18)
        ])
        NotificationCenter.default.addObserver(self, selector: #selector(refresh),
                                              name: Notification.Name("OstadixWorkerChanged"), object: nil)
        refresh()
    }
    @objc private func close() { dismiss(animated: true) }
    @objc private func change() {
        worker.setEnabled(availability.isOn)
        refresh()
    }
    @objc private func copyResult() {
        guard !displayed.isEmpty else { return }
        UIPasteboard.general.setItems([["public.utf8-plain-text": displayed]], options: [.localOnly: true])
        copyButton.setTitle("Copied", for: .normal)
    }
    @objc private func refresh() {
        availability.isOn = worker.enabled
        state.text = worker.status
        state.textColor = worker.online ? Ink.mint : Ink.soft
        let latest = worker.lastResult
        guard displayed != latest || (result.text ?? "").isEmpty else { return }
        displayed = latest
        result.text = latest.isEmpty ? "No remote result yet." : latest
        result.textColor = latest.isEmpty ? Ink.soft : Ink.paper
        result.contentOffset = .zero
        copyButton.isEnabled = !latest.isEmpty
        copyButton.setTitle("Copy", for: .normal)
    }
}
#endif
