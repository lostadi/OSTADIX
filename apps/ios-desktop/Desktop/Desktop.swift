import UIKit

@MainActor
enum Ink {
    static let base = UIColor(rgb: 0x0b1017)
    static let rail = UIColor(rgb: 0x121a26)
    static let panel = UIColor(rgb: 0x182334)
    static let border = UIColor(rgb: 0x283649)
    static let paper = UIColor(rgb: 0xe8eff9)
    static let soft = UIColor(rgb: 0x9aafc9)
    static let mint = UIColor(rgb: 0x68edc4)
    static let rose = UIColor(rgb: 0xff928e)
    static let violet = UIColor(rgb: 0xb0adff)

    static func label(_ s: String, _ size: CGFloat, _ color: UIColor, bold: Bool = false) -> UILabel {
        let l = UILabel()
        l.text = s; l.textColor = color
        l.font = bold ? .systemFont(ofSize: size, weight: .bold) : .monospacedSystemFont(ofSize: size, weight: .medium)
        l.adjustsFontSizeToFitWidth = true; l.minimumScaleFactor = 0.8
        return l
    }
    static func code(_ editable: Bool = false) -> UITextView {
        let t = UITextView()
        t.backgroundColor = rail; t.textColor = paper; t.tintColor = mint
        t.isEditable = editable; t.isSelectable = true
        t.autocorrectionType = .no; t.spellCheckingType = .no; t.autocapitalizationType = .none
        t.smartDashesType = .no; t.smartQuotesType = .no; t.smartInsertDeleteType = .no
        t.inlinePredictionType = .no
        t.keyboardAppearance = .dark
        t.font = .monospacedSystemFont(ofSize: 16, weight: .regular)
        t.textContainerInset = UIEdgeInsets(top: 15, left: 12, bottom: 15, right: 12)
        t.layer.cornerRadius = 12
        return t
    }
}

extension UIColor {
    convenience init(rgb: Int) {
        self.init(red: CGFloat(rgb >> 16) / 255, green: CGFloat((rgb >> 8) & 255) / 255,
                  blue: CGFloat(rgb & 255) / 255, alpha: 1)
    }
}

// The display never becomes the input window. Its projected pointer acts on
// the same document and UTF-16 selection as the phone's UITextView.
@MainActor
final class DesktopController: UIViewController {
    private let w = Workspace.shared
    private let logo = Ink.label("◎  OSTADIX", 23, Ink.paper, bold: true)
    private let local = Ink.label("●  ON DEVICE", 13, Ink.mint)
    private let section = Ink.label("WORKSPACE", 13, Ink.soft)
    private let filename = Ink.label("", 20, Ink.paper, bold: true)
    private let language = Ink.label("", 14, Ink.violet)
    private let run = Ink.label("▶   Run    ⌘R", 16, Ink.base, bold: true)
    private let asmButton = Ink.label("ARM64   ⌘B", 15, Ink.violet, bold: true)
    private let output = Ink.label("OUTPUT", 13, Ink.soft)
    private let status = Ink.label("", 14, Ink.mint)
    private let help = Ink.label("", 14, Ink.soft)
    private let code = Ink.code(), console = Ink.code()
    private let sidebar = UIScrollView()
    private let pointer = UIImageView(image: UIImage(systemName: "cursorarrow"))
    private let caret = UIView()
    private var rows: [UILabel] = []
    private var fileNames: [String] = []
    private var selectedFile = ""
    private var selection = NSRange(location: NSNotFound, length: 0)
    private var lastSize: CGSize = .zero
    private var columns = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = Ink.base
        for item in [logo, local, section, filename, language, run, asmButton, output, status, help, code, console, sidebar, pointer] as [UIView] {
            view.addSubview(item)
        }
        sidebar.backgroundColor = Ink.rail; sidebar.layer.cornerRadius = 12
        for button in [run, asmButton] {
            button.textAlignment = .center; button.layer.cornerRadius = 10; button.clipsToBounds = true
        }
        run.backgroundColor = Ink.mint; asmButton.backgroundColor = Ink.panel
        language.textAlignment = .right
        status.textAlignment = .right
        caret.backgroundColor = Ink.mint; code.addSubview(caret)
        pointer.tintColor = .white; pointer.contentMode = .scaleAspectFit
        pointer.layer.shadowOpacity = 0.8; pointer.layer.shadowRadius = 3
        w.monitorChange = { [weak self] in self?.show() }
        w.pad = { [weak self] action in self?.handle(action) }
        show()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        // A new external window can have bounds before its layout guide
        // supplies a nonempty frame. Insets also track later overscan changes.
        let bounds = view.bounds.inset(by: view.safeAreaInsets)
        guard bounds.width > 450, bounds.height > 280 else { return }
        let scale = min(1.65, max(0.56, min(bounds.width / 1100, bounds.height / 640)))
        let width = bounds.width / scale, height = bounds.height / scale
        func place(_ item: UIView, _ x: CGFloat, _ y: CGFloat, _ a: CGFloat, _ b: CGFloat) {
            item.frame = CGRect(x: bounds.minX + x * scale, y: bounds.minY + y * scale,
                                width: max(0,a * scale), height: max(0,b * scale))
        }
        let left: CGFloat = 242
        let split = (height - 170) * 0.57 + 102
        place(logo, 25, 15, 205, 44)
        place(local, 26, height - 45, 200, 30)
        place(section, 28, 70, 170, 23)
        place(sidebar, 20, 102, 202, height - 159)
        place(filename, left, 15, width - left - 317, 44)
        place(language, left, 70, width - left - 24, 23)
        place(run, width - 155, 15, 131, 44)
        place(asmButton, width - 295, 15, 128, 44)
        if columns {
            let mid = left + (width - left - 24) * 0.53
            place(language, left, 70, mid - left - 14, 23)
            place(code, left, 102, mid - left - 14, height - 159)
            place(output, mid, 70, 78, 23)
            place(status, mid + 82, 70, width - mid - 106, 23)
            place(console, mid, 102, width - mid - 24, height - 159)
        } else {
            place(code, left, 102, width - left - 24, split - 102)
            place(output, left, split + 5, 100, 32)
            place(status, left + 110, split + 5, width - left - 134, 32)
            place(console, left, split + 40, width - left - 24, height - split - 97)
        }
        place(help, left, height - 45, width - left - 24, 30)
        for (i,row) in rows.enumerated() {
            row.frame = CGRect(x: 6 * scale, y: CGFloat(8 + i * 44) * scale, width: 190 * scale, height: 42 * scale)
            row.font = .monospacedSystemFont(ofSize: 15 * scale, weight: .medium)
        }
        sidebar.contentSize = CGSize(width: sidebar.bounds.width, height: CGFloat(16 + 44 * rows.count) * scale)
        if lastSize != bounds.size {
            lastSize = bounds.size
            pointer.frame = CGRect(x: bounds.midX, y: bounds.midY, width: 24 * scale, height: 30 * scale)
            for t in [code,console] { t.font = .monospacedSystemFont(ofSize: 18 * scale, weight: .regular) }
            for (label,size) in [(logo,23),(local,13),(section,13),(filename,20),(language,14),
                                 (run,16),(asmButton,15),(output,13),(status,14),(help,13)] {
                label.font = label.font.withSize(CGFloat(size) * scale)
            }
        }
        drawCaret()
    }

    private func show() {
        if columns != w.sideBySide {
            columns = w.sideBySide
            view.setNeedsLayout()
        }
        if fileNames != w.files {
            rows.forEach { $0.removeFromSuperview() }
            fileNames = w.files
            rows = fileNames.map { name in
                let l = Ink.label("  " + name, 15, Ink.paper)
                l.layer.cornerRadius = 8; l.clipsToBounds = true
                sidebar.addSubview(l)
                return l
            }
            view.setNeedsLayout()
        }
        let switched = selectedFile != w.name
        selectedFile = w.name
        for (i,row) in rows.enumerated() {
            let active = fileNames[i] == w.name
            row.textColor = active ? Ink.mint : Ink.soft
            row.backgroundColor = active ? Ink.border : .clear
            if active && switched { sidebar.scrollRectToVisible(row.frame, animated: false) }
        }
        help.textColor = w.prompt == nil ? Ink.soft : Ink.mint
        help.lineBreakMode = .byTruncatingHead
        help.text = w.prompt.map { "› " + $0 + "▏" } ?? "⌘L  Console    ⌘E  Edit    ⌘N  New    ⌘]  Next    ⌘S  Save    ⌘K  Clear    ⌘J  Layout"
        filename.text = w.name; language.text = w.language
        status.text = w.detail
        status.textColor = w.failed || w.issue != nil ? Ink.rose : Ink.mint
        asmButton.isHidden = !w.isCore && !w.isO
        asmButton.text = w.isCore ? "ARM64   ⌘B" : "WASM   ⌘B"
        run.alpha = w.busy ? 0.5 : 1
        let changed = code.text != w.source
        if changed { code.text = w.source }
        if switched || changed || selection != w.selection {
            selection = w.selection
            code.selectedRange = selection
            code.layoutIfNeeded()
            code.scrollRangeToVisible(selection)
            drawCaret()
        }
        let out = w.result.isEmpty && w.status == "Ready" ? "Run this file with ⌘R or tap Run on your iPhone." : w.result
        console.textColor = w.failed ? Ink.rose : (w.result.isEmpty ? Ink.soft : Ink.paper)
        if console.text != out { console.text = out; console.contentOffset = .zero }
    }
    private func drawCaret() {
        guard selection.location != NSNotFound,
              let end = code.position(from: code.beginningOfDocument, offset: NSMaxRange(selection)) else { return }
        var r = code.caretRect(for: end); r.size.width = 2
        caret.frame = r
    }
    private func handle(_ action: PadAction) {
        let p = pointer.frame.origin
        switch action {
        case let .move(x,y):
            let b = view.bounds, speed = max(1.2, b.width / 440)
            pointer.frame.origin = CGPoint(x: min(b.maxX - 2, max(0,p.x + CGFloat(x) * speed)),
                                           y: min(b.maxY - 2, max(0,p.y + CGFloat(y) * speed)))
        case .click:
            if run.frame.contains(p) { w.run() }
            else if w.isCore && asmButton.frame.contains(p) { w.run(assembly: true) }
            else if w.isO && asmButton.frame.contains(p) { w.run(wasm: true) }
            else if sidebar.frame.contains(p) {
                let q = sidebar.convert(p, from: view)
                if let idx = rows.firstIndex(where: { $0.frame.contains(q) }) { w.open(fileNames[idx]) }
            } else if code.frame.contains(p), let position = code.closestPosition(to: code.convert(p, from: view)) {
                let index = code.offset(from: code.beginningOfDocument, to: position)
                w.select(NSRange(location: index, length: 0), fromMonitor: true)
            }
        case let .scroll(distance):
            let target: UIScrollView = sidebar.frame.contains(p) ? sidebar : (console.frame.contains(p) ? console : code)
            let limit = max(0, target.contentSize.height - target.bounds.height)
            target.contentOffset.y = min(limit, max(0, target.contentOffset.y - CGFloat(distance) * 2))
        }
    }
}
