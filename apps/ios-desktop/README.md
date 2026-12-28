# OSTADIX Desktop for iPhone

Use the iPhone as the computer. With the app in front, a connected display gets a workspace with a file list, source editor, output pane and pointer. The iPhone keeps the editable document, keyboard focus and trackpad. Disconnecting the display leaves the same document and selection on the phone. This is one iOS app. Its windows cannot host other iOS or macOS apps.

## Install a personal build

Use an Apple silicon Mac with full Xcode, the iPhone SDK, Python 3 and [rustup](https://rustup.rs). The phone target is arm64, iOS 17 or newer. Keep the supplied `apps` and `crates` directories together.

1. Open Xcode once and complete its setup. Add your Apple Account under Xcode → Settings → Apple Accounts if needed.
2. Attach the unlocked iPhone 16 Pro to the Mac using a data cable. Trust the Mac when prompted. If required, enable Developer Mode in Settings → Privacy & Security on the phone and confirm after the restart.
3. In Terminal, from the extracted folder, run `bash Install.command`. In the full OSTADIX checkout use `bash apps/ios-desktop/Install.command`. This prepares Rust 1.97.1 and its iPhone target. Initial dependency fetching and Apple signing can require internet access.
4. With one signing team and one paired, available iPhone 16 Pro, the script attempts a signed build, installation and launch. If it opens the project, select the OstadixDesktop target and choose your Team under Signing & Capabilities. A Personal Team works for your own device. If Apple reports an unavailable bundle ID, choose a unique one in Xcode. Run the installer again after these changes.
5. If iOS asks you to trust the developer, go to Settings → General → VPN & Device Management on the iPhone. Select your own developer account and follow the trust prompts while online. For another launch and a fresh test without rebuilding or reinstalling, run `bash Install.command --verify` with the app closed. If the app is already running, save your edits and use `bash Install.command --relaunch` to restart it with a new check identifier.
6. On a debug launch the installer requests six built-in engine checks and reads their temporary report back over the development connection. Each run uses a fresh identifier. The test uses only bundled programs. If the report cannot be read, run the checks from the app menu. Normal launches do not create this report.

To check compilation without signing, run `bash Install.command --check`. This builds for the iPhone SDK and checks the executable, runtime entry point and external display delegate. Xcode can flag a missing iOS component even with the device SDK installed. The script can use that SDK directly. If Xcode still needs the platform for automatic signing, install iOS from Xcode → Settings → Components. For an Apple silicon simulator, also run `rustup target add --toolchain 1.97.1 aarch64-apple-ios-sim` and select a simulator in Xcode. A developer build depends on its provisioning profile. Rebuild with the same bundle ID and account when renewal is due. Back up your files before deleting the app.

## Prove it runs locally

1. Disconnect the Mac. Turn off cellular data and Wi-Fi, then launch the app. Open **••• → Run offline checks**. Expect **6 of 6 local checks passed**. This covers O documents, JavaScript splicing, O-core, assembly emission, standalone JavaScript and rejection of a nested shell.
2. Attach a USB-C display or a video-capable USB-C hub. Keep OSTADIX in the foreground. Look for **MONITOR** on the phone and a separate editor on the display. A display showing the identical phone screen is still mirroring.
3. Pair a keyboard or use the phone. Move one finger on the trackpad, tap to click and scroll with two fingers. Physical mouse events are used when iOS delivers them to the app. Use **Output** to see the result on the phone.
4. Open `Sum.oc` and press ⌘R for **55**, then ⌘B for the ARM64 listing. Change the loop bound from 10 to 100 and run again for **5050**. Unplug and reconnect the monitor. Verify the edit and cursor position survived. Restore the sample by changing the bound back to 10.

## Console and files

Press ⌘L for the local console, ⌘E to edit, ⌘N to create a file, ⌘] to switch files, ⌘S to save and ⌘K to clear output. The console acts on the current document. For example, type each line separately.

```text
ls
open Numbers.O
run
o text^(Hello from the phone)_text
js [1,2,3].reduce((s,x) => s+x,0)
open Sum.oc
asm
```

Press ⌘J to switch between stacked and side-by-side panes on the monitor. To save an ARM64 listing, run `asm` followed by `export Loop.s`. You can also use **••• → Export output**. The exports appear in Files alongside your source. The workspace lists only source files and never overwrites an existing export.

Use `help` for commands. Files are UTF-8, at most 16 KiB each, without NULs. Copy them through Files → On My iPhone → OstadixDesktop, then **••• → Refresh files**. Edits autosave. If the disk copy changed during editing, look for a separate `Recovered-…` file.

## Execution boundaries

- **.O** uses the repository's `ostadix-api` parser and evaluator with a mobile subset. Use up to 24 distinct bindings, variable splices, text, HTML, Markdown and LaTeX as source text. Enclose a document in `O^(…)_O` if desired. Raw `js` or `javascript` blocks can supply values to O. They cannot themselves contain O splices. The expansion treats output as data.
- **.oc** runs a zero-argument `main()` through OCOREC and a local interpreter for its middle-level intermediate representation (MIR). It supports scalar integers, booleans, loops and local calls, up to 250,000 steps and 32 call levels. The ARM64 action emits assembly as text. The app never launches generated machine code.
- **.js** uses a fresh QuickJS interpreter. End with a string or JSON-compatible value. The JavaScript budget is 8 MiB of heap and a cooperative 100 ms per script. O documents allow up to eight scripts with a shared 500 ms budget. There is no async event loop, browser API, module loader or host command bridge.

The Swift interface links the Rust engine into the app. There is no MCP connection at runtime, shell, Python runtime or remote worker fallback. These limits are intended for small personal programs. Run trusted source only. Resource limits and interpreter checks do not provide process isolation.

## Development checks

From `apps/ios-desktop`, run `Scripts/test_host.sh` with Swift, Rust and Python available. This checks the generated Xcode project, parses the UI, runs Rust tests and links C bridge and Swift session tests against the actual Rust archive. On a Mac with `sandbox-exec`, use `Scripts/test_host.sh --offline-runtime` to additionally deny network operations and process forks to the bridge and session tests. Host checks cannot verify display routing, device signing, keyboard delivery or mouse behavior on iOS.

The project is checked in. Edit `Scripts/generate_project.py` to change shared build settings. Its `--force` flag overwrites local project settings including a locally selected team. The Rust build phase runs from source in Xcode's DerivedData directory. The app uses the OSTADIX license and notices included with the source.

For a reproducible UIKit check on an Apple silicon Mac, install the test target with `rustup target add --toolchain 1.97.1 aarch64-apple-ios-macabi` and run `Scripts/test_ui.sh`. The test links the same engine to the phone and monitor controllers with a temporary workspace. It checks their first layout pass, clicks a file through the pointer, emits assembly and renders both monitor layouts. See `Engine/target/UIKitTest` for the four PNGs. These are offscreen Mac Catalyst renders. Physical iPhone input and external scene delivery require the hardware checks above.
