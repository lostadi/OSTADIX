//! Shared human and MCP command catalog. Discovery never starts a child process.
//!
//! Both front doors compile this file; CLI owners retain execution semantics.
//!
//! A command being located is deliberately weaker than runtime readiness or
//! installed-version support for a source-documented flag. The CLI remains the
//! authority for accepted arguments; this module does not narrow its flags.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

#[derive(Clone, Copy)]
enum Launch {
    Binary,
    FrontDoor,
    Script(&'static str),
    LanguageServer,
}

struct Capability {
    id: &'static str,
    family: &'static str,
    summary: &'static str,
    program: &'static str,
    launch: Launch,
    help: bool,
    docs: &'static [&'static str],
    guide: &'static str,
}

macro_rules! binary {
    ($id:literal, $family:literal, $summary:literal, $help:literal, $guide:literal, $($doc:literal),+ $(,)?) => {
        Capability { id: $id, family: $family, summary: $summary, program: $id,
            launch: Launch::Binary, help: $help, docs: &[$($doc),+], guide: $guide }
    };
}

macro_rules! script {
    ($id:literal, $family:literal, $summary:literal, $path:literal, $interpreter:literal, $guide:literal, $($doc:literal),+ $(,)?) => {
        Capability { id: $id, family: $family, summary: $summary, program: $path,
            launch: Launch::Script($interpreter), help: true, docs: &[$($doc),+], guide: $guide }
    };
}

// Keep the Cargo binary coverage test below when adding a workspace command.
static COMMANDS: &[Capability] = &[
    Capability {
        id: "o", family: "front-door", summary: "Native dispatcher for execution, planning, evidence, nodes, Worlds, capacity, devices and kernels; legacy script fallback when no native CLI is installed. First steps include o check, o plan, o eval and o run.",
        program: "o-cli", launch: Launch::FrontDoor, help: true,
        docs: &["AGENTS.md", "src/bin/o-cli/native_dispatch.rs"], guide: "all",
    },
    binary!("O", "runtime", "Evaluate or parse O source; inline expressions, JSON, REPL, graph workers, morphism contracts and crossing evidence.", true, "runtime", "src/main.rs", "README.md"),
    binary!("o-cli", "projects", "Full intent CLI: run, routes, optimize, plan, explain, inspect, computation, objects, operation, realizations, observe and replan.", true, "projects", "src/bin/o-cli.rs", "docs/OPERATION_PLANNING_V1.md"),
    binary!("olangc", "compiler", "Native AOT, WebAssembly (wasm/WASI), browser bundles, native-runtime source lowering, runtime bundles, generated projects, script execution, IR/DOT and schedules. Check original builds for an exact LLVM target with --native-runtime-output frontend-diagnostic. Reconstruct configured assembly with --native-runtime-output machine-unit.", true, "compiler", "src/bin/olangc.rs", "docs/EMBEDDED_RUNTIME_BUNDLES.md", "docs/LINUX_RUNTIME_ROOTFS.md"),
    binary!("ocorec", "core", "Compile O-core modules to AST, HIR, MIR, assembly or objects for x86_64, aarch64 and riscv64 freestanding targets, or to a standalone Linux executable with --emit exe. Inspect configured assembly using --emit assembly-syntax or reconstruct a selected machine unit with --emit machine-unit.", true, "core", "src/bin/ocorec.rs", "docs/OCORE.md"),
    binary!("o-link", "projects", "Literal linking, inert project lifting, route discovery and policies, parallel groups, mesh execution and trace/selection receipts.", true, "projects", "src/bin/olink.rs", "docs/PROJECT_MESH_V1.md"),
    binary!("o-unlink", "projects", "Recover source files from linked O documents or project bundles; dry-run lists files without extraction.", true, "projects", "src/bin/ounlink.rs", "README.md"),
    binary!("o-notebook", "runtime", "Persistent notebook evaluation server; positional backend directory, optional browser opener, long-running process.", false, "runtime", "src/bin/o-notebook.rs"),
    binary!("ogit", "evidence", "Semantic source comparison and executable semantic-receipt demonstration.", true, "live", "src/bin/ogit.rs", "docs/SEMANTIC_CUSTODY.md"),
    binary!("o-live-host", "live", "Package validation/install, activation/upgrade/rollback, service invocation/composition/restart and World status.", true, "live", "src/bin/o-live-host.rs", "docs/LIVE_SYSTEM.md"),
    binary!("o-node", "mesh", "Local hosted node lifecycle, pairing, TLS/identity, durable-state administration, catalog/doctor and authenticated serving.", true, "mesh", "src/bin/o-node.rs", "docs/PROJECT_MESH_V1.md"),
    binary!("octl", "mesh", "Remote node selection/profile/doctor/run and durable sessions, asynchronous operations, actors and warrant-bound recovery.", true, "mesh", "src/bin/octl.rs", "docs/PROJECT_MESH_V1.md"),
    binary!("o-registry", "mesh", "Signed node-profile registry initialization, local fingerprinting, publication, verification and import/export.", true, "mesh", "src/bin/o-registry.rs"),
    binary!("o-info", "evidence", "Signed public scalar information packs, immutable snapshot heads, verification and conservative import.", true, "live", "src/bin/o-info.rs"),
    binary!("ostadix-device", "device", "Android/Termux device state, diagnostics, deployment and device operations through the canonical controller.", true, "device", "src/bin/ostadix-device.rs", "README.md"),
    binary!("ocore-kernel-world-record", "core", "Convert explicit O-core kernel artifacts into the typed Kernel World record.", true, "core", "src/bin/ocore-kernel-world-record.rs", "docs/KERNEL_WORLD_CONTRACT.md"),
    script!("kernel", "core", "O-core build/boot/console, QEMU gates, disk/ISO/foreign guest media, hosted-live release and physical evidence workflows.", "scripts/o-kernel.sh", "bash", "core", "scripts/o-kernel.sh", "docs/OSTADIX_BOOT.md"),
    script!("omerge", "core", "Build Gentoo packages with Portage or stage signed Debian packages in a new root.", "tools/omerge/omerge.py", "python3", "core", "tools/omerge/README.md"),
    script!("capacity", "capacity", "Inspect/install exact absorbed-capacity closures, verify blobs, plan/apply activation, rollback and report unreachable objects.", "scripts/ostadix_capacity.py", "python3", "capacity", "docs/ABSORBED_CAPACITY.md", "evidence/absorbed_capacity_catalog.toml"),
    script!("foreign-kernel-lab", "core", "Inspect, acquire, run and verify the catalogued foreign-kernel laboratory profiles.", "scripts/foreign_kernel_lab.py", "python3", "core", "docs/FOREIGN_KERNEL_LAB.md", "evidence/foreign_kernel_lab.toml"),
    script!("runtime-report", "compiler", "Read saved original runtime or compiler acceptance progress. Inspect a saved frontend diagnostic with --frontend. Use --first for the first action or --next for all next actions by open stage. Trace Lua calls and frame argument origins with --trace, inspect chibicc assembly with --assembly or find unresolved x86 divide faults and repeat stores (REP STOSB) by function with --frames. Inspect selected integer leaves with --leaves and selector refusals with --selection. Add --details to group selection reasons.", "tools/ocore-runtime/acceptance/runtime_report.py", "python3", "reports", "tools/ocore-runtime/acceptance/README.md", "tools/ocore-runtime/lua/README.md", "tools/ocore-runtime/c-compiler/README.md"),
    script!("runtime-check", "compiler", "List source profiles with --list-profiles or check original runtime and compiler lowering from pinned sources such as Lua and chibicc. Use readmit-unit for one LLVM unit and its claimed native module.", "tools/ocore-runtime/acceptance/check_runtime.py", "python3", "compiler", "tools/ocore-runtime/acceptance/README.md", "tools/ocore-runtime/lua/README.md", "tools/ocore-runtime/c-compiler/README.md"),
    script!("cxa-providers", "compiler", "Inspect glibc __cxa_atexit provider requirements, unresolved ELF symbols and relocations from a trusted LLVM unit comparison.", "tools/ocore-runtime/c-compiler/inventory_cxa_providers.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("lua-provider-stage", "compiler", "Use a trusted Lua runtime-check report to rebuild and independently inventory 34 original units on three Linux targets. Inspect nonlocal call candidates and check the ldo.c returns_twice blocker before provider group publication.", "tools/ocore-runtime/lua/test_provider_stage.py", "python3", "compiler", "tools/ocore-runtime/lua/README.md"),
    script!("lua-handlers", "compiler", "Compare nested Lua error handlers, main thread fallback or RV64 GNU jump providers in the original library and with O-core objects. Executes trusted guest images with hosted libc on x86-64 Linux and under AArch64 and RV64 QEMU user.", "tools/ocore-runtime/lua/check_lua_handlers.py", "python3", "compiler", "tools/ocore-runtime/lua/check_lua_handlers.py"),
    script!("lua-frames", "compiler", "Rebuild Lua ldo.c jump frames from a trusted local runtime-check report. Compare the typed setjmp buffer layout, handler rewind, object bytes and call sites on all recorded Linux targets.", "tools/ocore-runtime/lua/jump_frames.py", "python3", "compiler", "tools/ocore-runtime/lua/README.md"),
    script!("glibc-jumps", "compiler", "Check glibc setjmp sources sigjmp.c and longjmp.c on three Linux targets. Add --with-sigprocmask, --with-errno, --with-unwind or --with-cleanup for the extended source builds. The cross profiles use early declarations on AArch64 and RV64GC. Use --with-cross-errno for four files, --with-cross-unwind for five or --with-cross-cleanup for six including the cleanup callback loop.", "tools/ocore-runtime/c-compiler/probe_glibc_jumps.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-jump-asm", "compiler", "Capture configured glibc jump assembly for setjmp.S and __longjmp.S on x86-64, AArch64 and RV64GC. Reassemble nine GNU objects and save jump-asm.json.", "tools/ocore-runtime/c-compiler/probe_glibc_jump_asm.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-jump-syntax", "compiler", "Inspect configured glibc jump assembly including setjmp.S and __longjmp.S from a trusted jump-asm.json. Use a pinned ocorec to report unsupported syntax without running target code.", "tools/ocore-runtime/c-compiler/check_glibc_jump_syntax.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-jump-csel", "compiler", "Observe the AArch64 CSEL value selection in glibc __longjmp with QEMU user for a Rust replay. Requires a trusted jump-asm.json on x86-64 Linux. No stack restoration or branch.", "tools/ocore-runtime/c-compiler/aarch64_csel_oracle.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-jump-sme", "compiler", "Compare GNU AArch64 SME encodings and observe the glibc ZA helper under QEMU user. Requires a trusted jump-asm.json on x86-64 Linux. No O-core code runs.", "tools/ocore-runtime/c-compiler/aarch64_sme_oracle.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-jump-aarch64-save-recipe", "compiler", "Select the configured glibc AArch64 setjmp save recipe from the trusted syntax.json. Preserve the interior label, guard GOT references and external branch for olangc.", "tools/ocore-runtime/c-compiler/aarch64_setjmp_recipe.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/aarch64_setjmp_recipe.py"),
    script!("glibc-jump-aarch64-restore-recipe", "compiler", "Select the configured glibc AArch64 __longjmp restore recipe from the trusted syntax.json. Retain the helper call, guard references and pending continuation for olangc.", "tools/ocore-runtime/c-compiler/aarch64_longjmp_recipe.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/aarch64_longjmp_recipe.py"),
    script!("glibc-jump-aarch64-sigjmp", "compiler", "Compare the original glibc AArch64 setjmp.S and sigjmp.c with QEMU user, a synthetic pointer guard and an inert signal recorder. Requires GNU ld and LLD on x86-64 Linux.", "tools/ocore-runtime/c-compiler/aarch64_sigjmp_compare.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/aarch64_sigjmp_compare.py"),
    script!("glibc-jump-rv64-pair", "compiler", "Reconstruct and replay the glibc RV64 save and restore pair with olangc and ocorec using pinned syntax.json and jump-asm.json. Add --gnu-objects to compare both original objects. No target code runs.", "tools/ocore-runtime/c-compiler/rv64_jump_pair.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-jump-rv64-save-recipe", "compiler", "Select the three configured glibc RV64 setjmp bodies for a gnu-elf-transfers machine-unit recipe. Requires trusted syntax.json and --syntax-sha256. To compare the GNU object, add --jump-asm jump-asm.json and --jump-asm-sha256. Transfers and providers stay unresolved.", "tools/ocore-runtime/c-compiler/rv64_setjmp_recipe.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/rv64_setjmp_recipe.py"),
    script!("glibc-jump-rv64-save", "compiler", "Observe glibc RV64 setjmp and its aliases under QEMU user with an inert __sigjmp_save. Requires trusted jump-asm.json, GNU ld and LLD on x86-64 Linux. No signal mask changes.", "tools/ocore-runtime/c-compiler/rv64_setjmp_oracle.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/rv64_setjmp_oracle.py"),
    script!("glibc-jump-rv64-save-check", "compiler", "Compare an O-core RV64 setjmp save with the original GNU object and QEMU observations using an inert tail recorder. Requires trusted selection.json and reference.json with both digests. No signal mask or runtime qualification.", "tools/ocore-runtime/c-compiler/rv64_save_compare.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/rv64_save_compare.py"),
    script!("glibc-jump-rv64-recipe", "compiler", "Select a configured glibc RV64 __longjmp machine-unit recipe from trusted assembly-syntax results in syntax.json. Pin syntax.json with --syntax-sha256. For optional GNU object comparison, add --jump-asm jump-asm.json and --jump-asm-sha256 from the same capture.", "tools/ocore-runtime/c-compiler/rv64_longjmp_recipe.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/rv64_longjmp_recipe.py"),
    script!("glibc-jump-rv64", "compiler", "Observe glibc RV64GC __longjmp with synthetic buffers under QEMU user for a Rust replay. Requires a trusted jump-asm.json on x86-64 Linux, GNU ld and LLD.", "tools/ocore-runtime/c-compiler/rv64_longjmp_oracle.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-jump-rv64-restore", "compiler", "Compare RV64 glibc longjmp.c and __longjmp.S with synthetic buffers under QEMU user. Executes guest code with inert unwind and signal recorders.", "tools/ocore-runtime/c-compiler/rv64_longjmp_compare.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/rv64_longjmp_compare.py"),
    script!("glibc-jump-rv64-roundtrip", "compiler", "Compare a live glibc RV64 setjmp and longjmp round trip under QEMU user. Executes a guest assembly caller with inert signal and unwind recorders.", "tools/ocore-runtime/c-compiler/rv64_jmp_roundtrip.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/rv64_jmp_roundtrip.py"),
    script!("glibc-jump-rv64-edge", "compiler", "Check the static RV64 glibc save edge into sigjmp.c using a GNU pair and cross-unwind jumps. Add --with-restore for the longjmp.c restore edge. Replays the original inputs without executing target code.", "tools/ocore-runtime/c-compiler/rv64_save_edge.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/rv64_save_edge.py"),
    script!("glibc-jump-rv64-sigjmp", "compiler", "Compare glibc RV64 sigjmp.c and setjmp.S under QEMU user with a recording __GI___sigprocmask. Uses trusted cross-unwind jumps.json, jump-asm.json and the save reference.json. Requires both GNU ld and LLD on x86-64 Linux.", "tools/ocore-runtime/c-compiler/rv64_sigjmp_compare.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/rv64_sigjmp_compare.py"),
    script!("glibc-jump-trace", "compiler", "Compare glibc longjmp calls with inert providers from a trusted jumps.json on x86-64 Linux and QEMU user images for AArch64 and RV64GC. Separate --with-errno, --with-unwind and --with-cleanup callback traces run on x86-64 only. On all three targets, use --with-cross-errno for errno, --with-cross-unwind for the frame handoff or --with-cross-cleanup for the callback loop.", "tools/ocore-runtime/c-compiler/check_glibc_jumps.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-sighold", "compiler", "Capture original glibc sighold.c and inspect Linux stack guard requirements on x86-64, AArch64 and RV64GC. This diagnostic leaves provider resolution open.", "tools/ocore-runtime/c-compiler/probe_glibc_sighold.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-sighold-trace", "compiler", "Compare glibc sighold stack guard behavior from a trusted sighold.json on native x86-64 Linux and QEMU user mode on AArch64 and RV64GC. Uses controlled test providers.", "tools/ocore-runtime/c-compiler/check_glibc_sighold.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-pthread-sigmask", "compiler", "Capture the original glibc pthread_sigmask.c actions on x86-64, AArch64 and RV64GC. Signal mask and stack guard providers remain unresolved.", "tools/ocore-runtime/c-compiler/probe_glibc_pthread_sigmask.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-pthread-sigmask-trace", "compiler", "Compare glibc pthread_sigmask signal mask traces from a trusted pthread-sigmask.json on native x86-64 Linux and QEMU user mode for AArch64 and RV64GC. Conflicting profiles keep the comparison BLOCKED.", "tools/ocore-runtime/c-compiler/check_glibc_pthread_sigmask.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-sigmask-kernels", "compiler", "Build two Linux kernels for glibc pthread_sigmask signal mask tests from the pinned original Linux 7.0 archive. Keep the build directories.", "tools/ocore-runtime/c-compiler/build_sigmask_kernels.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("glibc-sigmask-guests", "compiler", "Compare original glibc pthread_sigmask signal mask traces in AArch64 and RV64GC Linux guests under QEMU system emulation. Use trusted local inputs.", "tools/ocore-runtime/c-compiler/check_glibc_pthread_sigmask_system.py", "python3", "compiler", "tools/ocore-runtime/c-compiler/README.md"),
    script!("musl-abi", "compiler", "Inventory musl LLVM function ABI sites, including byval and sret, from a trusted static capture. Writes reports without running target code.", "tools/ocore-runtime/libc/check_function_abi.py", "python3", "musl", "tools/ocore-runtime/libc/README.md"),
    script!("musl-cookie", "compiler", "Build and run the musl fopencookie callback comparison on native x86-64 Linux with ocorec and the original archive. Writes results for this byval unit only.", "tools/ocore-runtime/libc/compare_cookie.py", "python3", "musl", "tools/ocore-runtime/libc/README.md"),
    script!("musl-errno", "compiler", "Build and run a two-thread comparison of the original musl errno accessor and its O-core object on native x86-64 Linux and QEMU user AArch64 and RV64GC. Writes a report and test programs.", "tools/ocore-runtime/libc/compare_errno.py", "python3", "musl", "tools/ocore-runtime/libc/README.md"),
    script!("musl-fnmatch", "compiler", "Compare musl fnmatch under two locales on native x86-64 Linux and QEMU user AArch64 and RV64GC. Add --with-providers to include its C dependencies. Builds and runs test programs and writes a report.", "tools/ocore-runtime/libc/compare_fnmatch.py", "python3", "musl", "tools/ocore-runtime/libc/README.md"),
    script!("musl-memcpy", "compiler", "Find the x86-64 musl memcpy assembly event without executing code. Choose --model for Rust tests or --reference for the original native Linux object.", "tools/ocore-runtime/libc/check_memcpy.py", "python3", "musl", "tools/ocore-runtime/libc/README.md"),
    script!("musl-assembly", "compiler", "Replay 151 musl assembly actions with Clang across five targets or audit existing results. --replay writes a new directory. --audit checks a pinned report. No target code runs.", "tools/ocore-runtime/libc/reimport/assembly.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-paired", "compiler", "Compare saved assembly stages and object bytes for 12 musl .S inputs through olangc. Requires five trusted ABI ledgers, Clang, --olangc-sha256 and a new output directory. No target code runs.", "tools/ocore-runtime/libc/reimport/paired.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-reimport", "compiler", "Replay trusted musl ABI ledgers with ocorec from the checkout. Writes a default, static TLS (linux-elf-static-nonpreemptive-v1), raw syscall (linux-user-raw-v1) or atomic (--atomic-profile coherent-ram-v1) inventory without running targets.", "tools/ocore-runtime/libc/reimport/reimport.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-reimport-check", "compiler", "Audit a musl replay against trusted inputs and write a new report. Use --summary text or --summary json for counts and next steps. Compare a full static TLS, raw syscall or atomic run with the matching default.", "tools/ocore-runtime/libc/reimport/check.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-wcscmp", "compiler", "Compare original and O-core musl wcscmp for signed and unsigned wchar_t on native x86-64 Linux and QEMU user AArch64 and RV64. Requires a full replay and --audit-sha256. Builds and runs six programs in a new output directory.", "tools/ocore-runtime/libc/reimport/wcscmp.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-wmem", "compiler", "Compare original and O-core musl wmemcpy and wmemmove with disjoint and overlapping ranges on x86-64 Linux and QEMU user AArch64 and RV64. Requires --audit-sha256 and --ocorec-sha256. Builds and runs six programs. Requires 4 KiB pages and a fresh output directory.", "tools/ocore-runtime/libc/reimport/wmem.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-catgets", "compiler", "Compare original and O-core musl catgets and bsearch with real message catalogs and original startup on x86-64 Linux and QEMU user AArch64 and RV64. Requires --audit-sha256 and --ocorec-sha256. Builds and runs twelve programs in a new directory.", "tools/ocore-runtime/libc/reimport/catgets.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-cttz", "compiler", "Check 32-bit and 64-bit LLVM cttz trailing-zero counts, realloc, qsort and ffs against Clang and original musl providers. Requires --audit-sha256 and --ocorec-sha256. Builds and runs hosted programs.", "tools/ocore-runtime/libc/reimport/cttz.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-literal", "compiler", "Compare original and O-core musl procfdname, insque and remque, which store constant vectors, on x86-64 Linux and QEMU user AArch64 and RV64. Requires --audit-sha256 and --ocorec-sha256. Builds and runs six freestanding programs in a new directory.", "tools/ocore-runtime/libc/reimport/literal.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-atomic-controls", "compiler", "Recheck a trusted musl atomic pilot and run separate LLVM compiler controls for coherent-ram-v1 on three targets. Writes objects and missing-profile refusals. No target code runs.", "tools/ocore-runtime/libc/reimport/atomic_controls.py", "python3", "musl", "tools/ocore-runtime/libc/reimport/README.md"),
    script!("musl-process", "compiler", "Build and compare original musl getuid and _Exit on x86-64, AArch64 and RV64GC Linux with native and QEMU user child processes.", "tools/ocore-runtime/linux-process-components/check.py", "python3", "compiler", "tools/ocore-runtime/linux-process-components/README.md"),
    script!("cpython-token", "compiler", "Build and compare CPython Parser/token.c on x86-64 Linux. This hosted source-unit check invokes upstream configure and make. Full runtime acceptance stays open.", "tools/ocore-runtime/cpython/check_token.py", "python3", "compiler", "tools/ocore-runtime/cpython/README.md"),
    script!("runtime-rootfs", "compiler", "Collect an explicitly supplied Linux executable/runtime rootfs closure for supported runtime packaging.", "scripts/collect_runtime_rootfs.py", "python3", "compiler", "docs/LINUX_RUNTIME_ROOTFS.md"),
    script!("release-evidence", "evidence", "Inspect and validate manifest-backed release artifacts and qualification evidence.", "scripts/release_evidence.py", "python3", "live", "scripts/release_evidence.py"),
    script!("setup", "agents", "Canonical installer/build and dependency diagnostics; platform-specific setup remains owned by setup.sh.", "setup.sh", "bash", "agents", "setup.sh", "AGENTS.md"),
    Capability {
        id: "ostadix-lsp", family: "agents", summary: "O source language server over its native protocol; Python packages are required and availability does not prove dependency readiness.",
        program: "tools/lsp/server.py", launch: Launch::LanguageServer, help: false,
        docs: &["tools/lsp/server.py"], guide: "agents",
    },
];

pub const GUIDE_TOPICS: &[&str] = &[
    "all",
    "start",
    "runtime",
    "returns",
    "compiler",
    "musl",
    "reports",
    "jobs",
    "projects",
    "operations",
    "mesh",
    "core",
    "live",
    "capacity",
    "device",
    "agents",
];

fn installation_metadata(executable: &Path) -> Option<Value> {
    let path = executable.parent()?.join("ostadix-install.json");
    let value: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (value["schema"] == 1 || value["schema"] == "ostadix.install/v1").then_some(value)
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = path.metadata() else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn physical_executable(path: PathBuf) -> Option<PathBuf> {
    // Keep executable symlinks intact: argv[0] selects multicall behavior and
    // a venv Python locates pyvenv.cfg relative to its invocation path.
    is_executable(&path)
        .then(|| std::path::absolute(path).ok())
        .flatten()
}

fn path_executable(name: &str) -> Option<PathBuf> {
    // All callers supply compile-time names from the catalog or interpreter
    // table, never caller-provided command/path strings.
    which::which(name).ok().and_then(physical_executable)
}

pub(crate) fn binary_path(root: &Path, name: &str) -> Option<PathBuf> {
    binary_path_with(
        root,
        name,
        std::env::current_exe().ok().as_deref(),
        path_executable,
    )
}

fn binary_path_with(
    root: &Path,
    name: &str,
    executable: Option<&Path>,
    on_path: impl Fn(&str) -> Option<PathBuf>,
) -> Option<PathBuf> {
    let filename = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let installed_name = if name == "O" {
        "ostadix-evaluator"
    } else {
        name
    };
    let adjacent = executable.and_then(Path::parent).and_then(|bin| {
        physical_executable(bin.join(format!("{installed_name}{}", std::env::consts::EXE_SUFFIX)))
    });
    let installed_root = executable
        .and_then(installation_metadata)
        .and_then(|metadata| metadata["repo_root"].as_str().map(PathBuf::from))
        .and_then(|path| path.canonicalize().ok());
    if installed_root.is_some() && installed_root == root.canonicalize().ok() && adjacent.is_some()
    {
        return adjacent;
    }
    physical_executable(root.join("target/release").join(&filename))
        .or_else(|| physical_executable(root.join("target/debug").join(&filename)))
        .or(adjacent)
        .or_else(|| on_path(installed_name))
        .or_else(|| (installed_name != name).then(|| on_path(name)).flatten())
}

fn resolve_front_door(
    root: &Path,
    native: Option<PathBuf>,
) -> Result<(PathBuf, Vec<String>), String> {
    if let Some(native) = native {
        return Ok((native, Vec::new()));
    }
    let script = script_path(root, "scripts/o-cli.sh")?;
    let interpreter = path_executable("sh")
        .ok_or_else(|| "sh is required for the legacy o dispatcher".to_string())?;
    Ok((interpreter, vec![script.to_string_lossy().into_owned()]))
}

fn script_path(root: &Path, relative: &str) -> Result<PathBuf, String> {
    let path = root.join(relative);
    if !path.is_file() {
        return Err(format!(
            "required repository script is missing: {}",
            path.display()
        ));
    }
    path.canonicalize().map_err(|error| {
        format!(
            "cannot resolve repository script {}: {error}",
            path.display()
        )
    })
}

fn resolve(root: &Path, command: &Capability) -> Result<(PathBuf, Vec<String>), String> {
    match command.launch {
        Launch::FrontDoor => resolve_front_door(root, binary_path(root, "o-cli")),
        Launch::Binary => binary_path(root, command.program)
            .map(|path| (path, Vec::new()))
            .ok_or_else(|| format!("{} is unavailable in repository release/debug binaries or PATH; use the canonical setup workflow", command.id)),
        Launch::Script(interpreter) => {
            let script = script_path(root, command.program)?;
            let executable = path_executable(interpreter)
                .ok_or_else(|| format!("{interpreter} is required to launch {}", command.id))?;
            let mut prefix = vec![script.to_string_lossy().into_owned()];
            if matches!(
                command.id,
                "musl-abi" | "musl-cookie" | "musl-errno" | "musl-fnmatch" | "musl-memcpy" | "musl-assembly" | "musl-paired" | "musl-reimport" | "musl-reimport-check" | "musl-wcscmp" | "musl-catgets" | "musl-cttz" | "musl-literal" | "musl-wmem" | "musl-atomic-controls"
            ) {
                // Match the documented isolated Python invocation, even for help.
                prefix.insert(0, "-IB".into());
            }
            if matches!(command.id, "glibc-jump-rv64-pair" | "glibc-jump-rv64-edge") {
                // Resolve compiler defaults exactly as direct o tool and o_cli calls do.
                // User options follow this prefix and override either path. Help needs neither.
                for tool in ["olangc", "ocorec"] {
                    if let Some(path) = binary_path(root, tool) {
                        prefix.extend([format!("--{tool}"), path.to_string_lossy().into_owned()]);
                    }
                }
            }
            Ok((executable, prefix))
        }
        Launch::LanguageServer => {
            let script = script_path(root, command.program)?;
            // The checked-in shell wrapper contains an absolute developer
            // directory. Launch the repository's script with its own venv when
            // available, retaining a portable python3 fallback.
            let executable = physical_executable(root.join("tools/lsp/venv/bin/python3"))
                .or_else(|| physical_executable(root.join("tools/lsp/venv/Scripts/python.exe")))
                .or_else(|| path_executable("python3"))
                .ok_or_else(|| "python3 is required to launch ostadix-lsp".to_string())?;
            Ok((executable, vec![script.to_string_lossy().into_owned()]))
        }
    }
}

const START_COMMANDS: &[&str] = &["check", "plan", "eval", "run"];

// These names describe the first-program workflow. They are never resolver
// aliases. In particular, an exact catalog ID always wins over a suggestion.
fn start_command(name: &str) -> Option<&'static str> {
    if COMMANDS.iter().any(|entry| entry.id == name) {
        return None;
    }
    let verb = name.strip_prefix("o ").unwrap_or(name);
    START_COMMANDS.iter().copied().find(|&s| s == verb)
}

fn help_recipe(verb: &str) -> Value {
    json!({
        "id": format!("{verb}-help"),
        "summary": format!("Show the options for o {verb}."),
        "guide_topic": "start",
        "human": format!("o {verb} --help"),
        "mcp": {"tool":"o_cli","arguments":{"command":"o","args":[verb,"--help"]}},
        "effect": "displays command help"
    })
}

/// Offer only a fixed help example, never arguments from a rejected request.
pub fn start_command_help(name: &str) -> Option<Value> {
    start_command(name).map(help_recipe)
}

/// The replay scripts load checkout modules before parsing arguments. Only
/// standalone help can use the resolved root in place of the caller's cwd.
pub fn help_in_checkout<T: AsRef<std::ffi::OsStr>>(name: &str, args: &[T]) -> bool {
    matches!(
        name,
        "musl-assembly"
            | "musl-paired"
            | "musl-reimport"
            | "musl-reimport-check"
            | "musl-wcscmp"
            | "musl-wmem"
            | "musl-catgets"
            | "musl-cttz"
            | "musl-literal"
            | "musl-atomic-controls"
    ) && matches!(args, [flag] if flag.as_ref() == "--help" || flag.as_ref() == "-h")
}

/// Resolve an exact catalog identifier. Arguments are added by the process
/// runner as individual argv entries, so the complete native CLI remains usable.
pub fn resolve_command(root: &Path, name: &str) -> Result<(PathBuf, Vec<String>), String> {
    if let Some(command) = COMMANDS.iter().find(|entry| entry.id == name) {
        return resolve(root, command);
    }
    if let Some(verb) = start_command(name) {
        return Err(format!(
            "{name:?} is an o subcommand. Use 'o {verb} --help' or 'o tool o {verb} --help'."
        ));
    }
    Err(format!("unknown Ostadix command {name:?}; use the capability catalog for exact command identifiers"))
}

// Match each search word independently so "runtime compiler" also finds
// entries where these terms appear in different fields or in reverse order.
fn matches_query(text: &str, query: &str) -> bool {
    let text = text.to_ascii_lowercase();
    query.split_whitespace().all(|term| text.contains(term))
}

/// Return compact source-backed capabilities plus current executable discovery.
/// This performs filesystem/PATH lookup only, including for optional tools.
pub fn catalog(root: &Path, query: Option<&str>) -> Value {
    let query = query.unwrap_or_default().trim().to_ascii_lowercase();
    let commands: Vec<Value> = COMMANDS
        .iter()
        .filter(|entry| {
            matches_query(
                &format!(
                    "{} {} {} {} {} {}",
                    entry.id,
                    entry.family,
                    entry.summary,
                    entry.program,
                    entry.guide,
                    entry.docs.join(" ")
                ),
                &query,
            )
        })
        .map(|entry| {
            let resolution = resolve(root, entry);
            let (path, prefix, reason) = match resolution {
                Ok((path, prefix)) => (Some(path.to_string_lossy().into_owned()), prefix, None),
                Err(reason) => (None, Vec::new(), Some(reason)),
            };
            json!({
                "id": entry.id,
                "family": entry.family,
                "summary": entry.summary,
                "program": entry.program,
                "available": path.is_some(),
                "resolved_path": path,
                "prefix_args": prefix,
                "unavailable_reason": reason,
                "help_args": if entry.help { Some(vec!["--help"]) } else { None },
                "docs": entry.docs,
                "guide_topic": entry.guide,
            })
        })
        .collect();
    json!({
        "schema": "ostadix.mcp-capabilities/v1",
        "root": root,
        "filtered": !query.is_empty(),
        "source_catalog": true,
        "runtime_readiness_verified": false,
        "installed_help_verified": false,
        "availability_meaning": "Executable or script/interpreter located only. Installed CLI flags may lag this source catalog; inspect explicit help before using unfamiliar flags. Discovery never executes help or checks dependencies.",
        "resolution_order": ["adjacent native binary when install metadata matches the selected root", "repository target/release", "repository target/debug", "adjacent native binary", "known program name on PATH", "legacy dispatcher script for o only"],
        "commands": commands,
        "guide_topics": GUIDE_TOPICS,
        "recipes": recipes(&query),
        "interfaces": {"human": "o capabilities [QUERY]; o guide TOPIC", "llm": "o_capabilities(query); o_guide(topic)", "expert_execution": "o tool COMMAND [ARGS...] and o_cli(command, args) preserve full native arguments"},
    })
}

const RETURNS_PROBE: &str = r#"# ostadix: returns-v1
O^(
  let total = python^(
    value = $[distance]^(3 + 4)^$[distance]
    $^{2 * $[copy]^{value}_$}_$
  )_python
  python^([$total, $distance, $copy])_python
)_O"#;

pub const START_SOURCE: &str = "python^(1 + 1)_python";

/// Task recipes describe literal invocations; discovery never runs them.
fn recipes(query: &str) -> Vec<Value> {
    let job_reads = [
        "ostadix-mcp-client --compact --job-status JOB_ID",
        "ostadix-mcp-client --compact --job-read JOB_ID",
        "ostadix-mcp-client --compact --job-read JOB_ID --stream stderr",
    ];
    let local_export = "ostadix-mcp-client --job-export JOB_ID DIRECTORY";
    let entries = [
        json!({
            "id":"start", "summary":"Check a first hello program without executing it.",
            "guide_topic":"start", "human":format!("o check --eval '{START_SOURCE}'"),
            "mcp":{"tool":"o_execute","arguments":{"source":START_SOURCE, "action":"check"}},
            "effect":"parse only"
        }),
        json!({
            "id":"language-tags","summary":"List registered language tags and aliases when a block parses as literal text.",
            "guide_topic":"start","human":"o tags",
            "mcp":{"tool":"o_cli","arguments":{"command":"O","args":["--tags","--json"]}},
            "effect":"syntax inventory only"
        }),
        json!({
            "id":"plan-inline", "summary":"Preview the static plan of an inline O expression.",
            "guide_topic":"start", "human":format!("o plan --eval '{START_SOURCE}'"),
            "mcp":{"tool":"o_execute","arguments":{"source":START_SOURCE,"action":"plan"}},
            "effect":"static inspection without execution"
        }),
        json!({
            "id":"runtime-check", "summary":"Inspect original runtime and compiler lowering options for Lua, chibicc and other source profiles.",
            "guide_topic":"compiler", "human":"o tool runtime-check --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-check","args":["--help"]}},
            "effect":"shows usage without building or executing a runtime"
        }),
        json!({
            "id":"readmit-unit", "summary":"Inspect how to compare one pinned LLVM unit with a claimed native module.",
            "guide_topic":"compiler", "human":"o runtime-check readmit-unit --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-check","args":["readmit-unit","--help"]}},
            "effect":"lists request, tool and output requirements without importing or executing code"
        }),
        json!({
            "id":"cxa-providers", "summary":"Find the original glibc providers still needed by __cxa_atexit.",
            "guide_topic":"compiler", "human":"o cxa-providers --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"cxa-providers","args":["--help"]}},
            "effect":"shows the inputs and how to prepare a pinned unit comparison without running it"
        }),
        json!({
            "id":"lua-provider-stage", "summary":"Show prerequisites for checking Lua's ldo.c returns_twice blocker with a trusted report.json and paired olangc and ocorec.",
            "guide_topic":"compiler", "human":"o lua-provider-stage --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"lua-provider-stage","args":["--help"]}},
            "effect":"lists the required inputs without rebuilding Lua or starting a compiler job"
        }),
        json!({
            "id":"lua-handlers", "summary":"Inspect the requirements to compare nested Lua handlers, child errors reaching the main thread and RV64 GNU jump units with hosted libc.",
            "guide_topic":"compiler", "human":"o tool lua-handlers --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"lua-handlers","args":["--help"]}},
            "effect":"lists the trusted inputs needed for the hosted comparison"
        }),
        json!({
            "id":"lua-frames", "summary":"Inspect prerequisites to replay Lua ldo.c jump frames and check the typed setjmp buffer layout from a trusted runtime-check report.",
            "guide_topic":"compiler", "human":"o lua-frames --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"lua-frames","args":["--help"]}},
            "effect":"shows the required local files without running the compiler"
        }),
        json!({
            "id":"glibc-jumps", "summary":"Inspect prerequisites for the glibc setjmp sources sigjmp.c and longjmp.c on three Linux targets, including --with-cleanup, --with-cross-errno, --with-cross-unwind and --with-cross-cleanup callback checks on AArch64 and RV64GC.",
            "guide_topic":"compiler", "human":"o glibc-jumps --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jumps","args":["--help"]}},
            "effect":"shows required local build inputs without compiling or running glibc"
        }),
        json!({
            "id":"glibc-jump-asm", "summary":"Inspect prerequisites for capturing configured glibc jump assembly including setjmp.S and __longjmp.S in jump-asm.json.",
            "guide_topic":"compiler", "human":"o glibc-jump-asm --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-asm","args":["--help"]}},
            "effect":"lists build inputs without running Make or the assembler"
        }),
        json!({
            "id":"glibc-jump-syntax", "summary":"Inspect prerequisites for checking configured glibc jump assembly syntax including setjmp.S and __longjmp.S from jump-asm.json with a pinned ocorec.",
            "guide_topic":"compiler", "human":"o glibc-jump-syntax --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-syntax","args":["--help"]}},
            "effect":"shows the capture and compiler requirements without invoking ocorec"
        }),
        json!({
            "id":"glibc-jump-aarch64-save-recipe", "summary":"Inspect AArch64 setjmp save recipe inputs for the glibc configured assembly.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-aarch64-save-recipe --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-aarch64-save-recipe","args":["--help"]}},
            "effect":"shows how to select all three configured functions from syntax.json"
        }),
        json!({
            "id":"glibc-jump-aarch64-restore-recipe", "summary":"Inspect AArch64 __longjmp restore recipe inputs for the glibc configured assembly.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-aarch64-restore-recipe --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-aarch64-restore-recipe","args":["--help"]}},
            "effect":"shows how to select one original restore body from syntax.json"
        }),
        json!({
            "id":"glibc-jump-aarch64-sigjmp", "summary":"Inspect AArch64 sigjmp.c comparison prerequisites for QEMU user and a synthetic pointer guard.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-aarch64-sigjmp --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-aarch64-sigjmp","args":["--help"]}},
            "effect":"shows the trusted assembly and cross-unwind inputs for the guest comparison"
        }),
        json!({
            "id":"glibc-jump-rv64-pair", "summary":"Inspect the glibc RV64 save and restore pair replay prerequisites for olangc and ocorec.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-rv64-pair --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64-pair","args":["--help"]}},
            "effect":"shows both report requirements without invoking either compiler"
        }),
        json!({
            "id":"glibc-jump-rv64-save-recipe", "summary":"Inspect prerequisites for selecting a glibc RV64 setjmp machine-unit recipe with gnu-elf-transfers from syntax.json and optional GNU object comparison from jump-asm.json.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-rv64-save-recipe --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64-save-recipe","args":["--help"]}},
            "effect":"shows the required syntax digest without reading a capture"
        }),
        json!({
            "id":"glibc-jump-rv64-save", "summary":"Inspect requirements to observe glibc RV64 setjmp and its aliases under QEMU user at an inert __sigjmp_save from jump-asm.json.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-rv64-save --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64-save","args":["--help"]}},
            "effect":"shows the capture requirements without running a guest"
        }),
        json!({
            "id":"glibc-jump-rv64-save-check", "summary":"Show prerequisites to compare O-core RV64 setjmp save and GNU objects under QEMU.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-rv64-save-check --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64-save-check","args":["--help"]}},
            "effect":"shows both digest requirements without invoking a compiler or guest"
        }),
        json!({
            "id":"glibc-jump-rv64-recipe", "summary":"Inspect prerequisites for selecting a glibc RV64 __longjmp machine-unit recipe from assembly-syntax results in syntax.json and optionally comparing the GNU object from jump-asm.json.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-rv64-recipe --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64-recipe","args":["--help"]}},
            "effect":"shows help without inspecting a capture"
        }),
        json!({
            "id":"assembly-syntax", "summary":"Inspect configured assembly with ocorec from a pinned syntax selection.",
            "guide_topic":"core", "human":"o tool ocorec OWNER/__longjmp.s --input-kind configured-assembly --assembly-selection OWNER/selection.json --assembly-selection-sha256 SOURCE_SHA256 --target riscv64-unknown-none --emit assembly-syntax -o SYNTAX.json",
            "mcp":{"tool":"o_cli","arguments":{"command":"ocorec","args":["OWNER/__longjmp.s","--input-kind","configured-assembly","--assembly-selection","OWNER/selection.json","--assembly-selection-sha256","SOURCE_SHA256","--target","riscv64-unknown-none","--emit","assembly-syntax","-o","SYNTAX.json"],"background":true}},
            "effect":"writes a fresh syntax report, including unsupported records"
        }),
        json!({
            "id":"frontend-diagnostic", "summary":"Check all captured units of a trusted source recipe against an exact LLVM target before O-core lowering.",
            "guide_topic":"compiler", "human":"o tool olangc --native-runtime --native-runtime-output frontend-diagnostic RECIPE.json --native-isa LLVM_TARGET --native-runtime-source CHECKOUT -o NEW_DIR",
            "mcp":{"tool":"o_cli","arguments":{"command":"olangc","args":["--native-runtime","--native-runtime-output","frontend-diagnostic","RECIPE.json","--native-isa","LLVM_TARGET","--native-runtime-source","CHECKOUT","-o","NEW_DIR"],"background":true}},
            "effect":"runs the original build, including any links, and writes NEW_DIR/source-recipe.json. No O-core output or backend registration"
        }),
        json!({
            "id":"machine-unit", "summary":"Reconstruct one configured assembly unit using a trusted olangc recipe.",
            "guide_topic":"compiler", "human":"o tool olangc --native-runtime --native-runtime-output machine-unit RECIPE.json --native-isa riscv64 --native-runtime-source OWNER -o UNIT",
            "mcp":{"tool":"o_cli","arguments":{"command":"olangc","args":["--native-runtime","--native-runtime-output","machine-unit","RECIPE.json","--native-isa","riscv64","--native-runtime-source","OWNER","-o","UNIT"],"background":true}},
            "effect":"writes a new directory outside OWNER, with no provider admission or execution"
        }),
        json!({
            "id":"machine-unit-replay", "summary":"Reconstruct an olangc machine-unit with ocorec using the emitted selection and its prior digest.",
            "guide_topic":"core", "human":"o tool ocorec UNIT/configured.s --input-kind configured-assembly --assembly-selection UNIT/selection.json --assembly-selection-sha256 REPLAY_SHA256 --target riscv64-unknown-none --emit machine-unit -o REPLAY.json",
            "mcp":{"tool":"o_cli","arguments":{"command":"ocorec","args":["UNIT/configured.s","--input-kind","configured-assembly","--assembly-selection","UNIT/selection.json","--assembly-selection-sha256","REPLAY_SHA256","--target","riscv64-unknown-none","--emit","machine-unit","-o","REPLAY.json"],"background":true}},
            "effect":"writes a new structural verification report without running code"
        }),
        json!({
            "id":"glibc-jump-csel", "summary":"Inspect AArch64 CSEL prerequisites to observe glibc __longjmp value selection under QEMU user from jump-asm.json and replay it in Rust.",
            "guide_topic":"compiler", "human":"o glibc-jump-csel --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-csel","args":["--help"]}},
            "effect":"shows the capture and tool requirements without running a guest"
        }),
        json!({
            "id":"glibc-jump-sme", "summary":"Inspect prerequisites to compare GNU AArch64 SME encodings and observe the glibc ZA helper under QEMU user from jump-asm.json.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-sme --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-sme","args":["--help"]}},
            "effect":"shows the capture and tool requirements without running a guest"
        }),
        json!({
            "id":"glibc-jump-rv64", "summary":"Inspect RV64GC prerequisites to observe glibc __longjmp under QEMU user with synthetic buffers from jump-asm.json and replay it in Rust.",
            "guide_topic":"compiler", "human":"o glibc-jump-rv64 --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64","args":["--help"]}},
            "effect":"shows the capture and linker requirements without running a guest"
        }),
        json!({
            "id":"glibc-jump-rv64-restore", "summary":"Inspect prerequisites for the RV64 longjmp.c and __longjmp.S comparison under QEMU user.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-rv64-restore --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64-restore","args":["--help"]}},
            "effect":"lists trusted inputs and guest execution requirements"
        }),
        json!({
            "id":"glibc-jump-rv64-roundtrip", "summary":"Inspect prerequisites for a matched RV64 setjmp and longjmp round trip under QEMU user.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-rv64-roundtrip --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64-roundtrip","args":["--help"]}},
            "effect":"lists trusted inputs and guest execution requirements"
        }),
        json!({
            "id":"glibc-jump-rv64-edge", "summary":"Inspect the RV64 static save edge into glibc sigjmp.c and the optional longjmp.c restore check.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-rv64-edge --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64-edge","args":["--help"]}},
            "effect":"lists the two trusted reports needed to check the call interface without running target code"
        }),
        json!({
            "id":"glibc-jump-rv64-sigjmp", "summary":"Inspect RV64 sigjmp.c and setjmp.S comparison prerequisites for QEMU user and a recording __GI___sigprocmask.",
            "guide_topic":"compiler", "human":"o tool glibc-jump-rv64-sigjmp --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-rv64-sigjmp","args":["--help"]}},
            "effect":"shows the three retained reports needed for a controlled signal-mask comparison"
        }),
        json!({
            "id":"glibc-jump-trace", "summary":"Inspect prerequisites for a glibc longjmp trace with inert providers from a trusted jumps.json, including --with-errno, --with-unwind and --with-cleanup callback cases, plus --with-cross-errno, --with-cross-unwind and --with-cross-cleanup for AArch64 and RV64GC.",
            "guide_topic":"compiler", "human":"o glibc-jump-trace --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-jump-trace","args":["--help"]}},
            "effect":"shows native x86-64 and QEMU user requirements without building or running images"
        }),
        json!({
            "id":"glibc-sighold", "summary":"Inspect prerequisites for a glibc sighold stack guard source check on three Linux targets.",
            "guide_topic":"compiler", "human":"o glibc-sighold --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-sighold","args":["--help"]}},
            "effect":"shows the required archives and provider evidence without starting any builds"
        }),
        json!({
            "id":"glibc-sighold-trace", "summary":"Inspect requirements for a glibc sighold stack guard trace with controlled providers.",
            "guide_topic":"compiler", "human":"o glibc-sighold-trace --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-sighold-trace","args":["--help"]}},
            "effect":"shows trace prerequisites without linking or executing test images"
        }),
        json!({
            "id":"glibc-pthread-sigmask", "summary":"Inspect prerequisites for the original glibc pthread_sigmask source check on three Linux targets.",
            "guide_topic":"compiler", "human":"o glibc-pthread-sigmask --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-pthread-sigmask","args":["--help"]}},
            "effect":"lists the required archives and provider evidence without starting a build"
        }),
        json!({
            "id":"glibc-pthread-sigmask-trace", "summary":"Inspect requirements for a glibc pthread_sigmask trace and comparison across execution profiles.",
            "guide_topic":"compiler", "human":"o glibc-pthread-sigmask-trace --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-pthread-sigmask-trace","args":["--help"]}},
            "effect":"lists trace prerequisites without linking or executing test images"
        }),
        json!({
            "id":"glibc-sigmask-kernels", "summary":"Build two Linux kernels for glibc pthread_sigmask signal mask tests from the pinned original Linux 7.0 archive. Keep the build directories.",
            "guide_topic":"compiler", "human":"o glibc-sigmask-kernels --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-sigmask-kernels","args":["--help"]}},
            "effect":"shows prerequisites without building a kernel or starting a guest"
        }),
        json!({
            "id":"glibc-sigmask-guests", "summary":"Compare original glibc pthread_sigmask signal mask traces in AArch64 and RV64GC Linux guests under QEMU system emulation. Use trusted local inputs.",
            "guide_topic":"compiler", "human":"o glibc-sigmask-guests --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"glibc-sigmask-guests","args":["--help"]}},
            "effect":"shows prerequisites without building a kernel or starting a guest"
        }),
        json!({
            "id":"musl-abi", "summary":"Show trusted capture inputs for a musl LLVM function ABI inventory of byval and sret.",
            "guide_topic":"musl", "human":"o musl-abi --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-abi","args":["--help"]}},
            "effect":"shows prerequisites without writing reports or executing target code"
        }),
        json!({
            "id":"musl-cookie", "summary":"Show requirements to compare the musl fopencookie byval callback table on native x86-64 Linux.",
            "guide_topic":"musl", "human":"o musl-cookie --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-cookie","args":["--help"]}},
            "effect":"shows prerequisites without building or executing the comparison"
        }),
        json!({
            "id":"musl-errno", "summary":"Show the pinned inputs for a two-thread comparison of the musl errno accessor on three Linux targets.",
            "guide_topic":"musl", "human":"o musl-errno --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-errno","args":["--help"]}},
            "effect":"shows prerequisites without writing reports or executing target code"
        }),
        json!({
            "id":"musl-fnmatch", "summary":"Show the pinned inputs for musl fnmatch and the --with-providers option for its C dependencies on three Linux targets.",
            "guide_topic":"musl", "human":"o musl-fnmatch --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-fnmatch","args":["--help"]}},
            "effect":"shows prerequisites without writing reports or executing target code"
        }),
        json!({
            "id":"musl-memcpy", "summary":"Show how to find the x86-64 musl memcpy assembly event and choose --model or --reference.",
            "guide_topic":"musl", "human":"o musl-memcpy --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-memcpy","args":["--help"]}},
            "effect":"shows lookup and execution options without building or running tests"
        }),
        json!({
            "id":"musl-assembly", "summary":"Show musl assembly --replay and --audit options for the five Clang targets.",
            "guide_topic":"musl", "human":"o musl-assembly --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-assembly","args":["--help"]}},
            "effect":"shows prerequisites without creating a replay or running Clang"
        }),
        json!({
            "id":"musl-paired", "summary":"Show how to compare saved assembly stages and object bytes for 12 musl .S inputs with olangc and --olangc-sha256.",
            "guide_topic":"musl", "human":"o musl-paired --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-paired","args":["--help"]}},
            "effect":"lists the required ledgers and compiler pins without starting a build"
        }),
        json!({
            "id":"musl-reimport", "summary":"Show trusted inputs for a default, TLS, raw syscall or atomic replay of the musl ABI ledgers, including --atomic-profile coherent-ram-v1.",
            "guide_topic":"musl", "human":"o musl-reimport --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-reimport","args":["--help"]}},
            "effect":"lists replay options without writing artifacts or executing target code"
        }),
        json!({
            "id":"musl-reimport-check", "summary":"Show how to audit a musl replay, request --summary text or --summary json and compare a TLS, raw syscall or atomic run with the default.",
            "guide_topic":"musl", "human":"o musl-reimport-check --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-reimport-check","args":["--help"]}},
            "effect":"lists audit options without reading a run or writing a report"
        }),
        json!({
            "id":"musl-catgets", "summary":"Show the musl catgets and bsearch message catalog comparison inputs, --audit-sha256 and --ocorec-sha256.",
            "guide_topic":"musl", "human":"o musl-catgets --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-catgets","args":["--help"]}},
            "effect":"shows the required files and digests without building or running programs"
        }),
        json!({
            "id":"musl-cttz", "summary":"Show the musl cttz, realloc, qsort and ffs comparison inputs, --audit-sha256 and --ocorec-sha256.",
            "guide_topic":"musl", "human":"o musl-cttz --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-cttz","args":["--help"]}},
            "effect":"shows the required files and digests without building or running programs"
        }),
        json!({
            "id":"musl-literal", "summary":"Show the inputs for comparing constant vectors in musl procfdname, insque and remque, --audit-sha256 and --ocorec-sha256.",
            "guide_topic":"musl", "human":"o musl-literal --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-literal","args":["--help"]}},
            "effect":"shows the required files and digests without building or running programs"
        }),
        json!({
            "id":"musl-wmem", "summary":"Show the musl wmemcpy and wmemmove comparison inputs, --audit-sha256 and --ocorec-sha256.",
            "guide_topic":"musl", "human":"o musl-wmem --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-wmem","args":["--help"]}},
            "effect":"shows the required files and digests without building or running programs"
        }),
        json!({
            "id":"musl-wcscmp", "summary":"Show the checked musl wcscmp inputs, --audit-sha256 and wchar_t comparison prerequisites for x86-64 Linux and QEMU user.",
            "guide_topic":"musl", "human":"o musl-wcscmp --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-wcscmp","args":["--help"]}},
            "effect":"shows the required paths and audit digest without compiling or running programs"
        }),
        json!({
            "id":"musl-atomic-controls", "summary":"Show requirements for separate LLVM compiler controls after a musl coherent-ram-v1 atomic pilot.",
            "guide_topic":"musl", "human":"o musl-atomic-controls --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-atomic-controls","args":["--help"]}},
            "effect":"lists options without reading the pilot or compiling a control"
        }),
        json!({
            "id":"musl-process", "summary":"Inspect requirements to compare original musl getuid and _Exit on three Linux targets.",
            "guide_topic":"compiler", "human":"o musl-process --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"musl-process","args":["--help"]}},
            "effect":"lists source, compiler and QEMU requirements without building or executing the components"
        }),
        json!({
            "id":"cpython-token", "summary":"Inspect prerequisites to compare CPython Parser/token.c on x86-64 Linux.",
            "guide_topic":"compiler", "human":"o cpython-token --help",
            "mcp":{"tool":"o_cli","arguments":{"command":"cpython-token","args":["--help"]}},
            "effect":"lists pinned source and tool requirements without starting a build"
        }),
        json!({
            "id":"runtime-profiles", "summary":"List available runtime and compiler source profiles, pinned revisions, targets and command templates.",
            "guide_topic":"compiler", "human":"o runtime-check --list-profiles",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-check","args":["--list-profiles","--json"]}},
            "effect":"reads profile declarations without building or qualifying an implementation"
        }),
        json!({
            "id":"runtime-report", "summary":"Inspect original runtime and compiler acceptance progress and identify failed source units.",
            "guide_topic":"reports", "human":"o runtime-report RUN",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["RUN","--json"]}},
            "effect":"reads a run directory or report.json without executing the build",
            "requires":"Replace RUN with an existing runtime-check output directory or report.json."
        }),
        json!({
            "id":"runtime-frontend", "summary":"Inspect a saved frontend diagnostic and compare observed LLVM profiles with the requested target.",
            "guide_topic":"reports", "human":"o runtime-report RUN --frontend",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["RUN","--frontend","--json"]}},
            "effect":"checks local report digests and reads the saved result without invoking the compiler or admitting a runtime",
            "requires":"Replace RUN with a finished olangc frontend-diagnostic directory or its source-recipe.json."
        }),
        json!({
            "id":"runtime-first", "summary":"Find the first action in a saved runtime report and count remaining actions.",
            "guide_topic":"reports", "human":"o runtime-report RUN --first",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["RUN","--first","--json"]}},
            "effect":"reads saved evidence without checking or retrying the build",
            "requires":"Replace RUN with an existing runtime-check output directory or report.json."
        }),
        json!({
            "id":"runtime-next", "summary":"Find next actions for open stages in a saved runtime report.",
            "guide_topic":"reports", "human":"o runtime-report RUN --next",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["RUN","--next","--json"]}},
            "effect":"suggests evidence to inspect without checking or retrying the build",
            "requires":"Replace RUN with an existing runtime-check output directory or report.json."
        }),
        json!({
            "id":"assembly-report", "summary":"Find unsupported instructions in saved chibicc assembly by C source.",
            "guide_topic":"reports", "human":"o runtime-report INVENTORY --assembly",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["INVENTORY","--assembly","--json"]}},
            "effect":"reads saved instruction probes and preserves the original comparison verdict",
            "requires":"Replace INVENTORY with the directory containing inventory.json from inventory_generated.py. Add --source parse.c to focus on a single input."
        }),
        json!({
            "id":"frame-report", "summary":"Inspect chibicc function frames, unresolved x86 divide faults and repeat stores (REP STOSB).",
            "guide_topic":"reports", "human":"o runtime-report FRAMES --frames --details",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["FRAMES","--frames","--details","--json"]}},
            "effect":"reads saved function probes without running generated code",
            "requires":"Replace FRAMES with the directory containing frames.json from probe_frames.py. Filter with --source test/function.c --function div_long."
        }),
        json!({
            "id":"leaf-report", "summary":"Inspect selected x86-64 integer leaves and their original assembly byte comparisons.",
            "guide_topic":"reports", "human":"o runtime-report CHECK --leaves --details",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["CHECK","--leaves","--details","--json"]}},
            "effect":"reads the supplied manifest result and preserves the original compiler comparison",
            "requires":"Replace CHECK with the directory containing report.json from check_integer_leaves.py. No generated code runs."
        }),
        json!({
            "id":"selection-report", "summary":"Compare selector refusals and selected leaves with checked x86-64 occurrences.",
            "guide_topic":"reports", "human":"o runtime-report CHECK --leaves --selection SELECTION",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["CHECK","--leaves","--selection","SELECTION","--json"]}},
            "effect":"checks the saved selection and byte comparison together without running the compiler",
            "requires":"Replace CHECK with the check_integer_leaves.py output directory and SELECTION with the matching select_integer_leaves.py output directory."
        }),
        json!({
            "id":"selection-reasons", "summary":"Find selection reasons for unavailable and refused functions, including functions with no checked proposal.",
            "guide_topic":"reports", "human":"o runtime-report CHECK --leaves --selection SELECTION --details",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["CHECK","--leaves","--selection","SELECTION","--details","--json"]}},
            "effect":"groups the first recorded issue for each occurrence and keeps whole-run totals",
            "requires":"Replace CHECK and SELECTION with matching check_integer_leaves.py and select_integer_leaves.py output directories. Add --source FILE or --function NAME to narrow selection.diagnostics."
        }),
        json!({
            "id":"trace-report", "summary":"Trace Lua candidate calls and inspect saved frame argument origins.",
            "guide_topic":"reports", "human":"o runtime-report RUN --trace lua_pcallk",
            "mcp":{"tool":"o_cli","arguments":{"command":"runtime-report","args":["RUN","--trace","lua_pcallk","--json"]}},
            "effect":"reads retained candidate call paths without executing the runtime",
            "requires":"Replace RUN with a Lua runtime-check directory or report.json. Use an exact function name."
        }),
        json!({
            "id":"compile-wasm", "summary":"Request a WebAssembly (WASI) build from an existing program.",
            "guide_topic":"compiler", "human":"o tool olangc program.O --target wasm -o program.wasm",
            "mcp":{"tool":"o_execute","arguments":{"path":"program.O","action":"compile","target":"wasm","output":"program.wasm"}},
            "effect":"builds an artifact and writes a file, subject to compiler support",
            "follow_up":["o_job_status(job_id)", "o_job_read(job_id)"]
        }),
        json!({
            "id":"admitted", "summary":"Execute an existing program with fresh native admission.",
            "guide_topic":"runtime", "human":r#"ostadix-mcp-client o_execute '{"path":"program.O","mode":"admitted"}'"#,
            "mcp":{"tool":"o_execute","arguments":{"path":"program.O","mode":"admitted"}},
            "effect":"executes supplied code after admission"
        }),
        json!({"id":"compose", "summary":"Hand a complete nested polyglot computation to the runtime.", "guide_topic":"runtime", "human":"o eval 'python^(1 + 1)_python'", "mcp":{"tool":"o_execute","arguments":{"source":"python^(1 + 1)_python"}}, "effect":"executes supplied code"}),
        json!({
            "id":"returns-v1",
            "summary":"Probe all three O-value return forms on the selected fresh Python runtime.",
            "guide_topic":"returns",
            "human":format!("o eval '{RETURNS_PROBE}' --json"),
            "mcp":{"tool":"o_execute","arguments":{"source":RETURNS_PROBE}},
            "expected_integers":[14, 7, 7],
            "effect":"Only explicit execution runs the fixed arithmetic probe."
        }),
        json!({"id":"check", "summary":"Parse a program before execution.", "guide_topic":"runtime", "human":"o check program.O", "mcp":{"tool":"o_execute","arguments":{"path":"program.O","action":"check"}}, "effect":"read-only syntax check"}),
        json!({"id":"plan", "summary":"Inspect the dependencies and static plan of a complete program.", "guide_topic":"compiler", "human":"o plan program.O --json", "mcp":{"tool":"o_execute","arguments":{"path":"program.O","action":"plan"}}, "effect":"read-only static planning"}),
        json!({"id":"grounding", "summary":"Inspect graph-derived grounding for a complete program or project without dispatch.", "guide_topic":"compiler", "human":"o plan program.O --grounding", "mcp":{"tool":"o_cli","arguments":{"command":"o","args":["plan","program.O","--grounding"]}}, "effect":"read-only deterministic static grounding; no discovery, placement, authority, or execution"}),
        json!({"id":"operation-describe", "summary":"Validate a declared operation, exact implementation digests and route bindings.", "guide_topic":"operations", "human":"o operation PROJECT --json", "mcp":{"tool":"o_operation","arguments":{"action":"describe","path":"PROJECT"}}, "effect":"read-only structural validation"}),
        json!({"id":"operation-realizations", "summary":"Inspect supplied alternative implementations for a fixed operation.", "guide_topic":"operations", "human":"o realizations PROJECT --json", "mcp":{"tool":"o_operation","arguments":{"action":"realizations","path":"PROJECT"}}, "effect":"read-only candidate inspection"}),
        json!({"id":"operation-plan", "summary":"Select compatible alternatives using the declared planning request.", "guide_topic":"operations", "human":"o plan PROJECT --json", "mcp":{"tool":"o_operation","arguments":{"action":"plan","path":"PROJECT"}}, "effect":"read-only deterministic selection; no dispatch"}),
        json!({"id":"operation-explain", "summary":"Inspect causal acceptance and rejection reasons for realization selection.", "guide_topic":"operations", "human":"o plan PROJECT --explain --json", "mcp":{"tool":"o_operation","arguments":{"action":"explain","path":"PROJECT"}}, "effect":"read-only deterministic selection with explanation; no dispatch"}),
        json!({"id":"operation-run", "summary":"Bind the selected realization to its native route, execute it and retain the decision.", "guide_topic":"operations", "human":"o run PROJECT --json", "mcp":{"tool":"o_operation","arguments":{"action":"run","path":"PROJECT"}}, "effect":"executes a selected route and writes durable run evidence"}),
        json!({"id":"operation-observe", "summary":"Inspect the exact retained operation decision and execution observation.", "guide_topic":"operations", "human":"o observe PROJECT --run RUN_ID --json", "mcp":{"tool":"o_operation","arguments":{"action":"observe","path":"PROJECT","run":"RUN_ID"}}, "effect":"read-only retained evidence inspection"}),
        json!({"id":"operation-replan", "summary":"Exclude caller-named target offers while keeping the operation fixed.", "guide_topic":"operations", "human":"o replan PROJECT --run RUN_ID --without-target TARGET --json", "mcp":{"tool":"o_operation","arguments":{"action":"replan","path":"PROJECT","run":"RUN_ID","without_targets":["TARGET"]}}, "effect":"read-only alternative planning; does not dispatch recovery"}),
        json!({"id":"lean-proof", "summary":"Check a Lean 4 theorem and require an explicit axiom policy before calling a formal claim proved.", "guide_topic":"agents", "human":"lean proof.lean", "mcp":{"tool":"o_lean_verify","arguments":{"path":"/absolute/path/proof.lean","declarations":["fully_qualified_theorem"],"allowed_axioms":[]}}, "effect":"runs the Lean compiler; accepts only formal declarations whose reported axioms satisfy the caller's policy"}),
        json!({"id":"noncode-claim", "summary":"Keep a non-code conclusion unproved until its statement is Lean's proposition or the server finds an exact citation.", "guide_topic":"agents", "human":"ostadix-mcp-client o_claim '{\"statement\":\"The cited file says this.\",\"mode\":\"citation\",\"path\":\"/absolute/path/source.txt\",\"excerpt\":\"exact words\"}'", "mcp":{"tool":"o_claim","arguments":{"statement":"The cited file says this.","mode":"citation","path":"/absolute/path/source.txt","excerpt":"exact words"}}, "effect":"statement_verified is true only when the statement is exactly Lean's reported proposition; a citation or a paraphrase stays unverified"}),
        json!({"id":"expert-command", "summary":"Use every native flag and subcommand of any cataloged tool.", "guide_topic":"agents", "human":"o tool capacity --help", "mcp":{"tool":"o_cli","arguments":{"command":"capacity","args":["--help"]}}, "effect":"determined by the selected native command; this example only displays help"}),
        json!({
            "id":"background", "summary":"Run a long computation independently and inspect its retained job output.",
            "guide_topic":"jobs", "human":r#"ostadix-mcp-client --compact o_execute '{"path":"/absolute/path/program.O","background":true}'"#,
            "human_follow_up":job_reads, "local_export":local_export,
            "mcp":{"tool":"o_execute","arguments":{"path":"/absolute/path/program.O","background":true}},
            "follow_up":["o_job_status(job_id)","o_job_read(job_id)"],
            "effect":"executes supplied code with output retained by the current server"
        }),
        json!({
            "id":"job-list", "summary":"Find an existing background job and read its output without resubmitting it.",
            "guide_topic":"jobs", "human":"ostadix-mcp-client --compact --jobs",
            "human_follow_up":job_reads, "local_export":local_export,
            "mcp":{"tool":"o_job_list","arguments":{}},
            "follow_up":["o_job_status(job_id)","o_job_read(job_id)"],
            "effect":"lists jobs visible to this session or authenticated owner"
        }),
    ];
    entries
        .into_iter()
        .chain(
            START_COMMANDS
                .iter()
                .filter_map(|verb| start_command_help(verb)),
        )
        .filter(|entry| matches_query(&entry.to_string(), query))
        .collect()
}

/// Embedded portable workflows, available without access to repository docs.
pub fn guide(topic: &str) -> Option<&'static str> {
    match topic {
        "all" => Some(ALL_GUIDE),
        "start" => Some(START_GUIDE),
        "runtime" | "backends" | "graph" | "notebook" => Some(RUNTIME_GUIDE),
        "returns" => Some(RETURNS_GUIDE),
        "compiler" | "packaging" | "wasm" => Some(COMPILER_GUIDE),
        "musl" => Some(MUSL_GUIDE),
        "reports" | "report" | "runtime-report" => Some(REPORTS_GUIDE),
        "jobs" | "job" | "background" => Some(JOBS_GUIDE),
        "projects" | "link" | "routes" => Some(PROJECTS_GUIDE),
        "operations" | "operation" | "realizations" | "replan" => Some(OPERATIONS_GUIDE),
        "mesh" | "node" | "sessions" => Some(MESH_GUIDE),
        "core" | "ocore" | "kernel" | "vm" => Some(CORE_GUIDE),
        "live" | "worlds" | "evidence" | "receipts" | "info" => Some(LIVE_GUIDE),
        "capacity" => Some(CAPACITY_GUIDE),
        "device" | "android" | "termux" => Some(DEVICE_GUIDE),
        "agents" | "setup" | "lsp" => Some(AGENTS_GUIDE),
        _ if start_command(topic).is_some() => Some(START_GUIDE),
        _ => None,
    }
}

/// One ASCII insertion, deletion, substitution or adjacent transposition.
fn one_edit(left: &[u8], right: &[u8]) -> bool {
    let common = left.iter().zip(right).take_while(|(a, b)| a == b).count();
    match (&left[common..], &right[common..]) {
        ([a, b, tail @ ..], [c, d, rest @ ..]) if a == d && b == c && tail == rest => true,
        ([_, tail @ ..], [_, rest @ ..]) if tail == rest => true,
        ([_, tail @ ..], other) if tail == other => true,
        (other, [_, tail @ ..]) => other == tail,
        _ => false,
    }
}

/// Suggest only known names after an exact guide lookup failed. Never feed
/// these hints back into command resolution or copy caller text into a recipe.
pub fn guide_suggestions(topic: &str) -> Vec<&'static str> {
    if !(3..=128).contains(&topic.len())
        || !topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_ ".contains(&b))
    {
        return Vec::new();
    }
    let key = topic.trim().to_ascii_lowercase().replace([' ', '_'], "-");
    if key.len() < 3 || key.starts_with('-') || key.contains("--") {
        return Vec::new();
    }
    let mut names = Vec::new();
    for name in GUIDE_TOPICS
        .iter()
        .chain(START_COMMANDS)
        .copied()
        .chain(COMMANDS.iter().map(|c| c.id))
    {
        if name.eq_ignore_ascii_case(&key) {
            return vec![name];
        }
        if one_edit(key.as_bytes(), name.as_bytes()) {
            names.push(name);
        }
    }
    names.sort_unstable();
    names.dedup();
    names
}

/// Return a workflow or a short command reference without resolving binaries.
/// Existing topic names and aliases retain their original responses.
pub fn guide_response(topic: &str) -> Option<Value> {
    if let Some(text) = guide(topic) {
        return Some(json!({"topic": topic, "guide": text}));
    }
    let entry = COMMANDS.iter().find(|entry| entry.id == topic)?;
    let id = entry.id;
    let workflow = entry.guide;
    let mut text = format!("{id}\n{}\n", entry.summary);
    let help = entry.help.then(|| {
        let human = format!("o tool {id} --help");
        let args = json!({"command":id, "args":["--help"]});
        // The CLI and MCP crates use different serde_json map ordering.
        text.push_str(&format!(
            "\n  {human}\n  o_cli {{\"command\":{},\"args\":[\"--help\"]}}\n",
            json!(id)
        ));
        json!({"human":human, "mcp":{"tool":"o_cli", "arguments":args}})
    });
    let guide_args = json!({"topic":workflow});
    text.push_str(&format!(
        "\nRelated workflow\n  o guide {workflow}\n  o_guide {guide_args}\n\nRead more\n  {}",
        entry.docs.join("\n  ")
    ));
    Some(json!({
        "topic": id, "guide":text, "command":id, "guide_topic":workflow,
        "help":help, "docs":entry.docs,
        "follow_up":{"tool":"o_guide", "arguments":guide_args},
    }))
}

const START_GUIDE: &str = r#"Your first O program
Check the syntax and preview the plan without executing the program.
  o check --eval 'python^(1 + 1)_python'
  o plan --eval 'python^(1 + 1)_python'

If the whole expression parses as literal text, check the spelling at both ends.
  o tags
  ostadix-mcp-client --compact --cli O --tags --json
These list the evaluator's syntax. Use o doctor to check your installation.

O reads $name as an O variable. A check can succeed and warn that a caller must supply a value.
For a standalone program, define it first with let. To pass $HOME through to Bash, escape the dollar sign in the O source.
  o check --eval 'bash^(echo \$HOME)_bash'
In an o_execute check, see initial_binding_warning and result.source_structure.required_initial_bindings. JSON spells one backslash as two.
  {"action":"check","source":"bash^(echo \\$HOME)_bash"}

Run it with the Python backend installed. Expect the number 2.
  o eval 'python^(1 + 1)_python'

For a file, save python^(1 + 1)_python as hello.O, then use these commands.
  o check hello.O    # Parse the O program
  o plan hello.O     # Inspect its static plan
  o run hello.O      # Execute it

For a pipeline, send a complete UTF-8 program through EOF.
  printf '%s\n' 'python^(1 + 1)_python' | o check --stdin
  printf '%s\n' 'python^(1 + 1)_python' | o plan --stdin --json
  printf '%s\n' 'python^(1 + 1)_python' | o eval --stdin
Only eval executes the piped program. The local MCP client accepts the same input with --check -, --plan - or --execute -.

In MCP, call o_execute with one of these argument objects at a time.
  {"action":"check","source":"python^(1 + 1)_python"}
  {"action":"plan","source":"python^(1 + 1)_python"}
  {"action":"execute","source":"python^(1 + 1)_python"}
Supply either source or an existing path on the server. Relative paths use cwd or the server root. Use plan for project directories. Check validates O syntax. Inspect result.source_structure.backend_syntax_checks for separate language diagnostics. Only execute runs the program.

Search by task with o capabilities "compile wasm" or o_capabilities with {"query":"compile wasm"}. For installation issues use o doctor or o_doctor. For build options use o guide compiler or o_guide with {"topic":"compiler"}. For a running job, follow o_job_status and o_job_read with the returned job_id before considering another submission."#;

const ALL_GUIDE: &str = r#"Ostadix human and agent workflow
For a first program use o guide start or o_guide with {"topic":"start"}.
Discover the shared command catalog with o capabilities [QUERY] or o_capabilities(query). Read the same guide with o guide TOPIC or o_guide(topic). Catalog recipes pair human commands with structured MCP calls. Every listed command, including repository scripts, is available to humans through o tool COMMAND [ARGS...] and to LLMs through o_cli(command, args). Use o tool COMMAND --help when the catalog lists supported help. Both use the same command resolver and preserve native flags; the human shell still requires normal argument quoting.
For a marked operation project, use o operation/realizations/plan/run/observe/replan or o_operation(action, path); read the operations guide for this lifecycle.
Prefer o_execute with exactly one source or path for a complete polyglot computation. action defaults to execute; check parses without executing, plan inspects statically, and compile requests a compiler artifact. Keep cwd explicit when relative filesystem context matters. mode admitted automatically binds ordinary source and graph intent before fresh native admission. Existing files and linked projects remain first-class inputs.
placement auto uses local HGraph for ordinary O and native mesh-prefer for projects. placement local requests local execution; mesh-required requires supported project placement and never silently becomes local success. Project results retain native run identities and evidence; local runtime results expose the existing O JSON value/error object. Neither a plan nor a started job proves execution success.
For formal reasoning, use o_lean_check to elaborate Lean 4 and o_lean_verify with explicit declarations to require zero-trust kernel acceptance and an allowed axiom set. sorryAx is always rejected; unavailable/rejected verification leaves a claim unproved. Only the formal statement is verified, not English formalization fidelity or unconstrained inference.
For any other non-code conclusion, call o_claim before treating it as established. statement_verified is true only when mode formal succeeds and the statement is exactly Lean's reported proposition. A paraphrase stays unverified. mode citation accepts only an exact excerpt the server reads from a regular file and does not verify the statement. A bare statement stays unproved. Repeat that status; do not upgrade it in prose.
Use o_env, o_runtimes and o_doctor when diagnosing the installation. Discover expert capabilities by family, then inspect explicit supported help through o_cli. Catalog descriptions are source-backed; a located executable may be older and does not prove runtime readiness. No discovery call starts daemons or probes optional services.
Use route for explicit project execute/plan/IR/DOT selection. Use node to send a complete ordinary document to one authenticated peer through native octl, without local fallback or automatic retries. Node cwd/env configure the local client only, and cancelling it cannot stop remote effects. This does not partition an ordinary graph.
Use o tool COMMAND [ARGS...] or o_cli for expert project/route-policy/retained-evidence options, compiler controls, packaging, hosted-session administration, Worlds, signed records, O-core, boot media and absorbed systems. o_eval and legacy tools remain compatible.
All native argument forms remain accessible through the named-command runner. Pass arguments as separate strings, use an explicit working directory and absolute backend paths. Use independent jobs for long builds, servers, interactive processes and large output; poll/retrieve retained output and cancel only the job you own. Preserve runtime graph/mesh worker capacity.
For original runtime progress and saved compiler diagnostics, use o guide reports or o_guide(topic="reports").
For a command reference, use its exact catalog ID with o guide ocorec or o_guide {"topic":"ocorec"}. This reads the source catalog without running the command.

Choose guide topics runtime, returns, compiler, musl, reports, jobs, projects, operations, mesh, core, live, capacity, device or agents. Source guides describe capabilities, not proof that optional runtimes, devices, peers or current artifacts have been qualified."#;

const JOBS_GUIDE: &str = r#"Find a job and read its output
Use an existing job_id if you have one. To find it, run the first command below.
Replace JOB_ID with the exact ID from this session.
  ostadix-mcp-client --compact --jobs
  ostadix-mcp-client --compact --job-status JOB_ID
  ostadix-mcp-client --compact --job-read JOB_ID
  ostadix-mcp-client --compact --job-read JOB_ID --stream stderr

To give the job up to five seconds to finish, request one status with a wait.
  ostadix-mcp-client --compact --job-status JOB_ID --wait-ms 5000
The range is 0 to 10000 milliseconds. If the job is still running, keep its ID.
The same option works with --job-export. A running job leaves the directory untouched.

To save both streams after a local job finishes, choose a new directory.
  ostadix-mcp-client --job-export JOB_ID DIRECTORY
This writes stdout, stderr and status.json and reports byte counts and SHA-256 digests.
Export can succeed for a failed job. Check state and exit_code before using the files.

In MCP, use the same server and call
  o_job_list   {}
  o_job_status {"job_id":"JOB_ID"}
  o_job_status {"job_id":"JOB_ID","wait_ms":5000}
  o_job_read   {"job_id":"JOB_ID","stream":"stdout"}
  o_job_read   {"job_id":"JOB_ID","stream":"stderr"}

Check the terminal status and exit code. Read each stream until both complete and eof are true.
Follow the returned follow_up calls or pass next_offset as --offset BYTES on the next read of that stream.
For lossless bytes request --base64 or set encoding to base64. A terminal (PTY) merges stderr into stdout.

To try a new read-only example, start one background command with either interface.
  ostadix-mcp-client --compact --background --cli o guide compiler
  o_cli {"command":"o","args":["guide","compiler"],"background":true}
Keep the returned job_id. The local client reuses a persistent stdio session.
Authenticated HTTP clients need the same grant or owner token on the same server process.
A missing job after a disconnect leaves its outcome unknown. Check the original session and receipts before considering a retry."#;

const RUNTIME_GUIDE: &str = r#"Runtime, backends and graphs
For expression captures in fresh Python blocks, read o guide returns or o_guide(topic="returns") and run the fixed compatibility probe first.
The primary MCP call is o_execute {source: COMPLETE_O_SOURCE}, or {path: EXISTING_PROGRAM}. Use action check for parse-only validation and mode admitted for automatic same-source/same-intent binding before native admission. Structured results preserve native O JSON and job logs. Check does not prove type, grounding, backend health or admission. Use o_eval/o_cli for specialized interpreter flags or PTYs.
Use O with argv [FILE.O, ABSOLUTE_BACKENDS]. O also accepts --eval EXPR, --json, --check, --crossing-evidence, --morphism-contract, --backend-grant, --executor graph|serial and --workers N. Inspect current help; graph is the source default, and useful worker concurrency must be preserved. O version --json reports compatibility identities.
O source splices $IDENT: never insert shell $VAR syntax in source. Resolve filesystem paths before constructing source or argv. Inline source, existing files and an explicit cwd should all remain usable. The canonical backend catalog describes ordered alternative runtime requirements and typed capabilities; located commands alone do not prove evaluator or native-object closure.
For static graph inspection use o plan INPUT, or olangc FILE --target ir. `o plan INPUT --grounding` and the matching olangc grounding form share the same graph-derived report. Ordinary source may bind a paired nonzero World ID/epoch supplied by the caller; project grounding remains hosted-unbound and rejects World options until a snapshot-bound placement view exists. Grounding is text-only and remains separate from JSON schedule/intent views and ordinary `--why PN`. Runtime crossing evidence reports actual observed boundaries.
O --repl needs a managed interactive process. o-notebook takes an absolute backend directory and starts a persistent server; set OSTADIX_NOTEBOOK_NO_OPEN=1 for headless use. Notebook and LSP do not have a source-supported --help probe. Use a persistent job for services and preserve stdin/outputs through its lifecycle."#;

const REPORTS_GUIDE: &str = r#"Inspect saved runtime and compiler results
Choose the file produced by the step you want to inspect. Replace RUN, INVENTORY or FRAMES with its directory or the named JSON file. Keep the other files beside it. Quote paths containing spaces in the shell. For MCP pass the path as one argument to o_cli.

source-recipe.json from olangc frontend-diagnostic
  o runtime-report RUN --frontend
  o_cli {"command":"runtime-report","args":["RUN","--frontend","--json"]}
Keep adjacent evidence in place. Exit 0 means the report was readable. Check reported_capture_complete first. If false, inspect stage and error. The frontend field can be null. A partial capture can still match the requested target. Use --details for layouts and file digests in text output. This check cannot qualify a runtime.

report.json from runtime-check
  o runtime-report RUN
  o_cli {"command":"runtime-report","args":["RUN","--json"]}
Check checkpoint and reported_status first. Read open_units by target. To see one action and how many remain, use
  o runtime-report RUN --first
  o_cli {"command":"runtime-report","args":["RUN","--first","--json"]}
An incomplete report puts the original job first. A null action means no open item was recorded. To group open stages and find all next actions, use
  o runtime-report RUN --next
  o_cli {"command":"runtime-report","args":["RUN","--next","--json"]}
Each action points to saved evidence. Check the original job status before considering a retry. Use --details separately for diagnostics. To trace candidate calls from a Lua function, try
  o runtime-report RUN --trace lua_pcallk
  o_cli {"command":"runtime-report","args":["RUN","--trace","lua_pcallk","--json"]}
An absent path leaves indirect calls and providers unresolved. For a call that can return twice, inspect targets[].nonlocal_control.frame_evidence.units[].argument_sites. Each version 2 site records argument_origins. An offset such as FP-320 locates an address relative to the frame pointer. It does not establish that the buffer is still live. Version 1 reports have null argument_sites.

inventory.json from inventory_generated.py
  o runtime-report INVENTORY --assembly
  o_cli {"command":"runtime-report","args":["INVENTORY","--assembly","--json"]}
Use --details to find source names and first unsupported instructions. Add --source parse.c to focus on one input.

frames.json from probe_frames.py
  o runtime-report FRAMES --frames --details
  o_cli {"command":"runtime-report","args":["FRAMES","--frames","--details","--json"]}
Add --source test/function.c --function div_long to inspect one exact chibicc function. Read the broad and integer counts separately. Version 2 adds unresolved divide faults. Version 3 also reports repeat stores (REP STOSB). To see the affected byte range, try --function struct_test34 --details. The Lua jump_frames.py output has a different schema.

report.json from check_integer_leaves.py
  o runtime-report CHECK --leaves --details
  o_cli {"command":"runtime-report","args":["CHECK","--leaves","--details","--json"]}
Replace CHECK with the saved check directory. Each occurrence belongs to one compiler host and producer. Matching bytes cover the supplied selection only.

Check a selection alongside its comparison
  o runtime-report CHECK --leaves --selection SELECTION
  o_cli {"command":"runtime-report","args":["CHECK","--leaves","--selection","SELECTION","--json"]}
Use the matching select_integer_leaves.py directory for SELECTION. Read how many functions were unavailable or refused before looking at the number of matches. Keep both directories with their saved ledgers.

Find out why a function has no proposal
  o runtime-report CHECK --leaves --selection SELECTION --details
  o_cli {"command":"runtime-report","args":["CHECK","--leaves","--selection","SELECTION","--details","--json"]}
Read selection.diagnostics.groups for the first recorded issue per occurrence. Add --source codegen.c --function align_to to inspect one function. The filtered counts are in selection.diagnostics.counts. The whole run stays under selection.counts.

Filters keep the original comparison verdict for the entire run. A successful read can show a RED checkpoint or a FAILED comparison. Structural probes do not establish execution or acceptance.
For MCP check exit_code and read stdout on success or stderr on failure. Finish each stream when both complete and eof are true. Use o guide jobs for paged output. See o guide compiler to start a new build."#;

const MUSL_GUIDE: &str = r#"Inspect musl ABIs, replay imports or assembly, check memcpy or compare fopencookie, errno, fnmatch, wcscmp, catgets, wide-character copies, trailing zeros and literal stores
Start with help. These calls create no reports and run no target code.
  o musl-abi --help
  o_cli {"command":"musl-abi","args":["--help"]}
  o musl-cookie --help
  o_cli {"command":"musl-cookie","args":["--help"]}
  o musl-errno --help
  o_cli {"command":"musl-errno","args":["--help"]}
  o musl-fnmatch --help
  o_cli {"command":"musl-fnmatch","args":["--help"]}
  o musl-memcpy --help
  o_cli {"command":"musl-memcpy","args":["--help"]}
  o musl-assembly --help
  o_cli {"command":"musl-assembly","args":["--help"]}
  o musl-paired --help
  o_cli {"command":"musl-paired","args":["--help"]}
  o musl-reimport --help
  o_cli {"command":"musl-reimport","args":["--help"]}
  o musl-reimport-check --help
  o_cli {"command":"musl-reimport-check","args":["--help"]}
  o musl-wcscmp --help
  o_cli {"command":"musl-wcscmp","args":["--help"]}
  o musl-wmem --help
  o_cli {"command":"musl-wmem","args":["--help"]}
  o musl-catgets --help
  o_cli {"command":"musl-catgets","args":["--help"]}
  o musl-cttz --help
  o_cli {"command":"musl-cttz","args":["--help"]}
  o musl-literal --help
  o_cli {"command":"musl-literal","args":["--help"]}
  o musl-atomic-controls --help
  o_cli {"command":"musl-atomic-controls","args":["--help"]}

Use trusted inputs from tools/ocore-runtime/libc/README.md. Replace MUSL with the pinned musl 1.2.5 source tree, RUN with one static recipe run and LIBLLVM with the pinned Rust 1.97.1 LLVM 22.1.6 shared library. Use Python 3.10+ and a fresh output directory outside the inputs for each new run. Reuse the replay directory for an assembly audit.

Inventory function signatures and call sites without running musl
Keep the clean Git checkout, build and capture at their original paths. Choose the matching --isa from x86_64, aarch64, riscv64, i686 or armv7.
  o musl-abi --isa x86_64 --source MUSL --build RUN/build --capture RUN/capture --llvm-library LIBLLVM --output ABI
  o_cli {"command":"musl-abi","args":["--isa","x86_64","--source","MUSL","--build","RUN/build","--capture","RUN/capture","--llvm-library","LIBLLVM","--output","ABI"],"background":true}
Check ABI/report.json for ABI_RECORDED and original failures. Read ABI/sites.jsonl for byval and sret details. To detect changes, repeat with --compare ABI and a different --output. This inventory leaves assembly and ABI qualification open.

Replay original imports and audit the results without running target code
Follow tools/ocore-runtime/libc/reimport/README.md#fresh-capture-and-replay on x86-64 Linux to prepare all five ABI ledgers and the trusted partition record from trust.py. Use the matching ocorec and a reviewed SHA-256 for LIBLLVM. Keep the original input paths. Run from the trusted compiler checkout (cd CHECKOUT) or set MCP cwd to it. Replace path placeholders with absolute paths. Each import replay writes a new directory. Its musl-reimport-check audit writes a new JSON file.

Start with a pilot by adding --probe to both calls below and using fresh paths. Expect PROBE and exit 0. For the full default inventory use the commands as shown.
  o musl-reimport --source MUSL --abi-dir LEDGERS --ocorec BIN/ocorec --llvm-library LIBLLVM --llvm-sha256 DIGEST --trust TRUST --output DEFAULT
  o_cli {"command":"musl-reimport","args":["--source","MUSL","--abi-dir","LEDGERS","--ocorec","BIN/ocorec","--llvm-library","LIBLLVM","--llvm-sha256","DIGEST","--trust","TRUST","--output","DEFAULT"],"cwd":"CHECKOUT","background":true}
  o musl-reimport-check DEFAULT AUDIT.json --trust TRUST --summary text
  o_cli {"command":"musl-reimport-check","args":["DEFAULT","AUDIT.json","--trust","TRUST","--summary","text"],"cwd":"CHECKOUT","background":true}
A successful audit writes AUDIT.json even when the replay is RED. Use --summary text for a table or --summary json for one JSON object on stdout. Both require all targets. Read replay_status and next_steps. Count VERIFIED units separately from checked ELF objects, since an object can lack independent source verification.

A complete inventory with unresolved requirements reports RED in DEFAULT/report.json and exits 1. Audit it even after that exit. DIAGNOSTIC_ERRORS (exit 2), a missing report or a failed audit mean the inventory failed. Keep the reports, artifacts, logs and exit codes.

To compare a profile, repeat the full replay with --output PROFILE and exactly one extra option. Use --tls-profile linux-elf-static-nonpreemptive-v1 for static TLS, --linux-syscall-profile linux-user-raw-v1 for raw syscalls or --atomic-profile coherent-ram-v1 for ordinary coherent RAM. Keep the same compiler, checkout, trust file, source paths and any historical --reference. Use a separate run and audit for each profile.
  o musl-reimport-check PROFILE CHANGES.json --trust TRUST --compare-default DEFAULT --summary json
  o_cli {"command":"musl-reimport-check","args":["PROFILE","CHANGES.json","--trust","TRUST","--compare-default","DEFAULT","--summary","json"],"cwd":"CHECKOUT","background":true}
Inspect compared_with_default.status_changes per ISA for gains and losses. Never combine passing subsets. Only x86-64, AArch64 and RV64 C inputs use these profiles. Assembly, i686 and ARMv7 remain unsupported by those import profiles. Provider obligations and runtime qualification stay open even when an object verifies.

Compare musl message lookups and binary searches
Use a full REPLAY with catgets and bsearch verified for x86-64, AArch64 and RV64. Run from CHECKOUT, the cwd recorded in REPLAY/inputs.json. Keep the original MUSL checkout and the BUILD_ROOT target builds with their capture events. Use the musl-reimport-check output AUDIT.json and trusted SHA-256 digests of that file and the replay compiler. Set LLVM_BIN to the pinned LLVM tools directory. On x86-64 Linux put qemu-aarch64 and qemu-riscv64 on PATH or set OCORE_TEST_QEMU_AARCH64 and OCORE_TEST_QEMU_RISCV64. Choose a new CATGETS directory.
  o musl-catgets --source MUSL --build-root BUILD_ROOT --run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --ocorec-sha256 OCOREC_SHA256 --llvm-bin LLVM_BIN --output CATGETS
  o_cli {"command":"musl-catgets","args":["--source","MUSL","--build-root","BUILD_ROOT","--run","REPLAY","--audit","AUDIT.json","--audit-sha256","AUDIT_SHA256","--ocorec-sha256","OCOREC_SHA256","--llvm-bin","LLVM_BIN","--output","CATGETS"],"cwd":"CHECKOUT","background":true}
Look for exit 0 and MATCH in CATGETS/report.json. Each target runs all four combinations of original and O-core catgets and bsearch with original musl providers. The test checks text, result pointers and errno on native x86-64 and under QEMU user for AArch64 and RV64. Full runtime acceptance and all-ISA qualification remain open.

Check trailing zeros, allocation, sorting and first-set bits
Use a full REPLAY with realloc verified on AArch64 and RV64 and qsort, ffs, ffsl and ffsll verified on RV64. Start in CHECKOUT, the cwd recorded in REPLAY/inputs.json. Keep the original MUSL checkout and captured target builds in BUILD_ROOT. Use trusted digests for the musl-reimport-check output AUDIT.json and the compiler. Point LLVM_BIN to the pinned LLVM tools. On x86-64 Linux put qemu-aarch64 and qemu-riscv64 on PATH or set OCORE_TEST_QEMU_AARCH64 and OCORE_TEST_QEMU_RISCV64. Use a fresh COUNTS directory.
  o musl-cttz --source MUSL --build-root BUILD_ROOT --run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --ocorec-sha256 OCOREC_SHA256 --llvm-bin LLVM_BIN --output COUNTS
  o_cli {"command":"musl-cttz","args":["--source","MUSL","--build-root","BUILD_ROOT","--run","REPLAY","--audit","AUDIT.json","--audit-sha256","AUDIT_SHA256","--ocorec-sha256","OCOREC_SHA256","--llvm-bin","LLVM_BIN","--output","COUNTS"],"cwd":"CHECKOUT","background":true}
Look for exit 0 and MATCH in COUNTS/report.json. Each machine compares both LLVM cttz widths and flags. Zero with the poison flag has no defined reference value. The O-core probe separately checks the chosen width in that case. The programs retain original musl startup and providers. The comparison replaces only the six named objects across AArch64 and RV64. Only the x86-64 programs run natively.

Compare descriptor paths and list links built from constant vectors
Use a full REPLAY with procfdname and insque verified on x86-64, AArch64 and RV64. Start in CHECKOUT, the cwd recorded in REPLAY/inputs.json. Keep the original MUSL checkout and captured target builds in BUILD_ROOT. Use trusted digests for the musl-reimport-check output AUDIT.json and the compiler. Point LLVM_BIN to the pinned LLVM tools. On x86-64 Linux put qemu-aarch64 and qemu-riscv64 on PATH or set OCORE_TEST_QEMU_AARCH64 and OCORE_TEST_QEMU_RISCV64. Use a fresh LITERALS directory.
  o musl-literal --source MUSL --build-root BUILD_ROOT --run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --ocorec-sha256 OCOREC_SHA256 --llvm-bin LLVM_BIN --output LITERALS
  o_cli {"command":"musl-literal","args":["--source","MUSL","--build-root","BUILD_ROOT","--run","REPLAY","--audit","AUDIT.json","--audit-sha256","AUDIT_SHA256","--ocorec-sha256","OCOREC_SHA256","--llvm-bin","LLVM_BIN","--output","LITERALS"],"cwd":"CHECKOUT","background":true}
Look for exit 0 and MATCH in LITERALS/report.json. Each freestanding program writes 6,240 descriptor paths with every byte around them and 172 list states. The original functions store constant vectors on x86-64 (procfdname) and AArch64 (procfdname and insque). The other original functions are scalar. Only the x86-64 programs run natively.

Compare wide-character copies and overlapping moves
Use a full REPLAY with wmemcpy and wmemmove verified for x86-64, AArch64 and RV64. Run from CHECKOUT, the cwd recorded in REPLAY/inputs.json. Keep the original musl checkout, captures and target objects in place. Use the musl-reimport-check output AUDIT.json and trusted SHA-256 digests of that file and the replay compiler. Set LLVM_BIN to the pinned LLVM tools directory. On x86-64 Linux put qemu-aarch64 and qemu-riscv64 on PATH or set OCORE_TEST_QEMU_AARCH64 and OCORE_TEST_QEMU_RISCV64. Use a host with 4 KiB pages and choose a new WIDE directory with at least 250 MB available.
  o musl-wmem --run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --ocorec-sha256 OCOREC_SHA256 --llvm-bin LLVM_BIN --output WIDE
  o_cli {"command":"musl-wmem","args":["--run","REPLAY","--audit","AUDIT.json","--audit-sha256","AUDIT_SHA256","--ocorec-sha256","OCOREC_SHA256","--llvm-bin","LLVM_BIN","--output","WIDE"],"cwd":"CHECKOUT","background":true}
Look for exit 0 and MATCH in WIDE/report.json. The test compares original and O-core results for disjoint copies, aliases and overlapping moves, checking every word and the returned destination pointer. It runs on native x86-64 and under QEMU user for AArch64 and RV64. Full runtime acceptance and all-ISA qualification remain open.

Compare original and O-core wcscmp on three Linux targets
Use a full REPLAY directory where wcscmp verified for all three targets. Use its musl-reimport-check output AUDIT.json and the trusted SHA-256 of that file. Keep the original inputs and objects in place. Run from CHECKOUT, the cwd recorded in REPLAY/inputs.json. Set LLVM_BIN to the directory containing Clang and LLD. On x86-64 Linux put qemu-aarch64 and qemu-riscv64 on PATH or set OCORE_TEST_QEMU_AARCH64 and OCORE_TEST_QEMU_RISCV64. Use a fresh WCSCMP directory for each call.
  o musl-wcscmp --run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --llvm-bin LLVM_BIN --output WCSCMP
  o_cli {"command":"musl-wcscmp","args":["--run","REPLAY","--audit","AUDIT.json","--audit-sha256","AUDIT_SHA256","--llvm-bin","LLVM_BIN","--output","WCSCMP"],"cwd":"CHECKOUT","background":true}
The test builds and runs six programs, two on native x86-64 and four under QEMU user. Look for exit 0 and MATCH in WCSCMP/report.json. Check common_calls for the shared inputs. High-bit values have different expected ordering because wchar_t is signed on x86-64 and RV64 and unsigned on AArch64. Full runtime acceptance and all-ISA qualification remain open.

Check the atomic profile with a pilot and separate compiler controls
Use the same trusted inputs. For historical ledgers add --reference CHECKOUT/tools/ocore-runtime/validation/musl-function-abi-20270101.json to musl-reimport. Wait for PROBE before auditing the pilot.
  o musl-reimport --source MUSL --abi-dir LEDGERS --ocorec BIN/ocorec --llvm-library LIBLLVM --llvm-sha256 DIGEST --trust TRUST --atomic-profile coherent-ram-v1 --probe --output PILOT
  o_cli {"command":"musl-reimport","args":["--source","MUSL","--abi-dir","LEDGERS","--ocorec","BIN/ocorec","--llvm-library","LIBLLVM","--llvm-sha256","DIGEST","--trust","TRUST","--atomic-profile","coherent-ram-v1","--probe","--output","PILOT"],"cwd":"CHECKOUT","background":true}
  o musl-reimport-check PILOT PILOT.json --trust TRUST --probe --summary json
  o_cli {"command":"musl-reimport-check","args":["PILOT","PILOT.json","--trust","TRUST","--probe","--summary","json"],"cwd":"CHECKOUT","background":true}
Read atomic_scan.status for each ISA in PILOT.json. NO_LLVM_ATOMIC_INSTRUCTIONS counts only LLVM instructions. For x86-64 inline assembly, inspect inline_atomic_operations on VERIFIED rows of the portable units.jsonl. A verified operation does not establish builtin expansion, callee behavior or concurrency equivalence. Generate DISPLAY/units.jsonl from the audited pilot with
  python3 -IB tools/ocore-runtime/libc/reimport/portable.py PILOT PILOT.json TRUST DISPLAY --probe

After a successful audit keep the original pilot, trust file and tools in place. Pass the pilot directory and use a new CONTROLS directory.
  o musl-atomic-controls --pilot PILOT --ocorec BIN/ocorec --llvm-library LIBLLVM --output CONTROLS
  o_cli {"command":"musl-atomic-controls","args":["--pilot","PILOT","--ocorec","BIN/ocorec","--llvm-library","LIBLLVM","--output","CONTROLS"],"cwd":"CHECKOUT","background":true}
COMPILER_CONTROLS_MATCH means five separate LLVM instructions verified on x86-64, AArch64 and RV64. Object emission succeeded with the profile and was refused without it. Keep CONTROLS/report.json. No target code ran and no musl concurrency or runtime acceptance follows.

Replay assembly and audit the saved bytes without running target code
Use the five ABI ledgers, TRUST and CHECKOUT above. Put the original Clang 22.1.6 SDK bin directory first on PATH for both commands, including in the MCP environment. Keep the original paths. For historical ledgers add --reference CHECKOUT/tools/ocore-runtime/validation/musl-function-abi-20270101.json to both calls.

From CHECKOUT, use an absolute path to a new ASSEMBLY directory. Clang rebuilds the objects and saves separate preprocessing results for .S inputs.
  o musl-assembly --replay --source MUSL --abi-dir LEDGERS --trust TRUST --output ASSEMBLY
  o_cli {"command":"musl-assembly","args":["--replay","--source","MUSL","--abi-dir","LEDGERS","--trust","TRUST","--output","ASSEMBLY"],"cwd":"CHECKOUT","background":true}
Keep report_sha256 from successful stdout. Replace REPORT_SHA256 with that lowercase digest and reuse ASSEMBLY. This checks the original inputs, files and ASSEMBLY/report.json in place without running Clang.
  o musl-assembly --audit REPORT_SHA256 --source MUSL --abi-dir LEDGERS --trust TRUST --output ASSEMBLY
  o_cli {"command":"musl-assembly","args":["--audit","REPORT_SHA256","--source","MUSL","--abi-dir","LEDGERS","--trust","TRUST","--output","ASSEMBLY"],"cwd":"CHECKOUT","background":true}
Expect exit 0 and REPLAY_BYTES_MATCH, with audit true on the second call. The 151 actions span x86-64, AArch64, RV64GC, i686 and ARMv7. The 12 replay_only_stages are new evidence. Original capture gaps remain. capture_complete, assembly_lowered and runtime_accepted stay false.

Compare newly saved assembly stages through olangc
Use the same five trusted ledgers and Clang 22.1.6 on PATH. Run from CHECKOUT. Supply the absolute path to the matching compiler and its trusted SHA-256. Choose a new PAIRED directory for each run.
  o musl-paired --source MUSL --abi-dir LEDGERS --trust TRUST --olangc BIN/olangc --olangc-sha256 OLANGC_SHA256 --output PAIRED
  o_cli {"command":"musl-paired","args":["--source","MUSL","--abi-dir","LEDGERS","--trust","TRUST","--olangc","BIN/olangc","--olangc-sha256","OLANGC_SHA256","--output","PAIRED"],"cwd":"CHECKOUT","background":true}
Look for exit 0 and SAVED_STAGES_MATCH with 12 comparisons. PAIRED/report.json covers two AArch64, three RV64, one i686 and six ARMv7 .S inputs. x86-64 has none. The driver compares each saved stage with independently preprocessed bytes and each new object with the original. The original missing stages stay unresolved. Full capture, O-core lowering and runtime acceptance remain open.

Find the x86-64 memcpy event, run the model or execute the original reference
Use a trusted static capture. LANE is the x86_64 directory containing build and capture. Keep the original source and output paths in place.
  o musl-memcpy --lane LANE
  o_cli {"command":"musl-memcpy","args":["--lane","LANE"]}
Lookup reads the inventory, event, source and original object. Save event_sha256 to detect later changes. This local measurement cannot authenticate a capture. The optional --event-sha256 DIGEST compares against a value you recorded earlier.

Use Cargo and the checkout's Rust toolchain for seven tests including 2,600 modeled copies. Cargo builds and runs tests without executing the original object.
  o musl-memcpy --lane LANE --event-sha256 DIGEST --model
  o_cli {"command":"musl-memcpy","args":["--lane","LANE","--event-sha256","DIGEST","--model"],"background":true}
On native x86-64 Linux with Bash, GNU coreutils and Clang and LLD 22.1.6 on PATH, build and run temporary probes against the original object.
  o musl-memcpy --lane LANE --event-sha256 DIGEST --reference
  o_cli {"command":"musl-memcpy","args":["--lane","LANE","--event-sha256","DIGEST","--reference"],"background":true}
MODEL_PASSED covers the Rust model. REFERENCE_PASSED covers 69,632 disjoint copies and four error controls. Neither executes a lowered implementation. The workloads differ and the three string moves remain unresolved.

Build and execute static programs on native x86-64 Linux
Keep the x86_64 build's installed headers, startup objects and libc.a. Supply the LLVM 22.1.6 Linux X64 SDK bin directory and a matching ocorec. GCC and GNU ld.bfd must be on PATH.
  o musl-cookie --source MUSL --build RUN/build --llvm-bin LLVM_BIN --llvm-library LIBLLVM --ocorec BIN/ocorec --output COOKIE
  o_cli {"command":"musl-cookie","args":["--source","MUSL","--build","RUN/build","--llvm-bin","LLVM_BIN","--llvm-library","LIBLLVM","--ocorec","BIN/ocorec","--output","COOKIE"],"background":true}
To check captured IR too, add --llvm-ir FILE --llvm-ir-sha256 DIGEST together. Every byte must match regenerated IR, including filenames. COOKIE/summary.json records MATCHED only after the traces agree and changed callbacks, missing providers and unsupported unused arguments trigger the expected failures. Only fopencookie.c uses O-core in the owned images. Other musl code comes from the original build.

Compare __errno_location and its weak alias on two Linux threads
Use x86-64 Linux, the pinned LLVM 22.1.6 SDK and QEMU user 10.2.1. BUILDS contains x86_64/build, aarch64/build and riscv64/build. Follow the libc README to copy each original IR file to SAMPLES/ISA.ll before generating ISA.mir, ISA.verification.json and ISA.o there. Use absolute paths and the reviewed SHA-256 of BIN/ocorec for DIGEST.
  o musl-errno --source MUSL --build-root BUILDS --samples SAMPLES --llvm-bin LLVM_BIN --qemu-bin QEMU_BIN --llvm-library LIBLLVM --ocorec BIN/ocorec --ocorec-sha256 DIGEST --output ERRNO
  o_cli {"command":"musl-errno","args":["--source","MUSL","--build-root","BUILDS","--samples","SAMPLES","--llvm-bin","LLVM_BIN","--qemu-bin","QEMU_BIN","--llvm-library","LIBLLVM","--ocorec","BIN/ocorec","--ocorec-sha256","DIGEST","--output","ERRNO"],"background":true}
This writes and runs static programs on native x86-64 and under QEMU user on AArch64 and RV64GC. ERRNO/report.json records MODULE_MATCH only after all 24 runs agree with the expected values and offsets, including a changed value and two invalid thread pointer controls. For the 12 reference runs alone, use --reference-only with the .ll files and omit --ocorec, --ocorec-sha256 and --llvm-library. Expect REFERENCE_ONLY. The harness supplies thread state and links original musl assembly for setup and clone. The comparison covers only the accessor.

Compare fnmatch in C and C.UTF-8 thread locales
Use the same trusted x86-64 Linux tools, compiler digest and three static builds as for errno. Use the matching source_inventory.py from the checkout. Choose one of the commands below and a new output directory. Both modes build and run programs on native x86-64 and under QEMU user on AArch64 and RV64GC.

The default run compares the original program with a version built by translating only fnmatch.c through O-core.
  o musl-fnmatch --source MUSL --build-root BUILDS --llvm-bin LLVM_BIN --llvm-library LIBLLVM --qemu-bin QEMU_BIN --ocorec BIN/ocorec --ocorec-sha256 DIGEST --output FNMATCH
  o_cli {"command":"musl-fnmatch","args":["--source","MUSL","--build-root","BUILDS","--llvm-bin","LLVM_BIN","--llvm-library","LIBLLVM","--qemu-bin","QEMU_BIN","--ocorec","BIN/ocorec","--ocorec-sha256","DIGEST","--output","FNMATCH"],"background":true}
Check FNMATCH/report.json for MODULE_MATCH. Each program runs 26,686 cases per locale and ISA. The runner compares return values and errno, then checks controls with the wrong locale and truncated input.

Include the C providers reached by fnmatch
Add --with-providers to keep both programs and build a third per ISA with the reachable C dependencies translated through O-core. This uses the checkout's fnmatch_provider_pins.json and needs no previous run.
  o musl-fnmatch --with-providers --source MUSL --build-root BUILDS --llvm-bin LLVM_BIN --llvm-library LIBLLVM --qemu-bin QEMU_BIN --ocorec BIN/ocorec --ocorec-sha256 DIGEST --output PROVIDERS
  o_cli {"command":"musl-fnmatch","args":["--with-providers","--source","MUSL","--build-root","BUILDS","--llvm-bin","LLVM_BIN","--llvm-library","LIBLLVM","--qemu-bin","QEMU_BIN","--ocorec","BIN/ocorec","--ocorec-sha256","DIGEST","--output","PROVIDERS"],"background":true}
In PROVIDERS/report.json, MODULE_AND_C_PROVIDERS_MATCH means all nine programs agreed and c_providers_lowered is true. Inspect each lane's with_providers.graph for symbol owners and with_providers.members for the remaining archive members. INCOMPLETE or a missing report means the comparison did not finish successfully.
Of 23 providers per ISA, 22 are C on x86-64 and AArch64. Both still use original memcpy assembly. RV64GC uses C for all 23. Original musl supplies startup, thread and locale services on every target. The report keeps assembly_lowered, provider_resolution_complete and runtime_accepted false.

For each background job keep its job_id, use o_job_status and o_job_read, and check the exit code. These checks leave complete runtime qualification open."#;

const COMPILER_GUIDE: &str = r#"Compiler and runtime packaging
Use o_execute with source or path and action plan for static inspection; action compile with target and output requests an artifact. Binary and WASM builds return a job by default. Poll o_job_status and read o_job_read before retrying, or set background=false to wait. Use a writable output outside a managed release. Inline compiler input is materialized privately by the server, preserving cwd and source lifetime. Native script target executes code, so use execution or the explicit expert compiler interface for it.
Resolve source and output paths against an explicit cwd. olangc FILE --target ir|dot performs non-executing analysis; --target script executes. --target binary is native AOT, and --target wasm produces WASI for inline-only plans. Hosted operations need a provider through the browser bundle or image route. Supply --shim-dir ABSOLUTE_BACKENDS when selecting compatibility adapters.
Source supports --materialize-only NEW_DIR for the exact generated Cargo project without Cargo, --browser-bundle NEW_DIR for the browser WASI host, and --runtime-bundle DIR for an explicitly supplied relocatable runtime tree. Check installed help first: binary builds can lag these source flags. AOT invokes Cargo; run long work as a managed job and use an isolated worktree/approved build environment when live development must be preserved.
Read o guide reports or o_guide(topic="reports") to choose between acceptance, assembly and function diagnostics.
Use o runtime-report RUN to inspect a runtime-check output directory or report.json. With MCP use o_cli with {"command":"runtime-report","args":["RUN","--json"]}. Replace RUN with the actual path. This reads the saved checkpoint, including incomplete runs. Reading a report successfully does not qualify the runtime. Use --details for stage diagnostics.
For inventory_generated.py output, use o runtime-report INVENTORY --assembly or o_cli with {"command":"runtime-report","args":["INVENTORY","--assembly","--json"]}. Add --source parse.c to inspect a single original input. These probes cover individual instructions. The original comparison status covers every input.
For a saved Lua inventory, try o runtime-report RUN --trace lua_pcallk or o_cli with {"command":"runtime-report","args":["RUN","--trace","lua_pcallk","--json"]}. Replace the function name to inspect another caller. These candidate paths describe static calls. Missing paths leave indirect calls and external providers open.
Check original sources before O-core lowering
Choose one command below. Replace LLVM_TARGET with the exact target string emitted by the recipe's frontend. Configure the matching tools on PATH or set the --native-runtime-cc, --native-runtime-cxx and --native-runtime-llvm-nm paths. This runs trusted build commands and may link reference products. Use a new output directory outside the checkout.
  o tool olangc --native-runtime --native-runtime-output frontend-diagnostic RECIPE.json --native-isa LLVM_TARGET --native-runtime-source CHECKOUT -o NEW_DIR
  ostadix-mcp-client --background --cli olangc --native-runtime --native-runtime-output frontend-diagnostic RECIPE.json --native-isa LLVM_TARGET --native-runtime-source CHECKOUT -o NEW_DIR
  o_cli {"command":"olangc","args":["--native-runtime","--native-runtime-output","frontend-diagnostic","RECIPE.json","--native-isa","LLVM_TARGET","--native-runtime-source","CHECKOUT","-o","NEW_DIR"],"background":true}
Keep the job ID and check its exit code. Inspect the saved result with o runtime-report NEW_DIR --frontend or see o guide reports for the MCP call. Read NEW_DIR/source-recipe.json and NEW_DIR/capture/report.json. The frontend profiles count observed IR units, including probes. Check capture_complete and stage capture_verified before relying on coverage. A matching target alone cannot qualify a partial inventory. This creates no lowered module or registered backend.

Check Lua provider staging on three Linux targets
  o lua-provider-stage --help
  ostadix-mcp-client --cli lua-provider-stage --help
  o_cli {"command":"lua-provider-stage","args":["--help"]}
Use a trusted, finished RED Lua runtime-check report file. Keep its original checkout, build outputs and tools. Select a matching olangc with ocorec beside it and put rustc and cargo on PATH. The check reruns the original Make recipes and compilers. Choose a new output directory outside the Lua checkout.
  o lua-provider-stage --report RUN/report.json --olangc BIN/olangc --output NEW_DIR
  ostadix-mcp-client --background --cli lua-provider-stage --report RUN/report.json --olangc BIN/olangc --output NEW_DIR
  o_cli {"command":"lua-provider-stage","args":["--report","RUN/report.json","--olangc","BIN/olangc","--output","NEW_DIR"],"background":true}
Keep the job ID. Check the exit code and NEW_DIR/validation.json. Exit 0 with RETURNS_TWICE_BLOCKED means the check independently read all 34 units per target, kept ldo.c out of symbol closure and rejected missing inventories. Read each target's nonlocal_control_candidates in validation.json for call counts and unbound sites. For individual calls, open TARGET/product/provider-group.json under NEW_DIR. Candidate links do not establish that a jump provider is usable. No provider group was published. Lua acceptance remains RED. A nonzero exit or missing file requires reviewing the error output.

To reproduce the Lua jump frames from a trusted local runtime-check directory or report.json, use the same checkout, tools and files as the original run. Use a fresh output directory. This runs the compiler and requires typed buffer layouts on every recorded target.
  o lua-frames RUN --output NEW_DIR
  ostadix-mcp-client --background --cli lua-frames RUN --output NEW_DIR
  o_cli {"command":"lua-frames","args":["RUN","--output","NEW_DIR"],"background":true}
Keep the job ID. Check the exit code and NEW_DIR/frames.json. FRAMES_MATCH covers object bytes, stack locations and buffer layouts. Live handler lifetime and provider closure remain open. For historical evidence selection, read o lua-frames --help.
To check the two returns from the save call, use a fresh capture with recorded continuation flow. The checker compares both branches, the shared cleanup and the five saved values it consumes.
  o lua-frames RUN --require-resume-flow --output RESUME_FRAMES
  o_cli {"command":"lua-frames","args":["RUN","--require-resume-flow","--output","RESUME_FRAMES"],"background":true}

To check how a base-level throw walks to the oldest handler, use --require-rewind. This includes the resume checks. A matching walk assumes a finite chain of live handlers.
  o lua-frames RUN --require-rewind --output REWIND
  o_cli {"command":"lua-frames","args":["RUN","--require-rewind","--output","REWIND"],"background":true}

Exercise nested Lua error handlers
Use the same trusted Lua runtime-check report with the original source, build trees and toolchain in place. This runs binaries on x86-64 Linux and under AArch64 and RV64 QEMU user. It needs GNU readelf, the recorded sysroots and their hosted libc. Select one route and a fresh destination.
  o tool lua-handlers --help
  o_cli {"command":"lua-handlers","args":["--help"]}
  o tool lua-handlers --report RUN/report.json --require-resume-flow --output HANDLERS
  ostadix-mcp-client --background --cli lua-handlers --report RUN/report.json --require-resume-flow --output HANDLERS
  o_cli {"command":"lua-handlers","args":["--report","RUN/report.json","--require-resume-flow","--output","HANDLERS"],"background":true}
Wait for exit 0 and HOSTED_MATCH in HANDLERS/handlers.json (ostadix.lua-nested-handlers/v1). Keep the command logs and raw observations. The result compares nested callbacks with hosted jump providers. Original provider closure and runtime qualification remain open.
To require the same handler walk before any hosted observations, use --require-rewind in place of --require-resume-flow. Inspect rewind_checked in handlers.json.
  o tool lua-handlers --require-rewind --report RUN/report.json --output REWIND_GUEST
  o_cli {"command":"lua-handlers","args":["--require-rewind","--report","RUN/report.json","--output","REWIND_GUEST"],"background":true}
For child errors and cleanup under protected main thread calls, use a fresh output directory. A successful run compares 96 records per positive image.
  o tool lua-handlers --main-thread --report RUN/report.json --require-resume-flow --output CHILD
  o_cli {"command":"lua-handlers","args":["--main-thread","--report","RUN/report.json","--require-resume-flow","--output","CHILD"],"background":true}
For the RV64 GNU jump comparison, keep the original Lua, glibc-jumps --with-cross-unwind and glibc-jump-asm captures in the same trusted checkout. This mode checks local jump definitions, the loader and omitted inputs. Cleanup is an inert test observer. Full provider closure remains open.
  o tool lua-handlers --rv64-jumps CROSS_UNWIND/jumps.json --jump-asm CAPTURE/jump-asm.json --report RUN/report.json --require-resume-flow --output RV64
  o_cli {"command":"lua-handlers","args":["--rv64-jumps","CROSS_UNWIND/jumps.json","--jump-asm","CAPTURE/jump-asm.json","--report","RUN/report.json","--require-resume-flow","--output","RV64"],"background":true}

Compare selected RV64 setjmp and __longjmp in nested Lua handlers
Use the same three captures, the checked GNU object pair below and both saved selection digests. Keep the matching assembler, SDK libraries and QEMU user available. Use a fresh output directory. Pass only one selection and its digest to check just that routine.
  o tool lua-handlers --report RUN/report.json --require-rewind --rv64-jumps CROSS_UNWIND/jumps.json --jump-asm CAPTURE/jump-asm.json --rv64-save-selection PAIR/setjmp/unit/selection.json --rv64-save-sha256 SAVE_SHA256 --rv64-restore-selection PAIR/__longjmp/unit/selection.json --rv64-restore-sha256 RESTORE_SHA256 --output PAIRED_GUEST
  ostadix-mcp-client --background --cli lua-handlers --report RUN/report.json --require-rewind --rv64-jumps CROSS_UNWIND/jumps.json --jump-asm CAPTURE/jump-asm.json --rv64-save-selection PAIR/setjmp/unit/selection.json --rv64-save-sha256 SAVE_SHA256 --rv64-restore-selection PAIR/__longjmp/unit/selection.json --rv64-restore-sha256 RESTORE_SHA256 --output PAIRED_GUEST
  o_cli {"command":"lua-handlers","args":["--report","RUN/report.json","--require-rewind","--rv64-jumps","CROSS_UNWIND/jumps.json","--jump-asm","CAPTURE/jump-asm.json","--rv64-save-selection","PAIR/setjmp/unit/selection.json","--rv64-save-sha256","SAVE_SHA256","--rv64-restore-selection","PAIR/__longjmp/unit/selection.json","--rv64-restore-sha256","RESTORE_SHA256","--output","PAIRED_GUEST"],"background":true}
Require exit 0 and HOSTED_MATCH in PAIRED_GUEST/handlers.json, rv64_jumps and each selected result. With both selections, check save, restore and paired against the original nine links. Each image must reproduce 160 observations and 268 cleanup markers. These runs use hosted libc and a test recorder. Production cleanup and provider closure remain open.

To find the source profiles in this checkout, run
  o runtime-check --list-profiles
  o_cli {"command":"runtime-check","args":["--list-profiles","--json"]}
Choose a pinned revision and replace the template paths with a clean source checkout, a tool manifest and a new output directory. Listing profiles does not run their builds or check prerequisites.
Compare one LLVM unit with a claimed native module
  o runtime-check readmit-unit --help
  o_cli {"command":"runtime-check","args":["readmit-unit","--help"]}
  o runtime-check readmit-unit REQUEST.json --tools TOOLS.json --output NEW_DIR
  o_cli {"command":"runtime-check","args":["readmit-unit","REQUEST.json","--tools","TOOLS.json","--output","NEW_DIR","--json"],"background":true}
Use trusted request and tool files and a new directory. Read the job output for diagnostic_status and the saved report path. PASS covers the supplied unit only. Runtime status stays UNQUALIFIED_RUNTIME.

Find unresolved glibc providers after a successful __cxa_atexit unit comparison
  o cxa-providers --help
  o cxa-providers --readmission UNIT --source GLIBC --output NEW_DIR
  o_cli {"command":"cxa-providers","args":["--readmission","UNIT","--source","GLIBC","--output","NEW_DIR","--json"],"background":true}
Use the trusted local readmit-unit directory and its original glibc source tree. Read requirements.json for relocations and candidate source locations. INVENTORIED leaves the providers unresolved.

Check glibc sigjmp.c and longjmp.c on three Linux targets
  o glibc-jumps --help
  o glibc-jumps --provider provider.json --tools tools.json --host-archives HOST --cross-archives CROSS --output NEW_DIR
  o_cli {"command":"glibc-jumps","args":["--provider","provider.json","--tools","tools.json","--host-archives","HOST","--cross-archives","CROSS","--output","NEW_DIR"],"background":true}
Use trusted local probe_cxa_atexit.py results, the configured builds and both source archive directories. Keep the job ID and inspect jumps.json even on exit 1. BLOCKED means providers are still missing. Check selected_units_readmitted separately. Add --with-sigprocmask, --with-errno, --with-unwind or --with-cleanup to request three, four, five or six C units respectively. Inspect each lane for unattempted actions. Exit 2 signals an error.

Capture and inspect configured glibc jump assembly
On x86-64 Linux use a trusted provider.json from probe_cxa_atexit.py, its configured builds, matching tools.json and original glibc package directories. Choose one interface per step and a fresh output directory each time.
  o glibc-jump-asm --help
  ostadix-mcp-client --cli glibc-jump-asm --help
  o glibc-jump-asm --provider provider.json --tools tools.json --host-archives HOST --cross-archives CROSS --output CAPTURE
  ostadix-mcp-client --background --cli glibc-jump-asm --provider provider.json --tools tools.json --host-archives HOST --cross-archives CROSS --output CAPTURE
  o_cli {"command":"glibc-jump-asm","args":["--provider","provider.json","--tools","tools.json","--host-archives","HOST","--cross-archives","CROSS","--output","CAPTURE"],"background":true}
Keep the job ID and read CAPTURE/jump-asm.json even on exit 1. Require BLOCKED, no failures and three ASSEMBLY_CAPTURED lanes. All nine GNU objects must reproduce byte for byte. Keep the entire capture and its inputs in place.
Select a trusted host ocorec supporting --emit assembly-syntax. Replace SHA256 with its independently known digest.
  o glibc-jump-syntax --help
  ostadix-mcp-client --cli glibc-jump-syntax --help
  o glibc-jump-syntax --jump-asm CAPTURE/jump-asm.json --ocorec BIN/ocorec --ocorec-sha256 SHA256 --output INSPECTION
  ostadix-mcp-client --background --cli glibc-jump-syntax --jump-asm CAPTURE/jump-asm.json --ocorec BIN/ocorec --ocorec-sha256 SHA256 --output INSPECTION
  o_cli {"command":"glibc-jump-syntax","args":["--jump-asm","CAPTURE/jump-asm.json","--ocorec","BIN/ocorec","--ocorec-sha256","SHA256","--output","INSPECTION"],"background":true}
Read INSPECTION/syntax.json and each unit report. Exit 1 with BLOCKED and no failures means all nine inputs were checked twice. Inspect problems even when both runs match. Exit 2 at either step means invalid inputs or incomplete evidence. Neither step admits providers or runs target code.

Reconstruct the three AArch64 glibc setjmp functions
Use the trusted glibc-jump-syntax report and the SHA-256 you retained with it. Keep its original files in place. Choose one interface for each step. For a background job wait for exit 0 before using its output.
  o tool glibc-jump-aarch64-save-recipe --help
  o_cli {"command":"glibc-jump-aarch64-save-recipe","args":["--help"]}
  o tool glibc-jump-aarch64-save-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --output ARM_SAVE.json
  ostadix-mcp-client --background --cli glibc-jump-aarch64-save-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --output ARM_SAVE.json
  o_cli {"command":"glibc-jump-aarch64-save-recipe","args":["--syntax","INSPECTION/syntax.json","--syntax-sha256","REPORT_SHA256","--output","ARM_SAVE.json"],"background":true}
Read the ocore-native-assembly-unit-recipe-v1 selection before lowering. Use matched olangc and ocorec builds with AArch64 gnu-elf-transfers support. Use a new ARM_UNIT directory.
  o tool olangc ARM_SAVE.json --native-runtime --native-runtime-output machine-unit --native-isa aarch64 --native-runtime-source INSPECTION/aarch64-aapcs64/setjmp -o ARM_UNIT
  o_cli {"command":"olangc","args":["ARM_SAVE.json","--native-runtime","--native-runtime-output","machine-unit","--native-isa","aarch64","--native-runtime-source","INSPECTION/aarch64-aapcs64/setjmp","-o","ARM_UNIT"],"background":true}
Look for RECONSTRUCTED in ARM_UNIT/report.json. Set REPLAY_SHA256 to the SHA-256 of ARM_UNIT/selection.json. Keep this unit and its original inputs together. Replay it with the same target.
  o tool ocorec ARM_UNIT/configured.s --input-kind configured-assembly --assembly-selection ARM_UNIT/selection.json --assembly-selection-sha256 REPLAY_SHA256 --target aarch64-unknown-none --emit machine-unit -o ARM_REPLAY.json
  o_cli {"command":"ocorec","args":["ARM_UNIT/configured.s","--input-kind","configured-assembly","--assembly-selection","ARM_UNIT/selection.json","--assembly-selection-sha256","REPLAY_SHA256","--target","aarch64-unknown-none","--emit","machine-unit","-o","ARM_REPLAY.json"],"background":true}
Compare verification in ARM_REPLAY.json with ARM_UNIT/report.json. Inspect unresolved_aarch64_branches, unresolved_aarch64_got and unresolved_aarch64_features. Both short entries branch past the NOP at __sigsetjmp. The guard, external branch, platform state and native execution remain open.

Reconstruct the AArch64 glibc __longjmp continuation
Use the trusted glibc-jump-syntax report and the SHA-256 you retained with it. Keep its original files in place. Choose one interface for each step. For a background job wait for exit 0 before using its output.
  o tool glibc-jump-aarch64-restore-recipe --help
  o_cli {"command":"glibc-jump-aarch64-restore-recipe","args":["--help"]}
  o tool glibc-jump-aarch64-restore-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --output ARM_RESTORE.json
  ostadix-mcp-client --background --cli glibc-jump-aarch64-restore-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --output ARM_RESTORE.json
  o_cli {"command":"glibc-jump-aarch64-restore-recipe","args":["--syntax","INSPECTION/syntax.json","--syntax-sha256","REPORT_SHA256","--output","ARM_RESTORE.json"],"background":true}
Read the ocore-native-assembly-unit-recipe-v1 selection before lowering. Use matched olangc and ocorec builds with AArch64 V13 restore support. Use a new RESUME_UNIT directory.
  o tool olangc ARM_RESTORE.json --native-runtime --native-runtime-output machine-unit --native-isa aarch64 --native-runtime-source INSPECTION/aarch64-aapcs64/__longjmp -o RESUME_UNIT
  o_cli {"command":"olangc","args":["ARM_RESTORE.json","--native-runtime","--native-runtime-output","machine-unit","--native-isa","aarch64","--native-runtime-source","INSPECTION/aarch64-aapcs64/__longjmp","-o","RESUME_UNIT"],"background":true}
Look for RECONSTRUCTED in RESUME_UNIT/report.json. Set REPLAY_SHA256 to the SHA-256 of RESUME_UNIT/selection.json. Keep this unit and its original inputs together. Replay it with the same target.
  o tool ocorec RESUME_UNIT/configured.s --input-kind configured-assembly --assembly-selection RESUME_UNIT/selection.json --assembly-selection-sha256 REPLAY_SHA256 --target aarch64-unknown-none --emit machine-unit -o RESUME_REPLAY.json
  o_cli {"command":"ocorec","args":["RESUME_UNIT/configured.s","--input-kind","configured-assembly","--assembly-selection","RESUME_UNIT/selection.json","--assembly-selection-sha256","REPLAY_SHA256","--target","aarch64-unknown-none","--emit","machine-unit","-o","RESUME_REPLAY.json"],"background":true}
Compare verification in RESUME_REPLAY.json with RESUME_UNIT/report.json. Inspect unresolved_aarch64_continuations, unresolved_aarch64_got and unresolved_aarch64_features. The helper must return with x0, x1, SP and the saved frame intact. The external guard, ZA state, unwind behavior, live destination and native execution remain open.

Compare the original AArch64 assembly and sigjmp.c under QEMU user
Keep the trusted glibc-jump-asm and glibc-jumps --with-cross-unwind reports in place. This separate experiment requires an x86-64 Linux host, the original GNU cross SDK, LLVM tools, GNU ld, LLD and QEMU user.
  o tool glibc-jump-aarch64-sigjmp --help
  o_cli {"command":"glibc-jump-aarch64-sigjmp","args":["--help"]}
  o tool glibc-jump-aarch64-sigjmp --jump-asm CAPTURE/jump-asm.json --jumps CROSS_UNWIND/jumps.json --output ARM_GUEST
  ostadix-mcp-client --background --cli glibc-jump-aarch64-sigjmp --jump-asm CAPTURE/jump-asm.json --jumps CROSS_UNWIND/jumps.json --output ARM_GUEST
  o_cli {"command":"glibc-jump-aarch64-sigjmp","args":["--jump-asm","CAPTURE/jump-asm.json","--jumps","CROSS_UNWIND/jumps.json","--output","ARM_GUEST"],"background":true}
Require exit 0 and OBSERVED in ARM_GUEST/report.json (ostadix.aarch64-sigjmp-comparison/v1). The guest links the GNU assembly object against three builds of sigjmp.c with a synthetic pointer guard and inert signal recorder. No signal operation or context restoration occurs.

Check the glibc RV64 save and restore pair together
Use both trusted reports from the same capture and their independently retained SHA-256 values. glibc-jump-asm binds original helper paths as well as hashes. Keep the capture and tools in place or recapture from the active checkout. Choose one interface and a new PAIR directory outside both input trees. Omit --gnu-objects for source-only checks.
  o tool glibc-jump-rv64-pair --help
  o_cli {"command":"glibc-jump-rv64-pair","args":["--help"]}
  o tool glibc-jump-rv64-pair --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --jump-asm CAPTURE/jump-asm.json --jump-asm-sha256 CAPTURE_SHA256 --gnu-objects --output PAIR
  ostadix-mcp-client --background --cli glibc-jump-rv64-pair --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --jump-asm CAPTURE/jump-asm.json --jump-asm-sha256 CAPTURE_SHA256 --gnu-objects --output PAIR
  o_cli {"command":"glibc-jump-rv64-pair","args":["--syntax","INSPECTION/syntax.json","--syntax-sha256","REPORT_SHA256","--jump-asm","CAPTURE/jump-asm.json","--jump-asm-sha256","CAPTURE_SHA256","--gnu-objects","--output","PAIR"],"background":true}
Use current compiled olangc and ocorec with rv64_entry_checks. To override discovery, add --olangc BIN/olangc --ocorec BIN/ocorec. If entry checks are missing, rebuild both from the same checkout with cargo build --locked --bin olangc --bin ocorec and select target/debug.
Require exit 0 and REPLAYED with no failures in PAIR/pair.json (ostadix.rv64-jump-pair/v1). For MCP inspect the completed job. Keep the setjmp and __longjmp directories. Each contains unit/report.json, unit/machine-unit.json and a separate replay.json. Review verification for entry checks, unresolved transfers and the pending restored continuation. No target code runs. Provider, unwind and native admission remain open.

Check the RV64 save edge into sigjmp.c
Use PAIR from --gnu-objects above and a matching glibc-jumps --with-cross-unwind capture. Keep both directories intact. Use x86-64 Linux with bubblewrap, the original LLVM parser and the same olangc and ocorec builds. Use the SHA-256 digests retained when you produced the two reports. Pick one route and use a fresh output directory.
  o tool glibc-jump-rv64-edge --help
  o_cli {"command":"glibc-jump-rv64-edge","args":["--help"]}
  o tool glibc-jump-rv64-edge --pair PAIR/pair.json --pair-sha256 PAIR_SHA256 --jumps CROSS_UNWIND/jumps.json --jumps-sha256 JUMPS_SHA256 --output EDGE
  ostadix-mcp-client --background --cli glibc-jump-rv64-edge --pair PAIR/pair.json --pair-sha256 PAIR_SHA256 --jumps CROSS_UNWIND/jumps.json --jumps-sha256 JUMPS_SHA256 --output EDGE
  o_cli {"command":"glibc-jump-rv64-edge","args":["--pair","PAIR/pair.json","--pair-sha256","PAIR_SHA256","--jumps","CROSS_UNWIND/jumps.json","--jumps-sha256","JUMPS_SHA256","--output","EDGE"],"background":true}
Wait for exit 0 and CHECKED in EDGE/edge.json (ostadix.rv64-save-edge/v1). Review caller preconditions and outstanding obligations. This checks the static interface to __sigjmp_save. Linking, signal-provider resolution and target execution remain open.

To check both directions, include --with-restore. This also re-imports longjmp.c and checks the restore call, argument extension and saved register layout.
  o tool glibc-jump-rv64-edge --pair PAIR/pair.json --pair-sha256 PAIR_SHA256 --jumps CROSS_UNWIND/jumps.json --jumps-sha256 JUMPS_SHA256 --with-restore --output BOTH_EDGES
  ostadix-mcp-client --background --cli glibc-jump-rv64-edge --pair PAIR/pair.json --pair-sha256 PAIR_SHA256 --jumps CROSS_UNWIND/jumps.json --jumps-sha256 JUMPS_SHA256 --with-restore --output BOTH_EDGES
  o_cli {"command":"glibc-jump-rv64-edge","args":["--pair","PAIR/pair.json","--pair-sha256","PAIR_SHA256","--jumps","CROSS_UNWIND/jumps.json","--jumps-sha256","JUMPS_SHA256","--with-restore","--output","BOTH_EDGES"],"background":true}
Look for CHECKED, static_interface_checked and restore_interface_checked in BOTH_EDGES/edge.json (ostadix.rv64-save-restore-edges/v1). Neither check executes the guest.

Compare RV64 longjmp.c and __longjmp.S under QEMU user
Use trusted, in-place glibc-jump-asm and glibc-jumps --with-cross-unwind captures. Keep their helper paths, original x86-64 Linux SDK, GNU ld, LLD and QEMU user. Select one route and a fresh output directory.
  o tool glibc-jump-rv64-restore --help
  o_cli {"command":"glibc-jump-rv64-restore","args":["--help"]}
  o tool glibc-jump-rv64-restore --jump-asm CAPTURE/jump-asm.json --jumps CROSS_UNWIND/jumps.json --output RESTORE_GUEST
  ostadix-mcp-client --background --cli glibc-jump-rv64-restore --jump-asm CAPTURE/jump-asm.json --jumps CROSS_UNWIND/jumps.json --output RESTORE_GUEST
  o_cli {"command":"glibc-jump-rv64-restore","args":["--jump-asm","CAPTURE/jump-asm.json","--jumps","CROSS_UNWIND/jumps.json","--output","RESTORE_GUEST"],"background":true}
Require exit 0 and OBSERVED in RESTORE_GUEST/report.json (ostadix.rv64-longjmp-comparison/v1). Retain all raw files. Synthetic buffers resume at fixed labels. The unwind and signal functions only record calls. Live continuations, provider behavior and native execution remain open.

Resume a live RV64 setjmp caller with longjmp under QEMU user
Use trusted, in-place glibc-jump-asm and glibc-jumps --with-cross-unwind captures. Keep the original helper paths, x86-64 Linux SDK, GNU ld, LLD and QEMU user. The guest saves a live assembly frame and calls longjmp from a nested frame. Choose one route and a new output directory.
  o tool glibc-jump-rv64-roundtrip --help
  o_cli {"command":"glibc-jump-rv64-roundtrip","args":["--help"]}
  o tool glibc-jump-rv64-roundtrip --jump-asm CAPTURE/jump-asm.json --jumps CROSS_UNWIND/jumps.json --output ROUNDTRIP_GUEST
  ostadix-mcp-client --background --cli glibc-jump-rv64-roundtrip --jump-asm CAPTURE/jump-asm.json --jumps CROSS_UNWIND/jumps.json --output ROUNDTRIP_GUEST
  o_cli {"command":"glibc-jump-rv64-roundtrip","args":["--jump-asm","CAPTURE/jump-asm.json","--jumps","CROSS_UNWIND/jumps.json","--output","ROUNDTRIP_GUEST"],"background":true}
Wait for exit 0 and OBSERVED in ROUNDTRIP_GUEST/report.json (ostadix.rv64-jmp-roundtrip/v1). Retain all raw files. Inert recorders stand in for signal and unwind services. Compiler support for returns_twice callers, provider closure and native execution remain open.

Reconstruct one configured machine unit with olangc
Use matched host tools on Unix. Check o tool olangc --help for --native-runtime-output machine-unit. Start with a trusted recipe selecting the configured file, syntax digest, sections, exact records and ABI for each body. For the reviewed RV64 glibc __longjmp sample, use INSPECTION/syntax.json above and its independently retained REPORT_SHA256. OWNER is INSPECTION/riscv64-lp64d/__longjmp. Keep all original files in place.
  o tool glibc-jump-rv64-recipe --help
  o_cli {"command":"glibc-jump-rv64-recipe","args":["--help"]}
  o tool glibc-jump-rv64-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --output RECIPE.json
  ostadix-mcp-client --background --cli glibc-jump-rv64-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --output RECIPE.json
  o_cli {"command":"glibc-jump-rv64-recipe","args":["--syntax","INSPECTION/syntax.json","--syntax-sha256","REPORT_SHA256","--output","RECIPE.json"],"background":true}
To compare the original GNU object, choose this form instead. Supply CAPTURE/jump-asm.json from the same run and its independently retained CAPTURE_SHA256. Preserve both directories and the original object path.
  o tool glibc-jump-rv64-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --jump-asm CAPTURE/jump-asm.json --jump-asm-sha256 CAPTURE_SHA256 --output RECIPE.json
  ostadix-mcp-client --background --cli glibc-jump-rv64-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --jump-asm CAPTURE/jump-asm.json --jump-asm-sha256 CAPTURE_SHA256 --output RECIPE.json
  o_cli {"command":"glibc-jump-rv64-recipe","args":["--syntax","INSPECTION/syntax.json","--syntax-sha256","REPORT_SHA256","--jump-asm","CAPTURE/jump-asm.json","--jump-asm-sha256","CAPTURE_SHA256","--output","RECIPE.json"],"background":true}
Both forms produce ocore-native-assembly-unit-recipe-v1. Only the second includes gnu_rv64_object with the absolute path, identity and symbol table and index.
Review RECIPE.json and retain its digest before compiling. Choose one interface per step. Use a new UNIT directory outside OWNER with an existing parent. For MCP keep each job ID and check its exit code and output before continuing.
  o tool olangc --native-runtime --native-runtime-output machine-unit RECIPE.json --native-isa riscv64 --native-runtime-source OWNER -o UNIT
  ostadix-mcp-client --background --cli olangc --native-runtime --native-runtime-output machine-unit RECIPE.json --native-isa riscv64 --native-runtime-source OWNER -o UNIT
  o_cli {"command":"olangc","args":["--native-runtime","--native-runtime-output","machine-unit","RECIPE.json","--native-isa","riscv64","--native-runtime-source","OWNER","-o","UNIT"],"background":true}
Require exit 0, RECONSTRUCTED and no failures in UNIT/report.json. Keep UNIT/machine-unit.json and the whole directory. Check verification.unresolved_rv64_continuations for the open stack and PC obligations. This verifies structure for one configured .s file. Original source authentication, provider closure, native execution and cross-ISA equivalence remain open. For ocorec --emit assembly-syntax and --emit machine-unit replay use o guide core or o_guide with topic core.

With the GNU object selected, also check gnu_rv64_object in UNIT/report.json for ocore-gnu-rv64-restore-object-observation-v1. It compares the selected function bytes and frame extent. The initial CFA offset and final linked addresses remain unresolved. The object stays outside machine-unit.json. The ocorec replay checks structure only.

Reconstruct the three configured glibc RV64 setjmp bodies
Use the trusted aggregate INSPECTION/syntax.json and its independently retained REPORT_SHA256. Keep the original paths. Choose one interface per step and fresh outputs. For MCP check each job and its exit code before continuing.
  o tool glibc-jump-rv64-save-recipe --help
  o_cli {"command":"glibc-jump-rv64-save-recipe","args":["--help"]}
  o tool glibc-jump-rv64-save-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --output SAVE.json
  ostadix-mcp-client --background --cli glibc-jump-rv64-save-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --output SAVE.json
  o_cli {"command":"glibc-jump-rv64-save-recipe","args":["--syntax","INSPECTION/syntax.json","--syntax-sha256","REPORT_SHA256","--output","SAVE.json"],"background":true}
To compare the original GNU object, choose this form instead. Use CAPTURE/jump-asm.json from the same capture and its independently retained CAPTURE_SHA256. Keep the original object, reassembly, driver output and ELF listing in place.
  o tool glibc-jump-rv64-save-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --jump-asm CAPTURE/jump-asm.json --jump-asm-sha256 CAPTURE_SHA256 --output SAVE.json
  ostadix-mcp-client --background --cli glibc-jump-rv64-save-recipe --syntax INSPECTION/syntax.json --syntax-sha256 REPORT_SHA256 --jump-asm CAPTURE/jump-asm.json --jump-asm-sha256 CAPTURE_SHA256 --output SAVE.json
  o_cli {"command":"glibc-jump-rv64-save-recipe","args":["--syntax","INSPECTION/syntax.json","--syntax-sha256","REPORT_SHA256","--jump-asm","CAPTURE/jump-asm.json","--jump-asm-sha256","CAPTURE_SHA256","--output","SAVE.json"],"background":true}
Review SAVE.json and retain its digest. It uses ocore-native-assembly-unit-recipe-v1 with gnu-elf-transfers, selecting _setjmp, setjmp and __sigsetjmp. Keep SAVE_UNIT outside the selection directory.
  o tool olangc --native-runtime --native-runtime-output machine-unit SAVE.json --native-isa riscv64 --native-runtime-source INSPECTION/riscv64-lp64d/setjmp -o SAVE_UNIT
  ostadix-mcp-client --background --cli olangc --native-runtime --native-runtime-output machine-unit SAVE.json --native-isa riscv64 --native-runtime-source INSPECTION/riscv64-lp64d/setjmp -o SAVE_UNIT
  o_cli {"command":"olangc","args":["--native-runtime","--native-runtime-output","machine-unit","SAVE.json","--native-isa","riscv64","--native-runtime-source","INSPECTION/riscv64-lp64d/setjmp","-o","SAVE_UNIT"],"background":true}
Require exit 0, RECONSTRUCTED and no failures in SAVE_UNIT/report.json. Inspect verification.unresolved_rv64_transfers for records 115, 123 and 158. Both jumps and the fallthrough remain pending, including the __sigjmp_save provider. No target code runs.

With the object selected, check gnu_rv64_object in SAVE_UNIT/report.json for ocore-gnu-rv64-save-object-observation-v1. The _setjmp symbol identifies the first entry. Inspect all three frame extents, both aliases, 30 instructions and the relocations. This comparison does not resolve the transfers or verify linked addresses. The object stays outside machine-unit.json.

Observe the RV64 setjmp entries under QEMU user
This separate reference requires a trusted, complete CAPTURE/jump-asm.json at its original paths on x86-64 Linux, the original GNU assembler with adjacent ld.bfd, LLD, GNU readelf and qemu-riscv64. Choose one interface and a new SAVE_GUEST directory.
  o tool glibc-jump-rv64-save --help
  o_cli {"command":"glibc-jump-rv64-save","args":["--help"]}
  o tool glibc-jump-rv64-save --jump-asm CAPTURE/jump-asm.json --output SAVE_GUEST
  ostadix-mcp-client --background --cli glibc-jump-rv64-save --jump-asm CAPTURE/jump-asm.json --output SAVE_GUEST
  o_cli {"command":"glibc-jump-rv64-save","args":["--jump-asm","CAPTURE/jump-asm.json","--output","SAVE_GUEST"],"background":true}
Require exit 0, schema ostadix.rv64-setjmp-reference/v1, status OBSERVED and no failures in SAVE_GUEST/reference.json. Retain the printed digest and all files. The inert __sigjmp_save records incoming state for three functions and two aliases. It never changes a signal mask or returns to the caller. No O-core execution, native hardware or provider support is qualified.

Compare the O-core RV64 save with the GNU reference
Use the GNU object pair's SAVE_UNIT/selection.json and the previous SAVE_GUEST/reference.json with their recorded SHA-256 digests. Select the checked ocorec and a fresh output directory. Run one of the following commands on the original x86-64 Linux host with both linkers and QEMU user available.
  o tool glibc-jump-rv64-save-check --selection SAVE_UNIT/selection.json --selection-sha256 SELECTION_SHA256 --reference SAVE_GUEST/reference.json --reference-sha256 REFERENCE_SHA256 --ocorec BIN/ocorec --output SAVE_CHECK
  ostadix-mcp-client --background --cli glibc-jump-rv64-save-check --selection SAVE_UNIT/selection.json --selection-sha256 SELECTION_SHA256 --reference SAVE_GUEST/reference.json --reference-sha256 REFERENCE_SHA256 --ocorec BIN/ocorec --output SAVE_CHECK
  o_cli {"command":"glibc-jump-rv64-save-check","args":["--selection","SAVE_UNIT/selection.json","--selection-sha256","SELECTION_SHA256","--reference","SAVE_GUEST/reference.json","--reference-sha256","REFERENCE_SHA256","--ocorec","BIN/ocorec","--output","SAVE_CHECK"],"background":true}
Check SAVE_CHECK/report.json for ostadix.rv64-context-save-comparison/v1, MATCH and no failures. Retain its digest. This compares the configured save path through the inert recorder. The live C handler, signal mask and unwind behavior remain open.

Observe glibc __longjmp under QEMU user and replay the measurements in Rust
Use the complete trusted CAPTURE/jump-asm.json above on x86-64 Linux. Keep the original checkout, helpers, tools, packages and build paths intact. Choose one interface per probe and a fresh output directory. For MCP keep the job ID and read the final stdout and exit_code.

AArch64 CSEL checks the last three register instructions before the branch. It uses the captured GNU assembler, adjacent ld.bfd and qemu-aarch64 with cortex-a53. It performs no stack restoration or jump.
  o glibc-jump-csel --help
  ostadix-mcp-client --cli glibc-jump-csel --help
  o glibc-jump-csel --jump-asm CAPTURE/jump-asm.json --output CSEL
  ostadix-mcp-client --background --cli glibc-jump-csel --jump-asm CAPTURE/jump-asm.json --output CSEL
  o_cli {"command":"glibc-jump-csel","args":["--jump-asm","CAPTURE/jump-asm.json","--output","CSEL"],"background":true}

RV64GC runs the original GNU __longjmp with synthetic buffers in two static guests. It uses the captured GNU assembler, adjacent ld.bfd, LLD, readelf and qemu-riscv64. No setjmp or signal handling runs.
  o glibc-jump-rv64 --help
  ostadix-mcp-client --cli glibc-jump-rv64 --help
  o glibc-jump-rv64 --jump-asm CAPTURE/jump-asm.json --output RV64
  ostadix-mcp-client --background --cli glibc-jump-rv64 --jump-asm CAPTURE/jump-asm.json --output RV64
  o_cli {"command":"glibc-jump-rv64","args":["--jump-asm","CAPTURE/jump-asm.json","--output","RV64"],"background":true}

Require exit 0, OBSERVED and no failures. Exit 1 means observation failed. Exit 2 indicates invalid arguments or output directory. Keep all files. From the matching checkout, replace each SHA256 below with the digest printed by its successful probe and use the absolute report path. Require the named test to pass. These diagnostics do not qualify native execution, generated code or a runtime provider.
  OCORE_AARCH64_CSEL_REPORT="$PWD/CSEL/report.json" OCORE_AARCH64_CSEL_REPORT_SHA256=SHA256 cargo test --locked -p ostadix-api --lib -- --ignored --exact ocore::native_machine_lift_aarch64::tests::csel_oracle::replay_pinned_aarch64_csel_observations
  OCORE_RV64_LONGJMP_REPORT="$PWD/RV64/reference.json" OCORE_RV64_LONGJMP_SHA256=SHA256 cargo test --locked -p ostadix-api --lib -- --ignored --exact ocore::native_machine_asm_unit::rv64_longjmp::inspect_rv64_glibc_longjmp

To replay the original and six controls in Rust, use the matching checkout, the absolute path to reference.json and its independently retained SHA256. Require the named test to pass. This compares observations while transfers remain open.
  OCORE_RV64_SAVE_REPORT="$PWD/SAVE_GUEST/reference.json" OCORE_RV64_SAVE_SHA256=SHA256 cargo test --locked -p ostadix-api --lib -- --ignored --exact ocore::native_machine_asm_unit::rv64_save::inspect_rv64_glibc_setjmp --nocapture

Check the RV64 save helper with a recording signal-mask function
Keep the trusted --with-cross-unwind output, the configured assembly capture and the RV64 save guest directory. Use x86-64 Linux, GNU ld, LLD and QEMU user. Choose one command and a fresh output directory.
  o tool glibc-jump-rv64-sigjmp --help
  o_cli {"command":"glibc-jump-rv64-sigjmp","args":["--help"]}
  o tool glibc-jump-rv64-sigjmp --jumps CROSS_UNWIND/jumps.json --jump-asm CAPTURE/jump-asm.json --reference SAVE_GUEST/reference.json --output SIGJMP
  ostadix-mcp-client --background --cli glibc-jump-rv64-sigjmp --jumps CROSS_UNWIND/jumps.json --jump-asm CAPTURE/jump-asm.json --reference SAVE_GUEST/reference.json --output SIGJMP
  o_cli {"command":"glibc-jump-rv64-sigjmp","args":["--jumps","CROSS_UNWIND/jumps.json","--jump-asm","CAPTURE/jump-asm.json","--reference","SAVE_GUEST/reference.json","--output","SIGJMP"],"background":true}
Require exit 0 and OBSERVED in SIGJMP/report.json (ostadix.rv64-sigjmp-comparison/v1). Keep all files. This compares GCC, Clang and O-core diagnostic builds of sigjmp.c with the original GNU assembly. A recorder supplies success and failure replies. Real signal effects and runtime admission remain open.

Observe the glibc AArch64 ZA helper under QEMU user
Use the complete trusted CAPTURE/jump-asm.json on x86-64 Linux. Keep its original files and tools, including GNU as with ld.bfd alongside it, GNU readelf and the pinned QEMU 10.2.1 AArch64 user emulator with -cpu max. Choose one interface and a fresh SME directory.
  o tool glibc-jump-sme --help
  o_cli {"command":"glibc-jump-sme","args":["--help"]}
  o tool glibc-jump-sme --jump-asm CAPTURE/jump-asm.json --output SME
  ostadix-mcp-client --background --cli glibc-jump-sme --jump-asm CAPTURE/jump-asm.json --output SME
  o_cli {"command":"glibc-jump-sme","args":["--jump-asm","CAPTURE/jump-asm.json","--output","SME"],"background":true}
For MCP keep the job ID and check the exit code. Require exit 0, schema aarch64-sme-probe/v1, status OBSERVED and no failures in SME/report.json. Retain the printed digest and entire directory. Only GNU code runs under emulation. O-core machine body, provider, runtime and native execution qualification remain open.

Compare recorded glibc jump calls on Linux
  o glibc-jump-trace --help
  ostadix-mcp-client --cli glibc-jump-trace --help
Use trusted local output from o glibc-jumps with both C actions readmitted on every target. Keep the two-action jumps.json, its original files and the same tools manifest. The separate --with-sigprocmask profile is incompatible. Choose one invocation and a new output directory.
  o glibc-jump-trace --jumps RUN/jumps.json --tools tools.json --output NEW_DIR
  ostadix-mcp-client --background --cli glibc-jump-trace --jumps RUN/jumps.json --tools tools.json --output NEW_DIR
  o_cli {"command":"glibc-jump-trace","args":["--jumps","RUN/jumps.json","--tools","tools.json","--output","NEW_DIR"],"background":true}
This builds and executes static images on native x86-64 Linux and under QEMU user mode for AArch64 and RV64GC. Keep the job ID. Check exit_code and NEW_DIR/traces.json. MATCHED covers calls into inert providers. No signal change, stack unwind or nonlocal transfer occurs. Runtime qualification remains open.

Trace the x86-64 objects from an extended glibc build
Use the same profile flag for the source build and the trace. Choose --with-errno for the signal wrapper and its TLS storage, --with-unwind for the cleanup handoff or --with-cleanup for the callback loop. Use a trusted jumps.json with all required x86-64 units readmitted for errno or unwind. Cleanup requires those five units plus the verified, reproduced sixth object. Its callback targets remain unresolved, so selected_units_readmitted stays false. A blocked cross build remains blocked.
  o glibc-jump-trace --with-errno --jumps FOUR/jumps.json --tools tools.json --output NEW_DIR
  ostadix-mcp-client --background --cli glibc-jump-trace --with-unwind --jumps FIVE/jumps.json --tools tools.json --output NEW_DIR
  o_cli {"command":"glibc-jump-trace","args":["--with-unwind","--jumps","FIVE/jumps.json","--tools","tools.json","--output","NEW_DIR"],"background":true}
  o glibc-jump-trace --with-cleanup --jumps SIX/jumps.json --tools tools.json --output NEW_DIR
  ostadix-mcp-client --background --cli glibc-jump-trace --with-cleanup --jumps SIX/jumps.json --tools tools.json --output NEW_DIR
  o_cli {"command":"glibc-jump-trace","args":["--with-cleanup","--jumps","SIX/jumps.json","--tools","tools.json","--output","NEW_DIR"],"background":true}
Keep the returned job ID and check NEW_DIR/traces.json after completion. The cleanup trace runs the original callback loop against private thread data and test callbacks. Live thread cleanup, signal changes and nonlocal transfers remain unverified.

Check errno on AArch64 and RV64GC under QEMU user mode
Choose --with-cross-errno for both steps. It builds four unchanged glibc files per target. Cross Clang reads the original strtod declarations before the inline atof body. The older --with-errno build keeps the original header order and has a separate report.
  o glibc-jumps --with-cross-errno --provider provider.json --tools tools.json --host-archives HOST --cross-archives CROSS --output CROSS_BUILD
  o_cli {"command":"glibc-jumps","args":["--with-cross-errno","--provider","provider.json","--tools","tools.json","--host-archives","HOST","--cross-archives","CROSS","--output","CROSS_BUILD"],"background":true}
The build can exit 1 with BLOCKED because providers are missing. Before tracing, check selected_units_readmitted is true and failures is empty in CROSS_BUILD/jumps.json. Keep the original files, tool manifest and job ID.
  o glibc-jump-trace --with-cross-errno --jumps CROSS_BUILD/jumps.json --tools tools.json --output NEW_DIR
  ostadix-mcp-client --background --cli glibc-jump-trace --with-cross-errno --jumps CROSS_BUILD/jumps.json --tools tools.json --output NEW_DIR
  o_cli {"command":"glibc-jump-trace","args":["--with-cross-errno","--jumps","CROSS_BUILD/jumps.json","--tools","tools.json","--output","NEW_DIR"],"background":true}
Check the job exit code and NEW_DIR/traces.json. This tests the selected signal wrapper and errno storage under emulation. Native hardware qualification remains open.

Check the stack and frame pointers at the glibc cleanup handoff
Use --with-cross-unwind for five source files on each target. This includes jmp-unwind.c. Keep its output separate from the four-file errno build. As above, require selected_units_readmitted and no failures before using the trusted local files.
  o glibc-jumps --with-cross-unwind --provider provider.json --tools tools.json --host-archives HOST --cross-archives CROSS --output CROSS_FIVE
  o_cli {"command":"glibc-jumps","args":["--with-cross-unwind","--provider","provider.json","--tools","tools.json","--host-archives","HOST","--cross-archives","CROSS","--output","CROSS_FIVE"],"background":true}
  o glibc-jump-trace --with-cross-unwind --jumps CROSS_FIVE/jumps.json --tools tools.json --output NEW_DIR
  ostadix-mcp-client --background --cli glibc-jump-trace --with-cross-unwind --jumps CROSS_FIVE/jumps.json --tools tools.json --output NEW_DIR
  o_cli {"command":"glibc-jump-trace","args":["--with-cross-unwind","--jumps","CROSS_FIVE/jumps.json","--tools","tools.json","--output","NEW_DIR"],"background":true}
Check the job exit code and traces.json. The trace uses an inert cleanup recorder on x86-64 Linux and QEMU user mode for AArch64 and RV64GC. Live stack unwinding remains open.

Trace glibc cleanup callbacks across three Linux targets
Use --with-cross-cleanup for both steps. This adds pthread_cleanup_upto.c to the five-file cross build. Keep the source job ID. Exit 1 with BLOCKED is expected while the dynamic targets are unresolved.
  o glibc-jumps --with-cross-cleanup --provider provider.json --tools tools.json --host-archives HOST --cross-archives CROSS --output CROSS_SIX
  o_cli {"command":"glibc-jumps","args":["--with-cross-cleanup","--provider","provider.json","--tools","tools.json","--host-archives","HOST","--cross-archives","CROSS","--output","CROSS_SIX"],"background":true}
Before tracing, inspect CROSS_SIX/jumps.json. Require no failures, selected_units_readmitted=false and DYNAMIC_CALLBACK_BLOCKED on all three targets. Each lane must have five UNIT_READMITTED entries and one VERIFIED_EMITTED_DIAGNOSTIC for pthread_cleanup_upto.
  o glibc-jump-trace --with-cross-cleanup --jumps CROSS_SIX/jumps.json --tools tools.json --output NEW_DIR
  ostadix-mcp-client --background --cli glibc-jump-trace --with-cross-cleanup --jumps CROSS_SIX/jumps.json --tools tools.json --output NEW_DIR
  o_cli {"command":"glibc-jump-trace","args":["--with-cross-cleanup","--jumps","CROSS_SIX/jumps.json","--tools","tools.json","--output","NEW_DIR"],"background":true}
Check the trace job exit code and NEW_DIR/traces.json. The test uses inert callbacks on native x86-64 and QEMU user mode for AArch64 and RV64GC. A match leaves dynamic target and provider closure open.

Check the glibc sighold stack guard
  o glibc-sighold --help
  o glibc-sighold-trace --help
  o glibc-sighold --provider provider.json --tools tools.json --host-archives HOST --cross-archives CROSS --output HOLD
  o_cli {"command":"glibc-sighold","args":["--provider","provider.json","--tools","tools.json","--host-archives","HOST","--cross-archives","CROSS","--output","HOLD"],"background":true}
Keep the job ID and inspect HOLD/sighold.json. The source check exits 1 with BLOCKED while guard and failure providers remain open. Continue only with no failures, selected_units_readmitted=false and STACK_GUARD_BLOCKED on all three targets. IMPORT_BLOCKED lacks the diagnostic object required for the trace.
  o glibc-sighold-trace --sighold HOLD/sighold.json --tools tools.json --output NEW_DIR
  ostadix-mcp-client --background --cli glibc-sighold-trace --sighold HOLD/sighold.json --tools tools.json --output NEW_DIR
  o_cli {"command":"glibc-sighold-trace","args":["--sighold","HOLD/sighold.json","--tools","tools.json","--output","NEW_DIR"],"background":true}
Check the job exit code and NEW_DIR/traces.json. A match covers controlled calls and guard decisions. Signal handling, live threads and real provider behavior remain open.

Check the original glibc pthread_sigmask signal mask and stack guard
  o glibc-pthread-sigmask --help
  o glibc-pthread-sigmask-trace --help
Use trusted build inputs and choose unused output directories for RUN and NEW_DIR.
  o glibc-pthread-sigmask --provider provider.json --tools tools.json --host-archives HOST --cross-archives CROSS --output RUN
  o_cli {"command":"glibc-pthread-sigmask","args":["--provider","provider.json","--tools","tools.json","--host-archives","HOST","--cross-archives","CROSS","--output","RUN"],"background":true}
Keep the job ID and inspect RUN/pthread-sigmask.json. The source check exits 1 with BLOCKED while providers remain open. Trace only if there are no failures and all three targets report SIGNAL_PROVIDERS_BLOCKED with a diagnostic object. Keep the original files and use the same tools.json.
  o glibc-pthread-sigmask-trace --pthread-sigmask RUN/pthread-sigmask.json --tools tools.json --output NEW_DIR
  ostadix-mcp-client --background --cli glibc-pthread-sigmask-trace --pthread-sigmask RUN/pthread-sigmask.json --tools tools.json --output NEW_DIR
  o_cli {"command":"glibc-pthread-sigmask-trace","args":["--pthread-sigmask","RUN/pthread-sigmask.json","--tools","tools.json","--output","NEW_DIR"],"background":true}
Check the job exit code and NEW_DIR/traces.json. The trace runs on native x86-64 Linux and QEMU user mode for AArch64 and RV64GC. If execution profiles conflict, the trace remains BLOCKED even when the objects agree within each architecture. Retain the conflict and raw results. Signal and stack guard providers remain open.

Compare the same signal mask images in full Linux guests
Use only trusted inputs. Inspect both help pages first. Build the two kernels from the pinned Linux source in a fresh path without spaces. Keep both build trees, the original glibc-pthread-sigmask-trace output, all referenced files and the matching firmware. Supply absolute QEMU system binary paths.
  o glibc-sigmask-kernels --help
  o glibc-sigmask-kernels --linux-archive LINUX.tar.gz --output KERNELS
  o_cli {"command":"glibc-sigmask-kernels","args":["--linux-archive","LINUX.tar.gz","--output","KERNELS"],"background":true}
  o glibc-sigmask-guests --help
  o glibc-sigmask-guests --linux-archive LINUX.tar.gz --kernels KERNELS/kernels.json --traces TRACE/traces.json --opensbi fw_dynamic.bin --qemu-aarch64 QEMU_ARM --qemu-riscv64 QEMU_RISCV --output GUESTS
  o_cli {"command":"glibc-sigmask-guests","args":["--linux-archive","LINUX.tar.gz","--kernels","KERNELS/kernels.json","--traces","TRACE/traces.json","--opensbi","fw_dynamic.bin","--qemu-aarch64","QEMU_ARM","--qemu-riscv64","QEMU_RISCV","--output","GUESTS"],"background":true}
Wait for the kernel job to succeed before starting the guest job. Read GUESTS/system.json and retain TRACE/traces.json. A guest match covers those images and inputs only. Preserve any QEMU user-mode conflict.

For musl ABI inventories, assembly replay, paired saved stages, x86-64 memcpy checks, import profiles (default, TLS, raw syscalls or atomics) and comparisons of fopencookie, errno, fnmatch, wcscmp, catgets, wide-character copies, trailing zeros or literal stores, use o guide musl or o_guide with {"topic":"musl"}.

Compare the original musl getuid and _Exit functions on three Linux targets
  o musl-process --help
  o_cli {"command":"musl-process","args":["--help"]}
Use trusted sources, a separate pre-ConstantRange compiler and matching LLVM tools. Supply the same arguments through o_cli with --json and background=true. Keep the job ID and read process.json in the new output directory. COMPONENT_MATCH covers these two functions only. Foreign runs use QEMU user processes.

For the original CPython Parser/token.c comparison on x86-64 Linux, inspect the prerequisites first.
  o cpython-token --help
  o_cli {"command":"cpython-token","args":["--help"]}
With a trusted pinned checkout and the listed tools, the check runs configure and make, lowers one source unit and compares its results with the original. It does not qualify the whole CPython runtime. For a build through o_cli, set background=true and retain the job ID.
For build options use o runtime-check --help (also o tool runtime-check --help) or o_cli with {"command":"runtime-check","args":["--help"]}. The project checkout and Python 3 are required.
From the repository root, use o runtime-check tools/ocore-runtime/acceptance/lua.profile.json --source-checkout /path/to/lua --tools /path/to/tools.json --output /path/to/new-run. For chibicc choose chibicc.profile.json and its matching source checkout. Follow tools/ocore-runtime/acceptance/README.md to pin the frontend, compiler and build tools before running a trusted profile.
For MCP, pass the same arguments after runtime-check as the o_cli args array, set cwd to the checkout and use background=true. Follow the job ID with o_job_status and o_job_read. A nonzero exit can leave useful per-unit evidence in the output directory's report.json. Check each stage before citing results. A verified body or a diagnostic link alone cannot establish runtime acceptance.
Runtime bundles embed supplied files, not an inferred universal OS/library/service closure. The runtime-rootfs command provides the canonical Linux collector; inspect its help and docs/LINUX_RUNTIME_ROOTFS.md for its supported boundary. Current compiler internals embed a runtime snapshot, so rebuilding an app with an old compiler does not refresh that snapshot.
Use compiler --route/--routes-policy for project routes and --project-trace-out for supported script evidence. `o plan INPUT --grounding` is the native front door for the same deterministic ordinary or project grounding report emitted by `olangc INPUT --target ir --grounding`; it performs no discovery, placement, authority grant or execution. Grounding is a standalone text view. Project World options are rejected because the hosted-unbound project plan has no placement snapshot or task map. Native O-core compilation is a separate ocorec command; see core guide."#;

const PROJECTS_GUIDE: &str = r#"Projects, linking, operation planning and selection
For a folder of ordinary O files, choose the file. Try o check demo/main.O to parse it or o plan demo/main.O to preview it. The local MCP client accepts ostadix-mcp-client --plan demo/main.O. An agent can call o_execute with {"action":"plan","path":"demo/main.O"}.
For a project with declared routes, preview the directory with o plan demo or ostadix-mcp-client --plan demo. If no routes were found, use a file path or declare a route in olang.project.toml. Neither preview runs your program.
o_execute accepts existing project directories and linked project bundles, including complete inline bundle source. Default placement auto delegates to the native mesh-prefer policy; local requests local dispatch and mesh-required retains native rejection when remote placement cannot be satisfied. Native project summaries and retained run references remain evidence, not a claim that every operation ran remotely. Set route for an explicit native route or route-set in execute/plan/IR/DOT. Marked operations retain planner-owned route selection and reject overrides. Native binaries select routes at runtime. Standalone WASI cannot spawn project routes. Use o_cli for route policies and marked-operation options.
Inspect before choosing a route: o-cli routes TARGET --json, or o-link TARGET --list-routes on older installations. o-link --project DIR -o BUNDLE.O creates an inert route-preserving project bundle. Bare single-directory o-link implicitly executes selected literal code; --literal explicitly links without that inferred execution. o-unlink BUNDLE.O --dry-run previews source recovery.
o-cli run TARGET accepts --route, --routes-policy, repeated --route-decl, --parallel auto, mesh controls, trace exports, --json and durable record controls. Explicit o-cli bypasses shell alias/dispatcher drift. Route policies include explicit/default/fallback/any_success/race_success/race_settle/all/verify_equivalent/benchmark_and_select/benchmark_validate_and_select; native CLI validates combinations.
o-cli optimize TARGET --route ROUTE_SET --json executes reference and all candidates and verifies declared outputs before selection. Its measured invocation is not itself accelerated. o-cli run TARGET --selection-run RUN_ID reuses one exact validated winner only when current reuse checks pass.
Source supports operation PROJECT, realizations PROJECT, plan PROJECT --explain, observe PROJECT and replan PROJECT --without-target ID for explicitly marked operation projects. Record inspection/verification is inert. A descriptive replan does not dispatch recovery. Use inspect/explain/computation for retained evidence and canonical semantic custody; check installed help for source-version drift."#;

const OPERATIONS_GUIDE: &str = r#"Declared operation lifecycle for humans and LLMs
Use an existing directory with an explicit [operation] section in olang.project.toml. The supplied operation/interface/realization/planning records are the source of truth; an informal wish is not automatically translated into those records. The executable example is examples/normalize.

1. Describe and validate: o operation PROJECT --json; o_operation(action="describe", path="PROJECT"). This checks declared relationships, implementation digests and route-pipeline bindings.
2. Inspect alternatives: o realizations PROJECT --json; o_operation(action="realizations", path="PROJECT").
3. Select and explain: o plan PROJECT --explain --json; o_operation(action="explain", path="PROJECT"). Use action="plan" for the deployment plan; action="explain" requests the native explanation view. Both JSON forms retain represented planner reasons. Exact ports, representations, target requirements and cost-profile bindings are checked before deterministic ranking. Candidate rejection reasons remain represented.
4. Execute and retain: o run PROJECT --json; o_operation(action="run", path="PROJECT"). The native operation planner selects one bound route and requires durable recording. Keep the returned run ID; no generic route override is accepted.
5. Inspect retained evidence: o observe PROJECT --run RUN_ID --json; o_operation(action="observe", path="PROJECT", run="RUN_ID"). The historical decision comes from content-verified retained records. Selection, submission, completion and semantic correctness are separate claims.
6. Revise exclusions: o replan PROJECT --run RUN_ID --without-target TARGET --json; o_operation(action="replan", path="PROJECT", run="RUN_ID", without_targets=["TARGET"]). This produces a descriptive alternative without dispatching it. It neither detects host failure nor discovers replacement implementations.

Use explicit run IDs when continuing across sessions. The native run store uses XDG_STATE_HOME/ostadix/runs-v1, or HOME/.local/state/ostadix/runs-v1; keep cwd/environment consistent. o_cli(command="o", args=[...]) retains all expert native arguments, including inert operation inspect/verify commands. The typed o_operation interface delegates to those same native commands and retains their structured output.

The system checks the agreements represented by the records. Behavioral equivalence of arbitrary implementations still needs its own evidence. The current operation planner handles one logical operation and explicitly supplied alternatives; it does not claim global optimization across many operations."#;

const MESH_GUIDE: &str = r#"Hosted nodes, placement and durable sessions
o_execute with node sends a complete ordinary source/path document via native octl node run. It requires direct execution, rejects explicit placement/workers/stdin/project routes and uses the native hosted V1 contract. Foreground results preserve the digest-bound receipt and typed value; background receipts remain in job logs. Local client cancellation cannot cancel remote effects. Omitted/zero timeout preserves native IO 60s/publication 300s; positive values are capped at IO 3600s/publication 86400s. Hosted V1 source/outcome bounds remain native, and this is distinct from project mesh or ordinary graph partitioning.
For normal project computation use o_execute {path: PROJECT, placement: auto|local|mesh-required}; node administration is not required tool choreography. Ordinary inline O has local HGraph execution and cannot request arbitrary remote graph partitioning. Native placement validation and configured peer/authority state remain decisive.
Use o-node status for local lifecycle state; o-node profile describes the local catalog, and doctor separately checks readiness. o-node start/stop/restart/pair/pki/identity/admin/serve own node lifecycle and durable state. A healthy daemon can hold a state lock: inspect identity/ownership before changing state; do not start duplicates or delete a lock by assumption.
octl node list/use/profile/doctor/run access remote nodes. octl node session start/send/info/stop provides an automatically managed session; run provides a complete session invocation. Expert sessions expose principal/open/exec/status/actors/reset/recover/close with explicit capabilities and signed leases. Poll asynchronous exec status; preserve operation and actor generation identities, ambiguity and recovery warrants.
o-cli run PROJECT --parallel auto uses eligible peers with the documented fallback. Explicit --mesh=required requires remote placement; use --mesh-retries, --mesh-local-fallback, --closed-registry/--mesh-peer-root and trace paths for exact control. Do not replace required remote placement with silent local success.
o-registry exposes init/profile-local/publish-profile/verify/list/export/import. Registry profiles describe exact fingerprints and freshness; they are not placement warrants. All canonical CLI arguments, transport paths and supported authority operations remain reachable through the command runner; discovery itself never enrolls or contacts peers."#;

const CORE_GUIDE: &str = r#"O-core, kernels, boot media and guests
ocorec MODULE.oc --emit ast|hir|mir|mir-file|asm|obj|exe --target x86_64-unknown-none|aarch64-unknown-none|riscv64-unknown-none -o OUTPUT compiles native modules. Multiple modules, --keep-asm and --function-sections remain native options. --emit exe writes a standalone Linux executable for the target without an assembler, linker or libc; the program needs a function with the symbol _start. --emit mir-file writes a serialized ocore-mir-v1 document; ocorec DOCUMENT --input-kind ocore-mir verifies it before any output, and with --check verifies only. For --input-kind native-ir or llvm-ir, --native-route mir is an opt-in route that compiles verified pure-integer modules through the O-core MIR backends (others are refused, with no fallback; the default emitter route is unchanged), and --native-route-receipt PATH records which route produced the asm or obj output; a receipt is route attribution, not semantic evidence. ocore-kernel-world-record consumes explicit artifacts for the typed record.
Inspect and reconstruct configured assembly on Unix
See o guide compiler or o_guide with topic compiler for the RV64 glibc example and olangc --native-runtime-output machine-unit. Choose one interface per step, a new output file and a matching host ocorec. These two selections serve different purposes. Check o tool ocorec --help first.
For syntax, OWNER contains the configured __longjmp.s, selection.json, macros and pipeline. SOURCE_SHA256 pins this trusted input selection.json. Exit 1 may retain unsupported records in SYNTAX.json. Check syntax_supported and problems before proceeding.
  o tool ocorec OWNER/__longjmp.s --input-kind configured-assembly --assembly-selection OWNER/selection.json --assembly-selection-sha256 SOURCE_SHA256 --target riscv64-unknown-none --emit assembly-syntax -o SYNTAX.json
  ostadix-mcp-client --background --cli ocorec OWNER/__longjmp.s --input-kind configured-assembly --assembly-selection OWNER/selection.json --assembly-selection-sha256 SOURCE_SHA256 --target riscv64-unknown-none --emit assembly-syntax -o SYNTAX.json
  o_cli {"command":"ocorec","args":["OWNER/__longjmp.s","--input-kind","configured-assembly","--assembly-selection","OWNER/selection.json","--assembly-selection-sha256","SOURCE_SHA256","--target","riscv64-unknown-none","--emit","assembly-syntax","-o","SYNTAX.json"],"background":true}
For reconstruction use UNIT from a successful olangc machine-unit run. REPLAY_SHA256 is the digest of UNIT/selection.json recorded as replay_selection.identity.sha256 in the trusted UNIT/report.json. Keep configured.s and all selected syntax, unit and body inventories in place.
  o tool ocorec UNIT/configured.s --input-kind configured-assembly --assembly-selection UNIT/selection.json --assembly-selection-sha256 REPLAY_SHA256 --target riscv64-unknown-none --emit machine-unit -o REPLAY.json
  ostadix-mcp-client --background --cli ocorec UNIT/configured.s --input-kind configured-assembly --assembly-selection UNIT/selection.json --assembly-selection-sha256 REPLAY_SHA256 --target riscv64-unknown-none --emit machine-unit -o REPLAY.json
  o_cli {"command":"ocorec","args":["UNIT/configured.s","--input-kind","configured-assembly","--assembly-selection","UNIT/selection.json","--assembly-selection-sha256","REPLAY_SHA256","--target","riscv64-unknown-none","--emit","machine-unit","-o","REPLAY.json"],"background":true}
Compare REPLAY.json unit and verification with the decoded typed_unit bytes in UNIT/machine-unit.json and verification in UNIT/report.json respectively. Qualification remains false. No target code runs.

The kernel command is scripts/o-kernel.sh, equivalent to o kernel. Its explicit help lists doctor/build/image/boot/console/smoke/gates, media/ISO/capacity-ISO creation and inspection, hosted-live release/smoke, Ventoy installation, physical media writing and challenged boot observations. Run lengthy QEMU/build tasks as independent jobs; interactive console requires stdin/PTY support. Keep existing native confirmation-token contracts for concrete media operations.
The foreign-kernel-lab command owns catalogued foreign guest acquisition/run/evidence. The ubuntu_vm backend (alias ubuntu) is a separate hosted backend; do not invent a universal o vm command. A hosted foreign guest is distinct from O-core native governance, hardware virtualization and physical boot qualification.
Build, artifact digest, QEMU/menu boot, physical boot and device support are separate evidence. Read docs/OSTADIX_BOOT.md, docs/OCORE.md and docs/FOREIGN_KERNEL_LAB.md for the current bounded profiles."#;

const LIVE_GUIDE: &str = r#"Live Worlds, signed information and retained evidence
o-live-host pack verifies an explicit manifest/payload; install stores it in immutable CAS; activate/upgrade/rollback manage healthy generations. invoke/compose call active services, restart changes one service, and status reconstructs/health-checks the active set. These are native lifecycle operations with explicit state directories and policy arguments.
ogit diff-semantic compares two sources. ogit demo semantic-receipt (also bare o receipt) executes a demonstration and writes receipts; it is not passive receipt inspection. o-cli inspect/explain examine retained execution, and computation binds canonical semantic-custody artifacts.
o-info init/keygen/record/verify/import/head manages signed public information packs and immutable snapshots. Record requires an explicit acknowledgement of public data. o-registry manages signed node profiles; see mesh guide.
release-evidence validates manifest-backed evidence. Distinguish descriptive records, verified bytes, signatures, successful local execution and remote/hardware qualification. Preserve exact source/runtime/graph/attempt identities and failed outcomes; do not promote a package inventory to executable dependency-closure proof."#;

const CAPACITY_GUIDE: &str = r#"Absorbed capacity and exact activation
The capacity command runs scripts/ostadix_capacity.py, equivalent to o capacity. Use --state and --catalog before its subcommand where required by argparse. inspect PACKAGE examines catalog metadata; install PACKAGE installs its exact dependency closure. list/show/verify/status distinguish installed blobs from active generations and qualified evidence.
plan REFERENCES creates an exact revision-bound activation plan; apply PLAN performs the native compare-and-swap activation; rollback swaps retained generations. gc --dry-run reports unreachable objects without deletion. Canonical source overrides, aliases and license arguments remain accessible through argv.
Catalog: evidence/absorbed_capacity_catalog.toml; contract: docs/ABSORBED_CAPACITY.md. Package names or an active catalog generation do not prove every guest booted, dependencies are universally hermetic, or physical hardware was qualified. Use kernel/foreign-kernel-lab workflows to obtain the corresponding concrete evidence."#;

const DEVICE_GUIDE: &str = r#"Android and device access
Use ostadix-device, also routed by o device. Inspect its current --help and subcommand help for status/doctor, device/root/prime and deployment operations. Pass complete canonical arguments and an explicit environment/cwd through the command runner.
Source availability on macOS/Linux does not prove Android/Termux runtime readiness or connected-device state. Locate the actual device, transport and tool requirements with native status/doctor before executing the intended device workflow. Keep managed jobs for interactive/long-lived processes and report the actual substrate tested."#;

const RETURNS_GUIDE: &str = r##"O-value returns for fresh Python blocks
Put `# ostadix: returns-v1` on the first line of the complete .O document. Use a fresh python^(...)_python block inside O^(...)_O. Other guest languages are outside this profile. In particular, JavaScript can interpret the same text as indexing and XOR.
Prefer $[x]^(expr)^$[x] and match the name exactly. The compact $[x]^{expr}_$ has the same meaning. Both export a snapshot for later O siblings to read as $x. The anonymous $^{expr}_$ selects the block result for an enclosing let.
Each reached expression runs once and yields its original value in place. Execution continues. The last completed capture per destination wins. A named expression that never runs binds Null. If no anonymous expression runs, the usual block result applies.
Read exports after successful block completion. MCP returns the document result. To include the exports, finish the O sequence with python^([$total, $distance, $copy])_python as in the probe.
Check the selected runtime before sending real work. Look up the returns-v1 recipe in o_capabilities(query="returns") or o capabilities returns --json. Pass its mcp.arguments unchanged to o_execute. Require success and an O list of integers [14, 7, 7]. The catalog, a parse check and a plan alone cannot establish runtime support.
For an older runtime, use an ordinary pair such as let trip = python^((["A", "C", "B"], 7))_python and unpack with route, distance = $trip in the next Python block. Choose the fallback before dispatch. Never replay work whose effects may have occurred."##;

const AGENTS_GUIDE: &str = r#"Agent integration and development tools
Before using O-value returns, read o_guide(topic="returns") and find the compatibility probe with o_capabilities(query="returns").
The MCP catalog, named-command runner and embedded workflow guides are client-independent; they cover all declared main-repository Cargo binaries plus canonical dispatcher/kernel/capacity, setup, foreign-kernel/rootfs/evidence scripts and the LSP. Tools accept complete native argv rather than a permanently narrowed subset of flags. Treat source capability descriptions and installed executable support as separate states.
Use setup as the canonical setup.sh entry for dependency checks or complete installs/builds. Prefer explicit help to discover current platform options. Preserve active development, uncommitted files and configured worker capacity; use isolated builds when required. The caller owns installation/publication decisions, and the MCP must not perform them while merely discovering capabilities.
ostadix-lsp launches tools/lsp/server.py with the repository venv when available, else python3. Its pygls/lsprotocol dependencies are not checked by catalog discovery. It speaks LSP over stdin/stdout, so use an actual protocol client; --help is not supported. Notebook similarly requires an explicit persistent process.
After rebuilding MCP or changing client registrations, a running client may retain its old server process and tool schemas until reconnect/restart. A successful isolated test does not establish that every already-running agent has refreshed."#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "ostadix-shared-catalog-{}-{nonce}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn every_declared_cargo_binary_has_exact_catalog_coverage() {
        let manifest = include_str!("../Cargo.toml");
        let binaries: BTreeSet<&str> = manifest
            .split("[[bin]]")
            .skip(1)
            .filter_map(|block| {
                block.lines().find_map(|line| {
                    line.strip_prefix("name = \"")
                        .and_then(|name| name.strip_suffix('"'))
                })
            })
            .collect();
        let listed: BTreeSet<&str> = COMMANDS
            .iter()
            .filter(|entry| matches!(entry.launch, Launch::Binary))
            .map(|entry| entry.id)
            .collect();
        assert_eq!(listed, binaries);
        assert_eq!(listed.len(), 15);
    }

    #[test]
    fn command_references_only_offer_declared_help_and_keep_workflows_unchanged() {
        for topic in
            GUIDE_TOPICS
                .iter()
                .copied()
                .chain(["eval", "o check", "runtime-report", "wasm"])
        {
            assert_eq!(
                guide_response(topic),
                Some(json!({"topic":topic, "guide":guide(topic).unwrap()}))
            );
        }
        for entry in COMMANDS {
            let id = entry.id;
            let reply = guide_response(id).unwrap();
            if let Some(text) = guide(id) {
                assert_eq!(reply["guide"], text);
                continue;
            }
            assert_eq!(reply["command"], id);
            assert_eq!(reply["guide_topic"], entry.guide);
            assert_eq!(reply["docs"], json!(entry.docs));
            assert_eq!(
                reply["follow_up"],
                json!({"tool":"o_guide","arguments":{"topic":entry.guide}})
            );
            let text = reply["guide"].as_str().unwrap();
            assert!(text.contains(entry.summary));
            assert!(text.contains(&format!("o guide {}", entry.guide)));
            if entry.help {
                assert_eq!(reply["help"]["human"], format!("o tool {id} --help"));
                assert!(text.contains(&format!(r#"o_cli {{"command":"{id}","args":["--help"]}}"#)));
                assert_eq!(
                    reply["help"]["mcp"],
                    json!({"tool":"o_cli","arguments":{"command":id,"args":["--help"]}})
                );
            } else {
                assert!(reply["help"].is_null());
                assert!(!text.contains(&format!("o tool {id} --help")));
            }
        }
        for invalid in [
            "ocorec --help",
            "OCOREC",
            "tools/lsp/server.py",
            "ocorec\n",
            "",
        ] {
            assert!(guide_response(invalid).is_none(), "{invalid:?}");
        }
    }

    #[test]
    fn unknown_guide_hints_offer_only_static_read_only_destinations() {
        for (input, expected) in [
            ("muls", "musl"),
            ("compielr", "compiler"),
            ("complier", "compiler"),
            ("compiller", "compiler"),
            ("compier", "compiler"),
            ("compilor", "compiler"),
            ("musl-wccsmp", "musl-wcscmp"),
            ("MUSL_WCSCMP", "musl-wcscmp"),
            ("musl wcscmp", "musl-wcscmp"),
            (" CHEcK ", "check"),
        ] {
            assert!(guide_response(input).is_none());
            assert_eq!(guide_suggestions(input), [expected], "{input}");
            assert!(guide_response(expected).is_some());
        }
        assert_eq!(
            guide_suggestions("glibc-jump-sm"),
            ["glibc-jump-asm", "glibc-jump-sme"]
        );
        for invalid in [
            "",
            "oo",
            "ocorec --help",
            "musl;run",
            "musl\n",
            "müsl",
            &"m".repeat(129),
        ] {
            assert!(guide_suggestions(invalid).is_empty(), "{invalid:?}");
        }
        assert!(!one_edit(b"abc", b"abc"));
        assert!(!one_edit(b"abc", b"cba"));
        assert!(!one_edit(b"abc", b"abcde"));
    }

    #[test]
    fn catalog_ids_are_unique_and_all_guides_exist() {
        let ids: BTreeSet<&str> = COMMANDS.iter().map(|entry| entry.id).collect();
        assert_eq!(ids.len(), COMMANDS.len());
        for entry in COMMANDS {
            assert!(
                guide(entry.guide).is_some(),
                "missing guide for {}",
                entry.id
            );
            assert!(!entry.docs.is_empty());
        }
        for topic in GUIDE_TOPICS {
            assert!(guide(topic).is_some());
        }
        assert!(guide("unknown-topic").is_none());
    }

    #[test]
    fn configured_assembly_discovery_pairs_pinned_syntax_and_reconstruction_jobs() {
        for (id, query, command, topic) in [
            ("assembly-syntax", "assembly-syntax", "ocorec", "core"),
            ("machine-unit", "machine-unit", "olangc", "compiler"),
            ("machine-unit-replay", "machine-unit", "ocorec", "core"),
        ] {
            let found = catalog(Path::new("."), Some(query));
            assert!(found["commands"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["id"] == command && r["guide_topic"] == topic));
            let row = found["recipes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == id)
                .unwrap();
            assert_eq!(row["guide_topic"], topic);
            assert_eq!(row["mcp"]["tool"], "o_cli");
            let args = &row["mcp"]["arguments"];
            assert_eq!(args["command"], command);
            assert_eq!(args["background"], true);
            let tokens = args["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap())
                .collect::<Vec<_>>();
            let expected = match id {
                "assembly-syntax" => {
                    "OWNER/selection.json --assembly-selection-sha256 SOURCE_SHA256"
                }
                "machine-unit" => "--native-isa riscv64 --native-runtime-source OWNER",
                _ => "UNIT/selection.json --assembly-selection-sha256 REPLAY_SHA256",
            };
            let text = tokens.join(" ");
            assert!(text.contains(expected));
            let workflow = guide(topic).unwrap();
            assert_eq!(row["human"], format!("o tool {command} {text}"));
            assert!(workflow.contains(row["human"].as_str().unwrap()));
            assert!(workflow.contains(&format!("--background --cli {command} {text}")));
            assert!(workflow
                .lines()
                .filter_map(|line| line.trim().strip_prefix("o_cli "))
                .any(|line| serde_json::from_str::<Value>(line).ok().as_ref() == Some(args)));
        }
        assert!(guide("core")
            .unwrap()
            .contains("replay_selection.identity.sha256"));
        assert!(guide("compiler")
            .unwrap()
            .contains("verification.unresolved_rv64_continuations"));
    }

    #[test]
    fn glibc_recipe_requires_a_prior_report_digest_and_separates_help() {
        let command = "glibc-jump-rv64-recipe";
        let found = catalog(Path::new("."), Some("rv64 recipe syntax.json"));
        for key in ["commands", "recipes"] {
            let row = found[key]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == command)
                .unwrap();
            assert_eq!(row["guide_topic"], "compiler");
            if key == "recipes" {
                assert_eq!(row["human"], format!("o tool {command} --help"));
                assert_eq!(
                    row["mcp"],
                    json!({"tool":"o_cli","arguments":{"command":command,"args":["--help"]}})
                );
            }
        }
        let workflow = guide("compiler").unwrap();
        let args = [
            "--syntax",
            "INSPECTION/syntax.json",
            "--syntax-sha256",
            "REPORT_SHA256",
            "--output",
            "RECIPE.json",
        ];
        for prefix in ["o tool", "ostadix-mcp-client --background --cli"] {
            assert!(workflow.contains(&format!("{prefix} {command} {}", args.join(" "))));
        }
        let expected = json!({"command":command,"args":args,"background":true});
        assert!(workflow
            .lines()
            .filter_map(|line| line.trim().strip_prefix("o_cli "))
            .any(|line| serde_json::from_str::<Value>(line).ok().as_ref() == Some(&expected)));
    }

    #[test]
    fn frontend_diagnostic_guide_uses_one_explicit_build_for_both_clients() {
        let found = catalog(Path::new("."), Some("frontend-diagnostic"));
        let row = found["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "frontend-diagnostic")
            .unwrap();
        let args = "--native-runtime --native-runtime-output frontend-diagnostic RECIPE.json --native-isa LLVM_TARGET --native-runtime-source CHECKOUT -o NEW_DIR";
        let required = json!({"command":"olangc","args":args.split_whitespace().collect::<Vec<_>>(),"background":true});
        assert_eq!(row["mcp"], json!({"tool":"o_cli","arguments":required}));
        assert_eq!(row["human"], format!("o tool olangc {args}"));
        let workflow = guide("compiler").unwrap();
        for prefix in ["o tool", "ostadix-mcp-client --background --cli"] {
            assert!(workflow
                .lines()
                .any(|line| line.trim() == format!("{prefix} olangc {args}")));
        }
        assert!(workflow
            .lines()
            .filter_map(|line| line.trim().strip_prefix("o_cli "))
            .any(|line| serde_json::from_str::<Value>(line).ok().as_ref() == Some(&required)));
    }

    #[test]
    fn source_profiles_expose_the_same_runtime_check_help_on_both_interfaces() {
        for query in ["lua runtime", "chibicc lowering"] {
            let found = catalog(Path::new("."), Some(query));
            let command = found["commands"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["id"] == "runtime-check")
                .unwrap();
            let recipe = found["recipes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["id"] == command["id"])
                .unwrap();
            assert_eq!(recipe["human"], "o tool runtime-check --help");
            assert_eq!(
                recipe["mcp"],
                json!({"tool":"o_cli","arguments":{"command":"runtime-check","args":["--help"]}})
            );
            assert!(guide("compiler")
                .unwrap()
                .contains(recipe["human"].as_str().unwrap()));
        }
    }

    #[test]
    fn readmit_unit_discovery_pairs_help_with_a_background_diagnostic() {
        let guide = guide("compiler").unwrap();
        for query in ["readmit-unit", "LLVM unit"] {
            let found = catalog(Path::new("."), Some(query));
            assert!(found["commands"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["id"] == "runtime-check"));
            let recipe = found["recipes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == "readmit-unit")
                .unwrap();
            assert_eq!(recipe["human"], "o runtime-check readmit-unit --help");
            assert_eq!(
                recipe["mcp"],
                json!({"tool":"o_cli","arguments":{"command":"runtime-check","args":["readmit-unit","--help"]}})
            );
            assert!(guide.contains(recipe["human"].as_str().unwrap()));
        }
        assert!(guide.contains(r#""NEW_DIR","--json"],"background":true"#));
        assert!(guide.contains("UNQUALIFIED_RUNTIME"));
    }

    #[test]
    fn glibc_provider_help_is_available_to_humans_and_agents() {
        for query in ["cxa-providers", "glibc provider", "__cxa_atexit"] {
            let found = catalog(Path::new("."), Some(query));
            let recipe = found["recipes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == "cxa-providers")
                .unwrap();
            assert_eq!(recipe["human"], "o cxa-providers --help");
            assert_eq!(
                recipe["mcp"]["arguments"],
                json!({"command":"cxa-providers","args":["--help"]})
            );
        }
        let guide = guide("compiler").unwrap();
        assert!(guide.contains("o cxa-providers --readmission"));
        assert!(guide.contains("INVENTORIED leaves the providers unresolved"));
    }

    #[test]
    fn lua_provider_stage_pairs_safe_help_with_the_full_background_check() {
        let command = "lua-provider-stage";
        for query in [command, "Lua provider stage", "ldo.c returns_twice"] {
            let found = catalog(Path::new("."), Some(query));
            for kind in ["commands", "recipes"] {
                let row = found[kind]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["id"] == command)
                    .unwrap();
                assert_eq!(row["guide_topic"], "compiler");
                if kind == "commands" {
                    assert_eq!(row["help_args"], json!(["--help"]));
                    assert_eq!(
                        row["program"],
                        "tools/ocore-runtime/lua/test_provider_stage.py"
                    );
                } else {
                    assert_eq!(row["human"], "o lua-provider-stage --help");
                    assert_eq!(
                        row["mcp"],
                        json!({"tool":"o_cli","arguments":{"command":command,"args":["--help"]}})
                    );
                }
            }
        }
        let guide = guide("compiler").unwrap();
        let args = [
            "--report",
            "RUN/report.json",
            "--olangc",
            "BIN/olangc",
            "--output",
            "NEW_DIR",
        ];
        for prefix in ["o", "ostadix-mcp-client --background --cli"] {
            assert!(guide.contains(&format!("{prefix} {command} {}", args.join(" "))));
        }
        let expected = json!({"command":command,"args":args,"background":true});
        assert!(guide
            .lines()
            .filter_map(|line| line.trim().strip_prefix("o_cli "))
            .any(|line| serde_json::from_str::<Value>(line).ok().as_ref() == Some(&expected)));
        assert!(guide.contains("o lua-provider-stage --help"));
        assert!(guide.contains("nonlocal_control_candidates"));
        assert!(guide.contains("TARGET/product/provider-group.json"));
        assert!(guide.contains(r#"o_cli {"command":"lua-provider-stage","args":["--help"]}"#));
        assert!(guide.contains("Exit 0 with RETURNS_TWICE_BLOCKED"));
        assert!(guide.contains("NEW_DIR/validation.json"));
        assert!(guide.contains("Lua acceptance remains RED"));
    }

    #[test]
    fn lua_frames_discovery_keeps_help_separate_from_the_compiler_job() {
        for query in [
            "lua-frames",
            "Lua jump frames",
            "ldo.c",
            "setjmp buffer layout",
        ] {
            let found = catalog(Path::new("."), Some(query));
            for kind in ["commands", "recipes"] {
                let row = found[kind]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["id"] == "lua-frames")
                    .unwrap();
                assert_eq!(row["guide_topic"], "compiler");
                if kind == "recipes" {
                    assert_eq!(row["human"], "o lua-frames --help");
                    assert_eq!(
                        row["mcp"],
                        json!({"tool":"o_cli","arguments":{"command":"lua-frames","args":["--help"]}})
                    );
                }
            }
        }
        let guide = guide("compiler").unwrap();
        assert!(guide.contains("o lua-frames RUN --output NEW_DIR"));
        assert!(guide.contains(
            r#""command":"lua-frames","args":["RUN","--output","NEW_DIR"],"background":true"#
        ));
    }

    #[test]
    fn glibc_jump_discovery_opens_help_and_explains_partial_results() {
        for query in ["glibc-jumps", "glibc longjmp", "sigjmp.c", "setjmp"] {
            let found = catalog(Path::new("."), Some(query));
            for kind in ["commands", "recipes"] {
                let entry = found[kind]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["id"] == "glibc-jumps")
                    .unwrap();
                assert_eq!(entry["guide_topic"], "compiler");
                if kind == "recipes" {
                    assert_eq!(entry["human"], "o glibc-jumps --help");
                    assert_eq!(
                        entry["mcp"],
                        json!({"tool":"o_cli","arguments":{"command":"glibc-jumps","args":["--help"]}})
                    );
                }
            }
        }
        let guide = guide("compiler").unwrap();
        assert!(guide.contains("o glibc-jumps --provider"));
        assert!(guide.contains("jumps.json"));
        assert!(guide.contains("selected_units_readmitted"));
    }

    #[test]
    fn configured_jump_assembly_pairs_capture_and_syntax_checks() {
        let guide = guide("compiler").unwrap();
        for (command, program, arguments) in [
            (
                "glibc-jump-asm",
                "probe_glibc_jump_asm.py",
                "--provider provider.json --tools tools.json --host-archives HOST --cross-archives CROSS --output CAPTURE",
            ),
            (
                "glibc-jump-syntax",
                "check_glibc_jump_syntax.py",
                "--jump-asm CAPTURE/jump-asm.json --ocorec BIN/ocorec --ocorec-sha256 SHA256 --output INSPECTION",
            ),
        ] {
            for query in [command, "glibc jump assembly", "setjmp.S", "jump-asm.json"] {
                let results = catalog(Path::new("."), Some(query));
                for kind in ["commands", "recipes"] {
                    let row = results[kind]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|row| row["id"] == command)
                        .unwrap();
                    assert_eq!(row["guide_topic"], "compiler");
                    if kind == "commands" {
                        assert_eq!(row["program"], format!("tools/ocore-runtime/c-compiler/{program}"));
                        assert_eq!(row["help_args"], json!(["--help"]));
                    } else {
                        assert_eq!(row["human"], format!("o {command} --help"));
                        assert_eq!(row["mcp"], json!({"tool":"o_cli","arguments":{"command":command,"args":["--help"]}}));
                    }
                }
            }
            for prefix in ["o", "ostadix-mcp-client --background --cli"] {
                let expected = format!("{prefix} {command} {arguments}");
                assert!(guide.lines().any(|line| line.trim() == expected));
            }
            let args: Vec<_> = arguments.split_whitespace().collect();
            let expected = json!({"command":command,"args":args,"background":true});
            assert!(guide
                .lines()
                .filter_map(|line| line.trim().strip_prefix("o_cli "))
                .any(|line| serde_json::from_str::<Value>(line).ok().as_ref() == Some(&expected)));
        }
        assert!(guide.contains("three ASSEMBLY_CAPTURED lanes"));
        assert!(guide.contains("INSPECTION/syntax.json"));
        assert!(guide.contains("Neither step admits providers or runs target code"));
    }

    #[test]
    fn catalog_only_jump_checks_pair_help_and_background_jobs() {
        let workflow = guide("compiler").unwrap();
        let capture = "CAPTURE/jump-asm.json";
        for (command, query, script, args, schema) in [
            (
                "lua-handlers",
                "nested Lua handlers",
                "check_lua_handlers.py",
                vec![
                    "--report",
                    "RUN/report.json",
                    "--require-resume-flow",
                    "--output",
                    "HANDLERS",
                ],
                "ostadix.lua-nested-handlers/v1",
            ),
            (
                "lua-handlers",
                "nested Lua handlers",
                "check_lua_handlers.py",
                vec![
                    "--report",
                    "RUN/report.json",
                    "--require-rewind",
                    "--rv64-jumps",
                    "CROSS_UNWIND/jumps.json",
                    "--jump-asm",
                    "CAPTURE/jump-asm.json",
                    "--rv64-save-selection",
                    "PAIR/setjmp/unit/selection.json",
                    "--rv64-save-sha256",
                    "SAVE_SHA256",
                    "--rv64-restore-selection",
                    "PAIR/__longjmp/unit/selection.json",
                    "--rv64-restore-sha256",
                    "RESTORE_SHA256",
                    "--output",
                    "PAIRED_GUEST",
                ],
                "HOSTED_MATCH",
            ),
            (
                "glibc-jump-aarch64-save-recipe",
                "AArch64 setjmp save recipe",
                "aarch64_setjmp_recipe.py",
                vec![
                    "--syntax",
                    "INSPECTION/syntax.json",
                    "--syntax-sha256",
                    "REPORT_SHA256",
                    "--output",
                    "ARM_SAVE.json",
                ],
                "ocore-native-assembly-unit-recipe-v1",
            ),
            (
                "glibc-jump-aarch64-restore-recipe",
                "AArch64 __longjmp restore recipe",
                "aarch64_longjmp_recipe.py",
                vec![
                    "--syntax",
                    "INSPECTION/syntax.json",
                    "--syntax-sha256",
                    "REPORT_SHA256",
                    "--output",
                    "ARM_RESTORE.json",
                ],
                "ocore-native-assembly-unit-recipe-v1",
            ),
            (
                "glibc-jump-aarch64-sigjmp",
                "AArch64 sigjmp.c QEMU",
                "aarch64_sigjmp_compare.py",
                vec![
                    "--jump-asm",
                    capture,
                    "--jumps",
                    "CROSS_UNWIND/jumps.json",
                    "--output",
                    "ARM_GUEST",
                ],
                "ostadix.aarch64-sigjmp-comparison/v1",
            ),
            (
                "glibc-jump-rv64-restore",
                "RV64 longjmp.c QEMU",
                "rv64_longjmp_compare.py",
                vec![
                    "--jump-asm",
                    capture,
                    "--jumps",
                    "CROSS_UNWIND/jumps.json",
                    "--output",
                    "RESTORE_GUEST",
                ],
                "ostadix.rv64-longjmp-comparison/v1",
            ),
            (
                "glibc-jump-rv64-roundtrip",
                "RV64 roundtrip QEMU",
                "rv64_jmp_roundtrip.py",
                vec![
                    "--jump-asm",
                    capture,
                    "--jumps",
                    "CROSS_UNWIND/jumps.json",
                    "--output",
                    "ROUNDTRIP_GUEST",
                ],
                "ostadix.rv64-jmp-roundtrip/v1",
            ),
            (
                "glibc-jump-rv64-pair",
                "RV64 save restore pair replay",
                "rv64_jump_pair.py",
                vec![
                    "--syntax",
                    "INSPECTION/syntax.json",
                    "--syntax-sha256",
                    "REPORT_SHA256",
                    "--jump-asm",
                    capture,
                    "--jump-asm-sha256",
                    "CAPTURE_SHA256",
                    "--gnu-objects",
                    "--output",
                    "PAIR",
                ],
                "ostadix.rv64-jump-pair/v1",
            ),
            (
                "glibc-jump-rv64-save-recipe",
                "RV64 setjmp gnu-elf-transfers syntax.json",
                "rv64_setjmp_recipe.py",
                vec![
                    "--syntax",
                    "INSPECTION/syntax.json",
                    "--syntax-sha256",
                    "REPORT_SHA256",
                    "--output",
                    "SAVE.json",
                ],
                "ocore-native-assembly-unit-recipe-v1",
            ),
            (
                "glibc-jump-rv64-save-recipe",
                "RV64 setjmp GNU object jump-asm.json",
                "rv64_setjmp_recipe.py",
                vec![
                    "--syntax",
                    "INSPECTION/syntax.json",
                    "--syntax-sha256",
                    "REPORT_SHA256",
                    "--jump-asm",
                    capture,
                    "--jump-asm-sha256",
                    "CAPTURE_SHA256",
                    "--output",
                    "SAVE.json",
                ],
                "ocore-gnu-rv64-save-object-observation-v1",
            ),
            (
                "glibc-jump-rv64-edge",
                "RV64 static save edge",
                "rv64_save_edge.py",
                vec![
                    "--pair",
                    "PAIR/pair.json",
                    "--pair-sha256",
                    "PAIR_SHA256",
                    "--jumps",
                    "CROSS_UNWIND/jumps.json",
                    "--jumps-sha256",
                    "JUMPS_SHA256",
                    "--output",
                    "EDGE",
                ],
                "ostadix.rv64-save-edge/v1",
            ),
            (
                "glibc-jump-rv64-edge",
                "RV64 longjmp.c restore edge",
                "rv64_save_edge.py",
                vec![
                    "--pair",
                    "PAIR/pair.json",
                    "--pair-sha256",
                    "PAIR_SHA256",
                    "--jumps",
                    "CROSS_UNWIND/jumps.json",
                    "--jumps-sha256",
                    "JUMPS_SHA256",
                    "--with-restore",
                    "--output",
                    "BOTH_EDGES",
                ],
                "ostadix.rv64-save-restore-edges/v1",
            ),
            (
                "glibc-jump-rv64-sigjmp",
                "RV64 sigjmp.c QEMU __GI___sigprocmask",
                "rv64_sigjmp_compare.py",
                vec![
                    "--jumps",
                    "CROSS_UNWIND/jumps.json",
                    "--jump-asm",
                    capture,
                    "--reference",
                    "SAVE_GUEST/reference.json",
                    "--output",
                    "SIGJMP",
                ],
                "ostadix.rv64-sigjmp-comparison/v1",
            ),
            (
                "glibc-jump-rv64-save",
                "RV64 setjmp QEMU __sigjmp_save",
                "rv64_setjmp_oracle.py",
                vec!["--jump-asm", capture, "--output", "SAVE_GUEST"],
                "ostadix.rv64-setjmp-reference/v1",
            ),
            (
                "glibc-jump-rv64-save-check",
                "RV64 setjmp GNU QEMU",
                "rv64_save_compare.py",
                vec![
                    "--selection",
                    "SAVE_UNIT/selection.json",
                    "--selection-sha256",
                    "SELECTION_SHA256",
                    "--reference",
                    "SAVE_GUEST/reference.json",
                    "--reference-sha256",
                    "REFERENCE_SHA256",
                    "--ocorec",
                    "BIN/ocorec",
                    "--output",
                    "SAVE_CHECK",
                ],
                "ostadix.rv64-context-save-comparison/v1",
            ),
            (
                "glibc-jump-rv64-recipe",
                "RV64 GNU object jump-asm.json",
                "rv64_longjmp_recipe.py",
                vec![
                    "--syntax",
                    "INSPECTION/syntax.json",
                    "--syntax-sha256",
                    "REPORT_SHA256",
                    "--jump-asm",
                    capture,
                    "--jump-asm-sha256",
                    "CAPTURE_SHA256",
                    "--output",
                    "RECIPE.json",
                ],
                "ocore-gnu-rv64-restore-object-observation-v1",
            ),
            (
                "glibc-jump-sme",
                "AArch64 SME ZA QEMU",
                "aarch64_sme_oracle.py",
                vec!["--jump-asm", capture, "--output", "SME"],
                "aarch64-sme-probe/v1",
            ),
        ] {
            let found = catalog(Path::new("."), Some(query));
            let row = |key: &str| {
                found[key]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["id"] == command)
                    .unwrap()
            };
            assert_eq!(row("commands")["guide_topic"], "compiler");
            assert_eq!(
                row("commands")["program"],
                format!(
                    "tools/ocore-runtime/{}/{script}",
                    if command == "lua-handlers" {
                        "lua"
                    } else {
                        "c-compiler"
                    }
                )
            );
            assert_eq!(row("commands")["help_args"], json!(["--help"]));
            assert_eq!(row("recipes")["human"], format!("o tool {command} --help"));
            assert_eq!(
                row("recipes")["mcp"],
                json!({"tool":"o_cli","arguments":{"command":command,"args":["--help"]}})
            );
            for prefix in ["o tool", "ostadix-mcp-client --background --cli"] {
                let expected = format!("{prefix} {command} {}", args.join(" "));
                assert!(workflow.lines().any(|line| line.trim() == expected));
            }
            let expected = json!({"command":command,"args":args,"background":true});
            assert!(workflow
                .lines()
                .filter_map(|line| line.trim().strip_prefix("o_cli "))
                .any(|line| serde_json::from_str::<Value>(line).ok().as_ref() == Some(&expected)));
            assert!(workflow.contains(schema));
        }
        assert!(workflow.contains("gnu_rv64_object in UNIT/report.json"));
        assert!(workflow.contains("Only GNU code runs under emulation"));
    }

    #[test]
    fn rv64_save_reconstruction_uses_the_setjmp_owner_and_reports_open_transfers() {
        let workflow = guide("compiler").unwrap();
        let args = [
            "--native-runtime",
            "--native-runtime-output",
            "machine-unit",
            "SAVE.json",
            "--native-isa",
            "riscv64",
            "--native-runtime-source",
            "INSPECTION/riscv64-lp64d/setjmp",
            "-o",
            "SAVE_UNIT",
        ];
        for prefix in ["o tool", "ostadix-mcp-client --background --cli"] {
            let expected = format!("{prefix} olangc {}", args.join(" "));
            assert!(workflow.lines().any(|line| line.trim() == expected));
        }
        let expected = json!({"command":"olangc","args":args,"background":true});
        assert!(workflow
            .lines()
            .filter_map(|line| line.trim().strip_prefix("o_cli "))
            .any(|line| serde_json::from_str::<Value>(line).ok().as_ref() == Some(&expected)));
        assert!(workflow.contains("verification.unresolved_rv64_transfers"));
        assert!(workflow.contains("gnu_rv64_object in SAVE_UNIT/report.json"));
        assert!(workflow.contains(concat!(
            "OCORE_RV64_SAVE_REPORT=\"$PWD/SAVE_GUEST/reference.json\" OCORE_RV64_SAVE_SHA256=SHA256 ",
            "cargo test --locked -p ostadix-api --lib -- --ignored --exact ",
            "ocore::native_machine_asm_unit::rv64_save::inspect_rv64_glibc_setjmp --nocapture"
        )));
    }

    #[test]
    fn jump_observations_pair_background_calls_with_explicit_pinned_replay() {
        let guide = guide("compiler").unwrap();
        for (command, program, query, output, report, digest, test) in [
            (
                "glibc-jump-csel",
                "aarch64_csel_oracle.py",
                "AArch64 CSEL replay",
                "CSEL",
                "OCORE_AARCH64_CSEL_REPORT=\"$PWD/CSEL/report.json\"",
                "OCORE_AARCH64_CSEL_REPORT_SHA256",
                "native_machine_lift_aarch64::tests::csel_oracle::replay_pinned_aarch64_csel_observations",
            ),
            (
                "glibc-jump-rv64",
                "rv64_longjmp_oracle.py",
                "RV64 longjmp replay",
                "RV64",
                "OCORE_RV64_LONGJMP_REPORT=\"$PWD/RV64/reference.json\"",
                "OCORE_RV64_LONGJMP_SHA256",
                "native_machine_asm_unit::rv64_longjmp::inspect_rv64_glibc_longjmp",
            ),
        ] {
            for query in [command, query, "glibc longjmp QEMU", "jump-asm.json"] {
                let results = catalog(Path::new("."), Some(query));
                let entry = |kind: &str| {
                    results[kind].as_array().unwrap().iter().find(|row| row["id"] == command).unwrap()
                };
                assert_eq!(entry("commands")["guide_topic"], "compiler");
                assert_eq!(entry("commands")["program"], format!("tools/ocore-runtime/c-compiler/{program}"));
                assert_eq!(entry("commands")["help_args"], json!(["--help"]));
                assert_eq!(entry("recipes")["human"], format!("o {command} --help"));
                assert_eq!(entry("recipes")["mcp"], json!({"tool":"o_cli","arguments":{"command":command,"args":["--help"]}}));
            }
            let args = ["--jump-asm", "CAPTURE/jump-asm.json", "--output", output];
            for prefix in ["o", "ostadix-mcp-client --background --cli"] {
                let expected = format!("{prefix} {command} {}", args.join(" "));
                assert!(guide.lines().any(|line| line.trim() == expected));
            }
            let expected = json!({"command":command,"args":args,"background":true});
            assert!(guide.lines().filter_map(|line| line.trim().strip_prefix("o_cli "))
                .any(|line| serde_json::from_str::<Value>(line).ok().as_ref() == Some(&expected)));
            assert!(guide.contains(&format!("{report} {digest}=SHA256 cargo test --locked -p ostadix-api --lib -- --ignored --exact ocore::{test}")));
        }
        assert!(guide.contains("Require exit 0, OBSERVED and no failures"));
        assert!(guide.contains("do not qualify native execution"));
    }

    #[test]
    fn jump_trace_discovery_starts_with_help_and_marks_execution() {
        for query in [
            "glibc-jump-trace",
            "longjmp trace",
            "glibc QEMU",
            "glibc errno",
            "glibc unwind",
            "glibc cleanup",
            "glibc callback",
            "glibc cross errno",
            "glibc cross unwind",
            "glibc cross cleanup",
            "glibc cleanup callback",
            "jumps.json",
        ] {
            let found = catalog(Path::new("."), Some(query));
            for kind in ["commands", "recipes"] {
                let entry = found[kind]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["id"] == "glibc-jump-trace")
                    .unwrap();
                assert_eq!(entry["guide_topic"], "compiler");
                if kind == "recipes" {
                    assert_eq!(entry["human"], "o glibc-jump-trace --help");
                    assert_eq!(
                        entry["mcp"],
                        json!({"tool":"o_cli","arguments":{"command":"glibc-jump-trace","args":["--help"]}})
                    );
                }
            }
        }
        let guide = guide("compiler").unwrap();
        assert!(guide.contains("ostadix-mcp-client --cli glibc-jump-trace --help"));
        assert!(guide.contains("o glibc-jump-trace --jumps RUN/jumps.json"));
        assert!(guide.contains("--background --cli glibc-jump-trace"));
        assert!(guide.contains("--with-sigprocmask profile is incompatible"));
        assert!(guide.contains("o glibc-jump-trace --with-errno"));
        assert!(guide.contains("--cli glibc-jump-trace --with-unwind"));
        assert!(guide.contains(r#""args":["--with-unwind","--jumps","FIVE/jumps.json""#));
        assert!(guide.contains("o glibc-jump-trace --with-cleanup"));
        assert!(guide.contains("selected_units_readmitted stays false"));
        assert!(guide.contains("--cli glibc-jump-trace --with-cleanup"));
        assert!(guide.contains(r#""args":["--with-cleanup","--jumps","SIX/jumps.json""#));
        assert!(guide.contains("o glibc-jumps --with-cross-cleanup"));
        assert!(guide.contains("o glibc-jump-trace --with-cross-cleanup"));
        assert!(guide.contains("DYNAMIC_CALLBACK_BLOCKED"));
        assert!(guide.contains("selected_units_readmitted=false"));
        assert!(
            guide.contains(r#""args":["--with-cross-cleanup","--jumps","CROSS_SIX/jumps.json""#)
        );
        assert!(guide.contains("o glibc-jumps --with-cross-unwind"));
        assert!(guide.contains("o glibc-jump-trace --with-cross-unwind"));
        assert!(
            guide.contains(r#""args":["--with-cross-unwind","--jumps","CROSS_FIVE/jumps.json""#)
        );
        assert!(guide.contains("o glibc-jumps --with-cross-errno"));
        assert!(guide.contains("o glibc-jump-trace --with-cross-errno"));
        assert!(
            guide.contains(r#""args":["--with-cross-errno","--jumps","CROSS_BUILD/jumps.json""#)
        );
        assert!(guide.contains("MATCHED covers calls into inert providers"));
    }

    #[test]
    fn sighold_discovery_pairs_help_and_background_examples() {
        let found = catalog(Path::new("."), Some("glibc sighold"));
        let guide = guide("compiler").unwrap();
        for command in ["glibc-sighold", "glibc-sighold-trace"] {
            for kind in ["commands", "recipes"] {
                let entry = found[kind]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["id"] == command)
                    .unwrap();
                assert_eq!(entry["guide_topic"], "compiler");
                if kind == "recipes" {
                    assert_eq!(entry["human"], format!("o {command} --help"));
                    assert_eq!(
                        entry["mcp"]["arguments"],
                        json!({"command":command,"args":["--help"]})
                    );
                }
            }
            assert!(guide.contains(&format!("o {command} --help")));
            assert!(guide.contains(&format!(r#""command":"{command}","args":["#)));
        }
        assert!(guide.contains("STACK_GUARD_BLOCKED"));
        assert!(guide.contains("IMPORT_BLOCKED"));
    }

    #[test]
    fn signal_mask_guest_commands_pair_the_same_input_files() {
        let found = catalog(Path::new("."), Some("signal mask"));
        let guide = guide("compiler").unwrap();
        for command in ["glibc-sigmask-kernels", "glibc-sigmask-guests"] {
            for kind in ["commands", "recipes"] {
                assert!(found[kind]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|item| item["id"] == command));
            }
            let prefix = format!("  o {command} --linux-archive ");
            let human = guide
                .lines()
                .find(|line| line.starts_with(&prefix))
                .unwrap();
            let input: serde_json::Value = guide
                .lines()
                .filter_map(|line| line.strip_prefix("  o_cli "))
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .find(|args| args["command"] == command && args["background"] == true)
                .unwrap();
            assert_eq!(
                input["args"],
                json!(human.split_whitespace().skip(2).collect::<Vec<_>>())
            );
        }
        assert!(guide.contains("--kernels KERNELS/kernels.json --traces TRACE/traces.json"));
    }

    #[test]
    fn pthread_sigmask_discovery_pairs_help_and_background_arguments() {
        let generic = catalog(Path::new("."), Some("signal mask"));
        let found = catalog(Path::new("."), Some("glibc pthread_sigmask"));
        let guide = guide("compiler").unwrap();
        for command in ["glibc-pthread-sigmask", "glibc-pthread-sigmask-trace"] {
            assert!(generic["commands"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["id"] == command));
            for kind in ["commands", "recipes"] {
                let row = found[kind]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["id"] == command)
                    .unwrap();
                assert_eq!(row["guide_topic"], "compiler");
                if kind == "commands" {
                    assert_eq!(row["help_args"], json!(["--help"]));
                } else {
                    assert_eq!(row["human"], format!("o {command} --help"));
                    assert_eq!(
                        row["mcp"],
                        json!({"tool":"o_cli","arguments":{"command":command,"args":["--help"]}})
                    );
                }
            }
            assert!(guide.contains(&format!("o {command} --help")));
            let prefix = format!("o {command} --");
            let human = guide
                .lines()
                .map(str::trim)
                .find(|line| line.starts_with(&prefix) && !line.ends_with("--help"))
                .unwrap();
            let args: Vec<_> = human.split_whitespace().skip(2).collect();
            let expected = json!({"command":command,"args":args,"background":true});
            assert!(guide
                .lines()
                .filter_map(|s| s.trim().strip_prefix("o_cli "))
                .any(|line| serde_json::from_str::<Value>(line).ok().as_ref() == Some(&expected)));
        }
        assert!(guide.contains("--pthread-sigmask RUN/pthread-sigmask.json"));
        assert!(guide.contains("SIGNAL_PROVIDERS_BLOCKED"));
        assert!(guide.contains("profiles conflict, the trace remains BLOCKED"));
    }

    #[test]
    fn musl_discovery_pairs_help_and_explicit_jobs() {
        let text = guide("musl").unwrap();
        assert!(GUIDE_TOPICS.contains(&"musl"));
        assert!(guide("compiler").unwrap().contains("o guide musl"));
        for (name, query, script, flag) in [
            (
                "musl-abi",
                "musl function ABI",
                "check_function_abi.py",
                "--capture",
            ),
            (
                "musl-cookie",
                "musl fopencookie",
                "compare_cookie.py",
                "--ocorec",
            ),
            (
                "musl-errno",
                "musl errno",
                "compare_errno.py",
                "--ocorec-sha256",
            ),
            (
                "musl-fnmatch",
                "musl fnmatch",
                "compare_fnmatch.py",
                "--ocorec-sha256",
            ),
        ] {
            let found = catalog(Path::new("."), Some(query));
            let entry = |key: &str| {
                found[key]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["id"] == name)
                    .unwrap()
            };
            assert_eq!(entry("commands")["guide_topic"], "musl");
            assert_eq!(
                entry("commands")["program"],
                format!("tools/ocore-runtime/libc/{script}")
            );
            assert_eq!(entry("commands")["help_args"], json!(["--help"]));
            let recipe = entry("recipes");
            assert_eq!(recipe["guide_topic"], "musl");
            assert_eq!(recipe["human"], format!("o {name} --help"));
            let help = json!({"command": name, "args": ["--help"]});
            assert_eq!(recipe["mcp"], json!({"tool": "o_cli", "arguments": help}));
            let prefix = format!("o {name} ");
            let lines: Vec<_> = text.lines().map(str::trim).collect();
            let invocations: Vec<_> = lines
                .iter()
                .filter_map(|s| s.strip_prefix(&prefix))
                .collect();
            let providers = name == "musl-fnmatch";
            assert_eq!(invocations.len(), if providers { 3 } else { 2 });
            assert_eq!(invocations[0], "--help");
            let args: Vec<_> = invocations[1].split_whitespace().collect();
            assert!(args.contains(&flag) && args.contains(&"--output"));
            let paired: Vec<Value> = lines
                .iter()
                .filter_map(|line| line.strip_prefix("o_cli "))
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .filter(|call| call["command"] == name)
                .collect();
            let mut expected = vec![help, json!({"command":name,"args":args,"background":true})];
            if providers {
                assert!(!args.contains(&"--with-providers"));
                assert!(args.ends_with(&["--output", "FNMATCH"]));
                let mut variant = args;
                variant.insert(0, "--with-providers");
                *variant.last_mut().unwrap() = "PROVIDERS";
                assert_eq!(invocations[2], variant.join(" "));
                expected.push(json!({"command":name,"args":variant,"background":true}));
            }
            assert_eq!(paired, expected);
        }
        for detail in [
            "ABI_RECORDED",
            "--compare ABI",
            "--llvm-ir-sha256",
            "MATCHED",
            "changed callbacks",
            "fresh output directory",
            "job_id",
            "ERRNO/report.json",
            "FNMATCH/report.json",
            "C.UTF-8",
            "wrong locale and truncated input",
            "MODULE_MATCH",
            "REFERENCE_ONLY",
            "--reference-only",
            "QEMU user",
            "complete runtime qualification open",
        ] {
            assert!(text.contains(detail), "missing {detail}");
        }
    }

    #[test]
    fn musl_memcpy_pairs_lookup_and_independent_checks() {
        let response = guide_response("musl-memcpy").unwrap();
        assert_eq!(response["guide_topic"], "musl");
        let text = guide("musl").unwrap();
        for query in ["memcpy event", "musl memcpy --reference", "memcpy --model"] {
            let found = catalog(Path::new("."), Some(query));
            for key in ["commands", "recipes"] {
                assert!(found[key]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| { row["id"] == "musl-memcpy" && row["guide_topic"] == "musl" }));
            }
        }
        let commands: Vec<_> = text
            .lines()
            .filter_map(|line| line.strip_prefix("  o musl-memcpy "))
            .collect();
        assert_eq!(
            commands,
            [
                "--help",
                "--lane LANE",
                "--lane LANE --event-sha256 DIGEST --model",
                "--lane LANE --event-sha256 DIGEST --reference",
            ]
        );
        let calls: Vec<_> = text
            .lines()
            .filter_map(|line| line.strip_prefix("  o_cli "))
            .map(|args| serde_json::from_str::<Value>(args).unwrap())
            .filter(|row| row["command"] == "musl-memcpy")
            .collect();
        assert_eq!(calls[0], response["help"]["mcp"]["arguments"]);
        assert_eq!(calls.len(), commands.len());
        for (index, args) in commands.iter().enumerate() {
            let mut expected = json!({
                "command":"musl-memcpy", "args":args.split_whitespace().collect::<Vec<_>>()
            });
            if index >= 2 {
                expected["background"] = json!(true);
            }
            assert_eq!(calls[index], expected);
        }
        assert!(text.contains("the three string moves remain unresolved"));
    }

    #[test]
    fn musl_fnmatch_provider_discovery_keeps_execution_explicit() {
        for query in [
            "musl fnmatch providers",
            "fnmatch C dependencies",
            "musl --with-providers",
        ] {
            let found = catalog(Path::new("."), Some(query));
            for collection in ["commands", "recipes"] {
                let item = found[collection]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["id"] == "musl-fnmatch")
                    .unwrap();
                assert!(item["summary"]
                    .as_str()
                    .unwrap()
                    .contains("--with-providers"));
                assert_eq!(item["guide_topic"], "musl");
            }
        }
        let command = guide_response("musl-fnmatch").unwrap();
        assert!(command["guide"]
            .as_str()
            .unwrap()
            .contains("--with-providers"));
        assert_eq!(
            command["help"]["mcp"]["arguments"],
            json!({"command":"musl-fnmatch","args":["--help"]})
        );
        let text = guide("musl").unwrap();
        for detail in [
            "PROVIDERS/report.json",
            "MODULE_AND_C_PROVIDERS_MATCH",
            "INCOMPLETE",
            "with_providers.graph",
            "with_providers.members",
            "c_providers_lowered",
            "original memcpy assembly",
            "startup, thread and locale services",
            "assembly_lowered, provider_resolution_complete and runtime_accepted false",
        ] {
            assert!(text.contains(detail), "missing {detail}");
        }
    }

    #[test]
    fn musl_replay_pairs_help_and_checkout_jobs() {
        let text = guide("musl").unwrap();
        for (name, script, expected) in [
            ("musl-assembly", "assembly.py", 2),
            ("musl-paired", "paired.py", 1),
            ("musl-wcscmp", "wcscmp.py", 1),
            ("musl-wmem", "wmem.py", 1),
            ("musl-catgets", "catgets.py", 1),
            ("musl-cttz", "cttz.py", 1),
            ("musl-literal", "literal.py", 1),
            ("musl-reimport", "reimport.py", 2),
            ("musl-reimport-check", "check.py", 3),
            ("musl-atomic-controls", "atomic_controls.py", 1),
        ] {
            let queries: &[&str] = match name {
                "musl-wcscmp" => &["musl wcscmp", "musl wchar_t", "musl --audit-sha256"],
                "musl-wmem" => &["musl wmemcpy", "musl wmemmove", "musl --ocorec-sha256"],
                "musl-catgets" => &["musl catgets", "musl bsearch", "musl --ocorec-sha256"],
                "musl-cttz" => &[
                    "musl cttz",
                    "musl realloc",
                    "musl ffs",
                    "musl --ocorec-sha256",
                ],
                "musl-literal" => &[
                    "musl procfdname",
                    "musl insque",
                    "musl constant vectors",
                    "musl --ocorec-sha256",
                ],
                "musl-paired" => &[
                    "musl saved stages",
                    "musl assembly olangc",
                    "musl --olangc-sha256",
                ],
                "musl-assembly" => &["musl assembly", "musl --replay", "musl assembly audit"],
                "musl-atomic-controls" => &["musl atomic", "musl coherent-ram-v1", "musl controls"],
                "musl-reimport-check" => &[
                    "musl replay",
                    "musl TLS",
                    "musl syscall",
                    "musl atomic",
                    "musl --summary",
                ],
                _ => &["musl replay", "musl TLS", "musl syscall", "musl atomic"],
            };
            for query in queries {
                let found = catalog(Path::new("."), Some(query));
                let entry = |key: &str| {
                    found[key]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|row| row["id"] == name)
                        .unwrap()
                };
                assert_eq!(entry("commands")["guide_topic"], "musl");
                assert_eq!(
                    entry("commands")["program"],
                    format!("tools/ocore-runtime/libc/reimport/{script}")
                );
                assert_eq!(entry("commands")["help_args"], json!(["--help"]));
                assert_eq!(entry("recipes")["human"], format!("o {name} --help"));
                assert_eq!(
                    entry("recipes")["mcp"],
                    json!({"tool":"o_cli","arguments":{"command":name,"args":["--help"]}})
                );
            }
            let prefix = format!("o {name} ");
            let human: Vec<_> = text
                .lines()
                .filter_map(|s| s.trim().strip_prefix(&prefix))
                .map(|s| s.split_whitespace().collect::<Vec<_>>())
                .collect();
            let paired: Vec<Value> = text
                .lines()
                .filter_map(|line| line.trim().strip_prefix("o_cli "))
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .filter(|call| call["command"] == name)
                .collect();
            assert_eq!(human.len(), expected + 1);
            assert_eq!(paired.len(), human.len());
            assert_eq!(human[0], ["--help"]);
            assert_eq!(paired[0], json!({"command":name,"args":["--help"]}));
            for (args, call) in human[1..].iter().zip(&paired[1..]) {
                if !matches!(
                    name,
                    "musl-atomic-controls"
                        | "musl-wcscmp"
                        | "musl-wmem"
                        | "musl-catgets"
                        | "musl-cttz"
                        | "musl-literal"
                ) {
                    assert!(args.contains(&"--trust"));
                }
                assert_eq!(
                    *call,
                    json!({"command":name,"args":args,"cwd":"CHECKOUT","background":true})
                );
            }
            if name == "musl-assembly" {
                assert_eq!(human[1][0], "--replay");
                assert_eq!(human[2][..2], ["--audit", "REPORT_SHA256"]);
                assert_eq!(human[1][1..], human[2][2..]);
                assert!(human[1].ends_with(&["--output", "ASSEMBLY"]));
                assert!(!help_in_checkout(name, &["--replay"]));
                assert!(!help_in_checkout(name, &["--audit", "digest"]));
            } else if name == "musl-paired" {
                assert_eq!(
                    human[1],
                    [
                        "--source",
                        "MUSL",
                        "--abi-dir",
                        "LEDGERS",
                        "--trust",
                        "TRUST",
                        "--olangc",
                        "BIN/olangc",
                        "--olangc-sha256",
                        "OLANGC_SHA256",
                        "--output",
                        "PAIRED",
                    ]
                );
                assert!(!help_in_checkout(name, &human[1]));
            } else if name == "musl-catgets" {
                assert_eq!(
                    human[1],
                    "--source MUSL --build-root BUILD_ROOT --run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --ocorec-sha256 OCOREC_SHA256 --llvm-bin LLVM_BIN --output CATGETS"
                        .split_whitespace()
                        .collect::<Vec<_>>()
                );
                assert!(!help_in_checkout(name, &human[1]));
                assert!(text.contains("MATCH in CATGETS/report.json"));
            } else if name == "musl-cttz" {
                assert_eq!(
                    human[1],
                    "--source MUSL --build-root BUILD_ROOT --run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --ocorec-sha256 OCOREC_SHA256 --llvm-bin LLVM_BIN --output COUNTS"
                        .split_whitespace()
                        .collect::<Vec<_>>()
                );
                assert!(!help_in_checkout(name, &human[1]));
                assert!(text.contains("MATCH in COUNTS/report.json"));
            } else if name == "musl-literal" {
                assert_eq!(
                    human[1],
                    "--source MUSL --build-root BUILD_ROOT --run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --ocorec-sha256 OCOREC_SHA256 --llvm-bin LLVM_BIN --output LITERALS"
                        .split_whitespace()
                        .collect::<Vec<_>>()
                );
                assert!(!help_in_checkout(name, &human[1]));
                assert!(text.contains("MATCH in LITERALS/report.json"));
            } else if name == "musl-wmem" {
                assert_eq!(
                    human[1],
                    "--run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --ocorec-sha256 OCOREC_SHA256 --llvm-bin LLVM_BIN --output WIDE"
                        .split_whitespace()
                        .collect::<Vec<_>>()
                );
                assert!(!help_in_checkout(name, &human[1]));
                assert!(text.contains("MATCH in WIDE/report.json"));
            } else if name == "musl-wcscmp" {
                assert_eq!(
                    human[1],
                    "--run REPLAY --audit AUDIT.json --audit-sha256 AUDIT_SHA256 --llvm-bin LLVM_BIN --output WCSCMP"
                        .split_whitespace()
                        .collect::<Vec<_>>()
                );
                assert!(!help_in_checkout(name, &human[1]));
            } else if name == "musl-atomic-controls" {
                assert_eq!(
                    human[1],
                    "--pilot PILOT --ocorec BIN/ocorec --llvm-library LIBLLVM --output CONTROLS"
                        .split_whitespace()
                        .collect::<Vec<_>>()
                );
                assert!(!help_in_checkout(name, &human[1]));
            } else if name == "musl-reimport" {
                assert_eq!(human[1][..12], human[2][..12]);
                assert!(human[2].ends_with(&[
                    "--atomic-profile",
                    "coherent-ram-v1",
                    "--probe",
                    "--output",
                    "PILOT",
                ]));
            } else {
                assert!(human[1].ends_with(&["--summary", "text"]));
                assert!(human[2].ends_with(&["--compare-default", "DEFAULT", "--summary", "json"]));
                assert_eq!(
                    human[3],
                    [
                        "PILOT",
                        "PILOT.json",
                        "--trust",
                        "TRUST",
                        "--probe",
                        "--summary",
                        "json"
                    ]
                );
            }
            assert!(help_in_checkout(name, &["--help"]));
            assert!(help_in_checkout(name, &["-h"]));
            assert!(!help_in_checkout(name, &["--probe"]));
            assert!(!help_in_checkout(name, &["--help", "--probe"]));
        }
        assert!(!help_in_checkout("musl-abi", &["--help"]));
        for detail in [
            "--tls-profile linux-elf-static-nonpreemptive-v1",
            "--linux-syscall-profile linux-user-raw-v1",
            "--atomic-profile coherent-ram-v1",
            "NO_LLVM_ATOMIC_INSTRUCTIONS",
            "inline_atomic_operations",
            "portable.py PILOT PILOT.json TRUST DISPLAY --probe",
            "COMPILER_CONTROLS_MATCH",
            "CONTROLS/report.json",
            "--compare-default DEFAULT",
            "compared_with_default.status_changes",
            "PROBE",
            "RED",
            "DIAGNOSTIC_ERRORS",
            "Never combine passing subsets",
            "i686 and ARMv7 remain unsupported",
            "ASSEMBLY/report.json",
            "report_sha256",
            "REPLAY_BYTES_MATCH",
            "12 replay_only_stages",
            "PAIRED/report.json",
            "MATCH in WCSCMP/report.json",
            "cwd recorded in REPLAY/inputs.json",
            "wchar_t is signed on x86-64 and RV64 and unsigned on AArch64",
            "SAVED_STAGES_MATCH with 12 comparisons",
            "without running Clang",
            "capture_complete, assembly_lowered and runtime_accepted stay false",
        ] {
            assert!(text.contains(detail), "missing {detail}");
        }
    }

    #[test]
    fn musl_process_discovery_opens_help_before_execution() {
        let found = catalog(Path::new("."), Some("musl getuid"));
        for kind in ["commands", "recipes"] {
            let entry = found[kind]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == "musl-process")
                .unwrap();
            assert_eq!(entry["guide_topic"], "compiler");
            if kind == "recipes" {
                assert_eq!(entry["human"], "o musl-process --help");
                assert_eq!(
                    entry["mcp"]["arguments"],
                    json!({"command":"musl-process","args":["--help"]})
                );
            }
        }
        assert!(guide("compiler").unwrap().contains("o musl-process --help"));
    }

    #[test]
    fn cpython_token_discovery_opens_help_before_any_build() {
        let found = catalog(Path::new("."), Some("CPython token"));
        for kind in ["commands", "recipes"] {
            let entry = found[kind]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == "cpython-token")
                .unwrap();
            assert_eq!(entry["guide_topic"], "compiler");
            if kind == "recipes" {
                assert_eq!(entry["human"], "o cpython-token --help");
                assert_eq!(
                    entry["mcp"],
                    json!({"tool":"o_cli","arguments":{"command":"cpython-token","args":["--help"]}})
                );
                assert!(guide("compiler")
                    .unwrap()
                    .contains(entry["human"].as_str().unwrap()));
            }
        }
    }

    #[test]
    fn profile_discovery_lists_templates_without_running_a_build() {
        let query = "list source profiles";
        let found = catalog(Path::new("."), Some(query));
        assert!(found["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == "runtime-check"));
        let recipe = found["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "runtime-profiles")
            .unwrap();
        assert_eq!(recipe["human"], "o runtime-check --list-profiles");
        assert_eq!(
            recipe["mcp"],
            json!({"tool":"o_cli","arguments":{"command":"runtime-check","args":["--list-profiles","--json"]}})
        );
        let text = guide("compiler").unwrap();
        assert!(text.contains(recipe["human"].as_str().unwrap()));
        assert!(text.contains(r#"{"command":"runtime-check","args":["--list-profiles","--json"]}"#));
    }

    #[test]
    fn jobs_guide_pairs_the_list_and_read_commands_with_mcp() {
        let jobs = guide("jobs").unwrap();
        let entries = recipes("background job");
        for id in ["job-list", "background"] {
            let entry = entries.iter().find(|r| r["id"] == id).unwrap();
            assert_eq!(entry["guide_topic"], "jobs");
            assert!(jobs.contains(entry["local_export"].as_str().unwrap()));
            for command in entry["human_follow_up"].as_array().unwrap() {
                assert!(jobs.contains(command.as_str().unwrap()));
            }
            if id == "job-list" {
                assert!(jobs.contains(entry["human"].as_str().unwrap()));
                assert_eq!(entry["mcp"], json!({"tool":"o_job_list","arguments":{}}));
            }
        }
        for word in [
            "o_job_list",
            "o_job_read",
            "o_job_status",
            "complete",
            "eof",
            "next_offset",
            "--job-export JOB_ID DIRECTORY",
            "--job-status JOB_ID --wait-ms 5000",
            r#""wait_ms":5000"#,
            "status.json",
            "exit_code",
        ] {
            assert!(jobs.contains(word));
        }
    }

    #[test]
    fn report_discovery_offers_read_only_inspection_and_json_for_agents() {
        let generated = recipes("assembly");
        let example = generated
            .iter()
            .find(|item| item["id"] == "assembly-report")
            .unwrap();
        assert!(guide("compiler")
            .unwrap()
            .contains(example["human"].as_str().unwrap()));
        assert_eq!(
            example["mcp"],
            json!({"tool":"o_cli","arguments":{"command":"runtime-report","args":["INVENTORY","--assembly","--json"]}})
        );
        let found = recipes("runtime report");
        let recipe = found
            .iter()
            .find(|item| item["id"] == "runtime-report")
            .unwrap();
        assert_eq!(recipe["human"], "o runtime-report RUN");
        assert_eq!(
            recipe["mcp"],
            json!({"tool":"o_cli","arguments":{"command":"runtime-report","args":["RUN","--json"]}})
        );
        assert!(guide("compiler")
            .unwrap()
            .contains(recipe["human"].as_str().unwrap()));
    }

    #[test]
    fn saved_report_searches_pair_native_and_mcp_recipes() {
        let guide = guide("reports").unwrap();
        assert!(GUIDE_TOPICS.contains(&"reports"));
        assert!(guide.contains("frame_evidence.units[].argument_sites"));
        assert!(guide.contains("argument_origins"));
        for (query, recipe_id, args) in [
            ("runtime progress", "runtime-report", vec!["RUN"]),
            (
                "frontend diagnostic",
                "runtime-frontend",
                vec!["RUN", "--frontend"],
            ),
            ("first action", "runtime-first", vec!["RUN", "--first"]),
            ("next actions", "runtime-next", vec!["RUN", "--next"]),
            (
                "chibicc assembly",
                "assembly-report",
                vec!["INVENTORY", "--assembly"],
            ),
            (
                "Lua trace",
                "trace-report",
                vec!["RUN", "--trace", "lua_pcallk"],
            ),
            (
                "frame argument origins",
                "trace-report",
                vec!["RUN", "--trace", "lua_pcallk"],
            ),
            (
                "frames",
                "frame-report",
                vec!["FRAMES", "--frames", "--details"],
            ),
            (
                "integer leaves",
                "leaf-report",
                vec!["CHECK", "--leaves", "--details"],
            ),
            (
                "selector refusals",
                "selection-report",
                vec!["CHECK", "--leaves", "--selection", "SELECTION"],
            ),
            (
                "selection reasons",
                "selection-reasons",
                vec!["CHECK", "--leaves", "--selection", "SELECTION", "--details"],
            ),
            (
                "divide faults",
                "frame-report",
                vec!["FRAMES", "--frames", "--details"],
            ),
            (
                "repeat stores",
                "frame-report",
                vec!["FRAMES", "--frames", "--details"],
            ),
            (
                "rep stosb",
                "frame-report",
                vec!["FRAMES", "--frames", "--details"],
            ),
        ] {
            let found = catalog(Path::new("."), Some(query));
            let command = found["commands"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == "runtime-report")
                .unwrap();
            let recipe = found["recipes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == recipe_id)
                .unwrap();
            assert_eq!(command["guide_topic"], "reports");
            assert_eq!(recipe["guide_topic"], command["guide_topic"]);
            let human = format!("o runtime-report {}", args.join(" "));
            assert_eq!(recipe["human"], human);
            assert!(guide.contains(&human));
            let mut argv = args;
            argv.push("--json");
            assert_eq!(
                recipe["mcp"],
                json!({"tool":"o_cli","arguments":{"command":"runtime-report","args":argv}})
            );
        }
        for line in guide
            .lines()
            .filter_map(|s| s.trim().strip_prefix("o_cli "))
        {
            let args: Value = serde_json::from_str(line).unwrap();
            assert!(recipes("runtime-report")
                .iter()
                .any(|r| r["mcp"]["arguments"] == args));
        }
    }

    #[test]
    fn returns_discovery_pairs_a_guide_with_an_explicit_runtime_probe() {
        let catalog = catalog(
            Path::new("/nonexistent-ostadix-catalog-test"),
            Some(" RETURNS "),
        );
        assert_eq!(catalog["runtime_readiness_verified"], false);
        assert!(catalog["guide_topics"]
            .as_array()
            .unwrap()
            .contains(&json!("returns")));
        let recipe = catalog["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "returns-v1")
            .unwrap();
        assert_eq!(recipe["guide_topic"], "returns");
        assert_eq!(recipe["mcp"]["tool"], "o_execute");
        assert_eq!(recipe["expected_integers"], json!([14, 7, 7]));
        let source = recipe["mcp"]["arguments"]["source"].as_str().unwrap();
        assert!(source.starts_with("# ostadix: returns-v1\n"));
        assert!(recipe["human"].as_str().unwrap().contains(source));
        assert!(source.contains("$[distance]^(3 + 4)^$[distance]"));
        assert!(source.contains("$^{2 * $[copy]^{value}_$}_$"));
        let instructions = guide("returns").unwrap();
        assert!(instructions.contains("binds Null"));
        assert!(instructions.contains("python^([$total, $distance, $copy])_python"));
        for form in ["$[x]^(expr)^$[x]", "$[x]^{expr}_$", "$^{expr}_$"] {
            assert!(instructions.contains(form));
        }
        for topic in ["all", "agents", "runtime"] {
            assert!(guide(topic).unwrap().contains("returns"));
        }
    }

    #[test]
    fn first_program_and_multiterm_discovery() {
        let start = &recipes("hello")[0];
        assert_eq!(start["id"], "start");
        assert_eq!(
            start["mcp"]["arguments"],
            json!({"source":START_SOURCE,"action":"check"})
        );
        assert!(start["human"].as_str().unwrap().contains(START_SOURCE));
        let preview = &recipes("plan inline")[0];
        assert_eq!(
            preview["mcp"]["arguments"],
            json!({"source":START_SOURCE,"action":"plan"})
        );
        assert!(guide("start")
            .unwrap()
            .contains(preview["human"].as_str().unwrap()));
        assert!(guide("all").unwrap().contains("guide start"));
        for term in [
            "WASM",
            "native-runtime",
            "runtime  compiler",
            "compiler runtime",
        ] {
            let found = catalog(Path::new("."), Some(term));
            assert!(found["commands"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["id"] == "olangc"));
        }
        assert!(recipes("compile wasm")
            .iter()
            .any(|row| row["id"] == "compile-wasm"));
        assert!(recipes("admitted")
            .iter()
            .any(|row| row["id"] == "admitted"));
    }

    #[test]
    fn task_recipes_share_guides_and_cover_the_operation_lifecycle() {
        let entries = recipes("");
        let ids: BTreeSet<_> = entries
            .iter()
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), entries.len());
        for entry in &entries {
            assert!(guide(entry["guide_topic"].as_str().unwrap()).is_some());
            assert!(entry["human"].is_string());
            assert!(entry["mcp"]["arguments"].is_object());
        }
        for action in [
            "describe",
            "realizations",
            "plan",
            "run",
            "observe",
            "replan",
        ] {
            assert!(entries
                .iter()
                .any(|entry| entry["mcp"]["tool"] == "o_operation"
                    && entry["mcp"]["arguments"]["action"] == action));
        }
    }

    #[test]
    fn first_program_subcommands_have_help_without_becoming_catalog_ids() {
        let root = Path::new("/nonexistent-ostadix-catalog-test");
        for verb in ["check", "plan", "eval", "run"] {
            let example = format!("o {verb} --help");
            let recipe = start_command_help(verb).unwrap();
            assert_eq!(recipe["human"], example);
            assert_eq!(
                recipe["mcp"],
                json!({"tool":"o_cli","arguments":{"command":"o","args":[verb,"--help"]}})
            );
            for query in [verb.to_owned(), format!("o {verb}")] {
                let found = catalog(root, Some(&query));
                assert!(found["commands"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c["id"] == "o"));
                assert!(found["recipes"].as_array().unwrap().contains(&recipe));
                assert_eq!(guide(&query), guide("start"));
                let error = resolve_command(root, &query).unwrap_err();
                assert!(error.contains(&example) && error.contains(&format!("o tool {example}")));
            }
        }
        let check = catalog(root, Some("o check"));
        assert!(check["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "runtime-check"));
        for id in
            COMMANDS
                .iter()
                .map(|entry| entry.id)
                .chain(["O check", "o check file.O", "run;sh"])
        {
            assert!(start_command_help(id).is_none());
        }
    }

    #[test]
    fn arbitrary_programs_and_path_inputs_never_resolve() {
        for name in [
            "sh",
            "python3",
            "/bin/sh",
            "../O",
            "o; touch file",
            "",
            "O --help",
        ] {
            let error =
                resolve_command(Path::new("/nonexistent-ostadix-catalog-test"), name).unwrap_err();
            assert!(
                error.starts_with("unknown Ostadix command"),
                "{name}: {error}"
            );
        }
    }

    #[test]
    fn discovery_is_explicitly_source_backed_and_never_probes_services() {
        let value = catalog(Path::new("/nonexistent-ostadix-catalog-test"), None);
        assert_eq!(value["filtered"], false);
        for (query, filtered) in [("  ", false), ("musl", true), ("no-such-id", true)] {
            let result = catalog(Path::new("/nonexistent-ostadix-catalog-test"), Some(query));
            assert_eq!(result["filtered"], filtered);
        }
        assert_eq!(value["source_catalog"], true);
        assert_eq!(value["runtime_readiness_verified"], false);
        assert_eq!(value["installed_help_verified"], false);
        let commands = value["commands"].as_array().unwrap();
        for id in ["o-notebook", "ostadix-lsp"] {
            let item = commands.iter().find(|entry| entry["id"] == id).unwrap();
            assert!(item["help_args"].is_null());
        }
        // A native dispatcher may be installed even when this repository is absent.
        let fallback = resolve_front_door(Path::new("/nonexistent-ostadix-catalog-test"), None);
        assert!(fallback.unwrap_err().contains("missing"));
    }

    #[test]
    fn discovery_searches_descriptions_without_case_sensitivity() {
        let root = Path::new("/nonexistent-ostadix-catalog-test");
        let wasm = catalog(root, Some(" WASI "));
        assert!(wasm["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == "olangc"));
        assert!(
            catalog(root, Some("unfindable-capability-token"))["commands"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn native_front_door_precedes_legacy_script_and_fallback_preserves_spaces() {
        use std::os::unix::fs::PermissionsExt;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("ostadix catalog {} {nonce}", std::process::id()));
        std::fs::create_dir_all(root.join("target/release")).unwrap();
        std::fs::create_dir_all(root.join("scripts")).unwrap();
        let bin = root.join("target/release/O");
        std::fs::write(&bin, "#!/bin/sh\nexit 97\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let script = root.join("scripts/o-cli.sh");
        std::fs::write(&script, "#!/bin/sh\nexit 98\n").unwrap();
        let (resolved, prefix) = resolve_command(&root, "O").unwrap();
        assert_eq!(resolved, std::path::absolute(bin).unwrap());
        assert!(prefix.is_empty());
        let multicall = root.join("target/release/ocorec");
        std::os::unix::fs::symlink("O", &multicall).unwrap();
        let (resolved, _) = resolve_command(&root, "ocorec").unwrap();
        assert_eq!(resolved, std::path::absolute(&multicall).unwrap());
        let pair = root.join("tools/ocore-runtime/c-compiler/rv64_jump_pair.py");
        std::fs::create_dir_all(pair.parent().unwrap()).unwrap();
        std::fs::write(&pair, "").unwrap();
        let compiler = root.join("target/release/olangc");
        std::fs::copy(root.join("target/release/O"), &compiler).unwrap();
        let (_, prefix) = resolve_command(&root, "glibc-jump-rv64-pair").unwrap();
        assert_eq!(
            prefix,
            [
                pair.canonicalize().unwrap().to_str().unwrap(),
                "--olangc",
                compiler.to_str().unwrap(),
                "--ocorec",
                multicall.to_str().unwrap()
            ]
        );
        let edge = pair.with_file_name("rv64_save_edge.py");
        std::fs::write(&edge, "").unwrap();
        let (_, edge_prefix) = resolve_command(&root, "glibc-jump-rv64-edge").unwrap();
        assert_eq!(
            edge_prefix[0],
            edge.canonicalize().unwrap().to_str().unwrap()
        );
        assert_eq!(edge_prefix[1..], prefix[1..]);
        let native = root.join("target/release/o-cli");
        std::fs::copy(root.join("target/release/O"), &native).unwrap();
        let (resolved, prefix) = resolve_command(&root, "o").unwrap();
        assert_eq!(resolved, std::path::absolute(&native).unwrap());
        assert!(prefix.is_empty());
        let (interpreter, prefix) = resolve_front_door(&root, None).unwrap();
        assert!(interpreter.is_absolute());
        assert_eq!(
            prefix,
            vec![script
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned()]
        );
        assert_eq!(
            catalog(&root, Some("front-door"))["commands"][0]["available"],
            true
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn evaluator_prefers_stable_installed_alias_without_losing_repository_selection() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new();
        let bin = fixture.0.join("bin");
        std::fs::create_dir(&bin).unwrap();
        for name in ["ostadix-evaluator", "O", "o-cli"] {
            let path = bin.join(name);
            std::fs::write(&path, "fixture").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let executable = bin.join("ostadix-mcp");
        assert_eq!(
            binary_path_with(&fixture.0, "O", Some(&executable), |_| None),
            Some(std::path::absolute(bin.join("ostadix-evaluator")).unwrap())
        );
        assert_eq!(
            binary_path_with(&fixture.0, "o-cli", Some(&executable), |_| None),
            Some(std::path::absolute(bin.join("o-cli")).unwrap())
        );
        std::fs::create_dir_all(fixture.0.join("target/release")).unwrap();
        let pinned = fixture.0.join("target/release/O");
        std::fs::copy(bin.join("ostadix-evaluator"), &pinned).unwrap();
        assert_eq!(
            binary_path_with(&fixture.0, "O", Some(&executable), |_| None),
            Some(std::path::absolute(&pinned).unwrap())
        );
        std::fs::write(
            bin.join("ostadix-install.json"),
            serde_json::to_vec(&json!({"schema":1,"repo_root":fixture.0})).unwrap(),
        )
        .unwrap();
        assert_eq!(
            binary_path_with(&fixture.0, "O", Some(&executable), |_| None),
            Some(std::path::absolute(bin.join("ostadix-evaluator")).unwrap())
        );
        // An explicitly different checkout keeps its own runtime selection.
        let other = Fixture::new();
        std::fs::create_dir_all(other.0.join("target/release")).unwrap();
        let other_binary = other.0.join("target/release/O");
        std::fs::copy(&pinned, &other_binary).unwrap();
        assert_eq!(
            binary_path_with(&other.0, "O", Some(&executable), |_| None),
            Some(std::path::absolute(other_binary).unwrap())
        );
    }
}
