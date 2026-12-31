//! Regression controls for imported data addresses. Only the native Linux
//! fixture runs a PIE. No test confers provider or whole-program admission.

use super::*;
use o_lang::ocore::native_ir::{Instruction, Operand, Operation, Terminator, Value as NativeValue};
use o_lang::ocore::{driver, CompileOptions, EmitKind, Target};

fn consumer(arch: &str) -> NativeModule {
    let mut m = module_for(arch);
    m.target.triple = format!("{arch}-unknown-linux-gnu");
    if arch == "riscv64" {
        m.target.abi = Some("lp64d".into());
    }
    m.types.push(Type::Pointer { address_space: 0 });
    // An exported in-module definition still gets a direct address. Keeping
    // its symbol visible also prevents assembler folding to a section offset.
    m.globals[0].name = "owned_word".into();
    for (name, linkage) in [
        ("shared_word", "external"),
        ("optional_word", "extern_weak"),
    ] {
        let mut g = m.globals[0].clone();
        g.name = name.into();
        g.linkage = linkage.into();
        g.initializer = None;
        m.globals.push(g);
    }
    let mut f = m.functions.remove(0);
    f.signature.result = 2;
    for (name, global, addend) in [
        ("owned_address", "owned_word", 0),
        ("shared_address", "shared_word", 0),
        ("shared_interior", "shared_word", 3),
        ("optional_address", "optional_word", 0),
    ] {
        f.name = name.into();
        let name = global.into();
        let value = if addend == 0 {
            Operand::Symbol { ty: 2, name }
        } else {
            Operand::SymbolOffset {
                ty: 2,
                name,
                addend,
            }
        };
        f.blocks[0].terminator = Terminator::Return { value: Some(value) };
        m.functions.push(f.clone());
    }
    f.name = "replace_shared".into();
    f.signature.result = 1;
    let pointer = Operand::Symbol {
        ty: 2,
        name: "shared_word".into(),
    };
    let block = &mut f.blocks[0];
    block.instructions = vec![
        Instruction {
            result: Some(NativeValue { id: 0, ty: 1 }),
            operation: Operation::Load {
                pointer: pointer.clone(),
                alignment: 8,
                volatile: false,
            },
        },
        Instruction {
            result: None,
            operation: Operation::Store {
                pointer,
                value: Operand::Int {
                    ty: 1,
                    bits: "67".into(),
                },
                alignment: 8,
                volatile: false,
            },
        },
    ];
    block.terminator = Terminator::Return {
        value: Some(Operand::Value { id: 0 }),
    };
    m.functions.push(f);
    m.provenance.source_global_count = m.globals.len();
    m.provenance.source_function_count = m.functions.len();
    NativeModule::from_json(&m.to_json().unwrap()).unwrap()
}

#[test]
fn got_storage_does_not_make_a_required_provider_optional() {
    for target in Target::ALL {
        let arch = target.architecture();
        let mut records = symbols("consumer", &consumer(arch)).unwrap();
        let (report, issues) = resolve_symbols(&records);
        assert_eq!(report["closed"], false);
        assert!(issues.iter().any(|issue| issue.contains("shared_word")));
        assert!(!issues.iter().any(|issue| issue.contains("optional_word")));
        let mut provider = module_for(arch);
        provider.globals[0].name = "shared_word".into();
        records.extend(symbols("provider", &provider).unwrap());
        let (report, issues) = resolve_symbols(&records);
        assert!(issues.is_empty(), "{arch}: {issues:?}");
        assert_eq!(report["closed"], true);
    }
}

#[test]
fn got_external_data_rejects_forged_symbol_kinds_bindings_and_storage() {
    for (machine, arch, got) in [
        (62, "x86_64", 42),
        (183, "aarch64", 311),
        (243, "riscv64", 20),
    ] {
        let mut source = module_for(arch);
        source.globals[0].initializer = None;
        let mut elf = Elf::with_text_size(machine, 0, 8, 8);
        elf.symbol16(2, 6, 0); // SHN_UNDEF, STB_GLOBAL | STT_OBJECT
        elf.symbol64(2, 16, 0);
        elf.append_section(
            4,
            0,
            &relocation_entry(0, 2, got, 0),
            SYMBOLS as u32,
            TEXT as u32,
            8,
            24,
        );
        let receipt = object_inventory(&elf.bytes, arch, &source).unwrap();
        assert_eq!(receipt["undefined_symbols"], json!(["g"]));
        assert!(receipt.get("weak_undefined_symbols").is_none());
        for info in [0x01, 0x10, 0x12, 0x16, 0x21] {
            let mut bad = elf.clone();
            bad.symbol8(2, 4, info);
            assert!(
                object_inventory(&bad.bytes, arch, &source).is_err(),
                "{arch} {info:#x}"
            );
        }
        for field in [8, 16] {
            let mut bad = elf.clone();
            bad.symbol64(2, field, 1);
            assert!(
                object_inventory(&bad.bytes, arch, &source).is_err(),
                "{arch} {field}"
            );
        }
    }
}

fn assemble(directory: &Path, arch: &str) -> NativeModule {
    let mut source = consumer(arch);
    // The same provider is both taken as a pointer and called directly.
    let mut declaration = source.functions.last().unwrap().clone();
    declaration.name = "shared_func".into();
    declaration.entry = None;
    declaration.blocks.clear();
    let callee = Operand::Symbol {
        ty: 2,
        name: declaration.name.clone(),
    };
    let mut address = source.functions[0].clone();
    address.name = "func_address".into();
    address.blocks[0].terminator = Terminator::Return {
        value: Some(callee.clone()),
    };
    let mut caller = source.functions.last().unwrap().clone();
    caller.name = "direct_call".into();
    caller.blocks[0].instructions = vec![Instruction {
        result: Some(NativeValue { id: 0, ty: 1 }),
        operation: Operation::Call {
            control_effects: Default::default(),
            callee,
            signature: declaration.signature.clone(),
            args: vec![],
        },
    }];
    source
        .functions
        .extend([address, caller, declaration.clone()]);
    declaration.name = "unused_func".into();
    source.functions.push(declaration);
    source.provenance.source_function_count = source.functions.len();
    // An unused declaration must not gain a symbol from a standalone .type.
    let mut unused = source.globals[1].clone();
    unused.name = "unused_import".into();
    source.globals.push(unused);
    source.provenance.source_global_count += 1;
    let input = directory.join("consumer.native.json");
    fs::write(&input, source.to_json().unwrap()).unwrap();
    driver::compile_native_module(
        &input,
        &CompileOptions {
            target: object_target(arch).unwrap(),
            emit: EmitKind::Object,
            output: directory.join("consumer.o"),
            keep_assembly: false,
        },
    )
    .unwrap();
    source
}

fn checked(command: &mut Command) -> String {
    let result = command
        .output()
        .unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(
        result.status.success(),
        "{command:?}: {}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

fn relocations(path: &Path) -> String {
    let readelf = which::which("llvm-readelf")
        .or_else(|_| which::which("readelf"))
        .unwrap();
    checked(
        Command::new(readelf)
            .env("LC_ALL", "C")
            .args(["-W", "-r"])
            .arg(path),
    )
}

#[test]
fn assembled_got_relocations_preserve_strong_and_weak_data_and_direct_definitions() {
    for target in Target::ALL {
        let arch = target.architecture();
        let dir = tempfile::tempdir().unwrap();
        let module = assemble(dir.path(), arch);
        let object = dir.path().join("consumer.o");
        let receipt = object_inventory(&fs::read(&object).unwrap(), arch, &module).unwrap();
        assert_eq!(
            receipt["undefined_symbols"],
            json!(["optional_word", "shared_func", "shared_word"])
        );
        assert_eq!(receipt["weak_undefined_symbols"], json!(["optional_word"]));
        let rows = relocations(&object);
        let kinds = |name: &str| {
            rows.lines()
                .filter_map(|line| {
                    let fields: Vec<_> = line.split_ascii_whitespace().collect();
                    (fields.get(4) == Some(&name)).then(|| fields[2])
                })
                .collect::<Vec<_>>()
        };
        let got = kinds("optional_word");
        let direct = kinds("owned_word");
        match target {
            Target::X86_64UnknownNone => {
                assert!(
                    matches!(
                        got.as_slice(),
                        ["R_X86_64_GOTPCREL" | "R_X86_64_GOTPCRELX" | "R_X86_64_REX_GOTPCRELX"]
                    ),
                    "{rows}"
                );
                assert_eq!(direct, ["R_X86_64_PC32"], "{rows}");
            }
            Target::Aarch64UnknownNone => {
                assert_eq!(
                    got,
                    ["R_AARCH64_ADR_GOT_PAGE", "R_AARCH64_LD64_GOT_LO12_NC"],
                    "{rows}"
                );
                assert_eq!(
                    direct,
                    ["R_AARCH64_ADR_PREL_PG_HI21", "R_AARCH64_ADD_ABS_LO12_NC"],
                    "{rows}"
                );
            }
            Target::Riscv64UnknownNone => {
                assert_eq!(got, ["R_RISCV_GOT_HI20"], "{rows}");
                assert_eq!(direct, ["R_RISCV_PCREL_HI20"], "{rows}");
                assert_eq!(rows.matches("R_RISCV_PCREL_LO12_I").count(), 7, "{rows}");
            }
        }
        assert_eq!(kinds("shared_word"), got.repeat(4), "{rows}");
        let function = kinds("shared_func");
        assert_eq!(function.len(), got.len() + 1, "{rows}");
        assert_eq!(&function[..got.len()], got.as_slice(), "{rows}");
        let direct_call = function[got.len()];
        assert!(
            match target {
                Target::X86_64UnknownNone => direct_call == "R_X86_64_PLT32",
                Target::Aarch64UnknownNone => direct_call == "R_AARCH64_CALL26",
                Target::Riscv64UnknownNone =>
                    matches!(direct_call, "R_RISCV_CALL_PLT" | "R_RISCV_CALL"),
            },
            "{rows}"
        );
    }
}

// Keep the DSO's own references bound locally. Otherwise ELF interposition
// could mask broken identity by redirecting both sides to the executable copy.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
#[test]
fn native_pie_uses_original_shared_data_without_copy_relocations() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let arch = std::env::consts::ARCH;
    assemble(dir, arch);
    fs::write(
        dir.join("provider.c"),
        r#"
        unsigned long shared_word = 41;
        unsigned long shared_func(void) { return 83; }
        unsigned long *provider_address(void) { return &shared_word; }
    "#,
    )
    .unwrap();
    fs::write(
        dir.join("check.c"),
        r#"
        extern unsigned long *provider_address(void), *shared_address(void);
        extern unsigned long *optional_address(void), *owned_address(void);
        extern unsigned char *shared_interior(void);
        extern unsigned long replace_shared(void);
        extern unsigned long shared_func(void), direct_call(void);
        extern unsigned long (*func_address(void))(void);
        int main(void) {
            unsigned long *word = provider_address();
            if (shared_address() != word || *word != 41) return 1;
            if (shared_interior() != (unsigned char *)word + 3) return 2;
            if (optional_address() || owned_address() == word || *owned_address()) return 3;
            if (replace_shared() != 41 || *word != 67) return 4;
            *word = 93;
            if (replace_shared() != 93 || *word != 67) return 5;
            if (func_address() != shared_func || func_address()() != 83 || direct_call() != 83) return 6;
            return 0;
        }
    "#,
    )
    .unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-fPIC",
        "-shared",
        "-Wl,-Bsymbolic",
        "provider.c",
        "-o",
        "libfixture.so",
    ]));
    let mut link = Command::new("clang");
    link.current_dir(dir).args([
        "-fPIE",
        "-pie",
        "-Wl,-z,text",
        "check.c",
        "consumer.o",
        "-o",
        "check",
    ]);
    let missing = link.output().unwrap();
    assert!(
        !missing.status.success()
            && String::from_utf8_lossy(&missing.stderr).contains("shared_word"),
        "{missing:?}"
    );
    checked(link.args(["-L.", "-lfixture", "-Wl,-rpath,$ORIGIN"]));
    let pie = dir.join("check");
    let bytes = fs::read(&pie).unwrap();
    assert_eq!(&bytes[16..18], &3u16.to_le_bytes()); // ET_DYN
    let rows = relocations(&pie);
    assert!(!rows.contains("_COPY"), "{rows}");
    let relocation = match arch {
        "x86_64" => "R_X86_64_GLOB_DAT",
        "aarch64" => "R_AARCH64_GLOB_DAT",
        "riscv64" => "R_RISCV_64",
        _ => unreachable!(),
    };
    assert!(
        rows.lines()
            .any(|line| line.contains(relocation) && line.contains("shared_word")),
        "{rows}"
    );
    checked(Command::new(pie).current_dir(dir).env_clear());
}
