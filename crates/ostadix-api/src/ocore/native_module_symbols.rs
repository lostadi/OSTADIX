//! Owned lowering of a complete, bounded module-scope ELF symbol program.
//! Assignment-only undefined targets are symbol-table obligations, not typed
//! storage/code providers. No executable assembly is admitted by this profile.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use sha2::{Digest, Sha256};

use super::native_ir::*;
use super::Diagnostic;

type Result<T> = std::result::Result<T, Diagnostic>;

fn error(message: impl std::fmt::Display) -> Diagnostic {
    error_diagnostic(format!("ELF module symbols: {message}"))
}

/// A conservative ordinary-symbol grammar. Dot is the assembler location
/// counter, dollar/local/numeric forms are target-dependent, and GOT pseudo
/// symbols have linker-defined meanings. None is a plain identifier here.
pub fn ordinary_identifier(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 1024
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && !matches!(
            name,
            "_GLOBAL_OFFSET_TABLE_" | "_GLOBAL_OFFSET_TABLE" | "_PROCEDURE_LINKAGE_TABLE_"
        )
}

fn parse_version(rest: &str) -> Option<ElfModuleSymbolOperation> {
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let (symbol, name) = rest.trim_start_matches([' ', '\t']).split_once(',')?;
    let (alias, version) = name.split_once('@')?;
    let default = version.starts_with('@');
    let version = version.strip_prefix('@').unwrap_or(version);
    let mut numbers = version.strip_prefix("GLIBC_")?.split('.');
    if !ordinary_identifier(symbol)
        || !ordinary_identifier(alias)
        || version.len() > 64
        || !matches!(numbers.clone().count(), 2 | 3)
        || !numbers.all(|n| {
            !n.is_empty()
                && (n == "0" || !n.starts_with('0'))
                && n.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return None;
    }
    Some(ElfModuleSymbolOperation::Symver {
        symbol: symbol.into(),
        alias: alias.into(),
        version: version.into(),
        default,
    })
}

/// Independent complete parser used at the NativeIR trust boundary. Newlines
/// and horizontal whitespace have no semantic effect; every other byte must
/// belong to a typed statement. No comments, expressions or directive suffixes.
pub fn parse(raw: &str) -> Result<Vec<ElfModuleSymbolStatement>> {
    if raw.is_empty()
        || raw.len() > 1024 * 1024
        || !raw.is_ascii()
        || raw
            .bytes()
            .any(|b| b < 32 && !matches!(b, b'\t' | b'\n' | b'\r'))
        || raw.bytes().any(|b| b == 127)
    {
        return Err(error("requires nonempty bounded ASCII module assembly"));
    }
    let mut statements = Vec::new();
    let mut offset = 0;
    for line in raw.split_inclusive('\n') {
        let text = line.trim_matches([' ', '\t', '\r', '\n']);
        if !text.is_empty() {
            let operation = if let Some(rest) = text.strip_prefix(".hidden") {
                if !rest.starts_with([' ', '\t']) {
                    return Err(error("unsupported module directive"));
                }
                let symbol = rest.trim_matches([' ', '\t']);
                if !ordinary_identifier(symbol) {
                    return Err(error("hidden requires one ordinary symbol"));
                }
                ElfModuleSymbolOperation::Hidden {
                    symbol: symbol.into(),
                }
            } else if let Some(rest) = text.strip_prefix(".symver") {
                parse_version(rest).ok_or_else(|| error("unsupported ELF symbol version"))?
            } else {
                let (alias, target) = text
                    .split_once('=')
                    .ok_or_else(|| error("unsupported module assembly statement"))?;
                let alias = alias.trim_matches([' ', '\t']);
                let target = target.trim_matches([' ', '\t']);
                if !ordinary_identifier(alias) || !ordinary_identifier(target) {
                    return Err(error("assignment requires two ordinary symbols"));
                }
                ElfModuleSymbolOperation::Assign {
                    alias: alias.into(),
                    target: target.into(),
                }
            };
            statements.push(ElfModuleSymbolStatement {
                source_start: offset,
                source_end: offset + line.len(),
                operation,
            });
            if statements.len() > 65536 {
                return Err(error("too many module symbol statements"));
            }
        }
        offset += line.len();
    }
    if statements.is_empty() {
        return Err(error("empty module symbol program"));
    }
    Ok(statements)
}

#[derive(Debug, Clone)]
pub struct UndefinedSymbolEffect {
    pub name: String,
    /// Genuine NativeIR declaration, never inferred from a symbol spelling.
    pub typed_declaration: bool,
    pub source_visibility: Option<Visibility>,
    pub effective_visibility: Visibility,
}

#[derive(Debug, Clone, Default)]
pub struct Effects {
    pub assignments: BTreeMap<String, String>,
    pub undefined: BTreeMap<String, UndefinedSymbolEffect>,
    /// Full ELF export name -> source function alias. Never an unversioned provider.
    pub versions: BTreeMap<String, String>,
}

pub(super) fn verify_linux_layout(module: &NativeModule) -> Result<()> {
    let t = &module.target;
    let layout = match (t.triple.as_str(), t.abi.as_deref()) {
        ("x86_64-unknown-linux-gnu", None) => "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
        ("aarch64-unknown-linux-gnu", None) => "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
        ("riscv64-unknown-linux-gnu", Some("lp64d")) => "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
        _ => return Err(error("unsupported Linux LP64 target or ABI")),
    };
    if t.pointer_bits != 64 || !t.little_endian || t.data_layout != layout {
        return Err(error("incompatible Linux LP64 data layout"));
    }
    Ok(())
}

/// The source reader checks alias-chain refinement. Here the two direct
/// aliases must still point at one strong function in this exact module.
fn verify_versions(
    module: &NativeModule,
    program: &ElfModuleSymbolProgram,
    effects: &mut Effects,
    namespace: &BTreeSet<&str>,
) -> Result<()> {
    let first = program.statements.iter().position(|statement| {
        matches!(statement.operation, ElfModuleSymbolOperation::Symver { .. })
    });
    let first = match (program.profile, first) {
        (ElfModuleSymbolProfile::UndefinedSymbolsV1, None) => return Ok(()),
        (ElfModuleSymbolProfile::VersionedAliasesV1, Some(first)) => first,
        _ => return Err(error("version profile and statement inventory disagree")),
    };
    verify_linux_layout(module)?;
    use ElfModuleSymbolOperation::Symver;
    let [current, compat] = &program.statements[first..] else {
        return Err(error("expected one terminal symbol version pair"));
    };
    let (
        Symver {
            symbol,
            alias,
            version,
            default: true,
        },
        Symver {
            symbol: old,
            alias: base,
            version: prior,
            default: false,
        },
    ) = (&current.operation, &compat.operation)
    else {
        return Err(error("expected default then compatibility symbol version"));
    };
    if alias != base
        || symbol == old
        || version == prior
        || namespace.contains(alias.as_str())
        || namespace.iter().any(|name| name.contains(['@', '\x01']))
        || effects.assignments.contains_key(alias)
        || effects.undefined.contains_key(alias)
    {
        return Err(error("invalid or colliding versioned export"));
    }
    let source_alias = |name: &str| {
        let mut matches = module.aliases.iter().filter(|a| a.name == name);
        let a = matches
            .next()
            .ok_or_else(|| error("version requires a source alias"))?;
        if matches.next().is_some()
            || a.linkage != "external"
            || a.visibility != Visibility::Default
            || module.comdats.iter().any(|c| c.name == name)
            || module.globals.iter().any(|g| g.name == name)
            || module.functions.iter().any(|f| f.name == name)
        {
            return Err(error(
                "version requires a unique strong public function alias",
            ));
        }
        Ok(a)
    };
    let a = source_alias(symbol)?;
    let b = source_alias(old)?;
    let mut owners = module.functions.iter().filter(|f| f.name == a.aliasee);
    let f = owners
        .next()
        .ok_or_else(|| error("missing versioned function body"))?;
    if a.aliasee != b.aliasee
        || a.ty != b.ty
        || owners.next().is_some()
        || !ordinary_identifier(&f.name)
        || f.linkage != "external"
        || f.visibility != Visibility::Hidden
        || f.comdat.is_some()
        || f.intrinsic.is_some()
        || f.entry.is_none()
        || module.comdats.iter().any(|c| c.name == f.name)
        || module.globals.iter().any(|g| g.name == f.name)
        || module.aliases.iter().any(|alias| alias.name == f.name)
        || f.signature.abi != "c"
        || f.signature.variadic
        || !matches!(module.types.get(a.ty), Some(Type::Function { signature })
            if signature.abi == "c" && signature.params == f.signature.params
            && signature.result == f.signature.result && signature.variadic == f.signature.variadic)
    {
        return Err(error(
            "version aliases require one same-typed hidden function definition",
        ));
    }
    effects
        .versions
        .insert(format!("{alias}@@{version}"), symbol.clone());
    effects
        .versions
        .insert(format!("{alias}@{prior}"), old.clone());
    Ok(())
}

pub fn verify(module: &NativeModule) -> Result<Effects> {
    let Some(program) = &module.elf_module_symbols else {
        return Ok(Effects::default());
    };
    if hex::encode(Sha256::digest(program.raw_assembly.as_bytes())) != program.raw_sha256
        || parse(&program.raw_assembly)? != program.statements
    {
        return Err(error(
            "raw bytes, digest and typed statement inventory disagree",
        ));
    }
    let mut assignments = BTreeMap::new();
    let mut hidden = BTreeSet::new();
    for statement in &program.statements {
        match &statement.operation {
            ElfModuleSymbolOperation::Assign { alias, target } => {
                if alias == target
                    || assignments
                        .insert(alias.clone(), target.clone())
                        .is_some_and(|prior| prior != *target)
                {
                    return Err(error(
                        "self or conflicting assignment requires separate lowering",
                    ));
                }
            }
            ElfModuleSymbolOperation::Symver { .. } => {} // checked together after name resolution
            ElfModuleSymbolOperation::Hidden { symbol } => {
                hidden.insert(symbol.clone());
            }
        }
    }
    let targets: BTreeSet<_> = assignments.values().cloned().collect();
    if !hidden.is_subset(&targets) || assignments.keys().any(|name| targets.contains(name)) {
        return Err(error(
            "chains, cycles and hidden names outside assignment targets are unsupported",
        ));
    }
    let mut effects = Effects {
        assignments,
        ..Effects::default()
    };
    let namespace: BTreeSet<_> = module
        .functions
        .iter()
        .map(|f| f.name.as_str())
        .chain(module.globals.iter().map(|g| g.name.as_str()))
        .chain(module.aliases.iter().map(|a| a.name.as_str()))
        .chain(module.comdats.iter().map(|c| c.name.as_str()))
        .collect();
    if effects
        .assignments
        .keys()
        .any(|name| namespace.contains(name.as_str()))
    {
        return Err(error(
            "assignment LHS collides with a source symbol or group",
        ));
    }
    for name in targets {
        let mut declarations = Vec::new();
        for function in module.functions.iter().filter(|f| f.name == name) {
            if function.entry.is_some()
                || function.linkage != "external"
                || function.intrinsic.is_some()
                || !matches!(
                    function.visibility,
                    Visibility::Default | Visibility::Hidden
                )
            {
                return Err(error(format!("unsupported function target {name}")));
            }
            declarations.push(function.visibility);
        }
        for global in module.globals.iter().filter(|g| g.name == name) {
            if global.initializer.is_some()
                || global.linkage != "external"
                || global.thread_local
                || !matches!(global.visibility, Visibility::Default | Visibility::Hidden)
            {
                return Err(error(format!("unsupported global target {name}")));
            }
            declarations.push(global.visibility);
        }
        if declarations.len() > 1
            || module.aliases.iter().any(|a| a.name == name)
            || module.comdats.iter().any(|c| c.name == name)
        {
            return Err(error(format!(
                "target {name} has an unsupported alias/group or duplicate declaration"
            )));
        }
        let source_visibility = declarations.first().copied();
        let effective_visibility = if hidden.contains(&name) {
            Visibility::Hidden
        } else {
            source_visibility.unwrap_or(Visibility::Default)
        };
        effects.undefined.insert(
            name.clone(),
            UndefinedSymbolEffect {
                name,
                typed_declaration: source_visibility.is_some(),
                source_visibility,
                effective_visibility,
            },
        );
    }
    verify_versions(module, program, &mut effects, &namespace)?;
    Ok(effects)
}

pub fn canonical_statement(statement: &ElfModuleSymbolStatement) -> String {
    match &statement.operation {
        ElfModuleSymbolOperation::Assign { alias, target } => format!("{alias} = {target}\n"),
        ElfModuleSymbolOperation::Symver {
            symbol,
            alias,
            version,
            default,
        } => {
            let separator = if *default { "@@" } else { "@" };
            format!(".symver {symbol},{alias}{separator}{version}\n")
        }
        ElfModuleSymbolOperation::Hidden { symbol } => format!(".hidden {symbol}\n"),
    }
}

/// Check the complete independently generated body BEFORE adding the symbol
/// program. Lowering may synthesize helpers absent from LLVM declarations. A
/// source-absent LHS alone therefore cannot prove that its assignment is inert.
/// Reject any owned token using an LHS or untyped RHS, even in a directive;
/// object admission separately checks every final relocation and symbol.
pub fn guard_owned_assembly(module: &NativeModule, assembly: &str) -> Result<()> {
    let effects = verify(module)?;
    if module.elf_module_symbols.is_some() {
        // A source declaration can share a synthesized helper name, but its
        // signature must satisfy the existing independently typed helper ABI.
        // An arbitrary function/global declaration is not such a witness.
        let target =
            super::Target::from_architecture(module.target.triple.split('-').next().unwrap_or(""))
                .ok_or_else(|| error("unsupported helper ABI architecture"))?;
        super::native_floating_helpers::requirements(module, target)?;
    }
    let forbidden: BTreeSet<_> = effects
        .assignments
        .keys()
        .map(String::as_str)
        .chain(
            effects
                .versions
                .keys()
                .filter_map(|name| name.split_once('@').map(|(base, _)| base)),
        )
        .chain(
            effects
                .undefined
                .values()
                .filter(|s| !s.typed_declaration)
                .map(|s| s.name.as_str()),
        )
        .collect();
    // Only a verified guard may synthesize the hidden, untyped noreturn
    // helper. Author-written calls cannot refer to it. Validate the entire
    // line here and the precise call relocation in the ELF inventory.
    let guarded = module.has_linux_stack_guard();
    if guarded {
        super::native_verify::verify_stack_protection(module)?;
    }
    let failure_call = if module.target.triple.starts_with("aarch64-") {
        "  bl __stack_chk_fail_local"
    } else {
        "  call __stack_chk_fail_local"
    };
    let mut emitted = false;
    for line in assembly.lines() {
        if guarded && !emitted && line == failure_call {
            emitted = true;
            continue;
        }
        for token in
            line.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$')))
        {
            if forbidden.contains(token) {
                return Err(error(format!("owned lowering uses module-only symbol {token}; an independently typed redirection/use contract is required")));
            }
        }
    }
    if guarded != emitted {
        return Err(error("missing owned Linux stack guard failure call"));
    }
    Ok(())
}

pub fn canonical_program(module: &NativeModule) -> Result<String> {
    verify(module)?;
    let mut out = String::new();
    if let Some(program) = &module.elf_module_symbols {
        for statement in &program.statements {
            write!(out, "{}", canonical_statement(statement)).unwrap();
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocore::{native_codegen, native_verify, Target};
    use serde_json::json;

    // BEGIN MODULE SYMBOL CONTROLS (also compiled by the bounded harness).
    fn fixture(raw: &str) -> NativeModule {
        let mut module: NativeModule = serde_json::from_value(json!({
            "format":FORMAT,"name":"module-symbols",
            "target":{"triple":"aarch64-unknown-linux-gnu","data_layout":"e-p:64:64-i64:64-f128:128-S128","pointer_bits":64,"little_endian":true},
            "semantics":"llvm_defined_behavior_v1","types":[{"kind":"void"},{"kind":"int","bits":32},{"kind":"float","bits":128}],
            "globals":[],"functions":[{"name":"body","linkage":"external",
                "signature":{"params":[],"result":1,"abi":"c","variadic":false},"params":[],"entry":0,
                "blocks":[{"id":0,"instructions":[],"terminator":{"op":"return","value":{"kind":"int","ty":1,"bits":"42"}}}]}],
            "provenance":{"input_sha256":"0".repeat(64),"frontend":"fixture","frontend_version":"1","importer":"fixture","importer_version":"1","source_function_count":1,"source_global_count":0,"refinements":[]}
        })).unwrap();
        module.elf_module_symbols = Some(ElfModuleSymbolProgram {
            profile: ElfModuleSymbolProfile::UndefinedSymbolsV1,
            raw_assembly: raw.into(),
            raw_sha256: hex::encode(Sha256::digest(raw.as_bytes())),
            statements: parse(raw).unwrap(),
        });
        module
    }

    #[test]
    fn exact_ordered_program_emits_separate_noninstruction_map() {
        let module = fixture(" a = target\r\n\n.hidden target\na=target\n");
        native_verify::verify(&module).unwrap();
        let (assembly, map) =
            native_codegen::emit_with_map(&module, Target::Aarch64UnknownNone).unwrap();
        assert!(assembly.starts_with("a = target\n.hidden target\na = target\n"));
        assert_eq!(map.module_symbol_sites.len(), 3);
        for site in &map.module_symbol_sites {
            assert_eq!(
                &assembly[site.assembly_start..site.assembly_end],
                canonical_statement(
                    &module.elf_module_symbols.as_ref().unwrap().statements[site.statement]
                )
            );
        }
        map.verify(&module, Target::Aarch64UnknownNone, &assembly)
            .unwrap();
        let mut forged = map.clone();
        forged.module_symbol_sites.remove(1);
        assert!(forged
            .verify(&module, Target::Aarch64UnknownNone, &assembly)
            .is_err());
        assert_eq!(module.functions.len(), 1);
        assert!(module.aliases.is_empty());
    }

    #[test]
    fn source_bytes_ast_hash_spans_and_collisions_are_independently_checked() {
        for change in 0..7 {
            let mut module = fixture("a=target\n.hidden target\n");
            let program = module.elf_module_symbols.as_mut().unwrap();
            match change {
                0 => program.raw_sha256 = "0".repeat(64),
                1 => program.statements.clear(),
                2 => program.statements[0].source_end -= 1,
                3 => program.statements.swap(0, 1),
                4 => program.statements.push(program.statements[0].clone()),
                5 => program.raw_assembly.push_str("nop\n"),
                _ => module.functions[0].name = "a".into(),
            }
            assert!(native_verify::verify(&module).is_err(), "forgery {change}");
        }
        for raw in [
            "a=a\n",
            "a=b\nb=a\n",
            "a=b\na=c\n",
            "a=b\nb=c\n",
            "a=b\n.hidden a\n",
            "a=body\n",
        ] {
            assert!(native_verify::verify(&fixture(raw)).is_err(), "{raw}");
        }
    }

    #[test]
    fn assembler_special_names_and_unknown_source_statements_reject() {
        for raw in [
            "a=.\n",
            ".=a\n",
            "a=$\n",
            "a=1f\n",
            "a=.Lx\n",
            "a=_GLOBAL_OFFSET_TABLE_\n",
            "a=b+8\n",
            "a=8\n",
            "a=b; nop\n",
            "a=b # comment\n",
            "a: .quad 0\n",
            ".section .data\n",
            ".weak b\n",
            ".type a,@function\n",
            ".set a,b\n",
            "nop\n",
            "a=b\0\n",
            ".hidden a,b\n",
            ".hiddenx\n",
        ] {
            assert!(parse(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn generated_float_helper_cannot_be_redirected_or_used_untyped() {
        for raw in ["__addtf3=alternate\n", "alias=__addtf3\n"] {
            let mut module = fixture(raw);
            module.functions[0].blocks[0]
                .instructions
                .push(Instruction {
                    result: Some(Value { id: 0, ty: 2 }),
                    operation: Operation::FloatBinary {
                        kind: FloatBinaryOp::Add,
                        lhs: Operand::Float {
                            ty: 2,
                            bits: "0".into(),
                        },
                        rhs: Operand::Float {
                            ty: 2,
                            bits: "0".into(),
                        },
                        flags: FastMathFlags::default(),
                    },
                });
            native_verify::verify(&module).unwrap();
            let error = native_codegen::emit(&module, Target::Aarch64UnknownNone).unwrap_err();
            assert!(
                error
                    .message
                    .contains("owned lowering uses module-only symbol __addtf3"),
                "{}",
                error.message
            );
        }
    }

    #[test]
    fn every_catalog_backend_emits_the_complete_noninstruction_program() {
        for target in Target::ALL {
            let mut module = fixture("a=target\n.hidden target\na=target\n");
            module.target.triple = format!("{}-unknown-linux-gnu", target.architecture());
            let (assembly, map) = native_codegen::emit_with_map(&module, *target).unwrap();
            assert_eq!(map.module_symbol_sites.len(), 3);
            assert!(assembly.starts_with("a = target\n.hidden target\na = target\n"));
            map.verify(&module, *target, &assembly).unwrap();
        }
    }

    #[test]
    fn effective_hidden_visibility_does_not_rewrite_source_declaration() {
        let mut module = fixture("a=target\n.hidden target\n");
        let mut declaration = module.functions[0].clone();
        declaration.name = "target".into();
        declaration.entry = None;
        declaration.blocks.clear();
        module.functions.push(declaration);
        module.provenance.source_function_count += 1;
        native_verify::verify(&module).unwrap();
        let effects = verify(&module).unwrap();
        assert!(effects.undefined["target"].typed_declaration);
        assert_eq!(
            effects.undefined["target"].source_visibility,
            Some(Visibility::Default)
        );
        assert_eq!(
            effects.undefined["target"].effective_visibility,
            Visibility::Hidden
        );
        assert_eq!(module.functions[1].visibility, Visibility::Default);
        module.functions[1].linkage = "extern_weak".into();
        assert!(native_verify::verify(&module).is_err());
    }
    #[test]
    fn typed_synthesized_helper_requires_the_existing_exact_abi_contract() {
        let mut module = fixture("alias=__addtf3\n.hidden __addtf3\n");
        module.functions[0].blocks[0]
            .instructions
            .push(Instruction {
                result: Some(Value { id: 0, ty: 2 }),
                operation: Operation::FloatBinary {
                    kind: FloatBinaryOp::Add,
                    lhs: Operand::Float {
                        ty: 2,
                        bits: "0".into(),
                    },
                    rhs: Operand::Float {
                        ty: 2,
                        bits: "0".into(),
                    },
                    flags: FastMathFlags::default(),
                },
            });
        let mut declaration = module.functions[0].clone();
        declaration.name = "__addtf3".into();
        declaration.entry = None;
        declaration.blocks.clear();
        declaration.signature.params = vec![2, 2];
        declaration.params = vec![Value { id: 0, ty: 2 }, Value { id: 1, ty: 2 }];
        declaration.signature.result = 2;
        module.functions.push(declaration);
        module.provenance.source_function_count += 1;
        native_codegen::emit(&module, Target::Aarch64UnknownNone).unwrap();
        module.functions[1].signature.result = 1;
        let failure = native_codegen::emit(&module, Target::Aarch64UnknownNone).unwrap_err();
        assert!(failure
            .message
            .contains("generated helper conflicts with the source function interface"));
    }
    // END MODULE SYMBOL CONTROLS
}
