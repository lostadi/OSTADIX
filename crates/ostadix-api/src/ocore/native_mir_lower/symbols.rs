//! The symbol plan: MIR function ids, qualified names and link symbols for
//! NativeIR definitions and the local helper functions, and the per-ISA names
//! an external definition may not take.

use std::collections::BTreeMap;

use super::super::hir::ItemAttrs;
use super::super::lexer::keyword;
use super::super::native_ir::NativeModule;
use super::super::typeck::item_symbol;
use super::super::Target;
use super::SymbolRecord;

pub(super) const EXTERNAL_MODULE: &str = "native_ir";
pub(super) const LOCAL_MODULE: &str = "native_ir_local";
pub(super) const HELPER_MODULE: &str = "native_ir_rt";

/// The local helper functions, in the order of the names here. A module gets
/// only the helpers it uses, in first-use order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Helper {
    Ctpop,
    Ctlz32,
    Ctlz64,
}

impl Helper {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Ctpop => "ctpop",
            Self::Ctlz32 => "ctlz32",
            Self::Ctlz64 => "ctlz64",
        }
    }
}

/// One NativeIR definition placed as one MIR function.
#[derive(Debug, Clone)]
pub(super) struct Definition {
    /// Index in `NativeModule::functions`.
    pub native_index: usize,
    pub qualified_name: String,
    pub symbol: String,
    pub external: bool,
    pub attrs: ItemAttrs,
}

#[derive(Debug, Clone)]
pub(super) struct SymbolPlan {
    /// In NativeIR order; the MIR function id is the position here.
    pub definitions: Vec<Definition>,
    /// NativeIR function name -> MIR function id, for definitions only.
    pub by_name: BTreeMap<String, usize>,
    /// Helpers in first-use order; helper `k` has MIR id `definitions.len() + k`.
    pub helpers: Vec<Helper>,
}

/// The code alignment the MIR backends use when a function requests none.
const DEFAULT_CODE_ALIGN: u64 = 16;
const MAX_CODE_ALIGN: u64 = 4096;

impl SymbolPlan {
    /// Assumes an admitted module: every definition has external, internal or
    /// private linkage and every external name passed the audit.
    pub(super) fn new(module: &NativeModule) -> Self {
        let mut definitions = Vec::new();
        let mut by_name = BTreeMap::new();
        for (index, function) in module.functions.iter().enumerate() {
            if function.entry.is_none() {
                continue;
            }
            let external = function.linkage == "external";
            let align = (function.alignment > DEFAULT_CODE_ALIGN
                && function.alignment <= MAX_CODE_ALIGN)
                .then_some(function.alignment);
            let attrs = ItemAttrs {
                export: external,
                no_mangle: external,
                align,
                ..ItemAttrs::default()
            };
            let (module_name, item) = if external {
                (EXTERNAL_MODULE, function.name.clone())
            } else {
                (LOCAL_MODULE, format!("f{index}"))
            };
            let symbol = item_symbol(module_name, &item, &attrs, false);
            by_name.insert(function.name.clone(), definitions.len());
            definitions.push(Definition {
                native_index: index,
                qualified_name: format!("{module_name}::{item}"),
                symbol,
                external,
                attrs,
            });
        }
        Self {
            definitions,
            by_name,
            helpers: Vec::new(),
        }
    }

    /// The MIR function id of `helper`, adding it on first use.
    pub(super) fn helper(&mut self, helper: Helper) -> usize {
        let position = match self.helpers.iter().position(|known| *known == helper) {
            Some(position) => position,
            None => {
                self.helpers.push(helper);
                self.helpers.len() - 1
            }
        };
        self.definitions.len() + position
    }

    pub(super) fn helper_attrs() -> ItemAttrs {
        ItemAttrs::default()
    }

    pub(super) fn helper_symbol(helper: Helper) -> String {
        item_symbol(HELPER_MODULE, helper.name(), &Self::helper_attrs(), false)
    }

    pub(super) fn records(&self, module: &NativeModule) -> Vec<SymbolRecord> {
        let mut records: Vec<SymbolRecord> = self
            .definitions
            .iter()
            .enumerate()
            .map(|(id, definition)| {
                let function = &module.functions[definition.native_index];
                SymbolRecord {
                    native_name: function.name.clone(),
                    linkage: function.linkage.clone(),
                    mir_function: id,
                    qualified_name: definition.qualified_name.clone(),
                    link_symbol: definition.symbol.clone(),
                    binding: if definition.external {
                        "global"
                    } else {
                        "local"
                    },
                    source_abi: function.source_abi.clone(),
                }
            })
            .collect();
        for (position, helper) in self.helpers.iter().enumerate() {
            records.push(SymbolRecord {
                native_name: String::new(),
                linkage: "helper".into(),
                mir_function: self.definitions.len() + position,
                qualified_name: format!("{HELPER_MODULE}::{}", helper.name()),
                link_symbol: Self::helper_symbol(*helper),
                binding: "local",
                source_abi: None,
            });
        }
        records
    }
}

/// Why an external definition's name cannot be its link symbol, as a refusal
/// code and detail. Internal and private names are never checked: they are
/// renamed by index.
pub(super) fn external_name_refusal(name: &str, target: Target) -> Option<(&'static str, String)> {
    let identifier = name
        .bytes()
        .next()
        .is_some_and(|first| first == b'_' || first.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric());
    if !identifier {
        return Some((
            "symbol-name",
            format!("external name {name:?} is not an ASCII identifier"),
        ));
    }
    if keyword(name).is_some() {
        return Some((
            "symbol-name",
            format!("external name `{name}` is an O-core keyword"),
        ));
    }
    if name.starts_with("_O_") {
        return Some((
            "symbol-name",
            format!("external name `{name}` uses the reserved `_O_` prefix"),
        ));
    }
    if is_reserved_register_name(name, target) {
        return Some((
            "symbol-register-name",
            format!(
                "external name `{name}` is a register or operand name in {} assembly",
                target.name()
            ),
        ));
    }
    None
}

/// Names the selected ISA's assembler reads as something other than a symbol,
/// compared case-insensitively. On x86-64 (Intel syntax) the 64-bit general
/// registers assemble silently as an indirect call through the register; the
/// rest fail to assemble. The x86-64 and AArch64 tables were measured with
/// `.globl N; N: call|bl N` and a relocation check, then widened by a few
/// conservative entries. No RV64 name failed that probe.
pub(super) fn is_reserved_register_name(name: &str, target: Target) -> bool {
    let lower = name.to_ascii_lowercase();
    let (words, families): (&[&str], &[Family]) = match target {
        Target::X86_64UnknownNone => (X86_64_WORDS, X86_64_FAMILIES),
        Target::Aarch64UnknownNone => (AARCH64_WORDS, AARCH64_FAMILIES),
        Target::Riscv64UnknownNone => (&[], &[]),
    };
    words.contains(&lower.as_str())
        || families
            .iter()
            .any(|(prefix, low, high, suffix)| numbered(&lower, prefix, *low, *high, suffix))
}

/// A numbered register family: `prefix N suffix` for N in low..=high.
type Family = (&'static str, u32, u32, &'static str);

/// `prefix N suffix` with decimal N in low..=high and no leading zero.
fn numbered(name: &str, prefix: &str, low: u32, high: u32, suffix: &str) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(suffix) else {
        return false;
    };
    if digits.is_empty()
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return false;
    }
    digits
        .parse::<u32>()
        .is_ok_and(|number| (low..=high).contains(&number))
}

const X86_64_WORDS: &[&str] = &[
    // Silent indirect call through the register.
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", // Assembler errors.
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "ax", "bx", "cx", "dx", "si",
    "di", "bp", "sp", "ip", "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil", "bpl",
    "spl", "rip", "cs", "ds", "es", "fs", "gs", "ss", "flags", "eflags", "rflags", "fpsr", "fpcr",
    "mxcsr", "st", "byte", "word", "dword", "qword", "xmmword", "ymmword", "zmmword", "tbyte",
    "fword", "offset", "and", "or", "xor", "not", "mod", "shl", "shr",
    // Added without a probe.
    "ptr", "oword",
];

const X86_64_FAMILIES: &[Family] = &[
    ("r", 8, 31, ""),
    ("r", 8, 31, "b"),
    ("r", 8, 31, "w"),
    ("r", 8, 31, "d"),
    ("xmm", 0, 31, ""),
    ("ymm", 0, 31, ""),
    ("zmm", 0, 31, ""),
    ("k", 0, 7, ""),
    ("mm", 0, 7, ""),
    ("tmm", 0, 7, ""),
    ("cr", 0, 15, ""),
    ("dr", 0, 15, ""),
    ("st", 0, 7, ""),
    ("bnd", 0, 3, ""),
];

const AARCH64_WORDS: &[&str] = &[
    "sp", "wsp", "xzr", "wzr", "lr", "fp", "nzcv", "fpcr", "fpsr", "ffr", "zt0",
];

const AARCH64_FAMILIES: &[Family] = &[
    ("x", 0, 31, ""),
    ("w", 0, 31, ""),
    ("b", 0, 31, ""),
    ("h", 0, 31, ""),
    ("s", 0, 31, ""),
    ("d", 0, 31, ""),
    ("q", 0, 31, ""),
    ("v", 0, 31, ""),
    ("z", 0, 31, ""),
    ("p", 0, 15, ""),
];
