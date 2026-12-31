//! A bounded-semantics, owned-code leaf beneath the admitted graph executor.
//!
//! The ordinary O call embeds its complete module. The adapter audits every
//! function (including unreachable blocks), emits owned assembly, and constructs
//! a static Linux executable before admission. Sealed ELF handles, rather than
//! caller-supplied executables or descriptive maps, carry launch authority.

use std::collections::{BTreeMap, VecDeque};
#[cfg(target_os = "linux")]
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::io::Write;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
mod child_watch;

use crate::ocore::native_abi::MachineAbi;
use crate::ocore::native_ir::{NativeModule, Operand, Operation, Terminator, Type};
use crate::ocore::Target;
use crate::value::{ONumber, OValue};
#[cfg(target_os = "linux")]
pub(crate) use child_watch::ChildWatch;

pub(crate) use crate::native_leaf_identity::digest;
pub use crate::native_leaf_identity::BUILTIN;
pub const SCHEMA: &str = "ocore-native-i64-leaf-v1";
/// Absolute path of the clang that assembles native leaves; when unset, the
/// absolute entries of PATH are searched.
pub const NATIVE_CLANG_ENV: &str = "O_NATIVE_CLANG";
/// Absolute path of the ld that links native leaves; when unset, the
/// absolute entries of PATH are searched.
pub const NATIVE_LD_ENV: &str = "O_NATIVE_LD";
/// Expected SHA-256 of the clang bytes; a different clang is refused.
pub const NATIVE_CLANG_SHA256_ENV: &str = "O_NATIVE_CLANG_SHA256";
/// Expected SHA-256 of the ld bytes; a different ld is refused.
pub const NATIVE_LD_SHA256_ENV: &str = "O_NATIVE_LD_SHA256";
/// The library path the native leaf tools get, when a pinned toolchain needs
/// one. the caller's own LD_LIBRARY_PATH never reaches them.
pub const NATIVE_TOOL_LIBRARY_PATH_ENV: &str = "O_NATIVE_TOOL_LIBRARY_PATH";
pub const PROFILE: &str = "linux-elf-i64-acyclic-v1";
pub const X86_CET_PROFILE: &str = "linux-elf-i64-acyclic-x86_64-cet-v1";
#[cfg(any(target_os = "linux", test))]
const MAGIC: u64 = u64::from_le_bytes(*b"OCI64v1\0");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    schema: String,
    entry: String,
    module: NativeModule,
}

/// Canonical evidence for a generated leaf; no paths here confer authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeLeafManifest {
    pub profile: String,
    pub descriptor_sha256: String,
    pub module_sha256: String,
    pub entry: String,
    pub target: String,
    pub parameter_count: usize,
    pub adapter_executable_sha256: String,
    pub tool_environment_sha256: String,
    pub tool_working_directory: PathBuf,
    pub assembly_sha256: String,
    pub assembler: ToolIdentity,
    pub assembler_flags: Vec<String>,
    pub linker: ToolIdentity,
    pub linker_flags: Vec<String>,
    pub executable_sha256: String,
    pub executable_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x86_cet: Option<LinkedX86Cet>,
}

/// Linked image evidence only. Neither CPU nor kernel enforcement is inferred.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkedX86Cet {
    pub feature_and_bits: u32,
    pub endbr64_entries: Vec<String>,
    pub hardware_execution_qualified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolIdentity {
    pub invocation: PathBuf,
    pub executable_sha256: String,
}

struct Audited {
    // Static auditing runs on every host; these fields feed the Linux launcher.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    descriptor: Descriptor,
    parameter_count: usize,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    module_sha256: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    assembler_abi: MachineAbi,
}

fn symbol(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && name != "_start"
        && !name.starts_with("__ostadix_leaf_")
}

fn audit(text: &str) -> Result<Audited> {
    let descriptor: Descriptor =
        serde_json::from_str(text).context("decode static native leaf descriptor")?;
    if descriptor.schema != SCHEMA {
        bail!("native leaf descriptor requires {SCHEMA}");
    }
    let module_bytes = descriptor
        .module
        .to_json()
        .map_err(|e| anyhow::anyhow!("{}", e.message))?;
    // Verify first; the additional whitelist establishes the adapter's closed
    // effect footprint, rather than mistaking structural IR validity for purity.
    let module =
        NativeModule::from_json(&module_bytes).map_err(|e| anyhow::anyhow!("{}", e.message))?;
    if crate::ocore::native_platform::platform_requirement(&module)
        .map_err(|e| anyhow::anyhow!(e.message))?
        .is_some()
    {
        bail!("native scalar leaf excludes external Linux platform effects; an ELF with zero undefined C symbols is not a closed effect footprint");
    }
    if !module.globals.is_empty() || !module.aliases.is_empty() || !module.comdats.is_empty() {
        bail!("native scalar leaf does not admit globals, aliases or COMDAT selection");
    }
    if !module.target.little_endian
        || module.target.pointer_bits != 64
        || !module.target.triple.split('-').any(|part| part == "linux")
        || module.target.tls_profile.is_some()
        || module.target.atomic_profile.is_some()
    {
        bail!("native scalar leaf requires the little-endian 64-bit Linux ELF profile");
    }
    let target = module
        .target
        .triple
        .split('-')
        .next()
        .and_then(Target::from_architecture)
        .context("unsupported native scalar leaf ISA")?;
    let assembler_abi = MachineAbi::from_frontend(target, module.target.abi.as_deref())
        .context("native leaf assembler ABI is unsupported for this ISA")?;
    let scalar = |ty: usize| matches!(module.types.get(ty), Some(Type::Int { bits: 1 | 64 }));
    let i64_type = |ty: usize| matches!(module.types.get(ty), Some(Type::Int { bits: 64 }));
    let operand = |operand: &Operand| -> Result<()> {
        match operand {
            Operand::Value { .. } => Ok(()),
            Operand::Int { ty, .. } if scalar(*ty) => Ok(()),
            _ => bail!("native scalar leaf operand is outside the integer SSA profile"),
        }
    };
    let mut parameter_count = None;
    for function in &module.functions {
        // The importer retains the original compiler declaration when it
        // lowers llvm.trap to Operation::Trap. Structural verification above
        // checks its exact signature; it is metadata, never an external call.
        if function.name == "llvm.trap"
            && function.intrinsic.as_deref() == Some("llvm.trap")
            && function.entry.is_none()
            && function.blocks.is_empty()
            && function.signature.params.is_empty()
            && matches!(
                module.types.get(function.signature.result),
                Some(Type::Void)
            )
        {
            continue;
        }
        if !symbol(&function.name)
            || function.entry.is_none()
            || function.intrinsic.is_some()
            || function.exception_handling.is_some()
            || function.managed_method.is_some()
            || function.comdat.is_some()
            || function.linkage != "external"
            || function.signature.abi != "c"
            || function.signature.variadic
            || function.signature.return_storage.is_some()
            || !i64_type(function.signature.result)
            || !function.signature.params.iter().all(|ty| i64_type(*ty))
        {
            bail!("native scalar leaf requires defined external C-ABI i64 functions without runtime hooks");
        }
        if function.name == descriptor.entry {
            parameter_count = Some(function.params.len());
        }
        let mut positions = BTreeMap::new();
        for (index, block) in function.blocks.iter().enumerate() {
            positions.insert(block.id, index);
        }
        let mut successors = vec![Vec::new(); function.blocks.len()];
        let mut incoming = vec![0usize; function.blocks.len()];
        for (index, block) in function.blocks.iter().enumerate() {
            for instruction in &block.instructions {
                if instruction.result.is_some_and(|result| !scalar(result.ty)) {
                    bail!("native scalar leaf SSA values must be i1 or i64");
                }
                match &instruction.operation {
                    Operation::Trap {} => {}
                    Operation::Binary { lhs, rhs, .. }
                    | Operation::ICmp { lhs, rhs, .. }
                    | Operation::IntegerMinMax { lhs, rhs, .. } => {
                        operand(lhs)?;
                        operand(rhs)?;
                    }
                    Operation::Cast { value, .. } | Operation::Freeze { value } => operand(value)?,
                    Operation::Select {
                        condition,
                        on_true,
                        on_false,
                    } => {
                        operand(condition)?;
                        operand(on_true)?;
                        operand(on_false)?;
                    }
                    Operation::Phi { incoming } => {
                        for item in incoming {
                            operand(&item.value)?;
                        }
                    }
                    _ => bail!(
                        "native scalar leaf forbids memory, calls and external-effect instructions"
                    ),
                }
            }
            let mut edge = |target| -> Result<()> {
                let next = *positions
                    .get(&target)
                    .context("native leaf successor is absent")?;
                successors[index].push(next);
                incoming[next] = incoming[next]
                    .checked_add(1)
                    .context("native leaf CFG indegree overflow")?;
                Ok(())
            };
            match &block.terminator {
                Terminator::Return { value: Some(value) } => operand(value)?,
                Terminator::Jump { target } => edge(*target)?,
                Terminator::Branch {
                    condition,
                    on_true,
                    on_false,
                } => {
                    operand(condition)?;
                    edge(*on_true)?;
                    edge(*on_false)?;
                }
                Terminator::Switch {
                    condition,
                    default,
                    cases,
                } => {
                    operand(condition)?;
                    edge(*default)?;
                    for case in cases {
                        operand(&case.value)?;
                        edge(case.target)?;
                    }
                }
                Terminator::Unreachable => {}
                _ => {
                    bail!("native scalar leaf forbids exception and non-scalar return terminators")
                }
            }
        }
        // Iterative Kahn traversal includes unreachable source blocks: no
        // accepted function or branch is silently omitted to obtain purity.
        let mut ready: VecDeque<_> = incoming
            .iter()
            .enumerate()
            .filter_map(|(i, n)| (*n == 0).then_some(i))
            .collect();
        let mut visited = 0usize;
        while let Some(index) = ready.pop_front() {
            visited += 1;
            for &next in &successors[index] {
                incoming[next] -= 1;
                if incoming[next] == 0 {
                    ready.push_back(next);
                }
            }
        }
        if visited != function.blocks.len() {
            bail!("native scalar leaf requires acyclic control flow");
        }
    }
    let parameter_count =
        parameter_count.context("native scalar leaf entry is not a defined function")?;
    Ok(Audited {
        descriptor,
        parameter_count,
        module_sha256: digest(&module_bytes),
        assembler_abi,
    })
}

pub(crate) fn validate_descriptor(text: &str, arity: usize) -> Result<()> {
    let audited = audit(text)?;
    if audited.parameter_count != arity {
        bail!("native scalar leaf argument count differs from its C signature");
    }
    Ok(())
}

/// The trusted protocol wrapper has no libc, dynamic loader or foreign runtime.
/// It reads one exact frame to EOF, calls the audited C-ABI entry, writes one
/// exact response and exits. All integer argument counts use the platform ABI,
/// including stack arguments; checked arithmetic detects measured size failure.
#[cfg(any(target_os = "linux", test))]
fn wrapper(target: Target, entry: &str, arity: usize, cet: bool) -> Result<String> {
    let registers = if target == Target::X86_64UnknownNone {
        6
    } else {
        8
    };
    let stack = arity
        .saturating_sub(registers)
        .checked_mul(8)
        .context("native leaf stack size overflow")?;
    let stack = stack
        .checked_add(15)
        .context("native leaf stack alignment overflow")?
        & !15;
    let input = arity
        .checked_mul(8)
        .and_then(|n| n.checked_add(8))
        .context("native leaf input size overflow")?;
    let input_offset = stack
        .checked_add(16)
        .context("native leaf frame overflow")?;
    let total = input_offset
        .checked_add(input)
        .and_then(|n| n.checked_add(15))
        .context("native leaf frame overflow")?
        & !15;
    let mut out = String::from("\n.text\n.globl _start\n");
    if cet {
        if target != Target::X86_64UnknownNone {
            bail!("CET wrapper requires x86-64");
        }
        out.push_str(".type _start,@function\n_start:\nendbr64\n");
    } else {
        out.push_str("_start:\n");
    }
    // A deliberate trap is a value failure, not authority to publish a core
    // file or invoke a host core-dump collector. Set non-dumpable after exec
    // (exec would reset a pre-exec PR_SET_DUMPABLE setting).
    out.push_str(match target {
        Target::X86_64UnknownNone => {
            "mov eax,157\nmov edi,4\nxor esi,esi\nsyscall\ntest rax,rax\njne .Lostadix_leaf_fail\n"
        }
        Target::Aarch64UnknownNone => {
            "mov x0,#4\nmov x1,#0\nmov x8,#167\nsvc #0\ncbnz x0,.Lostadix_leaf_fail\n"
        }
        Target::Riscv64UnknownNone => {
            "li a0,4\nli a1,0\nli a7,167\necall\nbnez a0,.Lostadix_leaf_fail\n"
        }
    });
    match target {
        Target::X86_64UnknownNone => {
            out.push_str(&format!(".intel_syntax noprefix\nmovabs rax, {total}\nsub rsp, rax\nmov r12, rsp\nmovabs rax, {input_offset}\nadd r12, rax\nmov r13, r12\nmovabs r14, {input}\n.Lostadix_leaf_read:\nxor eax,eax\nxor edi,edi\nmov rsi,r13\nmov rdx,r14\nsyscall\ncmp rax,-4\nje .Lostadix_leaf_read\ntest rax,rax\njle .Lostadix_leaf_fail\nadd r13,rax\nsub r14,rax\njne .Lostadix_leaf_read\n.Lostadix_leaf_eof:\nxor eax,eax\nxor edi,edi\nmov rsi,rsp\nmov edx,1\nsyscall\ncmp rax,-4\nje .Lostadix_leaf_eof\ntest rax,rax\njne .Lostadix_leaf_fail\nmovabs rax,{MAGIC}\ncmp [r12],rax\njne .Lostadix_leaf_fail\n"));
            for index in registers..arity {
                out.push_str(&format!(
                    "movabs rax,{}\nmov r10,[r12+rax]\nmovabs rax,{}\nmov [rsp+rax],r10\n",
                    8 + index * 8,
                    (index - registers) * 8
                ));
            }
            for (index, reg) in ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
                .iter()
                .take(arity)
                .enumerate()
            {
                out.push_str(&format!(
                    "movabs rax,{}\nmov {reg},[r12+rax]\n",
                    8 + index * 8
                ));
            }
            out.push_str(&format!("call {entry}\nmov r13,rsp\nmovabs rdx,{stack}\nadd r13,rdx\nmov [r13+8],rax\nmovabs rax,{MAGIC}\nmov [r13],rax\nmov r14d,16\n.Lostadix_leaf_write:\nmov eax,1\nmov edi,1\nmov rsi,r13\nmov rdx,r14\nsyscall\ncmp rax,-4\nje .Lostadix_leaf_write\ntest rax,rax\njle .Lostadix_leaf_fail\nadd r13,rax\nsub r14,rax\njne .Lostadix_leaf_write\nxor edi,edi\njmp .Lostadix_leaf_exit\n.Lostadix_leaf_fail:\nmov edi,74\n.Lostadix_leaf_exit:\nmov eax,60\nsyscall\nud2\n"));
            if cet {
                out.push_str(".size _start,.-_start\n");
            }
            out.push_str(".section .note.GNU-stack,\"\",@progbits\n");
        }
        Target::Aarch64UnknownNone => {
            fn imm(out: &mut String, reg: &str, value: u64) {
                out.push_str(&format!("movz {reg},#{}\n", value & 65535));
                for shift in [16, 32, 48] {
                    if (value >> shift) & 65535 != 0 {
                        out.push_str(&format!(
                            "movk {reg},#{},lsl #{shift}\n",
                            (value >> shift) & 65535
                        ));
                    }
                }
            }
            imm(&mut out, "x9", total as u64);
            out.push_str("sub sp,sp,x9\nmov x19,sp\n");
            imm(&mut out, "x9", input_offset as u64);
            out.push_str("add x19,x19,x9\nmov x20,x19\n");
            imm(&mut out, "x21", input as u64);
            out.push_str(".Lostadix_leaf_read:\nmov x0,#0\nmov x1,x20\nmov x2,x21\nmov x8,#63\nsvc #0\ncmn x0,#4\nb.eq .Lostadix_leaf_read\ncmp x0,#0\nb.le .Lostadix_leaf_fail\nadd x20,x20,x0\nsubs x21,x21,x0\nb.ne .Lostadix_leaf_read\n.Lostadix_leaf_eof:\nmov x0,#0\nmov x1,sp\nmov x2,#1\nmov x8,#63\nsvc #0\ncmn x0,#4\nb.eq .Lostadix_leaf_eof\ncbnz x0,.Lostadix_leaf_fail\nldr x10,[x19]\n");
            imm(&mut out, "x9", MAGIC);
            out.push_str("cmp x10,x9\nb.ne .Lostadix_leaf_fail\n");
            for index in registers..arity {
                imm(&mut out, "x9", (8 + index * 8) as u64);
                out.push_str("ldr x10,[x19,x9]\n");
                imm(&mut out, "x9", ((index - registers) * 8) as u64);
                out.push_str("str x10,[sp,x9]\n");
            }
            for index in 0..arity.min(registers) {
                imm(&mut out, "x9", (8 + index * 8) as u64);
                out.push_str(&format!("ldr x{index},[x19,x9]\n"));
            }
            out.push_str(&format!("bl {entry}\nmov x20,sp\n"));
            imm(&mut out, "x9", stack as u64);
            out.push_str("add x20,x20,x9\nstr x0,[x20,#8]\n");
            imm(&mut out, "x9", MAGIC);
            out.push_str("str x9,[x20]\nmov x21,#16\n.Lostadix_leaf_write:\nmov x0,#1\nmov x1,x20\nmov x2,x21\nmov x8,#64\nsvc #0\ncmn x0,#4\nb.eq .Lostadix_leaf_write\ncmp x0,#0\nb.le .Lostadix_leaf_fail\nadd x20,x20,x0\nsubs x21,x21,x0\nb.ne .Lostadix_leaf_write\nmov x0,#0\nb .Lostadix_leaf_exit\n.Lostadix_leaf_fail:\nmov x0,#74\n.Lostadix_leaf_exit:\nmov x8,#93\nsvc #0\nbrk #0\n.section .note.GNU-stack,\"\",@progbits\n");
        }
        Target::Riscv64UnknownNone => {
            out.push_str(&format!(".option norelax\nli t0,{total}\nsub sp,sp,t0\nli t0,{input_offset}\nadd s0,sp,t0\nmv s1,s0\nli s2,{input}\n.Lostadix_leaf_read:\nli a0,0\nmv a1,s1\nmv a2,s2\nli a7,63\necall\nli t0,-4\nbeq a0,t0,.Lostadix_leaf_read\nblez a0,.Lostadix_leaf_fail\nadd s1,s1,a0\nsub s2,s2,a0\nbnez s2,.Lostadix_leaf_read\n.Lostadix_leaf_eof:\nli a0,0\nmv a1,sp\nli a2,1\nli a7,63\necall\nli t0,-4\nbeq a0,t0,.Lostadix_leaf_eof\nbnez a0,.Lostadix_leaf_fail\nld t1,0(s0)\nli t0,{MAGIC}\nbne t0,t1,.Lostadix_leaf_fail\n"));
            for index in registers..arity {
                out.push_str(&format!(
                    "li t0,{}\nadd t0,s0,t0\nld t1,0(t0)\nli t0,{}\nadd t0,sp,t0\nsd t1,0(t0)\n",
                    8 + index * 8,
                    (index - registers) * 8
                ));
            }
            for index in 0..arity.min(registers) {
                out.push_str(&format!(
                    "li t0,{}\nadd t0,s0,t0\nld a{index},0(t0)\n",
                    8 + index * 8
                ));
            }
            out.push_str(&format!("call {entry}\nli t0,{stack}\nadd s1,sp,t0\nsd a0,8(s1)\nli t0,{MAGIC}\nsd t0,0(s1)\nli s2,16\n.Lostadix_leaf_write:\nli a0,1\nmv a1,s1\nmv a2,s2\nli a7,64\necall\nli t0,-4\nbeq a0,t0,.Lostadix_leaf_write\nblez a0,.Lostadix_leaf_fail\nadd s1,s1,a0\nsub s2,s2,a0\nbnez s2,.Lostadix_leaf_write\nli a0,0\nj .Lostadix_leaf_exit\n.Lostadix_leaf_fail:\nli a0,74\n.Lostadix_leaf_exit:\nli a7,93\necall\nunimp\n.section .note.GNU-stack,\"\",@progbits\n"));
        }
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn check_linked_abi(bytes: &[u8], abi: MachineAbi) -> Result<()> {
    let header = bytes
        .first_chunk::<64>()
        .context("native linker produced a truncated ELF header")?;
    if !header.starts_with(b"\x7fELF\x02\x01\x01")
        || !matches!(u16::from_le_bytes([header[16], header[17]]), 2 | 3)
        || u16::from_le_bytes([header[18], header[19]]) != abi.elf_machine()
    {
        bail!("native linker output is not a little-endian ELF64 executable for the selected ISA");
    }
    if !abi.accepts_elf_flags(u32::from_le_bytes(header[48..52].try_into()?)) {
        bail!("native linker output ELF flags differ from the selected ABI");
    }
    Ok(())
}

/// This adapter links exactly one static ELF64 object. Check the final
/// file-backed mappings and the entry points of every source definition.
/// Function sizes bound the entries and their order. The final linked ELF
/// alone does not establish exact body extents within alignment padding.
#[cfg(target_os = "linux")]
fn check_linked_cet(bytes: &[u8], module: &NativeModule) -> Result<LinkedX86Cet> {
    use crate::ocore::native_branch_protection::x86_property_bits;
    use crate::ocore::native_ir::Visibility;
    use anyhow::ensure;
    // All field offsets below refer to fixed-size ELF64 records. File offsets,
    // table counts, string offsets and virtual addresses are untrusted.
    let half = |row: &[u8], i: usize| u16::from_le_bytes(row[i..i + 2].try_into().unwrap());
    let word = |row: &[u8], i: usize| u32::from_le_bytes(row[i..i + 4].try_into().unwrap());
    let wide = |row: &[u8], i: usize| u64::from_le_bytes(row[i..i + 8].try_into().unwrap());
    let data = |start: u64, size: u64| -> Result<&[u8]> {
        let end = start.checked_add(size).context("CET file range overflow")?;
        bytes
            .get(usize::try_from(start)?..usize::try_from(end)?)
            .context("truncated CET file range")
    };
    fn name(strings: &[u8], offset: u32) -> Result<&str> {
        let s = strings
            .get(offset as usize..)
            .context("CET string offset")?;
        let end = s
            .iter()
            .position(|&b| b == 0)
            .context("CET string terminator")?;
        Ok(std::str::from_utf8(&s[..end])?)
    }
    check_linked_abi(bytes, MachineAbi::SysvAmd64)?;
    let h = &bytes[..64];
    ensure!(
        x86_property_bits(module) == 3
            && module.target.triple == "x86_64-unknown-linux-gnu"
            && h[7..16] == [0; 9]
            && half(h, 16) == 2
            && word(h, 20) == 1
            && half(h, 52) == 64
            && half(h, 54) == 56
            && half(h, 58) == 64,
        "expected static x86-64 CET ELF profile"
    );
    let phoff = wide(h, 32);
    let phsize = u64::from(half(h, 56)) * 56;
    let programs = data(phoff, phsize)?;
    let sections = data(wide(h, 40), u64::from(half(h, 60)) * 64)?
        .as_chunks::<64>()
        .0;
    let strings = |idx: usize| -> Result<&[u8]> {
        let section = sections.get(idx).context("missing CET string table")?;
        ensure!(word(section, 4) == 3, "invalid CET string table");
        data(wide(section, 24), wide(section, 32))
    };
    let names = strings(half(h, 62) as usize)?;
    let mut note = None;
    let mut symbols = None;
    let mut code = None;
    let expected = [4, 16, 5, 0x00554e47, 0xc0000002, 4, 3, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    for (index, section) in sections.iter().enumerate() {
        let kind = word(section, 4);
        let flags = wide(section, 8);
        let label = name(names, word(section, 0))?;
        let addr = wide(section, 16);
        let offset = wide(section, 24);
        let size = wide(section, 32);
        if kind == 7 || label == ".note.gnu.property" {
            ensure!(
                kind == 7
                    && flags == 2
                    && label == ".note.gnu.property"
                    && wide(section, 40) == 0
                    && wide(section, 56) == 0
                    && wide(section, 48) == 8
                    && (offset | addr).is_multiple_of(8)
                    && data(offset, size)? == expected
                    && note.is_none(),
                "missing, duplicate or wrong GNU IBT and SHSTK note"
            );
            note = Some((offset, addr, size));
        } else if flags & 4 != 0 || label == ".text" {
            ensure!(
                kind == 1 && flags == 6 && label == ".text" && code.is_none(),
                "expected one CET text section"
            );
            code = Some((index, offset, addr, size));
        } else if kind == 2 || label == ".symtab" {
            ensure!(
                kind == 2
                    && label == ".symtab"
                    && flags == 0
                    && wide(section, 56) == 24
                    && size.is_multiple_of(24)
                    && symbols.is_none(),
                "invalid CET symbol table"
            );
            symbols = Some((data(offset, size)?, strings(word(section, 40) as usize)?));
        }
    }
    let (offset, addr, size) = note.context("missing GNU CET property")?;
    let (text_index, text_offset, text_addr, text_size) = code.context("missing CET text")?;
    let text = data(text_offset, text_size)?;
    let mut property = false;
    let mut note_header = false;
    let mut stack = false;
    let mut phdr = None;
    let mut mapped_note = false;
    let mut mapped_text = false;
    let mut last_page = None;
    for ph in programs.chunks_exact(56) {
        let kind = word(ph, 0);
        let flags = word(ph, 4);
        let file = wide(ph, 8);
        let va = wide(ph, 16);
        let len = wide(ph, 32);
        let alignment = wide(ph, 48);
        match kind {
            1 => {
                // PT_LOAD: only R and RX mappings with disjoint Linux pages.
                let end = va.checked_add(len).context("CET load overflow")?;
                ensure!(
                    len > 0
                        && len == wide(ph, 40)
                        && matches!(flags, 4 | 5)
                        && alignment >= 4096
                        && alignment.is_power_of_two()
                        && va % alignment == file % alignment
                        && last_page.is_none_or(|page| va / 4096 > page),
                    "invalid CET load mapping"
                );
                last_page = Some((end - 1) / 4096);
                data(file, len)?;
                if let Some(address) = phdr.take() {
                    // LLD emits PT_PHDR before the first read-only PT_LOAD.
                    // GNU ld may omit it. Bind it to the table just parsed.
                    let delta = phoff.checked_sub(file).context("CET PHDR before load")?;
                    ensure!(
                        flags == 4
                            && va.checked_add(delta) == Some(address)
                            && delta.checked_add(phsize).is_some_and(|n| n <= len),
                        "unmapped CET program header table"
                    );
                }
                if flags == 5 {
                    ensure!(
                        !mapped_text && (file, va, len) == (text_offset, text_addr, text_size),
                        "CET executable mapping differs from text"
                    );
                    mapped_text = true;
                } else if let Some(delta) = addr.checked_sub(va) {
                    if file.checked_add(delta) == Some(offset)
                        && delta.checked_add(size).is_some_and(|n| n <= len)
                    {
                        mapped_note = true;
                    }
                }
            }
            4 | 0x6474e553 => {
                // PT_NOTE and PT_GNU_PROPERTY
                let seen = if kind == 4 {
                    &mut note_header
                } else {
                    &mut property
                };
                ensure!(
                    !*seen
                        && flags == 4
                        && (file, va, len) == (offset, addr, size)
                        && wide(ph, 40) == size
                        && alignment == 8,
                    "invalid CET property mapping"
                );
                *seen = true;
            }
            6 => {
                ensure!(
                    flags == 4
                        && last_page.is_none()
                        && phdr.is_none()
                        && file == phoff
                        && len == phsize
                        && wide(ph, 40) == phsize
                        && alignment == 8
                        && (file | va).is_multiple_of(8),
                    "invalid CET PT_PHDR"
                );
                phdr = Some(va);
            }
            0x6474e551 if !stack && flags == 6 => stack = true, // non-executable PT_GNU_STACK
            _ => bail!("unexpected program header in static CET leaf"),
        }
    }
    ensure!(
        mapped_note && mapped_text && property && note_header && stack,
        "missing linked CET mapping"
    );
    // The one input .text contains every source definition in emission
    // order followed by the only trusted adapter symbol, _start.
    let (symtab, strtab) = symbols.context("missing CET symbols")?;
    ensure!(
        symtab.starts_with(&[0; 24]),
        "missing or invalid CET STN_UNDEF"
    );
    let mut entries = BTreeMap::new();
    for symbol in symtab.chunks_exact(24).skip(1) {
        let kind = symbol[4] & 15;
        ensure!(kind != 10, "unexpected CET indirect function");
        if kind != 2 {
            continue;
        }
        let label = name(strtab, word(symbol, 0))?;
        let value = wide(symbol, 8);
        let extent = wide(symbol, 16);
        let start = value
            .checked_sub(text_addr)
            .context("CET entry outside text")?;
        let end = start.checked_add(extent).context("CET symbol overflow")?;
        ensure!(
            half(symbol, 6) as usize == text_index
                && extent >= 4
                && end <= text_size
                && text[usize::try_from(start)?..].starts_with(&[0xf3, 0x0f, 0x1e, 0xfa])
                && entries
                    .insert(start, (label, end, symbol[4], symbol[5]))
                    .is_none(),
            "invalid CET function entry"
        );
        if label == "_start" {
            ensure!(
                value == wide(h, 24) && end == text_size,
                "CET ELF entry is not the adapter"
            );
        }
    }
    let mut end = 0_u64;
    let mut endbr64_entries = Vec::new();
    let mut expected = module
        .functions
        .iter()
        .filter(|f| f.entry.is_some())
        .map(|f| (f.name.as_str(), f.alignment.max(4), f.visibility))
        .chain(std::iter::once(("_start", 1, Visibility::Default)));
    for (start, (label, next, info, other)) in entries {
        let (wanted, alignment, visibility) = expected.next().context("extra CET definition")?;
        // LLD localizes hidden definitions. GNU ld keeps their global binding.
        let binding = match visibility {
            Visibility::Default => (info, other) == (0x12, 0),
            Visibility::Hidden => matches!(info, 0x02 | 0x12) && other == 2,
            Visibility::Protected => (info, other) == (0x12, 3),
        };
        ensure!(
            binding
                && label == wanted
                && text_addr.is_multiple_of(alignment)
                && end.checked_next_multiple_of(alignment) == Some(start),
            "unexpected CET function identity, location or visibility"
        );
        endbr64_entries.push(label.to_owned());
        end = next;
    }
    ensure!(expected.next().is_none(), "missing CET definition");
    Ok(LinkedX86Cet {
        feature_and_bits: 3,
        endbr64_entries,
        hardware_execution_qualified: false,
    })
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct SealedImage {
    file: File,
    sha256: String,
    bytes: usize,
}

#[cfg(target_os = "linux")]
impl SealedImage {
    fn new(bytes: &[u8]) -> Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let fd = unsafe {
            libc::memfd_create(
                c"ostadix-native-i64".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("create sealed native image");
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(bytes)?;
        if unsafe { libc::fchmod(fd, 0o500) } != 0
            || unsafe {
                libc::fcntl(
                    file.as_raw_fd(),
                    libc::F_ADD_SEALS,
                    libc::F_SEAL_WRITE
                        | libc::F_SEAL_GROW
                        | libc::F_SEAL_SHRINK
                        | libc::F_SEAL_SEAL,
                )
            } < 0
        {
            return Err(std::io::Error::last_os_error()).context("seal native image");
        }
        Ok(Self {
            file,
            sha256: digest(bytes),
            bytes: bytes.len(),
        })
    }
    fn verify(&self) -> Result<()> {
        use std::os::fd::AsRawFd;
        let seals = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GET_SEALS) };
        let expected =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        if seals < 0
            || seals & expected != expected
            || self.file.metadata()?.len() != self.bytes as u64
        {
            bail!("native image lost its immutable lease");
        }
        Ok(())
    }
    fn command(&self) -> Result<Command> {
        use std::os::fd::AsRawFd;
        self.verify()?;
        // The parent's sealed descriptor survives Command's pre-exec fd
        // cleanup. The kernel opens this exact immutable inode, never a mutable
        // artifact pathname; no fallback path execution is permitted.
        Ok(Command::new(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.file.as_raw_fd()
        )))
    }
}

#[derive(Debug)]
pub(crate) struct PreparedLeaf {
    pub manifest: NativeLeafManifest,
    manifest_binding: String,
    #[cfg(target_os = "linux")]
    image: SealedImage,
}

impl PreparedLeaf {
    pub(crate) fn verify(&self) -> Result<()> {
        if digest(&serde_json::to_vec(&self.manifest)?) != self.manifest_binding {
            bail!("native leaf manifest changed after construction");
        }
        #[cfg(target_os = "linux")]
        {
            self.image.verify()?;
            if self.image.sha256 != self.manifest.executable_sha256 {
                bail!("native leaf executable binding differs from its lease");
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!("native scalar leaf execution requires Linux sealed ELF leases")
        }
    }
    /// Run the sealed leaf under the process-wide knobs, with no request
    /// cancellation; tests use it, the executor passes its own watch.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn execute(&self, arguments: &[i64]) -> Result<OValue> {
        self.execute_watched(arguments, &ChildWatch::from_knobs(None)?)
    }

    /// Run the sealed leaf under `watch`: the configured step limit and the
    /// request's cancellation kill its process group, and a long run warns.
    #[cfg(target_os = "linux")]
    pub(crate) fn execute_watched(
        &self,
        arguments: &[i64],
        watch: &ChildWatch<'_>,
    ) -> Result<OValue> {
        if arguments.len() != self.manifest.parameter_count {
            bail!("native leaf argument count mismatch");
        }
        #[cfg(target_os = "linux")]
        {
            self.verify()?;
            use std::os::unix::process::CommandExt;
            let mut child = self
                .image
                .command()?
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .context("launch admitted owned native scalar leaf")?;
            let stdout = child
                .stdout
                .take()
                .context("native leaf stdout unavailable")?;
            let reader = child_watch::capture(stdout);
            let write = (|| -> Result<()> {
                let mut input = child
                    .stdin
                    .take()
                    .context("native leaf stdin unavailable")?;
                input.write_all(&MAGIC.to_le_bytes())?;
                for argument in arguments {
                    input.write_all(&argument.to_le_bytes())?;
                }
                Ok(())
            })();
            if let Err(error) = write {
                // SAFETY: killpg only signals the leaf's own unreaped group.
                unsafe {
                    libc::killpg(child.id() as libc::pid_t, libc::SIGKILL);
                }
                let _ = child.wait();
                return Err(error).context("send native scalar frame");
            }
            let status = child_watch::wait(&mut child, "leaf", watch)?;
            let stdout = child_watch::captured(reader, "leaf stdout")?;
            if !status.success() {
                bail!("owned native scalar leaf failed: {status}");
            }
            if stdout.len() != 16 || stdout[..8] != MAGIC.to_le_bytes() {
                bail!("owned native scalar leaf returned an invalid exact frame");
            }
            let value =
                i64::from_le_bytes(stdout[8..].try_into().expect("checked response length"));
            crate::lifecycle_trace::lifecycle_trace(
                "native_leaf.executed",
                format!(
                    "descriptor={} executable={} profile={}",
                    self.manifest.descriptor_sha256,
                    self.manifest.executable_sha256,
                    self.manifest.profile
                ),
            );
            Ok(OValue::big_int(value))
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn execute(&self, arguments: &[i64]) -> Result<OValue> {
        if arguments.len() != self.manifest.parameter_count {
            bail!("native leaf argument count mismatch");
        }
        bail!("native scalar leaf execution requires Linux")
    }
}

pub(crate) fn argument(value: &OValue) -> Result<i64> {
    use num_traits::ToPrimitive;
    match value {
        OValue::Number {
            v: ONumber::Int { v },
        } => v
            .to_i64()
            .context("native scalar argument exceeds signed i64"),
        OValue::Text { v } => {
            let parsed: i64 = v
                .utf8
                .parse()
                .context("native scalar text argument must be a signed i64 decimal")?;
            if parsed.to_string() != v.utf8 {
                bail!("native scalar text argument must be canonical signed decimal");
            }
            Ok(parsed)
        }
        _ => bail!("native scalar argument must be an integer or canonical signed decimal text"),
    }
}

#[cfg(target_os = "linux")]
struct BuildDirectory(PathBuf);
#[cfg(target_os = "linux")]
impl BuildDirectory {
    fn new() -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        loop {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("{e}"))?;
            let path =
                std::env::temp_dir().join(format!("ostadix-native-i64-{}", hex::encode(random)));
            let path = if path.is_absolute() {
                path
            } else {
                std::env::current_dir()?.join(path)
            };
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}
#[cfg(target_os = "linux")]
impl Drop for BuildDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn prepare(text: &str) -> Result<Arc<PreparedLeaf>> {
    let audited = audit(text)?;
    #[cfg(target_os = "linux")]
    {
        let host = Target::from_architecture(std::env::consts::ARCH)
            .context("native scalar host ISA is unsupported")?;
        if host != audited.assembler_abi.target() {
            bail!("native scalar leaf target must match the Linux host ISA");
        }
        let tool_working_directory =
            std::env::current_dir().context("capture native tool working directory")?;
        let tool_search_path = std::env::var_os("PATH");
        fn tool(
            name: &str,
            pin_env: &str,
            sha_env: &str,
            search_path: &Option<std::ffi::OsString>,
        ) -> Result<(ToolIdentity, SealedImage)> {
            let invocation = locate_tool(name, pin_env, std::env::var_os(pin_env), search_path)?;
            let bytes = fs::read(&invocation)
                .with_context(|| format!("read native leaf {name} {}", invocation.display()))?;
            if !bytes.starts_with(b"\x7fELF") {
                bail!("native leaf {name} must be an ELF executable, not a script launcher");
            }
            // the sealed copy is what runs, so checking these bytes checks it.
            check_tool_sha256(name, sha_env, std::env::var(sha_env).ok(), &digest(&bytes))?;
            let image = SealedImage::new(&bytes)?;
            Ok((
                ToolIdentity {
                    invocation,
                    executable_sha256: image.sha256.clone(),
                },
                image,
            ))
        }
        let tool_library_path = tool_library_path(std::env::var_os(NATIVE_TOOL_LIBRARY_PATH_ENV))?;
        fn tool_environment(command: &mut Command, library_path: &Option<std::ffi::OsString>) {
            command.env_clear().env("LC_ALL", "C");
            if let Some(path) = library_path {
                command.env("LD_LIBRARY_PATH", path);
            }
        }
        fn run(
            mut command: Command,
            label: &str,
            library_path: &Option<std::ffi::OsString>,
            cwd: &std::path::Path,
            build: &std::path::Path,
            invocation: &std::path::Path,
        ) -> Result<()> {
            use std::os::unix::process::CommandExt;
            tool_environment(&mut command, library_path);
            let mut child = command
                .current_dir(cwd)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .process_group(0)
                .spawn()
                .context("launch pinned native assembly tool")?;
            let stderr = child
                .stderr
                .take()
                .context("native tool stderr unavailable")?;
            let reader = child_watch::capture(stderr);
            // admission has no request token; the configured limit still applies.
            let status = child_watch::wait(&mut child, label, &ChildWatch::from_knobs(None)?)?;
            let stderr = child_watch::captured(reader, "tool stderr")?;
            if !status.success() {
                bail!(
                    "trusted native assembly/link failed ({status}): {}",
                    scrub_tool_text(&stderr, build, invocation, cwd)
                );
            }
            Ok(())
        }
        let (assembler, assembler_image) = tool(
            "clang",
            NATIVE_CLANG_ENV,
            NATIVE_CLANG_SHA256_ENV,
            &tool_search_path,
        )?;
        let (linker, linker_image) =
            tool("ld", NATIVE_LD_ENV, NATIVE_LD_SHA256_ENV, &tool_search_path)?;
        let mut assembly = crate::ocore::native_codegen::emit(
            &audited.descriptor.module,
            audited.assembler_abi.target(),
        )
        .map_err(|e| anyhow::anyhow!("{}", e.message))?;
        let cet = audited.descriptor.module.x86_branch_protection.is_some();
        assembly.push_str(&wrapper(
            audited.assembler_abi.target(),
            &audited.descriptor.entry,
            audited.parameter_count,
            cet,
        )?);
        let directory = BuildDirectory::new()?;
        let source = directory.0.join("leaf.s");
        let object = directory.0.join("leaf.o");
        let executable = directory.0.join("leaf.elf");
        fs::write(&source, &assembly)?;
        use std::os::unix::process::CommandExt as _;
        let mut assembler_flags = vec![
            "--no-default-config".to_string(),
            "-fintegrated-as".into(),
            "-c".into(),
            "-x".into(),
            "assembler".into(),
            "-target".into(),
            audited.descriptor.module.target.triple.clone(),
        ];
        assembler_flags.extend(
            audited
                .assembler_abi
                .assembler_flags()
                .iter()
                .map(|&flag| flag.to_owned()),
        );
        let mut assemble = assembler_image.command()?;
        assemble
            .arg0(&assembler.invocation)
            .args(&assembler_flags)
            .arg(&source)
            .arg("-o")
            .arg(&object);
        run(
            assemble,
            "clang",
            &tool_library_path,
            &tool_working_directory,
            &directory.0,
            &assembler.invocation,
        )?;
        let mut link = linker_image.command()?;
        let linker_flags = vec![
            "-static".to_string(),
            "--build-id=none".into(),
            "-e".into(),
            "_start".into(),
        ];
        link.arg0(&linker.invocation)
            .args(&linker_flags)
            .arg(&object)
            .arg("-o")
            .arg(&executable);
        run(
            link,
            "ld",
            &tool_library_path,
            &tool_working_directory,
            &directory.0,
            &linker.invocation,
        )?;
        let bytes = fs::read(&executable)?;
        let x86_cet = if cet {
            Some(check_linked_cet(&bytes, &audited.descriptor.module)?)
        } else {
            check_linked_abi(&bytes, audited.assembler_abi)?;
            None
        };
        let image = SealedImage::new(&bytes)?;
        let environment_sha256 = tool_environment_sha256(tool_library_path.as_deref());
        let manifest = NativeLeafManifest {
            profile: if cet { X86_CET_PROFILE } else { PROFILE }.into(),
            x86_cet,
            descriptor_sha256: digest(text.as_bytes()),
            module_sha256: audited.module_sha256,
            entry: audited.descriptor.entry,
            target: audited.descriptor.module.target.triple,
            parameter_count: audited.parameter_count,
            adapter_executable_sha256: digest(&fs::read("/proc/self/exe")?),
            tool_environment_sha256: environment_sha256,
            tool_working_directory,
            assembly_sha256: digest(assembly.as_bytes()),
            assembler,
            assembler_flags,
            linker,
            linker_flags,
            executable_sha256: image.sha256.clone(),
            executable_bytes: image.bytes,
        };
        crate::lifecycle_trace::lifecycle_trace(
            "native_leaf.prepared",
            serde_json::to_string(&manifest)?,
        );
        let manifest_binding = digest(&serde_json::to_vec(&manifest)?);
        Ok(Arc::new(PreparedLeaf {
            manifest,
            manifest_binding,
            image,
        }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = audited;
        bail!("native scalar leaf execution requires Linux sealed ELF leases")
    }
}

// ############################################################################
// tool resolution
// ############################################################################

/// The absolute path of native leaf tool `name`: the pinned path in `pin_env`
/// when set, else the first absolute PATH entry holding an executable file.
/// why absolute only: an empty or relative PATH entry resolves against the
/// caller's cwd, so running O inside an untrusted checkout would run its
/// `./clang`. such entries are skipped, never consulted.
#[cfg(target_os = "linux")]
fn locate_tool(
    name: &str,
    pin_env: &str,
    pin: Option<std::ffi::OsString>,
    search_path: &Option<std::ffi::OsString>,
) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let runnable = |path: &std::path::Path| {
        fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    };
    if let Some(pin) = pin {
        let path = PathBuf::from(pin);
        if !path.is_absolute() {
            bail!(
                "{pin_env} must be an absolute path to {name}, got {}",
                path.display()
            );
        }
        if !runnable(&path) {
            bail!(
                "{pin_env} names {}, which is not an executable file",
                path.display()
            );
        }
        return Ok(path);
    }
    let mut searched = Vec::new();
    let mut skipped = Vec::new();
    for entry in search_path.iter().flat_map(std::env::split_paths) {
        if !entry.is_absolute() {
            skipped.push(format!("{:?}", entry.display().to_string()));
            continue;
        }
        let candidate = entry.join(name);
        if runnable(&candidate) {
            return Ok(candidate);
        }
        searched.push(entry.display().to_string());
    }
    // say where we looked and how to fix it, not just "cannot find".
    let searched = if searched.is_empty() {
        "no absolute PATH entries".to_string()
    } else {
        searched.join(", ")
    };
    let skipped = if skipped.is_empty() {
        String::new()
    } else {
        format!(
            "; skipped empty or relative PATH entries {}",
            skipped.join(", ")
        )
    };
    bail!(
        "locate trusted native leaf {name}: {pin_env} is unset and no executable {name} \
         was found in {searched}{skipped}; set {pin_env} to the absolute path of {name}"
    )
}

/// Why a test that really assembles and links a leaf cannot run here, if it
/// cannot. it asks the same absolute-path lookup `prepare` uses, so pinning
/// `O_NATIVE_CLANG` / `O_NATIVE_LD` to absolute paths makes such tests run.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn missing_native_tool() -> Option<String> {
    let search_path = std::env::var_os("PATH");
    [("clang", NATIVE_CLANG_ENV), ("ld", NATIVE_LD_ENV)]
        .into_iter()
        .find_map(|(name, pin_env)| {
            locate_tool(name, pin_env, std::env::var_os(pin_env), &search_path)
                .err()
                .map(|error| format!("{error:#}"))
        })
}

/// The tools' LD_LIBRARY_PATH: only what `O_NATIVE_TOOL_LIBRARY_PATH` sets,
/// and only absolute entries, so a hostile library dir in the caller's own
/// LD_LIBRARY_PATH (or a relative entry resolved against the cwd) cannot
/// load into the trusted assembler or linker.
fn tool_library_path(configured: Option<std::ffi::OsString>) -> Result<Option<std::ffi::OsString>> {
    let Some(configured) = configured else {
        return Ok(None);
    };
    if let Some(entry) = std::env::split_paths(&configured).find(|entry| !entry.is_absolute()) {
        bail!(
            "{NATIVE_TOOL_LIBRARY_PATH_ENV} entries must be absolute, got {:?}",
            entry.display().to_string()
        );
    }
    Ok(Some(configured))
}

/// Refuse tool bytes whose SHA-256 differs from the pin in `sha_env`. a pin
/// that is not 64 lowercase hex digits is an error, not "no pin".
fn check_tool_sha256(name: &str, sha_env: &str, pin: Option<String>, actual: &str) -> Result<()> {
    let Some(pin) = pin else {
        return Ok(());
    };
    if pin.len() != 64
        || !pin
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("{sha_env} must be 64 lowercase hex digits, got {pin:?}");
    }
    if pin != actual {
        bail!("native leaf {name} has SHA-256 {actual}, but {sha_env} pins {pin}; refusing it");
    }
    Ok(())
}

/// Tool stderr with the private build directory replaced by a fixed name:
/// errors never carry temp paths, and the text stays the same across runs.
#[cfg(target_os = "linux")]
fn scrub_tool_text(
    stderr: &[u8],
    build: &std::path::Path,
    invocation: &std::path::Path,
    cwd: &std::path::Path,
) -> String {
    let mut text = String::from_utf8_lossy(stderr).into_owned();
    text = text.replace(&*build.to_string_lossy(), "<native build directory>");
    // GNU ld prefixes its messages with argv0, the tool's absolute path.
    if let Some(name) = invocation.file_name() {
        text = text.replace(&*invocation.to_string_lossy(), &name.to_string_lossy());
    }
    let cwd = cwd.to_string_lossy();
    if cwd.len() > 1 {
        text = text.replace(&*cwd, "<tool working directory>");
    }
    text
}

#[cfg(target_os = "linux")]
fn tool_environment_sha256(library_path: Option<&std::ffi::OsStr>) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut hash = Sha256::new();
    hash.update(b"ostadix-native-leaf-tool-environment/v1\0LC_ALL\0C\0LD_LIBRARY_PATH\0");
    if let Some(value) = library_path {
        hash.update([1]);
        hash.update((value.as_bytes().len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    } else {
        hash.update([0]);
    }
    hex::encode(hash.finalize())
}

#[cfg(test)]
#[path = "native_leaf_tests.rs"]
mod independent_tests;

pub(crate) fn validate_manifests(manifests: &[NativeLeafManifest]) -> Result<()> {
    let mut previous = None;
    for manifest in manifests {
        if let Some(cet) = &manifest.x86_cet {
            let Some((wrapper, source)) = cet.endbr64_entries.split_last() else {
                bail!("empty CET entry inventory");
            };
            let mut names = std::collections::BTreeSet::new();
            if manifest.profile != X86_CET_PROFILE
                || manifest.target != "x86_64-unknown-linux-gnu"
                || cet.feature_and_bits != 3
                || cet.hardware_execution_qualified
                || wrapper != "_start"
                || !source.contains(&manifest.entry)
                || source
                    .iter()
                    .any(|name| !symbol(name) || !names.insert(name))
            {
                bail!("invalid linked x86-64 CET leaf evidence");
            }
        } else if manifest.profile != PROFILE {
            bail!("invalid native leaf manifest profile");
        }
        if manifest.executable_bytes == 0
            || !symbol(&manifest.entry)
            || !manifest.tool_working_directory.is_absolute()
            || !manifest.assembler.invocation.is_absolute()
            || !manifest.linker.invocation.is_absolute()
            || previous.is_some_and(|key: &str| key >= manifest.descriptor_sha256.as_str())
        {
            bail!("invalid native leaf manifest profile, identity or ordering");
        }
        for sha in [
            &manifest.descriptor_sha256,
            &manifest.module_sha256,
            &manifest.adapter_executable_sha256,
            &manifest.tool_environment_sha256,
            &manifest.assembly_sha256,
            &manifest.assembler.executable_sha256,
            &manifest.linker.executable_sha256,
            &manifest.executable_sha256,
        ] {
            if sha.len() != 64
                || !sha
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                bail!("invalid native leaf SHA-256 binding");
            }
        }
        previous = Some(manifest.descriptor_sha256.as_str());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_descriptor(arity: usize, trap: bool) -> String {
    let target = Target::from_architecture(std::env::consts::ARCH).expect("native leaf test ISA");
    test_descriptor_for(target, arity, trap)
}

#[cfg(test)]
fn test_descriptor_for(target: Target, arity: usize, trap: bool) -> String {
    use serde_json::json;
    // Clang 22 Linux data layouts for the synthetic integer module on each ABI.
    let data_layout = match target {
        Target::X86_64UnknownNone => "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
        Target::Aarch64UnknownNone => "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
        Target::Riscv64UnknownNone => "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
    };
    let mut profile = json!({
        "triple": format!("{}-unknown-linux-gnu", target.architecture()),
        "data_layout": data_layout,
        "pointer_bits": 64,
        "little_endian": true,
    });
    if target == Target::Riscv64UnknownNone {
        profile["abi"] = json!("lp64d");
    }
    let value = |id| json!({"kind":"value","id":id});
    let mut instructions = Vec::new();
    let result = if trap {
        instructions.push(json!({"result":null,"operation":{"op":"trap"}}));
        json!({"op":"unreachable"})
    } else {
        let mut current = json!({"kind":"int","ty":1,"bits":"1"});
        for id in 0..arity {
            instructions.push(json!({"result":{"id":arity+id,"ty":1},"operation":{"op":"binary","kind":"add","lhs":current,"rhs":value(id),"flags":[]}}));
            current = value(arity + id);
        }
        json!({"op":"return","value":current})
    };
    let signature = |params: Vec<usize>, result| json!({"params":params,"result":result,"abi":"c","variadic":false});
    let mut functions = vec![
        json!({"name":"native_add","linkage":"external","signature":signature(vec![1;arity],1),"params":(0..arity).map(|id|json!({"id":id,"ty":1})).collect::<Vec<_>>(),"entry":0,"blocks":[{"id":0,"instructions":instructions,"terminator":result}]}),
    ];
    if trap {
        functions.push(json!({"name":"llvm.trap","linkage":"external","signature":signature(Vec::new(),0),"params":[],"entry":null,"blocks":[],"intrinsic":"llvm.trap"}));
    }
    json!({"schema":SCHEMA,"entry":"native_add","module":{"format":"ocore-native-module-v1","name":"graph-native-scalar-test","target":profile,"semantics":"llvm_defined_behavior_v1","types":[{"kind":"void"},{"kind":"int","bits":64},{"kind":"int","bits":1}],"globals":[],"functions":functions,"provenance":{"input_sha256":"0".repeat(64),"frontend":"native-leaf-regression","frontend_version":"1","importer":"regression-fixture","importer_version":"1","source_function_count":if trap {2}else{1},"source_global_count":0,"refinements":[]}}}).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn tool_stderr_never_carries_local_paths() {
        let build = std::path::Path::new("/tmp/ostadix-native-i64-0123abcd");
        let ld = std::path::Path::new("/home/someone/.nix-profile/bin/ld");
        let cwd = std::path::Path::new("/home/someone/project");
        let stderr = b"/tmp/ostadix-native-i64-0123abcd/leaf.s:3:1: error: bad\n\
            /home/someone/.nix-profile/bin/ld: cannot open /home/someone/project/x\n";
        let text = scrub_tool_text(stderr, build, ld, cwd);
        assert_eq!(
            text,
            "<native build directory>/leaf.s:3:1: error: bad\n\
             ld: cannot open <tool working directory>/x\n"
        );
        assert!(!text.contains("/home/someone"), "{text}");
    }
    /// A private dir holding an executable stand-in named `name`.
    #[cfg(target_os = "linux")]
    fn fake_tool_dir(name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let dir = std::env::temp_dir().join(format!("o-native-tool-test-{}", hex::encode(random)));
        fs::create_dir(&dir).unwrap();
        let tool = dir.join(name);
        fs::write(&tool, b"\x7fELF").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tools_come_from_a_pin_or_absolute_path_entries_never_the_cwd() {
        let dir = fake_tool_dir("clang");
        // the same dir, spelled relative to the test's cwd.
        let cwd = std::env::current_dir().unwrap();
        let mut relative = PathBuf::new();
        for _ in cwd.components().skip(1) {
            relative.push("..");
        }
        relative.push(dir.strip_prefix("/").unwrap());
        assert!(relative.is_relative() && relative.join("clang").is_file());
        let path = |entries: &[&std::path::Path]| Some(std::env::join_paths(entries).unwrap());
        let empty = std::path::Path::new("");
        let dot = std::path::Path::new(".");
        // empty, dot and relative entries are never searched, even when they
        // hold the tool.
        let error = locate_tool(
            "clang",
            NATIVE_CLANG_ENV,
            None,
            &path(&[empty, dot, &relative]),
        )
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("O_NATIVE_CLANG is unset"), "{text}");
        assert!(text.contains("no absolute PATH entries"), "{text}");
        assert!(
            text.contains("skipped empty or relative PATH entries"),
            "{text}"
        );
        assert!(
            text.contains("set O_NATIVE_CLANG to the absolute path"),
            "{text}"
        );
        let error = locate_tool(
            "clang",
            NATIVE_CLANG_ENV,
            None,
            &path(&[std::path::Path::new("/nonexistent-o-dir")]),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("found in /nonexistent-o-dir;"),
            "{error:#}"
        );
        assert_eq!(
            locate_tool(
                "clang",
                NATIVE_CLANG_ENV,
                None,
                &path(&[empty, &relative, &dir])
            )
            .unwrap(),
            dir.join("clang")
        );
        // a pin wins over PATH, must be absolute and must name an executable.
        let pinned = dir.join("clang");
        assert_eq!(
            locate_tool(
                "clang",
                NATIVE_CLANG_ENV,
                Some(pinned.clone().into()),
                &None
            )
            .unwrap(),
            pinned
        );
        let error = locate_tool(
            "clang",
            NATIVE_CLANG_ENV,
            Some(relative.join("clang").into()),
            &path(&[&dir]),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("must be an absolute path"),
            "{error:#}"
        );
        let error = locate_tool(
            "clang",
            NATIVE_CLANG_ENV,
            Some(dir.join("missing").into()),
            &path(&[&dir]),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("not an executable file"),
            "{error:#}"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tools_never_inherit_the_callers_library_path() {
        // the caller's LD_LIBRARY_PATH is not read at all; only the explicit
        // knob reaches the tools, and only with absolute entries.
        assert_eq!(tool_library_path(None).unwrap(), None);
        let configured = std::ffi::OsString::from("/opt/llvm/lib:/opt/llvm/lib64");
        assert_eq!(
            tool_library_path(Some(configured.clone())).unwrap(),
            Some(configured)
        );
        for relative in ["lib", "/opt/llvm/lib::/x", "./lib:/opt/llvm/lib"] {
            let error = tool_library_path(Some(relative.into())).unwrap_err();
            assert!(
                format!("{error:#}").contains("must be absolute"),
                "{relative}: {error:#}"
            );
        }
    }

    #[test]
    fn a_tool_whose_bytes_differ_from_its_pin_is_refused() {
        let actual = digest(b"clang bytes");
        check_tool_sha256("clang", NATIVE_CLANG_SHA256_ENV, None, &actual).unwrap();
        check_tool_sha256(
            "clang",
            NATIVE_CLANG_SHA256_ENV,
            Some(actual.clone()),
            &actual,
        )
        .unwrap();
        let other = digest(b"another clang");
        let error =
            check_tool_sha256("clang", NATIVE_CLANG_SHA256_ENV, Some(other), &actual).unwrap_err();
        assert!(format!("{error:#}").contains("refusing it"), "{error:#}");
        for malformed in ["", "abc", &actual.to_uppercase()] {
            let error = check_tool_sha256(
                "clang",
                NATIVE_CLANG_SHA256_ENV,
                Some(malformed.to_string()),
                &actual,
            )
            .unwrap_err();
            assert!(
                format!("{error:#}").contains("64 lowercase hex"),
                "{error:#}"
            );
        }
    }

    #[test]
    fn scalar_leaf_does_not_hide_pointer_effects_inside_an_integer_operand() {
        let mut descriptor: serde_json::Value =
            serde_json::from_str(&test_descriptor(1, false)).unwrap();
        descriptor["module"]["types"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"kind":"pointer","address_space":0}));
        let block = &mut descriptor["module"]["functions"][0]["blocks"][0];
        block["instructions"] = serde_json::json!([]);
        block["terminator"] = serde_json::json!({"op":"return","value":{
            "kind":"pointer_to_integer","ty":1,
            "pointer":{"kind":"pointer_bits","ty":3,"bits":"17"}}});
        let module: NativeModule = serde_json::from_value(descriptor["module"].clone()).unwrap();
        crate::ocore::native_verify::verify(&module).unwrap();
        assert!(
            module.globals.is_empty(),
            "the operand audit must close the hidden-global shortcut"
        );
        let error = validate_descriptor(&descriptor.to_string(), 1).unwrap_err();
        assert!(format!("{error:#}").contains("operand"), "{error:#}");
    }

    #[test]
    fn native_leaf_audits_every_function_and_rejects_cycles_and_supplied_code() {
        let good = test_descriptor(1, false);
        validate_descriptor(&good, 1).unwrap();
        assert!(validate_descriptor(&good, 2).is_err());
        let mut descriptor: serde_json::Value = serde_json::from_str(&good).unwrap();
        descriptor["executable"] = serde_json::json!("/tmp/supplied-elf");
        assert!(validate_descriptor(&descriptor.to_string(), 1).is_err());
        descriptor.as_object_mut().unwrap().remove("executable");
        descriptor["module"]["functions"][0]["blocks"][0]["terminator"] =
            serde_json::json!({"op":"jump","target":1});
        descriptor["module"]["functions"][0]["blocks"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id":1,"instructions":[],"terminator":{"op":"jump","target":1}
            }));
        let module: NativeModule = serde_json::from_value(descriptor["module"].clone()).unwrap();
        NativeModule::from_json(&module.to_json().unwrap()).unwrap();
        let error = validate_descriptor(&descriptor.to_string(), 1).unwrap_err();
        assert!(format!("{error:#}").contains("acyclic"), "{error:#}");
        let mut descriptor: serde_json::Value = serde_json::from_str(&good).unwrap();
        let mut external = descriptor["module"]["functions"][0].clone();
        external["name"] = serde_json::json!("unreachable_external");
        external["entry"] = serde_json::Value::Null;
        external["blocks"] = serde_json::json!([]);
        descriptor["module"]["functions"]
            .as_array_mut()
            .unwrap()
            .push(external);
        descriptor["module"]["provenance"]["source_function_count"] = serde_json::json!(2);
        assert!(
            validate_descriptor(&descriptor.to_string(), 1).is_err(),
            "unused externals must not disappear"
        );
    }
    #[test]
    fn native_leaf_wrappers_cover_all_scalar_stack_abis_without_count_gate() {
        for &target in Target::ALL {
            let descriptor = test_descriptor_for(target, 12, false);
            let audited = audit(&descriptor).unwrap();
            assert_eq!(audited.assembler_abi.target(), target);
            crate::ocore::native_codegen::emit(&audited.descriptor.module, target).unwrap();
            let wrapper = wrapper(target, "native_add", 12, false).unwrap();
            assert!(wrapper.contains("native_add"));
            assert!(wrapper.contains(".Lostadix_leaf_eof"));
            assert!(wrapper.contains(".Lostadix_leaf_write"));
        }
        validate_descriptor(&test_descriptor(600, false), 600).unwrap();
    }
    #[test]
    fn native_leaf_scalar_crossing_is_exact() {
        for value in [i64::MIN, 0, 42, i64::MAX] {
            assert_eq!(argument(&OValue::big_int(value)).unwrap(), value);
            assert_eq!(argument(&OValue::str_(value.to_string())).unwrap(), value);
        }
        for text in ["01", "+1", " 1", "1.0", "9223372036854775808"] {
            assert!(argument(&OValue::str_(text)).is_err());
        }
        assert!(argument(&OValue::Bool { v: true }).is_err());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn native_leaf_runs_owned_sealed_code_with_stack_arguments_and_trap_failure() {
        let leaf = prepare(&test_descriptor(12, false)).unwrap();
        validate_manifests(std::slice::from_ref(&leaf.manifest)).unwrap();
        let arguments: Vec<i64> = (1..=12).collect();
        assert_eq!(argument(&leaf.execute(&arguments).unwrap()).unwrap(), 79);
        let mut writable = &leaf.image.file;
        assert!(
            writable.write_all(b"changed").is_err(),
            "sealed executable must reject mutation"
        );
        let trap = prepare(&test_descriptor(1, true)).unwrap();
        assert!(
            trap.execute(&[41]).is_err(),
            "trap must not publish a scalar result"
        );
    }
}
