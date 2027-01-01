//! Validate Clang's inline thread access as an explicit Linux dependency.
//! No text from the source witness is used as machine code.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use super::native_ir::*;
use super::native_platform::{LinuxProviderExecution, LinuxProviderPrivilege, PlatformRequirement};
use super::Diagnostic;

fn invalid() -> Diagnostic {
    error_diagnostic("unsupported Linux inline thread read or thread provider combination")
}

struct Access {
    arch: &'static str,
    location: &'static str,
    assembly: &'static [u8],
    constraints: &'static [u8],
    side_effects: bool,
}

fn access(module: &NativeModule, function: &Function) -> Result<Access, Diagnostic> {
    let t = &module.target;
    let abi = function.source_abi.as_ref().ok_or_else(invalid)?;
    let features = abi.target_features.as_deref().ok_or_else(invalid)?;
    match (t.triple.as_str(), t.abi.as_deref(), abi.target_cpu.as_deref()) {
        ("x86_64-unknown-linux-musl", None, Some("x86-64"))
            if t.data_layout == "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
                && features == "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" => Ok(Access {
                    arch:"x86_64", location:"fs:0", assembly:b"mov %fs:0,$0",
                    constraints:b"=r,~{dirflag},~{fpsr},~{flags}", side_effects:false
                }),
        ("aarch64-unknown-linux-musl", None, Some("generic"))
            if t.data_layout == "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32"
                && features == "+fp-armv8,+neon,+v8a,-fmv" => Ok(Access {
                    arch:"aarch64", location:"tpidr_el0", assembly:b"mrs $0,tpidr_el0",
                    constraints:b"=r", side_effects:false
                }),
        ("riscv64-unknown-linux-musl", Some("lp64d"), Some("generic-rv64"))
            if t.data_layout == "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"
                && hex::encode(Sha256::digest(features.as_bytes()))
                    == "3bbb0b065d7c348bc95dcccad2c3f6925cd5396e5c3dd8578bfe1a98a93801dc" => Ok(Access {
                    arch:"riscv64", location:"tp", assembly:b"mv $0, tp",
                    constraints:b"=r", side_effects:true
                }),
        _ => Err(invalid()),
    }
}

fn check_source(
    access: &Access,
    source: &LinuxSyscallSource,
    result: TypeId,
) -> Result<u64, Diagnostic> {
    let signature = &source.signature;
    let expected: &[&str] = if access.side_effects {
        &["nounwind", "strictfp"]
    } else {
        &["memory", "nounwind", "strictfp"]
    };
    if source.schema != "ocore.llvm-linux-thread-read-source/v1"
        || source.assembly != access.assembly
        || source.constraints != access.constraints
        || source.side_effects != access.side_effects
        || source.align_stack
        || source.dialect != 0
        || source.can_unwind
        || source.calling_convention != 0
        || !matches!(source.tail_kind, 0 | 1)
        || signature.abi != "c"
        || signature.variadic
        || !signature.params.is_empty()
        || signature.result != result
        || !signature.param_attributes.is_empty()
        || !signature.result_attributes.is_empty()
        || signature.return_storage.is_some()
        || !signature.argument_storage.is_empty()
        || !source.constant_ranges.is_empty()
        || source.attributes.len() != expected.len()
        || source
            .attributes
            .iter()
            .zip(expected)
            .any(|(attr, &name)| attr.index != u32::MAX || attr.value != 0 || attr.name != name)
    {
        return Err(invalid());
    }
    let loc = source.srcloc.as_ref().ok_or_else(invalid)?;
    let [operand] = loc.operands.as_slice() else {
        return Err(invalid());
    };
    let value = operand.bits.parse::<u64>().map_err(|_| invalid())?;
    if loc.storage != NoAliasNodeStorage::Uniqued
        || operand.width != 64
        || operand.bits != value.to_string()
    {
        return Err(invalid());
    }
    Ok(value)
}

pub(super) fn requirement(
    module: &NativeModule,
) -> Result<Option<PlatformRequirement<'_>>, Diagnostic> {
    let t = &module.target;
    let tls_profile = TlsProfile::LinuxElfStaticNonpreemptiveV1;
    let mut descriptor = None;
    let mut locations = BTreeMap::new();
    let mut sites = Vec::new();
    let mut cookies = BTreeSet::new();
    let mut intrinsic = false;
    for function in &module.functions {
        for block in &function.blocks {
            for (index, ins) in block.instructions.iter().enumerate() {
                let Operation::LinuxThreadRead { source } = &ins.operation else {
                    intrinsic |= matches!(ins.operation, Operation::ThreadPointer { .. });
                    continue;
                };
                let spec = access(module, function)?;
                let result = ins.result.as_ref().ok_or_else(invalid)?;
                // The enclosing function's ABI is distinct from the inline
                // assembly's C convention. The verifier also checks every use
                // of an internal fastcc reader against its fixed signature.
                let internal_fast = function.signature.abi == "fastcc"
                    && function.linkage == "internal"
                    && !function.signature.variadic;
                if !(function.signature.abi == "c" || internal_fast)
                    || source.site.function != function.name
                    || source.site.block != block.id
                    || source.site.source_instruction
                        != block.instructions[..index]
                            .iter()
                            // All LLVM values are numbered before the importer
                            // synthesizes GEP offsets and other temporaries.
                            .filter(|item| item.result.as_ref().is_none_or(|v| v.id < result.id))
                            .count()
                    || !matches!(module.types.get(result.ty), Some(Type::Int { bits: 64 }))
                {
                    return Err(invalid());
                }
                let cookie = check_source(&spec, source, result.ty)?;
                let location = source.srcloc.as_ref().ok_or_else(invalid)?;
                if let Some(&previous) = locations.get(&location.node) {
                    if previous != cookie {
                        return Err(invalid());
                    }
                } else {
                    if location.node != locations.len() || !cookies.insert(cookie) {
                        return Err(invalid());
                    }
                    locations.insert(location.node, cookie);
                }
                descriptor = Some(spec);
                sites.push(ReadSite {
                    site: &source.site,
                    result: result.id,
                });
            }
        }
    }
    let Some(spec) = descriptor else {
        return Ok(None);
    };
    if intrinsic
        || t.tls_profile != Some(tls_profile)
        || t.pointer_bits != 64
        || !t.little_endian
        || t.strict_fp_profile != Some(StrictFpProfile::IntegerOnlyV1)
        || t.linux_syscall_profile.is_some()
        || t.atomic_profile.is_some()
        || t.wide_volatile_profile.is_some()
        || module.has_x86_fs_access()
        || module.globals.iter().any(|g| g.tls_model.is_some())
        || !module.stack_protection.is_empty()
        || module.has_linux_stack_guard()
        || !module.provenance.x86_record_callbacks.is_empty()
        || !module.provenance.linux_record_callbacks.is_empty()
        || module.aarch64_branch_protection.is_some()
        || module.x86_branch_protection.is_some()
    {
        return Err(invalid());
    }

    Ok(Some(PlatformRequirement::LinuxThreadReads {
        schema: "ocore.linux-thread-reads/v1",
        architecture: spec.arch,
        location: spec.location,
        execution_environment: LinuxProviderExecution::LinuxCompatibleUserProcessV1,
        privilege: LinuxProviderPrivilege::UserModeOnly,
        tls_profile,
        sites,
        stable_thread_pointer_required: true,
        readable_self_word_bytes: if spec.arch == "x86_64" { 8 } else { 0 },
        provider_qualified: false,
    }))
}

#[derive(Debug, serde::Serialize)]
pub struct ReadSite<'a> {
    site: &'a LlvmMetadataSourceSite,
    result: ValueId,
}
