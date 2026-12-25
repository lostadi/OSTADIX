//! Native O-core compiler pipeline.
//!
//! This module is intentionally independent of `crate::ir`: orchestration OIR
//! models backend execution, while O-core HIR/MIR model statically typed native
//! computation.

mod assembly;
mod assembly_aarch64;
mod assembly_riscv64;
mod assembly_x86_64;
pub mod ast;
pub mod boot_info;
pub mod capability_bridge;
pub mod codegen;
pub mod codegen_aarch64;
mod codegen_common;
pub mod codegen_riscv64;
pub mod driver;
mod finite_lower;
pub mod hir;
pub mod lexer;
pub mod mir;
pub mod mir_file;
mod native_exe;
mod native_exe_aarch64;
mod native_exe_common;
mod native_exe_elf;
mod native_exe_rv64;
mod native_exe_x86_64;
pub mod native_interpret;
pub mod native_mir_lower;
pub mod parser;
pub mod typeck;

pub use driver::{
    compile, compile_mir_file, compile_with_function_sections, compile_with_object_sections,
    CompileOptions, CompileOutput, EmitKind,
};

include!("native_core.rs");
