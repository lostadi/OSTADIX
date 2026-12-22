//! Lower a proved byte function to an ordinary, private, checked O-core array.
//! The caller proves purity and all 256 results before calling this function.
//! The input and rewritten programs are verified at the caller boundary.
use super::super::{
    ast::Abi,
    hir::{HirConstValue, HirProgram, HirStatic, ItemAttrs, Symbol, Type},
    mir::{BasicBlock, Instruction, MirProgram, MirStatic, Place, PlaceBase, Terminator},
    typeck::item_symbol,
};

pub(super) fn install(
    hir: &mut HirProgram,
    mir: &mut MirProgram,
    index: usize,
    table: &[u8; 256],
) -> bool {
    let Some(body) = mir.functions.get(index) else {
        return false;
    };
    let Some(decl) = hir.functions.get(body.source) else {
        return false;
    };
    let [parameter] = decl.params.as_slice() else {
        return false;
    };
    let Some(byte) = hir.types.primitive("u8") else {
        return false;
    };
    let result = decl.result;
    if body.local_types.get(*parameter) != Some(&byte)
        || !decl
            .locals
            .get(*parameter)
            .is_some_and(|l| l.parameter && l.ty == byte)
        || (result != byte && Some(result) != hir.types.primitive("u64"))
        || decl.abi == Abi::Interrupt
        || decl.attrs.interrupt
        || decl.attrs.naked
        || decl.attrs.link_section.is_some()
        || hir.statics.len() != mir.statics.len()
    {
        return false;
    }

    // Preserve the original function's symbol, placement and calling convention.
    // The new immutable static follows the normal .rodata / data-sections policy.
    let Some((module, _)) = decl.qualified_name.rsplit_once("::") else {
        return false;
    };
    let name = format!("__finite_lut_{}", body.source);
    let qualified_name = format!("{module}::{name}");
    let attrs = ItemAttrs::default();
    let symbol = item_symbol(module, &name, &attrs, false);
    // Check link names as well as source names, including external declarations.
    // Decline a collision instead of renaming or shadowing an existing binding.
    if hir.symbols.contains_key(&qualified_name)
        || hir.functions.iter().any(|f| f.symbol == symbol)
        || hir.statics.iter().any(|s| s.symbol == symbol)
    {
        return false;
    }

    let id = hir.statics.len();
    let array = hir.types.intern(Type::Array {
        element: byte,
        len: table.len() as u64,
    });
    let array_pointer = hir.types.intern(Type::Pointer {
        mutable: false,
        pointee: array,
    });
    let byte_pointer = hir.types.intern(Type::Pointer {
        mutable: false,
        pointee: byte,
    });
    hir.statics.push(HirStatic {
        qualified_name: qualified_name.clone(),
        symbol,
        attrs,
        public: false,
        mutable: false,
        ty: array,
        init: HirConstValue::Bytes(table.to_vec()),
        span: decl.span,
    });
    hir.symbols.insert(qualified_name, Symbol::Static(id));
    mir.statics.push(MirStatic { source: id });

    // Match the checked index sequence emitted by MIR lowering. An ordinary
    // Projection::Index on a static array is specifically forbidden by MIR.
    let mut values = vec![array_pointer, byte, byte_pointer, byte];
    let mut instructions = vec![
        Instruction::AddressOf {
            dst: 0,
            place: Place {
                base: PlaceBase::Static(id),
                projections: Vec::new(),
                ty: array,
            },
        },
        Instruction::Load {
            dst: 1,
            place: Place {
                base: PlaceBase::Local(*parameter),
                projections: Vec::new(),
                ty: byte,
            },
            volatile: false,
        },
        Instruction::CheckedArrayElementAddress {
            dst: 2,
            base: 0,
            index: 1,
            array,
        },
        Instruction::Load {
            dst: 3,
            place: Place {
                base: PlaceBase::Pointer(2),
                projections: Vec::new(),
                ty: byte,
            },
            volatile: false,
        },
    ];
    let returned = if result == byte {
        3
    } else {
        values.push(result);
        instructions.push(Instruction::Cast {
            dst: 4,
            value: 3,
            from: byte,
            to: result,
        });
        4
    };
    let body = &mut mir.functions[index];
    body.values = values;
    body.blocks = vec![BasicBlock {
        instructions,
        terminator: Terminator::Return(Some(returned)),
    }];
    body.entry = 0;
    true
}
