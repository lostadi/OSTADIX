    use super::*;
    use super::super::native_machine_ir::{ByteOrder,CfiPolicy,MachineAbi,MachineInputForm,SourceFile,StateFeature};
    // Authored syntax fixtures, NOT upstream GNU inputs or producer acceptance.
    // Explicit record strings/kinds below select the independent synthetic floor;
    // no parser-success enumeration is used to construct it.
    fn fixture(text:&str,a:Architecture,descriptors:&[(&str,SyntaxKind)]) -> (ReadSelection,Vec<u8>,Target) {
        let source=SourceWitness{format:SOURCE_FORMAT.into(),input_form:MachineInputForm::ConfiguredAssemblyText,unit_id:"authored-syntax-fixture".into(),files:vec![SourceFile{id:9,logical_path:"fixture.S".into(),identity:identity(text.as_bytes())}],decoded_assembly:identity(text.as_bytes()),build_configuration:identity(b"authored-config"),frontend_event:identity(b"authored-no-execution-event")};
        let (abi,target)=match a{Architecture::X86_64=>(MachineAbi::SysvAmd64,Target::X86_64UnknownNone),Architecture::Aarch64=>(MachineAbi::Aapcs64,Target::Aarch64UnknownNone),Architecture::Rv64=>(MachineAbi::RiscvLp64d,Target::Riscv64UnknownNone),_=>panic!("fixture requires 64-bit architecture")};
        let profile=MachineProfile{architecture:a,abi,address_bits:64,byte_order:ByteOrder::Little,entry_stack_alignment:16,entry_stack_remainder:0,features:vec![StateFeature::UserRegisterBits],cfi:CfiPolicy::NoCfiDeclared};
        let mut cursor=0;let mut records=Vec::new();
        for (i,(needle,kind)) in descriptors.iter().enumerate(){let start=cursor+text[cursor..].find(needle).expect("explicit floor descriptor occurs");let end=start+needle.len();let s=span(start,end);records.push(RequiredRecord{id:100+i as u64,kind:*kind,span:s,origins:vec![OriginalSpan{file:9,span:s}]});cursor=end;}
        let raw=serde_json::to_vec(&SyntaxInventory{format:SYNTAX_INVENTORY_FORMAT.into(),source:source.clone(),profile:profile.clone(),records}).unwrap();
        (ReadSelection{source,profile,inventory:identity(&raw)},raw,target)
    }
    fn read(text:&str,a:Architecture,d:&[(&str,SyntaxKind)])->ParsedAssembly{let(s,r,t)=fixture(text,a,d);read_configured_assembly(text.as_bytes(),&s,&r,t).unwrap()}
    fn refloor(s:&mut ReadSelection,raw:&mut Vec<u8>,f:impl FnOnce(&mut SyntaxInventory)){let mut v:SyntaxInventory=serde_json::from_slice(raw).unwrap();f(&mut v);*raw=serde_json::to_vec(&v).unwrap();s.inventory=identity(raw);}
    #[test]
    fn assembler_rejects_hidden_separators_before_trimming() {
        for arch in [Architecture::X86_64, Architecture::Aarch64, Architecture::Rv64] {
            for bad in [
                "\u{a0}f:", ".L.end\u{a0}:", "jmp .L.end\u{a0}",
                "jne \u{2003}.L.a", "\tret\n\u{a0}", "ret\u{202f}",
                "\x0bret", "ret\x0c", "ret\r", "ret\x7f",
            ] {
                let start = bad.find(|c: char| !c.is_ascii_graphic()
                    && !matches!(c, ' ' | '\t' | '\n')).unwrap();
                let end = start + bad[start..].chars().next().unwrap().len_utf8();
                assert!(matches!(statements(bad.as_bytes(), arch),
                    Err(ReadError::Lexical { span: actual, .. }) if actual == span(start, end)),
                    "{arch:?} {bad:?}");
            }
        }
    }

    #[test]
    fn assembler_preserves_unsupported_unicode_symbol_records() {
        // The original chibicc test/unicode.c emits this identifier.
        let text = ".globl π\n.type π, @object\n.size π, 4\nπ:\nlea π(%rip), %rax\n";
        let parsed = read(text, Architecture::X86_64, &[
            (".globl π", SyntaxKind::Symbol),
            (".type π, @object", SyntaxKind::Symbol),
            (".size π, 4", SyntaxKind::Symbol),
            ("π:", SyntaxKind::Label),
            ("lea π(%rip), %rax", SyntaxKind::Instruction),
        ]);
        assert!(!parsed.syntax_supported);
        assert_eq!(parsed.records.len(), 5);
        assert_eq!(parsed.original, text.as_bytes());
        assert!(matches!(parsed.records[4].syntax, Syntax::Unsupported));
    }

    #[test]
    fn assembler_retains_quoted_utf8_and_masks_unicode_comments() {
        for arch in [Architecture::X86_64, Architecture::Aarch64, Architecture::Rv64] {
            let comment = if arch == Architecture::Aarch64 { "//" } else { "#" };
            let data = ".ascii \"π\\\"β\u{a0}\"";
            let file = ".file 1 \"a\u{a0}β.s\"";
            let text = format!("/* λ\u{a0} */\t{data} {comment} 文字\r\n{file}\r\n");
            let parsed = read(&text, arch, &[(data, SyntaxKind::Data), (file, SyntaxKind::Debug)]);
            assert!(parsed.syntax_supported, "{:?}", parsed.problems);
            assert_eq!(parsed.original, text.as_bytes());
            assert_eq!(parsed.records[0].syntax, Syntax::Directive(Directive::Strings {
                values: vec!["π\"β\u{a0}".as_bytes().to_vec()], nul_terminated: false,
            }));
            assert_eq!(parsed.records[1].syntax, Syntax::Directive(Directive::File {
                number: Some(1), path: "a\u{a0}β.s".as_bytes().to_vec(),
            }));
        }
    }

    #[test]
    fn assembler_location_preserves_omitted_and_explicit_columns() {
        for arch in [
            Architecture::X86_64,
            Architecture::Aarch64,
            Architecture::Rv64,
        ] {
            for (text, column) in [
                (".loc 1 23", None),
                (".loc +1 23", None),
                (".loc 0x1 027 0b100", Some(4)),
                (".loc 1 23 0", Some(0)),
                (".loc\t1 23 4", Some(4)),
            ] {
                let parsed = read(text, arch, &[(text, SyntaxKind::Debug)]);
                assert!(parsed.syntax_supported, "{text}: {:?}", parsed.problems);
                assert_eq!(
                    parsed.records[0].syntax,
                    Syntax::Directive(Directive::Location {
                        file: 1,
                        line: 23,
                        column
                    })
                );
                assert!(!parsed.instruction_semantics_lifted && !parsed.machine_body_admitted);
            }
            for text in [
                ".loc",
                ".loc 1",
                ".loc -1 2",
                ".loc 1 -2",
                ".loc 1 2 -3",
                ".loc 1 +2 7",
                ".loc 1 5 +3",
                ".loc 1 -0 7",
                ".loc 1 5 -0",
                ".loc 1, 2",
                ".loc 1 0b",
                ".loc 1 2 0B",
                ".loc 1 0x+1",
                ".loc 1 2 18446744073709551616",
                ".loc 1 2 is_stmt",
                ".loc 1 2 3 basic_block",
            ] {
                let parsed = read(text, arch, &[(text, SyntaxKind::Debug)]);
                assert!(!parsed.syntax_supported, "{text}");
                assert_eq!(parsed.records[0].syntax, Syntax::Unsupported);
                assert_eq!(parsed.problems[0].kind, ProblemKind::UnsupportedDirective);
            }
        }
    }

    #[test]
    fn assembler_binary_prefixes_require_digits_and_keep_signed_zero() {
        for literal in ["0", "+0", "-0", "-00", "+0x0", "-0b0", "+0B0"] {
            assert_eq!(
                operand(&format!("${literal}"), Architecture::X86_64).unwrap(),
                Operand::Immediate(Expression { first: ExprAtom::Integer(0), rest: vec![] })
            );
        }
        for literal in ["0B", "+0b", "-0b", "+0B", "-0B", "0B+0"] {
            for text in [format!("movl ${literal}, %eax"), format!("movzbq {literal}, %r11")] {
                let parsed = read(&text, Architecture::X86_64, &[(&text, SyntaxKind::Instruction)]);
                assert!(!parsed.syntax_supported, "{text}");
            }
        }
    }

    #[test]
    fn assembler_x86_address_requires_an_index_after_a_comma() {
        for address in ["(%rax)", "(%rax,%r12)", "(,%r9)", "(,%r9,4)"] {
            assert!(operand(address, Architecture::X86_64).is_ok(), "{address}");
        }
        for address in [
            "(%r8,)", "(%r8, )", "(%r10,,)", "(%r10,,1)", "(%r10,,4)",
            "(%r10,,+1)", "(%r10,,0x1)", "(%rax,%rcx,0b+1)", "(%rax,%rcx,0B+1)",
        ] {
            let text = format!("movzbq {address}, %r11");
            let parsed = read(&text, Architecture::X86_64, &[(&text, SyntaxKind::Instruction)]);
            assert!(!parsed.syntax_supported, "{text}");
        }
    }

    #[test]
    fn assembler_register_aliases_are_canonical_and_width_preserving_on_all_three_targets(){
        for(a,left,right,low,bits)in[(Architecture::X86_64,"%ah","%rax",8,8),(Architecture::Aarch64,"w30","lr",0,32),(Architecture::Rv64,"s0","fp",0,64)]{
            let l=register(left,a).unwrap();let r=register(right,a).unwrap();assert_eq!(l.register,r.register);assert_eq!((l.low_bit,l.bits),(low,bits));
        }
        assert_ne!(register("sp",Architecture::Aarch64),register("xzr",Architecture::Aarch64));
        assert_eq!(operand("xzr",Architecture::Aarch64).unwrap(),Operand::ZeroRegister{bits:64});
        assert!(register("x31",Architecture::Aarch64).is_none());assert!(register("x32",Architecture::Rv64).is_none());
    }
    #[test]
    fn aarch64_gnu_unmarked_integers_keep_the_marked_value_and_original_span() {
        let arch = Architecture::Aarch64;
        for (bare, marked) in [
            ("stp x29, x30, [sp, -32]!", "stp x29, x30, [sp, #-32]!"),
            ("ldr x0, [x5, 8]", "ldr x0, [x5, #8]"),
            ("ldr x0, [x5, 010]", "ldr x0, [x5, #8]"),
            ("add x0, x1, x2, lsl 5", "add x0, x1, x2, lsl #5"),
            ("add x0, x1, x2, lsl 010", "add x0, x1, x2, lsl #8"),
        ] {
            let parse = |line: &str| read(line, arch, &[(line, SyntaxKind::Instruction)]);
            let left = parse(bare);
            let right = parse(marked);
            assert!(left.syntax_supported && right.syntax_supported, "{bare}");
            assert_eq!(left.records[0].syntax, right.records[0].syntax);
            assert_eq!(left.records[0].required.span, span(0, bare.len()));
            assert!(!left.machine_body_admitted && !left.provider_qualified);
        }
        for bad in [
            "[x0, x2]", "[x3, slot]", "[x5, :lo12:s]", "[sp, --32]!", "[x0, 08]",
            "[x0, 2+4]", "[x0, 0x+1]", "lsl 08", "lsl -1", "lsl 256", "lsl ##3", "lsl x4",
        ] {
            assert!(operand(bad, arch).is_err(), "{bad}");
        }
    }

    #[test]
    fn assembler_all_three_instruction_address_forms_are_typed_not_lifted(){
        let p=read("movq -010(%rax,%rcx,4),%rdx\n",Architecture::X86_64,&[("movq -010(%rax,%rcx,4),%rdx",SyntaxKind::Instruction)]);
        assert!(p.syntax_supported);
        assert_eq!(p.records[0].syntax,Syntax::Instruction{
            opcode:Opcode::X86{operation:X86Opcode::Move,width:Some(64)},
            operands:vec![Operand::Address(Address::X86{segment:None,displacement:Expression{first:ExprAtom::Integer(-8),rest:vec![]},base:Some(view(PhysicalRegister::X86Gpr{name:X86Gpr::Rax},64)),index:Some(view(PhysicalRegister::X86Gpr{name:X86Gpr::Rcx},64)),scale:4}),Operand::Register(view(PhysicalRegister::X86Gpr{name:X86Gpr::Rdx},64))]});
        let p=read("stp x19,x20,[sp,#-16]!\n",Architecture::Aarch64,&[("stp x19,x20,[sp,#-16]!",SyntaxKind::Instruction)]);
        assert!(p.syntax_supported);
        assert_eq!(p.records[0].syntax,Syntax::Instruction{
            opcode:Opcode::Aarch64(Aarch64Opcode::StorePair),
            operands:vec![Operand::Register(view(PhysicalRegister::Aarch64Gpr{index:19},64)),Operand::Register(view(PhysicalRegister::Aarch64Gpr{index:20},64)),Operand::Address(Address::Aarch64{base:view(PhysicalRegister::Aarch64Sp,64),offset:Some(Expression{first:ExprAtom::Integer(-16),rest:vec![]}),writeback:true})]});
        let p=read("fsd fs0,030(a0)\n",Architecture::Rv64,&[("fsd fs0,030(a0)",SyntaxKind::Instruction)]);
        assert!(p.syntax_supported);
        assert_eq!(p.records[0].syntax,Syntax::Instruction{
            opcode:Opcode::Riscv(RiscvOpcode::StoreFloatDouble),
            operands:vec![Operand::Register(view(PhysicalRegister::RiscvFpr{index:8},64)),Operand::Address(Address::Riscv{base:view(PhysicalRegister::RiscvGpr{index:10},64),displacement:Expression{first:ExprAtom::Integer(24),rest:vec![]}})]});
        assert!(!p.instruction_semantics_lifted);assert!(!p.machine_body_admitted);assert!(!p.provider_qualified);
    }
    #[test]
    fn assembler_lossless_coverage_preserves_quotes_comments_and_inline_labels(){
        let text="/* header */\nentry: movq %rax,%rbx ; .ascii \"a;#b\\n\" # trailing\n";
        let p=read(text,Architecture::X86_64,&[("entry:",SyntaxKind::Label),("movq %rax,%rbx",SyntaxKind::Instruction),(".ascii \"a;#b\\n\"",SyntaxKind::Data)]);
        assert!(p.syntax_supported);assert_eq!(p.original,text.as_bytes());let mut end=0;
        for c in &p.coverage{let s=match c{Coverage::Trivia(s)|Coverage::Record{span:s,..}=>s};assert_eq!(s.start,end);end=s.end;}assert_eq!(end,text.len()as u64);
        assert!(matches!(&p.records[2].syntax,Syntax::Directive(Directive::Strings{values,..})if values==&vec![b"a;#b\n".to_vec()]));
    }
    #[test]
    fn assembler_numeric_labels_resolve_nearest_forward_and_backward_definitions(){
        let text="1: jmp 1f\n1: jmp 1b\n";
        let p=read(text,Architecture::X86_64,&[("1:",SyntaxKind::Label),("jmp 1f",SyntaxKind::Instruction),("1:",SyntaxKind::Label),("jmp 1b",SyntaxKind::Instruction)]);
        assert!(p.syntax_supported);assert_eq!(p.label_uses.iter().map(|u|u.definition).collect::<Vec<_>>(),vec![Some(2),Some(2)]);
        let p=read("j 7f\n",Architecture::Rv64,&[("j 7f",SyntaxKind::Instruction)]);
        assert_eq!(p.label_uses[0].definition,None);assert_eq!(p.problems[0].kind,ProblemKind::UnresolvedNumericLabel);
    }
    #[test]
    fn assembler_cfi_and_cpp_markers_remain_explicit_typed_records(){
        let text="# 42 \"jump.S\" 1 3\n.cfi_startproc\n.cfi_def_cfa 7,8\n.cfi_offset %rbx,-16\n.cfi_endproc\n";
        let p=read(text,Architecture::X86_64,&[("# 42 \"jump.S\" 1 3",SyntaxKind::Preprocessor),(".cfi_startproc",SyntaxKind::Cfi),(".cfi_def_cfa 7,8",SyntaxKind::Cfi),(".cfi_offset %rbx,-16",SyntaxKind::Cfi),(".cfi_endproc",SyntaxKind::Cfi)]);
        assert!(p.syntax_supported);assert!(matches!(&p.records[0].syntax,Syntax::PreprocessorMarker{line:42,flags,..}if flags==&vec![1,3]));
        assert!(matches!(p.records[2].syntax,Syntax::Directive(Directive::Cfi(Cfi::DefCfa{register:RegisterView{register:PhysicalRegister::X86Gpr{name:X86Gpr::Rsp},..},offset:8}))));
        assert!(!p.original_source_authenticated);assert!(!p.selected_floor_authority_authenticated);
    }
    #[test]
    fn assembler_same_consumed_input_and_inventory_identities_are_required(){
        let text="ret\n";let(mut s,r,t)=fixture(text,Architecture::X86_64,&[("ret",SyntaxKind::Instruction)]);
        let changed=b"nop\n";assert_ne!(identity(changed),s.source.decoded_assembly);
        assert!(matches!(read_configured_assembly(changed,&s,&r,t),Err(ReadError::Identity(e))if e.contains("configured input")));
        s.inventory.sha256="0".repeat(64);assert_ne!(identity(&r),s.inventory);
        assert!(matches!(read_configured_assembly(text.as_bytes(),&s,&r,t),Err(ReadError::Identity(e))if e.contains("inventory bytes")));
    }
    #[test]
    fn assembler_missing_unknown_instruction_or_directive_never_forms_a_passing_subset(){
        let text="ret\n.cfi_escape 0x77\nunknown_original_opcode %rax\n";
        let d=[("ret",SyntaxKind::Instruction),(".cfi_escape 0x77",SyntaxKind::Cfi),("unknown_original_opcode %rax",SyntaxKind::Instruction)];
        let p=read(text,Architecture::X86_64,&d);assert_eq!(p.records.len(),3);assert_eq!(p.problems.len(),2);assert!(!p.syntax_supported);
        for omitted in [1,2]{let(mut s,mut r,t)=fixture(text,Architecture::X86_64,&d);refloor(&mut s,&mut r,|v|{let removed=v.records.remove(omitted);assert_eq!(removed.id,100+omitted as u64);});assert!(matches!(read_configured_assembly(text.as_bytes(),&s,&r,t),Err(ReadError::Inventory(e))if e.contains("record count")));}
    }
    #[test]
    fn assembler_duplicate_id_and_mutated_span_or_origin_are_refused_at_selected_floor(){
        let text="nop\nret\n";let d=[("nop",SyntaxKind::Instruction),("ret",SyntaxKind::Instruction)];
        for mutation in 0..3{let(mut s,mut r,t)=fixture(text,Architecture::X86_64,&d);refloor(&mut s,&mut r,|v|match mutation{0=>{v.records[1].id=v.records[0].id;assert_eq!(v.records[0].id,v.records[1].id);},1=>{v.records[1].span.start-=1;assert_eq!(v.records[1].span.start,3);},_=>{v.records[0].origins[0].span.end=999;assert_eq!(v.records[0].origins[0].span.end,999);}});assert!(matches!(read_configured_assembly(text.as_bytes(),&s,&r,t),Err(ReadError::Inventory(_))));}
    }
    #[test]
    fn assembler_invalid_scale_and_register_operand_survive_as_explicit_problems(){
        for text in ["movq 0(%rax,%rcx,3),%rdx\n","movq %not_a_register,%rax\n"]{
            let p=read(text,Architecture::X86_64,&[(text.trim(),SyntaxKind::Instruction)]);assert_eq!(p.problems.len(),1);assert_eq!(p.problems[0].kind,ProblemKind::Operand);assert!(matches!(p.records[0].syntax,Syntax::Unsupported));assert!(!p.syntax_supported);
        }
    }
    #[test]
    fn assembler_unexpanded_cpp_and_gas_macro_records_cannot_disappear(){
        let text="#define BODY ret\n.macro body\nret\n.endm\n";
        let p=read(text,Architecture::X86_64,&[("#define BODY ret",SyntaxKind::Preprocessor),(".macro body",SyntaxKind::Macro),("ret",SyntaxKind::Instruction),(".endm",SyntaxKind::Macro)]);
        assert_eq!(p.records.len(),4);assert_eq!(p.problems.len(),3);assert!(p.problems.iter().any(|p|p.kind==ProblemKind::UnsupportedPreprocessor));assert!(!p.syntax_supported);assert!(!p.original_unit_completeness_qualified);
    }
    #[test]
    fn assembler_target_abi_and_missing_32bit_foundations_fail_closed(){
        let text="ret\n";let(mut s,r,t)=fixture(text,Architecture::X86_64,&[("ret",SyntaxKind::Instruction)]);
        assert!(matches!(read_configured_assembly(text.as_bytes(),&s,&r,Target::Aarch64UnknownNone),Err(ReadError::Profile(_))));
        s.profile.abi=MachineAbi::RiscvLp64d;assert_eq!(s.profile.abi,MachineAbi::RiscvLp64d);assert!(matches!(read_configured_assembly(text.as_bytes(),&s,&r,t),Err(ReadError::Profile(_))));
        for a in [Architecture::I686,Architecture::Armv7]{s.profile.architecture=a;s.profile.address_bits=32;assert!(matches!(read_configured_assembly(text.as_bytes(),&s,&r,t),Err(ReadError::Profile(_))));}
    }
    #[test]
    fn assembler_unterminated_lexical_input_never_returns_partial_success(){
        for text in [".ascii \"tail\n","ret /* truncated","movq (%rax,%rbx\n"]{
            let(s,r,t)=fixture(text,Architecture::X86_64,&[(text.trim(),SyntaxKind::UnknownDirective)]);
            assert!(matches!(read_configured_assembly(text.as_bytes(),&s,&r,t),Err(ReadError::Lexical{..})));
        }
    }
    #[test]
    fn assembler_target_specific_conditions_and_stack_index_never_cross_accept(){
        for(text,a)in[("jhs destination\n",Architecture::X86_64),("b.p destination\n",Architecture::Aarch64)]{
            let p=read(text,a,&[(text.trim(),SyntaxKind::Instruction)]);assert_eq!(p.records.len(),1);assert_eq!(p.problems[0].kind,ProblemKind::UnsupportedInstruction);assert!(!p.syntax_supported);
        }
        for text in ["movq 0(%rax,%rsp,2),%rdx\n","movq 0(%rip,%rcx,2),%rdx\n"]{
            let p=read(text,Architecture::X86_64,&[(text.trim(),SyntaxKind::Instruction)]);assert_eq!(p.problems.len(),1);assert_eq!(p.problems[0].kind,ProblemKind::Operand);assert!(matches!(p.records[0].syntax,Syntax::Unsupported));
        }
    }
    #[test]
    fn assembler_segment_state_requirement_is_retained_and_not_implicitly_admitted(){
        let text="movq %fs:8,%rax\n";let(mut s,mut raw,t)=fixture(text,Architecture::X86_64,&[(text.trim(),SyntaxKind::Instruction)]);
        let p=read_configured_assembly(text.as_bytes(),&s,&raw,t).unwrap();assert_eq!(p.required_syntax_features,vec![StateFeature::ThreadPointer]);assert_eq!(p.problems[0].kind,ProblemKind::UndeclaredStateFeature);
        s.profile.features.push(StateFeature::ThreadPointer);refloor(&mut s,&mut raw,|v|v.profile.features.push(StateFeature::ThreadPointer));
        let p=read_configured_assembly(text.as_bytes(),&s,&raw,t).unwrap();assert!(p.syntax_supported);assert!(!p.instruction_semantics_lifted);assert!(!p.provider_qualified);
    }

    #[test]
    fn simple_quoted_gnu_sections_keep_spans_flags_and_explicit_types() {
        for arch in [Architecture::X86_64, Architecture::Aarch64, Architecture::Rv64] {
            for (quoted, plain) in [
                (r#".pushsection ".note.gnu.property", "a""#, r#".pushsection .note.gnu.property, "a""#),
                (r#".section ".data.entry-2","aw",@progbits"#, r#".section .data.entry-2,"aw",@progbits"#),
                (r#".section ".text.entry","ax",%progbits"#, r#".section .text.entry,"ax",%progbits"#),
            ] {
                let parsed = read(quoted, arch, &[(quoted, SyntaxKind::Section)]);
                assert!(parsed.syntax_supported, "{quoted}: {:?}", parsed.problems);
                let record = &parsed.records[0];
                assert_eq!(record.required.span, span(0, quoted.len()));
                let mut expected = parse(plain, SyntaxKind::Section, arch).unwrap();
                let Syntax::Directive(Directive::Section { quoted_name, .. }) = &mut expected else {
                    panic!("expected named section");
                };
                assert!(!*quoted_name);
                *quoted_name = true;
                assert_eq!(record.syntax, expected);
                if quoted.starts_with(".pushsection") {
                    assert!(matches!(&record.syntax, Syntax::Directive(Directive::Section {
                        kind: SectionKind::Push, name: Some(s), quoted_name: true, flags: Some(f), section_type: None,
                        subsection: None,
                    }) if s == ".note.gnu.property" && f == b"a"));
                }
                assert!(!parsed.machine_body_admitted && !parsed.instruction_semantics_lifted);
            }
        }
    }

    #[test]
    fn quoted_section_names_never_strip_extra_operands_or_escapes() {
        for args in [
            r#""""#, r#""9name""#, r#""a b""#, r#""a""b""#, r#""a\x62""#, r#""a,b""#,
            r#""a","z""#, r#""a","aG",@progbits,group"#, r#""a","a",@@note"#,
            r#""a","a",note"#, r#""a","a",@%progbits"#, r#""a"+1"#,
        ] {
            let text = format!(".pushsection {args}");
            let parsed = read(&text, Architecture::X86_64, &[(&text, SyntaxKind::Section)]);
            assert!(!parsed.syntax_supported, "{text}");
            assert_eq!(parsed.records[0].syntax, Syntax::Unsupported);
        }
    }

    #[test]
    fn gnu_data_or_preserves_width_and_does_not_extend_other_expressions() {
        for arch in [Architecture::X86_64, Architecture::Aarch64, Architecture::Rv64] {
            for (source, decimal) in [
                (".long (0x1 | 0x2)", ".long 3"),
                (".byte 0x80|0177, 10", ".byte 255, 10"),
                (".2byte 0b1|0xfffe", ".2byte 65535"),
                (".4byte (0xff00ff00|0x0f0f0f0f)", ".4byte 4279238415"),
                (".8byte 0xffffffffffffffff | 0", ".8byte 18446744073709551615"),
            ] {
                let parsed = read(source, arch, &[(source, SyntaxKind::Data)]);
                assert!(parsed.syntax_supported, "{source}: {:?}", parsed.problems);
                assert_eq!(parsed.records[0].syntax, parse(decimal, SyntaxKind::Data, arch).unwrap());
            }
            for invalid in [
                ".byte 1|256", ".short 65536|0", ".long 0x100000000|1", ".quad 0|0x10000000000000000",
                ".long 0b|1", ".long 08|2", ".long label|2", ".long 2|1f", ".long 1|.",
                ".long 1|-1", ".long 1|+2", ".long -1|2", ".long 1||2", ".long 1|2|3",
                ".long ((1|2))", ".long (1)|(2)", ".long 1|", ".long |2", ".long 1|2+1",
                ".long 1+(1|2)", ".long 1|2<<3", ".long (1|2)*8", ".long (1+2|4)",
            ] {
                let parsed = read(invalid, arch, &[(invalid, SyntaxKind::Data)]);
                assert!(!parsed.syntax_supported, "{invalid}");
                assert_eq!(parsed.records[0].syntax, Syntax::Unsupported);
            }
        }
        assert!(expression("(1|2)").is_err());
        assert!(operand("$(1|2)", Architecture::X86_64).is_err());
    }

    #[test]
    fn assembler_section_size_and_relocation_data_have_closed_typed_payloads(){
        let text=".section .note.GNU-stack,\"\",@progbits\n.size function,.-function\n.quad target@GOTPCREL+8\n";
        let p=read(text,Architecture::X86_64,&[(".section .note.GNU-stack,\"\",@progbits",SyntaxKind::Section),(".size function,.-function",SyntaxKind::Symbol),(".quad target@GOTPCREL+8",SyntaxKind::Data)]);
        assert!(p.syntax_supported);
        assert!(matches!(&p.records[0].syntax,Syntax::Directive(Directive::Section{name:Some(n),flags:Some(f),section_type:Some(SectionType::Progbits),..})if n==".note.GNU-stack"&&f.is_empty()));
        assert!(matches!(&p.records[1].syntax,Syntax::Directive(Directive::Size{size:Expression{first:ExprAtom::CurrentLocation,rest},..})if rest==&vec![(AddSub::Subtract,ExprAtom::Symbol("function".into()))]));
        assert!(matches!(&p.records[2].syntax,Syntax::Directive(Directive::Integers{element_bytes:8,values})if values==&vec![Expression{first:ExprAtom::Relocation{kind:Relocation::GotPcRel,symbol:"target".into()},rest:vec![(AddSub::Add,ExprAtom::Integer(8))]}]));
    }

    #[test]
    fn assembler_att_bare_register_spellings_stay_symbols_and_indirect_registers_stay_distinct(){
        let text="jmp rax\njmp *%rax\nmovq xmm0,%rax\n";
        let p=read(text,Architecture::X86_64,&[("jmp rax",SyntaxKind::Instruction),("jmp *%rax",SyntaxKind::Instruction),("movq xmm0,%rax",SyntaxKind::Instruction)]);
        assert!(p.syntax_supported);assert!(register("rax",Architecture::X86_64).is_none());assert!(register("xmm0",Architecture::X86_64).is_none());
        assert_eq!(p.records[0].syntax,Syntax::Instruction{opcode:Opcode::X86{operation:X86Opcode::Jump,width:None},operands:vec![Operand::Expression(Expression{first:ExprAtom::Symbol("rax".into()),rest:vec![]})]});
        assert_eq!(p.records[1].syntax,Syntax::Instruction{opcode:Opcode::X86{operation:X86Opcode::Jump,width:None},operands:vec![Operand::Indirect(Box::new(Operand::Register(view(PhysicalRegister::X86Gpr{name:X86Gpr::Rax},64))))]});
        assert_eq!(p.records[2].syntax,Syntax::Instruction{opcode:Opcode::X86{operation:X86Opcode::Move,width:Some(64)},operands:vec![Operand::Expression(Expression{first:ExprAtom::Symbol("xmm0".into()),rest:vec![]}),Operand::Register(view(PhysicalRegister::X86Gpr{name:X86Gpr::Rax},64))]});
        assert_ne!(p.records[0].syntax,p.records[1].syntax);
    }
    #[test]
    fn assembler_gnu_octal_binary_hex_decimal_values_and_bad_digits_are_not_conflated(){
        let text=".quad 010,0b101,0X10,-010,10,0\n";
        let p=read(text,Architecture::X86_64,&[(text.trim(),SyntaxKind::Data)]);assert!(p.syntax_supported);
        assert_eq!(p.records[0].syntax,Syntax::Directive(Directive::Integers{element_bytes:8,values:[8,5,16,-8,10,0].into_iter().map(|n|Expression{first:ExprAtom::Integer(n),rest:vec![]}).collect()}));
        for text in [".quad 08\n",".quad 0x\n",".quad 0b2\n"]{
            let p=read(text,Architecture::X86_64,&[(text.trim(),SyntaxKind::Data)]);assert_eq!(p.records.len(),1);assert!(!p.syntax_supported);assert!(matches!(p.records[0].syntax,Syntax::Unsupported));assert!(p.problems[0].reason.contains("expression atom"));
        }
    }
    #[test]
    fn assembler_well_formed_but_unimplemented_operand_dialects_remain_explicit_on_all_targets(){
        // These forms require syntax/state families outside this reader's declared
        // subset. Keeping their whole records is not rejecting upstream source.
        for(text,a,expected,reason)in[
            ("vmovdqa %ymm0,%ymm1\n",Architecture::X86_64,ProblemKind::UnsupportedInstruction,"typed syntax variant"),
            ("ldr x1,[x0,x2]\n",Architecture::Aarch64,ProblemKind::Operand,"unmarked AArch64 address offset requires an integer"),
            ("fld fs0,%lo(slot)(a0)\n",Architecture::Rv64,ProblemKind::Operand,"unsupported relocation expression")]{
            let p=read(text,a,&[(text.trim(),SyntaxKind::Instruction)]);assert_eq!(p.records.len(),1);assert_eq!(p.records[0].required.span,span(0,text.trim().len()));assert!(matches!(p.records[0].syntax,Syntax::Unsupported));assert_eq!(p.problems.len(),1);assert_eq!(p.problems[0].kind,expected);assert!(p.problems[0].reason.contains(reason));assert!(!p.syntax_supported);assert!(!p.instruction_semantics_lifted);
        }
    }

    #[test]
    fn assembler_zero_numeric_references_have_exact_payloads_and_nearest_targets_on_all_three_isas(){
        for(a,branch,opcode)in[
            (Architecture::X86_64,"jmp",Opcode::X86{operation:X86Opcode::Jump,width:None}),
            (Architecture::Aarch64,"b",Opcode::Aarch64(Aarch64Opcode::Branch)),
            (Architecture::Rv64,"j",Opcode::Riscv(RiscvOpcode::Jump))]{
            let forward=format!("{branch} 0f");let backward=format!("{branch} 0b");let text=format!("0: {forward}\n0: {backward}\n");
            let p=read(&text,a,&[("0:",SyntaxKind::Label),(&forward,SyntaxKind::Instruction),("0:",SyntaxKind::Label),(&backward,SyntaxKind::Instruction)]);
            assert!(p.syntax_supported);assert_eq!(p.records[0].syntax,Syntax::Label(Label::Numeric(0)));assert_eq!(p.records[2].syntax,Syntax::Label(Label::Numeric(0)));
            for(record,direction)in[(1,Direction::Forward),(3,Direction::Backward)]{assert_eq!(p.records[record].syntax,Syntax::Instruction{opcode,operands:vec![Operand::Expression(Expression{first:ExprAtom::NumericLabel{number:0,direction},rest:vec![]})]});}
            assert_eq!(p.label_uses,vec![LabelUse{record:1,number:0,direction:Direction::Forward,definition:Some(2)},LabelUse{record:3,number:0,direction:Direction::Backward,definition:Some(2)}]);
            assert!(!p.instruction_semantics_lifted);
        }
    }
    #[test]
    fn assembler_missing_zero_label_is_unresolved_while_nonempty_binary_remains_integer(){
        for text in ["jmp 0b\n","jmp 0f\n"]{
            let direction=if text.contains("0b"){Direction::Backward}else{Direction::Forward};
            let p=read(text,Architecture::X86_64,&[(text.trim(),SyntaxKind::Instruction)]);
            assert_eq!(p.records[0].syntax,Syntax::Instruction{opcode:Opcode::X86{operation:X86Opcode::Jump,width:None},operands:vec![Operand::Expression(Expression{first:ExprAtom::NumericLabel{number:0,direction},rest:vec![]})]});
            assert_eq!(p.label_uses,vec![LabelUse{record:0,number:0,direction,definition:None}]);assert_eq!(p.problems.len(),1);assert_eq!(p.problems[0].kind,ProblemKind::UnresolvedNumericLabel);assert!(p.problems[0].reason.contains("has no matching definition"));assert!(!p.syntax_supported);
        }
        let text=".quad 0b0,0b101,0B101,0B0\n";let p=read(text,Architecture::X86_64,&[(text.trim(),SyntaxKind::Data)]);
        assert!(p.syntax_supported);assert!(p.label_uses.is_empty());assert_eq!(p.records[0].syntax,Syntax::Directive(Directive::Integers{element_bytes:8,values:[0,5,5,0].into_iter().map(|n|Expression{first:ExprAtom::Integer(n),rest:vec![]}).collect()}));
    }
    #[test]
    fn assembler_leading_zero_label_identifiers_are_consistent_and_separate_from_octal_data(){
        let text="010: jmp 010f\n010: jmp 10b\n.quad 010\n";
        let p=read(text,Architecture::X86_64,&[("010:",SyntaxKind::Label),("jmp 010f",SyntaxKind::Instruction),("010:",SyntaxKind::Label),("jmp 10b",SyntaxKind::Instruction),(".quad 010",SyntaxKind::Data)]);
        assert!(p.syntax_supported);assert_eq!(p.records[0].syntax,Syntax::Label(Label::Numeric(10)));assert_eq!(p.records[2].syntax,Syntax::Label(Label::Numeric(10)));
        assert_eq!(p.records[1].syntax,Syntax::Instruction{opcode:Opcode::X86{operation:X86Opcode::Jump,width:None},operands:vec![Operand::Expression(Expression{first:ExprAtom::NumericLabel{number:10,direction:Direction::Forward},rest:vec![]})]});
        assert_eq!(p.records[3].syntax,Syntax::Instruction{opcode:Opcode::X86{operation:X86Opcode::Jump,width:None},operands:vec![Operand::Expression(Expression{first:ExprAtom::NumericLabel{number:10,direction:Direction::Backward},rest:vec![]})]});
        assert_eq!(p.label_uses,vec![LabelUse{record:1,number:10,direction:Direction::Forward,definition:Some(2)},LabelUse{record:3,number:10,direction:Direction::Backward,definition:Some(2)}]);
        assert_eq!(p.records[4].syntax,Syntax::Directive(Directive::Integers{element_bytes:8,values:vec![Expression{first:ExprAtom::Integer(8),rest:vec![]}]}));
    }

// Included inside native_machine_asm_reader::tests. The floor is authored
// independently via that module's fixture; parsing consumes the actual text.
// These are parser/lifter DATA controls, not original-unit or native acceptance.
use super::super::native_machine_ir as lift_ir;
use super::super::native_machine_lift::{BlockLifter, LiftFlow, LiftIds};
use super::super::native_machine_lift_dispatch::lift_instruction;

fn lift_selected_record(parsed: &ParsedAssembly, index: usize) -> (LiftFlow, Vec<lift_ir::MachineInstruction>) {
    let mut instructions = Vec::new();
    let mut ids = LiftIds::new(1, 1);
    let mut builder = BlockLifter::new(&parsed.profile, parsed.records[index].required.id, 0,
        &mut ids, &mut instructions);
    let flow = lift_instruction(parsed, index, &mut builder).unwrap();
    drop(builder);
    for (i, instruction) in instructions.iter().enumerate() {
        assert_eq!(instruction.source_item, parsed.records[index].required.id);
        assert_eq!(instruction.state_in, if i == 0 { 0 } else { instructions[i - 1].state_out });
    }
    (flow, instructions)
}

#[test]
fn parsed_aarch64_gnu_branch_aliases_keep_their_target_and_nzcv_predicate() {
    use Condition::*;
    let parse = |line: &str| {
        read(line, Architecture::Aarch64, &[(line, SyntaxKind::Instruction)])
    };
    for (suffix, expected) in [
        ("eq", Equal), ("ne", NotEqual), ("hi", Above), ("ls", BelowEqual),
        ("hs", AboveEqual), ("cs", AboveEqual), ("lo", Below), ("cc", Below),
        ("gt", Greater), ("ge", GreaterEqual), ("lt", Less), ("le", LessEqual),
        ("mi", Sign), ("pl", NoSign), ("vs", Overflow), ("vc", NoOverflow),
    ] {
        let bare = format!("b{suffix}\t.L29");
        let parsed = parse(&bare);
        let dotted = parse(&format!("b.{suffix}\t.L29"));
        assert!(parsed.syntax_supported && dotted.syntax_supported, "{suffix}");
        assert_eq!(parsed.original, bare.as_bytes());
        assert_eq!(parsed.records[0].required.span, span(0, bare.len()));
        assert_eq!(parsed.records[0].syntax, dotted.records[0].syntax);
        assert!(matches!(parsed.records[0].syntax, Syntax::Instruction {
            opcode: Opcode::Aarch64(Aarch64Opcode::ConditionalBranch(c)), ..
        } if c == expected));
        let (flow, ops) = lift_selected_record(&parsed, 0);
        assert!(matches!(&flow, LiftFlow::Branch { condition, target }
            if condition.bits == 1 && target.rest.is_empty()
            && matches!(&target.first, ExprAtom::Symbol(s) if s == ".L29")));
        assert_eq!((flow, ops), lift_selected_record(&dotted, 0));
        assert!(!parsed.machine_body_admitted && !parsed.provider_qualified);
    }
    for bad in ["b..gt .L29", "bgte .L29", "bl .L29", "bgt", "beq x0,.L29",
                "beqz .L29", "bal .L29", "bnv .L29", "bc.eq .L29"] {
        assert!(!parse(bad).syntax_supported, "{bad}");
    }
}

#[test]
fn parsed_rv_word_shift_aliases_keep_raw_spelling_and_word_extension() {
    let forms = ["addiw a0,a1,-1", "addw a0,a1,a2", "subw a0,a1,a2",
        "andi a0,a1,-1", "ori a0,a1,1", "xori a0,a1,1",
        "slliw a0,a1,0", "srliw a0,a1,31", "sraiw a0,a1,31", "srai a0,a1,63"];
    let text = forms.join("\n") + "\n";
    let floor: Vec<_> = forms.iter().map(|s| (*s, SyntaxKind::Instruction)).collect();
    let parsed = read(&text, Architecture::Rv64, &floor);
    assert!(parsed.syntax_supported, "{:?}", parsed.problems);
    assert_eq!(parsed.records.len(), forms.len());
    for (index, spelling) in forms.iter().enumerate() {
        let Syntax::Instruction { operands, .. } = &parsed.records[index].syntax else { panic!("typed instruction absent") };
        if index != 1 && index != 2 {
            assert!(matches!(&operands[2], Operand::Expression(Expression { first: ExprAtom::Integer(_), .. })));
        }
        let (flow, operations) = lift_selected_record(&parsed, index);
        assert_eq!(flow, LiftFlow::Continue);
        if spelling.starts_with("addiw") || spelling.starts_with("addw") || spelling.starts_with("subw")
            || spelling.starts_with("slliw") || spelling.starts_with("srliw") || spelling.starts_with("sraiw") {
            let truncation = operations.iter().position(|i| matches!(&i.operation,
                lift_ir::MachineOperation::Cast { kind: lift_ir::ExtensionKind::Truncate, .. }) && i.result.unwrap().bits == 32).unwrap();
            let extension = operations.iter().position(|i| matches!(&i.operation,
                lift_ir::MachineOperation::Cast { kind: lift_ir::ExtensionKind::SignExtend, .. }) && i.result.unwrap().bits == 64).unwrap();
            assert!(truncation < extension, "word operation must truncate before extending: {spelling}");
        }
    }
    assert!(!parsed.machine_body_admitted && !parsed.native_qualified && !parsed.runtime_qualified);
}

#[test]
fn parsed_rv_lw_and_lwu_reach_distinct_signed_and_unsigned_loads() {
    let text = "lw a0,0(a1)\nlwu a0,0(a1)\n";
    let parsed = read(text, Architecture::Rv64, &[("lw a0,0(a1)", SyntaxKind::Instruction),
        ("lwu a0,0(a1)", SyntaxKind::Instruction)]);
    assert!(parsed.syntax_supported);
    for (index, expected) in [(0, lift_ir::ExtensionKind::SignExtend), (1, lift_ir::ExtensionKind::ZeroExtend)] {
        let (_, operations) = lift_selected_record(&parsed, index);
        assert!(operations.iter().any(|i| matches!(&i.operation, lift_ir::MachineOperation::Load { .. }) && i.result.unwrap().bits == 32));
        assert!(operations.iter().any(|i| matches!(&i.operation, lift_ir::MachineOperation::Cast { kind, .. } if *kind == expected)
            && i.result.unwrap().bits == 64));
    }
}

#[test]
fn parsed_rv_illegal_word_shift_reaches_encoded_width_rejection() {
    let text = "sraiw a0,a1,32\n";
    let parsed = read(text, Architecture::Rv64, &[(text.trim(), SyntaxKind::Instruction)]);
    assert!(parsed.syntax_supported);
    let mut instructions = Vec::new(); let mut ids = LiftIds::new(1, 1);
    let mut builder = BlockLifter::new(&parsed.profile, parsed.records[0].required.id, 0, &mut ids, &mut instructions);
    let error = lift_instruction(&parsed, 0, &mut builder).unwrap_err();
    assert_eq!(error.source_item, parsed.records[0].required.id);
    assert!(error.reason.contains("shift immediate is outside the encoded operand width"));
    drop(builder); assert!(instructions.is_empty());
}

#[test]
fn parsed_aarch64_add_and_adds_share_family_but_preserve_flag_effects() {
    let parsed = read("add x0,x1,x2\nadds x0,x1,x2\n", Architecture::Aarch64,
        &[("add x0,x1,x2", SyntaxKind::Instruction), ("adds x0,x1,x2", SyntaxKind::Instruction)]);
    assert!(parsed.syntax_supported);
    for record in &parsed.records {
        assert!(matches!(record.syntax, Syntax::Instruction { opcode: Opcode::Aarch64(Aarch64Opcode::Add), .. }));
    }
    let (_, ordinary) = lift_selected_record(&parsed, 0);
    let (_, setting) = lift_selected_record(&parsed, 1);
    assert!(!ordinary.iter().any(|i| matches!(i.operation, lift_ir::MachineOperation::WriteFlags { .. })));
    assert_eq!(setting.iter().filter(|i| matches!(&i.operation, lift_ir::MachineOperation::WriteFlags { view, .. }
        if view.register == lift_ir::PhysicalRegister::Aarch64Nzcv && view.bits == 4)).count(), 1);
}

#[test]
fn parsed_aarch64_carry_aliases_read_flags_and_refuse_immediate_rhs() {
    for form in ["adc w0,w1,w2", "adcs w0,w1,w2", "sbc w0,w1,w2", "sbcs w0,w1,w2"] {
        let parsed = read(&(form.to_owned() + "\n"), Architecture::Aarch64, &[(form, SyntaxKind::Instruction)]);
        assert!(parsed.syntax_supported);
        let (_, operations) = lift_selected_record(&parsed, 0);
        assert_eq!(operations.iter().filter(|i| matches!(i.operation, lift_ir::MachineOperation::ReadFlags { .. })).count(), 1);
        assert!(!operations.iter().any(|i| matches!(&i.operation, lift_ir::MachineOperation::ReadRegister { view }
            if view.register == lift_ir::PhysicalRegister::Aarch64Nzcv)));
    }
    let form = "adcs w0,w1,#1";
    let parsed = read(&(form.to_owned() + "\n"), Architecture::Aarch64, &[(form, SyntaxKind::Instruction)]);
    let Syntax::Instruction { operands, .. } = &parsed.records[0].syntax else { panic!("typed instruction absent") };
    assert!(matches!(operands[2], Operand::Immediate(_)));
    let mut instructions = Vec::new(); let mut ids = LiftIds::new(1, 1);
    let mut builder = BlockLifter::new(&parsed.profile, parsed.records[0].required.id, 0, &mut ids, &mut instructions);
    let error = lift_instruction(&parsed, 0, &mut builder).unwrap_err();
    assert!(error.reason.contains("ADC/SBC requires register operands"));
    drop(builder); assert!(instructions.is_empty());
}

#[test]
fn parsed_aarch64_unscaled_alias_keeps_address_and_access_width() {
    for (form, bits) in [("ldur x0,[x1,#-8]", 64), ("ldurb w0,[x1,#-1]", 8),
        ("ldursh x0,[x1,#-2]", 16), ("ldursw x0,[x1,#-4]", 32)] {
        let parsed = read(&(form.to_owned() + "\n"), Architecture::Aarch64, &[(form, SyntaxKind::Instruction)]);
        assert!(parsed.syntax_supported);
        let (_, operations) = lift_selected_record(&parsed, 0);
        assert_eq!(operations.iter().filter(|i| matches!(i.operation, lift_ir::MachineOperation::Load { .. })
            && i.result.unwrap().bits == bits).count(), 1);
    }
}

#[test]
fn parsed_x86_movl_preserves_actual_subregister_zero_extension() {
    let form = "movl %eax,%ecx";
    let parsed = read(&(form.to_owned() + "\n"), Architecture::X86_64, &[(form, SyntaxKind::Instruction)]);
    assert!(parsed.syntax_supported);
    let (_, operations) = lift_selected_record(&parsed, 0);
    assert!(operations.iter().any(|i| matches!(&i.operation, lift_ir::MachineOperation::WriteRegister { view, mode, .. }
        if view.bits == 32 && *mode == lift_ir::WriteMode::ZeroExtendStorage)));
}

#[test]
fn parsed_dispatch_refuses_wrong_selected_source_site_before_emission() {
    let parsed = read("addi a0,a1,1\n", Architecture::Rv64, &[("addi a0,a1,1", SyntaxKind::Instruction)]);
    let expected = parsed.records[0].required.id;
    let mut instructions = Vec::new(); let mut ids = LiftIds::new(1, 1);
    let mut builder = BlockLifter::new(&parsed.profile, expected + 1, 0, &mut ids, &mut instructions);
    let error = lift_instruction(&parsed, 0, &mut builder).unwrap_err();
    assert_eq!(error.source_item, expected + 1);
    assert!(error.reason.contains("semantic site differs"));
    drop(builder); assert!(instructions.is_empty());
}

#[test]
fn parsed_instruction_lowering_requires_the_selected_isa_layout_before_emitting_state() {
    let cases = [
        (
            Architecture::X86_64,
            MachineAbi::SysvAmd64,
            "movq %rax,%rcx",
        ),
        (Architecture::Aarch64, MachineAbi::Aapcs64, "add x0,x1,x2"),
        (Architecture::Rv64, MachineAbi::RiscvLp64, "add a0,a1,a2"),
        (Architecture::Rv64, MachineAbi::RiscvLp64d, "add a0,a1,a2"),
    ];
    for (architecture, abi, source) in cases {
        let (mut selection, mut raw, target) =
            fixture(source, architecture, &[(source, SyntaxKind::Instruction)]);
        selection.profile.abi = abi;
        refloor(&mut selection, &mut raw, |floor| floor.profile.abi = abi);
        let mut parsed =
            read_configured_assembly(source.as_bytes(), &selection, &raw, target).unwrap();
        let (flow, instructions) = lift_selected_record(&parsed, 0);
        assert_eq!(flow, LiftFlow::Continue);
        assert!(!instructions.is_empty());

        // Rebuild the lifter from the same modified profile as the parsed record.
        // A check that only compares these two representations would accept it.
        let profile = parsed.profile.clone();
        let wrong_abi = if architecture == Architecture::X86_64 {
            MachineAbi::Aapcs64
        } else {
            MachineAbi::SysvAmd64
        };
        for invalid in [
            MachineProfile {
                abi: wrong_abi,
                ..profile.clone()
            },
            MachineProfile {
                byte_order: ByteOrder::Big,
                ..profile.clone()
            },
            MachineProfile {
                address_bits: 32,
                ..profile.clone()
            },
        ] {
            parsed.profile = invalid;
            let item = parsed.records[0].required.id;
            let mut ids = LiftIds::new(1, 1);
            let mut instructions = Vec::new();
            let mut builder =
                BlockLifter::new(&parsed.profile, item, 0, &mut ids, &mut instructions);
            let error = lift_instruction(&parsed, 0, &mut builder).unwrap_err();
            assert_eq!(error.source_item, item);
            assert!(error.reason.contains("profile"), "{error:?}");
            assert!(instructions.is_empty());
        }
    }
}

#[test]
fn parsed_dispatch_refuses_changed_abi_profile_before_emission() {
    let parsed = read("addi a0,a1,1\n", Architecture::Rv64, &[("addi a0,a1,1", SyntaxKind::Instruction)]);
    let mut profile = parsed.profile.clone();
    profile.abi = MachineAbi::RiscvLp64;
    assert_ne!(profile, parsed.profile);
    let mut instructions = Vec::new(); let mut ids = LiftIds::new(1, 1);
    let mut builder = BlockLifter::new(&profile, parsed.records[0].required.id, 0, &mut ids, &mut instructions);
    let error = lift_instruction(&parsed, 0, &mut builder).unwrap_err();
    assert!(error.reason.contains("builder differs from selected assembly profile"));
    drop(builder); assert!(instructions.is_empty());
}

#[test]
fn parsed_supported_first_site_cannot_erase_unsupported_original_record() {
    let parsed = read("addi a0,a1,1\noriginal_unrealized_opcode a0\n", Architecture::Rv64,
        &[("addi a0,a1,1", SyntaxKind::Instruction), ("original_unrealized_opcode a0", SyntaxKind::Instruction)]);
    assert_eq!(parsed.records.len(), 2);
    assert!(!parsed.syntax_supported);
    assert_eq!(parsed.problems.len(), 1);
    assert_eq!(parsed.problems[0].record, 1);
    let (_, first) = lift_selected_record(&parsed, 0); assert!(!first.is_empty());
    let mut instructions = Vec::new(); let mut ids = LiftIds::new(1, 1);
    let mut builder = BlockLifter::new(&parsed.profile, parsed.records[1].required.id, 0, &mut ids, &mut instructions);
    let error = lift_instruction(&parsed, 1, &mut builder).unwrap_err();
    assert_eq!(error.source_item, parsed.records[1].required.id);
    assert!(error.reason.contains("no parsed instruction semantics"));
    drop(builder); assert!(instructions.is_empty());
    assert!(!parsed.machine_body_admitted && !parsed.original_unit_completeness_qualified
        && !parsed.provider_qualified && !parsed.native_qualified && !parsed.runtime_qualified);
}

    #[test]
    fn assembler_rv_byte_half_six_mnemonics_feed_actual_typed_memory_lifter(){
        use super::super::native_machine_lift::{BlockLifter,LiftIds,LiftFlow,ExtensionKind};
        use super::super::native_machine_ir::MachineOperation;
        for(name,expected,bits,load,signed)in[
            ("lb",RiscvOpcode::LoadByteSigned,8u16,true,true),("lbu",RiscvOpcode::LoadByteUnsigned,8,true,false),
            ("lh",RiscvOpcode::LoadHalfSigned,16,true,true),("lhu",RiscvOpcode::LoadHalfUnsigned,16,true,false),
            ("sb",RiscvOpcode::StoreByte,8,false,false),("sh",RiscvOpcode::StoreHalf,16,false,false)]{
            let text=format!("{name} a0,-16(a1)\n");let parsed=read(&text,Architecture::Rv64,&[(text.trim(),SyntaxKind::Instruction)]);
            assert!(parsed.syntax_supported);assert_eq!(parsed.original,text.as_bytes());assert_eq!(parsed.records.len(),1);assert!(!parsed.instruction_semantics_lifted);
            let Syntax::Instruction{opcode:Opcode::Riscv(actual),operands}=&parsed.records[0].syntax else{panic!("expected exact typed RV instruction")};assert_eq!(*actual,expected);
            assert!(matches!(&operands[1],Operand::Address(Address::Riscv{displacement:Expression{first:ExprAtom::Integer(-16),rest},..})if rest.is_empty()));
            let profile=MachineProfile{architecture:Architecture::Rv64,abi:MachineAbi::RiscvLp64d,address_bits:64,byte_order:ByteOrder::Little,entry_stack_alignment:16,entry_stack_remainder:0,features:vec![StateFeature::UserRegisterBits],cfi:super::super::native_machine_ir::CfiPolicy::NoCfiDeclared};
            let mut ids=LiftIds::new(1,1);let mut ops=Vec::new();let mut b=BlockLifter::new(&profile,100,0,&mut ids,&mut ops);
            let flow=super::super::native_machine_lift_rv64::lower_rv64(*actual,name,operands,&mut b);drop(b);assert!(matches!(flow,Ok(LiftFlow::Continue)));assert!(ops.iter().all(|op|op.source_item==100));
            let loads=ops.iter().filter(|op|matches!(&op.operation,MachineOperation::Load{..})).collect::<Vec<_>>();let stores=ops.iter().filter(|op|matches!(&op.operation,MachineOperation::Store{..})).collect::<Vec<_>>();
            if load{assert_eq!(loads.len(),1);assert!(stores.is_empty());let loaded=loads[0].result.unwrap();assert_eq!(loaded.bits,bits);let kind=if signed{ExtensionKind::SignExtend}else{ExtensionKind::ZeroExtend};assert!(ops.iter().any(|op|matches!(&op.operation,MachineOperation::Cast{kind:actual,value}if *actual==kind&&*value==loaded.id)&&op.result.unwrap().bits==64));}
            else{assert!(loads.is_empty());assert_eq!(stores.len(),1);let narrowed=ops.iter().find(|op|matches!(&op.operation,MachineOperation::Cast{kind:ExtensionKind::Truncate,..})).expect("store truncation").result.unwrap();assert_eq!(narrowed.bits,bits);assert!(matches!(&stores[0].operation,MachineOperation::Store{value,..}if *value==narrowed.id));}
        }
        // The fixture floor is authored. Parsing/lifting these records is not GNU,
        // complete original-unit, fault, platform, ABI, or native-execution proof.
    }

#[test]
fn jump_arithmetic_keeps_condition_as_opcode_and_width_as_selected() {
    for (arch, source, expected, count) in [
        (Architecture::X86_64, "adcl %esi,%eax", Opcode::X86 {
            operation: X86Opcode::AddWithCarry, width: Some(32)
        }, 2),
        (Architecture::Rv64, "seqz a0,a1", Opcode::Riscv(RiscvOpcode::SetEqualZero), 2),
        (Architecture::Aarch64, "csinc w0,w1,wzr,ne", Opcode::Aarch64(
            Aarch64Opcode::ConditionalSelectIncrement(Condition::NotEqual)), 3),
    ] {
        let item = parse(source, SyntaxKind::Instruction, arch).unwrap();
        let Syntax::Instruction { opcode, operands } = item else { unreachable!() };
        assert_eq!(opcode, expected);
        assert_eq!(operands.len(), count);
    }
    for source in ["csinc x0,x1,x2", "csinc x0,x1,x2,missing", "csinc x0,x1,x2,eq,ne"] {
        assert!(parse(source, SyntaxKind::Instruction, Architecture::Aarch64).is_err());
    }
}

#[test]
fn jump_operands_do_not_turn_malformed_registers_into_machine_state() {
    for (arch, text) in [
        (Architecture::Aarch64, "ldp d+8,d9,[x0]"),
        (Architecture::Aarch64, "ldp d08,d09,[x00]"),
        (Architecture::Aarch64, "ldp d8,d9,[x0]!"),
        (Architecture::Aarch64, "csinc w0,w+1,wzr,ne"),
        (Architecture::Aarch64, "csinc w0,%w1,wzr,ne"),
        (Architecture::Rv64, "seqz x10,x+11"),
        (Architecture::Rv64, "seqz x010,x011"),
        (Architecture::Rv64, "seqz %a0,%a1"),
    ] {
        let parsed = read(&format!("{text}\n"), arch, &[(text, SyntaxKind::Instruction)]);
        // A symbolic expression can be valid syntax. It must not lift as a register.
        if parsed.syntax_supported {
            let mut instructions = Vec::new();
            let mut ids = LiftIds::new(1, 1);
            let mut builder = BlockLifter::new(
                &parsed.profile, parsed.records[0].required.id, 0, &mut ids, &mut instructions,
            );
            assert!(lift_instruction(&parsed, 0, &mut builder).is_err(), "{text}");
        }
    }
    let valid = "ldp d8,d9,[x0,#0]!";
    let parsed = read(&format!("{valid}\n"), Architecture::Aarch64, &[(valid, SyntaxKind::Instruction)]);
    assert!(parsed.syntax_supported);
    lift_selected_record(&parsed, 0);
}

#[test]
fn parsed_rv_sext_w_preserves_both_registers_and_word_width() {
    for (line, src) in [("sext.w\ta5,a5", 15), ("sext.w\ta5,a0", 10), ("sext.w x15,x10", 10)] {
        let parsed = read(&format!("{line}\n"), Architecture::Rv64, &[(line, SyntaxKind::Instruction)]);
        assert!(parsed.syntax_supported);
        assert!(!parsed.instruction_semantics_lifted && !parsed.original_source_authenticated);
        let reg = |index| Operand::Register(view(PhysicalRegister::RiscvGpr { index }, 64));
        assert_eq!(parsed.records[0].syntax, Syntax::Instruction {
            opcode: Opcode::Riscv(RiscvOpcode::SignExtendWord), operands: vec![reg(15), reg(src)],
        });
        let (flow, ops) = lift_selected_record(&parsed, 0);
        assert!(matches!(flow, LiftFlow::Continue));
        let casts: Vec<_> = ops.iter().filter_map(|i| match &i.operation {
            lift_ir::MachineOperation::Cast { kind, .. } => Some((*kind, i.result.unwrap().bits)),
            _ => None,
        }).collect();
        assert_eq!(casts, [(lift_ir::ExtensionKind::Truncate, 32), (lift_ir::ExtensionKind::SignExtend, 64)]);
    }
    for line in ["sext.w a0", "sext.w a0,a1,0", "sext.w a5,0", "sext.w a5,x010", "sext.w a5,x+10",
                 "sext.w A5,A0", "sext.w X15,X10", "sext.w fa0,a0", "sext.w a5,fa0", "sext.w a0,0(a1)"] {
        let parsed = read(&format!("{line}\n"), Architecture::Rv64, &[(line, SyntaxKind::Instruction)]);
        assert!(!parsed.syntax_supported, "{line}");
        assert!(matches!(parsed.records[0].syntax, Syntax::Unsupported));
    }
}

#[test]
fn rv_ordered_branch_checks_register_spelling_without_folding_the_label() {
    for line in ["bgt A5,a4,.L33", "bgt a5,X14,.L33", "bgtz X15,.L33", "bgtz FP,.L33",
                 "bgt fa5,a4,.L33", "bgt a5,x014,.L33", "bgtz 1,.L33"] {
        let parsed = read(&format!("{line}\n"), Architecture::Rv64, &[(line, SyntaxKind::Instruction)]);
        assert!(!parsed.syntax_supported, "{line}");
    }
    for line in ["bgt a5,a4,.L33", "bgtz fp,.L33", "bgtu zero,x0,.L33"] {
        let parsed = read(&format!("{line}\n"), Architecture::Rv64, &[(line, SyntaxKind::Instruction)]);
        assert!(parsed.syntax_supported, "{line}");
        let (LiftFlow::Branch { target, .. }, _) = lift_selected_record(&parsed, 0) else { panic!() };
        assert_eq!(target.first, ExprAtom::Symbol(".L33".into()));
    }
}

    #[test]
    fn cfi_register_rules_preserve_dwarf_direction_and_named_views() {
        use Architecture::{Aarch64, Rv64, X86_64};
        use PhysicalRegister::*;
        for (arch, line, rule) in [
            (X86_64, ".cfi_register %rsp, %r8", Cfi::Register {
                register: view(X86Gpr { name: super::X86Gpr::Rsp }, 64),
                saved_in: view(X86Gpr { name: super::X86Gpr::R8 }, 64),
            }),
            (X86_64, ".cfi_register 16, 1", Cfi::Register {
                register: view(X86Pc, 64),
                saved_in: view(X86Gpr { name: super::X86Gpr::Rdx }, 64),
            }),
            (Aarch64, ".cfi_same_value x30", Cfi::SameValue(view(Aarch64Gpr { index: 30 }, 64))),
            (Aarch64, ".cfi_same_value d8", Cfi::SameValue(view(Aarch64Vector { index: 8 }, 64))),
            (Aarch64, ".cfi_same_value 72", Cfi::SameValue(view(Aarch64Vector { index: 8 }, 128))),
            (Rv64, ".cfi_register ra, s1", Cfi::Register {
                register: view(RiscvGpr { index: 1 }, 64),
                saved_in: view(RiscvGpr { index: 9 }, 64),
            }),
            (Rv64, ".cfi_same_value 40", Cfi::SameValue(view(RiscvFpr { index: 8 }, 64))),
        ] {
            let parsed = read(line, arch, &[(line, SyntaxKind::Cfi)]);
            assert!(parsed.syntax_supported, "{line} {:?}", parsed.problems);
            assert_eq!(parsed.records[0].syntax, Syntax::Directive(Directive::Cfi(rule)), "{line}");
            assert!(!parsed.instruction_semantics_lifted && !parsed.machine_body_admitted);
        }
    }

    #[test]
    fn cfi_saved_offsets_are_byte_displacements() {
        use Architecture::{Aarch64, Rv64, X86_64};
        for (arch, reg, operand, bytes) in [
            (X86_64, "%rbx", "0*8", 0), (X86_64, "%r15", "5*8", 40),
            (X86_64, "%r12", "-2*8", -16), (Aarch64, "x21", "2<<3", 16),
            (Aarch64, "d15", "21<<3", 168), (Aarch64, "x19", "-2<<3", -16),
            (Rv64, "s1", "1<<2", 4), (Rv64, "ra", "-4", -4),
            (Rv64, "fs0", "010*0x8", 64), (Rv64, "fs1", "0b1 << 3", 8),
        ] {
            let line = format!(".cfi_offset {reg}, {operand}");
            let parsed = read(&line, arch, &[(&line, SyntaxKind::Cfi)]);
            assert!(parsed.syntax_supported, "{line} {:?}", parsed.problems);
            assert_eq!(parsed.records[0].syntax, Syntax::Directive(Directive::Cfi(Cfi::Offset {
                register: register(reg, arch).unwrap(),
                offset: bytes,
                relative: false,
            })));
        }
    }

    #[test]
    fn cfi_invalid_registers_and_nonrepresentable_rules_stay_visible() {
        use Architecture::{Aarch64, Rv64, X86_64};
        for (arch, line) in [
            (X86_64, ".cfi_register %esp, %r8"), (X86_64, ".cfi_same_value %ah"),
            (X86_64, ".cfi_register %r8"), (X86_64, ".cfi_register %r8, %r9, %rdx"),
            (X86_64, ".cfi_register 16, %r15d"), (X86_64, ".cfi_same_value 33"),
            (X86_64, ".cfi_offset %rbp, 4"), (Aarch64, ".cfi_same_value x31"),
            (Aarch64, ".cfi_same_value d08"), (Aarch64, ".cfi_same_value x19, x20"),
            (Aarch64, ".cfi_offset 46, 16"), (Aarch64, ".cfi_offset d9, -4"),
            (Aarch64, ".cfi_offset x7, 1<<2"), (Rv64, ".cfi_same_value A0"),
            (Rv64, ".cfi_register ra, X1"), (Rv64, ".cfi_register s1, 64"),
            (Rv64, ".cfi_offset ra, -1*2"), (Rv64, ".cfi_offset ra, 08*8"),
            (Rv64, ".cfi_offset ra, label*8"), (Rv64, ".cfi_offset ra, (1<<3)+8"),
            (Rv64, ".cfi_offset ra, 1<<64"), (Rv64, ".cfi_offset ra, 8*-2"),
            (Rv64, ".cfi_offset ra, -2<<63"), (Rv64, ".cfi_offset ra, 1*8*4"),
        ] {
            let parsed = read(line, arch, &[(line, SyntaxKind::Cfi)]);
            assert!(!parsed.syntax_supported, "{line}");
            assert_eq!(parsed.records.len(), 1);
            assert_eq!(parsed.records[0].syntax, Syntax::Unsupported);
            assert_eq!(parsed.problems[0].record, 0);
            assert_eq!(parsed.problems[0].kind, ProblemKind::UnsupportedDirective);
        }
    }

    #[test]
    fn configured_constant_offsets_keep_gnu_base_and_additive_terms() {
        use super::super::native_machine_lift::integer_expression;
        for (arch, source, expected) in [
            (Architecture::X86_64, "(6*8)(%rdi)", 48),
            (Architecture::X86_64, "(010*0x8)(%rsi)", 64),
            (Architecture::Aarch64, "[x0, #20<<3]", 160),
            (Architecture::Aarch64, "[x0, #0xD << 03]", 104),
            (Architecture::Rv64, "0*8(a0)", 0),
            (Architecture::Rv64, "14*8 +11*8(a0)", 200),
            (Architecture::Rv64, "14*8 - 0b110*8(a0)", 64),
        ] {
            let expr = match operand(source, arch).unwrap() {
                Operand::Address(Address::X86 { displacement, .. })
                | Operand::Address(Address::Riscv { displacement, .. })
                | Operand::Address(Address::Aarch64 { offset:Some(displacement), .. }) => displacement,
                other => panic!("unexpected operand {other:?}"),
            };
            assert_eq!(integer_expression(&expr).unwrap(), expected, "{source}");
        }
        assert_eq!(integer_expression(&expression("2*8 +1").unwrap()).unwrap(), 17);
        assert!(integer_expression(&expression("external+2*8").unwrap()).is_err());
    }

    #[test]
    fn scaled_operands_preserve_unsupported_terms() {
        for source in [
            "0b*8", "1f*8", "symbol*8", "2*symbol", ".<<1", "1<<64", "1<<63", "2<<62",
            "1UU<<1", "1<<-1", "1<<", "2*08", "0x*2", "3**4", "2*8*9", "8<<3*1", "(8*1",
            "0x8000000000000000*0", "0x4000000000000000*2", "((1*2))", "1<<3<<2",
        ] {
            assert!(expression(source).is_err(), "unexpected scale {source}");
        }
        assert!(operand("(1*8)(%rsi,,4)",Architecture::X86_64).is_err());
        assert!(operand("(%rsi,%rcx,2*4)",Architecture::X86_64).is_err());
    }

    #[test]
    fn literal_scales_leave_symbol_and_label_binding_to_the_lifter() {
        use super::super::native_machine_lift::integer_expression;
        // GNU as uses the scaled term as a relocation addend, never as
        // a replacement for the required external symbol.
        let Operand::Address(Address::X86 { displacement: d, .. }) =
            operand("external@GOTPCREL+2*8(%rip)", Architecture::X86_64).unwrap()
        else { panic!() };
        assert_eq!(d.first, ExprAtom::Relocation {
            kind: Relocation::GotPcRel, symbol: "external".into(),
        });
        assert_eq!(d.rest, [(AddSub::Add, ExprAtom::Integer(16))]);
        assert!(integer_expression(&d).is_err());
        for source in ["1f+2*8", "0b-2*8", ".+1<<3", "%lo(external)+2*8"] {
            assert!(integer_expression(&expression(source).unwrap()).is_err(), "{source}");
        }

        let parsed = read("1: j 1b+2*8\n", Architecture::Rv64, &[
            ("1:", SyntaxKind::Label), ("j 1b+2*8", SyntaxKind::Instruction),
        ]);
        assert_eq!(parsed.label_uses, [LabelUse {
            record: 1, number: 1, direction: Direction::Backward, definition: Some(0),
        }]);
        assert!(!parsed.instruction_semantics_lifted && !parsed.machine_body_admitted);
    }

    #[test]
    fn literal_scale_does_not_widen_other_operand_kinds() {
        use super::super::native_machine_lift::integer_expression;
        // An outer additive expression keeps GNU precedence and signs.
        for (source, expected) in [
            ("1+2<<3", 17), ("5<<3-2<<2", 32), ("4*4 - 0b1000*4", -16),
            ("0<<63", 0), ("0x7fffffffffffffff*1", i64::MAX as i128),
        ] {
            assert_eq!(integer_expression(&expression(source).unwrap()).unwrap(), expected, "{source}");
        }
        for source in ["0*external", "4*0b", "4*1f", "0*(symbol)", "0*external@PLT",
                       "%lo(external*2)", "(%hi(symbol)*4)", "1<<2f", "1<<."] {
            assert!(expression(source).is_err(), "{source}");
        }
        for (arch, source) in [
            (Architecture::Aarch64, "[x0, 20<<3]"),
            (Architecture::Aarch64, "lsl #2*3"),
            (Architecture::X86_64, "(1*8)(%rsp,%rsp,1)"),
            (Architecture::Rv64, "2*8(a0)(a1)"),
        ] {
            assert!(operand(source, arch).is_err(), "{source}");
        }
    }

    #[test]
    fn gnu_bare_symbol_alias_keeps_original_span_and_set_semantics() {
        for arch in [Architecture::Rv64, Architecture::Aarch64, Architecture::X86_64] {
            for (alias, target) in [("__GI__setjmp", "_setjmp"), ("MOV", "_Entry3")] {
                let directive = format!(".set {alias},{target}");
                let expected = parse(&directive, SyntaxKind::Symbol, arch).unwrap();
                for separator in ["=", " = ", "\t=\t"] {
                    let line = format!("{alias}{separator}{target}");
                    let actual = read(&line, arch, &[(&line, SyntaxKind::Symbol)]);
                    assert!(actual.syntax_supported, "{:?}", actual.problems);
                    assert_eq!(actual.records[0].syntax, expected);
                    assert_eq!(actual.records[0].required.span.end, line.len() as u64);
                    assert!(!actual.instruction_semantics_lifted && !actual.machine_body_admitted);
                }
            }
        }
    }

    #[test]
    fn gnu_bare_alias_never_drops_an_expression_or_location_counter() {
        for line in ["a == b", "a=b=c", "a=a", "1=b", "a=2", "a=", "=b", ".=b", "a=.",
                     "a=.Llocal", "a=b@plt", "a=b+4", "a=1f", "a=$b", "a=b c", "a=\nb"] {
            assert!(bare_alias(line).is_none(), "{line}");
            assert!(parse(line, kind(line), Architecture::Rv64).is_err(), "{line}");
        }
    }

    #[test]
    fn gnu_scaled_literals_accept_one_adjacent_unsigned_suffix() {
        for token in ["1U << 1", "1u*2", "0x1U*2u", "01U << 1U", "0b1u<<01", "2*1U"] {
            assert_eq!(scaled_literal(token).unwrap(), 2, "{token}");
        }
        for token in ["1UU<<1", "1 U<<1", "1U<<1 u", "0bU*1", "1fU*2", "1u<<64U",
                      "2U << 62", "0U*symbol", "1U*1U*1U", "1U<<-1", "1U*0x+1U"] {
            assert!(scaled_literal(token).is_err(), "{token}");
        }
        assert!(integer("1U").is_err());
        assert!(matches!(atom("0b"), Ok(ExprAtom::NumericLabel { .. })));
    }

    fn cet_site(text: &str, features: &[StateFeature]) -> ParsedAssembly {
        let (mut selected, mut raw, target) =
            fixture(text, Architecture::X86_64, &[(text, SyntaxKind::Instruction)]);
        selected.profile.features.extend_from_slice(features);
        refloor(&mut selected, &mut raw, |v| v.profile.features.extend_from_slice(features));
        read_configured_assembly(text.as_bytes(), &selected, &raw, target).unwrap()
    }

    fn refuse_cet(p: &ParsedAssembly, why: &str) {
        let mut ops = Vec::new();
        let mut ids = LiftIds::new(1, 1);
        let mut b = BlockLifter::new(&p.profile, p.records[0].required.id, 0, &mut ids, &mut ops);
        let error = lift_instruction(p, 0, &mut b).unwrap_err();
        assert!(error.reason.contains(why), "{error}");
        assert_eq!(b.state(), 0);
        assert!(ops.is_empty());
    }

    #[test]
    fn cet_indirect_branch_tracking_and_shadow_stack_are_separate_obligations() {
        use StateFeature::{CetIndirectBranchTracking as Ibt, CetShadowStack as Shstk};
        use X86CetOpcode::*;
        for (line, op, width, needed, wrong) in [
            ("endbr64", EndBranch64, None, Ibt, Shstk),
            ("rdsspq %rax", ReadShadowStackPointer, Some(64), Shstk, Ibt),
            ("incsspq %rbx", IncrementShadowStackPointer, Some(64), Shstk, Ibt),
            ("rstorssp -8(%rcx)", RestoreShadowStackPointer, Some(64), Shstk, Ibt),
            ("saveprevssp", SavePreviousShadowStackPointer, None, Shstk, Ibt),
        ] {
            for features in [vec![], vec![wrong]] {
                let p = cet_site(line, &features);
                assert!(!p.syntax_supported && !p.machine_body_admitted);
                assert_eq!(p.required_syntax_features, [needed]);
                assert_eq!(p.problems.len(), 1);
                assert_eq!(p.problems[0].kind, ProblemKind::UndeclaredStateFeature);
            }
            let p = cet_site(line, &[needed]);
            assert!(p.syntax_supported);
            assert!(!p.instruction_semantics_lifted && !p.machine_body_admitted && !p.native_qualified);
            assert_eq!(p.required_syntax_features, [needed]);
            let Syntax::Instruction { opcode, .. } = &p.records[0].syntax else { panic!() };
            assert_eq!(*opcode, Opcode::X86 { operation: X86Opcode::Cet(op), width });
            let upper = cet_site(&line.to_ascii_uppercase(), &[needed]);
            assert_eq!(p.records[0].syntax, upper.records[0].syntax);
            refuse_cet(&p, "requires verified");
            refuse_cet(&upper, "requires verified");
            for arch in [Architecture::Aarch64, Architecture::Rv64] {
                assert!(parse(line, SyntaxKind::Instruction, arch).is_err());
            }
        }
    }

    #[test]
    fn cet_retains_gpr_and_signed_base_index_displacements_and_withholds_other_forms() {
        let arch = Architecture::X86_64;
        for reg in ["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                    "r8","r9","r10","r11","r12","r13","r14","r15"] {
            for op in ["rdsspq", "incsspq"] {
                let line = format!("{op} %{reg}");
                let parsed = parse(&line, SyntaxKind::Instruction, arch).unwrap();
                let Syntax::Instruction { operands, .. } = parsed else { panic!() };
                assert_eq!(operands, [Operand::Register(register(&format!("%{reg}"), arch).unwrap())]);
            }
        }
        for (address, base, index, scale, disp) in [
            ("-8(%rcx)", Some("%rcx"), None, 1, -8),
            ("(%rsp)", Some("%rsp"), None, 1, 0),
            ("2147483647(%r13,%r12,8)", Some("%r13"), Some("%r12"), 8, 2147483647),
            ("-2147483648(,%r15,2)", None, Some("%r15"), 2, -2147483648),
        ] {
            let line = format!("rstorssp {address}");
            let parsed = cet_site(&line, &[StateFeature::CetShadowStack]);
            assert!(parsed.syntax_supported, "{line}: {:?}", parsed.problems);
            let Syntax::Instruction { operands, .. } = &parsed.records[0].syntax else { panic!() };
            let view = |s| register(s, arch).unwrap();
            assert_eq!(operands, &[Operand::Address(Address::X86 {
                segment: None, base: base.map(view), index: index.map(view), scale,
                displacement: Expression { first: ExprAtom::Integer(disp), rest: vec![] },
            })]);
            refuse_cet(&parsed, "requires verified");
        }
        for bad in [
            "endbr32", "endbr64 %rax", "rdssp %rax", "rdsspd %eax", "rdsspq %eax", "rdsspq (%rax)",
            "rdsspq %rip", "rdsspq %xmm0", "incsspq $1", "incsspq %r16", "incsspq %rax,%rbx",
            "rstorssp", "rstorssp %rax", "rstorssp 0", "rstorssp (%eax)", "rstorssp symbol(%r8)",
            "rstorssp 1+2(%rcx)", "rstorssp 08(%rdx)", "rstorssp -2147483649(%rsp)",
            "rstorssp 2147483648(%rsp)", "rstorssp (%rip)", "rstorssp *-8(%rax)",
            "rstorssp %gs:(%rcx)", "rstorssp (%rax,%rsp,8)", "rstorssp (%rax,%rsi,3)",
            "saveprevssp 8(%rdi)", "wrssq %rax,(%rcx)", "setssbsy",
        ] {
            assert!(parse(bad, SyntaxKind::Instruction, arch).is_err(), "{bad}");
        }
    }

    #[test]
    fn cet_cannot_be_replaced_with_ordinary_operations_or_other_operands() {
        let both = [StateFeature::CetShadowStack, StateFeature::CetIndirectBranchTracking];
        for (first, second) in [
            ("ENDBR64", "nop"), ("rdsspq %rax", "rdsspq %r8"),
            ("saveprevssp", "endbr64"), ("incsspq %rax", "rdsspq %rax"),
            ("rstorssp -8(%r8)", "rstorssp 8(%r8)"), ("rstorssp (%rsp)", "movq (%rsp), %rax"),
        ] {
            let mut a = cet_site(first, &both);
            let mut b = cet_site(second, &both);
            assert!(a.syntax_supported && b.syntax_supported);
            std::mem::swap(&mut a.records[0].syntax, &mut b.records[0].syntax);
            refuse_cet(&a, "differs");
            refuse_cet(&b, "differs");
        }
    }

    #[test]
    fn gnu_cet_mask_preserves_the_thread_pointer_requirement() {
        let text = "testl $(1U << 1), %fs:72";
        let arch = Architecture::X86_64;
        let (mut selected, mut raw, target) = fixture(text, arch, &[(text, SyntaxKind::Instruction)]);
        let held = read_configured_assembly(text.as_bytes(), &selected, &raw, target).unwrap();
        assert_eq!(held.required_syntax_features, [StateFeature::ThreadPointer]);
        assert_eq!(held.problems.len(), 1);
        assert_eq!(held.problems[0].kind, ProblemKind::UndeclaredStateFeature);
        selected.profile.features.push(StateFeature::ThreadPointer);
        refloor(&mut selected, &mut raw, |v| v.profile.features.push(StateFeature::ThreadPointer));
        let result = read_configured_assembly(text.as_bytes(), &selected, &raw, target).unwrap();
        assert!(result.syntax_supported);
        assert_eq!(result.records[0].syntax, parse("testl $2, %fs:72", SyntaxKind::Instruction, arch).unwrap());
        assert!(!result.instruction_semantics_lifted && !result.machine_body_admitted);
    }

    #[test]
    fn aarch64_csel_binds_the_exact_condition_and_each_register() {
        let text = "csel x0, x1, x0, ne";
        let p = read(text, Architecture::Aarch64, &[(text, SyntaxKind::Instruction)]);
        let op = &p.records[0].syntax;
        assert!(p.syntax_supported && matches!(op, Syntax::Instruction {
            opcode: Opcode::Aarch64(Aarch64Opcode::ConditionalSelect(Condition::NotEqual)), ..
        }));
        assert!(matches_aarch64_instruction(text, op));
        for changed in ["csel x0,x1,x0,eq", "csinc x0,x1,x0,ne", "csel x0,x2,x0,ne",
                        "csel x0,x0,x1,ne", "csel w0,w1,w0,ne", "csel x1,x1,x0,ne"] {
            assert!(!matches_aarch64_instruction(changed, op), "{changed}");
        }
        for bad in ["csel x0,x1,x2", "csel x0,x1,x2,bad", "csel x0,x1,x2,ne,eq",
                    "csel x0,x1,#0,ne", "csel x0,w1,x2,eq", "csel sp,x1,x2,ne",
                    "csel x0,x1,sp,ne", "csel w0,w1,xzr,ne", "csel d0,d1,d2,ne"] {
            assert!(parse(bad, SyntaxKind::Instruction, Architecture::Aarch64).is_err(), "{bad}");
        }
    }

    #[test]
    fn aarch64_bl_binds_a_symbol_even_when_its_name_is_a_register() {
        let arch = Architecture::Aarch64;
        let line = |s: &str| read(s, arch, &[(s, SyntaxKind::Instruction)]);
        let refused = |p: &ParsedAssembly, why: &str| {
            let mut calls = Vec::new();
            let mut ids = LiftIds::new(1, 1);
            let mut b = BlockLifter::new(&p.profile, p.records[0].required.id, 0, &mut ids, &mut calls);
            let error = lift_instruction(p, 0, &mut b).unwrap_err();
            assert!(error.reason.contains(why), "{error}");
            assert_eq!(b.state(), 0);
            assert!(calls.is_empty());
        };
        for name in ["__libc_arm_za_disable", "entry", "Camel_1", "x0", "X1", "lr", "wzr",
                     "sp", "_GLOBAL_OFFSET_TABLE_", "GOT"] {
            let text = format!("bl\t{name}");
            let p = line(&text);
            assert!(p.syntax_supported && p.problems.is_empty());
            assert_eq!(p.records[0].syntax, Syntax::Instruction {
                opcode: Opcode::Aarch64(Aarch64Opcode::BranchLink),
                operands: vec![Operand::Expression(Expression {
                    first: ExprAtom::Symbol(name.into()), rest: vec![],
                })],
            });
            assert!(p.label_uses.is_empty() && !p.instruction_semantics_lifted);
            assert!(!p.provider_qualified && !p.machine_body_admitted);
            refused(&p, "relocation resolution");
        }
        let indirect = line("blr x0");
        assert!(matches!(&indirect.records[0].syntax,
            Syntax::Instruction { opcode: Opcode::Aarch64(Aarch64Opcode::BranchLinkRegister), operands }
                if matches!(operands.as_slice(), [Operand::Register(_)])));
        refused(&indirect, "indirect branch/call");
        let mut stale = line("bl first");
        for replacement in ["bl other", "b first", "blr x0"] {
            stale.records[0].syntax = line(replacement).records.remove(0).syntax;
            refused(&stale, "BL differs");
        }
        let mut crossed = line("b first");
        crossed.records[0].syntax = line("bl first").records.remove(0).syntax;
        refused(&crossed, "BL differs");
    }

    #[test]
    fn aarch64_bl_withholds_expressions_and_relocation_modifiers() {
        for arg in ["", ".", ".Llocal", "0", "4", "-8", "1f", "a.b", "$callee", "callee+0",
                    "callee+4", "callee-4", "callee@PLT", "callee@GOT", "(callee)", "\"callee\"",
                    "#callee", "#:got:callee", ":got:callee", "#:got_lo12:callee", "[x0]", "x0, x1"] {
            let text = format!("bl {arg}");
            assert!(matches!(parse(&text, SyntaxKind::Instruction, Architecture::Aarch64),
                             Err((ProblemKind::Operand, _))), "{text}");
        }
    }

    fn page_pair(hi: &str, lo: &str) -> ParsedAssembly {
        let raw = format!("{hi}; {lo}\n");
        read(&raw, Architecture::Aarch64, &[(hi, SyntaxKind::Instruction), (lo, SyntaxKind::Instruction)])
    }

    fn refuse_aarch64_site(p: &ParsedAssembly, i: usize, why: &str) {
        let mut ops = Vec::new();
        let mut ids = LiftIds::new(1, 1);
        let mut b = BlockLifter::new(&p.profile, p.records[i].required.id, 0, &mut ids, &mut ops);
        let error = lift_instruction(p, i, &mut b).unwrap_err();
        assert!(error.reason.contains(why), "{error}");
        assert_eq!(b.state(), 0);
        assert!(ops.is_empty());
    }

    #[test]
    fn aarch64_page_pairs_preserve_the_register_symbol_and_unresolved_relocations() {
        use Aarch64PageRelocation::*;
        for (hi, lo, index, name, upper, lower) in [
            ("adrp x2, :got:__pointer_chk_guard", "ldr x2, [x2, #:got_lo12:__pointer_chk_guard]",
             2, "__pointer_chk_guard", AdrGotPage, Ld64GotLo12Nc),
            ("adrp x14, :got:_rtld_global_ro", "ldr x14, [x14, :got_lo12:_rtld_global_ro]",
             14, "_rtld_global_ro", AdrGotPage, Ld64GotLo12Nc),
            ("adrp x0, .Lmsg", "add x0, x0, :lo12:.Lmsg", 0, ".Lmsg", AdrPrelPgHi21, AddAbsLo12Nc),
            ("adrp x30, UserData", "add x30, x30, #:lo12:UserData", 30, "UserData", AdrPrelPgHi21, AddAbsLo12Nc),
        ] {
            let parsed = page_pair(hi, lo);
            assert!(parsed.syntax_supported && parsed.problems.is_empty());
            let x = view(PhysicalRegister::Aarch64Gpr { index }, 64);
            let e = Expression { first: ExprAtom::Symbol(name.into()), rest: vec![] };
            for (i, kind) in [upper, lower].into_iter().enumerate() {
                let syntax = &parsed.records[i].syntax;
                assert_eq!(page_half(syntax), Some((kind, x, &e)));
                assert!(matches_aarch64_instruction([hi, lo][i], syntax));
                refuse_aarch64_site(&parsed, i, "page relocation resolution");
            }
            let expected = if lower == Ld64GotLo12Nc {
                vec![Operand::Register(x), Operand::Address(Address::Aarch64 {
                    base: x, offset: Some(e), writeback: false,
                })]
            } else {
                vec![Operand::Register(x), Operand::Register(x), Operand::Immediate(e)]
            };
            assert_eq!(parsed.records[1].syntax, Syntax::Instruction {
                opcode: Opcode::Aarch64(Aarch64Opcode::PageAddress(lower)), operands: expected,
            });
            assert!(!parsed.instruction_semantics_lifted && !parsed.machine_body_admitted
                    && !parsed.provider_qualified && !parsed.native_qualified);
        }
    }

    #[test]
    fn aarch64_page_pairs_withhold_orphaned_crossed_and_noncanonical_halves() {
        let high = "adrp x2, :got:slot";
        let low = "ldr x2, [x2, #:got_lo12:slot]";
        for line in [high, low, "adrp x2, slot", "add x2, x2, :lo12:slot"] {
            let parsed = read(line, Architecture::Aarch64, &[(line, SyntaxKind::Instruction)]);
            assert!(!parsed.syntax_supported && parsed.records[0].syntax == Syntax::Unsupported);
        }
        for (hi, lo) in [
            (low, high), (high, high), (low, low),
            (high, "add x2, x2, :lo12:slot"), ("adrp x2, slot", low),
            (high, "ldr x2, [x2, :got_lo12:Slot]"), (high, "ldr x2, [x2, :got_lo12:slot+8]"),
            (high, "ldr x3, [x3, :got_lo12:slot]"), (high, "ldr x3, [x2, :got_lo12:slot]"),
            (high, "ldr x2, [x3, :got_lo12:slot]"), (high, "ldr x2, [x2, :got_lo12:slot]!"),
            (high, "ldr x2, [x2, :got_lo12:slot], #8"), (high, "ldr w2, [x2, :got_lo12:slot]"),
            (high, "ldr x2, [x2, ##:got_lo12:slot]"), (high, "str x2, [x2, #:got_lo12:slot]"),
            ("adrp x2, slot", "add x3, x2, :lo12:slot"),
            ("adrp x2, slot", "add x2, x2, :lo12:slot, lsl #12"),
            ("adrp x2, slot", "adds x2, x2, :lo12:slot"),
        ] {
            let p = page_pair(hi, lo);
            assert!(!p.syntax_supported && p.problems.len() == 2, "{hi}; {lo}");
            assert!(p.records.iter().all(|r| r.syntax == Syntax::Unsupported));
        }
        for name in [".", ".L", "1f", "slot+4", "slot@GOT", "slot-0", "(slot)", "\"slot\"", "_slot.fn"] {
            let p = page_pair(&format!("adrp x0, {name}"), &format!("add x0, x0, :lo12:{name}"));
            assert!(!p.syntax_supported, "{name}");
        }
        for reg in ["sp", "xzr", "w0", "q0", "x31", "x00", "x+2", "X1"] {
            let p = page_pair(&format!("adrp {reg}, sym"), &format!("add {reg}, {reg}, :lo12:sym"));
            assert!(!p.syntax_supported, "{reg}");
        }
        for (mid, kind) in [("nop", SyntaxKind::Instruction), ("skip:", SyntaxKind::Label),
                            ("bad_opcode", SyntaxKind::Instruction)] {
            let source = format!("{high}\n{mid}\n{low}");
            let p = read(&source, Architecture::Aarch64,
                         &[(high, SyntaxKind::Instruction), (mid, kind), (low, SyntaxKind::Instruction)]);
            assert!(!p.syntax_supported);
            assert_eq!(p.records[0].syntax, Syntax::Unsupported);
            assert_eq!(p.records[2].syntax, Syntax::Unsupported);
        }
    }

    #[test]
    fn aarch64_page_operands_cannot_be_rebound_as_plain_load_or_integer_add() {
        for (hi, lo, plain) in [
            ("adrp x2, :got:slot", "ldr x2, [x2, #:got_lo12:slot]", "ldr x2, [x2, #0]"),
            ("adrp x2, slot", "add x2, x2, :lo12:slot", "add x2, x2, #0"),
        ] {
            let direct = read(plain, Architecture::Aarch64, &[(plain, SyntaxKind::Instruction)]);
            assert_eq!(lift_selected_record(&direct, 0).0, LiftFlow::Continue);
            let mut page = page_pair(hi, lo);
            page.records[1].syntax = direct.records[0].syntax.clone();
            refuse_aarch64_site(&page, 1, "differs");
            let mut stale = direct;
            stale.records[0].syntax = page_pair(hi, lo).records.remove(1).syntax;
            refuse_aarch64_site(&stale, 0, "differs");
            let mut crossed = page_pair(hi, lo);
            crossed.original = String::from_utf8(crossed.original).unwrap().replace("slot", "Slot").into_bytes();
            for i in 0..2 { refuse_aarch64_site(&crossed, i, "differs"); }
        }
    }

    #[test]
    fn aarch64_vg_relative_rule_retains_the_numeric_dwarf_column() {
        for (reg, slot, bytes) in [
            ("46", "16", 16), ("056", "-8", -8), ("0x2e", "0", 0),
            ("0b101110", "020", 16), ("+46", "0x10", 16),
        ] {
            let line = format!(".cfi_rel_offset {reg}, {slot}");
            let parsed = read(&line, Architecture::Aarch64, &[(&line, SyntaxKind::Cfi)]);
            assert!(parsed.syntax_supported && !parsed.machine_body_admitted);
            assert_eq!(parsed.records[0].syntax, Syntax::Directive(Directive::Cfi(
                Cfi::Aarch64VgRelativeOffset(bytes)
            )));
        }
        for args in ["vg,16", "VG,16", "046,16", "45,16", "47,16", "x46,16", "46,17",
                     "46,2*8", "46,slot", "46", "46,8,8", "46,18446744073709551616"] {
            assert!(directive(".cfi_rel_offset", args, Architecture::Aarch64).is_err(), "{args}");
        }
        for (name, args) in [
            (".cfi_offset", "46,-16"), (".cfi_def_cfa", "46,16"), (".cfi_restore", "46"),
            (".cfi_same_value", "46"), (".cfi_register", "x1,46"),
        ] {
            assert!(directive(name, args, Architecture::Aarch64).is_err(), "{name} {args}");
        }
        assert!(directive(".cfi_rel_offset", "46,16", Architecture::X86_64).is_err());
        assert!(matches!(directive(".cfi_rel_offset", "46,16", Architecture::Rv64),
            Ok(Directive::Cfi(Cfi::Offset { register: RegisterView {
                register: PhysicalRegister::RiscvFpr { index: 14 }, ..
            }, offset: 16, relative: true }))));
    }

    fn encoded_site(text: &str) -> ParsedAssembly {
        let (mut selected, mut raw, target) =
            fixture(text, Architecture::Aarch64, &[(text, SyntaxKind::Instruction)]);
        selected.profile.features.push(StateFeature::ScalableMatrixZa);
        refloor(&mut selected, &mut raw, |v| v.profile.features.push(StateFeature::ScalableMatrixZa));
        read_configured_assembly(text.as_bytes(), &selected, &raw, target).unwrap()
    }

    #[test]
    fn aarch64_inst_decodes_only_measured_sme_sites_and_requires_declared_state() {
        use Aarch64SmeOpcode::*;
        let reg = |s| Operand::Register(register(s, Architecture::Aarch64).unwrap());
        let imm = |n| Operand::Immediate(Expression { first: ExprAtom::Integer(n), rest: vec![] });
        let mut cases = vec![
            (0xd53b_d0aeu32, ReadTpidr2, vec![reg("x14")]),
            (0x0430_5a10, AddStreamingVectorLength, vec![reg("x16"), reg("x16"), imm(16)]),
            (0xd51b_d0bf, WriteTpidr2, vec![Operand::ZeroRegister { bits: 64 }]),
            (0xd503_447f, StopZa, vec![]),
            (0x04e0_e3f0, CountDoublewords { pattern: Aarch64CountPattern::All, multiplier: 1 }, vec![reg("x16")]),
            (0xd503_467f, StopStreamingAndZa, vec![]),
        ];
        for slot in 0..16u32 {
            cases.push((0xe120_6200 + slot, StoreZaSlice,
                vec![reg("w15"), reg("x16"), imm(slot.into())]));
        }
        for (word, op, operands) in &cases {
            let line = format!(".inst 0x{word:08x}");
            let held = read(&line, Architecture::Aarch64, &[(&line, SyntaxKind::Instruction)]);
            assert!(!held.syntax_supported);
            assert_eq!(held.problems.len(), 1);
            assert_eq!(held.problems[0].kind, ProblemKind::UndeclaredStateFeature);
            let parsed = encoded_site(&line);
            assert!(parsed.syntax_supported);
            assert_eq!(parsed.required_syntax_features, [StateFeature::ScalableMatrixZa]);
            assert_eq!(parsed.records[0].syntax, Syntax::Instruction {
                opcode: Opcode::Aarch64(Aarch64Opcode::Sme(*op)), operands: operands.clone(),
            });
            assert!(!parsed.instruction_semantics_lifted && !parsed.machine_body_admitted);
            refuse_aarch64_site(&parsed, 0, "requires verified TPIDR2");
        }
    }

    #[test]
    fn aarch64_inst_refuses_other_words_directives_isa_and_hidden_expressions() {
        for arg in ["", "0", "0xd503201f", "0xffffffff", "0x04E0E3F0", "0X04e0e3f0",
                    "0x4e0e3f0", "0x004e0e3f0", "-0x04e0e3f0", "0x04e0e3f0+0",
                    "0x04e0e3f0,0xd503467f", "0x04e0e3f0 0xd503467f", "symbol"] {
            let text = format!(".inst {arg}");
            let parsed = encoded_site(text.trim_end());
            assert!(!parsed.syntax_supported, "{arg}");
            assert_eq!(parsed.records[0].syntax, Syntax::Unsupported);
            assert_eq!(parsed.problems[0].kind, ProblemKind::UnsupportedInstruction);
        }
        let site = ".inst 0xd503447f";
        for arch in [Architecture::X86_64, Architecture::Rv64] {
            let parsed = read(site, arch, &[(site, SyntaxKind::UnknownDirective)]);
            assert!(!parsed.syntax_supported && parsed.records[0].syntax == Syntax::Unsupported);
        }
        for line in [".INST 0xd503447f", ".inst.n 0xd503447f", ".inst.w 0xd503447f"] {
            let parsed = read(line, Architecture::Aarch64, &[(line, SyntaxKind::UnknownDirective)]);
            assert!(!parsed.syntax_supported && parsed.records[0].syntax == Syntax::Unsupported);
        }
    }

    #[test]
    fn aarch64_inst_dispatch_binds_raw_bits_to_every_operand_and_refuses_emission() {
        let original = encoded_site(".inst 0xe1206205");
        for line in [".inst 0xe1206204", ".inst 0xd503447f", "nop", "mov x16, xzr"] {
            let mut other = encoded_site(line);
            assert!(other.syntax_supported);
            let mut changed = original.clone();
            std::mem::swap(&mut changed.records[0].syntax, &mut other.records[0].syntax);
            refuse_aarch64_site(&changed, 0, "differs");
            refuse_aarch64_site(&other, 0, "differs");
        }
        for index in 0..3 {
            let mut changed = original.clone();
            let Syntax::Instruction { operands, .. } = &mut changed.records[0].syntax else { panic!() };
            operands[index] = Operand::ZeroRegister { bits: 64 };
            refuse_aarch64_site(&changed, 0, "differs");
        }
    }

    #[test]
    fn aarch64_inst_all_named_forms_match_the_gnu_mnemonic_grid() {
        use Aarch64CountPattern::*;
        use Aarch64SmeOpcode::*;
        // The opt-in GNU replay generates the independent mnemonic grid and
        // hashes its complete little-endian .text in this order.
        let mut bytes = Vec::new();
        let mut check = |word: u32, op, operands| {
            let expected = Syntax::Instruction { opcode: Opcode::Aarch64(Aarch64Opcode::Sme(op)), operands };
            assert_eq!(aarch64_sme_word(&format!("0x{word:08x}")).unwrap(), expected);
            bytes.extend_from_slice(&word.to_le_bytes());
        };
        let reg = |s: &str| Operand::Register(register(s, Architecture::Aarch64).unwrap());
        let x = |n, sp| match (n, sp) {
            (31, true) => reg("sp"),
            (31, false) => Operand::ZeroRegister { bits: 64 },
            _ => reg(&format!("x{n}")),
        };
        let imm = |n| Operand::Immediate(Expression { first: ExprAtom::Integer(n), rest: vec![] });
        for i in 0..32 {
            check(0xd53b_d0a0 + i, ReadTpidr2, vec![x(i, false)]);
            check(0xd51b_d0a0 + i, WriteTpidr2, vec![x(i, false)]);
        }
        for w in 12..16 {
            for i in 0..32 {
                for k in 0..16 {
                    let word = 0xe120_0000 + 8192*(w - 12) + 32*i + k;
                    check(word, StoreZaSlice, vec![reg(&format!("w{w}")), x(i, true), imm(k.into())]);
                }
            }
        }
        for d in 0..32 {
            for n in 0..32 {
                for k in -32i32..32 {
                    let word = 0x0420_5800 + n*65536 + 32*k.rem_euclid(64) as u32 + d;
                    check(word, AddStreamingVectorLength, vec![x(d, true), x(n, true), imm(k.into())]);
                }
            }
        }
        let lengths = [1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64, 128, 256];
        let mut patterns = vec![(0, PowerOfTwo)];
        patterns.extend(lengths.into_iter().enumerate().map(|(i, n)| (i as u32 + 1, VectorLength(n))));
        patterns.extend([(29, MultipleOfFour), (30, MultipleOfThree), (31, All)]);
        for d in 0..32 {
            for &(p, pattern) in &patterns {
                for multiplier in 1..=16 {
                    let word = 0x04e0_e000 + u32::from(multiplier - 1)*65536 + p*32 + d;
                    check(word, CountDoublewords { pattern, multiplier }, vec![x(d, false)]);
                }
            }
        }
        check(0xd503_427f, StopStreaming, vec![]);
        check(0xd503_447f, StopZa, vec![]);
        check(0xd503_467f, StopStreamingAndZa, vec![]);
        assert_eq!(bytes.len(), 76_355 * 4);
        assert_eq!(hex::encode(Sha256::digest(bytes)),
            "bb4de7683d948022366573205ba5526b39f6609bfc47f6b5523f37926509196d");
    }

    #[test]
    fn aarch64_inst_withholds_unassigned_count_patterns_and_crossed_opcode_fields() {
        for d in 0..32 {
            for p in 14..=28 {
                for k in 0..16 {
                    let word = 0x04e0_e000u32 + k*65536 + p*32 + d;
                    assert!(aarch64_sme_word(&format!("0x{word:08x}")).is_err());
                }
            }
        }
        // Reserved or unrelated encodings. Include ADDVL, CNTW, SMSTART
        // and ordinary thread-pointer access, all distinct from this profile.
        for raw in ["0xe1206210", "0xe1206600", "0xe1207200", "0xe120e200", "0xe1006200",
                    "0x04305210", "0x04a0e3f0", "0xd503477f", "0xd503457f", "0xd503437f",
                    "0xd503407f", "0xd53bd04e", "0xd51bd05f", "0xd503201f"] {
            assert!(aarch64_sme_word(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn aarch64_inst_requires_a_fresh_floor_and_keeps_every_unsupported_word() {
        let first = ".inst 0xd503447f";
        let second = ".inst 0xffffffff";
        let text = format!("{first}\n{second}\n");
        let bytes = text.as_bytes();
        let old = [(first, SyntaxKind::UnknownDirective), (second, SyntaxKind::UnknownDirective)];
        let (mut selected, mut raw, target) = fixture(&text, Architecture::Aarch64, &old);
        selected.profile.features.push(StateFeature::ScalableMatrixZa);
        refloor(&mut selected, &mut raw, |v| v.profile.features.push(StateFeature::ScalableMatrixZa));
        assert!(matches!(read_configured_assembly(bytes, &selected, &raw, target),
            Err(ReadError::Inventory(reason)) if reason.contains("span/kind")));
        let fresh = inventory::select_identity_mapped_source(
            bytes, bytes, 9, &selected.source, &selected.profile, target,
        ).unwrap().read(target).unwrap();
        assert_eq!(fresh.records.len(), 2);
        assert!(fresh.records.iter().all(|r| r.required.kind == SyntaxKind::Instruction));
        assert!(!fresh.syntax_supported && !fresh.machine_body_admitted);
        assert_eq!(fresh.problems.len(), 1);
        assert_eq!(fresh.problems[0].record, 1);
        assert_eq!(fresh.problems[0].kind, ProblemKind::UnsupportedInstruction);
        assert_eq!(fresh.records[1].syntax, Syntax::Unsupported);
    }
