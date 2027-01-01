use super::*;
use o_lang::ocore::{native_codegen, native_nonlocal};

// Distinct formal positions, spellings, IDs, offsets, record size and branch
// ordering from the actual hosted source. No runtime-specific identifiers.
fn fixture(target: Target) -> Value {
    let (cpu, features) = match target {
        Target::X86_64UnknownNone => ("x86-64", "+sse2"),
        Target::Aarch64UnknownNone => ("generic", "+neon"),
        Target::Riscv64UnknownNone => ("generic-rv64", "+d,+f"),
    };
    let source = json!({"target_cpu":cpu,"target_features":features});
    let rv = target == Target::Riscv64UnknownNone;
    let extend = if rv { json!(["signext"]) } else { json!([]) };
    let save = json!({"params":[0],"result":2,"abi":"c","variadic":false,
        "param_attributes":[[]],"result_attributes":extend});
    let resume = json!({"params":[0,2],"result":5,"abi":"c","variadic":false,
        "param_attributes":[[],extend]});
    let value = |id: u32| json!({"kind":"value","id":id});
    let gep = |id: u32, base: u32, offset: u64| {
        json!({"result":{"id":id,"ty":0},
        "operation":{"op":"gep","base":value(base),"offset":{"kind":"int","ty":1,
        "bits":offset.to_string()},"inbounds":true}})
    };
    let load = |id: u32| {
        json!({"result":{"id":id,"ty":0},"operation":{"op":"load",
        "pointer":value(4),"alignment":8,"volatile":false}})
    };
    let store = |address: u32, id: u32, volatile: bool| {
        json!({"result":null,"operation":{"op":"store",
        "pointer":value(address),"value":value(id),"alignment":8,"volatile":volatile}})
    };
    let publish = json!([
        {"result":{"id":2,"ty":0},"operation":{"op":"alloca","size":96,"alignment":8}},
        gep(4,0,24),load(5),store(2,5,false),store(4,2,false),gep(6,2,16),
        {"result":{"id":7,"ty":2},"operation":{"op":"call","callee":{"kind":"symbol","name":"checkpoint","ty":0},
        "args":[value(6)],"signature":save,"control_effects":{"returns_twice":true}}}
    ]);
    let terminal = json!([gep(7,5,80),store(7,0,true),gep(9,5,16),
        {"result":null,"operation":{"op":"call","callee":{"kind":"symbol","name":"stop","ty":0},
        "args":[value(9),{"kind":"int","ty":2,"bits":"4"}],"signature":resume,"control_effects":{"noreturn":true}}}
    ]);
    json!({"format":"ocore-native-module-v1","name":"linked-record",
        "target":{"triple":format!("{}-unknown-linux-gnu",target.architecture()),"abi":rv.then_some("lp64d"),
            "data_layout":"e-p:64:64-i64:64-i128:128-n32:64-S128","pointer_bits":64,"little_endian":true},
        "semantics":"llvm_defined_behavior_v1",
        "types":[{"kind":"pointer","address_space":0},{"kind":"int","bits":64},{"kind":"int","bits":32},
                 {"kind":"int","bits":1},{"kind":"int","bits":8},{"kind":"void"}],
        "globals":[],"functions":[
          {"name":"checkpoint","linkage":"external","source_abi":source,"signature":save,
           "control_effects":{"returns_twice":true},"params":[{"id":0,"ty":0}],"entry":null,"blocks":[]},
          {"name":"stop","linkage":"external","source_abi":source,"signature":resume,
           "control_effects":{"noreturn":true},"params":[{"id":0,"ty":0},{"id":1,"ty":2}],"entry":null,"blocks":[]},
          {"name":"publish","linkage":"external","source_abi":source,"signature":save,
           "params":[{"id":0,"ty":0}],"entry":11,
           "blocks":[{"id":11,"instructions":publish,"terminator":{"op":"return","value":value(7)}}]},
          {"name":"signal_status","linkage":"external","source_abi":source,
           "signature":{"params":[4,0],"result":5,"abi":"c","variadic":false},
           "params":[{"id":0,"ty":4},{"id":1,"ty":0}],"entry":13,"blocks":[
             {"id":13,"instructions":[gep(4,1,24),load(5),
                 {"result":{"id":6,"ty":3},"operation":{"op":"i_cmp","predicate":"ne",
                  "lhs":value(5),"rhs":{"kind":"null","ty":0}}}],
              "terminator":{"op":"branch","condition":value(6),"on_true":16,"on_false":15}},
             {"id":15,"instructions":[],"terminator":{"op":"return","value":null}},
             {"id":16,"instructions":terminal,"terminator":{"op":"unreachable"}}]}
        ],"provenance":{"input_sha256":"b".repeat(64),"frontend":"fixture","frontend_version":"1",
            "importer":"test","importer_version":"1","source_function_count":4,"source_global_count":0,
            "refinements":[]}})
}

fn all_candidates(raw: &Value, target: Target) -> Candidates {
    let m = NativeModule::from_json(&serde_json::to_vec(raw).unwrap()).unwrap();
    let (asm, _, report) = native_codegen::emit_with_map_and_nonlocal_report(&m, target).unwrap();
    let frames =
        native_nonlocal::verify_report_json(&report.to_json().unwrap(), &m, target, &asm).unwrap();
    candidates(&m, target, &frames)
}

fn checked(raw: &Value, target: Target) -> Vec<Value> {
    all_candidates(raw, target).buffers
}

#[test]
fn only_exact_link_and_guard_paths_produce_candidates() {
    for &target in Target::ALL {
        let good = fixture(target);
        let matched = checked(&good, target);
        assert_eq!(matched.len(), 1);
        let row = &matched[0];
        assert_eq!(row["publication"]["state_parameter"], 0);
        assert_eq!(row["terminal"]["state_parameter"], 1);
        assert_eq!(row["state_field_offset"], 24);
        assert_eq!(row["publication"]["origin"]["allocation_offset"], 16);
        assert_eq!(row["terminal"]["status_offset"], 80);
        assert_eq!(row["live_handler_proved"], false);
        assert_eq!(row["provider_qualified"], false);
        // Every variant still passes the normal source-agnostic structural
        // verifier and actual frame emission. None matches this SSA route.
        for (path, bad) in [
            (
                "/functions/2/blocks/0/instructions/3/operation/value/id",
                json!(4),
            ),
            (
                "/functions/2/blocks/0/instructions/4/operation/value/id",
                json!(5),
            ),
            (
                "/functions/2/blocks/0/instructions/5/operation/offset/bits",
                json!("24"),
            ),
            (
                "/functions/2/blocks/0/instructions/6/operation/control_effects/returns_twice",
                json!(false),
            ),
            (
                "/functions/3/blocks/0/instructions/0/operation/offset/bits",
                json!("32"),
            ),
            (
                "/functions/3/blocks/0/instructions/2/operation/predicate",
                json!("eq"),
            ),
            (
                "/functions/3/blocks/1/terminator",
                json!({"op":"jump","target":16}),
            ),
            (
                "/functions/3/blocks/2/instructions/0/operation/offset/bits",
                json!("96"),
            ),
            (
                "/functions/3/blocks/2/instructions/0/operation/offset/bits",
                json!("16"),
            ),
            (
                "/functions/3/blocks/2/instructions/1/operation/volatile",
                json!(false),
            ),
            (
                "/functions/3/blocks/2/instructions/2/operation/base/id",
                json!(1),
            ),
            (
                "/functions/3/blocks/2/instructions/2/operation/inbounds",
                json!(false),
            ),
            (
                "/functions/3/blocks/2/instructions/3/operation/args/0/id",
                json!(5),
            ),
            (
                "/functions/3/blocks/2/instructions/3/operation/control_effects/noreturn",
                json!(false),
            ),
            ("/functions/2/signature/variadic", json!(true)),
            ("/functions/3/signature/variadic", json!(true)),
            ("/functions/3/signature/abi", json!("fastcc")),
            ("/functions/1/control_effects/noreturn", json!(false)),
            ("/functions/1/source_abi/target_features", json!("+other")),
        ] {
            let mut wrong = good.clone();
            *wrong.pointer_mut(path).unwrap() = bad;
            assert!(checked(&wrong, target).is_empty(), "{path}");
        }
        for (idx, effects) in [
            (2, json!({"noreturn":true})),
            (3, json!({"returns_twice":true})),
        ] {
            let mut wrong = good.clone();
            wrong["functions"][idx]["control_effects"] = effects;
            assert!(checked(&wrong, target).is_empty());
        }
        let mut sret = good.clone();
        sret["functions"][3]["signature"]["return_storage"] = json!({"ty":2, "param":1});
        assert!(checked(&sret, target).is_empty());
        for (key, bad) in [("target_cpu", " "), ("target_features", "sse2")] {
            let mut wrong = good.clone();
            for f in wrong["functions"].as_array_mut().unwrap() {
                f["source_abi"][key] = json!(bad);
            }
            assert!(checked(&wrong, target).is_empty());
        }
        for (pub_gep, block, term_gep) in [(1, 0, 0), (5, 2, 2)] {
            let mut wrong = good.clone();
            wrong["functions"][2]["blocks"][0]["instructions"][pub_gep]["operation"]["offset"]
                ["bits"] = json!("9");
            wrong["functions"][3]["blocks"][block]["instructions"][term_gep]["operation"]
                ["offset"]["bits"] = json!("9");
            assert!(checked(&wrong, target).is_empty());
        }
        // An earlier publication through a distinct SSA value aliases the
        // state slot and would turn the previous pointer into a self-link.
        let mut early = good.clone();
        let seq = early["functions"][2]["blocks"][0]["instructions"]
            .as_array_mut()
            .unwrap();
        let mut alias = seq[1].clone();
        alias["result"]["id"] = json!(77);
        let mut store = seq[4].clone();
        store["operation"]["pointer"]["id"] = json!(77);
        seq.insert(1, alias);
        seq.insert(2, store);
        assert!(checked(&early, target).is_empty());

        let mut clobber = good.clone();
        let seq = clobber["functions"][2]["blocks"][0]["instructions"]
            .as_array_mut()
            .unwrap();
        let mut store = seq[4].clone();
        store["operation"]["value"]["id"] = json!(5);
        seq.insert(5, store);
        assert!(checked(&clobber, target).is_empty());
    }
}

#[test]
fn source_record_binds_the_full_buffer_and_status_boundaries() {
    for &target in Target::ALL {
        let mut good = fixture(target);
        good["types"].as_array_mut().unwrap().extend([
            json!({"kind":"array","element":1,"len":9}),
            json!({"kind":"struct","fields":[6],"packed":false}),
            json!({"kind":"array","element":7,"len":1}),
            json!({"kind":"struct","fields":[0,8,4],"packed":false}),
        ]);
        let save = &mut good["functions"][2]["blocks"][0]["instructions"];
        save[0]["operation"]["size"] = json!(88);
        save[0]["operation"]["source_layout"] = json!({"element":9,"count":1});
        save[5]["operation"]["offset"]["bits"] = json!("8");
        good["functions"][3]["blocks"][2]["instructions"][2]["operation"]["offset"]["bits"] =
            json!("8");
        assert_eq!(checked(&good, target).len(), 1);

        // These still fit in the allocation. A byte-count-only check would
        // accept the shifted pair, the early status and changed record types.
        let mut interior = good.clone();
        interior["functions"][2]["blocks"][0]["instructions"][5]["operation"]["offset"]["bits"] =
            json!("16");
        interior["functions"][3]["blocks"][2]["instructions"][2]["operation"]["offset"]["bits"] =
            json!("16");
        assert!(checked(&interior, target).is_empty());
        for (path, bad) in [
            (
                "/functions/3/blocks/2/instructions/0/operation/offset/bits",
                json!("72"),
            ),
            ("/types/9/fields/0", json!(1)),
            ("/types/9/fields/2", json!(2)),
            ("/types/7/packed", json!(true)),
            ("/types/8/element", json!(6)),
        ] {
            let mut altered = good.clone();
            *altered.pointer_mut(path).unwrap() = bad;
            assert!(checked(&altered, target).is_empty(), "{target:?} {path}");
        }

        for (field, bad) in [
            ("element", 5u64),
            ("element", 99),
            ("count", 2),
            ("count", u64::MAX),
        ] {
            let mut altered = good.clone();
            altered["functions"][2]["blocks"][0]["instructions"][0]["operation"]["source_layout"]
                [field] = json!(bad);
            let module: NativeModule = serde_json::from_value(altered).unwrap();
            assert!(o_lang::ocore::native_verify::verify(&module).is_err());
        }
    }
}

// A preexisting linked-record fixture with different block IDs, result IDs,
// saved state offsets and parameter order than the original source profile.
fn landing_fixture(target: Target) -> Value {
    let mut m = fixture(target);
    m["types"].as_array_mut().unwrap().extend([
        json!({"kind":"array","element":1,"len":9}),
        json!({"kind":"struct","fields":[6],"packed":false}),
        json!({"kind":"array","element":7,"len":1}),
        json!({"kind":"struct","fields":[0,8,4],"packed":false}),
    ]);
    m["functions"][3]["blocks"][2]["instructions"][2]["operation"]["offset"]["bits"] = json!("8");
    let f = &mut m["functions"][2];
    let attrs = if target == Target::Aarch64UnknownNone {
        json!([])
    } else {
        json!(["zeroext"])
    };
    f["params"] = json!([{"id":1,"ty":0},{"id":0,"ty":0},{"id":3,"ty":0}]);
    f["signature"] = json!({"params":[0,0,0],"result":4,"abi":"c","variadic":false,
        "param_attributes":[[],[],[]],"result_attributes":attrs});
    let value = |id: u32| json!({"kind":"value","id":id});
    let ins = |id, ty, op: Value| json!({"result":{"id":id,"ty":ty},"operation":op});
    let write = |address, id| {
        json!({"result":null,"operation":{"op":"store","pointer":value(address),
        "value":value(id),"volatile":false,"alignment":8}})
    };
    let lifetime = |end: bool| json!({"result":null,"operation":{"op":"lifetime","pointer":value(2),"end":end}});
    let mut code = f["blocks"][0]["instructions"]
        .take()
        .as_array()
        .unwrap()
        .clone();
    code[0]["operation"] =
        json!({"op":"alloca","size":88,"alignment":8,"source_layout":{"element":9,"count":1}});
    code[5]["operation"]["offset"]["bits"] = json!("8");
    code.splice(1..1,[
        ins(8,0,json!({"op":"gep","base":value(0),"offset":{"kind":"int","ty":1,"bits":"40"},"inbounds":true})),
        ins(9,2,json!({"op":"load","pointer":value(8),"alignment":8,"volatile":false})),
        lifetime(false),
        ins(10,0,json!({"op":"gep","base":value(2),"offset":{"kind":"int","ty":1,"bits":"80"},"inbounds":true})),
        json!({"result":null,"operation":{"op":"store","pointer":value(10),"value":{"kind":"int","ty":4,"bits":"0"},
            "alignment":8,"volatile":true}}),
    ]);
    code.push(ins(11,3,json!({"op":"i_cmp","predicate":"ne","lhs":value(7),"rhs":{"kind":"int","ty":2,"bits":"0"}})));
    f["blocks"] = json!([
      {"id":11,"instructions":code,"terminator":{"op":"branch","condition":value(11),"on_true":30,"on_false":24}},
      {"id":30,"instructions":[
         ins(12,0,json!({"op":"load","pointer":value(2),"alignment":8,"volatile":false})),
         write(4,12),write(8,9),
         ins(13,4,json!({"op":"load","pointer":value(10),"alignment":8,"volatile":true})),lifetime(true)],
         "terminator":{"op":"return","value":value(13)}},
      {"id":24,"instructions":[{"result":null,"operation":{"op":"call","callee":value(3),
         "signature":{"params":[0,0],"result":5,"abi":"c","variadic":false,"param_attributes":[[],[]]},
         "args":[value(0),value(1)]}}],"terminator":{"op":"jump","target":30}}
    ]);
    m
}

fn landings(raw: &Value, target: Target) -> Vec<Value> {
    all_candidates(raw, target).resumes
}

#[test]
fn resume_checks_real_branch_outcomes_and_the_cleanup_spills() {
    for &target in Target::ALL {
        let mut m = landing_fixture(target);
        let held = landings(&m, target);
        let [flow] = held.as_slice() else {
            panic!("missing resume on {target:?}")
        };
        assert_eq!(flow["state_parameter"], 1);
        assert_eq!(flow["callback_parameter"], 2);
        assert_eq!(flow["context_parameter"], 0);
        assert_eq!(flow["snapshot_offset"], 40);
        assert_eq!(flow["volatile_status_offset"], 80);
        assert_eq!(flow["zero_callback_block"], 24);
        assert_eq!(flow["nonzero_join_block"], 30);
        let inputs = flow["join_inputs"].as_array().unwrap();
        assert_eq!(
            inputs
                .iter()
                .map(|v| v["value"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            [2, 4, 8, 9, 10]
        );
        assert!(inputs
            .iter()
            .all(|v| v["offset_from_fp"].as_i64().unwrap() < 0 && v["bytes"] == 8));
        for key in [
            "live_handler_proved",
            "provider_qualified",
            "control_closure_complete",
        ] {
            assert_eq!(flow[key], false);
        }
        let first = &mut m["functions"][2]["blocks"][0];
        first["instructions"][12]["operation"]["predicate"] = json!("eq");
        first["terminator"]["on_true"] = json!(24);
        first["terminator"]["on_false"] = json!(30);
        assert_eq!(landings(&m, target), held);
        assert!(landings(&fixture(target), target).is_empty());
    }
}

#[test]
fn resume_rejects_reverified_but_different_state_or_control() {
    for &target in Target::ALL {
        let m = landing_fixture(target);
        // The typed status byte can be inside the same padded record while
        // contradicting the claimed alignment on its volatile accesses.
        let mut shifted = m.clone();
        shifted["types"][6] = json!({"kind":"array","element":4,"len":73});
        shifted["functions"][2]["blocks"][0]["instructions"][4]["operation"]["offset"]["bits"] =
            json!("81");
        assert!(landings(&shifted, target).is_empty());
        for (path, replacement) in [
            ("/0/instructions/1/operation/base/id", json!(1)),
            ("/0/instructions/1/operation/offset/bits", json!("24")),
            ("/0/instructions/2/operation/volatile", json!(true)),
            ("/0/instructions/3/operation/end", json!(true)),
            ("/0/instructions/4/operation/offset/bits", json!("72")),
            ("/0/instructions/5/operation/value/bits", json!("1")),
            ("/0/instructions/5/operation/volatile", json!(false)),
            ("/0/instructions/12/operation/lhs/id", json!(9)),
            ("/0/instructions/12/operation/predicate", json!("eq")),
            ("/0/instructions/12/operation/rhs/bits", json!("1")),
            ("/1/instructions/0/operation/pointer/id", json!(4)),
            ("/1/instructions/1/operation/value/id", json!(5)),
            ("/1/instructions/2/operation/value/id", json!(7)),
            ("/1/instructions/3/operation/volatile", json!(false)),
            ("/1/instructions/3/operation/pointer/id", json!(2)),
            ("/1/instructions/4/operation/end", json!(false)),
            (
                "/1/terminator/value",
                json!({"kind":"int","ty":4,"bits":"0"}),
            ),
            ("/2/instructions/0/operation/args/0/id", json!(1)),
            ("/2/instructions/0/operation/args/1/id", json!(0)),
            ("/2/instructions/0/operation/callee/id", json!(1)),
        ] {
            let mut altered = m.clone();
            *altered["functions"][2]["blocks"].pointer_mut(path).unwrap() = replacement;
            assert!(landings(&altered, target).is_empty(), "{target:?} {path}");
        }
    }
}

// Reverse the parameter order, use a distinct slot and number the loop
// independently of the function's physical block order.
fn rewind_fixture(target: Target) -> Value {
    let mut m = landing_fixture(target);
    let terminal = &mut m["functions"][3];
    terminal["visibility"] = json!("hidden");
    terminal["control_effects"] = json!({"noreturn":true});
    terminal["blocks"][1]["terminator"] = json!({"op":"unreachable"});
    let extension = if target == Target::Aarch64UnknownNone {
        json!([])
    } else {
        json!(["zeroext"])
    };
    terminal["signature"]["param_attributes"] = json!([extension, []]);
    let mut f = terminal.clone();
    let value = |id: u32| json!({"kind":"value","id":id});
    let ins = |id, ty, op: Value| json!({"result":{"id":id,"ty":ty},"operation":op});
    let load = |id, p| {
        ins(
            id,
            0,
            json!({"op":"load","pointer":value(p),"alignment":8,"volatile":false}),
        )
    };
    let check = |id, p| {
        ins(
            id,
            3,
            json!({"op":"i_cmp","predicate":"ne","lhs":value(p),"rhs":{"kind":"null","ty":0}}),
        )
    };
    let branch = |id, yes: u32, no: u32| json!({"op":"branch","condition":value(id),"on_true":yes,"on_false":no});
    f["name"] = json!("seek_last");
    f["entry"] = json!(11);
    f["blocks"] = json!([
        {"id":11,"instructions":[terminal["blocks"][0]["instructions"][0],load(6,4),check(7,6)],
            "terminator":branch(7,22,99)},
        {"id":22,"instructions":[load(8,6),check(9,8)],"terminator":branch(9,33,99)},
        {"id":33,"instructions":[ins(10,0,json!({"op":"phi","incoming":[
            {"block":22,"value":value(8)},{"block":33,"value":value(11)}]})),load(11,10),check(12,11)],
            "terminator":branch(12,33,44)},
        {"id":44,"instructions":[{"result":null,"operation":{"op":"store","pointer":value(4),
            "value":value(10),"alignment":8,"volatile":false}}],"terminator":{"op":"jump","target":99}},
        {"id":99,"instructions":[{"result":null,"operation":{"op":"call",
            "callee":{"kind":"symbol","name":terminal["name"],"ty":0},"signature":terminal["signature"],
            "args":[value(0),value(1)],"control_effects":{"noreturn":true}}}],"terminator":{"op":"unreachable"}}
    ]);
    m["functions"].as_array_mut().unwrap().push(f);
    m["provenance"]["source_function_count"] = json!(5);
    m
}

#[test]
fn rewind_binds_both_null_bypasses_and_the_final_current_record() {
    for &target in Target::ALL {
        let mut m = rewind_fixture(target);
        let rows = all_candidates(&m, target).rewinds;
        assert_eq!(
            rows,
            [json!({
                "schema":"ocore-nonlocal-rewind-v1","function_index":4,
                "publication_function_index":2,"terminal_function_index":3,
                "state_parameter":1,"status_parameter":0,"link_offset":24,"previous_offset":0,
                "entry_block":11,"slot":4,"head":6,"first_block":22,"first_previous":8,
                "loop_block":33,"current":10,"next":11,"store_block":44,"forward_block":99,
                "live_handler_proved":false,"provider_qualified":false,"control_closure_complete":false
            })]
        );
        let blocks = &mut m["functions"][4]["blocks"];
        blocks[2]["instructions"][0]["operation"]["incoming"]
            .as_array_mut()
            .unwrap()
            .reverse();
        for b in blocks.as_array_mut().unwrap().iter_mut().take(3) {
            b["instructions"]
                .as_array_mut()
                .unwrap()
                .last_mut()
                .unwrap()["operation"]["predicate"] = json!("eq");
            let term = &mut b["terminator"];
            let old = term["on_true"].take();
            term["on_true"] = term["on_false"].take();
            term["on_false"] = old;
        }
        blocks.as_array_mut().unwrap().swap(1, 3);
        assert_eq!(all_candidates(&m, target).rewinds, rows);
    }
}

#[test]
fn rewind_rejects_changed_links_arguments_or_ownership() {
    for &target in Target::ALL {
        let m = rewind_fixture(target);
        for (path, replacement) in [
            (
                "/4/blocks/0/instructions/0/operation/offset/bits",
                json!("32"),
            ),
            (
                "/4/blocks/0/instructions/2/operation/predicate",
                json!("eq"),
            ),
            ("/4/blocks/1/instructions/0/operation/pointer/id", json!(4)),
            (
                "/4/blocks/1/instructions/1/operation/predicate",
                json!("eq"),
            ),
            (
                "/4/blocks/2/instructions/0/operation/incoming/0/value/id",
                json!(6),
            ),
            (
                "/4/blocks/2/instructions/0/operation/incoming/1/value/id",
                json!(8),
            ),
            ("/4/blocks/2/instructions/1/operation/pointer/id", json!(6)),
            ("/4/blocks/2/instructions/1/operation/volatile", json!(true)),
            (
                "/4/blocks/2/instructions/2/operation/predicate",
                json!("eq"),
            ),
            ("/4/blocks/3/instructions/0/operation/pointer/id", json!(10)),
            ("/4/blocks/3/instructions/0/operation/value/id", json!(11)),
            ("/4/blocks/3/instructions/0/operation/value/id", json!(8)),
            (
                "/4/blocks/4/instructions/0/operation/args/0",
                json!({"kind":"int","ty":4,"bits":"7"}),
            ),
            ("/4/blocks/4/instructions/0/operation/args/1/id", json!(4)),
            (
                "/4/blocks/4/instructions/0/operation/callee/name",
                json!("seek_last"),
            ),
            ("/4/control_effects/noreturn", json!(false)),
            ("/3/visibility", json!("default")),
            (
                "/3/blocks/2/instructions/0/operation/offset/bits",
                json!("72"),
            ),
            ("/2/blocks/1/instructions/1/operation/value/id", json!(5)),
        ] {
            let mut changed = m.clone();
            *changed["functions"].pointer_mut(path).unwrap() = replacement;
            assert!(
                all_candidates(&changed, target).rewinds.is_empty(),
                "{target:?} {path}"
            );
        }
    }
}
