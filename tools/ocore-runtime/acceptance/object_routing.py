"""Reconstruct ordered olangc object inputs from independently admitted links.

The caller must first replay capture and run reference_link_inputs and independent
unit readmission. This checks the routing and exact regenerated object bytes.
It neither performs a link nor qualifies providers, an artifact or execution.
"""

from collections import Counter
import hashlib
import json
from pathlib import Path


BOUNDARY = {"dependency_closure_complete": False, "link_performed": False,
            "artifact_complete": False, "runtime_complete": False, "native_execution_qualified": False}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def exact(value):
    # Python equality otherwise treats False as provider ordinal 0.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def unique(pairs):
    result = {}
    for key, item in pairs:
        require(key not in result, "duplicate object routing JSON key " + key)
        result[key] = item
    return result


def index(rows, key):
    result = {}
    for row in rows:
        name = row[key]
        require(isinstance(name, str) and name and name not in result, "duplicate or empty " + key)
        result[name] = row
    return result


def regular(path):
    require(path.is_file() and path.resolve(strict=True) == path, "expected canonical regular file " + str(path))


def pinned(path, pin, *, document=False):
    regular(path)
    with path.open("rb") as stream:
        if document:
            data = stream.read()
            size, digest = len(data), hashlib.sha256(data).hexdigest()
        else:
            checksum = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                checksum.update(chunk)
            size, digest = stream.tell(), checksum.hexdigest()
    require(exact(pin) == exact({"path": str(path), "bytes": size, "sha256": digest}),
            "object routing file differs from pin " + str(path))
    if document:
        return json.loads(data, object_pairs_hook=unique)


def check_provider(provider, generated, owned):
    original = provider["original"]
    snapshot = generated / "capture/native-inputs" / original["sha256"]
    require(exact(provider["snapshot"]) == exact(dict(original, path=str(snapshot))),
            "provider snapshot differs from original identity")
    pinned(snapshot, provider["snapshot"])
    path = Path(original["path"])
    require(path.is_absolute() and path.resolve() == path, "noncanonical provider path")
    # The original build can consume transient system inputs. Each occurrence
    # still needs its captured bytes, including repeated external archives.
    if owned or path.exists() or path.is_symlink():
        pinned(path, original)


def compare_objects(owned, fresh, pin, diagnostic, target, check_object):
    regular(owned)
    regular(fresh)
    require(not owned.samefile(fresh), "owned and fresh objects must be independent files")
    profile = check_object(owned, target)
    identity = {key: profile[key] for key in ("path", "bytes", "sha256")}
    fresh_pin = dict(identity, path=str(fresh))
    require(exact(pin) == exact(identity) and identity["path"] == str(owned)
            and exact(diagnostic["fresh_owned_diagnostic_object"]) == exact(fresh_pin)
            and exact(diagnostic["diagnostic_object_profile"]) == exact(dict(profile, path=str(fresh)))
            and exact(check_object(fresh, target)) == exact(diagnostic["diagnostic_object_profile"]),
            "owned and readmitted diagnostic object profiles differ")
    # Bind the direct comparison to the same bytes whose ELF profile we checked.
    digest = hashlib.sha256()
    with owned.open("rb") as a, fresh.open("rb") as b:
        while chunk := a.read(1024 * 1024):
            require(chunk == b.read(len(chunk)), "fresh diagnostic object bytes differ")
            digest.update(chunk)
        require(not b.read(1) and a.tell() == identity["bytes"] and digest.hexdigest() == identity["sha256"],
                "object bytes changed during routing reconstruction")
    return identity


def emission_args(module, target, output):
    return [str(module), "--input-kind", "native-ir", "--emit", "obj",
            "--target", target["target"], "-o", str(output)]


def verify_unit(generated, target, capture_pin, coverage, action, original, ordinal, diagnostic,
                tools, commands, check_object, import_snapshot):
    name = original["id"]
    row = coverage["units"][ordinal]
    require(row["id"] == name and row["verified"] is True and row["lowered"] is True
            and diagnostic["status"] == "GREEN" and diagnostic["complete_olangc_artifact"] is False,
            "unverified or misordered object unit " + name)
    snapshot = import_snapshot(generated, capture_pin, original, ordinal, action, row, coverage,
                               tools["ocorec"], target, tools["llvm_library"])
    require(exact(snapshot) == exact(diagnostic["import_snapshot"])
            and exact(diagnostic["original_inputs"]) == exact([snapshot["original_llvm"]]),
            "original input differs from independent readmission")
    directory = generated / "lowered" / f"unit-{ordinal:06d}"
    owned = directory / "module.o"
    lineage = row["source_action_contract"]
    expected = emission_args(directory / "module.native-ir.json", target, owned)
    inventory = row["object_inventory"]
    require(row["emit_argv"] == lineage["emission_argv"] == expected
            and exact(lineage["emitted_object"]) == exact(row["object"])
            and exact(lineage["object_inventory"]) == exact(inventory)
            and all(isinstance(inventory[key], list) for key in
                    ("definitions", "undefined_symbols", "generated_floating_helper_requirements"))
            and exact(inventory["generated_floating_helper_requirements"])
            == exact(row["generated_floating_helper_requirements"]),
            "object lineage, inventory or emission arguments differ for " + name)

    folder = generated.parent / "independent" / hashlib.sha256(name.encode()).hexdigest()
    receipt = pinned(folder / "readmission.json", diagnostic["original_ir_readmission"], document=True)
    require(receipt["schema"] == "ocore-original-unit-body-readmission-v1"
            and receipt["same_typed_module"] is True and receipt["runtime_accepted"] is False
            and exact(receipt["compiler"]) == exact(tools["ocorec"])
            and exact(receipt["parser"]) == exact(tools["llvm_library"])
            and exact(receipt["import_snapshot"]) == exact(snapshot)
            and exact(receipt["claimed_module"]) == exact(diagnostic["claimed_module"]) == exact(lineage["imported_mir"])
            and exact(receipt["fresh_module"]) == exact(diagnostic["module"]),
            "object producer differs from independent module readmission")
    module = folder / "fresh-original.native-ir.json"
    pinned(module, diagnostic["module"])
    verification = pinned(folder / "verification.json", diagnostic["verification"], document=True)
    require(verification["verified"] is True and verification["module_sha256"] == diagnostic["module"]["sha256"]
            and exact(verification["target"]) == exact(target["native_target"]),
            "fresh module verification differs from diagnostic producer")
    fresh = folder / "diagnostic.o"
    producers = commands.get(str(fresh), [])
    require(len(producers) == 1 and producers[0]["cwd"] == str(folder)
            and type(producers[0]["exit_code"]) is int and producers[0]["exit_code"] == 0
            and not producers[0].get("timed_out")
            and producers[0]["argv"] == [tools["ocorec"]["path"], *emission_args(module, target, fresh)],
            "missing or invalid diagnostic object command for " + name)
    return compare_objects(owned, fresh, row["object"], diagnostic, target, check_object)


def check_action(event, members, output):
    require(event["id"] in members and event["state"] == "finished" and type(event["exit_code"]) is int
            and event["exit_code"] == 0 and event["capture_errors"] == []
            and any(exact({k: o[k] for k in output}) == exact(output) for o in event["outputs"]),
            "failed or disconnected producer for " + output["path"])


def archive_members(path, output):
    """Recover regular GNU short-name members from the pinned bytes, including cold ones."""
    data = path.read_bytes()
    require(exact(output) == exact(dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))
            and data.startswith(b"!<arch>\n"), "archive bytes differ from root identity")
    offset, rows, names = 8, [], set()
    while offset < len(data):
        header = data[offset:offset + 60]
        require(len(header) == 60 and header[58:] == b"`\n" and header[48:58].strip().isdigit(),
                "malformed archive member header")
        size = int(header[48:58])
        start = offset + 60
        end = start + size
        require(end <= len(data) and (size % 2 == 0 or data[end:end + 1] == b"\n"),
                "truncated archive member or invalid padding")
        tag = header[:16].rstrip(b" ")
        if offset == 8 and tag in (b"/", b"/SYM64/"):
            # The archive symbol index describes neither source objects nor
            # the members the final linker actually extracted.
            offset = end + size % 2
            continue
        name = tag[:-1].decode("ascii")
        require(tag.endswith(b"/") and name not in ("", ".", "..") and "/" not in name
                and name.isprintable() and name not in names, "unsupported or duplicate archive member name")
        names.add(name)
        rows.append(dict(index=len(rows), member=name, bytes=size,
                         sha256=hashlib.sha256(memoryview(data)[start:end]).hexdigest()))
        offset = end + size % 2
    require(rows, "empty source archive")
    return rows


def precedes(producer, consumer):
    times = [event[key] for event in (producer, consumer) for key in ("started_ns", "finished_ns")]
    require(all(type(t) is int and t >= 0 for t in times) and times == sorted(times),
            "archive producer does not precede its consumer")


def archive_action(kind, output, members, contributors, events, traces, build, originals, argv):
    actions = [event for event in events.values() if event.get("kind") == kind
               and any(item["path"] == output["path"] for item in event["outputs"])]
    require(len(actions) == 1, "missing or ambiguous original " + kind + " producer")
    event, = actions
    check_action(event, contributors, output)
    trace, native = traces[event["id"]], event["native_linkage"]
    require(len(event["outputs"]) == 1 and event["cwd"] == str(build) and trace["kind"] == kind
            and trace["complete"] is True and native["complete"] is True and native["issues"] == []
            and trace["parent_invocation_id"] is event["parent_invocation_id"] is None
            and exact(trace["tool"]) == exact(event["tool"])
            and exact(trace["link_inputs"]) == exact(event["link_inputs"])
            and exact(trace["archive_members"]) == exact(native["archive_members"]) == exact(members)
            and exact(trace["providers"]) == exact(native["providers"])
            and event["argv"] == event["expanded_argv"] == event["effective_argv"] == argv
            and trace["ordered_argv"] == native["ordered_argv"] == trace["link_inputs"]["expanded_argv"] == argv,
            "archive action, membership or trace differs for " + kind)
    prefix = len(argv) - len(originals)
    ordered = [dict(index=i, kind="argument", value=arg) for i, arg in enumerate(argv[:prefix])]
    ordered += [dict(index=i, kind="file", artifact=item, spelling=argv[i])
                for i, item in enumerate(originals, prefix)]
    require(exact(trace["link_inputs"]["ordered"]) == exact(ordered)
            and exact(trace["link_inputs"]["files"]) == exact(originals)
            and len(trace["providers"]) == len(originals), "archive input order differs")
    for provider, item in zip(trace["providers"], originals, strict=True):
        require(exact(provider["original"]) == exact(item) and provider["spelling"] == item["path"]
                and "role" not in provider, "archive provider differs or consumes an earlier archive")
        check_provider(provider, build.parent, True)
    return event


def check_member_occurrences(output, members, ar, ranlib, proofs, traces, linkage, events, build):
    # Each input to ranlib, each linker occurrence and the archive root yield
    # full inventories. None identifies the linker's extracted subset.
    consumers = []
    for trace in linkage["actual_tool_traces"]:
        for provider in trace["providers"]:
            if provider["original"]["path"] != output["path"]:
                continue
            require(exact(provider["original"]) == exact(output), "archive identity changed between consumers")
            if trace["invocation_id"] != ranlib["id"]:
                require(trace["kind"] == "linker", "unsupported nested source archive")
                precedes(ranlib, events[trace["invocation_id"]])
                check_provider(provider, build.parent, True)
            consumers.append(trace["invocation_id"])
    consumers.append(None)  # Finalized root.
    records = [p for p in linkage["archive_member_ownership"] if p["archive"]["path"] == output["path"]]
    require(len(records) == len(consumers) * len(members), "missing or duplicate archive member observations")
    providers = traces[ar["id"]]["providers"]
    index_provider, = traces[ranlib["id"]]["providers"]
    for ordinal, row in enumerate(records):
        group, i = divmod(ordinal, len(members))
        member = members[i]
        candidates = proofs[i]["candidate_outputs"]
        require(exact(row["archive"]) == exact(output) and exact(row["archive_member"]) == exact(member)
                and all(row[k] is True for k in ("native_source_owned", "llvm_replay_owned", "complete"))
                and exact(row["candidate_outputs"]) == exact([dict(c, observed_input_match=False) for c in candidates]),
                "missing or crossed archive member ownership")
        # Equal-content members can have different source paths. Replay all
        # causal edges by ordinal, never select a producer by digest alone.
        matches = [m for m in members if (m["bytes"], m["sha256"]) == (member["bytes"], member["sha256"])]
        direct = [member]
        expected = []
        if consumers[group] != ranlib["id"]:
            for prior in matches:
                expected.append(dict(archive=output, archive_member=member, archive_producer_invocation_id=ranlib["id"],
                                     provider_index=0, provider=index_provider, prior_archive_member=prior))
                direct.append(prior)
        for current in direct:
            for other in matches:
                j = other["index"]
                expected.append(dict(archive=output, archive_member=current, archive_producer_invocation_id=ar["id"],
                                     provider_index=j, provider=providers[j], candidate_outputs=proofs[j]["candidate_outputs"]))
        require(Counter(map(exact, expected)) == Counter(map(exact, row["observed_input_edges"])),
                "missing or crossed archive object input edge")


def reference_archives(capture, inventory, build):
    """Recognize a fresh ordinary ar rc and a byte-preserving ranlib pass.

    A flat original_archive_members inventory can identify only one archive.
    An accepted archive is a separate root, even if also opened by a linker.
    """
    try:
        outputs = []
        for pin in inventory["runtime_outputs"]:
            path = Path(pin["path"])
            require(build in path.parents, "archive inventory escaped original build")
            regular(path)
            with path.open("rb") as stream:
                magic = stream.read(8)
            require(magic != b"!<thin>\n", "thin archive is not a self-contained source output")
            if magic == b"!<arch>\n":
                outputs.append(pin)
        if not outputs and "original_archive_members" not in inventory:
            return []
        require(len(outputs) == 1 and capture["build"] == str(build), "missing or ambiguous source archive root")
        output, = outputs
        path = Path(output["path"])
        membership, linkage = capture["runtime_output_membership"], capture["native_linkage"]
        require(path.parent == build and membership["complete"] is True and linkage["provider_identity_complete"] is True
                and sum(exact(item) == exact(output) for item in membership["roots"]) == 1,
                "archive lacks a unique contributing output")
        members = archive_members(path, output)
        originals = [dict(path=str(build / m["member"]), bytes=m["bytes"], sha256=m["sha256"]) for m in members]
        declared = [dict(name=m["member"], object=o) for m, o in zip(members, originals, strict=True)]
        observed = [m for m in membership["archive_members"] if m["archive"] == str(path)]
        expected = [dict(m, archive=str(path), archive_sha256=output["sha256"], archive_bytes=output["bytes"])
                    for m in members]
        require(exact(inventory["original_archive_members"]) == exact(declared) and exact(observed) == exact(expected),
                "archive member inventory differs from original bytes")
        contributors = set(membership["contributing_invocation_ids"])
        events = index(capture["invocations"], "id")
        traces = index(linkage["actual_tool_traces"], "invocation_id")
        common = (output, members, contributors, events, traces, build)
        ar = archive_action("archive", *common, originals, ["rc", path.name, *(m["member"] for m in members)])
        ranlib = archive_action("archive-index", *common, [output], [path.name])
        precedes(ar, ranlib)
        proofs = [p for p in linkage["provider_ownership"] if p.get("invocation_id") == ar["id"]]
        require(len(proofs) == len(members), "missing or duplicate original archive providers")
        selected = set(capture["lowering_unit_ids"])
        used, edges = set(), []
        for i, (proof, provider) in enumerate(zip(proofs, traces[ar["id"]]["providers"], strict=True)):
            require(exact({k: proof[k] for k in provider}) == exact(provider)
                    and proof["propagated_linker_invocation_ids"] == []
                    and all(proof[k] is True for k in ("native_source_owned", "llvm_replay_owned", "complete")),
                    "invalid source archive provider evidence")
            matched = [c for c in proof["candidate_outputs"] if c["observed_input_match"] is True]
            require(len(matched) == 1, "missing or ambiguous original archive object producer")
            owner, = matched
            producer = events[owner["invocation_id"]]
            check_action(producer, contributors, originals[i])
            precedes(producer, ar)
            unit, = owner["llvm_replay_unit_ids"]
            require(unit in selected and unit not in used and owner["native_source_owned"] is True
                    and owner["llvm_replay_owned"] is True and exact(owner["output"]) == exact(originals[i])
                    and [u["id"] for u in producer["units"]].count(unit) == 1,
                    "missing, ambiguous or crossed source archive replay")
            used.add(unit)
            edges.append(dict(provider_index=i, producer=producer["id"], unit=unit, object=originals[i],
                              archive_member=members[i]))
        check_member_occurrences(output, members, ar, ranlib, proofs, traces, linkage, events, build)
        return [dict(output=output, archiver=ar["id"], indexer=ranlib["id"], members=edges, extraction_verified=False)]
    except (AttributeError, KeyError, TypeError, IndexError, OSError) as error:
        raise ValueError(f"incomplete archive routing evidence: {error}") from error


def link_trace(program, events, traces, members):
    linker = events[program["linker"]]
    driver = events[linker["parent_invocation_id"]]
    trace = traces.pop(linker["id"])
    for event in (linker, driver):
        check_action(event, members, program["output"])
    require(linker["kind"] == "linker" and linker["id"] in driver["native_tool_invocation_ids"]
            and driver["id"] != linker["id"] and trace["complete"] is True
            and linker["native_linkage"]["complete"] is True and len(linker["outputs"]) == 1
            and all(exact(trace[key]) == exact(linker[key]) for key in ("parent_invocation_id", "tool", "link_inputs"))
            and trace["ordered_argv"] == linker["expanded_argv"]
            and exact(trace["providers"]) == exact(linker["native_linkage"]["providers"]),
            "reference linker, driver or ordered trace differs")
    direct = [edge["object"] for edge in program["inputs"]]
    paths = {pin["path"] for pin in direct}
    actual = [item["artifact"] for item in linker["link_inputs"]["ordered"]
              if item["kind"] == "file" and item["artifact"]["path"] in paths]
    require(len(paths) == len(direct) and exact(direct) == exact(actual),
            "direct objects disagree with ordered reference linker arguments")
    return trace


def reconstruct(generated, target, result, links, tools, commands, *, check_object, import_snapshot):
    """Return independently reconstructed program inputs in finalized build order."""
    try:
        return _reconstruct(generated, target, result, links, tools, commands, check_object, import_snapshot)
    except (KeyError, TypeError, IndexError, OSError) as error:
        raise ValueError(f"incomplete object routing evidence: {error}") from error


def _reconstruct(generated, target, result, links, tools, commands, check_object, import_snapshot):
    capture = pinned(generated / "capture/report.json", result["capture"], document=True)
    coverage = pinned(generated / "lowered/coverage.json", result["lowering"], document=True)
    source = pinned(generated / "source-recipe.json", result["source_receipt"], document=True)
    require(source["schema"] == "ocore-native-source-recipe-v1"
            and coverage["schema"] == "ocore-runtime-lowering-v1"
            and exact(source["capture_report"]) == exact(result["capture"])
            and exact(source["lowering_receipt"]) == exact(result["lowering"])
            and source["requested_target"] == coverage["requested_target"] == target["target"]
            and source["output_kind"] == coverage["output_kind"] == "obj"
            and coverage["capture_complete"] is True and coverage["unit_lowering_complete"] is True
            and coverage["source_lowering_preflight_complete"] is True
            and all(record[key] is False for record in (source, coverage) for key in BOUNDARY),
            "missing or incomplete original object lowering")
    replay = coverage["capture_reverification"]
    require(replay["verified"] is True and exact(replay["admitted_report"]) == exact(result["capture"])
            and exact(replay) == exact(coverage["source_action_capture_postguard"]),
            "object capture changed during lowering")
    require("object_routing" in coverage and not coverage.get("object_routing_issue"),
            "missing original object routing: " + str(coverage.get("object_routing_issue")))
    inventory = pinned(generated / "build" / target["unit_inventory"], capture["unit_inventory"]["file"],
                       document=True)
    require(exact(inventory) == exact(capture["unit_inventory"]["definition"]),
            "finalized runtime output order differs from capture")
    events = index(capture["invocations"], "id")
    membership = capture["runtime_output_membership"]
    members = set(membership["contributing_invocation_ids"])
    require(membership["complete"] is True and capture["native_linkage"]["provider_identity_complete"] is True,
            "missing direct reference provider identities")
    traces = index((trace for trace in capture["native_linkage"]["actual_tool_traces"]
                    if trace["kind"] == "linker"), "invocation_id")
    programs = index(links["programs"], "name")
    declared = index(target["programs"], "name")
    by_path = {str(generated / "build" / spec["reference_output"]): programs[name]
               for name, spec in declared.items()}
    require(programs and len(by_path) == len(programs) == len(declared), "reference program set differs")
    originals = index(capture["units"], "id")
    ordinals = {name: ordinal for ordinal, name in enumerate(originals)}
    units = index(result["units"], "id")
    selected = capture["lowering_unit_ids"]
    require(selected and len(selected) == len(units) and set(units) == set(selected)
            and list(originals) == [row["id"] for row in coverage["units"]],
            "missing, duplicated or reordered lowering inventory")
    emitters = {}
    for command in commands:
        argv = command["argv"]
        for option, argument in zip(argv, argv[1:]):
            if option == "-o":
                emitters.setdefault(argument, []).append(command)

    routes, evidence, objects = [], [], {}
    for output in inventory["runtime_outputs"]:
        program = by_path.pop(output["path"], None)
        require(program and exact(program["output"]) == exact(output) and output in membership["roots"],
                "unexpected reference program output")
        pinned(Path(output["path"]), output)
        trace = link_trace(program, events, traces, members)
        edges = program["inputs"]
        owned = {edge["provider_index"]: edge for edge in edges}
        positions = list(range(len(trace["providers"])))
        external = [i for i in positions if i not in owned]
        require(edges and exact([e["provider_index"] for e in edges]) == exact([i for i in positions if i in owned])
                and exact(external) == exact(program["external_provider_indices"]),
                "original link provider ordinals differ")
        inputs, order, used = [], [], set()
        for i, provider in enumerate(trace["providers"]):
            check_provider(provider, generated, i in owned)
            entry = {"provider_index": i, "original": provider["original"],
                     "snapshot": provider["snapshot"], "kind": "external"}
            if i in owned:
                edge = owned[i]
                name, producer = edge["unit"], events[edge["producer"]]
                check_action(producer, members, edge["object"])
                require(name in units and name not in used and exact(edge["object"]) == exact(provider["original"])
                        and coverage["units"][ordinals[name]]["source_action_contract"]["original_action"]["id"] == producer["id"]
                        and [unit["id"] for unit in producer["units"]].count(name) == 1,
                        "ambiguous or missing original object producer")
                used.add(name)
                if name not in objects:
                    objects[name] = verify_unit(generated, target, result["capture"], coverage, producer,
                                                originals[name], ordinals[name], units[name], tools, emitters,
                                                check_object, import_snapshot)
                order.append(name)
                entry.update(kind="owned", producer=producer["id"], unit=name, object=objects[name])
            inputs.append(entry)
        route = {"output": output, "linker": program["linker"], "driver": trace["parent_invocation_id"],
                 "inputs": inputs}
        routes.append(route)
        evidence.append(dict(route, name=program["name"], objects=[objects[name] for name in order],
                             unit_order=order, external_provider_indices=external))
    require(not by_path and not traces and set(objects) == set(units),
            "routes omit required outputs, reference links or implementation objects")
    expected = {"schema": "ocore-original-object-routing-v1", "capture_sha256": result["capture"]["sha256"],
                "requested_target": target["target"], "programs": routes, **BOUNDARY}
    require(exact(coverage["object_routing"]) == exact(expected),
            "olangc object routing differs from reconstructed reference links")
    return {"schema": "ocore-original-object-routing-admission-v1", "capture": result["capture"],
            "lowering": result["lowering"], "programs": evidence, "owned_unit_count": len(objects), **BOUNDARY}
