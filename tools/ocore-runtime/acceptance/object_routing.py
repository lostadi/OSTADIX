"""Reconstruct ordered olangc object inputs from independently admitted links.

The caller must first replay capture and run reference_link_inputs and independent
unit readmission. This checks the routing and exact regenerated object bytes.
It neither performs a link nor qualifies providers, an artifact or execution.
"""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct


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
            # Classify from the same stream we digest. Reopening a snapshot
            # for this prefix could silently hide an input from the walk.
            header = stream.read(18)
            checksum = hashlib.sha256(header)
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                checksum.update(chunk)
            size, digest = stream.tell(), checksum.hexdigest()
    require(exact(pin) == exact({"path": str(path), "bytes": size, "sha256": digest}),
            "object routing file differs from pin " + str(path))
    if document:
        return json.loads(data, object_pairs_hook=unique)
    return header


def check_provider(provider, generated, owned):
    original = provider["original"]
    require(re.fullmatch(r"[0-9a-f]{64}", original["sha256"]), "invalid provider SHA-256")
    snapshot = generated / "capture/native-inputs" / original["sha256"]
    require(exact(provider["snapshot"]) == exact(dict(original, path=str(snapshot))),
            "provider snapshot differs from original identity")
    header = pinned(snapshot, provider["snapshot"])
    path = Path(original["path"])
    require(path.is_absolute() and path.resolve() == path, "noncanonical provider path")
    # The original build can consume transient system inputs. Each occurrence
    # still needs its captured bytes, including repeated external archives.
    if owned or path.exists() or path.is_symlink():
        pinned(path, original)
    return header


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


def external_archive_members(data):
    """Inventory regular GNU/SysV archive bytes, preserving repeated names and payloads.

    The GNU index refers to header offsets. Report the start of the *data*
    instead, excluding the header and any trailing alignment byte from hashes.
    Membership alone says nothing about which members a linker extracted.
    """
    require(isinstance(data, bytes) and data.startswith(b"!<arch>\n"), "expected a regular external archive")

    def member_name(raw):
        name = raw.decode("ascii")
        require(name == name.strip() and name not in ("", ".", "..", "__.LIBDEP") and not name.startswith("__.SYMDEF")
                and name.isprintable() and "/" not in name and "\\" not in name,
                "unsupported external archive member name")
        return name

    offset, members, headers = 8, [], set()
    names, symbols = {}, None
    while offset < len(data):
        header = data[offset:offset + 60]
        require(len(header) == 60 and header[58:] == b"`\n"
                and all(re.fullmatch(rb"[0-9]* *", part) for part in (header[16:28], header[28:34], header[34:40]))
                and re.fullmatch(rb"[0-7]* *", header[40:48]) and re.fullmatch(rb"[0-9]+ *", header[48:58]),
                "malformed external archive header")
        size, tag = int(header[48:58]), header[:16].rstrip(b" ")
        start = offset + 60
        end = start + size
        require(end <= len(data) and (size % 2 == 0 or data[end:end + 1] == b"\n"),
                "truncated external archive member or invalid padding")
        if tag in (b"/", b"/SYM64/"):
            require(offset == 8, "misplaced external archive symbol index")
            symbols = (start, end, 4 if tag == b"/" else 8)
        elif tag == b"//":
            require(not names and not members and size, "invalid external archive name table")
            cursor = start
            while cursor < end:
                # GNU ar may include one alignment newline in the table size.
                if cursor + 1 == end and size % 2 == 0 and data[cursor] == 10:
                    break
                stop = data.find(b"/\n", cursor, end)
                require(stop > cursor, "malformed external archive name table")
                names[cursor - start] = member_name(data[cursor:stop])
                cursor = stop + 2
        else:
            if tag.startswith(b"/"):
                require(tag[1:].isdigit() and int(tag[1:]) in names, "invalid external archive name offset")
                name = names[int(tag[1:])]
            else:
                require(tag.endswith(b"/"), "missing external archive name terminator")
                name = member_name(tag[:-1])
            headers.add(offset)
            members.append(dict(member=name, member_ordinal=len(members), data_offset=start, bytes=size,
                                sha256=hashlib.sha256(memoryview(data)[start:end]).hexdigest()))
        offset = end + size % 2

    if symbols:
        start, end, width = symbols
        require(start + width <= end, "truncated external archive symbol index")
        count = int.from_bytes(data[start:start + width], "big")
        strings = start + (1 + count) * width
        require(strings <= end, "truncated external archive symbol offsets")
        cursor = strings
        for pos in range(start + width, strings, width):
            require(int.from_bytes(data[pos:pos + width], "big") in headers,
                    "external archive symbol does not point to a member header")
            stop = data.find(b"\0", cursor, end)
            require(stop > cursor, "invalid external archive symbol string")
            cursor = stop + 1
        require(cursor == end or (cursor % 2 and cursor + 1 == end and data[cursor] == 0),
                "unexpected external archive symbol data")
    return members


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


def extraction_trace(event, build: Path, tools: dict) -> tuple[bytes, str]:
    """Bind the worker-added map to a single ELF PIE link, after capture admission.

    The caller checks the parent driver's selected_linker and native_tools
    identity against event.tool, the dependency rule and provider occurrences.
    """
    try:
        invocation, driver, tool = event["id"], event["driver_kind"], event["tool"]
        native, argv = event["native_linkage"], event["argv"]
        require(re.fullmatch("[0-9a-f]{32}", invocation) and event["kind"] == "linker"
                and event["classification"] == "native-tool" and event["cwd"] == str(build)
                and event["state"] == "finished" and exact(event["exit_code"]) == "0"
                and event["capture_errors"] == event["response_files"] == []
                and native["schema"] == "ocore-native-linkage-v1" and native["complete"] is True
                and native["instrumentation"] == "actual-linker-dependency-and-archive-trace"
                and "producer_map" not in native and native["issues"] == native["archive_members"] == [],
                "unsupported original linker action or instrumentation")
        style, version, name, flag = {
            "ld.lld": ("lld", "LLD ", "why-extract.tsv", "--why-extract="),
            "ld": ("gnu", "GNU ld ", "link.map", "-Map="),
        }[driver]
        directory = build.parent / "capture" / "units" / invocation
        path = directory / name
        require(isinstance(argv, list) and all(isinstance(a, str) and a.isprintable() for a in argv)
                and argv == event["expanded_argv"] == native["ordered_argv"] == event["link_inputs"]["expanded_argv"]
                and native["dependency_trace"]["path"] == str(directory / "link.d")
                and event["effective_argv"] == argv + ["--dependency-file=" + str(directory / "link.d"), flag + str(path)],
                "archive trace options differ from original linker invocation")

        # Only the observed Clang ELF PIE forms. In particular no response
        # files, scripts, groups, whole-archive, forced symbols or extra maps.
        product, = event["outputs"]
        output = Path(product["path"])
        machine = {"elf_x86_64": 62, "aarch64linux": 183, "elf64lriscv": 243}
        require(output.parent == build and re.fullmatch(r"[a-zA-Z0-9_][\w.+-]*", output.name)
                and all(argv.count(arg) == 1 for arg in ("-o", "-m", "-dynamic-linker", "-pie"))
                and argv[argv.index("-o") + 1] == output.name
                and [a[2:] for a in argv if a.startswith("-l")] == event["link_inputs"]["libraries"]
                and exact([r for r in event["link_inputs"]["ordered"] if r.get("argv", [])[:1] == ["-o"]])
                == exact([dict(kind="option", index=argv.index("-o"), argv=["-o", output.name])])
                and argv[argv.index("-dynamic-linker") + 1].startswith("/"),
                "unsupported or crossed original executable output")
        positional = []
        i = 0
        while i < len(argv):
            arg = argv[i]
            if arg in ("-o", "-m", "-dynamic-linker") or argv[i:i + 2] == ["-z", "relro"]:
                i += 2
                continue
            require(arg in ("-pie", "-E", "-X", "-EL", "--hash-style=gnu", "--eh-frame-hdr",
                            "--as-needed", "--no-as-needed")
                    or re.fullmatch(r"(?:-L|--sysroot=)/.+|-l[\w+.-]+|(?:/[^\n]+/)?[\w+.][\w+.-]*\.(?:o|a)", arg),
                    "unsupported archive link argument: " + arg)
            if not arg.startswith("-"):
                positional.append((i, arg))
            i += 1
        # The capture worker can also record a locally visible dynamic
        # loader. It is an option operand, never a positional archive.
        loader = argv.index("-dynamic-linker") + 1
        files = [item for item in event["link_inputs"]["ordered"] if item["kind"] == "file"]
        if any(item["index"] == loader for item in files):
            positional.insert(0, (loader, argv[loader]))
            positional.sort()
        require(exact([(item["index"], item["spelling"]) for item in files]) == exact(positional)
                and exact([item["artifact"] for item in files]) == exact(event["link_inputs"]["files"]),
                "archive linker positional inputs differ from the original action")
        for item in files:
            source = (build / item["spelling"]).resolve(strict=True)
            pinned(source, item["artifact"])
        pinned(output, {k: product[k] for k in ("path", "bytes", "sha256")})
        with output.open("rb") as stream:
            header = stream.read(20)
        require(header[:7] == b"\x7fELF\x02\x01\x01" and header[16:18] == b"\x03\x00"
                and int.from_bytes(header[18:20], "little") == machine[argv[argv.index("-m") + 1]],
                "original output differs from linker emulation")
        invoked = Path(tool["invoked_path"])
        pin = {k: tool[k] for k in ("path", "bytes", "sha256")}
        require(invoked.is_absolute() and invoked.name == driver and tool["version"].startswith(version)
                and (style != "lld" or exact(tools["lld"]) == exact(pin))
                and (style != "gnu" or "ld" not in tools or exact(tools["ld"]) == exact(pin)),
                "archive trace linker identity differs")
        pinned(invoked.resolve(strict=True), pin)
        regular(path)
        data = path.read_bytes()
        require(data and exact(native["archive_trace"]) == exact(dict(
            path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())),
            "archive trace identity differs")
        return data, style
    except (AttributeError, IndexError, KeyError, OSError, RuntimeError, TypeError) as error:
        raise ValueError(f"incomplete original archive trace evidence: {error}") from error

def original_symbols(data):
    """Conservative strong-definition subset of llvm-nm --extern-only --format=posix."""
    defined, undefined = set(), set()
    for line in data.decode("ascii").splitlines():
        fields = line.split()
        require(len(fields) == 4 and re.fullmatch(r"[A-Za-z_.$][A-Za-z_.$0-9]*", fields[0])
                and fields[1] in {"T", "D", "B", "R", "U"}
                and all(re.fullmatch("[0-9a-fA-F]+", n) for n in fields[2:]),
                "unsupported original object symbol binding or spelling")
        name, kind = fields[:2]
        require(name not in defined and name not in undefined, "ambiguous original object symbol")
        (undefined if kind == "U" else defined).add(name)
    return defined, undefined


def extraction_rows(data, style):
    """Read only the recognized extraction evidence, never a free-text map search."""
    text = data.decode("utf-8")
    require(text.endswith("\n") and "\r" not in text and "\0" not in text, "invalid archive trace framing")
    rows = []
    if style == "lld":
        lines = text[:-1].split("\n")
        require(lines[0] == "reference\textracted\tsymbol", "unexpected LLD archive trace header")
        for line in lines[1:]:
            fields = line.split("\t")
            require(len(fields) == 3, "invalid LLD archive extraction row")
            rows.append(tuple(fields))
    else:
        header = "Archive member included to satisfy reference by file (symbol)"
        require(style == "gnu" and text.startswith(header + "\n\n") and text.count(header) == 1,
                "unexpected GNU archive trace header")
        body, separator, tail = text[len(header) + 2:].partition("\n\n")
        require(separator, "unterminated GNU archive selection")
        require(not tail.lstrip("\n").startswith((" ", "\t", "/")), "orphan GNU archive continuation")
        lines = iter(body.split("\n"))
        for line in lines:
            # GNU ld puts the reference in column 31. A long absolute
            # archive member occupies its own line, without padding.
            if line.startswith("/") and len(line.split(maxsplit=1)[0]) >= 30:
                path = re.fullmatch(r"(/[\w.+/-]+\.a)\([\w.+-]+\.oS?\)", line, re.ASCII)
                require(path and not line.startswith("//") and ".." not in Path(path[1]).parts
                        and str(Path(path[1])) == path[1], "invalid wrapped GNU archive member")
                continuation = re.fullmatch(r" {30}([\w.+-]+\.o) \(([A-Za-z_.$][A-Za-z_.$0-9]*)\)",
                                            next(lines, ""), re.ASCII)
                require(continuation, "invalid wrapped GNU archive reference")
                extracted = line
                reference, symbol = continuation.groups()
            else:
                match = re.fullmatch(r"(\S+)[ \t]+(\S+)[ \t]+\(([^()\s]+)\)", line)
                require(match, "invalid GNU archive extraction row")
                extracted, reference, symbol = match.groups()
            rows.append((reference, extracted, symbol))
    return rows


def external_selections(data, style, direct, source_rows, archives):
    """Locate external extraction records, preserving map order across archives.

    The source archive rows have already been reconstructed from original
    object references. An extracted helper can itself request another helper
    before its own selection is reported by the linker.
    """
    rows = extraction_rows(data, style)
    require(direct and rows, "missing direct inputs or archive extraction rows")
    source = {r["extracted"] for r in source_rows}
    require(len(source) == len(source_rows), "duplicate original source member")
    matched = []
    result, by_archive = [], {}
    origins, extracted = {}, set()
    for position, (origin, name, symbol) in enumerate(rows):
        require(name not in extracted, "duplicate archive extraction")
        extracted.add(name)
        if name in source:
            matched.append(dict(reference=origin, extracted=name, symbol=symbol))
            continue
        match = re.fullmatch(r"(/[^()\s]+)\(([A-Za-z0-9_.$+-]+)\)", name)
        require(match and re.fullmatch(r"[A-Za-z_.$][A-Za-z0-9_.$]*", symbol),
                "unsupported external archive extraction")
        archive, member = match.groups()
        require(not archive.startswith("//") and ".." not in Path(archive).parts
                and str(Path(archive)) == archive and archive in archives, "missing external archive for " + name)
        candidates = archives[archive]
        indices = candidates["provider_indices"]
        require(len(indices) == 1 and type(indices[0]) is int and indices[0] >= 0,
                "ambiguous external archive occurrence")
        if archive not in by_archive:
            names = {}
            for entry in candidates["members"]:
                names.setdefault(entry["member"], []).append(entry)
            by_archive[archive] = names
        entries = by_archive[archive].get(member, [])
        require(len(entries) == 1, "missing or ambiguous external archive member")
        origins.setdefault(origin, []).append(name)
        result.append(dict(trace_index=position, reference=origin, extracted=name, symbol=symbol,
                           provider_index=indices[0], archive=archive, member=entries[0]))
    require(exact(matched) == exact(source_rows), "original source archive extraction changed")
    pending = list(direct | source)
    while pending:
        pending.extend(origins.pop(pending.pop(), []))
    require(not origins, "unrooted external archive selection")
    return result


def reference_program_role(capture, spec, program, libraries, target, tools, events, traces, members, read_pin):
    """Bind a PIE and its complete ordered partition of original linker inputs."""
    build = Path(capture["build"])
    output = program["output"]
    role = dict(name=spec["name"], kind=spec["kind"], output=output)
    require(spec["kind"] == "program" and "linker" in program and "archive_members" not in program,
            "expected one original executable link")
    trace = link_trace(program, events, traces, members)
    event = events[program["linker"]]
    driver = events[event["parent_invocation_id"]]
    native = event["native_linkage"]
    require(exact(driver["selected_linker"]) == exact(event["tool"])
            == exact(capture["native_tools"][event["driver_kind"]])
            and exact(program["dependency_trace"]) == exact(native["dependency_trace"]),
            "original program driver, selected linker or dependency trace differs")
    pinned(Path(program["dependency_trace"]["path"]), program["dependency_trace"])
    data_map, style = extraction_trace(event, build, tools)
    _, data = read_pin(output)
    elf = reference_pie(data, target, event["argv"])
    edges = list(program["inputs"])
    sources = program.get("source_archives", [])
    observed = [i for i, provider in enumerate(trace["providers"])
                if provider["original"]["path"] in libraries]
    require(exact([source["provider_index"] for source in sources]) == exact(observed),
            "original library occurrences differ from observed source archive links")
    groups = [[edge["provider_index"] for edge in edges],
              [source["provider_index"] for source in sources], program["external_provider_indices"]]
    require(all(type(i) is int for group in groups for i in group)
            and all(group == sorted(group) for group in groups)
            and sorted(i for group in groups for i in group) == list(range(len(trace["providers"]))),
            "invalid or missing original provider positions")
    linked = [edge["unit"] for edge in edges]
    cold = []
    for edge in edges:
        producer = events[edge["producer"]]
        check_action(producer, members, edge["object"])
        precedes(producer, event)
        position = edge["provider_index"]
        provider = trace["providers"][position]
        require(exact(provider["original"]) == exact(edge["object"]), "crossed direct source object")
        check_provider(provider, build.parent, True)
    for source in sources:
        pin = source["archive"]
        record = libraries.get(pin["path"])
        require(record and exact(pin) == exact(record["output"])
                == exact(trace["providers"][source["provider_index"]]["original"])
                and source["style"] == style and exact(source["archive_trace"]) == exact(native["archive_trace"]),
                "source archive differs from original library or link")
        check_provider(trace["providers"][source["provider_index"]], build.parent, True)
        archive = Path(pin["path"]).name
        selected = {row["extracted"] for row in source["reasons"]}
        used, unused = [], []
        for edge in record["members"]:
            spelling = archive + "(" + edge["archive_member"]["member"] + ")"
            (used if spelling in selected else unused).append(edge["unit"])
        require(len(used) == len(selected) == len(source["reasons"])
                and used == source["selected_units"] and unused == source["unselected_units"],
                "selected and unselected archive members disagree with extraction evidence")
        edges.extend(record["members"])
        linked.extend(used)
        cold.extend(unused)
    role.update(format="elf_pie", linker=event["id"], archive_trace=native["archive_trace"],
                linked_units=linked, unselected_units=cold, **elf)
    return role, edges, trace, data_map, style


def observed_external_archives(capture, program, trace, read_pin, observed):
    """Reconstruct every external member occurrence for this admitted link."""
    archives, spellings, raw = {}, {}, {}
    providers = trace["providers"]
    generated = Path(capture["build"]).parent
    indices = program["external_provider_indices"]
    for i in indices:
        provider = providers[i]
        header = check_provider(provider, generated, False)
        require(not header.startswith(b"!<thin>"), "thin external archive unsupported")
        if not header.startswith(b"!<arch>\n"):
            continue
        name = provider["spelling"]
        original = provider["original"]
        require(Path(name).is_absolute() and str(Path(name).resolve()) == original["path"],
                "crossed external archive spelling")
        identity = exact(original)
        if identity not in archives:
            _, data = read_pin(provider["snapshot"])
            members = external_archive_members(data)
            archives[identity] = dict(original=original, snapshot=provider["snapshot"], members=members,
                                      provider_indices=[])
            raw[identity] = data
        # A map uses the linker's spelling. Resolve aliases together so a
        # repeated original cannot be mistaken for two unique selections.
        entry = spellings.setdefault(name, archives[identity])
        require(entry is archives[identity], "external archive identity changed")
        entry["provider_indices"].append(i)
        observed.setdefault(identity, []).extend(
            dict(member=m["member"], index=m["member_ordinal"], bytes=m["bytes"], sha256=m["sha256"])
            for m in entry["members"])
    return archives.values(), spellings, raw


def check_external_membership(capture, observed):
    # Membership lacks an invocation key. Count all occurrences across
    # programs, including repetitions of the same original under aliases.
    inventory = {}
    for record in capture["native_linkage"]["archive_member_ownership"]:
        identity = exact(record["archive"])
        if identity in observed:
            inventory.setdefault(identity, []).append(record["archive_member"])
    for name, members in observed.items():
        require(exact(members) == exact(inventory.get(name, [])),
                "missing or crossed external archive membership")


def reference_archive_inputs(capture, target, links, roles, tools, *, read_pin, inspect):
    """Check the original linker's stated reasons for extracting external objects.

    This stage follows the admitted link and output roles. It uses llvm-nm only
    on the original objects, never on reconstructed compiler output. There is
    no provider admission or assertion that the map covers all required code.
    """
    build = Path(capture["build"])
    events = index(capture["invocations"], "id")
    members = set(capture["runtime_output_membership"]["contributing_invocation_ids"])
    traces = index((t for t in capture["native_linkage"]["actual_tool_traces"] if t["kind"] == "linker"),
                   "invocation_id")
    outputs = index(links["programs"], "name")
    specs = index(target["programs"], "name")
    libraries = {p["output"]["path"]: dict(output=p["output"], members=p["archive_members"])
                 for p in outputs.values() if specs[p["name"]]["kind"] == "library"}
    observed = {}
    programs = []
    for role in roles["programs"]:
        name = role["name"]
        spec = specs.pop(name)
        link = outputs.pop(name)
        require(spec["kind"] == role["kind"] and exact(role["output"]) == exact(link["output"])
                and role["output"]["path"] == str(build / spec["reference_output"]),
                "crossed original archive program")
        if role["kind"] == "library":
            pin = link["output"]
            edges = link["archive_members"]
            require(role["format"] == "static_archive" and "linker" not in link
                    and role["member_units"] == [edge["unit"] for edge in edges]
                    and exact(archive_members(Path(pin["path"]), pin)) == exact([e["archive_member"] for e in edges]),
                    "unsupported or changed source library")
            continue
        original, _, trace, data, style = reference_program_role(
            capture, spec, link, libraries, target, tools, events, traces, members, read_pin)
        require(exact(original) == exact(role), "crossed original archive program role or map")
        if style == "gnu":
            require(re.findall(rb"^OUTPUT\(([^ )]+) [^)\n]+\)$", data, re.MULTILINE)
                    == [Path(role["output"]["path"]).name.encode()], "wrong GNU output identity")
        archives, spellings, raw = observed_external_archives(capture, link, trace, read_pin, observed)
        direct = {Path(x["object"]["path"]).name: x["object"] for x in link["inputs"]}
        require(len(direct) == len(link["inputs"]) and all(pin["path"] == str(build / label)
                for label, pin in direct.items()), "ambiguous direct reference object")
        source = [row for a in link.get("source_archives", []) for row in a["reasons"]]
        rows = external_selections(data, style, set(direct), source, spellings)
        inputs = {}
        for row in rows:
            item = row["member"]
            start = item["data_offset"]
            identity = exact(spellings[row["archive"]]["original"])
            payload = raw[identity][start:start + item["bytes"]]
            require(hashlib.sha256(payload).hexdigest() == item["sha256"], "wrong external member payload")
            inputs[row["extracted"]] = payload
        if inputs:
            # Mixed source and external extraction needs its own unified
            # selection proof before source-member references can be used.
            require(not source, "mixed source and external reasons are not independently reconstructed")
            for label, pin in direct.items():
                inputs[label] = read_pin(pin)[1]
        symbols = {}
        for label, payload in inputs.items():
            evidence = inspect(role["linker"], label, payload)
            require(evidence["object"]["sha256"] == hashlib.sha256(payload).hexdigest()
                    and evidence["object"]["bytes"] == len(payload), "wrong inspected archive input")
            symbols[label] = evidence
        for row in rows:
            symbol = row["symbol"]
            require(symbol in symbols[row["reference"]]["undefined"]
                    and [s for s, facts in symbols.items() if symbol in facts["defined"]] == [row["extracted"]],
                    "external archive trigger differs from the original symbol tables")
        programs.append(dict(name=name, linker=role["linker"], output=role["output"],
                             archive_trace=role["archive_trace"], style=style, verified_source_rows=len(source),
                             archives=[dict(original=a["original"], snapshot=a["snapshot"],
                                            provider_indices=a["provider_indices"], member_count=len(a["members"]))
                                       for a in archives],
                             selections=rows, inspected=symbols))
    require(programs and not traces and not specs and not outputs, "missing or extra original archive program")
    check_external_membership(capture, observed)
    return dict(programs=programs, source_provider_ownership_complete=False, dependency_closure_complete=False,
                native_execution_qualified=False,
                scope="Original recorded extraction reasons only. Static membership and symbol names do not "
                      "establish complete provider selection, ABI compatibility or O-core source ownership.")


def archive_selection(data, style, archive, direct, symbols):
    """Cross-check reasons and the complete reachable set independently.

    Only one ordinary source archive following direct objects, with unique
    strong definitions. This is neither provider resolution nor a link order.
    """
    require(direct and len(set(direct)) == len(direct) and set(direct) <= symbols.keys()
            and all(re.fullmatch(r"[\w.+-]+", name, re.ASCII) for name in [archive, *direct]),
            "unsupported or repeated archive or direct input")
    members, owners = {}, {}
    for name, (defined, undefined) in symbols.items():
        require(not (defined & undefined), "ambiguous original definition and use")
        if name not in direct:
            match = re.fullmatch(re.escape(archive) + r"\(([\w.+-]+)\)", name, re.ASCII)
            require(match, "unrecognized source archive member")
            members[name] = match[1]
        for symbol in defined:
            require(symbol not in owners, "ambiguous original definition of " + symbol)
            owners[symbol] = name
    require(members, "missing source archive candidates")

    # Traverse all undefined-to-definition edges without consulting the map.
    # This detects a dropped leaf even when every remaining row is authentic.
    reachable = set(direct)
    pending = list(direct)
    while pending:
        for symbol in symbols[pending.pop()][1]:
            provider = owners.get(symbol)
            if provider is not None and provider not in reachable:
                reachable.add(provider)
                pending.append(provider)

    rows, reasons, seen = [], {}, set()
    for origin, member, symbol in extraction_rows(data, style):
        require(member in members and member not in seen and origin in symbols
                and symbol in symbols[origin][1] and owners.get(symbol) == member,
                "unknown, duplicate or inconsistent archive extraction reason")
        seen.add(member)
        reasons.setdefault(origin, []).append(member)
        rows.append(dict(reference=origin, extracted=member, symbol=symbol))
    require(seen == reachable - set(direct), "archive extraction differs from original object references")
    # LLD can report a nested selection before its parent. Check the actual
    # witness graph for disconnected cycles without reordering the evidence.
    pending = list(direct)
    while pending:
        origin = pending.pop()
        pending.extend(reasons.pop(origin, []))
    require(not reasons, "unrooted archive extraction reasons")
    return dict(rows=rows, selected=[m for key, m in members.items() if key in seen],
                unselected=[m for key, m in members.items() if key not in seen])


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


def reference_pie(data, target, argv):
    """Recognize the observed ELF64 Linux PIE roles, without running the program or loader."""
    require(isinstance(argv, list), "missing original link command")
    return reference_dynamic_elf(data, target, argv)


def reference_dso(data, target):
    """Read a captured shared object's own SONAME and ordered dependencies."""
    return reference_dynamic_elf(data, target, None)


def reference_dynamic_elf(data, target, argv):
    program = argv is not None
    profiles = {
        "x86_64": (62, "elf_x86_64", "/lib64/ld-linux-x86-64.so.2", None),
        "aarch64": (183, "aarch64linux", "/lib/ld-linux-aarch64.so.1", None),
        "riscv64": (243, "elf64lriscv", "/lib/ld-linux-riscv64-lp64d.so.1", "lp64d"),
    }
    architecture = target["target"].split("-", 1)[0]
    require(architecture in profiles, "unsupported original executable architecture")
    machine, emulation, interpreter, abi = profiles[architecture]
    native = target["native_target"]
    require(target["target"] == architecture + "-unknown-none"
            and native["triple"] == architecture + "-unknown-linux-gnu" and native["abi"] == abi
            and native["pointer_bits"] == 64 and native["little_endian"] is True,
            "original ELF target or ABI differs")
    if program:
        for flag, expected in (("-m", emulation), ("-dynamic-linker", interpreter)):
            require(argv.count(flag) == 1 and argv[argv.index(flag) + 1:argv.index(flag) + 2] == [expected],
                    "original linker emulation or interpreter differs from the target")

    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
            and data[7] in (0, 3) and data[8] == 0, "expected original ELF64 LE program for Linux")
    kind, arch, version, entry, phoff, _, flags, ehsize, phsize, count = struct.unpack_from("<HHIQQQIHHH", data, 16)
    require(kind == 3 and arch == machine and version == 1 and ehsize == 64
            and (flags & ~1 == 4 if abi == "lp64d" else flags == 0)
            and 0 < count < 0xffff and phoff >= ehsize and phsize == 56 and phoff + phsize * count <= len(data),
            "original ELF type, machine, ABI or program header table differs")

    loads, special = [], {}
    for i in range(count):
        tag, access, offset, address, _, size, memory, align = struct.unpack_from("<II6Q", data, phoff + i * phsize)
        require(offset + size <= len(data) and address + memory <= 1 << 64,
                "ELF segment outside file or address space")
        if tag == 1:  # PT_LOAD
            # Even p_align=1 cannot map unlike offsets within a Linux page.
            require(size <= memory and address % 4096 == offset % 4096
                    and (align <= 1 or align & (align - 1) == 0 and address % align == offset % align)
                    and (not loads or loads[-1][1] <= address), "invalid or overlapping ELF load segments")
            loads.append((address, address + memory, offset, size, access))
        elif tag in (2, 3):  # PT_DYNAMIC, PT_INTERP
            require(tag not in special and 0 < size <= memory, "duplicated or empty ELF role segment")
            special[tag] = (address, size, offset)

    def mapped(address, size, access):
        offsets = [offset + address - start for start, _, offset, length, mode in loads
                   if start <= address and address + size <= start + length and mode & access == access]
        require(len(offsets) == 1, "ELF address lacks a unique file-backed load with required permissions")
        return offsets[0]

    require(2 in special and (not program or (entry and 3 in special)),
            "dynamic ELF needs PT_DYNAMIC and a PIE needs an entry point and PT_INTERP")
    instruction_alignment = {"x86_64": 1, "aarch64": 4, "riscv64": 2}[architecture]
    require(entry % instruction_alignment == 0, "unaligned program entry")
    if entry:
        mapped(entry, instruction_alignment, 1)  # PF_X
    for address, size, offset in special.values():
        require(mapped(address, size, 4) == offset, "ELF role segment differs from its file mapping")
    # libc itself can name an interpreter even when loaded as a dependency.
    if 3 in special:
        _, size, offset = special[3]
        require(data[offset:offset + size] == interpreter.encode() + b"\0", "crossed ELF interpreter")
    else:
        interpreter = None

    _, size, offset = special[2]
    require(size % 16 == 0, "partial ELF dynamic table entry")
    tags, names, terminated = {}, [], False
    for tag, value in struct.iter_unpack("<qQ", memoryview(data)[offset:offset + size]):
        if tag == 0:  # DT_NULL and padding
            terminated = True
            continue
        require(not terminated, "unexpected tag after DT_NULL")
        if tag == 1:
            names.append(value)
        elif tag in (5, 10, 14, 0x6ffffffb):  # DT_STRTAB, DT_STRSZ, DT_SONAME, DT_FLAGS_1
            require(tag not in tags, "duplicate dynamic string table, SONAME or flags")
            tags[tag] = value
    require(terminated and 5 in tags and tags.get(10), "missing DT_NULL or dynamic string table")
    pie = bool(tags.get(0x6ffffffb, 0) & 0x08000000)
    require((pie and names and 14 not in tags) if program else (not pie and 14 in tags),
            "unexpected DF_1_PIE, DT_SONAME or dynamic dependencies")
    start = mapped(tags[5], tags[10], 4)
    strings = data[start:start + tags[10]]
    require(strings[0] == strings[-1] == 0, "unterminated dynamic string table")

    def link_name(position):
        end = strings.find(b"\0", position)
        require(end > position, "invalid dynamic library string")
        name = strings[position:end].decode("ascii")
        require(name not in (".", "..") and re.fullmatch(r"[A-Za-z0-9_.+-]+", name),
                "unsupported dynamic library name")
        return name

    result = dict(elf_machine=arch, elf_flags=flags, interpreter=interpreter,
                  needed=[link_name(position) for position in names])
    if program:
        return dict(result, entry=entry)
    return dict(result, soname=link_name(tags[14]))


def reference_dynamic_inputs(capture, target, roles, *, read_pin):
    """Walk recorded ELF names after checking reference links and output roles.

    The capture proves which files the linker saw. The runtime loader can
    select different files, even for the same names.
    """
    build = Path(capture["build"])
    specs = index(target["programs"], "name")
    members = set(capture["runtime_output_membership"]["contributing_invocation_ids"])
    events = index(capture["invocations"], "id")
    traces = index((t for t in capture["native_linkage"]["actual_tool_traces"] if t["kind"] == "linker"),
                   "invocation_id")
    programs = []
    for role in roles["programs"]:
        spec = specs.pop(role["name"], None)
        require(spec and spec["kind"] == role["kind"]
                and str(build / spec["reference_output"]) == role["output"]["path"],
                "crossed original program role")
        if role["kind"] == "library":
            require(role["format"] == "static_archive", "unexpected original library role")
            continue
        require(role["kind"] == "program" and role["format"] == "elf_pie",
                "expected an observed original program")
        require(role.get("linker") in traces, "missing original linker trace")
        trace = traces.pop(role["linker"])
        require(trace["complete"] is True, "incomplete original linker trace")
        event = events.get(role["linker"])
        require(event and event["kind"] == "linker"
                and len(event["outputs"]) == 1 and event["native_linkage"]["complete"] is True
                and exact(trace["providers"]) == exact(event["native_linkage"]["providers"]),
                "linker provider occurrences differ")
        check_action(event, members, role["output"])
        _, data = read_pin(role["output"])
        elf = reference_pie(data, target, trace["ordered_argv"])
        require(trace["ordered_argv"] == event["expanded_argv"], "crossed linker arguments")
        require(exact(elf) == exact({k: role[k] for k in elf}), "original program metadata changed")
        candidates = {}
        for i, provider in enumerate(trace["providers"]):
            header = check_provider(provider, build.parent, False)
            # Stream the pin check for archives and objects. Only dynamic
            # files need a full independent parse of the very bytes checked.
            snapshot = provider["snapshot"]
            if header[:4] != b"\x7fELF":
                continue
            require(len(header) == 18 and header[4:6] == b"\x02\x01"
                    and header[16:] in (b"\x01\0", b"\x03\0"), "unrecognized ELF input type")
            if header[16] == 1:  # ET_REL
                continue
            _, raw = read_pin(snapshot)
            shared = reference_dso(raw, target)
            name = shared["soname"]
            item = dict(**shared, original=provider["original"], snapshot=snapshot)
            if name in candidates:
                previous = candidates[name]
                require(exact(item) == exact({k: previous[k] for k in item}),
                        "ambiguous captured SONAME " + name)
                previous["provider_indices"].append(i)
            else:
                candidates[name] = dict(item, provider_indices=[i])

        # Keep order and multiplicity in the roots and per-object edges.
        # Expand each matched name once, even in dependency cycles.
        loader = Path(elf["interpreter"]).name
        pending = [loader, *elf["needed"]]
        reached = {}
        for name in pending:
            if name in reached:
                continue
            require(name in candidates, "missing captured SONAME " + name)
            item = candidates[name]
            reached[name] = item
            pending.extend(item["needed"])
        programs.append(dict(name=role["name"], linker=role["linker"], output=role["output"],
                             interpreter=elf["interpreter"], needed=elf["needed"],
                             reached=list(reached.values()),
                             other_shared_inputs=[s for k, s in candidates.items() if k not in reached]))
    require(not traces, "unmatched original linker trace")
    require(programs and not specs, "missing declared reference program roles")
    return dict(programs=programs, dependency_closure_complete=False, native_execution_qualified=False,
                scope="Matches the original program interpreter and ordered DT_NEEDED edges to captured "
                      "SONAMEs only. Loader selection, symbols, provider ownership and execution remain open.")


def reference_output_roles(capture, target, outputs, links, archives, tools, declared, *, read_pin, check_object):
    """Join fresh original-build and per-link evidence. External closure remains a separate gate."""
    build = Path(capture["build"])
    roots = index(outputs, "path")
    programs = index(links["programs"], "name")
    specs = index(target["programs"], "name")
    libraries = {row["output"]["path"]: row for row in archives}
    require(programs and programs.keys() == specs.keys() == declared.keys() and len(roots) == len(specs)
            and len(libraries) == len(archives)
            and set(libraries) == {str(build / p["reference_output"]) for p in specs.values() if p["kind"] == "library"},
            "declared library or program outputs differ from admitted roots")
    events = index(capture["invocations"], "id")
    members = set(capture["runtime_output_membership"]["contributing_invocation_ids"])
    traces = index((t for t in capture["native_linkage"]["actual_tool_traces"] if t["kind"] == "linker"),
                   "invocation_id")
    roles = []
    for name, spec in specs.items():
        path = build / spec["reference_output"]
        program = programs[name]
        output = roots.pop(str(path), None)
        require(output and build in path.parents and exact(output) == exact(program["output"]),
                "missing or crossed original output role for " + name)
        role = dict(name=name, kind=spec["kind"], output=output)
        if spec["kind"] == "library":
            record = libraries[str(path)]
            edges = record["members"]
            require("linker" not in program and exact(record["output"]) == exact(output)
                    and exact(program["archive_members"]) == exact(edges)
                    and all(program[k] == record[k] for k in ("archiver", "indexer"))
                    and exact(archive_members(path, output)) == exact([edge["archive_member"] for edge in edges]),
                    "library differs from the complete original archive")
            role.update(format="static_archive", archiver=record["archiver"], indexer=record["indexer"],
                        member_units=[edge["unit"] for edge in edges])
        else:
            role, edges, _, _, _ = reference_program_role(
                capture, spec, program, libraries, target, tools, events, traces, members, read_pin)
        require(len(edges) == len(declared[name]) and {edge["unit"] for edge in edges} == declared[name],
                "missing, duplicate or crossed required source unit for " + name)
        for edge in edges:
            pin = edge["object"]
            header = check_object(pin["path"], target)
            require(exact({k: header[k] for k in ("path", "bytes", "sha256")}) == exact(pin),
                    "original object changed during role verification")
        roles.append(role)
    return dict(programs=roles, dependency_closure_complete=False, complete_olangc_artifact=False,
                native_execution_qualified=False,
                scope="Original static archives and dynamic ELF PIEs. Linked units list direct inputs then "
                      "extracted units in archive order. DT_NEEDED names do not establish provider resolution.")


def reconstruct(generated, target, result, links, tools, commands, *, check_object, import_snapshot):
    """Return independently reconstructed program inputs in finalized build order."""
    try:
        return _reconstruct(generated, target, result, links, tools, commands, check_object, import_snapshot)
    except (KeyError, TypeError, IndexError, OSError) as error:
        raise ValueError(f"incomplete object routing evidence: {error}") from error


def _reconstruct(generated, target, result, links, tools, commands, check_object, import_snapshot):
    require(not any(p.get("source_archives") or "archive_members" in p for p in links["programs"]),
            "source archive extraction does not establish owned object routing")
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
