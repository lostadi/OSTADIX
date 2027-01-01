"""Offline controls for jump_edges.py. No installed glibc debug files required."""
import copy
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("jump_edges", Path(__file__).with_name("jump_edges.py"))
edge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(edge)


class StaticEdges(unittest.TestCase):
    def test_backend_and_lane_membership(self):
        ids = ["x86_64", "aarch64", "rv64gc"]
        catalog = dict(schema="ocore-target-catalog-v1", targets=[dict(id=i, target=i) for i in ids])
        coverage = dict(implemented_isa_ids=ids, source_isa_ids=ids, catalogs_match=True)
        lanes = [dict(id=k, requested_target=v[0]) for k, v in edge.ISA.items()]
        edge.check_catalog(catalog, coverage, lanes)
        with self.assertRaises(ValueError):
            edge.check_catalog(catalog, coverage, lanes[1:])
        with self.assertRaises(ValueError):
            edge.check_catalog(catalog, dict(coverage, source_isa_ids=ids + ["new"]), lanes)
        with self.assertRaises(ValueError):
            edge.check_catalog(dict(catalog, targets=catalog["targets"] + [dict(id="new")]), coverage, lanes)
        with self.assertRaises(ValueError):
            edge.check_catalog(catalog, coverage, [dict(lanes[0], requested_target="wrong"), *lanes[1:]])

        v1, v2 = edge.replay.EVIDENCE_V1, edge.replay.EVIDENCE_V2
        def receipts(*versions):
            return {k: dict(frame_evidence=dict(schema=v)) for k, v in zip(edge.ISA, versions)}

        historical = receipts(v1, v1, v1)
        current = receipts(v2, v2, v2)
        edge.check_frame_versions(dict(lanes=historical))
        edge.check_frame_versions(dict(lanes=current, require_frame_origins=True))
        for versions, strict in ((historical, True), (current, 1), (current, None),
                                 (receipts(v2, v1, v2), False), (receipts(v1, v1, v2), True),
                                 (receipts("unknown", "unknown", "unknown"), False), ({}, False)):
            with self.subTest(versions=versions, strict=strict), self.assertRaises(ValueError):
                edge.check_frame_versions(dict(lanes=versions, require_frame_origins=strict))

        def with_candidates(lanes):
            return {k: dict(frame_evidence=dict(v["frame_evidence"], buffer_candidate_sha256="0" * 64))
                    for k, v in lanes.items()}

        all_three = with_candidates(current)
        edge.check_frame_versions(dict(lanes=all_three))
        edge.check_frame_versions(dict(lanes=all_three, require_frame_origins=True, require_buffer_candidates=True))
        first = next(iter(current))
        mixed = {**all_three, first: current[first]}
        for lanes, origins, required in ((current, True, True), (all_three, False, True),
                                         (all_three, True, 1), (current, True, None),
                                         (mixed, True, False), (mixed, True, True),
                                         (with_candidates(historical), False, False)):
            with self.subTest(lanes=lanes, origins=origins, required=required), self.assertRaises(ValueError):
                edge.check_frame_versions(dict(lanes=lanes, require_frame_origins=origins,
                                               require_buffer_candidates=required))

    def test_source_buffer_is_bound_to_the_original_provider_probe(self):
        for machine, size in ((62, 64), (183, 176), (243, 208)):
            probe = edge.jump.layout(f"{size + 136} 8 {size} {size} {size + 8} 128\n", size)
            self.assertIsNone(edge.buffer_layout(machine, probe, {}))
            self.assertEqual(edge.buffer_layout(machine, probe, dict(buffer_layout=probe)), probe)
            for key in probe:
                for bad in (None, False, float(probe[key]), probe[key] + 1):
                    wrong = dict(probe, **{key: bad})
                    with self.subTest(machine=machine, key=key, value=bad):
                        with self.assertRaises(ValueError):
                            edge.buffer_layout(machine, probe, dict(buffer_layout=wrong))
                        with self.assertRaises(ValueError):
                            edge.buffer_layout(machine, wrong, dict(buffer_layout=wrong))
            for bad in (None, {}, dict(probe, unknown=1)):
                with self.assertRaises(ValueError):
                    edge.buffer_layout(machine, probe, dict(buffer_layout=bad))

    def test_source_layout_requires_uniform_origin_and_candidate_evidence(self):
        sample = dict(schema=edge.replay.EVIDENCE_V2, buffer_candidate_sha256="0"*64,
                      buffer_layout=dict(bytes=200))
        frames = dict(require_frame_origins=True, require_buffer_candidates=True, require_buffer_layout=True,
                      lanes={k: dict(frame_evidence=sample.copy()) for k in edge.ISA})
        edge.check_frame_versions(frames)
        for key in ("require_frame_origins", "require_buffer_candidates", "require_buffer_layout", "require_resume_flow"):
            for bad in (1, None):
                with self.assertRaises(ValueError):
                    edge.check_frame_versions(dict(frames, **{key: bad}))
        with self.assertRaises(ValueError):
            edge.check_frame_versions(dict(frames, require_buffer_candidates=False))
        with self.assertRaises(ValueError):
            edge.check_frame_versions(dict(frames, require_resume_flow=True))
        for lane in frames["lanes"].values():
            lane["frame_evidence"]["resume_flow_sha256"] = "1" * 64
        edge.check_frame_versions(dict(frames, require_resume_flow=True))
        with self.assertRaises(ValueError):
            edge.check_frame_versions(dict(frames, require_resume_flow=True, require_buffer_layout=False))
        first, *others = frames["lanes"].values()
        del first["frame_evidence"]["resume_flow_sha256"]
        with self.assertRaises(ValueError):
            edge.check_frame_versions(frames)
        for lane in others:
            del lane["frame_evidence"]["resume_flow_sha256"]
        for key in edge.ISA:
            del frames["lanes"][key]["frame_evidence"]["buffer_layout"]
            with self.assertRaises(ValueError):
                edge.check_frame_versions(frames)
        edge.check_frame_versions(dict(frames, require_buffer_layout=False))

    def test_handler_rewind_needs_uniform_resume_and_strict_predecessors(self):
        sample = dict(schema=edge.replay.EVIDENCE_V2, buffer_candidate_sha256="0"*64,
                      buffer_layout=dict(bytes=200), resume_flow_sha256="1"*64)
        frames = dict(require_frame_origins=True, require_buffer_candidates=True, require_buffer_layout=True,
                      require_resume_flow=True, lanes={k: dict(frame_evidence=sample.copy()) for k in edge.ISA})
        edge.check_frame_versions(frames)  # Captured before rewind records.
        with self.assertRaisesRegex(ValueError, "missing required handler rewind"):
            edge.check_frame_versions(dict(frames, require_rewind=True))
        for lane in frames["lanes"].values():
            lane["frame_evidence"]["rewind_sha256"] = "2"*64
        edge.check_frame_versions(frames)
        edge.check_frame_versions(dict(frames, require_rewind=True))
        for value in (None, 1, "true"):
            with self.assertRaises(ValueError):
                edge.check_frame_versions(dict(frames, require_rewind=value))
        for key in ("require_resume_flow", "require_buffer_layout", "require_buffer_candidates", "require_frame_origins"):
            with self.assertRaises(ValueError):
                edge.check_frame_versions(dict(frames, require_rewind=True, **{key: False}))
        first = next(iter(frames["lanes"].values()))["frame_evidence"]
        for key in ("rewind_sha256", "resume_flow_sha256"):
            previous = first[key]
            for bad in ("", "x"*64, 1, None):
                first[key] = bad
                with self.assertRaises(ValueError):
                    edge.check_frame_versions(frames)
            del first[key]
            with self.assertRaises(ValueError):
                edge.check_frame_versions(frames)
            first[key] = previous
        for lane in frames["lanes"].values():
            del lane["frame_evidence"]["resume_flow_sha256"]
        with self.assertRaisesRegex(ValueError, "requires rewind and resume flow"):
            edge.check_frame_versions(dict(frames, require_resume_flow=False))

    def test_file_backed_executable_range(self):
        image = bytearray(256)
        image[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", image, 16, 3, 62)
        struct.pack_into("<Q", image, 32, 64)
        struct.pack_into("<HH", image, 54, 56, 1)
        struct.pack_into("<II6Q", image, 64, 1, 5, 192, 4096, 4096, 8, 32, 8)
        image[192:200] = b"abcdefgh"
        self.assertEqual(edge.file_bytes(image, 62, 4098, 6), b"cdefgh")
        for machine, pc, size in [(183, 4096, 4), (62, 4096, 0), (62, 4100, 5), (62, 4095, 1)]:
            with self.assertRaises(ValueError):
                edge.file_bytes(image, machine, pc, size)
        image[68] = 4
        with self.assertRaises(ValueError):
            edge.file_bytes(image, 62, 4096, 4)
        image[68] = 5
        image[120:176] = image[64:120]
        image[56] = 2
        with self.assertRaises(ValueError):
            edge.file_bytes(image, 62, 4096, 4)

    def test_reader_byte_order_and_gaps(self):
        rows = " 1000: 4581   \tli\ta1, 0x0\n 1002: a019   \tj\t0x1008 <untrusted>"
        raw = bytes.fromhex("814519a0")
        self.assertEqual(edge.instructions(rows, 4096, raw, 243)[-1], (4098, "j 0x1008"))
        for changed in [rows.replace("4581", "8145"), rows.replace("1002", "1004"),
                        rows.replace("li", "<unknown>"), rows.splitlines()[0], rows + "\n" + rows]:
            with self.assertRaises(ValueError):
                edge.instructions(changed, 4096, raw, 243)
        self.assertEqual(edge.instructions(" 1000: ff e2  \tjmpq\t*%rdx", 4096, b"\xff\xe2", 62),
                         [(4096, "jmpq *%rdx")])

    def test_direct_and_indirect_frontier(self):
        code = {
            "_setjmp": ["b 0x204"], "__sigsetjmp": ["nop", "b 0x300"],
            "__sigjmp_save": ["bl 0x600"], "_longjmp": ["bl 0x500", "bl 0x700", "bl 0x600"],
            "_longjmp_unwind": ["b 0x800"], "__sigprocmask": ["bl 0x900"],
            "__longjmp": ["bl 0xa00", "br x30"], "__pthread_cleanup_upto": ["blr x2"],
            "__pthread_sigmask": ["svc #0", "bl 0xb00"], "__libc_arm_za_disable": ["bl 0xc00"],
            "__stack_chk_fail": ["bl 0xd00"], "__libc_fatal": ["bl 0xd00"],
        }
        sites = {name: dict(address=256*i, size=len(ops)*4) for i, (name, ops) in enumerate(code.items(), 1)}
        rows = {name: [(sites[name]["address"] + 4*i, op) for i, op in enumerate(ops)]
                for name, ops in code.items()}
        table = "1: 0000000d00 4 FUNC LOCAL DEFAULT 1 unbound"
        direct, unresolved = edge.transfers(183, sites, rows, table)
        self.assertEqual(len(direct), 11)
        self.assertEqual(direct[0]["offset"], 4)
        self.assertEqual(unresolved[-1]["debug_candidates"], ["unbound"])
        for name, dest in [("_setjmp", "b 0x200"), ("_setjmp", "b 0x202"), ("_setjmp", "bl 0x204"),
                           ("_longjmp", "bl 0x700"), ("__longjmp", "br x29"),
                           ("__pthread_cleanup_upto", "ret"), ("__pthread_sigmask", "ret")]:
            changed = rows[name][:-1] + [(rows[name][-1][0], dest)]
            with self.subTest(name=name, dest=dest), self.assertRaises(ValueError):
                edge.transfers(183, sites, dict(rows, **{name: changed}), table)
        with self.assertRaises(ValueError):
            edge.transfers(183, sites, {k: v for k, v in rows.items() if k != "_longjmp"}, table)

    def test_retained_cross_symbolization(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            logs = root / "logs"
            logs.mkdir()
            debug, nm, tool = [root / f for f in ("debug", "llvm-nm", "llvm-symbolizer")]
            for path in (debug, nm, tool):
                path.touch()
            for tree in ("glibc", "glibc-2.39"):
                target = root / "trees" / tree / "setjmp.S"
                target.parent.mkdir(parents=True)
                target.write_text("nop\nret\n")
            text = "_setjmp T 100 4\n"
            lines = json.dumps([dict(Address="0x100", Symbol=[dict(FileName="./setjmp.S",
                                                                  StartAddress="0x100", Line=1)])])
            commands = []
            for argv, data in [([nm, "--format=posix", "--defined-only", debug], text),
                               ([tool, "--output-style=JSON", "--no-inlines", "-e", debug, "0x100"], lines)]:
                log = logs / argv[0].name
                log.write_text(data)
                commands.append(dict(exit_code=0, tool=edge.pin(argv[0]), argv=list(map(str, argv)),
                                     stdout=edge.pin(log)))
            names = {"_setjmp": "setjmp.S"}
            sites = edge.src.debug_map(names, text, lines, root / "trees/glibc", root / "trees/glibc-2.39")

            def check(rows):
                with patch.object(edge.src, "expected_sources", return_value=names):
                    return edge.mapped_symbols("aarch64-aapcs64", dict(debug=edge.pin(debug), sites=rows),
                                               "1: 100 4 FUNC GLOBAL DEFAULT 1 _setjmp",
                                               {"_setjmp": "1: 100 4"}, dict(commands=commands),
                                               dict(tools=dict(nm=edge.pin(nm))))

            self.assertEqual(check(sites), sites)
            for altered in (dict(package_source=sites["_setjmp"]["stage2_source"]),
                            dict(dwarf=dict(sites["_setjmp"]["dwarf"], Line=2))):
                changed = copy.deepcopy(sites)
                changed["_setjmp"].update(altered)
                with self.assertRaisesRegex(ValueError, "changed source map"):
                    check(changed)
            commands[1]["exit_code"] = False
            with self.assertRaisesRegex(ValueError, "unsuccessful symbolization"):
                check(sites)

    def test_lp64d_floating_slots_and_mask(self):
        layout = edge.jump.layout("344 8 208 208 216 128\n", 208)
        code = {"_setjmp": [(0, "li a1, 0x0"), (2, "j 0x100")], "__sigsetjmp": [], "__longjmp": []}
        for i in range(26):
            register = {0: "ra", 13: "sp"}.get(i, f"s{i-1}" if i < 14 else f"fs{i-14}")
            for body, op in [("__sigsetjmp", "sd"), ("__longjmp", "ld")]:
                code[body].append((4*i, f"{'f' if i >= 14 else ''}{op} {register}, {8*i:#x}(a0)"))
        self.assertEqual(len(edge.paired_slots(243, code, layout)), 26)
        for op in ["fld fs10, 0xc8(a0)", "fld fs11, 0xc0(a0)", "ld s11, 0xc8(a0)"]:
            bad = dict(code, __longjmp=code["__longjmp"][:-1] + [(100, op)])
            with self.assertRaises(ValueError):
                edge.paired_slots(243, bad, layout)
        with self.assertRaises(ValueError):
            edge.paired_slots(243, code, dict(layout, mask_flag_offset=216))
        with self.assertRaises(ValueError):
            edge.paired_slots(243, dict(code, _setjmp=[(0, "li a1, 0x1"), (2, "j 0x100")]), layout)


if __name__ == "__main__":
    unittest.main()
