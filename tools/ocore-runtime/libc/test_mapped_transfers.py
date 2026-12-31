#!/usr/bin/env python3
"""Exercise --with-origins against rebased and altered trusted local reports."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

SPEC = importlib.util.spec_from_file_location("controls", Path(__file__).resolve().with_name("test_jump_transfers.py"))
controls = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(controls)
require, read, pin, digest = controls.require, controls.read, controls.pin, controls.digest
RV = controls.RV


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def prepare(original, source, directory):
    report = controls.fixture(original, source, directory)
    files = report["lanes"][RV]["files"]
    maps = {}
    for stem in controls.STEMS:
        name = stem + ".origins.json"
        raw = read(source / RV / name)
        require(pin(source / RV / name) == files[name], "unbound origin map")
        mapping = maps[stem] = json.loads(raw)
        for phase in ("macros", "tokens"):
            tag = phase + "-" + stem
            row = controls.command(report, source / RV, tag)
            require(row["cwd"] == str(source / RV), "unexpected command directory")
            row["cwd"] = str(directory / RV)
            for stream in ("stdout", "stderr"):
                old = source / RV / (tag + "." + stream)
                new = directory / RV / old.name
                require(pin(old) == row[stream], "unbound event stream")
                new.write_bytes(read(old))
                row[stream] = pin(new)
        for phase in ("preprocess", "macros", "tokens"):
            row = controls.command(report, directory / RV, phase + "-" + stem)
            mapping["events"][phase] = digest(encode(row))
    return report, maps


def mutate(label, report, maps, directory):
    m = maps["setjmp"]
    t, r = m["tokens"][0], m["records"][23]
    if label == "baseline":
        return
    if label == "qualified":
        report["provider_qualified"] = True
    elif label == "qualified-map":
        m["provider_qualified"] = True
    elif label == "wrong-file":
        r["origins"][0]["file"] = 2
    elif label == "original-range":
        r["origins"][0]["span"]["start"] += 1
    elif label == "configured-range":
        r["span"]["end"] -= 1
    elif label == "ordinal":
        r["id"] += 1
    elif label == "boolean":
        m["records"][0]["id"] = False
    elif label == "wrong-kind":
        r["kind"] = "label"
    elif label == "granularity":
        r["origins"].append(r["origins"][0])
    elif label == "drop-record":
        m["records"].pop()
    elif label == "add-record":
        m["records"].append(r)
    elif label == "event":
        m["events"]["tokens"] = m["events"]["macros"]
    elif label == "compiler":
        m["compiler"]["bytes"] += 1
    elif label == "crossed-map":
        maps["setjmp"] = maps["longjmp"]
    elif label == "missing-macros":
        report["commands"].remove(controls.command(report, directory / RV, "macros-setjmp"))
    elif label == "wrong-argv":
        row = controls.command(report, directory / RV, "tokens-setjmp")
        row["argv"][3] = "-mabi=lp64"
        m["events"]["tokens"] = digest(encode(row))
    elif label == "missing-map":
        maps.pop("longjmp")
    elif label == "missing-file-pin":
        maps.pop("setjmp")
        del report["lanes"][RV]["files"]["setjmp.origins.json"]
    elif label == "missing-dump":
        (directory / RV / "tokens-longjmp.stderr").unlink()
    elif label == "tamper-dump":
        (directory / RV / "tokens-longjmp.stderr").write_bytes(b"x")
    elif label == "drop-tokens":
        del m["tokens"]
    elif label == "partial-tokens":
        m["tokens"].pop()
    elif label == "token-offset":
        t["span"]["end"] += 1
    elif label == "token-origin":
        t["origin"]["span"]["start"] += 1
    elif label == "token-record":
        t["record"] += 1
    elif label == "token-kind":
        t["kind"] = "identifier"
    elif label == "token-id":
        t["id"] = False
    elif label == "token-granularity":
        t["span"]["end"] = m["tokens"][1]["span"]["end"]
        t["origin"]["span"]["end"] = m["tokens"][1]["origin"]["span"]["end"]
        del m["tokens"][1]
        for i, item in enumerate(m["tokens"]):
            item["id"] = i
    elif label == "guard-skipped":
        m["conditional"]["taken"] = False
    elif label == "guard-span":
        m["conditional"]["opening"]["end"] += 1
    elif label == "wrong-guard":
        m["conditional"]["name"] += "_unknown"
    elif label == "both-units":
        for mapping in maps.values():
            mapping["records"].pop()
    elif label != "duplicate-key":
        raise ValueError(label)


# Group by expected cause so a failure elsewhere cannot satisfy a control.
REJECTIONS = {
    "unexpected comparison or qualification claim": "qualified",
    "unexpected CPP map encoding or fields": "qualified-map drop-tokens duplicate-key",
    "different source mapping": "wrong-file original-range configured-range ordinal granularity",
    "invalid type: boolean": "boolean",
    "span/kind differs": "wrong-kind",
    "incomplete source mapping": "drop-record add-record both-units",
    "different CPP inputs or event identities": "event compiler crossed-map",
    "missing macros-setjmp": "missing-macros",
    "unexpected tokens-setjmp command": "wrong-argv",
    "unexpected file for": "missing-map",
    "missing path": "missing-file-pin",
    "os error 2": "missing-dump",
    "pin mismatch for": "tamper-dump",
    "different RV token origins": "partial-tokens token-offset token-origin token-record token-kind token-id token-granularity",
    "wrong RV guard": "guard-skipped guard-span wrong-guard",
}


def exercise(row, example, directory, original, source, label):
    report, maps = prepare(original, source, directory)
    mutate(label, report, maps, directory)
    for stem, mapping in maps.items():
        path = directory / RV / (stem + ".origins.json")
        data = encode(mapping) + b"\n"
        if label == "duplicate-key" and stem == "setjmp":
            data = b'{"schema":"ambiguous",' + data[1:]
        path.write_bytes(data)
        report["lanes"][RV]["files"][path.name] = pin(path)
    path = directory / "comparison.json"
    path.write_bytes(encode(report) + b"\n")
    argv = [str(example), "--comparison", str(path), "--with-origins"]
    row.update(argv=argv, cwd=str(directory), comparison=pin(path), expected=int(label != "baseline"))
    result = subprocess.run(argv, cwd=directory, env=controls.ENV, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=60)
    for stream in ("stdout", "stderr"):
        file = directory / ("run." + stream)
        file.write_bytes(getattr(result, stream))
        row[stream] = pin(file)
    row.update(status=result.returncode, diagnostic=result.stderr.decode().strip())
    require(row["status"] == row["expected"], f"unexpected exit {row['status']}")
    if row["expected"]:
        require(not result.stdout and result.stderr.startswith(b"Error: ") and b"panicked" not in result.stderr
                and row["reason"] in row["diagnostic"], f"wrong rejection, expected {row['reason']}")
        if label == "both-units":
            require(all(b"rv64gc/" + stem.encode() in result.stderr for stem in controls.STEMS),
                    "missing one rejected unit")
        return
    value = json.loads(result.stdout)
    require(value["schema"] == "ostadix.musl-jump-transfers/v2"
            and value["cpp_origin_map"] is True and value["comparison"] == digest(read(path))
            and all(value[k] is False for k in ("provider_qualified", "executable", "runtime_accepted"))
            and not result.stderr and [(u["lane"], u["stem"]) for u in value["units"]] ==
            [(lane, stem) for lane in controls.LANES for stem in controls.STEMS], "wrong scope")
    for unit in value["units"]:
        if unit["lane"] == RV:
            mapping = maps[unit["stem"]]
            require(unit["inventory"]["records"] == mapping["records"] and
                    unit["inventory"]["source"]["unit_id"] == mapping["unit"], "wrong RV inventory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("--example", "--comparison", "--output"):
        parser.add_argument(key, type=Path, required=True)
    args = parser.parse_args()
    example, comparison = args.example.absolute(), args.comparison.absolute()
    out = args.output.resolve()
    require(not out.is_relative_to(comparison.parent), "use new output outside comparison")
    out.mkdir(parents=True)
    original = json.loads(read(comparison))
    result = dict(schema="ostadix.musl-jump-mapped-input-controls/v1", comparison=pin(comparison),
                  runner=pin(Path(__file__).resolve()), helper=pin(Path(controls.__file__).resolve()),
                  example=pin(example), environment=controls.ENV, cases={}, failures=[], status="FAILED",
                  provider_qualified=False, runtime_accepted=False)
    cases = {"baseline": None, **{label: msg for msg, names in REJECTIONS.items() for label in names.split()}}
    require(len(cases) == 34, "incomplete or duplicate cases")
    for label, reason in cases.items():
        directory = out / label
        directory.mkdir()
        row = result["cases"][label] = dict(reason=reason)
        try:
            exercise(row, example, directory, original, comparison.parent, label)
        except Exception as error:
            result["failures"].append(f"{label}: {type(error).__name__}: {error}")
    require(pin(example) == result["example"] and pin(comparison) == result["comparison"], "inputs changed")
    if not result["failures"]:
        result["status"] = "MAPPED_INPUT_CONTROLS_MATCH"
    (out / "controls.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], cases=len(cases), failures=result["failures"])))
    return int(bool(result["failures"]))


if __name__ == "__main__":
    sys.exit(main())
