"""Bind each ABI ledger to the original independently pinned role diagnostic."""

import argparse
import json
import hashlib
import sys
from pathlib import Path

ROOT = Path.cwd().resolve()
D = ROOT / "tools/ocore-runtime/libc"
sys.path.insert(0, str(D))
import check_function_abi as abi
from build_inventory import info, PROFILES
from check_configure_probes import require


def role_proof(isa, folder, diagnostic, historic=None, measured=None):
    earlier = info(diagnostic)
    if historic is not None:
        require(historic["diagnostic_sha256"] == earlier["sha256"], "untrusted earlier role diagnostic")
    proof = json.loads(diagnostic.read_bytes())
    require(
        proof["schema"] == "ostadix.musl-configure-role-diagnostic/v1"
        and proof["status"] == "ROLES_CHECKED"
        and proof["isa"] == isa
        and proof["capture_complete"] is False
        and proof["assembly_lowered"] is False
        and proof["native_execution_qualified"] is False
        and proof["runtime_accepted"] is False,
        "earlier diagnostic has wrong scope",
    )
    for key in (
        "schema",
        "argv",
        "assembly_lowered",
        "capture_complete",
        "native_execution_qualified",
        "runtime_accepted",
    ):
        del proof[key]
    pin = info(diagnostic.parent / "proposed-inventory.json")
    for value in [
        proof["proposed_inventory"],
        *(r["evidence"]["inventory"] for r in proof["partition"]["non_lowering_units"]),
    ]:
        require(value == pin, "changed original role evidence")
        value["path"] = "proposed-inventory.json"
    expected = abi.canonical(proof)
    require(abi.partition_receipt(folder) == expected, "complete role diagnostic differs")
    result = {
        "isa": isa,
        "canonical_roles_sha256": hashlib.sha256(expected).hexdigest(),
        "diagnostic_sha256": earlier["sha256"],
        "roles_sha256": info(folder / "roles.json")["sha256"],
    }
    for file, key in (
        ("report.json", "report_sha256"),
        ("sites.jsonl", "sites_sha256"),
        ("proposed-inventory.json", "proposed_inventory_sha256"),
    ):
        result[key] = info(folder / file)["sha256"]
        if measured is not None:
            require(result[key] == measured[key], "published ABI hash changed")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--role", type=Path, action="append", required=True)
    parser.add_argument("--historical", action="store_true")
    args = parser.parse_args()
    proofs = {}
    historic = measured = {}
    paths = []
    if args.historical:
        for name in ("configure-probes", "function-abi"):
            path = D.parent / "validation" / ("musl-" + name + "-20270101.json")
            paths.append(info(path))
        historic, measured = (json.loads(Path(item["path"]).read_bytes())["profiles"] for item in paths)
    for file in args.role:
        isa = json.loads(file.read_bytes())["isa"]
        require(isa in PROFILES and isa not in proofs, "unsupported/duplicate profile")
        proofs[isa] = role_proof(isa, args.folder / isa, file, historic.get(isa), measured.get(isa))
        print(isa, proofs[isa]["canonical_roles_sha256"])
    require(proofs.keys() == PROFILES.keys(), "missing role diagnostic")
    data = {"profiles": proofs, "validation": paths, "historical": args.historical}
    with args.output.open("x") as out:
        out.write(json.dumps(data, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
