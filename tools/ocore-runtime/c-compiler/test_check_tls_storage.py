"""Local negative controls for the synthetic TLS storage replay; no compiler required."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location("storage", Path(__file__).with_name("check_tls_storage.py"))
storage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(storage)


def fixture():
    module = dict(target=dict(triple="aarch64-unknown-linux-gnu", pointer_bits=64, little_endian=True,
                              tls_profile="linux_elf_static_nonpreemptive_v1", strict_fp_profile="integer_only_v1",
                              atomic_profile=None, abi=None),
                  globals=[], functions=[], comdats=[], types=[], aliases=[], initial_exec_tls_aliases=[])
    tls = dict(initial_exec_aliases=[], storage=[], profile="linux_elf_static_nonpreemptive_v1",
               addresses=[], provider_closure_complete=False, tls_platform_execution_qualified=False,
               local_mapping_symbols=[dict(name="$d", section=3, bytes=0, offset=0, kind=6, binding=0, visibility=0)])
    inv = dict(definitions=[], undefined_symbols=[], thread_local_storage=tls, owned_code_blocks=None,
               section_groups=[], generated_floating_helper_requirements=[],
               initializer_checks=dict(globals=4, bytes=15, absolute_relocations=0, relative32_initializers=0,
                                       resolved_relative32_initializers=0, relocation_records=0, scope="source_defined_globals"))
    for i, size in enumerate((1, 2, 4, 8)):
        name, alias = "slot" + str(i), "hidden" + str(i)
        module["types"].append(dict(kind="int", bits=8 * size))
        module["globals"].append(dict(name=name, ty=i, linkage="external", visibility="default", constant=False,
                                      thread_local=True, tls_model="initial_exec", alignment=size, comdat=None,
                                      initializer=dict(bytes=[0] * size, relocations=[])))
        module["initial_exec_tls_aliases"].append(alias)
        row = dict(name=alias, ty=i, aliasee=name, linkage="external", visibility="hidden")
        module["aliases"].append(row)
        tls["initial_exec_aliases"].append(dict(row))
        tls["storage"].append(dict(section=3, offset=0 if not i else size, bytes=size, **{"global": name}))
        for key, visibility in ((name, 0), (alias, 2)):
            inv["definitions"].append(dict(name=key, kind=6, bytes=size, binding=1, visibility=visibility, comdat=None))
    return inv, module


class StorageTests(unittest.TestCase):
    def test_marker_never_replaces_a_definition(self):
        inv, module = fixture()
        storage.inventory(inv, module, "aarch64", {})
        tls = inv["thread_local_storage"]
        marker, = tls["local_mapping_symbols"]
        for field, value in dict(name="$x", section=2, bytes=False, offset=1, kind=0, binding=1, visibility=2).items():
            tls["local_mapping_symbols"] = [dict(marker, **{field: value})]
            with self.subTest(field=field), self.assertRaises(ValueError):
                storage.inventory(inv, module, "aarch64", {})
        for rows in ([], [marker, marker]):
            tls["local_mapping_symbols"] = rows
            with self.assertRaises(ValueError):
                storage.inventory(inv, module, "aarch64", {})
        tls["local_mapping_symbols"] = [marker]
        inv["definitions"].append(marker)
        with self.assertRaises(ValueError):
            storage.inventory(inv, module, "aarch64", {})

    def test_other_isas_retain_source_only_storage(self):
        for arch in ("x86_64", "riscv64"):
            inv, module = fixture()
            module["target"]["triple"] = arch + "-unknown-linux-gnu"
            module["target"]["abi"] = "lp64d" if arch == "riscv64" else None
            reproduction = dict(assembly_map=dict(module_sha256="typed"), assembly_sha256="assembly")
            if arch == "x86_64":
                inv["x86_branch_protection"] = dict(feature_and_bits=3, functions=[], object_reproduction_required=True,
                    provider_closure_complete=False, hardware_execution_qualified=False,
                    shadow_stack_execution_qualified=False, assembly_sha256="assembly", module_sha256="typed")
            with self.assertRaises(ValueError):
                storage.inventory(inv, module, arch, reproduction)
            del inv["thread_local_storage"]["local_mapping_symbols"]
            storage.inventory(inv, module, arch, reproduction)
            if arch == "x86_64":
                for key in ("hardware_execution_qualified", "provider_closure_complete", "module_sha256",
                            "assembly_sha256", "feature_and_bits"):
                    changed = deepcopy(inv)
                    changed["x86_branch_protection"][key] = True
                    with self.assertRaises(ValueError):
                        storage.inventory(changed, module, arch, reproduction)

    def test_alias_extent_type_and_ownership(self):
        # No SDK is needed to exercise the final byte check on every retained file.
        item = storage.pin(__file__)
        action = dict(capture=dict(report=item, inventory=dict(file=item)), original_unit=dict(source=item),
                      original_llvm=item, consumed_llvm=item, verification=item, imported_mir=item)
        keys = ("metadata_diagnostics", "module", "verification", "claimed_verification", "original_ir_readmission",
                "metadata_diagnostic_receipt", "source_inventory", "preservation", "fresh_owned_diagnostic_object")
        fresh = dict.fromkeys(keys, item)
        fresh.update(original_inputs=[item], claimed_module=item)
        proof = dict(readmission=fresh, clang=dict(original_llvm=item), claimed_module=item, metadata=item)
        storage.recheck_proof(proof, action)
        for parent, fields in ((fresh, keys), (proof, ("metadata", "claimed_module")),
                               (action["original_unit"], ("source",)), (action, ("original_llvm", "consumed_llvm"))):
            for key in fields:
                value = parent.pop(key)
                with self.assertRaises(KeyError):
                    storage.recheck_proof(proof, action)
                parent[key] = dict(value, sha256="0" * 64)
                with self.assertRaises(ValueError):
                    storage.recheck_proof(proof, action)
                parent[key] = value

        for change in (
            lambda i, m, t: i["definitions"][0].update(binding=0),
            lambda i, m, t: i["definitions"][1].update(visibility=0),
            lambda i, m, t: i.update(owned_code_blocks=[3]),
            lambda i, m, t: i["initializer_checks"].update(globals=3),
            lambda i, m, t: m["target"].update(abi="lp64d"),
            lambda i, m, t: m["target"].update(tls_profile=None),
            lambda i, m, t: m["target"].update(strict_fp_profile=None),
            lambda i, m, t: m["types"][3].update(bits=32),
            lambda i, m, t: m["globals"][0].update(alignment=16),
            lambda i, m, t: m["globals"][0].update(comdat="unexpected"),
            lambda i, m, t: (m["aliases"][0].update(offset=1), t["initial_exec_aliases"][0].update(offset=1)),
            lambda i, m, t: m["globals"][1].update(ty=True),
            lambda i, m, t: m["globals"][0]["initializer"].update(bytes=[1]),
            lambda i, m, t: m["aliases"][1].update(aliasee="slot3"),
            lambda i, m, t: t["storage"][3].update(offset=6),
            lambda i, m, t: t["initial_exec_aliases"][2].update(ty=1),
            lambda i, m, t: t.update(provider_closure_complete=True),
        ):
            inv, module = fixture()
            change(inv, module, inv["thread_local_storage"])
            with self.assertRaises(ValueError):
                storage.inventory(inv, module, "aarch64", {})

    def test_missing_duplicate_and_added_backends(self):
        source = storage.linux.REGISTRY.read_text()
        catalog = storage.linux.isa.registry_catalog(source)
        profile = storage.read(storage.pin(storage.linux.hosted.ACCEPTANCE / "chibicc.profile.json"))
        storage.targets(catalog, source, profile)
        for rows in (profile["targets"][:-1], profile["targets"] + profile["targets"][:1]):
            with self.assertRaises(ValueError):
                storage.targets(catalog, source, dict(profile, targets=rows))
        added = deepcopy(catalog)
        added["targets"].append(dict(id="new", architecture="new", target="new-target",
                                     assembler_triple="new-elf", aliases=["new-target", "new-elf"]))
        with self.assertRaises(ValueError):
            storage.targets(added, source, profile)


if __name__ == "__main__":
    unittest.main()
