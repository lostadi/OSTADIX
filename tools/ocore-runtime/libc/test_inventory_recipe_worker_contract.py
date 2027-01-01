"""Keep reviewed worker compatibility bound to every original musl recipe."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


DIRECTORY = Path(__file__).resolve().parent
ROOT = DIRECTORY.parents[2]
SPEC = importlib.util.spec_from_file_location("musl_recipe_worker_contract", DIRECTORY / "build_inventory.py")
inventory = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inventory)

CURRENT_WORKER = "1ef8bbd6a1613e5e02c76bf7d5e40208205f02b8146f223dc0d14aae168fb9f5"
HISTORICAL_WORKERS = {
    "4cd45bb8f3f726e347318345482b82f2693faa70a8fa670f765bd415ea3dc232",
    "45145cc1b1b83c8f30a17bc113af696842e5a28ed42e445f1119358314d06b6f",
    "6f00a08976819cf864de32971169dd39860edf70a1d96c03ed30f9e52e990459",
    "bcbdfbc77c4c44e3f91e1d4f66237e64e4da944465be2e1dd56f9e835822b54f",
    "69309fd55d5b674f1bc9610ad26dcab679777dc74b8cb9cbe42bb8d4a18810b7",
    "035c953a7ea2da9202e3bef63113ac4bb0a40ba41741defe04fde1a89049d106",
    "17c3a8bd39cef8b395a0fe848d2ffbb11dcec47d1f2f18cd97e9d270f53f5655",
    "dda68b5b5f41b1996b1555973482430f53aa2194cd85b21439239e84eb505f56",
    "3d43ce7507a49cf093bcc1e1a88d84e764a31ff6521660a8533e8f01aad9095a",
    "9d39df4e18aae07ee7a869b6c8c1539c6a47bf8e72c3fe6201d8e1f0ad94d20b",
    "26788e75cfd6906193a759ecf1e207df7369b04adeeb1afe8931e754d514f540",
    "bbc91baf0a81c526f6c8773532b0c908e0cd68dc30b89d5e3810eef17b4020d3",
    "a5bc3f7987b6c6349f0cc7d46b01deac9aa0d7975cce5ea4d5d990ba14c2e0c8",
    "a18a349afb994a8a3035209bc43f480cfeb399be4198022b29ef4d776cfc7779",
    "0f3cee8f19faa091281bc11033d20b18a6aad10915b07713cedc8a93a89de059",
    "758bec4a31a3384113d31f4517d2a9ef16ddbf6a1824dc071aace756433c7c36",
    "303aac632cac6caff5179372811d98081e57eb98bfae34b43db9e1ecf90033b0",
}
PREVIOUS_HELPER = "d9bb1cb0fb3c37a83a3470ce90888e405221ffbd410fc2d7b7f211c551c8f366"
OLDER_HELPER = "cab10c3cd3032ee79ccd5a3b35dd6e413887760d7bbc72693e084b6d56cc962d"


class RecipeWorkerContractTests(unittest.TestCase):
    def test_current_and_historical_worker_set_stays_explicit(self):
        self.assertEqual(inventory.WORKER_SHAS, HISTORICAL_WORKERS | {CURRENT_WORKER})
        self.assertEqual(hashlib.sha256((ROOT / "scripts/ocore_runtime_capture.py").read_bytes()).hexdigest(), CURRENT_WORKER)

    def test_every_recipe_inventory_invocation_binds_the_same_helper(self):
        digest = hashlib.sha256((DIRECTORY / "build_inventory.py").read_bytes()).hexdigest()
        for isa in inventory.PROFILES:
            with self.subTest(isa=isa):
                recipe = json.loads((DIRECTORY / f"{isa}.static.recipe.json").read_text())
                self.assertEqual(recipe["source_inventory_helper"], {"path": "build_inventory.py", "sha256": digest})
                actions = []
                for step in recipe["commands"]:
                    argv = step["argv"]
                    if "{recipe_dir}/build_inventory.py" not in argv:
                        continue
                    self.assertEqual(argv[:2], ["python3", "{recipe_dir}/build_inventory.py"])
                    self.assertEqual(argv.count("--expected-helper-sha256"), 1)
                    self.assertEqual(argv[argv.index("--expected-helper-sha256") + 1], digest)
                    self.assertEqual(argv[argv.index("--isa") + 1], isa)
                    actions.append(argv[2])
                self.assertEqual(actions, ["configure", "plan", "inventory", "inventory", "inventory"])

    def test_stale_helper_binding_stops_before_source_configuration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, build, capture = (root / name for name in ("source", "build", "capture"))
            for directory in (source, build, capture):
                directory.mkdir()
            for stale in ("8e7cdb1bf71dd03b11326348c4307e717a959d06723751fdf401fa9e036f4d89", "ceda42efb512c3612b953683f0f618f5c1eb3c93f8765d8e4f066dabd475f1c4", "9fc5c30339cca67fde6a5a0319a925387d6391e0da1d84395249cd880171c83d", "1acc96781c33c199d6993249e7ea0ef8bb322a652a120749e428bf6b2002a947", PREVIOUS_HELPER, OLDER_HELPER, "1b0eaa95d878cb1557c0add52f773801d8cc3f4bac80fcafe4f5cd9effa2d7c1", "b391e25cfed46c4b888fd7025537be02214f1770d4b202499a30825c6aef4b70", "46b91f139439f79dc983c7c21391a936809504a2b23e7c43e73b2dc5085c64ea", "66aa0554fcb6ad2672fa81c1895d3cc08a17496208c12f5a4ac68880963ac2e5", "1d7e611c7f416a526acc5ba1d4d290434185822c6f5ab8cd0143f397deb5aca7", "1e2fe1217fe1164cb7cf1f41a98b45220d0cfaa60290818f79e3623d70a4dd72", "85991149c42f8a4132e7b2439ffaa80a0b9ced1ece86c12a4fcad57e783350bd", "7299f5932bbbb65f69ec126f870fbdd964e3b3401df8b6c15b527f4fb452b668", "c4c6d7987a9ef5bd4c5bc7da80c2dc8aaaa689b4415bae5e37e952d0b6be284d", "0" * 64):
                with self.subTest(expected=stale):
                    result = subprocess.run(
                        [sys.executable, str(DIRECTORY / "build_inventory.py"), "configure",
                         "--source", str(source), "--build", str(build), "--capture", str(capture),
                         "--isa", "x86_64", "--expected-helper-sha256", stale],
                        capture_output=True, text=True, timeout=10,
                        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("source inventory helper differs from digest-bound recipe", result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(list(build.iterdir()), [])
                    self.assertEqual(list(capture.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
