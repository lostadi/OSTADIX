"""Offline checks of the host-specific kernel recipe in ostadix_battery.O."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType
import unittest
from unittest.mock import patch


PROGRAM = Path(__file__).resolve().parents[1] / "scripts/ostadix_battery.O"
SUFFIX = "-ostadix-native"


def load_recipe():
    prefix, block = PROGRAM.read_text(encoding="utf-8").split("python^(\n", 1)
    block = block.rsplit("\n)_python", 1)[0]
    definitions, invocation, tail = block.rpartition("__oval_result__ = main()")
    if not invocation or tail.strip():
        raise ValueError("Missing final main() call in the O program")
    module = ModuleType("ostadix_battery")
    source = "\n" * (prefix.count("\n") + 1) + definitions
    exec(compile(source, str(PROGRAM), "exec"), vars(module))
    return module


recipe = load_recipe()


class TopologyTests(unittest.TestCase):
    def test_original_eight_cpu_profile(self):
        wanted = recipe.settings("0-7", "0", True, SUFFIX)
        expected = {
            "X86_NATIVE_CPU": "y",
            "MAXSMP": "n",
            "CPUMASK_OFFSTACK": "n",
            "NR_CPUS": "8",
            "NODES_SHIFT": "1",
            "DEBUG_INFO_COMPRESSED_NONE": "n",
            "DEBUG_INFO_COMPRESSED_ZLIB": "n",
            "DEBUG_INFO_COMPRESSED_ZSTD": "y",
            "LOCALVERSION": '"-ostadix-native"',
        }
        for key, value in expected.items():
            self.assertEqual(wanted[key], value, key)

    def test_sparse_ids_require_space_for_the_highest_bit(self):
        self.assertEqual(recipe.highest_id("0,2-4,11"), 11)
        wanted = recipe.settings("0-3,8-11", "0,4", True, SUFFIX)
        self.assertEqual(wanted["NR_CPUS"], "12")
        self.assertEqual(wanted["NODES_SHIFT"], "3")

    def test_single_cpu_uses_smp_minimum_and_non_numa_skips_node_limit(self):
        wanted = recipe.settings("0", "", False, SUFFIX)
        self.assertEqual(wanted["NR_CPUS"], "2")
        self.assertNotIn("NODES_SHIFT", wanted)

    def test_x86_inline_mask_and_node_limits(self):
        wanted = recipe.settings("0-511", "0-1023", True, SUFFIX)
        self.assertEqual(wanted["NR_CPUS"], "512")
        self.assertEqual(wanted["NODES_SHIFT"], "10")
        for cpus, nodes in (("0,512", "0"), ("0-7", "0,1024")):
            with self.subTest(cpus=cpus, nodes=nodes), self.assertRaises(ValueError):
                recipe.settings(cpus, nodes, True, SUFFIX)

    def test_malformed_lists_do_not_produce_a_partial_limit(self):
        for text in ("", "-1", "3-1", "0-3,", "0,,4", "2-", "1-3-5", "0-3,x", "0:2", "0-4,4", "3,2"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                recipe.highest_id(text)

    def test_suffix_cannot_contain_a_path_or_break_the_config_string(self):
        for suffix in ("", "naked", "-a/b", '-a"b', "-a\nb"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                recipe.settings("0-7", "0", True, suffix)


class KconfigTests(unittest.TestCase):
    def setUp(self):
        self.before = {"NVME_CORE": "m", "CPU_MITIGATIONS": "y", "NR_CPUS": "8192"}
        self.wanted = recipe.settings("0-7", "0", True, SUFFIX)
        self.after = {**self.before, **self.wanted}

    def test_disabled_settings_may_disappear_after_olddefconfig(self):
        del self.after["CPUMASK_OFFSTACK"]
        recipe.validate(self.before, self.after, self.wanted)

    def test_losing_a_driver_is_an_error_even_if_module_count_is_unchanged(self):
        del self.after["NVME_CORE"]
        self.after["OTHER_DRIVER"] = "m"
        with self.assertRaises(RuntimeError):
            recipe.validate(self.before, self.after, self.wanted)

    def test_changed_protection_is_an_error(self):
        self.after["CPU_MITIGATIONS"] = "n"
        with self.assertRaises(RuntimeError):
            recipe.validate(self.before, self.after, self.wanted)

    def test_ignored_settings_are_errors(self):
        for key, value in (("X86_NATIVE_CPU", "n"), ("NR_CPUS", "8192"), ("MAXSMP", "y")):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                recipe.validate(self.before, {**self.after, key: value}, self.wanted)


class BuildTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.src = root / "linux"
        self.out = root / "out"
        self.out.mkdir()
        (self.src / "debian.master").mkdir(parents=True)
        (self.src / "Makefile").write_text(
            "VERSION = 7\nPATCHLEVEL = 0\nSUBLEVEL = 14\nEXTRAVERSION =\n")
        (self.src / "debian.master/changelog").write_text(
            "linux (7.0.0-38.38) resolute; urgency=medium\n")
        self.seed = root / "seed"
        self.original = (
            "# Linux/x86 7.0.14 Kernel Configuration\n"
            'CONFIG_VERSION_SIGNATURE="Ubuntu 7.0.0-38.38-generic 7.0.14"\n'
            "CONFIG_X86_64=y\nCONFIG_SMP=y\nCONFIG_NUMA=y\nCONFIG_NR_CPUS=8192\n"
            "CONFIG_CPU_MITIGATIONS=y\nCONFIG_EXAMPLE=m\n"
        )
        self.seed.write_text(self.original)
        env = patch.dict(os.environ, {
            "OSTADIX_KERNEL_SRC": str(self.src), "OSTADIX_KERNEL_SEED": str(self.seed),
            "OSTADIX_BUILD_ROOT": str(self.out), "sub_make_done": "1",
            "KCONFIG_CONFIG": str(self.seed), "KCFLAGS": "-march=wrong",
        }, clear=True)
        env.start()
        self.addCleanup(env.stop)
        uid = patch.object(recipe.os, "geteuid", return_value=1000, create=True)
        uid.start()
        self.addCleanup(uid.stop)

    def test_ubuntu_patch_mismatch_with_same_linux_version_is_rejected(self):
        self.seed.write_text(self.original.replace("38.38", "44.44"))
        with patch.object(recipe.subprocess, "run") as run, self.assertRaisesRegex(RuntimeError, "Ubuntu"):
            recipe.kernel("build", "0-7", "0")
        run.assert_not_called()
        self.assertEqual(list(self.out.iterdir()), [])

    def test_isolated_config_before_optional_image_and_modules(self):
        def fake(command, **options):
            self.assertTrue(options["check"])
            for key in ("KCONFIG_CONFIG", "sub_make_done", "KCFLAGS"):
                self.assertNotIn(key, options["env"])
            if command[0] != "make":
                self.assertEqual(command[:2], [str(self.src / "scripts/config"), "--file"])
                self.cfg = Path(command[2])
                self.assertEqual(self.cfg.parent.parent, self.out)
                self.assertEqual(self.cfg.read_text(), self.original)
                self.assertEqual(command[command.index("NR_CPUS") + 1], "12")
                self.assertEqual(command[command.index("NODES_SHIFT") + 1], "3")
                self.assertIn("X86_NATIVE_CPU", command)
                return
            self.assertIn("O=" + str(self.cfg.parent), command)
            if command[-1] == "olddefconfig":
                with self.cfg.open("a") as stream:
                    for key, value in recipe.settings("0-11", "0,4", True, SUFFIX).items():
                        stream.write(f"CONFIG_{key}={value}\n")
                return
            self.assertEqual(command[-3:], ["-j2", "bzImage", "modules"])
            image = self.cfg.parent / "arch/x86/boot/bzImage"
            image.parent.mkdir(parents=True)
            image.write_bytes(b"fixture")

        for mode, calls in (("prepare", 2), ("build", 3)):
            with patch.object(recipe.subprocess, "run", side_effect=fake) as run:
                result = recipe.kernel(mode, "0-3,8-11", "0,4")
            self.assertEqual(run.call_count, calls)
            self.assertIn("Preserved 1 module selections", result)
            self.assertEqual(self.seed.read_text(), self.original)
        self.assertEqual(len(list(self.out.iterdir())), 2)


class MeasurementTests(unittest.TestCase):
    def test_system_battery_only_and_external_power_rejection(self):
        with TemporaryDirectory() as root, patch.object(recipe, "SYS", Path(root)):
            supplies = Path(root) / "class/power_supply"
            for name, attrs in {
                "BAT0": dict(type="Battery", status="Discharging", energy_now="12000000"),
                "mouse": dict(type="Battery", scope="Device", online="1"),
                "AC": dict(type="Mains", online="0"),
            }.items():
                (supplies / name).mkdir(parents=True)
                for key, value in attrs.items():
                    (supplies / name / key).write_text(value)
            self.assertEqual(recipe.snapshot(), ({"BAT0": 12000000}, None))
            (supplies / "BAT0/energy_now").unlink()
            (supplies / "BAT0/power_now").write_text("9000000")
            self.assertEqual(recipe.snapshot(), ({"BAT0": None}, 9.0))
            (supplies / "AC/online").write_text("1")
            with self.assertRaisesRegex(RuntimeError, "External power"):
                recipe.snapshot()


    def simulate(self, samples, seconds=5, powers=None, timestamps=(10, 16, 21)):
        readings = list(zip(samples, powers or [None] * len(samples)))
        with patch.object(recipe, "snapshot", side_effect=readings), patch.object(recipe, "time") as clock:
            clock.clock_gettime.side_effect = timestamps
            return recipe.measure(seconds)

    def test_stalled_or_missing_counter_uses_time_weighted_power_estimate(self):
        for energy in (None, 49950000):
            result = self.simulate([{"BAT0": energy}] * 3, seconds=8,
                                   powers=[6, 10, 14], timestamps=(0, 5, 8))
            self.assertIn("9.500 W estimated from power_now", result)
            self.assertNotIn("Wh used", result)

    def test_no_power_estimate_across_suspend_or_missing_samples(self):
        for powers, times in (([6, 10], (0, 65)), ([None, 10], (0, 5)), ([6, None], (0, 5))):
            with self.assertRaises(RuntimeError):
                self.simulate([{"BAT0": 10}] * 2, powers=powers, timestamps=times)

    def test_power_cannot_hide_invalid_counters(self):
        for other in ({"BAT0": None}, {"BAT0": 101}, {"BAT1": 95}):
            with self.assertRaises(RuntimeError):
                self.simulate([{"BAT0": 100}, other], powers=[6, 10])

    def test_average_uses_all_packs_and_actual_elapsed_seconds(self):
        result = self.simulate([{"BAT0": 120000, "BAT1": 50000}, {"BAT0": 100000, "BAT1": 40000}])
        self.assertIn("0.030000 Wh", result)
        self.assertIn("18.000 W", result)

    def test_absent_or_unusable_energy_drops_are_not_reported_as_savings(self):
        for other in ({"BAT1": 99}, {"BAT0": 101}, {"BAT0": 100}):
            with self.subTest(other=other), self.assertRaises(RuntimeError):
                self.simulate([{"BAT0": 100}, other])

    def test_increase_after_a_decrease_invalidates_the_interval(self):
        with self.assertRaises(RuntimeError):
            self.simulate([{"BAT0": 100}, {"BAT0": 90}, {"BAT0": 95}], seconds=10)


class EntryPointTests(unittest.TestCase):
    def test_default_is_read_only_audit(self):
        with patch.dict(os.environ, {}, clear=True), patch("platform.system", return_value="Linux"), \
                patch.object(recipe, "read", return_value="0"), patch.object(recipe, "kernel") as kernel, \
                patch.object(recipe, "measure") as measure, patch.object(recipe, "audit", return_value=[]) as audit:
            recipe.main()
        audit.assert_called_once_with("0", "0")
        kernel.assert_not_called()
        measure.assert_not_called()

    def test_invalid_mode_is_rejected(self):
        with patch.dict(os.environ, {"OSTADIX_BATTERY_MODE": "install"}, clear=True):
            with self.assertRaises(ValueError):
                recipe.main()

    def test_unsupported_hosts_cannot_prepare_or_build(self):
        for mode in ("prepare", "build"):
            for system, machine in (("Darwin", "x86_64"), ("Linux", "aarch64")):
                with self.subTest(mode=mode, system=system, machine=machine), \
                        patch.dict(os.environ, {"OSTADIX_BATTERY_MODE": mode}, clear=True), \
                        patch("platform.system", return_value=system), \
                        patch("platform.machine", return_value=machine), \
                        self.assertRaisesRegex(RuntimeError, "Linux|x86"):
                    recipe.main()


if __name__ == "__main__":
    unittest.main()
