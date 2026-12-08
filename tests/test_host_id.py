import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from bench_verify import _host_id_arg, linux_cpu_name, make_host_id, os_release_pretty_name  # noqa: E402

X86 = "processor\t: 0\nmodel name\t: AMD EPYC 7B13 @ 2.45GHz\n"
PI_CPUINFO = "processor\t: 0\nBogoMIPS\t: 108.00\nCPU part\t: 0xd08\n\nprocessor\t: 1\nCPU part\t: 0xd08\n"
LSCPU = "Architecture:  aarch64\nModel name:    Cortex-A76\nThread(s) per core: 1\n"
# Debian arm64 guest under OrbStack on Apple silicon: the hypervisor hides the part number.
APPLE_VM_CPUINFO = "processor\t: 0\nCPU implementer\t: 0x61\nCPU part\t: 0x000\n"
APPLE_VM_LSCPU = "Architecture:  aarch64\nVendor ID:     Apple\nModel name:    -\n"


class LinuxCpuName(unittest.TestCase):
    def test_x86_uses_model_name(self):
        self.assertEqual(linux_cpu_name(X86), "AMD EPYC 7B13 @ 2.45GHz")

    def test_arm_prefers_device_tree_model_and_strips_nul(self):
        self.assertEqual(linux_cpu_name(PI_CPUINFO, "Raspberry Pi 4 Model B Rev 1.2\0"),
                         "Raspberry Pi 4 Model B Rev 1.2")

    def test_arm_falls_back_to_lscpu(self):
        self.assertEqual(linux_cpu_name(PI_CPUINFO, "", LSCPU), "Cortex-A76")

    def test_arm_falls_back_to_cpu_part(self):
        self.assertEqual(linux_cpu_name(PI_CPUINFO), "Cortex-A72")

    def test_mixed_cores_are_all_named(self):
        info = "CPU part\t: 0xd05\nCPU part\t: 0xd0b\nCPU part\t: 0xd05\n"
        self.assertEqual(linux_cpu_name(info), "Cortex-A55+Cortex-A76")

    def test_every_listed_core_maps(self):
        for part, name in {"0xd03": "Cortex-A53", "0xd05": "Cortex-A55", "0xd08": "Cortex-A72",
                           "0xd0b": "Cortex-A76", "0xd0c": "Neoverse-N1", "0xd40": "Neoverse-V1",
                           "0xd49": "Neoverse-N2", "0xd4f": "Neoverse-V2"}.items():
            self.assertEqual(linux_cpu_name(f"CPU part\t: {part}\n"), name)

    def test_lscpu_dash_is_not_a_name(self):
        self.assertEqual(linux_cpu_name(PI_CPUINFO, "", "Model name:    -\n"), "Cortex-A72")

    def test_unknown_part_falls_back_to_implementer(self):
        self.assertEqual(linux_cpu_name(APPLE_VM_CPUINFO, "", APPLE_VM_LSCPU), "Apple")

    def test_nothing_known_is_empty(self):
        self.assertEqual(linux_cpu_name("CPU part\t: 0xfff\n"), "")


class HostId(unittest.TestCase):
    def test_arm_host_does_not_collapse(self):
        cpu = linux_cpu_name(PI_CPUINFO, "Raspberry Pi 4 Model B Rev 1.2\0")
        self.assertEqual(make_host_id("aarch64", cpu, "Linux"), "aarch64-raspberry-pi-4-model-b-rev-1-2-linux")

    def test_part_fallback_host_id(self):
        self.assertEqual(make_host_id("aarch64", linux_cpu_name(PI_CPUINFO), "Linux"), "aarch64-cortex-a72-linux")

    def test_apple_vm_guest_is_not_unknown(self):
        cpu = linux_cpu_name(APPLE_VM_CPUINFO, "", APPLE_VM_LSCPU)
        self.assertEqual(make_host_id("aarch64", cpu, "Linux"), "aarch64-apple-linux")

    def test_empty_cpu_gets_placeholder(self):
        self.assertEqual(make_host_id("aarch64", "", "Linux"), "aarch64-unknown-cpu-linux")

    def test_detected_x86_64_id_is_a_valid_override(self):
        # --host-id must accept what the harness itself detects, plus a suffix such as -github-actions.
        detected = make_host_id("x86_64", linux_cpu_name(X86), "Linux")
        self.assertEqual(_host_id_arg(detected + "-github-actions"), detected + "-github-actions")

    def test_override_rejects_path_characters(self):
        for bad in ("../x", "a/b", "A-b", "-a", "a-", "a b", ""):
            with self.assertRaises(Exception, msg=bad):
                _host_id_arg(bad)


class OsRelease(unittest.TestCase):
    def test_pretty_name(self):
        text = 'NAME="Debian GNU/Linux"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\n'
        self.assertEqual(os_release_pretty_name(text), "Debian GNU/Linux 12 (bookworm)")

    def test_missing_is_empty(self):
        self.assertEqual(os_release_pretty_name("ID=x\n"), "")


if __name__ == "__main__":
    unittest.main()
