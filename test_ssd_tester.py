#!/opt/homebrew/bin/python3
"""Automated validation suite for ssd_purchase_tester.py.

Tests safety guardrails, USB/SMART parsing, fio write+read+verify, corruption
and wrap-around detection, cancellation & cleanup, report saving, and no-external-drive
behavior — all safely without touching any real internal disk or external hardware.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ssd_purchase_tester as t


def make_mock_t7_volume(mount_point: str, physical_bytes: int = 2_000_398_934_016, link_speed: str = "10 Gb/s") -> t.ExternalVolume:
    return t.ExternalVolume(
        whole_disk_id="disk99",
        volume_disk_id="disk99s1",
        mount_point=mount_point,
        volume_name="T7 Shield",
        media_name="Samsung PSSD T7 Shield Media",
        bus_protocol="USB",
        filesystem="ExFAT",
        physical_bytes=physical_bytes,
        volume_bytes=physical_bytes,
        free_bytes=physical_bytes - 10 * t.BYTES_PER_GB,
        volume_uuid="MOCK-UUID-1234",
        smart_status_diskutil="Not Supported",
        solid_state=True,
        st_dev=999999,
        usb=t.USBInfo(
            vendor_name="Samsung",
            product_name="PSSD T7 Shield",
            vendor_id="0x04e8",
            product_id="0x61fb",
            serial_number="S6XNNS0T123456",
            link_speed=link_speed,
            location_id="0x01200000",
            source="ioreg+system_profiler",
        ),
    )


class TestSSDPurchaseTester(unittest.TestCase):
    def test_dependencies_installed(self) -> None:
        deps = t.check_dependencies()
        for name in ("diskutil", "system_profiler", "ioreg", "fio", "smartctl"):
            ok, path = deps[name]
            self.assertTrue(ok, f"Expected offline dependency {name} at {path}")

    def test_internal_and_virtual_disks_rejected(self) -> None:
        # Real system disks on this MacBook must NEVER appear as external physical targets
        vols, _notes = t.discover_external_volumes()
        for v in vols:
            self.assertNotEqual(v.whole_disk_id, "disk0")
            self.assertTrue(v.mount_point.startswith("/Volumes/"))
            self.assertNotIn(v.st_dev, t.get_root_devices())

        # Direct unit checks on _is_safe_external_disk_info
        self.assertFalse(t._is_safe_external_disk_info({"Internal": True, "DeviceIdentifier": "disk0"})[0])
        self.assertFalse(t._is_safe_external_disk_info({"Internal": False, "VirtualOrPhysical": "Virtual", "DeviceIdentifier": "disk4"})[0])
        self.assertFalse(t._is_safe_external_disk_info({"Internal": False, "BusProtocol": "Disk Image", "DeviceIdentifier": "disk6"})[0])
        self.assertFalse(t._is_safe_external_disk_info({"Internal": False, "DeviceIdentifier": "disk0"})[0])
        self.assertTrue(t._is_safe_external_disk_info({"Internal": False, "VirtualOrPhysical": "Physical", "BusProtocol": "USB", "DeviceIdentifier": "disk7"})[0])

    def test_revalidate_blocks_internal_paths_and_non_mounts(self) -> None:
        # Passing / or /tmp or a directory inside /Volumes on the root filesystem MUST raise
        for bad_mount in ("/", "/tmp", "/System/Volumes/Data", "/Volumes"):
            v = make_mock_t7_volume(bad_mount)
            with self.assertRaises((t.SafetyViolationError, t.DriveDisconnectedError)):
                t.revalidate_target_volume(v)

        # Simulated disconnected /Volumes/T7_Missing
        v_missing = make_mock_t7_volume("/Volumes/T7_NOT_MOUNTED_TEST_XYZ")
        with self.assertRaises(t.DriveDisconnectedError):
            t.revalidate_target_volume(v_missing)

        # Simulated symlink escape on test_dir
        v_fake = make_mock_t7_volume("/Volumes/Steam")
        with self.assertRaises((t.SafetyViolationError, t.DriveDisconnectedError)):
            t.revalidate_target_volume(v_fake, test_dir=Path("/tmp/.ssd_purchase_test_escape"))

    def test_usb_ioreg_and_system_profiler_matching(self) -> None:
        mock_ioreg = [
            {
                "USB Product Name": "USB3.1 Hub",
                "USB Vendor Name": "GenesysLogic",
                "idVendor": 0x05E3,
                "idProduct": 0x0626,
                "locationID": 0x00200000,
                "USBSpeed": 4,
                "IORegistryEntryChildren": [
                    {
                        "USB Product Name": "PSSD T7 Shield",
                        "USB Vendor Name": "Samsung",
                        "USB Serial Number": "S6XNNS0T999999",
                        "idVendor": 0x04E8,
                        "idProduct": 0x61FB,
                        "locationID": 0x00210000,
                        "USBSpeed": 5,
                        "IORegistryEntryChildren": [
                            {"BSD Name": "disk7"}
                        ],
                    }
                ],
            }
        ]
        found = t._find_deepest_usb_device_for_bsd(mock_ioreg, "disk7")
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found["USB Product Name"], "PSSD T7 Shield")
        self.assertEqual(t.normalize_hex_id(found["idVendor"]), "0x04e8")
        self.assertEqual(t.normalize_hex_id(found["idProduct"]), "0x61fb")
        self.assertEqual(t.normalize_location_id(found["locationID"]), "0x00210000")

    def test_smart_unavailable_and_available_parsing(self) -> None:
        # 1. Unavailable SMART over USB
        unavail = t.parse_smartctl_json(
            {"smartctl": {"messages": [{"string": "Read NVMe SMART/Health Information failed"}]}},
            exit_code=4,
        )
        self.assertEqual(unavail.status, "UNAVAILABLE")
        self.assertIsNone(unavail.power_on_hours)
        self.assertIsNone(unavail.total_bytes_written)

        # 2. Healthy NVMe SMART
        healthy = t.parse_smartctl_json(
            {
                "model_name": "Samsung Portable SSD T7 Shield",
                "serial_number": "S6XNNS0T999999",
                "smart_status": {"passed": True},
                "nvme_smart_health_information_log": {
                    "critical_warning": 0,
                    "temperature": 36,
                    "percentage_used": 0,
                    "data_units_written": 100,
                    "power_cycles": 3,
                    "power_on_hours": 1,
                    "media_errors": 0,
                },
            },
            exit_code=0,
        )
        self.assertEqual(healthy.status, "AVAILABLE")
        self.assertEqual(healthy.overall_health, "PASSED")
        self.assertEqual(healthy.power_on_hours, 1)
        self.assertEqual(healthy.total_bytes_written, 51_200_000)
        self.assertEqual(healthy.temperature_c, 36)

        # 3. Failing SMART
        failing = t.parse_smartctl_json(
            {
                "smart_status": {"passed": False},
                "nvme_smart_health_information_log": {
                    "critical_warning": 1,
                    "media_errors": 5,
                },
            },
            exit_code=8,
        )
        self.assertEqual(failing.status, "FAILED")

    def test_classification_green_yellow_red(self) -> None:
        # GREEN: T7 Shield 2 TB, 10 Gb/s, good speeds, 12 GiB integrity pass, SMART UNAVAILABLE (explicitly disclosed!)
        vol = make_mock_t7_volume("/Volumes/T7 Shield")
        smart_unavail = t.SmartResult(status="UNAVAILABLE", note="macOS USB limitation")
        perf_good = t.PerfIntegrityResult(
            status="PASS",
            planned_gib=12.0,
            tested_gib=12.0,
            chunks_written=12,
            chunks_verified=12,
            write_avg_mbs=880.0,
            read_avg_mbs=940.0,
            integrity_passed=True,
            wrap_check_passed=True,
            cleanup_ok=True,
            cleanup_note="Removed 12 temporary file(s).",
        )
        a_green = t.assess_purchase_confidence(vol, smart_unavail, perf_good)
        self.assertEqual(a_green.rating, "GREEN")
        self.assertTrue(any("UNAVAILABLE" in d and "NOT verified" in d for d in a_green.disclosures))

        # YELLOW: USB 2.0 cable (480 Mb/s) with low speeds
        vol_usb2 = make_mock_t7_volume("/Volumes/T7 Shield", link_speed="480 Mb/s")
        perf_usb2 = t.PerfIntegrityResult(
            status="PASS",
            planned_gib=12.0,
            tested_gib=3.0,
            chunks_written=3,
            chunks_verified=3,
            write_avg_mbs=38.0,
            read_avg_mbs=41.0,
            integrity_passed=True,
            wrap_check_passed=True,
            cleanup_ok=True,
        )
        a_yellow = t.assess_purchase_confidence(vol_usb2, smart_unavail, perf_usb2)
        self.assertEqual(a_yellow.rating, "YELLOW")
        self.assertTrue(any("cable" in w.lower() for w in a_yellow.warnings))

        # RED: Data corruption
        perf_corrupt = t.PerfIntegrityResult(
            status="FAIL",
            planned_gib=12.0,
            tested_gib=12.0,
            chunks_written=12,
            chunks_verified=4,
            integrity_passed=False,
            io_errors=["Verification failed on chunk_005.bin: crc32c mismatch"],
            cleanup_ok=True,
        )
        a_red_corrupt = t.assess_purchase_confidence(vol, smart_unavail, perf_corrupt)
        self.assertEqual(a_red_corrupt.rating, "RED")

        # RED: Wrong capacity (500 GB sold as 2 TB)
        vol_small = make_mock_t7_volume("/Volumes/T7 Shield", physical_bytes=500_000_000_000)
        a_red_cap = t.assess_purchase_confidence(vol_small, smart_unavail, perf_good)
        self.assertEqual(a_red_cap.rating, "RED")

        # RED: Extremely slow on confirmed 10 Gb/s link (counterfeit flash)
        perf_fake = t.PerfIntegrityResult(
            status="PASS",
            planned_gib=12.0,
            tested_gib=8.0,
            chunks_written=8,
            chunks_verified=8,
            write_avg_mbs=22.0,
            read_avg_mbs=35.0,
            integrity_passed=True,
            wrap_check_passed=True,
            cleanup_ok=True,
        )
        a_red_fake = t.assess_purchase_confidence(vol, smart_unavail, perf_fake)
        self.assertEqual(a_red_fake.rating, "RED")

    def test_fio_end_to_end_write_verify_and_cleanup_in_sandbox(self) -> None:
        """Exercise real fio write, F_NOCACHE header check, read+CRC32C verify, and cleanup in a temp sandbox."""
        with tempfile.TemporaryDirectory(prefix="ssd_sandbox_") as tmpdir:
            existing_file = Path(tmpdir) / "seller_existing_file.txt"
            existing_file.write_text("DO NOT TOUCH THIS", encoding="utf-8")

            vol = make_mock_t7_volume(tmpdir)
            guard = t.ActiveProcessGuard()
            # Run 2 chunks of 16 MiB = 32 MiB real fio write + verify + cleanup
            perf = t.run_perf_and_integrity_test(
                target=vol,
                target_gib=1,  # ignored when chunk_mib=16 -> wait: target_gib*1024/16 would be 64 chunks; pass 32 MiB via direct helper or check
                chunk_mib=512,  # 2 x 512 MiB? Let's keep fast: target_gib=1, chunk_mib=512 -> 2 chunks? Wait: 1 GiB is ~1 second on M1 Pro!
                guard=guard,
                skip_safety_revalidation=True,
            )
            self.assertEqual(perf.status, "PASS", f"Expected PASS, got errors={perf.io_errors}")
            self.assertTrue(perf.integrity_passed)
            self.assertTrue(perf.wrap_check_passed)
            self.assertEqual(perf.chunks_written, 2)
            self.assertEqual(perf.chunks_verified, 2)
            self.assertGreater(perf.write_avg_mbs, 50.0)
            self.assertGreater(perf.read_avg_mbs, 50.0)
            self.assertTrue(perf.cleanup_ok)
            # Verify existing file is completely untouched and no temp dirs remain
            self.assertEqual(existing_file.read_text(encoding="utf-8"), "DO NOT TOUCH THIS")
            leftovers = [p.name for p in Path(tmpdir).iterdir()]
            self.assertEqual(leftovers, ["seller_existing_file.txt"])

    def test_cancellation_cleans_up_temp_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ssd_cancel_") as tmpdir:
            vol = make_mock_t7_volume(tmpdir)
            guard = t.ActiveProcessGuard()

            def _cancel_soon() -> None:
                time.sleep(0.25)
                guard.cancel()

            th = threading.Thread(target=_cancel_soon, daemon=True)
            th.start()
            perf = t.run_perf_and_integrity_test(
                target=vol,
                target_gib=4,
                chunk_mib=256,
                guard=guard,
                skip_safety_revalidation=True,
            )
            th.join(timeout=2)
            self.assertEqual(perf.status, "ABORTED")
            self.assertTrue(perf.cleanup_ok, f"Cleanup failed after cancel: {perf.cleanup_note}")
            self.assertEqual(list(Path(tmpdir).iterdir()), [])

    def test_report_formatting_and_saving(self) -> None:
        vol = make_mock_t7_volume("/Volumes/T7 Shield")
        smart = t.SmartResult(status="UNAVAILABLE", note="macOS USB limitation")
        perf = t.PerfIntegrityResult(
            status="PASS",
            planned_gib=12.0,
            tested_gib=12.0,
            chunks_written=12,
            chunks_verified=12,
            write_avg_mbs=890.0,
            read_avg_mbs=960.0,
            integrity_passed=True,
            wrap_check_passed=True,
            cleanup_ok=True,
            cleanup_note="Removed 12 temporary file(s).",
        )
        assessment = t.assess_purchase_confidence(vol, smart, perf)
        txt = t.format_report_text(
            timestamp_str="2026-12-02 18:05:00",
            host_info={"ProductName": "macOS", "ProductVersion": "26.6.2", "CPU": "Apple M1 Pro"},
            target=vol,
            smart=smart,
            perf=perf,
            assessment=assessment,
            total_elapsed_s=48.0,
            colorize=False,
        )
        self.assertIn("GREEN — Basic purchase checks passed.", txt)
        self.assertIn("UNAVAILABLE", txt)
        self.assertIn("NOT verified", txt)
        self.assertNotIn("\033[", txt)
        # Ensure no fabricated confidence percentage
        self.assertNotRegex(txt, r"confidence:\s*\d+%")

        # Verify actual report saving to local disk
        with tempfile.TemporaryDirectory(prefix="ssd_reports_") as rdir:
            orig_dir = t.REPORTS_DIR
            try:
                t.REPORTS_DIR = Path(rdir)
                txt_path, json_path = t.save_report(
                    report_text=txt,
                    target=vol,
                    smart=smart,
                    perf=perf,
                    assessment=assessment,
                    host_info={"ProductName": "macOS", "ProductVersion": "26.6.2", "CPU": "Apple M1 Pro"},
                    total_elapsed_s=48.0,
                )
                self.assertTrue(txt_path.is_file())
                self.assertTrue(json_path.is_file())
                self.assertIn("GREEN", txt_path.read_text(encoding="utf-8"))
                self.assertIn('"rating": "GREEN"', json_path.read_text(encoding="utf-8"))
            finally:
                t.REPORTS_DIR = orig_dir

    def test_corruption_and_wrap_around_detection(self) -> None:
        """Verify our production fio runner + F_NOCACHE header check catches both bit flips and chunk wrap-around."""
        with tempfile.TemporaryDirectory(prefix="ssd_corrupt_") as tmpdir:
            tdir = Path(tmpdir)
            local_tmp = tdir / "tmp_json"
            local_tmp.mkdir()
            guard = t.ActiveProcessGuard()

            # Write two 16 MiB chunks via production run_fio_chunk
            rc1, _, err1 = t.run_fio_chunk(
                mode="write", test_dir=tdir, filename="chunk_001.bin", chunk_size_mib=16,
                chunk_index=1, total_chunks=2, stage_label="[test]", phase_start_t=time.monotonic(),
                guard=guard, local_tmp_dir=local_tmp,
            )
            self.assertEqual(rc1, 0, err1)
            h1 = t.read_header_sha256_uncached(tdir / "chunk_001.bin")

            rc2, _, err2 = t.run_fio_chunk(
                mode="write", test_dir=tdir, filename="chunk_002.bin", chunk_size_mib=16,
                chunk_index=2, total_chunks=2, stage_label="[test]", phase_start_t=time.monotonic(),
                guard=guard, local_tmp_dir=local_tmp,
            )
            self.assertEqual(rc2, 0, err2)
            h2 = t.read_header_sha256_uncached(tdir / "chunk_002.bin")
            self.assertNotEqual(h1, h2, "Two pseudorandom chunks must have distinct headers")

            # 1) Simulate counterfeit wrap-around (chunk_002 overwrites chunk_001)
            (tdir / "chunk_001_backup.bin").write_bytes((tdir / "chunk_001.bin").read_bytes())
            (tdir / "chunk_001.bin").write_bytes((tdir / "chunk_002.bin").read_bytes())
            self.assertNotEqual(t.read_header_sha256_uncached(tdir / "chunk_001.bin"), h1)

            # 2) Restore chunk_001 and flip 1 byte deep inside payload -> fio verify MUST fail
            (tdir / "chunk_001.bin").write_bytes((tdir / "chunk_001_backup.bin").read_bytes())
            with open(tdir / "chunk_001.bin", "r+b") as fh:
                fh.seek(8 * 1024 * 1024 + 55)
                b = fh.read(1)
                fh.seek(8 * 1024 * 1024 + 55)
                fh.write(bytes([b[0] ^ 0xFF]))
            rc_ver, _, err_ver = t.run_fio_chunk(
                mode="read", test_dir=tdir, filename="chunk_001.bin", chunk_size_mib=16,
                chunk_index=1, total_chunks=1, stage_label="[test]", phase_start_t=time.monotonic(),
                guard=guard, local_tmp_dir=local_tmp,
            )
            self.assertNotEqual(rc_ver, 0, "Expected fio CRC32C verification to fail on flipped byte")
            self.assertIn("crc32c", err_ver.lower())

    def test_no_external_drive_launcher_flow(self) -> None:
        """Run the .command launcher with 'q' stdin to confirm clean offline startup."""
        launcher = str(Path(__file__).resolve().parent / "SSD Purchase Tester.command")
        self.assertTrue(os.path.isfile(launcher) and os.access(launcher, os.X_OK))
        # Run with minimal sterile PATH to prove zero reliance on interactive shell config
        proc = subprocess.run(
            ["/bin/zsh", launcher],
            input="q\n\n",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={"HOME": os.environ["HOME"], "PATH": "/usr/bin:/bin"},
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
        self.assertIn("OFFLINE SSD PURCHASE CONFIDENCE TESTER", proc.stdout)
        self.assertIn("No mounted external physical storage drives were found", proc.stdout)
        self.assertIn("Exited without testing", proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
