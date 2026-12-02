#!/opt/homebrew/bin/python3
"""Offline SSD Purchase Confidence Tester for macOS (Apple Silicon).

Designed for quick, safe, offline evaluation of an external USB SSD (such as a
Samsung T7 Shield 2 TB) in ~2-4 minutes without touching existing files or
modifying partitions/firmware/system settings.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import fcntl
import hashlib
import json
import os
import plistlib
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

# Deterministic absolute tool paths (independent of interactive shell PATH)
DISKUTIL_BIN = "/usr/sbin/diskutil"
SYSTEM_PROFILER_BIN = "/usr/sbin/system_profiler"
IOREG_BIN = "/usr/sbin/ioreg"
SMARTCTL_BIN = "/opt/homebrew/bin/smartctl"
FIO_BIN = "/opt/homebrew/bin/fio"

# Reference specifications for Samsung T7 Shield 2 TB (MU-PE2T0S)
SAMSUNG_VID = "0x04e8"
T7_SHIELD_PID = "0x61fb"
EXPECTED_CAPACITY_TB_DEFAULT = 2.0
BYTES_PER_GB = 1_000_000_000
BYTES_PER_TB = 1_000_000_000_000
BYTES_PER_GIB = 1024**3
BYTES_PER_TIB = 1024**4
BYTES_PER_MIB = 1024**2
BYTES_PER_MB = 1_000_000

# Performance diagnostic guidelines (MB/s decimal) for Samsung T7 Shield on 10 Gbps USB-C
EXPECTED_READ_LOW_MBS = 700.0
EXPECTED_WRITE_LOW_MBS = 700.0
WARN_READ_MBS = 550.0
WARN_WRITE_MBS = 550.0
RED_SPEED_ON_10G_MBS = 100.0

# Test sizing and safety limits
DEFAULT_TARGET_GIB = 12
DEFAULT_CHUNK_MIB = 1024  # 1 GiB chunks (safe for exFAT, APFS, HFS+, FAT32)
MIN_FREE_HEADROOM_GIB = 1.0
ADAPTIVE_WRITE_TIME_CAP_S = 75.0
MIN_ADAPTIVE_CHUNKS = 2
PER_CHUNK_TIMEOUT_S = 120.0
SMARTCTL_TIMEOUT_S = 8.0
SYSTEM_CMD_TIMEOUT_S = 15.0

# macOS F_NOCACHE constant (fcntl.h: #define F_NOCACHE 48)
F_NOCACHE = getattr(fcntl, "F_NOCACHE", 48)

# Apple IOUSBHostFamily USBSpeed enum fallback
IOSPEED_MAP = {
    0: "Unknown",
    1: "12 Mb/s (USB 1.1 Full Speed)",
    2: "1.5 Mb/s (USB 1.0 Low Speed)",
    3: "480 Mb/s (USB 2.0 High Speed)",
    4: "5 Gb/s (USB 3.0 SuperSpeed)",
    5: "10 Gb/s (USB 3.2 Gen 2 SuperSpeed+)",
    6: "20 Gb/s (USB 3.2 Gen 2x2)",
}

SCRIPT_DIR = Path(__file__).resolve().parent
REPORTS_DIR = SCRIPT_DIR / "reports"


class SafetyViolationError(RuntimeError):
    """Raised when a target drive fails external/physical/mount safety checks."""


class DriveDisconnectedError(RuntimeError):
    """Raised when the target external drive disappears or changes mid-test."""


class CancelledError(RuntimeError):
    """Raised when the user interrupts the test."""


@dataclasses.dataclass
class USBInfo:
    vendor_name: str = ""
    product_name: str = ""
    vendor_id: str = ""
    product_id: str = ""
    serial_number: str = ""
    link_speed: str = ""
    location_id: str = ""
    source: str = ""


@dataclasses.dataclass
class ExternalVolume:
    whole_disk_id: str
    volume_disk_id: str
    mount_point: str
    volume_name: str
    media_name: str
    bus_protocol: str
    filesystem: str
    physical_bytes: int
    volume_bytes: int
    free_bytes: int
    volume_uuid: str
    smart_status_diskutil: str
    solid_state: bool | None
    st_dev: int
    usb: USBInfo = dataclasses.field(default_factory=USBInfo)


@dataclasses.dataclass
class SmartResult:
    status: str  # "AVAILABLE", "UNAVAILABLE", "FAILED"
    overall_health: str = "Unavailable"
    percentage_used: int | None = None
    power_on_hours: int | None = None
    total_bytes_written: int | None = None
    power_cycles: int | None = None
    critical_warning: int | None = None
    media_errors: int | None = None
    temperature_c: int | None = None
    model_name: str = ""
    serial_number: str = ""
    firmware_version: str = ""
    note: str = ""
    raw_exit_code: int | None = None


@dataclasses.dataclass
class ChunkMetric:
    index: int
    filename: str
    size_bytes: int
    write_bw_bytes_s: float = 0.0
    write_runtime_ms: int = 0
    read_bw_bytes_s: float = 0.0
    read_runtime_ms: int = 0
    header_sha256: str = ""
    verify_ok: bool = False


@dataclasses.dataclass
class PerfIntegrityResult:
    status: str = "NOT_RUN"  # "PASS", "FAIL", "ABORTED", "SKIPPED"
    planned_gib: float = 0.0
    tested_gib: float = 0.0
    chunk_size_mib: int = DEFAULT_CHUNK_MIB
    chunks_written: int = 0
    chunks_verified: int = 0
    write_avg_mbs: float = 0.0
    write_min_mbs: float = 0.0
    write_max_mbs: float = 0.0
    read_avg_mbs: float = 0.0
    read_min_mbs: float = 0.0
    read_max_mbs: float = 0.0
    integrity_passed: bool = False
    wrap_check_passed: bool = False
    io_errors: list[str] = dataclasses.field(default_factory=list)
    disconnected: bool = False
    adjusted_reason: str = ""
    cleanup_ok: bool = False
    cleanup_note: str = ""
    cache_note: str = (
        "Used fio --direct=1 (macOS F_NOCACHE) and --fsync_on_close=1 to bypass "
        "the macOS RAM buffer cache; drive-internal DRAM/SLC cache still applies."
    )
    chunks: list[ChunkMetric] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class Assessment:
    rating: str  # "GREEN", "YELLOW", "RED"
    headline: str
    reasons: list[str]
    warnings: list[str]
    errors: list[str]
    disclosures: list[str]


# Terminal styling helpers (disabled automatically if stdout is not a TTY)
USE_COLOR = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def green(text: str) -> str:
    return _c("1;32", text)


def yellow(text: str) -> str:
    return _c("1;33", text)


def red(text: str) -> str:
    return _c("1;31", text)


def cyan(text: str) -> str:
    return _c("1;36", text)


def dim(text: str) -> str:
    return _c("2", text)


def bold(text: str) -> str:
    return _c("1", text)


def fmt_elapsed(seconds: float) -> str:
    s = max(0, int(seconds))
    m, sec = divmod(s, 60)
    return f"{m:02d}:{sec:02d}"


def fmt_bytes_both(num_bytes: int) -> str:
    if num_bytes <= 0:
        return "0 B"
    if num_bytes >= BYTES_PER_TB * 0.9:
        return f"{num_bytes / BYTES_PER_TB:.2f} TB ({num_bytes / BYTES_PER_TIB:.2f} TiB)"
    return f"{num_bytes / BYTES_PER_GB:.2f} GB ({num_bytes / BYTES_PER_GIB:.2f} GiB)"


def fmt_speed(mbs: float) -> str:
    if mbs <= 0:
        return "N/A"
    mibs = mbs * BYTES_PER_MB / BYTES_PER_MIB
    return f"{mbs:.0f} MB/s ({mibs:.0f} MiB/s)"


def normalize_hex_id(val: Any) -> str:
    if val is None or val == "":
        return ""
    if isinstance(val, int):
        return f"0x{val:04x}"
    s = str(val).strip().lower()
    m = re.search(r"0x[0-9a-f]+", s)
    if m:
        return f"0x{int(m.group(0), 16):04x}"
    if s.isdigit():
        return f"0x{int(s):04x}"
    return s


def normalize_location_id(val: Any) -> str:
    if val is None or val == "":
        return ""
    if isinstance(val, int):
        return f"0x{val:08x}"
    s = str(val).strip().lower()
    m = re.search(r"0x[0-9a-f]+", s)
    if m:
        return f"0x{int(m.group(0), 16):08x}"
    if s.isdigit():
        return f"0x{int(s):08x}"
    return s


def parse_link_speed_gbps(speed_str: str) -> float | None:
    if not speed_str:
        return None
    s = speed_str.lower()
    m_gb = re.search(r"(\d+(?:\.\d+)?)\s*gb/s", s)
    if m_gb:
        return float(m_gb.group(1))
    m_mb = re.search(r"(\d+(?:\.\d+)?)\s*mb/s", s)
    if m_mb:
        return float(m_mb.group(1)) / 1000.0
    return None


def run_cmd(cmd: list[str], timeout: float = SYSTEM_CMD_TIMEOUT_S) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def diskutil_plist(args: list[str]) -> dict[str, Any]:
    res = run_cmd([DISKUTIL_BIN, *args], timeout=SYSTEM_CMD_TIMEOUT_S)
    if res.returncode != 0 or not res.stdout:
        return {}
    try:
        data = plistlib.loads(res.stdout)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def get_system_summary() -> dict[str, str]:
    info: dict[str, str] = {}
    try:
        res = run_cmd(["/usr/bin/sw_vers"], timeout=5)
        for line in res.stdout.decode("utf-8", errors="replace").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                info[k.strip()] = v.strip()
    except Exception:
        pass
    try:
        res = run_cmd(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], timeout=5)
        info["CPU"] = res.stdout.decode("utf-8", errors="replace").strip()
    except Exception:
        pass
    return info


def check_dependencies() -> dict[str, tuple[bool, str]]:
    checks = {
        "diskutil": DISKUTIL_BIN,
        "system_profiler": SYSTEM_PROFILER_BIN,
        "ioreg": IOREG_BIN,
        "fio": FIO_BIN,
        "smartctl": SMARTCTL_BIN,
    }
    results: dict[str, tuple[bool, str]] = {}
    for name, path in checks.items():
        ok = os.path.isfile(path) and os.access(path, os.X_OK)
        results[name] = (ok, path)
    return results


# --- USB & IORegistry Identification ---

def _flatten_sp_usb_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        flat.append(item)
        children = item.get("_items")
        if isinstance(children, list):
            flat.extend(_flatten_sp_usb_items(children))
    return flat


def query_system_profiler_usb() -> list[dict[str, Any]]:
    """Query macOS USB tree via SPUSBHostDataType (macOS 26+) with SPUSBDataType fallback."""
    for dtype in ("SPUSBHostDataType", "SPUSBDataType"):
        try:
            res = run_cmd([SYSTEM_PROFILER_BIN, dtype, "-json"], timeout=SYSTEM_CMD_TIMEOUT_S)
            if res.returncode != 0 or not res.stdout:
                continue
            data = json.loads(res.stdout.decode("utf-8", errors="replace"))
            roots = data.get(dtype, [])
            if isinstance(roots, list) and roots:
                return _flatten_sp_usb_items(roots)
        except Exception:
            continue
    return []


def _subtree_has_bsd_name(node: Any, bsd_name: str) -> bool:
    if isinstance(node, dict):
        if node.get("BSD Name") == bsd_name:
            return True
        for v in node.values():
            if _subtree_has_bsd_name(v, bsd_name):
                return True
    elif isinstance(node, list):
        for elem in node:
            if _subtree_has_bsd_name(elem, bsd_name):
                return True
    return False


def _find_deepest_usb_device_for_bsd(nodes: list[Any], bsd_name: str) -> dict[str, Any] | None:
    """Find the most specific IOUSBHostDevice node whose subtree contains BSD Name == bsd_name."""
    best: dict[str, Any] | None = None

    def walk(node: Any) -> None:
        nonlocal best
        if isinstance(node, dict):
            is_usb_dev = (
                "idVendor" in node
                and "idProduct" in node
                and ("USB Product Name" in node or "USB Vendor Name" in node or "locationID" in node)
            )
            if is_usb_dev and _subtree_has_bsd_name(node, bsd_name):
                best = node
            for child in node.get("IORegistryEntryChildren", []) or []:
                walk(child)
        elif isinstance(node, list):
            for elem in node:
                walk(elem)

    walk(nodes)
    return best


def find_usb_info_for_disk(whole_disk_id: str, media_name: str = "") -> USBInfo:
    usb = USBInfo()

    # 1. Inspect ioreg IOUSBHostDevice tree to deterministically tie diskN to its USB device
    io_dev: dict[str, Any] | None = None
    try:
        res = run_cmd([IOREG_BIN, "-r", "-c", "IOUSBHostDevice", "-a"], timeout=SYSTEM_CMD_TIMEOUT_S)
        if res.returncode == 0 and res.stdout:
            nodes = plistlib.loads(res.stdout)
            io_dev = _find_deepest_usb_device_for_bsd(nodes, whole_disk_id)
    except Exception:
        io_dev = None

    if io_dev:
        usb.vendor_name = str(io_dev.get("USB Vendor Name", "") or "").strip()
        usb.product_name = str(io_dev.get("USB Product Name", "") or "").strip()
        usb.vendor_id = normalize_hex_id(io_dev.get("idVendor"))
        usb.product_id = normalize_hex_id(io_dev.get("idProduct"))
        serial = str(io_dev.get("USB Serial Number", "") or "").strip()
        if serial and serial.lower() != "not provided":
            usb.serial_number = serial
        usb.location_id = normalize_location_id(io_dev.get("locationID"))
        speed_enum = io_dev.get("USBSpeed")
        if isinstance(speed_enum, int) and speed_enum in IOSPEED_MAP:
            usb.link_speed = IOSPEED_MAP[speed_enum]
        usb.source = "ioreg"

    # 2. Enrich / match with system_profiler SPUSBHostDataType / SPUSBDataType
    sp_items = query_system_profiler_usb()
    matched_sp: dict[str, Any] | None = None

    for item in sp_items:
        loc = normalize_location_id(item.get("USBKeyLocationID") or item.get("location_id"))
        vid = normalize_hex_id(item.get("USBDeviceKeyVendorID") or item.get("vendor_id"))
        pid = normalize_hex_id(item.get("USBDeviceKeyProductID") or item.get("product_id"))
        name = str(item.get("_name", "") or "").strip()

        if usb.location_id and loc and loc == usb.location_id:
            matched_sp = item
            break
        if usb.vendor_id and usb.product_id and vid == usb.vendor_id and pid == usb.product_id:
            matched_sp = item
            break
        if not io_dev and media_name and name and (name.lower() in media_name.lower() or media_name.lower() in name.lower()):
            matched_sp = item

    if matched_sp:
        sp_speed = str(matched_sp.get("USBDeviceKeyLinkSpeed") or matched_sp.get("device_speed") or "").strip()
        if sp_speed:
            usb.link_speed = sp_speed
        sp_vendor = str(matched_sp.get("USBDeviceKeyVendorName") or matched_sp.get("manufacturer") or "").strip()
        if sp_vendor and not usb.vendor_name:
            usb.vendor_name = sp_vendor
        sp_name = str(matched_sp.get("_name", "") or "").strip()
        if sp_name and not usb.product_name:
            usb.product_name = sp_name
        sp_vid = normalize_hex_id(matched_sp.get("USBDeviceKeyVendorID") or matched_sp.get("vendor_id"))
        if sp_vid and not usb.vendor_id:
            usb.vendor_id = sp_vid
        sp_pid = normalize_hex_id(matched_sp.get("USBDeviceKeyProductID") or matched_sp.get("product_id"))
        if sp_pid and not usb.product_id:
            usb.product_id = sp_pid
        sp_serial = str(matched_sp.get("USBDeviceKeySerialNumber") or matched_sp.get("serial_num") or "").strip()
        if sp_serial and sp_serial.lower() != "not provided" and not usb.serial_number:
            usb.serial_number = sp_serial
        sp_loc = normalize_location_id(matched_sp.get("USBKeyLocationID") or matched_sp.get("location_id"))
        if sp_loc and not usb.location_id:
            usb.location_id = sp_loc
        usb.source = f"{usb.source}+system_profiler" if usb.source else "system_profiler"

    return usb


# --- External Physical Disk Discovery & Safety Validation ---

def get_root_devices() -> set[int]:
    devs: set[int] = set()
    for p in ("/", "/Volumes"):
        try:
            devs.add(os.stat(p).st_dev)
        except OSError:
            pass
    return devs


def _is_safe_external_disk_info(disk_info: dict[str, Any]) -> tuple[bool, str]:
    if not disk_info:
        return False, "diskutil returned empty disk metadata"
    if disk_info.get("Internal") is not False:
        return False, "disk is internal or Internal flag is not explicitly False"
    if str(disk_info.get("VirtualOrPhysical", "")).lower() == "virtual":
        return False, "disk is virtual (disk image or RAM disk)"
    if str(disk_info.get("BusProtocol", "")).lower() == "disk image":
        return False, "disk is a Disk Image"
    if disk_info.get("OSInternalMedia") is True:
        return False, "disk is OSInternalMedia"
    dev_id = str(disk_info.get("DeviceIdentifier", ""))
    if dev_id in ("disk0", "disk1", "disk2", "disk3"):
        # Extra belt-and-suspenders: still verify via Internal flag above, but disk0 is always internal on Mac
        if dev_id == "disk0":
            return False, "disk0 is always rejected as internal boot disk"
    return True, "ok"


def discover_external_volumes() -> tuple[list[ExternalVolume], list[str]]:
    """Return (mounted_external_physical_volumes, diagnostic_notes_about_unmounted_external_disks)."""
    ext_phys = diskutil_plist(["list", "-plist", "external", "physical"])
    ext_whole_disks = list(ext_phys.get("WholeDisks") or [])
    if not ext_whole_disks:
        return [], []

    full_list = diskutil_plist(["list", "-plist"])
    all_entries = list(full_list.get("AllDisksAndPartitions") or [])
    root_devs = get_root_devices()

    # Map each external physical whole disk to its info and candidate mounted volumes
    volumes: list[ExternalVolume] = []
    notes: list[str] = []

    for whole_id in ext_whole_disks:
        whole_info = diskutil_plist(["info", "-plist", whole_id])
        safe_disk, reason = _is_safe_external_disk_info(whole_info)
        if not safe_disk:
            notes.append(f"Skipped {whole_id}: {reason}")
            continue

        # Collect candidate volume identifiers belonging to this external physical whole disk:
        # 1) Direct partitions (e.g., exFAT, FAT32, HFS+)
        # 2) APFS synthesized container volumes backed by a partition of whole_id
        candidate_vol_ids: list[str] = []
        for entry in all_entries:
            if entry.get("DeviceIdentifier") == whole_id:
                for part in entry.get("Partitions") or []:
                    pid = part.get("DeviceIdentifier")
                    if pid and part.get("MountPoint"):
                        candidate_vol_ids.append(pid)
            else:
                stores = entry.get("APFSPhysicalStores") or []
                backed_by_whole = any(
                    str(s.get("DeviceIdentifier", "")).startswith(f"{whole_id}s")
                    for s in stores
                )
                if backed_by_whole:
                    for apfs_vol in entry.get("APFSVolumes") or []:
                        vid = apfs_vol.get("DeviceIdentifier")
                        if vid and apfs_vol.get("MountPoint"):
                            candidate_vol_ids.append(vid)

        if not candidate_vol_ids:
            media = whole_info.get("MediaName") or whole_info.get("IORegistryEntryName") or whole_id
            notes.append(
                f"Detected external physical disk {whole_id} ({media}), but it has no mounted volume yet. "
                "Check macOS 'Allow accessory to connect' prompt or Disk Utility."
            )
            continue

        usb_info = find_usb_info_for_disk(
            whole_id, str(whole_info.get("MediaName") or whole_info.get("IORegistryEntryName") or "")
        )

        for vid in candidate_vol_ids:
            vinfo = diskutil_plist(["info", "-plist", vid])
            mount = str(vinfo.get("MountPoint") or "")
            if not mount.startswith("/Volumes/") or mount == "/Volumes/":
                notes.append(f"Skipped {vid}: mount point '{mount}' is not under /Volumes/")
                continue
            if vinfo.get("Internal") is not False:
                notes.append(f"Skipped {vid}: volume reported Internal={vinfo.get('Internal')}")
                continue
            if str(vinfo.get("BusProtocol", "")).lower() == "disk image":
                notes.append(f"Skipped {vid}: Disk Image")
                continue
            if vinfo.get("WritableVolume") is False or vinfo.get("Writable") is False:
                notes.append(f"Skipped {vid} ({mount}): volume is read-only")
                continue
            try:
                if not os.path.ismount(mount):
                    notes.append(f"Skipped {vid} ({mount}): not an active mount point")
                    continue
                st = os.stat(mount)
                if st.st_dev in root_devs:
                    notes.append(f"Skipped {vid} ({mount}): shares device ID with internal root filesystem")
                    continue
                stvfs = os.statvfs(mount)
                free_bytes = stvfs.f_bavail * stvfs.f_frsize
            except OSError as exc:
                notes.append(f"Skipped {vid} ({mount}): stat failed ({exc})")
                continue

            phys_bytes = int(whole_info.get("TotalSize") or whole_info.get("Size") or 0)
            vol_bytes = int(vinfo.get("TotalSize") or vinfo.get("VolumeSize") or 0)
            fs_name = str(
                vinfo.get("FilesystemName")
                or vinfo.get("FilesystemUserVisibleName")
                or vinfo.get("FilesystemType")
                or "Unknown"
            )
            media_name = str(
                whole_info.get("MediaName")
                or whole_info.get("IORegistryEntryName")
                or vinfo.get("MediaName")
                or "Unknown External Drive"
            ).strip()
            vol_name = str(vinfo.get("VolumeName") or Path(mount).name)
            bus_proto = str(whole_info.get("BusProtocol") or vinfo.get("BusProtocol") or "Unknown")
            vol_uuid = str(vinfo.get("VolumeUUID") or "")
            smart_stat = str(whole_info.get("SMARTStatus") or "Not Supported")
            solid_state = whole_info.get("SolidState")
            if not isinstance(solid_state, bool):
                solid_state = None

            volumes.append(
                ExternalVolume(
                    whole_disk_id=whole_id,
                    volume_disk_id=vid,
                    mount_point=mount,
                    volume_name=vol_name,
                    media_name=media_name,
                    bus_protocol=bus_proto,
                    filesystem=fs_name,
                    physical_bytes=phys_bytes,
                    volume_bytes=vol_bytes,
                    free_bytes=free_bytes,
                    volume_uuid=vol_uuid,
                    smart_status_diskutil=smart_stat,
                    solid_state=solid_state,
                    st_dev=st.st_dev,
                    usb=usb_info,
                )
            )

    return volumes, notes


def revalidate_target_volume(target: ExternalVolume, test_dir: Path | None = None) -> None:
    """Ironclad runtime check before any write, read, or cleanup on the target volume."""
    mount = target.mount_point
    if not mount or not mount.startswith("/Volumes/") or mount == "/Volumes/":
        raise SafetyViolationError(f"Refusing invalid mount point: {mount!r}")

    if not os.path.isdir(mount) or not os.path.ismount(mount):
        raise DriveDisconnectedError(f"Target volume is no longer mounted at {mount}")

    try:
        st = os.stat(mount)
    except OSError as exc:
        raise DriveDisconnectedError(f"Cannot stat target mount {mount}: {exc}") from exc

    root_devs = get_root_devices()
    if st.st_dev in root_devs:
        raise SafetyViolationError(
            f"SAFETY STOP: {mount} resolves to internal root filesystem (st_dev={st.st_dev})!"
        )
    if st.st_dev != target.st_dev:
        raise DriveDisconnectedError(
            f"Target mount device ID changed ({target.st_dev} -> {st.st_dev}); drive may have reconnected."
        )

    vinfo = diskutil_plist(["info", "-plist", target.volume_disk_id])
    if not vinfo:
        raise DriveDisconnectedError(f"Volume {target.volume_disk_id} is no longer visible to diskutil.")
    if vinfo.get("Internal") is not False:
        raise SafetyViolationError(f"SAFETY STOP: {target.volume_disk_id} is not external!")
    if str(vinfo.get("MountPoint") or "") != mount:
        raise DriveDisconnectedError(
            f"Mount point for {target.volume_disk_id} changed from {mount} to {vinfo.get('MountPoint')!r}."
        )
    if target.volume_uuid and str(vinfo.get("VolumeUUID") or "") not in ("", target.volume_uuid):
        raise DriveDisconnectedError("Volume UUID changed unexpectedly.")

    if test_dir is not None:
        real_mount = os.path.realpath(mount)
        real_dir = os.path.realpath(str(test_dir))
        if not real_dir.startswith(real_mount + os.sep):
            raise SafetyViolationError(
                f"SAFETY STOP: test directory {real_dir} is outside target mount {real_mount}!"
            )
        if not test_dir.name.startswith(".ssd_purchase_test_"):
            raise SafetyViolationError(
                f"SAFETY STOP: refusing to operate on non-test directory {test_dir.name!r}!"
            )


# --- Stage 2: SMART / Health Diagnostics ---

def parse_smartctl_json(data: dict[str, Any], exit_code: int) -> SmartResult:
    """Parse smartctl -i -H -A -j JSON output into a structured SmartResult."""
    res = SmartResult(status="UNAVAILABLE", raw_exit_code=exit_code)
    res.model_name = str(data.get("model_name") or "").strip()
    res.serial_number = str(data.get("serial_number") or "").strip()
    res.firmware_version = str(data.get("firmware_version") or "").strip()

    nvme_log = data.get("nvme_smart_health_information_log")
    ata_table = data.get("ata_smart_attributes", {}).get("table") if isinstance(data.get("ata_smart_attributes"), dict) else None
    smart_status = data.get("smart_status") if isinstance(data.get("smart_status"), dict) else None

    has_health = False

    if smart_status and "passed" in smart_status:
        has_health = True
        res.overall_health = "PASSED" if smart_status["passed"] else "FAILED"

    if isinstance(nvme_log, dict) and nvme_log:
        has_health = True
        if "percentage_used" in nvme_log:
            res.percentage_used = int(nvme_log["percentage_used"])
        if "power_on_hours" in nvme_log:
            res.power_on_hours = int(nvme_log["power_on_hours"])
        if "data_units_written" in nvme_log:
            # NVMe spec: 1 data unit = 1000 * 512 bytes = 512,000 bytes
            res.total_bytes_written = int(nvme_log["data_units_written"]) * 512_000
        if "power_cycles" in nvme_log:
            res.power_cycles = int(nvme_log["power_cycles"])
        if "critical_warning" in nvme_log:
            res.critical_warning = int(nvme_log["critical_warning"])
        if "media_errors" in nvme_log:
            res.media_errors = int(nvme_log["media_errors"])
        if "temperature" in nvme_log:
            res.temperature_c = int(nvme_log["temperature"])

    if isinstance(ata_table, list) and ata_table:
        has_health = True
        for attr in ata_table:
            if not isinstance(attr, dict):
                continue
            aid = attr.get("id")
            raw_val = attr.get("raw", {}).get("value") if isinstance(attr.get("raw"), dict) else None
            if not isinstance(raw_val, int):
                continue
            if aid == 9 and res.power_on_hours is None:
                res.power_on_hours = raw_val
            elif aid == 12 and res.power_cycles is None:
                res.power_cycles = raw_val
            elif aid in (190, 194) and res.temperature_c is None:
                res.temperature_c = raw_val & 0xFF
            elif aid in (187, 198, 199) and res.media_errors is None:
                res.media_errors = raw_val

    if has_health:
        if res.overall_health == "FAILED" or (res.critical_warning or 0) > 0 or (res.media_errors or 0) > 0:
            res.status = "FAILED"
        else:
            res.status = "AVAILABLE"
        return res

    # Extract concise diagnostic reason from smartctl messages
    msgs = []
    for m in (data.get("smartctl", {}).get("messages") or []):
        if isinstance(m, dict) and m.get("string"):
            msgs.append(str(m["string"]).strip())
    res.status = "UNAVAILABLE"
    res.note = "; ".join(msgs[:2]) if msgs else (
        "SMART telemetry is not exposed over USB by macOS for this device."
    )
    return res


def run_smart_check(target: ExternalVolume) -> SmartResult:
    if not os.path.isfile(SMARTCTL_BIN):
        return SmartResult(
            status="UNAVAILABLE",
            note="smartctl is not installed.",
        )

    dev_path = f"/dev/{target.whole_disk_id}"
    try:
        proc = run_cmd([SMARTCTL_BIN, "-i", "-H", "-A", "-j", dev_path], timeout=SMARTCTL_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return SmartResult(
            status="UNAVAILABLE",
            note=f"smartctl timed out after {SMARTCTL_TIMEOUT_S:.0f}s (USB bridge does not respond to SMART pass-through).",
        )
    except Exception as exc:
        return SmartResult(status="UNAVAILABLE", note=f"smartctl invocation error: {exc}")

    try:
        data = json.loads(proc.stdout.decode("utf-8", errors="replace"))
    except Exception:
        return SmartResult(
            status="UNAVAILABLE",
            raw_exit_code=proc.returncode,
            note="SMART telemetry unavailable over USB on macOS (non-JSON/unsupported response).",
        )

    parsed = parse_smartctl_json(data, proc.returncode)
    if parsed.status == "UNAVAILABLE":
        parsed.note = (
            "macOS does not natively expose NVMe SMART over USB for ASMedia/USB bridges "
            "(such as Samsung T7 Shield). Seller's 0-hour / 0-GB-written claim cannot be verified on this MacBook."
        )
    return parsed


# --- Stage 3 & 4: fio Performance & Data Integrity ---

def read_header_sha256_uncached(filepath: Path, num_bytes: int = 4096) -> str:
    """Read the first num_bytes of filepath with macOS F_NOCACHE and return SHA-256 hex digest."""
    fd = os.open(str(filepath), os.O_RDONLY)
    try:
        try:
            fcntl.fcntl(fd, F_NOCACHE, 1)
        except OSError:
            pass
        buf = os.read(fd, num_bytes)
        if len(buf) < num_bytes:
            raise OSError(f"Short header read on {filepath.name}: got {len(buf)} bytes, expected {num_bytes}")
        return hashlib.sha256(buf).hexdigest()
    finally:
        os.close(fd)


class ActiveProcessGuard:
    """Tracks the active subprocess and cancellation flag for clean Ctrl+C cleanup."""

    def __init__(self) -> None:
        self.cancelled = False
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None

    def set_proc(self, proc: subprocess.Popen[bytes] | None) -> None:
        with self._lock:
            self._proc = proc
            if self.cancelled and proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass

    def cancel(self) -> None:
        with self._lock:
            self.cancelled = True
            if self._proc is not None and self._proc.poll() is None:
                try:
                    self._proc.terminate()
                except OSError:
                    pass


def _parse_fio_eta_chunk(chunk_text: str) -> tuple[float | None, str]:
    """Extract (percent, speed_str) from a fio ETA update fragment if present."""
    pct: float | None = None
    m_pct = re.search(r"\[(\d+(?:\.\d+)?)%\]", chunk_text)
    if m_pct:
        try:
            pct = float(m_pct.group(1))
        except ValueError:
            pct = None
    speed = ""
    m_spd = re.search(r"\[[rw]=([^\]]+/s)\]", chunk_text)
    if m_spd:
        speed = m_spd.group(1)
    return pct, speed


def run_fio_chunk(
    *,
    mode: str,  # "write" or "read"
    test_dir: Path,
    filename: str,
    chunk_size_mib: int,
    chunk_index: int,
    total_chunks: int,
    stage_label: str,
    phase_start_t: float,
    guard: ActiveProcessGuard,
    local_tmp_dir: Path,
) -> tuple[int, dict[str, Any], str]:
    """Run one fio write or read+verify chunk with live progress and timeout."""
    if guard.cancelled:
        raise CancelledError("Cancelled by user")

    json_out = local_tmp_dir / f"fio_{mode}_{chunk_index:03d}.json"
    if json_out.exists():
        json_out.unlink()

    cmd = [
        FIO_BIN,
        f"--name={mode}_c{chunk_index:03d}",
        f"--directory={test_dir}",
        f"--filename={filename}",
        f"--rw={mode}",
        "--bs=4m",
        f"--size={chunk_size_mib}m",
        "--ioengine=psync",
        "--direct=1",
        "--verify=crc32c",
        "--exitall_on_error=1",
        "--eta=always",
        "--eta-interval=1",
        f"--output={json_out}",
        "--output-format=json",
    ]
    if mode == "write":
        cmd.extend([
            "--fallocate=none",
            "--do_verify=0",
            "--verify_state_save=0",
            "--refill_buffers=1",
            "--randrepeat=0",
            "--fsync_on_close=1",
        ])
    else:
        cmd.extend([
            "--verify_only=1",
            "--verify_fatal=1",
            "--verify_state_save=0",
        ])

    proc = subprocess.Popen(
        cmd,
        cwd=str(local_tmp_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    guard.set_proc(proc)

    stderr_chunks: list[bytes] = []

    def _drain_stderr() -> None:
        if proc.stderr is None:
            return
        while True:
            data = proc.stderr.read(4096)
            if not data:
                break
            stderr_chunks.append(data)

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()

    live_speed = ""
    chunk_pct = 0.0
    last_print = 0.0
    chunk_start_t = time.monotonic()

    def _render_progress() -> None:
        overall_done = (chunk_index - 1) + (chunk_pct / 100.0)
        overall_pct = min(99.9, (overall_done / max(1, total_chunks)) * 100.0)
        done_gib = overall_done * (chunk_size_mib / 1024.0)
        tot_gib = total_chunks * (chunk_size_mib / 1024.0)
        elapsed = fmt_elapsed(time.monotonic() - phase_start_t)
        spd_part = f" | {live_speed}" if live_speed else ""
        line = (
            f"\r{stage_label} {overall_pct:5.1f}% "
            f"({done_gib:.1f}/{tot_gib:.1f} GiB){spd_part} | {elapsed} elapsed   "
        )
        sys.stdout.write(line)
        sys.stdout.flush()

    _render_progress()

    # Stream stdout bytes incrementally to catch fio's \r ETA progress updates
    buf = b""
    timed_out = False
    try:
        assert proc.stdout is not None
        os.set_blocking(proc.stdout.fileno(), False)
        while True:
            if guard.cancelled:
                proc.terminate()
                break
            if time.monotonic() - chunk_start_t > PER_CHUNK_TIMEOUT_S:
                timed_out = True
                proc.kill()
                break
            try:
                data = proc.stdout.read(4096)
            except BlockingIOError:
                data = None
            if data:
                buf += data
                while b"\r" in buf or b"\n" in buf:
                    idx_r = buf.find(b"\r")
                    idx_n = buf.find(b"\n")
                    cuts = [i for i in (idx_r, idx_n) if i != -1]
                    cut = min(cuts)
                    part = buf[:cut].decode("utf-8", errors="replace")
                    buf = buf[cut + 1 :]
                    p, spd = _parse_fio_eta_chunk(part)
                    if p is not None:
                        chunk_pct = p
                    if spd:
                        live_speed = spd
            now = time.monotonic()
            if now - last_print >= 0.35:
                _render_progress()
                last_print = now
            if proc.poll() is not None:
                break
            time.sleep(0.1)
    finally:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        guard.set_proc(None)
        stderr_thread.join(timeout=2)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except OSError:
                pass

    if guard.cancelled:
        raise CancelledError("Cancelled by user")

    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
    if timed_out:
        return 124, {}, f"Timed out after {PER_CHUNK_TIMEOUT_S:.0f}s on {filename} (possible severe stall or disconnect)"

    parsed: dict[str, Any] = {}
    if json_out.exists():
        try:
            parsed = json.loads(json_out.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            parsed = {}
        try:
            json_out.unlink()
        except OSError:
            pass

    return proc.returncode, parsed, stderr_text


def cleanup_test_files(
    target: ExternalVolume,
    test_dir: Path | None,
    created_files: list[str],
    skip_revalidation: bool = False,
) -> tuple[bool, str]:
    """Delete ONLY files created by this test inside our unique test directory."""
    if test_dir is None:
        return True, "No temporary test directory was created."

    if not skip_revalidation:
        try:
            revalidate_target_volume(target, test_dir=test_dir)
        except DriveDisconnectedError as exc:
            return False, f"Could not clean up because drive disconnected ({exc})."
        except SafetyViolationError as exc:
            return False, f"Cleanup aborted by safety check: {exc}"

    errors: list[str] = []
    removed_count = 0
    for fname in created_files:
        fpath = test_dir / fname
        try:
            if fpath.exists():
                fpath.unlink()
                removed_count += 1
        except OSError as exc:
            errors.append(f"failed to remove {fname}: {exc}")

    try:
        if test_dir.exists():
            test_dir.rmdir()
    except OSError as exc:
        errors.append(f"failed to remove directory {test_dir.name}: {exc}")

    if errors:
        return False, "; ".join(errors)
    return True, f"Removed {removed_count} temporary file(s) and directory {test_dir.name}."


def run_perf_and_integrity_test(
    target: ExternalVolume,
    target_gib: int,
    chunk_mib: int,
    guard: ActiveProcessGuard,
    skip_safety_revalidation: bool = False,
) -> PerfIntegrityResult:
    """Execute Stage 3 (Write) and Stage 4 (Read + Verify) with cleanup."""
    result = PerfIntegrityResult(chunk_size_mib=chunk_mib)

    # Determine safe chunk count based on free space
    if skip_safety_revalidation:
        stvfs = os.statvfs(target.mount_point)
        free_bytes = stvfs.f_bavail * stvfs.f_frsize
    else:
        revalidate_target_volume(target)
        stvfs = os.statvfs(target.mount_point)
        free_bytes = stvfs.f_bavail * stvfs.f_frsize

    usable_bytes = max(0, free_bytes - int(MIN_FREE_HEADROOM_GIB * BYTES_PER_GIB))
    chunk_bytes = chunk_mib * BYTES_PER_MIB
    max_chunks_by_space = usable_bytes // chunk_bytes
    target_chunks = max(1, int(round((target_gib * 1024) / chunk_mib)))

    if max_chunks_by_space < 1:
        result.status = "FAIL"
        result.io_errors.append(
            f"Insufficient free space ({fmt_bytes_both(free_bytes)} available; need > "
            f"{(chunk_mib / 1024.0) + MIN_FREE_HEADROOM_GIB:.1f} GiB free)."
        )
        return result

    if max_chunks_by_space < target_chunks:
        target_chunks = int(max_chunks_by_space)
        result.adjusted_reason = (
            f"Reduced planned test size from {target_gib} GiB to "
            f"{target_chunks * chunk_mib / 1024.0:.1f} GiB due to available free space."
        )

    result.planned_gib = target_chunks * chunk_mib / 1024.0

    # Create uniquely named test directory on target volume
    run_tag = f"{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    test_dir = Path(target.mount_point) / f".ssd_purchase_test_{run_tag}"
    created_files: list[str] = []
    local_tmp_dir = Path(tempfile.mkdtemp(prefix="ssd_tester_fio_"))

    try:
        if not skip_safety_revalidation:
            revalidate_target_volume(target)
        os.mkdir(test_dir, 0o700)
        if not skip_safety_revalidation:
            revalidate_target_volume(target, test_dir=test_dir)

        # --- Stage 3: Sequential Write ---
        write_start_t = time.monotonic()
        write_label = "[3/5] Writing test data..."
        chunks: list[ChunkMetric] = []

        for idx in range(1, target_chunks + 1):
            if guard.cancelled:
                raise CancelledError("Cancelled by user")
            if not skip_safety_revalidation:
                revalidate_target_volume(target, test_dir=test_dir)

            fname = f"chunk_{idx:03d}.bin"
            created_files.append(fname)

            rc, parsed, stderr_txt = run_fio_chunk(
                mode="write",
                test_dir=test_dir,
                filename=fname,
                chunk_size_mib=chunk_mib,
                chunk_index=idx,
                total_chunks=target_chunks,
                stage_label=write_label,
                phase_start_t=write_start_t,
                guard=guard,
                local_tmp_dir=local_tmp_dir,
            )

            if not skip_safety_revalidation:
                revalidate_target_volume(target, test_dir=test_dir)

            if rc != 0:
                err_msg = stderr_txt.splitlines()[0] if stderr_txt else f"fio write exited with code {rc}"
                result.io_errors.append(f"Write failed on {fname}: {err_msg}")
                result.status = "FAIL"
                sys.stdout.write(f"\r{write_label} {red('FAIL')} ({err_msg})\n")
                sys.stdout.flush()
                return result

            job = (parsed.get("jobs") or [{}])[0]
            if job.get("error", 0) != 0:
                result.io_errors.append(f"fio reported write error={job.get('error')} on {fname}")
                result.status = "FAIL"
                sys.stdout.write(f"\r{write_label} {red('FAIL')} (I/O error {job.get('error')})\n")
                sys.stdout.flush()
                return result

            wstat = job.get("write", {})
            io_bytes = int(wstat.get("io_bytes") or 0)
            bw_bytes = float(wstat.get("bw_bytes") or 0.0)
            runtime_ms = int(wstat.get("runtime") or 0)
            if io_bytes != chunk_bytes:
                result.io_errors.append(
                    f"Short write on {fname}: wrote {io_bytes} bytes, expected {chunk_bytes}"
                )
                result.status = "FAIL"
                sys.stdout.write(f"\r{write_label} {red('FAIL')} (short write)\n")
                sys.stdout.flush()
                return result

            # Record unique first-4KiB SHA-256 fingerprint to detect cross-chunk wrap-around
            hdr_hash = read_header_sha256_uncached(test_dir / fname)
            chunks.append(
                ChunkMetric(
                    index=idx,
                    filename=fname,
                    size_bytes=io_bytes,
                    write_bw_bytes_s=bw_bytes,
                    write_runtime_ms=runtime_ms,
                    header_sha256=hdr_hash,
                )
            )
            result.chunks_written = len(chunks)

            # Adaptive time cap for slow USB 2.0 cables or slow drives
            write_elapsed = time.monotonic() - write_start_t
            if (
                idx < target_chunks
                and idx >= MIN_ADAPTIVE_CHUNKS
                and write_elapsed >= ADAPTIVE_WRITE_TIME_CAP_S
            ):
                actual_gib = idx * chunk_mib / 1024.0
                result.adjusted_reason = (
                    f"Adjusted test size from {result.planned_gib:.1f} GiB to {actual_gib:.1f} GiB "
                    f"after {write_elapsed:.0f}s of writing to stay within the 5-minute time budget."
                )
                break

        write_speeds_mbs = [c.write_bw_bytes_s / BYTES_PER_MB for c in chunks if c.write_bw_bytes_s > 0]
        total_write_bytes = sum(c.size_bytes for c in chunks)
        total_write_ms = sum(c.write_runtime_ms for c in chunks)
        if total_write_ms > 0:
            result.write_avg_mbs = (total_write_bytes / (total_write_ms / 1000.0)) / BYTES_PER_MB
        elif write_speeds_mbs:
            result.write_avg_mbs = sum(write_speeds_mbs) / len(write_speeds_mbs)
        if write_speeds_mbs:
            result.write_min_mbs = min(write_speeds_mbs)
            result.write_max_mbs = max(write_speeds_mbs)

        result.tested_gib = total_write_bytes / BYTES_PER_GIB
        write_elapsed_str = fmt_elapsed(time.monotonic() - write_start_t)
        sys.stdout.write(
            f"\r{write_label} {green('PASS')} "
            f"({result.tested_gib:.1f} GiB @ {result.write_avg_mbs:.0f} MB/s avg, {write_elapsed_str})      \n"
        )
        sys.stdout.flush()

        # --- Stage 4: Sequential Read & Data Integrity Verification ---
        read_start_t = time.monotonic()
        read_label = "[4/5] Reading and verifying test data..."
        wrap_ok = True
        total_to_verify = len(chunks)

        for pos, chunk in enumerate(chunks, start=1):
            if guard.cancelled:
                raise CancelledError("Cancelled by user")
            if not skip_safety_revalidation:
                revalidate_target_volume(target, test_dir=test_dir)

            # 1) Cross-chunk wrap-around fingerprint verification (uncached F_NOCACHE)
            try:
                actual_hdr_hash = read_header_sha256_uncached(test_dir / chunk.filename)
            except OSError as exc:
                result.io_errors.append(f"Read error checking header of {chunk.filename}: {exc}")
                result.status = "FAIL"
                sys.stdout.write(f"\r{read_label} {red('FAIL')} (read error on {chunk.filename})\n")
                sys.stdout.flush()
                return result

            if actual_hdr_hash != chunk.header_sha256:
                wrap_ok = False
                result.io_errors.append(
                    f"Data corruption / wrap-around detected on {chunk.filename}: "
                    "file header no longer matches what was written!"
                )
                result.status = "FAIL"
                sys.stdout.write(
                    f"\r{read_label} {red('FAIL')} (CORRUPTION / WRAP-AROUND on {chunk.filename})      \n"
                )
                sys.stdout.flush()
                return result

            # 2) Full uncached fio CRC32C block-by-block verification
            rc, parsed, stderr_txt = run_fio_chunk(
                mode="read",
                test_dir=test_dir,
                filename=chunk.filename,
                chunk_size_mib=chunk_mib,
                chunk_index=pos,
                total_chunks=total_to_verify,
                stage_label=read_label,
                phase_start_t=read_start_t,
                guard=guard,
                local_tmp_dir=local_tmp_dir,
            )

            if not skip_safety_revalidation:
                revalidate_target_volume(target, test_dir=test_dir)

            if rc != 0:
                err_msg = stderr_txt.splitlines()[0] if stderr_txt else f"fio verify exited with code {rc}"
                result.io_errors.append(f"Verification failed on {chunk.filename}: {err_msg}")
                result.status = "FAIL"
                sys.stdout.write(f"\r{read_label} {red('FAIL')} ({err_msg})      \n")
                sys.stdout.flush()
                return result

            job = (parsed.get("jobs") or [{}])[0]
            if job.get("error", 0) != 0:
                result.io_errors.append(f"fio reported read/verify error={job.get('error')} on {chunk.filename}")
                result.status = "FAIL"
                sys.stdout.write(f"\r{read_label} {red('FAIL')} (verify error {job.get('error')})      \n")
                sys.stdout.flush()
                return result

            rstat = job.get("read", {})
            io_bytes = int(rstat.get("io_bytes") or 0)
            bw_bytes = float(rstat.get("bw_bytes") or 0.0)
            runtime_ms = int(rstat.get("runtime") or 0)
            if io_bytes != chunk.size_bytes:
                result.io_errors.append(
                    f"Short read on {chunk.filename}: read {io_bytes} bytes, expected {chunk.size_bytes}"
                )
                result.status = "FAIL"
                sys.stdout.write(f"\r{read_label} {red('FAIL')} (short read)      \n")
                sys.stdout.flush()
                return result

            chunk.read_bw_bytes_s = bw_bytes
            chunk.read_runtime_ms = runtime_ms
            chunk.verify_ok = True
            result.chunks_verified = pos

        read_speeds_mbs = [c.read_bw_bytes_s / BYTES_PER_MB for c in chunks if c.read_bw_bytes_s > 0]
        total_read_bytes = sum(c.size_bytes for c in chunks)
        total_read_ms = sum(c.read_runtime_ms for c in chunks)
        if total_read_ms > 0:
            result.read_avg_mbs = (total_read_bytes / (total_read_ms / 1000.0)) / BYTES_PER_MB
        elif read_speeds_mbs:
            result.read_avg_mbs = sum(read_speeds_mbs) / len(read_speeds_mbs)
        if read_speeds_mbs:
            result.read_min_mbs = min(read_speeds_mbs)
            result.read_max_mbs = max(read_speeds_mbs)

        result.wrap_check_passed = wrap_ok
        result.integrity_passed = wrap_ok and (result.chunks_verified == result.chunks_written > 0)
        result.chunks = chunks
        result.status = "PASS" if result.integrity_passed else "FAIL"

        read_elapsed_str = fmt_elapsed(time.monotonic() - read_start_t)
        sys.stdout.write(
            f"\r{read_label} {green('PASS')} "
            f"({result.tested_gib:.1f} GiB verified @ {result.read_avg_mbs:.0f} MB/s avg, {read_elapsed_str})      \n"
        )
        sys.stdout.flush()
        return result

    except DriveDisconnectedError as exc:
        result.disconnected = True
        result.status = "FAIL"
        result.io_errors.append(f"Unexpected drive disconnection: {exc}")
        sys.stdout.write(f"\n{red('ERROR: Drive disconnected unexpectedly!')} ({exc})\n")
        sys.stdout.flush()
        return result
    except SafetyViolationError as exc:
        result.status = "FAIL"
        result.io_errors.append(str(exc))
        sys.stdout.write(f"\n{red('SAFETY ABORT:')} {exc}\n")
        sys.stdout.flush()
        return result
    except CancelledError:
        result.status = "ABORTED"
        result.io_errors.append("Test was cancelled by user before completion.")
        sys.stdout.write(f"\n{yellow('Test cancelled by user — cleaning up temporary files...')}\n")
        sys.stdout.flush()
        return result
    finally:
        # Always attempt safe cleanup of temporary files we created
        ok, note = cleanup_test_files(
            target,
            test_dir,
            created_files,
            skip_revalidation=skip_safety_revalidation,
        )
        result.cleanup_ok = ok
        result.cleanup_note = note
        # Remove local /tmp fio json folder
        try:
            for p in local_tmp_dir.iterdir():
                p.unlink(missing_ok=True)
            local_tmp_dir.rmdir()
        except OSError:
            pass


# --- Assessment & Report Formatting ---

def assess_purchase_confidence(
    target: ExternalVolume,
    smart: SmartResult,
    perf: PerfIntegrityResult,
    expected_tb: float = EXPECTED_CAPACITY_TB_DEFAULT,
    check_samsung_t7_shield: bool = True,
) -> Assessment:
    """Classify the test outcome strictly into GREEN, YELLOW, or RED."""
    errors: list[str] = []
    warnings: list[str] = []
    reasons: list[str] = []
    disclosures: list[str] = []

    # 1. Identity & Capacity checks
    if expected_tb > 0 and target.physical_bytes > 0:
        low_b = expected_tb * BYTES_PER_TB * 0.94  # ~1.88 TB for 2 TB
        high_b = expected_tb * BYTES_PER_TB * 1.06  # ~2.12 TB for 2 TB
        if target.physical_bytes < low_b:
            errors.append(
                f"Reported physical capacity ({fmt_bytes_both(target.physical_bytes)}) is substantially "
                f"smaller than expected for a {expected_tb:.0f} TB SSD (~1.82 TiB)."
            )
        elif target.physical_bytes > high_b:
            warnings.append(
                f"Reported physical capacity ({fmt_bytes_both(target.physical_bytes)}) differs from "
                f"expected {expected_tb:.0f} TB."
            )
        else:
            reasons.append(f"Reported physical capacity matches a {expected_tb:.0f} TB drive ({fmt_bytes_both(target.physical_bytes)}).")

    if check_samsung_t7_shield:
        vid_ok = target.usb.vendor_id == SAMSUNG_VID
        pid_ok = target.usb.product_id == T7_SHIELD_PID
        name_blob = f"{target.media_name} {target.usb.product_name} {target.usb.vendor_name}".lower()
        name_ok = "t7 shield" in name_blob or ("samsung" in name_blob and "t7" in name_blob)
        if vid_ok and pid_ok:
            reasons.append("USB identity matches Samsung T7 Shield (VID 0x04e8, PID 0x61fb).")
        elif name_ok:
            reasons.append("Device name matches Samsung T7 Shield.")
        else:
            warnings.append(
                f"USB/device identity ('{target.usb.vendor_name or target.media_name}', "
                f"VID={target.usb.vendor_id or 'N/A'}, PID={target.usb.product_id or 'N/A'}) "
                "does not match known Samsung T7 Shield descriptors (VID 0x04e8, PID 0x61fb)."
            )
        disclosures.append(
            "Matching USB/model identity strings and reported capacity do NOT conclusively prove "
            "authenticity (firmware descriptors can be spoofed)."
        )

    # USB Link speed check
    link_gbps = parse_link_speed_gbps(target.usb.link_speed)
    if link_gbps is not None:
        if link_gbps < 1.0:
            warnings.append(
                f"Connected at USB 2.0 speed ({target.usb.link_speed}). "
                "This severely caps speed (~35-45 MB/s). Try a 10 Gbps USB-C data cable and plug directly into the MacBook."
            )
        elif link_gbps < 9.0:
            warnings.append(
                f"Connected at {target.usb.link_speed} instead of 10 Gb/s (USB 3.2 Gen 2). "
                "Try the original Samsung USB-C cable or another MacBook USB-C port."
            )
        else:
            reasons.append(f"USB link negotiated at full {target.usb.link_speed} (USB 3.2 Gen 2).")
    else:
        warnings.append("Could not determine negotiated USB link speed.")

    # 2. Health / SMART checks
    if smart.status == "FAILED":
        errors.append(
            f"SMART health reported a failure/warning (overall={smart.overall_health}, "
            f"critical_warning={smart.critical_warning}, media_errors={smart.media_errors})."
        )
    elif smart.status == "AVAILABLE":
        reasons.append(f"SMART health status: {smart.overall_health}.")
        if smart.percentage_used is not None and smart.percentage_used >= 10:
            warnings.append(f"SMART percentage used is {smart.percentage_used}% (not a brand-new drive).")
        if smart.power_on_hours is not None and smart.power_on_hours > 24:
            warnings.append(
                f"SMART reports {smart.power_on_hours} power-on hours, which conflicts with an 'unused / 0 hours' claim."
            )
        if smart.total_bytes_written is not None and smart.total_bytes_written > 100 * BYTES_PER_GB:
            warnings.append(
                f"SMART reports {fmt_bytes_both(smart.total_bytes_written)} written, which conflicts with a '0 GB written' claim."
            )
    else:
        disclosures.append(
            "SMART health counters were UNAVAILABLE over USB on macOS. Unavailable counters are NOT "
            "assumed to be zero, and the seller's unused-drive claim (0 hours / 0 GB written) was NOT verified."
        )

    # 3. Performance & Integrity checks
    if perf.disconnected:
        errors.append("Drive disconnected unexpectedly during active I/O.")
    if perf.io_errors:
        errors.extend(perf.io_errors)
    if perf.status == "FAIL" and not perf.io_errors:
        errors.append("Performance/integrity test failed.")
    elif perf.status == "ABORTED":
        warnings.append("Performance/integrity test was cancelled before completion.")
    elif perf.status == "SKIPPED":
        warnings.append("Write/read performance and integrity test was skipped (not approved).")
    elif perf.status == "PASS":
        if perf.integrity_passed:
            reasons.append(
                f"Data integrity PASSED across {perf.tested_gib:.1f} GiB "
                f"({perf.chunks_verified}/{perf.chunks_written} chunks verified with CRC32C + wrap-around check)."
            )
        else:
            errors.append("Data integrity check did NOT pass.")

        if perf.tested_gib < 7.5:
            warnings.append(
                f"Only {perf.tested_gib:.1f} GiB was tested (below 8 GiB target). "
                + (perf.adjusted_reason or "")
            )

        # Speed diagnostics (distinguish slow USB cable vs genuine slow SSD on 10 Gb/s link)
        is_10g = link_gbps is not None and link_gbps >= 9.0
        if is_10g and (perf.write_avg_mbs < RED_SPEED_ON_10G_MBS or perf.read_avg_mbs < RED_SPEED_ON_10G_MBS):
            errors.append(
                f"Extremely low transfer speed on a 10 Gb/s USB link "
                f"(write {perf.write_avg_mbs:.0f} MB/s, read {perf.read_avg_mbs:.0f} MB/s). "
                "Strong indicator of defective hardware or a counterfeit SSD."
            )
        else:
            if perf.write_avg_mbs < WARN_WRITE_MBS:
                warnings.append(
                    f"Measured write speed ({perf.write_avg_mbs:.0f} MB/s) is below typical Samsung T7 Shield "
                    f"performance (~700-1,000 MB/s). Try a different 10 Gbps USB-C cable or port."
                )
            elif perf.write_avg_mbs < EXPECTED_WRITE_LOW_MBS:
                warnings.append(
                    f"Measured write speed ({perf.write_avg_mbs:.0f} MB/s) is slightly below the typical "
                    "700-1,000 MB/s range (may be cable, port, or thermal throttling)."
                )
            else:
                reasons.append(f"Sequential write speed ({perf.write_avg_mbs:.0f} MB/s) is within expected T7 Shield range.")

            if perf.read_avg_mbs < WARN_READ_MBS:
                warnings.append(
                    f"Measured read speed ({perf.read_avg_mbs:.0f} MB/s) is below typical Samsung T7 Shield "
                    f"performance (~700-1,050 MB/s). Try a different 10 Gbps USB-C cable or port."
                )
            elif perf.read_avg_mbs < EXPECTED_READ_LOW_MBS:
                warnings.append(
                    f"Measured read speed ({perf.read_avg_mbs:.0f} MB/s) is slightly below the typical "
                    "700-1,050 MB/s range."
                )
            else:
                reasons.append(f"Sequential read speed ({perf.read_avg_mbs:.0f} MB/s) is within expected T7 Shield range.")

    if not perf.cleanup_ok and perf.status != "SKIPPED":
        warnings.append(f"Temporary file cleanup warning: {perf.cleanup_note}")

    disclosures.append(
        f"A short test (~{perf.tested_gib:.1f} GiB) cannot prove the full 2 TB capacity is genuine "
        "or guarantee future reliability. After purchase, run the optional F3 full-capacity test on an empty drive."
    )

    if errors:
        return Assessment(
            rating="RED",
            headline="RED — Serious problem detected; do not purchase without resolving it.",
            reasons=reasons,
            warnings=warnings,
            errors=errors,
            disclosures=disclosures,
        )
    if warnings:
        return Assessment(
            rating="YELLOW",
            headline="YELLOW — Tests were inconclusive or something warrants further investigation.",
            reasons=reasons,
            warnings=warnings,
            errors=errors,
            disclosures=disclosures,
        )
    return Assessment(
        rating="GREEN",
        headline="GREEN — Basic purchase checks passed.",
        reasons=reasons,
        warnings=warnings,
        errors=errors,
        disclosures=disclosures,
    )


def format_report_text(
    *,
    timestamp_str: str,
    host_info: dict[str, str],
    target: ExternalVolume,
    smart: SmartResult,
    perf: PerfIntegrityResult,
    assessment: Assessment,
    total_elapsed_s: float,
    colorize: bool = False,
) -> str:
    def paint(rating: str, text: str) -> str:
        if not colorize:
            return text
        if rating == "GREEN":
            return green(text)
        if rating == "YELLOW":
            return yellow(text)
        return red(text)

    lines: list[str] = []
    bar = "=" * 74
    lines.append(bar)
    lines.append("SSD PURCHASE CONFIDENCE REPORT")
    lines.append(bar)
    lines.append(f"Timestamp:        {timestamp_str}")
    host_os = f"{host_info.get('ProductName', 'macOS')} {host_info.get('ProductVersion', '')}".strip()
    lines.append(f"Test Computer:    {host_info.get('CPU', 'Apple Silicon Mac')} | {host_os}")
    lines.append(f"Total Elapsed:    {fmt_elapsed(total_elapsed_s)}")
    lines.append("")

    # Device summary
    prod = target.usb.product_name or target.media_name
    vendor = target.usb.vendor_name or "Unknown"
    vid_pid = (
        f" (VID {target.usb.vendor_id}, PID {target.usb.product_id})"
        if target.usb.vendor_id or target.usb.product_id
        else ""
    )
    serial = target.usb.serial_number or smart.serial_number or "Unavailable"
    lines.append("--- DEVICE IDENTIFICATION ---")
    lines.append(f"Detected Device:  {vendor} / {prod}{vid_pid}")
    lines.append(f"Disk / Volume:    /dev/{target.whole_disk_id} -> {target.volume_disk_id} ({target.mount_point})")
    lines.append(f"Serial Number:    {serial}")
    lines.append(f"Reported Size:    {fmt_bytes_both(target.physical_bytes)}")
    lines.append(f"Filesystem:       {target.filesystem}")
    lines.append(f"Available Space:  {fmt_bytes_both(target.free_bytes)}")
    lines.append(f"Bus / USB Speed:  {target.bus_protocol} | {target.usb.link_speed or 'Unavailable'}")
    lines.append("")

    # Health / SMART
    lines.append("--- HEALTH DIAGNOSTICS (SMART) ---")
    lines.append(f"SMART Status:     {smart.status} (diskutil: {target.smart_status_diskutil})")
    if smart.status in ("AVAILABLE", "FAILED"):
        lines.append(f"Overall Health:   {smart.overall_health}")
        lines.append(f"Percentage Used:  {f'{smart.percentage_used}%' if smart.percentage_used is not None else 'Unavailable'}")
        lines.append(f"Power-On Hours:   {smart.power_on_hours if smart.power_on_hours is not None else 'Unavailable'}")
        lines.append(
            f"Total Written:    {fmt_bytes_both(smart.total_bytes_written) if smart.total_bytes_written is not None else 'Unavailable'}"
        )
        lines.append(f"Power Cycles:     {smart.power_cycles if smart.power_cycles is not None else 'Unavailable'}")
        lines.append(f"Critical Warn:    {smart.critical_warning if smart.critical_warning is not None else 'Unavailable'}")
        lines.append(f"Media Errors:     {smart.media_errors if smart.media_errors is not None else 'Unavailable'}")
        lines.append(f"Temperature:      {f'{smart.temperature_c} C' if smart.temperature_c is not None else 'Unavailable'}")
    else:
        lines.append(f"Details:          {smart.note}")
    lines.append("")

    # Performance & Integrity
    lines.append("--- PERFORMANCE & DATA INTEGRITY ---")
    lines.append(f"Test Status:      {perf.status}")
    lines.append(f"Data Tested:      {perf.tested_gib:.1f} GiB ({perf.chunks_verified}/{perf.chunks_written} chunks verified)")
    if perf.adjusted_reason:
        lines.append(f"Size Adjustment:  {perf.adjusted_reason}")
    write_range = (
        f" [min {perf.write_min_mbs:.0f}, max {perf.write_max_mbs:.0f} MB/s]"
        if perf.write_min_mbs > 0
        else ""
    )
    read_range = (
        f" [min {perf.read_min_mbs:.0f}, max {perf.read_max_mbs:.0f} MB/s]"
        if perf.read_min_mbs > 0
        else ""
    )
    lines.append(f"Write Speed:      {fmt_speed(perf.write_avg_mbs)}{write_range}")
    lines.append(f"Read Speed:       {fmt_speed(perf.read_avg_mbs)}{read_range}")
    if perf.status == "PASS":
        integ_str = "PASS (0 CRC32C errors, 0 wrap-around errors, 0 I/O errors)"
    elif perf.status == "SKIPPED":
        integ_str = "NOT RUN (skipped)"
    elif perf.status == "ABORTED":
        integ_str = "INCOMPLETE (cancelled by user)"
    else:
        integ_str = "FAIL"
    lines.append(f"Data Integrity:   {integ_str}")
    lines.append(f"Cache Handling:   {perf.cache_note}")
    lines.append(f"Cleanup:          {'PASS' if perf.cleanup_ok else 'WARNING'} — {perf.cleanup_note}")
    lines.append("")

    # Errors / Warnings / Reasons
    if assessment.errors:
        lines.append("--- ERRORS ---")
        for e in assessment.errors:
            lines.append(f"  [!] {e}")
        lines.append("")

    if assessment.warnings:
        lines.append("--- WARNINGS ---")
        for w in assessment.warnings:
            lines.append(f"  [*] {w}")
        lines.append("")

    if assessment.reasons:
        lines.append("--- CHECKS PASSED ---")
        for r in assessment.reasons:
            lines.append(f"  [+] {r}")
        lines.append("")

    lines.append("--- IMPORTANT LIMITATIONS ---")
    for d in assessment.disclosures:
        lines.append(f"  - {d}")
    lines.append("")

    lines.append(bar)
    lines.append("OVERALL RECOMMENDATION:")
    lines.append("  " + paint(assessment.rating, assessment.headline))
    lines.append(bar)

    return "\n".join(lines)


def save_report(
    *,
    report_text: str,
    target: ExternalVolume,
    smart: SmartResult,
    perf: PerfIntegrityResult,
    assessment: Assessment,
    host_info: dict[str, str],
    total_elapsed_s: float,
) -> tuple[Path, Path]:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", target.usb.product_name or target.volume_name or "external_ssd").strip("_")
    safe_name = safe_name[:40] or "external_ssd"
    txt_path = REPORTS_DIR / f"{ts}_{safe_name}.txt"
    json_path = REPORTS_DIR / f"{ts}_{safe_name}.json"

    txt_path.write_text(report_text + "\n", encoding="utf-8")
    payload = {
        "timestamp": ts,
        "host": host_info,
        "total_elapsed_s": round(total_elapsed_s, 2),
        "target": dataclasses.asdict(target),
        "smart": dataclasses.asdict(smart),
        "performance_integrity": dataclasses.asdict(perf),
        "assessment": dataclasses.asdict(assessment),
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return txt_path, json_path


# --- Interactive User Flow ---

def prompt_yes_no(prompt: str) -> bool:
    try:
        ans = input(prompt).strip().lower()
    except EOFError:
        return False
    return ans in ("y", "yes")


def select_external_volume_interactive() -> ExternalVolume | None:
    while True:
        print(cyan("Scanning for mounted external physical drives..."))
        volumes, notes = discover_external_volumes()

        if notes:
            for n in notes:
                print(dim(f"  Note: {n}"))

        if not volumes:
            print()
            print(yellow("No mounted external physical storage drives were found."))
            print("  1. Plug the Samsung T7 Shield directly into a USB-C port on this MacBook.")
            print("  2. If macOS shows 'Allow accessory to connect?', click Allow.")
            print("  3. Wait ~5 seconds for the drive icon to appear in Finder / /Volumes.")
            print("  (Internal drives and mounted disk images are intentionally excluded for safety.)")
            print()
            try:
                choice = input("Press [R] + Enter to rescan, or [Q] + Enter to quit: ").strip().lower()
            except EOFError:
                return None
            if choice in ("q", "quit", "exit"):
                return None
            print()
            continue

        print()
        print(bold("Detected external physical volume(s):"))
        for idx, vol in enumerate(volumes, start=1):
            prod = vol.usb.product_name or vol.media_name
            spd = vol.usb.link_speed or "speed unknown"
            print(
                f"  [{idx}] {bold(vol.volume_name)} — {prod}\n"
                f"      Disk: /dev/{vol.whole_disk_id} ({vol.volume_disk_id}) | Mount: {vol.mount_point}\n"
                f"      Size: {fmt_bytes_both(vol.physical_bytes)} | Free: {fmt_bytes_both(vol.free_bytes)} | "
                f"FS: {vol.filesystem} | USB: {spd}"
            )
        print()

        if len(volumes) == 1:
            vol = volumes[0]
            if prompt_yes_no(f"Confirm testing this external drive ('{vol.volume_name}' at {vol.mount_point})? [y/N]: "):
                return vol
            try:
                again = input("Press [R] + Enter to rescan, or [Q] + Enter to quit: ").strip().lower()
            except EOFError:
                return None
            if again in ("r", "rescan"):
                print()
                continue
            return None

        try:
            raw = input(f"Enter drive number [1-{len(volumes)}], [R] to rescan, or [Q] to quit: ").strip().lower()
        except EOFError:
            return None
        if raw in ("q", "quit", "exit"):
            return None
        if raw in ("r", "rescan"):
            print()
            continue
        if raw.isdigit():
            idx = int(raw)
            if 1 <= idx <= len(volumes):
                vol = volumes[idx - 1]
                if prompt_yes_no(f"Confirm testing '{vol.volume_name}' ({vol.mount_point})? [y/N]: "):
                    return vol
        print(yellow("Invalid selection. Please try again.\n"))


def print_banner(host_info: dict[str, str]) -> None:
    print("=" * 74)
    print(bold("  OFFLINE SSD PURCHASE CONFIDENCE TESTER"))
    print("  Safe read/write verification for external USB SSDs (no formatting/erasing)")
    print("=" * 74)
    host_os = f"{host_info.get('ProductName', 'macOS')} {host_info.get('ProductVersion', '')}".strip()
    print(dim(f"  Host: {host_info.get('CPU', 'Apple Silicon Mac')} | {host_os} | Offline Mode"))
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline SSD Purchase Confidence Tester")
    parser.add_argument("--size-gib", type=int, default=DEFAULT_TARGET_GIB, help="Target test data size in GiB (default: 12)")
    parser.add_argument("--chunk-mib", type=int, default=DEFAULT_CHUNK_MIB, help="Chunk size in MiB (default: 1024)")
    parser.add_argument("--expected-tb", type=float, default=EXPECTED_CAPACITY_TB_DEFAULT, help="Expected physical capacity in TB (0 to disable check)")
    parser.add_argument("--no-t7-check", action="store_true", help="Do not compare USB identity against Samsung T7 Shield")
    parser.add_argument("--check-deps", action="store_true", help="Verify offline dependencies and exit")
    parser.add_argument("--list-drives", action="store_true", help="List detected external physical volumes and exit")
    args = parser.parse_args(argv)

    deps = check_dependencies()
    if args.check_deps:
        all_ok = True
        for name, (ok, path) in deps.items():
            status = "OK" if ok else "MISSING"
            print(f"  {name:16s} {status:8s} {path}")
            if not ok and name != "smartctl":
                all_ok = False
        return 0 if all_ok else 1

    if args.list_drives:
        vols, notes = discover_external_volumes()
        for n in notes:
            print(f"Note: {n}")
        if not vols:
            print("No mounted external physical volumes detected.")
            return 0
        for v in vols:
            print(
                f"/dev/{v.whole_disk_id} ({v.volume_disk_id}) | {v.mount_point} | "
                f"{fmt_bytes_both(v.physical_bytes)} | {v.filesystem} | USB: {v.usb.link_speed or 'N/A'}"
            )
        return 0

    host_info = get_system_summary()
    print_banner(host_info)

    # Verify required offline binaries exist before doing anything
    missing_req = [k for k in ("diskutil", "fio") if not deps[k][0]]
    if missing_req:
        print(red(f"Missing required offline tool(s): {', '.join(missing_req)}"))
        print("Install them while online before the meeting (e.g. brew install fio smartmontools f3).")
        return 2

    target = select_external_volume_interactive()
    if target is None:
        print("Exited without testing.")
        return 0

    guard = ActiveProcessGuard()

    def _handle_signal(signum: int, _frame: Any) -> None:
        guard.cancel()

    prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
    prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)

    workflow_start_t = time.monotonic()
    timestamp_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print()

    try:
        # Stage 1: Identification (already collected; revalidate and display)
        revalidate_target_volume(target)
        prod = target.usb.product_name or target.media_name
        spd_txt = target.usb.link_speed or "USB speed unknown"
        print(
            f"[1/5] Identifying external SSD... {green('PASS')} "
            f"({prod}, {fmt_bytes_both(target.physical_bytes)}, {spd_txt})"
        )

        # Stage 2: Health diagnostics (SMART)
        sys.stdout.write("[2/5] Checking health information... ")
        sys.stdout.flush()
        smart = run_smart_check(target)
        if smart.status == "AVAILABLE":
            print(green(f"PASS ({smart.overall_health})"))
        elif smart.status == "FAILED":
            print(red(f"FAIL ({smart.overall_health})"))
        else:
            print(yellow("UNAVAILABLE (macOS USB limitation — continuing)"))

        # Ask explicit permission before creating temporary test files
        print()
        print(bold("Ready to run non-destructive performance & integrity test:"))
        print(f"  Target Volume:  {target.volume_name} ({target.mount_point} on /dev/{target.whole_disk_id})")
        print(f"  Test Data:      Up to {args.size_gib} GiB in {args.chunk_mib} MiB temporary files (auto-deleted)")
        print("  Safety:         Existing files will NOT be touched, read, overwritten, or formatted.")
        print("  Controls:       Press Ctrl+C at any time to cancel and clean up.")
        print()
        approved = prompt_yes_no(f"Approve creating temporary test files on '{target.volume_name}'? [y/N]: ")
        print()

        if not approved:
            perf = PerfIntegrityResult(
                status="SKIPPED",
                cleanup_ok=True,
                cleanup_note="No temporary files were created.",
            )
            print(f"[3/5] Writing test data... {yellow('SKIPPED')}")
            print(f"[4/5] Reading and verifying test data... {yellow('SKIPPED')}")
        else:
            perf = run_perf_and_integrity_test(
                target=target,
                target_gib=args.size_gib,
                chunk_mib=args.chunk_mib,
                guard=guard,
            )

        # Stage 5: Cleanup status & report generation
        total_elapsed_s = time.monotonic() - workflow_start_t
        assessment = assess_purchase_confidence(
            target=target,
            smart=smart,
            perf=perf,
            expected_tb=args.expected_tb,
            check_samsung_t7_shield=not args.no_t7_check,
        )

        plain_report = format_report_text(
            timestamp_str=timestamp_str,
            host_info=host_info,
            target=target,
            smart=smart,
            perf=perf,
            assessment=assessment,
            total_elapsed_s=total_elapsed_s,
            colorize=False,
        )
        color_report = format_report_text(
            timestamp_str=timestamp_str,
            host_info=host_info,
            target=target,
            smart=smart,
            perf=perf,
            assessment=assessment,
            total_elapsed_s=total_elapsed_s,
            colorize=USE_COLOR,
        )

        txt_path, json_path = save_report(
            report_text=plain_report,
            target=target,
            smart=smart,
            perf=perf,
            assessment=assessment,
            host_info=host_info,
            total_elapsed_s=total_elapsed_s,
        )

        cleanup_badge = green("PASS") if perf.cleanup_ok else yellow("WARNING")
        print(f"[5/5] Cleaning up and generating report... {cleanup_badge}")
        print()
        print(color_report)
        print()
        print(dim(f"Saved report: {txt_path}"))
        print(dim(f"Saved JSON:   {json_path}"))
        print(dim("Reminder: Eject the SSD safely in Finder before unplugging it."))
        return 0 if assessment.rating == "GREEN" else (1 if assessment.rating == "RED" else 0)

    except (SafetyViolationError, DriveDisconnectedError) as exc:
        print(red(f"\nSAFETY / DEVICE ERROR: {exc}"))
        return 2
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)


if __name__ == "__main__":
    raise SystemExit(main())
