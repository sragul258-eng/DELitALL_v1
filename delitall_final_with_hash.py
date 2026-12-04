# delitall_final_with_hash.py
"""
DELitALL - Working model with Pre/Post sector hash verification
- Adds: random 30-sector hash sampling before wipe and re-check after wipe
- UI: "Hash Re-check (Pre/Post)" button (enabled after a real wipe completes)
- Hashes stored in certificate JSON and shown in a popup table
"""
import os
import sys
import errno
import time
import threading
import json
import subprocess
import uuid
import random
import secrets
import hashlib
import struct
import textwrap
try:
    import msvcrt
except Exception:
    msvcrt = None
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox

# Optional libs (the app still runs with fallbacks if some libs missing)
try:
    import ctypes
    from ctypes import wintypes
except Exception:
    ctypes = None
    wintypes = None

try:
    import pythoncom
except Exception:
    pythoncom = None

try:
    import wmi
except Exception:
    wmi = None

try:
    from PIL import Image, ImageTk
except Exception:
    Image = None
    ImageTk = None

try:
    import qrcode
except Exception:
    qrcode = None

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    from reportlab.lib import colors
except Exception:
    canvas = None
    colors = None

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
except Exception:
    rsa = None

# ---------- Config / Resources ----------
APP_TITLE = "DELitALL (Working Model)"
LOGO_UI_FILENAME = "delitall.png"          # logo used in UI & certificate (PNG)
LOGO_ICON_FILENAME = "delitall.icon.png"   # window icon (PNG)
VERIFICATION_BASE_URL = "https://verify.delitall.local/verify"
OPERATOR_NAME = "DELitAll Operator"

# SSD erasure method identifiers (Phase 2). These are added as extra choices in
# the existing Wipe Mode selector; no existing HDD method is renamed or changed.
SSD_METHOD_SATA = "SATA SSD - TRIM + Single Pass"
SSD_METHOD_NVME = "NVMe SSD - TRIM + Single Pass"
SSD_METHODS = (SSD_METHOD_SATA, SSD_METHOD_NVME)

# ATA Secure Erase method identifiers (Phase 3A). These are real ATA Security
# feature-set commands issued through the Windows ATA pass-through interface.
# Normal and Enhanced erase are separate modes; Enhanced is never substituted
# silently for Normal (or the reverse).
ATA_METHOD_NORMAL = "ATA Secure Erase (SATA SSD)"
ATA_METHOD_ENHANCED = "ATA Enhanced Secure Erase (SATA SSD)"
ATA_METHODS = (ATA_METHOD_NORMAL, ATA_METHOD_ENHANCED)

# ---------- Helpers ----------
def resource_path(fname: str) -> str:
    """Return absolute path to resource for dev & PyInstaller bundles."""
    try:
        base = sys._MEIPASS
    except Exception:
        base = os.path.abspath(".")
    return os.path.join(base, fname)

def is_windows() -> bool:
    return os.name == "nt"

def is_admin_windows() -> bool:
    if not is_windows():
        return False
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

def format_seconds(s):
    if s is None:
        return "Calculating..."
    try:
        s = int(s)
    except Exception:
        return str(s)
    if s < 0:
        s = 0
    m, sec = divmod(s, 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h}h {m}m {sec}s"
    if m:
        return f"{m}m {sec}s"
    return f"{sec}s"

# ---------- Storage classification (SATA HDD / SATA SSD / NVMe SSD) ----------
# Windows exposes the physical media type and bus type through the Storage WMI
# namespace. These values are used instead of guessing from model-name strings.
BUS_TYPE_NAMES = {
    0: "Unknown", 1: "SCSI", 2: "ATAPI", 3: "ATA", 4: "IEEE 1394",
    5: "SSA", 6: "Fibre Channel", 7: "USB", 8: "RAID", 9: "iSCSI",
    10: "SAS", 11: "SATA", 12: "SD", 13: "MMC", 14: "Virtual",
    15: "File Backed Virtual", 16: "Storage Spaces", 17: "NVMe",
    18: "SCM", 19: "UFS",
}
MEDIA_TYPE_NAMES = {0: "Unspecified", 3: "HDD", 4: "SSD", 5: "SCM"}


def _coerce_int(value, default=None):
    try:
        return int(value)
    except Exception:
        return default


def _coerce_bool(value):
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("true", "1", "yes"):
            return True
        if text in ("false", "0", "no"):
            return False
        return None
    try:
        return bool(int(value))
    except Exception:
        return None


def classify_storage_device(bus_type, media_type):
    """
    Return a device-type label from OS-reported bus/media values.

    The result is deliberately conservative: an SSD method is only allowed for
    an exact 'SATA SSD' or 'NVMe SSD' classification. Model names are never
    inspected, because a model string is not reliable evidence of the media.
    """
    bus = _coerce_int(bus_type, None)
    media = _coerce_int(media_type, None)

    if bus == 17:  # NVMe
        if media == 4:
            return "NVMe SSD"
        if media == 5:
            return "NVMe SCM"
        return "NVMe (media unknown)"

    if bus in (3, 11):  # ATA / SATA
        if media == 4:
            return "SATA SSD"
        if media == 3:
            return "SATA HDD"
        return "SATA (media unknown)"

    if bus == 7:
        return "USB"
    if bus == 8:
        return "RAID"
    if bus == 10:
        return "SAS"
    if bus == 14:
        return "Virtual"
    if bus == 15:
        return "File Backed Virtual"
    if bus == 16:
        return "Storage Spaces"
    if bus == 18:
        return "SCM"
    return "Unknown"


def get_storage_device_map():
    """
    Return {physical_disk_index: classification_info} using the Windows Storage
    WMI classes. Any failure is non-fatal and returns an empty/partial map; the
    caller then reports the device type as unknown rather than guessing.
    """
    result = {}
    if not is_windows() or wmi is None:
        return result
    try:
        c = wmi.WMI(namespace=r"root\Microsoft\Windows\Storage")
    except Exception:
        return result

    def pval(obj, name, default=None):
        try:
            return getattr(obj, name, default)
        except Exception:
            return default

    try:
        physical = list(c.MSFT_PhysicalDisk())
    except Exception as e:
        print("MSFT_PhysicalDisk query failed:", e)
        physical = []
    try:
        disks = list(c.MSFT_Disk())
    except Exception as e:
        print("MSFT_Disk query failed:", e)
        disks = []

    phys_by_id = {}
    phys_by_serial = {}
    for p in physical:
        did = _coerce_int(pval(p, "DeviceId"))
        serial = str(pval(p, "SerialNumber", "") or "").strip()
        info = {
            "media_type": _coerce_int(pval(p, "MediaType")),
            "bus_type": _coerce_int(pval(p, "BusType")),
            "physical_serial": serial,
            "firmware": str(pval(p, "FirmwareVersion", "") or "").strip(),
            "unique_id": str(pval(p, "UniqueId", "") or "").strip(),
            "physical_location": str(pval(p, "PhysicalLocation", "") or "").strip(),
            "friendly_name": str(pval(p, "FriendlyName", "") or "").strip(),
            "health": pval(p, "HealthStatus"),
        }
        if did is not None:
            phys_by_id[did] = info
        if serial:
            phys_by_serial[serial.lower()] = info

    def find_physical(idx, serial):
        p = phys_by_id.get(idx)
        if p is not None:
            return p
        if serial:
            p = phys_by_serial.get(serial.lower())
            if p is not None:
                return p
            for key, candidate in phys_by_serial.items():
                if serial.lower() in key or key in serial.lower():
                    return candidate
        return None

    for d in disks:
        idx = _coerce_int(pval(d, "Number"))
        if idx is None:
            continue
        serial = str(pval(d, "SerialNumber", "") or "").strip()
        p = find_physical(idx, serial) or {}
        bus = p.get("bus_type")
        media = p.get("media_type")
        result[idx] = {
            "device_type": classify_storage_device(bus, media),
            "bus_type": bus,
            "bus_type_name": BUS_TYPE_NAMES.get(bus, "Unknown"),
            "media_type": media,
            "media_type_name": MEDIA_TYPE_NAMES.get(media, "Unknown"),
            "is_read_only": _coerce_bool(pval(d, "IsReadOnly")),
            "is_system": _coerce_bool(pval(d, "IsSystem")),
            "is_boot": _coerce_bool(pval(d, "IsBoot")),
            "firmware": p.get("firmware") or str(pval(d, "FirmwareVersion", "") or "").strip(),
            "unique_id": p.get("unique_id") or str(pval(d, "UniqueId", "") or "").strip(),
            "namespace_id": "",  # filled by NVMe Identify during an SSD operation
            "physical_location": p.get("physical_location", ""),
            "storage_serial": serial or p.get("physical_serial", ""),
            "storage_friendly_name": p.get("friendly_name", ""),
        }

    # If MSFT_Disk failed, still expose what MSFT_PhysicalDisk reports.
    if not disks:
        for did, p in phys_by_id.items():
            bus = p.get("bus_type")
            media = p.get("media_type")
            result[did] = {
                "device_type": classify_storage_device(bus, media),
                "bus_type": bus,
                "bus_type_name": BUS_TYPE_NAMES.get(bus, "Unknown"),
                "media_type": media,
                "media_type_name": MEDIA_TYPE_NAMES.get(media, "Unknown"),
                "is_read_only": None,
                "is_system": None,
                "is_boot": None,
                "firmware": p.get("firmware", ""),
                "unique_id": p.get("unique_id", ""),
                "namespace_id": "",
                "physical_location": p.get("physical_location", ""),
                "storage_serial": p.get("physical_serial", ""),
                "storage_friendly_name": p.get("friendly_name", ""),
            }
    return result


# ---------- Disk enumeration & health ----------
def get_physical_disks():
    """Return list of physical disks with basic info (index, model, serial, size)."""
    disks = []
    if not is_windows() or wmi is None:
        return disks
    try:
        c = wmi.WMI()
        for d in c.Win32_DiskDrive():
            try:
                idx = int(getattr(d, "Index", None))
            except Exception:
                idx = None
            size = int(getattr(d, "Size", 0)) if getattr(d, "Size", None) else 0
            model = (getattr(d, "Model", "") or "").strip()
            iface = getattr(d, "InterfaceType", "") or ""
            manufacturer = (getattr(d, "Manufacturer", "") or "").strip()
            if manufacturer.lower() in ("(standard disk drives)", "standard disk drives"):
                manufacturer = ""
            firmware = (getattr(d, "FirmwareRevision", "") or "").strip()
            serial = ""
            try:
                for pm in c.Win32_PhysicalMedia():
                    if getattr(pm, "Tag", None) and getattr(d, "DeviceID", None) and pm.Tag.lower() in d.DeviceID.lower():
                        if getattr(pm, "SerialNumber", None):
                            serial = str(pm.SerialNumber).strip()
                            break
            except Exception:
                serial = ""
            if not serial:
                serial = getattr(d, "SerialNumber", "") or ""
            letters = []
            try:
                for part in d.associators("Win32_DiskDriveToDiskPartition"):
                    for ld in part.associators("Win32_LogicalDiskToPartition"):
                        if getattr(ld, "DeviceID", None):
                            letters.append(ld.DeviceID)
            except Exception:
                pass
            disks.append({
                "index": idx,
                "device_id": getattr(d, "DeviceID", ""),
                "model": model,
                "serial": serial,
                "size_bytes": size,
                "interface": iface,
                "manufacturer": manufacturer,
                "firmware": firmware,
                "drive_letters": letters
            })
    except Exception as e:
        print("WMI error while enumerating disks:", e)

    # Enrich with reliable media/bus classification from the Storage WMI
    # namespace. Existing fields above are preserved for the existing UI.
    try:
        storage_map = get_storage_device_map()
    except Exception as e:
        print("Storage classification unavailable:", e)
        storage_map = {}
    for disk in disks:
        info = storage_map.get(disk.get("index"), {}) or {}
        disk["device_type"] = info.get("device_type", "Unknown")
        disk["bus_type"] = info.get("bus_type")
        disk["bus_type_name"] = info.get("bus_type_name", "Unknown")
        disk["media_type"] = info.get("media_type")
        disk["media_type_name"] = info.get("media_type_name", "Unknown")
        disk["is_read_only"] = info.get("is_read_only")
        disk["is_system"] = info.get("is_system")
        disk["is_boot"] = info.get("is_boot")
        disk["namespace_id"] = info.get("namespace_id", "")
        disk["unique_id"] = info.get("unique_id", "")
        disk["physical_location"] = info.get("physical_location", "")
        disk["storage_serial"] = info.get("storage_serial", "")
        if not disk.get("firmware"):
            disk["firmware"] = info.get("firmware", "")
        # NVMe Identify is read-only and gives a reliable manufacturer name that
        # Win32_DiskDrive often leaves blank. Failure is non-fatal.
        if disk.get("device_type") == "NVMe SSD" and not disk.get("manufacturer"):
            try:
                nvme = get_nvme_device_details(disk.get("index"))
                if nvme.get("nvme_manufacturer"):
                    disk["manufacturer"] = nvme["nvme_manufacturer"]
                if not disk.get("firmware") and nvme.get("nvme_firmware"):
                    disk["firmware"] = nvme["nvme_firmware"]
            except Exception:
                pass
    return disks

# ---------- Disk size determination ----------
def determine_disk_size(index, phys_path):
    """Try WMI, raw seek, psutil to determine disk size. Safe for worker threads (pythoncom CoInitialize)."""
    if pythoncom is not None:
        try:
            pythoncom.CoInitialize()
        except Exception:
            pass
    disks = []
    try:
        disks = get_physical_disks()
    finally:
        if pythoncom is not None:
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass
    for d in disks:
        if d.get("index") == index:
            size = d.get("size_bytes", 0)
            if size and size > 0:
                return size
    # raw seek (read-only)
    try:
        with open(phys_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            if pos and pos > 0:
                return pos
    except Exception:
        pass
    # psutil via drive letters (only for the disk being measured)
    try:
        import psutil
        for d in disks:
            if d.get("index") != index:
                continue
            letters = d.get("drive_letters", []) or []
            for L in letters:
                try:
                    usage = psutil.disk_usage(L + "\\")
                    total = usage.total
                    if total and total > 0:
                        return total
                except Exception:
                    pass
    except Exception:
        pass
    return 0

# ---------- Disk safety helpers ----------
def get_os_disk_indices():
    """
    Return the set of physical disk indices that host the running Windows OS.
    Returns an empty set when the information cannot be obtained reliably.
    """
    idxs = set()
    if not is_windows() or wmi is None:
        return idxs
    try:
        c = wmi.WMI()
    except Exception:
        return idxs

    sys_drive = (os.environ.get("SystemDrive") or "C:").rstrip("\\").upper()

    # Path 1: SystemDrive -> logical disk -> partition -> physical disk.
    try:
        for ld in c.Win32_LogicalDisk(DeviceID=sys_drive):
            try:
                for part in ld.associators("Win32_LogicalDiskToPartition"):
                    for assoc in ("Win32_DiskPartitionToDiskDrive",
                                  "Win32_DiskDriveToDiskPartition"):
                        try:
                            for disk in part.associators(assoc):
                                try:
                                    idxs.add(int(disk.Index))
                                except Exception:
                                    pass
                        except Exception:
                            pass
            except Exception:
                pass
    except Exception:
        pass

    # Path 2: bootable partition -> physical disk.
    try:
        for part in c.Win32_DiskPartition():
            try:
                bootable = bool(getattr(part, "Bootable", False)) or bool(getattr(part, "BootPartition", False))
            except Exception:
                bootable = False
            if not bootable:
                continue
            for assoc in ("Win32_DiskPartitionToDiskDrive",
                          "Win32_DiskDriveToDiskPartition"):
                try:
                    for disk in part.associators(assoc):
                        try:
                            idxs.add(int(disk.Index))
                        except Exception:
                            pass
                except Exception:
                    pass
    except Exception:
        pass

    return idxs


def check_target_is_os_disk(disk):
    """
    Return (is_os_disk, certain).
      (True,  True)  -> target is the running OS disk; block it.
      (False, True)  -> confirmed not the OS disk; safe to continue.
      (False, False) -> could not confirm; block for safety.
    """
    if not disk:
        return True, True

    # The Storage WMI class is authoritative when it is available.
    is_system = disk.get("is_system")
    is_boot = disk.get("is_boot")
    if is_system is True or is_boot is True:
        return True, True

    idx = disk.get("index")
    sys_drive = (os.environ.get("SystemDrive") or "C:").rstrip("\\").upper()
    letters = {str(x).upper() for x in (disk.get("drive_letters") or [])}
    if sys_drive in letters:
        return True, True

    os_indices = get_os_disk_indices()
    if os_indices:
        return (idx in os_indices), True

    # MSFT_Disk explicitly reported this as neither the system nor boot disk.
    if is_system is False and is_boot is False:
        return False, True

    # Could not determine the OS disk index. Do not guess.
    return False, False


def verify_target_identity(disk):
    """
    Re-enumerate physical disks and confirm the captured target still has the
    same index, serial and model. Prevents silently switching targets.
    """
    if not disk:
        raise RuntimeError("No physical disk selected.")
    idx = disk.get("index")
    serial = (disk.get("serial") or "").strip()
    model = (disk.get("model") or "").strip()
    if idx is None:
        raise RuntimeError("Selected disk has no physical index. Aborting.")

    current = get_physical_disks()
    if not current:
        raise RuntimeError("Unable to re-enumerate physical disks. Aborting for safety.")

    for d in current:
        if d.get("index") != idx:
            continue
        cur_serial = (d.get("serial") or "").strip()
        cur_model = (d.get("model") or "").strip()
        if serial and cur_serial and cur_serial != serial:
            raise RuntimeError("The disk at the selected index now reports a different serial. Aborting.")
        if serial and not cur_serial:
            raise RuntimeError("Unable to re-confirm the selected disk serial. Aborting.")
        if model and cur_model and cur_model != model:
            raise RuntimeError("The disk at the selected index now reports a different model. Aborting.")
        return d

    raise RuntimeError("The selected disk is no longer detected. Aborting.")


def validate_ssd_target(disk, expected_type, expected_size=None):
    """
    Re-validate an SSD target immediately before a destructive SSD operation.

    Checks the device classification, identity, read-only state and OS-disk
    status. Any mismatch aborts; the caller must not fall back to another
    destructive method automatically.
    """
    if not disk:
        raise RuntimeError("No physical disk selected.")
    actual = disk.get("device_type") or "Unknown"
    if actual != expected_type:
        raise RuntimeError(
            f"The selected device is classified as '{actual}', but this method "
            f"requires '{expected_type}'. Aborting without erasing."
        )

    current = verify_target_identity(disk)
    current_type = current.get("device_type") or "Unknown"
    if current_type != expected_type:
        raise RuntimeError(
            f"The target now reports '{current_type}' instead of '{expected_type}'. "
            "Aborting to prevent erasing the wrong device."
        )

    if current.get("is_read_only") is True:
        raise RuntimeError(
            "The selected device is read-only. Clear the read-only flag in Disk "
            "Management/diskpart, then retry."
        )

    is_os, certain = check_target_is_os_disk(current)
    if is_os:
        raise RuntimeError("The selected disk contains the running operating system. Aborting.")
    if not certain:
        raise RuntimeError(
            "DELitALL could not confirm that the selected disk is not the OS disk. "
            "Aborting for safety."
        )

    original_size = expected_size if expected_size is not None else disk.get("size_bytes")
    current_size = current.get("size_bytes")
    if original_size and current_size and int(original_size) != int(current_size):
        raise RuntimeError(
            "The target capacity changed since it was selected. Aborting to prevent "
            "erasing the wrong device."
        )

    original_uid = (disk.get("unique_id") or "").strip()
    current_uid = (current.get("unique_id") or "").strip()
    if original_uid and current_uid and original_uid != current_uid:
        raise RuntimeError(
            "The target's unique storage identifier changed. Aborting to prevent "
            "erasing the wrong device."
        )
    return current


def get_disk_health(index):
    """Best-effort disk health/status lookup used by the existing UI."""
    if not is_windows() or wmi is None:
        return "Unknown"
    try:
        c = wmi.WMI()
        for d in c.Win32_DiskDrive():
            try:
                if int(getattr(d, "Index", -1)) == int(index):
                    status = (getattr(d, "Status", "") or "").strip()
                    return status if status else "Unknown"
            except Exception:
                continue
    except Exception as e:
        return f"Unknown ({e})"
    return "Unknown"


def auto_detect_method(disk):
    """
    Existing UI recommendation. SATA HDD keeps the established Zero-fill
    default; SSDs get the matching Phase 2 method; unknown media gets an
    explicit "select manually" message instead of an unsafe automatic choice.
    """
    device_type = (disk or {}).get("device_type") or "Unknown"
    if device_type == "SATA HDD":
        return "Zero-fill (NIST 1-pass)"
    if device_type == "SATA SSD":
        return SSD_METHOD_SATA
    if device_type == "NVMe SSD":
        return SSD_METHOD_NVME
    return "Unknown device type - select method manually"

# ---------- Windows storage API for SSD TRIM / NVMe deallocation ----------
_IOCTL_STORAGE_QUERY_PROPERTY = 0x2D1400
_IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x2D1080
_IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES = 0x2D9404

_STORAGE_DEVICE_PROPERTY = 0
_STORAGE_DEVICE_TRIM_PROPERTY = 8
_STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY = 50
_STORAGE_PROPERTY_STANDARD_QUERY = 0

_PROTOCOL_TYPE_NVME = 3
_NVME_DATA_TYPE_IDENTIFY = 1
_NVME_IDENTIFY_CONTROLLER = 1
_NVME_IDENTIFY_NAMESPACE = 0
_NVME_IDENTIFY_NAMESPACE_LIST = 2

_DEVICE_DSM_ACTION_TRIM = 0x00000001
_DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED = 0x80000000
_DSM_HEADER_SIZE = 32  # 28-byte header, padded for 8-byte range alignment

_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_OPEN_EXISTING = 3
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000

_STORAGE_ERROR_HINTS = {
    1: "The device or driver does not support this operation (ERROR_INVALID_FUNCTION).",
    2: "The device was not found. It may be disconnected.",
    5: "Access denied. Run DELitALL as Administrator and ensure the disk is writable.",
    6: "The device handle became invalid.",
    31: "The device is not connected.",
    50: "The operation is not supported by this device or driver.",
    55: "The device is not available.",
    87: "The storage stack rejected the request parameters.",
    1112: "The media changed or the device was disconnected.",
    1117: "A device I/O error occurred.",
    1167: "The device is not connected.",
    121: "The device communication timed out.",
}

# ---------- ATA pass-through (Phase 3A) ----------
# IOCTL_ATA_PASS_THROUGH_DIRECT is the documented Windows interface for
# issuing ATA commands to a directly attached SATA device. It is not a file
# write and it is not a simulation: the command bytes below are delivered to
# the drive firmware. Windows 8+ may reject ATA Security Group commands when
# not running under WinPE; that rejection is reported as a failure and never
# replaced with a different destructive method.
_IOCTL_ATA_PASS_THROUGH_DIRECT = 0x0004D030
_IOCTL_ATA_PASS_THROUGH = 0x0004D02C

_ATA_FLAGS_DRDY_REQUIRED = 0x01
_ATA_FLAGS_DATA_IN = 0x02
_ATA_FLAGS_DATA_OUT = 0x04
_ATA_FLAGS_48BIT_COMMAND = 0x08

_ATA_CMD_IDENTIFY_DEVICE = 0xEC
_ATA_CMD_SECURITY_SET_PASSWORD = 0xF1
_ATA_CMD_SECURITY_UNLOCK = 0xF2
_ATA_CMD_SECURITY_ERASE_PREPARE = 0xF3
_ATA_CMD_SECURITY_ERASE_UNIT = 0xF4
_ATA_CMD_SECURITY_DISABLE_PASSWORD = 0xF6

_ATA_SECURITY_COMMANDS = {
    _ATA_CMD_SECURITY_SET_PASSWORD,
    _ATA_CMD_SECURITY_UNLOCK,
    _ATA_CMD_SECURITY_ERASE_PREPARE,
    _ATA_CMD_SECURITY_ERASE_UNIT,
    _ATA_CMD_SECURITY_DISABLE_PASSWORD,
}

# ATA Security command data is one 512-byte sector: word 0 is the control word,
# words 1-16 are the 32-byte password, words 17-255 are reserved.
_ATA_PASSWORD_LENGTH = 32
_ATA_SECURITY_DATA_SIZE = 512

# Ambiguous characters are deliberately excluded so an emergency recovery code
# can be read aloud without transcription errors.
_ATA_PASSWORD_ALPHABET = (
    "ABCDEFGHJKLMNPQRSTUVWXYZ"
    "abcdefghijkmnopqrstuvwxyz"
    "23456789"
)

_KERNEL32 = None

if ctypes is not None and wintypes is not None:
    class _StoragePropertyQuery(ctypes.Structure):
        _fields_ = [
            ("PropertyId", wintypes.DWORD),
            ("QueryType", wintypes.DWORD),
            ("AdditionalParameters", ctypes.c_ubyte * 1),
        ]

    class _NvmeProtocolSpecificData(ctypes.Structure):
        _fields_ = [
            ("ProtocolType", wintypes.DWORD),
            ("DataType", wintypes.DWORD),
            ("ProtocolDataRequestValue", wintypes.DWORD),
            ("ProtocolDataRequestSubValue", wintypes.DWORD),
            ("ProtocolDataOffset", wintypes.DWORD),
            ("ProtocolDataLength", wintypes.DWORD),
            ("FixedProtocolReturnData", wintypes.DWORD),
            ("ProtocolDataRequestSubValue2", wintypes.DWORD),
            ("ProtocolDataRequestSubValue3", wintypes.DWORD),
            ("ProtocolDataRequestSubValue4", wintypes.DWORD),
        ]

    class _StorageDeviceNumber(ctypes.Structure):
        _fields_ = [
            ("DeviceType", wintypes.DWORD),
            ("DeviceNumber", wintypes.DWORD),
            ("PartitionNumber", wintypes.DWORD),
        ]

    class _AtaPassThroughDirect(ctypes.Structure):
        _fields_ = [
            ("Length", wintypes.USHORT),
            ("AtaFlags", wintypes.USHORT),
            ("PathId", ctypes.c_ubyte),
            ("TargetId", ctypes.c_ubyte),
            ("Lun", ctypes.c_ubyte),
            ("ReservedAsUchar", ctypes.c_ubyte),
            ("DataTransferLength", wintypes.ULONG),
            ("TimeOutValue", wintypes.ULONG),
            ("ReservedAsUlong", wintypes.ULONG),
            ("DataBuffer", ctypes.c_void_p),
            ("PreviousTaskFile", ctypes.c_ubyte * 8),
            ("CurrentTaskFile", ctypes.c_ubyte * 8),
        ]
else:
    _StoragePropertyQuery = None
    _NvmeProtocolSpecificData = None
    _StorageDeviceNumber = None
    _AtaPassThroughDirect = None


class _StorageApiError(RuntimeError):
    def __init__(self, message, winerror=None, operation_status=None,
                 extended_error=None, target_error=None):
        super().__init__(message)
        self.winerror = winerror
        self.operation_status = operation_status
        self.extended_error = extended_error
        self.target_error = target_error


def _storage_error_hint(code):
    try:
        code = int(code)
    except Exception:
        return str(code)
    hint = _STORAGE_ERROR_HINTS.get(code)
    if hint:
        return hint
    try:
        return ctypes.FormatError(code)
    except Exception:
        return f"Windows error {code}"


def _get_kernel32():
    global _KERNEL32
    if _KERNEL32 is not None:
        return _KERNEL32
    if not is_windows() or ctypes is None or wintypes is None:
        raise RuntimeError("SSD storage APIs require Windows ctypes support.")
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    k.CreateFileW.restype = wintypes.HANDLE
    k.DeviceIoControl.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    k.DeviceIoControl.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    _KERNEL32 = k
    return k


def _open_physical_drive(index, write=False):
    """
    Open \\\\.\\PhysicalDriveN. Capability queries use zero access; destructive
    operations request read/write so a read-only or permission problem fails
    before any command is issued.
    """
    k = _get_kernel32()
    path = r"\\.\PhysicalDrive{}".format(int(index))
    access = (_GENERIC_READ | _GENERIC_WRITE) if write else 0
    handle = k.CreateFileW(
        path, access, _FILE_SHARE_READ | _FILE_SHARE_WRITE, None,
        _OPEN_EXISTING, 0, None,
    )
    if not handle or handle == wintypes.HANDLE(-1).value:
        err = ctypes.get_last_error()
        raise _StorageApiError(
            f"Could not open {path}: {_storage_error_hint(err)}", winerror=err)
    return handle


def _close_handle(handle):
    if handle:
        try:
            _get_kernel32().CloseHandle(handle)
        except Exception:
            pass


def _query_storage_property_on_handle(handle, property_id, out_size=4096):
    """Run a read-only storage property query on an already-open handle."""
    k = _get_kernel32()
    query = _StoragePropertyQuery()
    query.PropertyId = property_id
    query.QueryType = _STORAGE_PROPERTY_STANDARD_QUERY
    out = ctypes.create_string_buffer(int(out_size))
    returned = wintypes.DWORD(0)
    ok = k.DeviceIoControl(
        handle, _IOCTL_STORAGE_QUERY_PROPERTY,
        ctypes.byref(query), ctypes.sizeof(query),
        out, int(out_size), ctypes.byref(returned), None,
    )
    if not ok:
        err = ctypes.get_last_error()
        raise _StorageApiError(
            f"Storage property query failed: {_storage_error_hint(err)}",
            winerror=err)
    return out.raw[:returned.value]


def _query_storage_property(index, property_id, out_size=4096):
    handle = _open_physical_drive(index, write=False)
    try:
        return _query_storage_property_on_handle(handle, property_id, out_size)
    finally:
        _close_handle(handle)


def _parse_device_descriptor(raw):
    if len(raw) < 36:
        raise _StorageApiError("The device returned a short storage descriptor.")

    def c_string(offset):
        if not offset or offset >= len(raw):
            return ""
        end = raw.find(b"\x00", offset)
        if end < 0:
            end = len(raw)
        return raw[offset:end].decode("ascii", "replace").strip()

    bus_type = int.from_bytes(raw[28:32], "little")
    return {
        "bus_type": bus_type,
        "bus_type_name": BUS_TYPE_NAMES.get(bus_type, "Unknown"),
        "vendor": c_string(int.from_bytes(raw[12:16], "little")),
        "product": c_string(int.from_bytes(raw[16:20], "little")),
        "revision": c_string(int.from_bytes(raw[20:24], "little")),
        "serial": c_string(int.from_bytes(raw[24:28], "little")),
    }


def _verify_handle_matches_expected(handle, expected):
    """
    Re-read the storage descriptor on the *same* write handle that will carry
    the destructive command. This closes the gap between an index-level check
    and the actual device being addressed.
    """
    if not expected:
        return
    descriptor = _parse_device_descriptor(
        _query_storage_property_on_handle(handle, _STORAGE_DEVICE_PROPERTY, 4096))

    exp_bus = expected.get("bus_type")
    cur_bus = descriptor.get("bus_type")
    if exp_bus is not None and cur_bus is not None and int(exp_bus) != int(cur_bus):
        raise _StorageApiError(
            "The device opened for the destructive command reports a different "
            "bus type than the validated target. Aborting before issuing any "
            "command."
        )
    exp_serial = (expected.get("serial") or "").strip()
    cur_serial = (descriptor.get("serial") or "").strip()
    if exp_serial and cur_serial and exp_serial != cur_serial:
        raise _StorageApiError(
            "The device opened for the destructive command reports a different "
            "serial than the validated target. Aborting before issuing any "
            "command."
        )
    exp_product = (expected.get("product") or "").strip()
    cur_product = (descriptor.get("product") or "").strip()
    if exp_product and cur_product and exp_product != cur_product:
        raise _StorageApiError(
            "The device opened for the destructive command reports a different "
            "model than the validated target. Aborting before issuing any command."
        )


def query_trim_support(index):
    """
    Return Windows' TRIM/deallocation capability descriptor for a physical disk.

    TrimEnabled is the OS/driver-reported state. False means the OS reports
    TRIM as disabled or unsupported; DELitALL must not silently continue.
    """
    try:
        raw = _query_storage_property(index, _STORAGE_DEVICE_TRIM_PROPERTY, 64)
    except _StorageApiError as e:
        return {"supported": None, "enabled": None, "error": str(e)}
    if len(raw) < 9:
        return {"supported": None, "enabled": None,
                "error": "The device returned a short TRIM descriptor."}
    version = int.from_bytes(raw[0:4], "little")
    size = int.from_bytes(raw[4:8], "little")
    enabled = bool(raw[8])
    return {
        "supported": enabled,
        "enabled": enabled,
        "version": version,
        "descriptor_size": size,
        "error": None,
    }


def query_device_descriptor(index):
    """Read the OS storage descriptor (bus type, vendor/product strings)."""
    return _parse_device_descriptor(
        _query_storage_property(index, _STORAGE_DEVICE_PROPERTY, 4096))


def _query_nvme_identify(index, cns, nsid=0):
    """
    Issue a read-only NVMe Identify request through Windows' protocol-specific
    storage query. This does not issue a sanitize/format/deallocate command.
    """
    if ctypes is None or wintypes is None:
        raise RuntimeError("NVMe Identify requires Windows ctypes support.")
    k = _get_kernel32()
    handle = _open_physical_drive(index, write=False)
    try:
        input_length = 8 + ctypes.sizeof(_NvmeProtocolSpecificData)
        inbuf = ctypes.create_string_buffer(input_length)
        struct.pack_into("<I", inbuf, 0, _STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY)
        struct.pack_into("<I", inbuf, 4, _STORAGE_PROPERTY_STANDARD_QUERY)
        psd = _NvmeProtocolSpecificData()
        psd.ProtocolType = _PROTOCOL_TYPE_NVME
        psd.DataType = _NVME_DATA_TYPE_IDENTIFY
        psd.ProtocolDataRequestValue = int(cns)
        psd.ProtocolDataRequestSubValue = int(nsid)
        psd.ProtocolDataOffset = ctypes.sizeof(_NvmeProtocolSpecificData)
        psd.ProtocolDataLength = 4096
        ctypes.memmove(
            ctypes.addressof(inbuf) + 8, ctypes.byref(psd), ctypes.sizeof(psd))

        data_length = 4096
        out_size = 8 + ctypes.sizeof(_NvmeProtocolSpecificData) + data_length
        out = ctypes.create_string_buffer(out_size)
        returned = wintypes.DWORD(0)
        ok = k.DeviceIoControl(
            handle, _IOCTL_STORAGE_QUERY_PROPERTY,
            inbuf, input_length, out, out_size, ctypes.byref(returned), None,
        )
        if not ok:
            err = ctypes.get_last_error()
            raise _StorageApiError(
                f"NVMe Identify failed: {_storage_error_hint(err)}", winerror=err)
        raw = out.raw[:returned.value]
        if len(raw) < 8 + ctypes.sizeof(_NvmeProtocolSpecificData):
            raise _StorageApiError("NVMe Identify returned an incomplete response.")
        data_offset = int.from_bytes(raw[24:28], "little")
        data_len = int.from_bytes(raw[28:32], "little")
        start = 8 + data_offset
        if start < 8 or start + data_len > len(raw):
            raise _StorageApiError("NVMe Identify returned an invalid data offset.")
        return raw[start:start + data_len]
    finally:
        _close_handle(handle)


_NVME_VENDOR_IDS = {
    0x144D: "Samsung",
    0x8086: "Intel",
    0x1344: "Micron",
    0x15B7: "SanDisk / Western Digital",
    0x1C5C: "SK hynix",
    0x1E0F: "KIOXIA",
    0x1987: "Phison",
    0x1CC1: "ADATA",
    0x126F: "Silicon Motion",
    0x1B4B: "Marvell",
    0x2646: "Kingston",
    0x1E49: "Yangtze Memory",
}


def _nvme_manufacturer(vid):
    try:
        vid = int(vid)
    except Exception:
        return ""
    return _NVME_VENDOR_IDS.get(vid, f"PCI vendor 0x{vid:04X}")


def get_nvme_device_details(index):
    """
    Read NVMe controller/namespace identity and deallocation capability.

    ONCS bit 2 is Dataset Management. Without it the controller does not report
    support for the deallocation command Windows uses for TRIM.
    """
    ident = _query_nvme_identify(index, _NVME_IDENTIFY_CONTROLLER, 0)
    if len(ident) < 522:
        raise _StorageApiError("NVMe Identify Controller response was too short.")

    def ascii_field(start, end):
        return ident[start:end].decode("ascii", "replace").strip()

    vid = int.from_bytes(ident[0:2], "little")
    ssvid = int.from_bytes(ident[2:4], "little")
    oncs = int.from_bytes(ident[520:522], "little")
    oacs = int.from_bytes(ident[256:258], "little")
    details = {
        "nvme_vid": vid,
        "nvme_ssvid": ssvid,
        "nvme_manufacturer": _nvme_manufacturer(vid),
        "nvme_serial": ascii_field(4, 24),
        "nvme_model": ascii_field(24, 64),
        "nvme_firmware": ascii_field(64, 72),
        "nvme_oacs": oacs,
        "nvme_oncs": oncs,
        "nvme_dsm_supported": bool(oncs & 0x4),
        "nvme_write_zeroes_supported": bool(oncs & 0x8),
        "namespace_id": "",
        "namespace_size_lba": None,
        "namespace_size_bytes": None,
        "namespace_eui64": "",
        "namespace_nguid": "",
        "lba_size": None,
        "namespace_error": "",
    }

    try:
        ns = _query_nvme_identify(index, _NVME_IDENTIFY_NAMESPACE, 0)
        if len(ns) >= 128:
            nsze = int.from_bytes(ns[0:8], "little")
            ncap = int.from_bytes(ns[8:16], "little")
            flbas = ns[26] & 0x0F
            lba_size = 512
            lba_format_offset = 128 + (4 * flbas)
            if len(ns) >= lba_format_offset + 4:
                lbads = ns[lba_format_offset + 2]
                if 9 <= lbads <= 16:
                    lba_size = 1 << lbads
            details.update({
                "namespace_size_lba": nsze,
                "namespace_capacity_lba": ncap,
                "namespace_size_bytes": nsze * lba_size,
                "namespace_eui64": ns[120:128].hex(),
                "namespace_nguid": ns[104:120].hex(),
                "lba_size": lba_size,
            })
    except _StorageApiError as e:
        details["namespace_error"] = str(e)

    try:
        ns_list = _query_nvme_identify(index, _NVME_IDENTIFY_NAMESPACE_LIST, 0)
        if len(ns_list) >= 4:
            first_nsid = int.from_bytes(ns_list[0:4], "little")
            if first_nsid and first_nsid != 0xFFFFFFFF:
                details["namespace_id"] = first_nsid
    except _StorageApiError as e:
        if not details.get("namespace_error"):
            details["namespace_error"] = str(e)
    return details


def _build_dsm_trim_input(ranges):
    """
    Build DEVICE_MANAGE_DATA_SET_ATTRIBUTES + DEVICE_DATA_SET_RANGE[].

    The header is 28 bytes; the range array must be 8-byte aligned, so the
    first range starts at offset 32. TRIM_NOT_FS_ALLOCATED tells the storage
    stack these LBAs are not owned by a mounted file system.
    """
    if not ranges:
        raise ValueError("No TRIM ranges supplied.")
    buffer = bytearray(_DSM_HEADER_SIZE + 16 * len(ranges))
    struct.pack_into("<I", buffer, 0, 28)                  # Size / version
    struct.pack_into("<I", buffer, 4, _DEVICE_DSM_ACTION_TRIM)
    struct.pack_into("<I", buffer, 8, _DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED)
    struct.pack_into("<I", buffer, 12, 0)                  # ParameterBlockOffset
    struct.pack_into("<I", buffer, 16, 0)                  # ParameterBlockLength
    struct.pack_into("<I", buffer, 20, _DSM_HEADER_SIZE)   # DataSetRangesOffset
    struct.pack_into("<I", buffer, 24, 16 * len(ranges))   # DataSetRangesLength
    offset = _DSM_HEADER_SIZE
    for start, length in ranges:
        if start < 0 or length <= 0:
            raise ValueError("Invalid TRIM range.")
        struct.pack_into("<qQ", buffer, offset, int(start), int(length))
        offset += 16
    return bytes(buffer)


def _parse_dsm_output(raw):
    if raw is None or len(raw) < 16:
        return None
    return {
        "size": int.from_bytes(raw[0:4], "little"),
        "action": int.from_bytes(raw[4:8], "little"),
        "flags": int.from_bytes(raw[8:12], "little"),
        "operation_status": int.from_bytes(raw[12:16], "little"),
        "extended_error": int.from_bytes(raw[16:20], "little") if len(raw) >= 20 else 0,
        "target_error": int.from_bytes(raw[20:24], "little") if len(raw) >= 24 else 0,
    }


def send_trim_ranges(index, size_bytes, progress_callback=None, stop_event=None,
                     range_bytes=256 * 1024 * 1024, max_ranges=128, result=None,
                     expected_identity=None):
    """
    Submit TRIM/DISCARD/Deallocate for the whole target in aligned ranges.

    This is the same OS DSM interface for ATA TRIM and NVMe Dataset Management;
    the caller chooses the method text based on the device interface. A TRUE
    DeviceIoControl return is not enough: the DSM output status is checked and
    any non-zero completion status raises.
    """
    if result is None:
        result = {}
    result.update({
        "status": "NOT STARTED",
        "ranges_total": 0,
        "ranges_completed": 0,
        "bytes_trimmed": 0,
        "batches": 0,
        "operation_status": None,
        "last_error": "",
    })

    alignment = 4096
    usable = (int(size_bytes) // alignment) * alignment
    if usable <= 0:
        result["status"] = "FAILED"
        result["last_error"] = "Target is smaller than one aligned sector."
        raise _StorageApiError(result["last_error"])

    range_bytes = max(alignment, (int(range_bytes) // alignment) * alignment)
    ranges = []
    offset = 0
    while offset < usable:
        length = min(range_bytes, usable - offset)
        ranges.append((offset, length))
        offset += length
    if not ranges:
        result["status"] = "FAILED"
        result["last_error"] = "No TRIM ranges were generated."
        raise _StorageApiError(result["last_error"])

    result["ranges_total"] = len(ranges)
    k = _get_kernel32()
    handle = None
    try:
        handle = _open_physical_drive(index, write=True)
        # Confirm, on the exact handle used below, that this is still the
        # validated target. No command has been issued yet.
        _verify_handle_matches_expected(handle, expected_identity)
        for start_index in range(0, len(ranges), int(max_ranges)):
            if stop_event is not None and stop_event.is_set():
                result["status"] = "CANCELLED"
                result["last_error"] = "Cancelled by operator."
                raise RuntimeError("Cancelled")
            batch = ranges[start_index:start_index + int(max_ranges)]
            payload = _build_dsm_trim_input(batch)
            out_size = 64
            out = ctypes.create_string_buffer(out_size)
            returned = wintypes.DWORD(0)
            ok = k.DeviceIoControl(
                handle, _IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
                payload, len(payload), out, out_size, ctypes.byref(returned), None,
            )
            if not ok:
                err = ctypes.get_last_error()
                result["status"] = "FAILED"
                result["last_error"] = _storage_error_hint(err)
                raise _StorageApiError(
                    f"TRIM/DISCARD request failed: {_storage_error_hint(err)}",
                    winerror=err)
            parsed = _parse_dsm_output(out.raw[:returned.value])
            if parsed is None:
                result["status"] = "FAILED"
                result["last_error"] = "The device returned no DSM completion status."
                raise _StorageApiError(result["last_error"])
            result["operation_status"] = parsed["operation_status"]
            if (parsed["operation_status"] != 0 or parsed["extended_error"] != 0
                    or parsed["target_error"] != 0):
                result["status"] = "FAILED"
                result["last_error"] = (
                    "The device reported a DSM failure "
                    f"(operation={parsed['operation_status']}, "
                    f"extended={parsed['extended_error']}, "
                    f"target={parsed['target_error']})."
                )
                raise _StorageApiError(
                    result["last_error"],
                    operation_status=parsed["operation_status"],
                    extended_error=parsed["extended_error"],
                    target_error=parsed["target_error"])
            result["ranges_completed"] += len(batch)
            result["bytes_trimmed"] += sum(length for _, length in batch)
            result["batches"] += 1
            if progress_callback is not None:
                progress_callback(result["ranges_completed"], result["ranges_total"])
        result["status"] = "SUCCESS"
        return result
    except Exception as e:
        if result.get("status") not in ("CANCELLED", "FAILED"):
            result["status"] = "FAILED"
        if not result.get("last_error"):
            result["last_error"] = str(e)
        raise
    finally:
        _close_handle(handle)


# ---------- ATA Security / Secure Erase (Phase 3A) ----------
class _AtaCommandError(_StorageApiError):
    def __init__(self, message, winerror=None, status=None, error=None,
                 command=None):
        super().__init__(message, winerror=winerror)
        self.status = status
        self.error = error
        self.command = command


class _AtaRecoveryRequired(RuntimeError):
    """
    Raised only when a temporary ATA password may still be active and could
    lock the drive after the next power cycle. The recovery code is held on the
    exception object so the UI can display it once; it is never written to a
    certificate, JSON metadata, or log.
    """
    def __init__(self, message, recovery_code):
        super().__init__(message)
        self.recovery_code = recovery_code
        self.recovery_required = True


class _AtaCredential:
    """In-memory temporary ATA user password. Wiped after use."""
    def __init__(self):
        text = "".join(
            secrets.choice(_ATA_PASSWORD_ALPHABET)
            for _ in range(_ATA_PASSWORD_LENGTH))
        self._data = bytearray(text.encode("ascii"))
        self._wiped = False

    def payload(self):
        return bytes(self._data)

    def recovery_code(self):
        return bytes(self._data).decode("ascii", "replace")

    def wipe(self):
        if self._wiped:
            return
        for i in range(len(self._data)):
            self._data[i] = 0
        self._wiped = True

    def __del__(self):
        try:
            self.wipe()
        except Exception:
            pass


def _ata_aligned_buffer(size, alignment=4096):
    """Allocate a host buffer and return an aligned pointer inside it."""
    if ctypes is None or wintypes is None:
        raise RuntimeError("ATA pass-through requires Windows ctypes support.")
    raw = ctypes.create_string_buffer(int(size) + int(alignment))
    address = ctypes.addressof(raw)
    aligned = (address + int(alignment) - 1) & ~(int(alignment) - 1)
    return raw, ctypes.c_void_p(aligned)


def _ata_pass_through(handle, command, features=0, sector_count=0,
                      sector_number=0, cylinder_low=0, cylinder_high=0,
                      device=0, data=None, data_in=False, timeout=30,
                      flags=0, expected_identity=None):
    """
    Issue one ATA command through IOCTL_ATA_PASS_THROUGH_DIRECT.

    This is the real Windows ATA pass-through interface. A successful
    DeviceIoControl return is not enough: the returned ATA status/error
    registers are checked as well.
    """
    if ctypes is None or wintypes is None or _AtaPassThroughDirect is None:
        raise RuntimeError("ATA pass-through requires Windows ctypes support.")
    if expected_identity:
        _verify_handle_matches_expected(handle, expected_identity)

    k = _get_kernel32()
    payload = bytes(data) if data is not None else b""
    if data_in and payload:
        raise ValueError("An ATA data-in command cannot supply an output payload.")
    if not data_in and payload and len(payload) != _ATA_SECURITY_DATA_SIZE:
        raise ValueError("ATA Security command data must be exactly 512 bytes.")

    transfer_size = _ATA_SECURITY_DATA_SIZE if (data_in or payload) else 0
    raw = None
    pointer = None
    if transfer_size:
        raw, pointer = _ata_aligned_buffer(transfer_size, 4096)
        if payload:
            ctypes.memmove(pointer.value, payload, len(payload))

    aptd = _AtaPassThroughDirect()
    aptd.Length = ctypes.sizeof(_AtaPassThroughDirect)
    aptd.AtaFlags = int(flags) | _ATA_FLAGS_DRDY_REQUIRED
    if data_in:
        aptd.AtaFlags |= _ATA_FLAGS_DATA_IN
    elif payload:
        aptd.AtaFlags |= _ATA_FLAGS_DATA_OUT
    aptd.PathId = 0
    aptd.TargetId = 0
    aptd.Lun = 0
    aptd.ReservedAsUchar = 0
    aptd.DataTransferLength = transfer_size
    aptd.TimeOutValue = max(1, int(timeout))
    aptd.ReservedAsUlong = 0
    aptd.DataBuffer = pointer.value if pointer is not None else None

    registers = [features, sector_count, sector_number, cylinder_low,
                 cylinder_high, device, command, 0]
    for i, value in enumerate(registers):
        aptd.PreviousTaskFile[i] = 0
        aptd.CurrentTaskFile[i] = int(value) & 0xFF

    out = _AtaPassThroughDirect()
    out.Length = ctypes.sizeof(_AtaPassThroughDirect)
    returned = wintypes.DWORD(0)
    ok = k.DeviceIoControl(
        handle, _IOCTL_ATA_PASS_THROUGH_DIRECT,
        ctypes.byref(aptd), ctypes.sizeof(aptd),
        ctypes.byref(out), ctypes.sizeof(out),
        ctypes.byref(returned), None,
    )
    if not ok:
        err = ctypes.get_last_error()
        hint = _storage_error_hint(err)
        if command in _ATA_SECURITY_COMMANDS and err in (1, 5, 31, 50, 87, 1117):
            hint += (
                " Windows 8 and later may block ATA Security Group commands "
                "outside WinPE. No erase was performed and no fallback method "
                "was attempted."
            )
        raise _AtaCommandError(
            f"ATA command 0x{int(command):02X} failed: {hint}",
            winerror=err, command=command)

    status = int(out.CurrentTaskFile[6])
    error = int(out.CurrentTaskFile[0])
    if status & 0x80:
        raise _AtaCommandError(
            f"ATA command 0x{int(command):02X} returned with BSY still set "
            f"(status=0x{status:02X}, error=0x{error:02X}).",
            status=status, error=error, command=command)
    if status & 0x01 or status & 0x20:
        raise _AtaCommandError(
            f"ATA command 0x{int(command):02X} failed "
            f"(status=0x{status:02X}, error=0x{error:02X}).",
            status=status, error=error, command=command)

    if data_in:
        if raw is None or pointer is None:
            raise _AtaCommandError(
                f"ATA command 0x{int(command):02X} returned no data buffer.",
                status=status, error=error, command=command)
        return ctypes.string_at(pointer.value, transfer_size)
    return None


def _ata_string(words, start, count):
    raw = bytearray()
    for i in range(start, start + count):
        word = words[i]
        raw.append(word & 0xFF)
        raw.append((word >> 8) & 0xFF)
    for i in range(0, len(raw) - 1, 2):
        raw[i], raw[i + 1] = raw[i + 1], raw[i]
    return bytes(raw).decode("ascii", "replace").strip("\x00 ").strip()


def parse_ata_identify(data):
    """Parse the 512-byte IDENTIFY DEVICE response into useful fields."""
    if not data or len(data) < 512:
        raise _AtaCommandError("IDENTIFY DEVICE returned fewer than 512 bytes.")
    words = list(struct.unpack("<256H", data[:512]))

    def erase_time(word):
        if word in (0, 0xFFFF):
            return None
        if word & 0x8000:
            value = word & 0x7FFF
        else:
            value = word & 0x00FF
        if value == 0:
            return None
        return value * 2  # minutes

    security = words[128]
    lba48 = (words[100] | (words[101] << 16) |
             (words[102] << 32) | (words[103] << 48))
    lba28 = words[60] | (words[61] << 16)
    sector_size = 512
    if words[106] & 0x1000:
        exponent = words[106] & 0x000F
        if 0 <= exponent <= 6:
            sector_size = 512 << exponent
    total_sectors = lba48 if lba48 else lba28
    transport = words[222]
    transport_major = (transport >> 12) & 0x0F
    rotation = words[217]
    if rotation == 1:
        rotation_text = "Non-rotating (SSD)"
    elif 0x0401 <= rotation <= 0xFFFE:
        rotation_text = f"{rotation} RPM"
    else:
        rotation_text = "Not reported"

    return {
        "serial": _ata_string(words, 10, 10),
        "firmware": _ata_string(words, 23, 4),
        "model": _ata_string(words, 27, 20),
        "word_82": words[82],
        "word_83": words[83],
        "word_84": words[84],
        "word_85": words[85],
        "word_86": words[86],
        "word_87": words[87],
        "word_88": words[88],
        "word_89": words[89],
        "word_90": words[90],
        "word_128": security,
        "word_217": rotation,
        "word_222": transport,
        "security_supported": bool(security & 0x0001),
        "security_enabled": bool(security & 0x0002),
        "security_locked": bool(security & 0x0004),
        "security_frozen": bool(security & 0x0008),
        "security_count_expired": bool(security & 0x0010),
        "enhanced_erase_supported": bool(security & 0x0020),
        "master_password_capability": (
            "Maximum" if (security & 0x0100) else "High"),
        "normal_erase_time_minutes": erase_time(words[89]),
        "enhanced_erase_time_minutes": erase_time(words[90]),
        "transport_major": transport_major,
        "transport_minor": (transport >> 8) & 0x0F,
        "transport": (
            "SATA" if transport_major == 1 else
            "ATA" if transport_major == 0 else
            f"Transport {transport_major}"),
        "rotation_rate": rotation_text,
        "is_rotational": bool(0x0401 <= rotation <= 0xFFFE),
        "lba48_sectors": lba48,
        "lba28_sectors": lba28,
        "logical_sector_size": sector_size,
        "capacity_bytes": (total_sectors * sector_size) if total_sectors else None,
    }


def _ata_identify_on_handle(handle, expected_identity=None):
    data = _ata_pass_through(
        handle, _ATA_CMD_IDENTIFY_DEVICE, data_in=True, timeout=30,
        expected_identity=expected_identity)
    return parse_ata_identify(data)


def query_ata_identify(index, expected_identity=None):
    """Read-only ATA IDENTIFY DEVICE query (no security state change)."""
    handle = _open_physical_drive(index, write=False)
    try:
        return _ata_identify_on_handle(handle, expected_identity)
    finally:
        _close_handle(handle)


def _ata_security_payload(password, identifier=0, security_level=0,
                          erase_mode=0):
    if len(password) != _ATA_PASSWORD_LENGTH:
        raise ValueError("ATA password must be exactly 32 bytes.")
    buffer = bytearray(_ATA_SECURITY_DATA_SIZE)
    control = 0
    if identifier:
        control |= 0x0001
    if security_level:
        control |= 0x0100
    if erase_mode:
        control |= 0x0002
    struct.pack_into("<H", buffer, 0, control)
    buffer[2:2 + _ATA_PASSWORD_LENGTH] = password
    return bytes(buffer)


def _ata_security_command(handle, command, password=None, enhanced=False,
                          timeout=30, expected_identity=None):
    if command == _ATA_CMD_SECURITY_ERASE_PREPARE:
        return _ata_pass_through(
            handle, command, timeout=timeout,
            expected_identity=expected_identity)
    if password is None:
        raise ValueError("This ATA Security command requires a password.")
    erase_mode = 1 if (
        command == _ATA_CMD_SECURITY_ERASE_UNIT and enhanced) else 0
    payload = _ata_security_payload(password, erase_mode=erase_mode)
    # Newer ATA standards put the erase mode in the control word; older drives
    # also inspect the Features register. Setting both is compatible.
    features = 0x02 if (
        command == _ATA_CMD_SECURITY_ERASE_UNIT and enhanced) else 0
    return _ata_pass_through(
        handle, command, features=features, data=payload, data_in=False,
        timeout=timeout, expected_identity=expected_identity)


def _ata_security_state_summary(identify):
    if not identify:
        return "Unknown"
    if not identify.get("security_supported"):
        return "Not supported"
    states = ["enabled" if identify.get("security_enabled") else "disabled"]
    if identify.get("security_locked"):
        states.append("locked")
    if identify.get("security_frozen"):
        states.append("frozen")
    if identify.get("security_count_expired"):
        states.append("count expired")
    return ", ".join(states)


def validate_ata_security_target(identify, enhanced=False):
    """Refuse unsafe ATA Security states before any password is set."""
    if not identify:
        raise RuntimeError("ATA IDENTIFY data is unavailable.")
    if not identify.get("security_supported"):
        raise RuntimeError(
            "The drive does not report ATA Security feature-set support. "
            "ATA Secure Erase is unavailable; no other destructive method "
            "was substituted.")
    if identify.get("security_frozen"):
        raise RuntimeError(
            "The drive is in the ATA Security FROZEN state. Security commands "
            "are refused until the drive is power-cycled (a full power removal, "
            "not a reboot). No erase was performed.")
    if identify.get("security_locked"):
        raise RuntimeError(
            "The drive is ATA Security LOCKED. It must be unlocked with its "
            "existing password before DELitALL can erase it. No erase was "
            "performed.")
    if identify.get("security_enabled"):
        raise RuntimeError(
            "The drive already has ATA Security enabled (a user password is "
            "set). DELitALL will not guess or replace an existing password. "
            "Remove the existing password with the vendor tool, then retry. "
            "No erase was performed.")
    if identify.get("security_count_expired"):
        raise RuntimeError(
            "The drive's ATA Security password attempt counter has expired. "
            "The drive will not accept security commands until it is reset by "
            "the vendor. No erase was performed.")
    if identify.get("transport_major") != 1:
        raise RuntimeError(
            "The drive does not report a direct SATA transport "
            f"(reported: {identify.get('transport')}). ATA Security Group "
            "commands are not permitted through this controller mode. No erase "
            "was performed.")
    if identify.get("is_rotational"):
        raise RuntimeError(
            "The drive reports a rotational rate "
            f"({identify.get('rotation_rate')}), so it is not an SSD. This "
            "method is restricted to SATA SSDs. No erase was performed.")
    if enhanced and not identify.get("enhanced_erase_supported"):
        raise RuntimeError(
            "The drive does not report Enhanced Security Erase support. "
            "DELitALL will not silently substitute normal Secure Erase. "
            "Select the normal ATA Secure Erase method or use the vendor tool. "
            "No erase was performed.")


def _try_disable_password(handle, credential, operations, details, reason):
    """
    Remove the temporary user password after a failure or cancellation.

    If the drive reports LOCKED (for example because it was power-cycled after
    SET PASSWORD), SECURITY UNLOCK is issued first with the same temporary
    password. The existing-password LOCKED case is refused earlier; this path
    only ever uses the credential DELitALL generated for this operation.
    """
    locked = False
    try:
        state = _ata_identify_on_handle(handle)
        locked = bool(state.get("security_locked"))
        details["cleanup_security_state"] = _ata_security_state_summary(state)
    except Exception as e:
        details["cleanup_identify_error"] = str(e)

    if locked:
        try:
            _ata_security_command(
                handle, _ATA_CMD_SECURITY_UNLOCK,
                credential.payload(), timeout=60)
            details["password_unlocked"] = True
            details["password_unlock_error"] = ""
            _record_ssd_operation(
                operations, "ATA SECURITY UNLOCK", "SUCCESS",
                reason + " Temporary password accepted; drive unlocked.")
        except Exception as e:
            details["password_unlocked"] = False
            details["password_unlock_error"] = str(e)
            details["password_disabled"] = False
            details["password_disable_error"] = (
                "The drive is locked and SECURITY UNLOCK failed: " + str(e))
            _record_ssd_operation(
                operations, "ATA SECURITY UNLOCK", "FAILED",
                reason + " " + str(e))
            return False, e

    try:
        _ata_security_command(
            handle, _ATA_CMD_SECURITY_DISABLE_PASSWORD,
            credential.payload(), timeout=60)
        details["password_disabled"] = True
        details["password_disable_error"] = ""
        _record_ssd_operation(
            operations, "ATA SECURITY DISABLE PASSWORD", "SUCCESS",
            reason + " Temporary password removed.")
        return True, None
    except Exception as e:
        details["password_disabled"] = False
        details["password_disable_error"] = str(e)
        _record_ssd_operation(
            operations, "ATA SECURITY DISABLE PASSWORD", "FAILED",
            reason + " " + str(e))
        return False, e


def ata_secure_erase(index, progress_callback, stop_event=None,
                     enhanced=False, size_bytes=None,
                     validation_callback=None, operations=None, details=None,
                     expected_identity=None):
    """
    Execute a real ATA Security erase sequence on a directly attached SATA SSD:

        IDENTIFY DEVICE
        SECURITY SET PASSWORD (temporary random user password)
        SECURITY ERASE PREPARE
        SECURITY ERASE UNIT (Normal or Enhanced)
        IDENTIFY DEVICE (post-erase security-state verification)

    Normal and Enhanced are separate modes. Enhanced is never substituted for
    Normal, and no other destructive method is used as a fallback.
    """
    operations = operations if operations is not None else []
    details = details if details is not None else {}
    total_start = time.time()
    details["ata_method"] = "Enhanced" if enhanced else "Normal"
    details["ata_enhanced_requested"] = bool(enhanced)
    details["erase_unit_issued"] = False
    details["completion_status"] = "NOT STARTED"
    details["final_security_state"] = "Unknown"
    details["verification_result"] = "NOT PERFORMED"
    details["credential_generated"] = False
    details["credential_never_stored"] = True

    handle = None
    credential = None
    try:
        if stop_event is not None and stop_event.is_set():
            raise RuntimeError("Cancelled")
        if validation_callback is not None:
            validation_callback()

        try:
            descriptor = query_device_descriptor(index)
        except _StorageApiError as e:
            details["device_descriptor_error"] = str(e)
            raise RuntimeError(f"Unable to verify the SATA device interface: {e}")
        details["device_descriptor"] = descriptor
        if descriptor.get("bus_type") not in (3, 11):
            raise RuntimeError(
                "The OS reports this device on bus "
                f"'{descriptor.get('bus_type_name')}', not SATA/ATA. Aborting.")
        if expected_identity is None:
            expected_identity = descriptor

        handle = _open_physical_drive(index, write=True)
        _verify_handle_matches_expected(handle, expected_identity)

        if progress_callback is not None:
            progress_callback("ata_identify", 0, 0, None, None)
        identify_before = _ata_identify_on_handle(handle)
        details["identify_before"] = identify_before
        details["ata_security_supported"] = identify_before.get(
            "security_supported")
        details["ata_enhanced_supported"] = identify_before.get(
            "enhanced_erase_supported")
        details["security_state_before"] = _ata_security_state_summary(
            identify_before)
        details["ata_reported_normal_erase_minutes"] = identify_before.get(
            "normal_erase_time_minutes")
        details["ata_reported_enhanced_erase_minutes"] = identify_before.get(
            "enhanced_erase_time_minutes")
        _record_ssd_operation(
            operations, "ATA IDENTIFY DEVICE", "SUCCESS",
            f"Model={identify_before.get('model')}; "
            f"Serial={identify_before.get('serial')}; "
            f"Firmware={identify_before.get('firmware')}; "
            f"Transport={identify_before.get('transport')}; "
            f"Security={details['security_state_before']}; "
            f"Enhanced erase="
            f"{'supported' if details['ata_enhanced_supported'] else 'not supported'}.")

        validate_ata_security_target(identify_before, enhanced=enhanced)

        if size_bytes and identify_before.get("capacity_bytes"):
            selected = int(size_bytes)
            reported = int(identify_before["capacity_bytes"])
            if abs(selected - reported) > 1024 * 1024:
                raise RuntimeError(
                    "The ATA IDENTIFY capacity does not match the selected "
                    f"target ({reported} vs {selected} bytes). Aborting to "
                    "prevent erasing the wrong device.")

        reported_minutes = (
            identify_before.get("enhanced_erase_time_minutes") if enhanced
            else identify_before.get("normal_erase_time_minutes"))
        if reported_minutes:
            estimated_seconds = int(reported_minutes) * 60
            timeout = max(120, estimated_seconds * 2 + 300)
        else:
            estimated_seconds = None
            timeout = 7200
        timeout = min(int(timeout), 24 * 3600)
        details["ata_reported_erase_minutes"] = reported_minutes
        details["ata_erase_estimated_seconds"] = estimated_seconds
        details["ata_erase_timeout_seconds"] = timeout

        if validation_callback is not None:
            validation_callback()
        if stop_event is not None and stop_event.is_set():
            raise RuntimeError("Cancelled")

        credential = _AtaCredential()
        details["credential_generated"] = True
        details["credential_length_bytes"] = _ATA_PASSWORD_LENGTH

        if progress_callback is not None:
            progress_callback("ata_set_password", 0, 0, None, None)
        try:
            _ata_security_command(
                handle, _ATA_CMD_SECURITY_SET_PASSWORD,
                credential.payload(), timeout=60,
                expected_identity=expected_identity)
        except Exception as e:
            _record_ssd_operation(
                operations, "ATA SECURITY SET PASSWORD", "FAILED", str(e))
            details["password_set"] = False
            details["completion_status"] = "FAILED"
            raise
        details["password_set"] = True
        _record_ssd_operation(
            operations, "ATA SECURITY SET PASSWORD", "SUCCESS",
            "Temporary user password set in drive security memory; value not recorded.")

        if stop_event is not None and stop_event.is_set():
            details["completion_status"] = "CANCELLED"
            disabled, _ = _try_disable_password(
                handle, credential, operations, details,
                "Operation cancelled after setting the temporary password.")
            if not disabled:
                raise _AtaRecoveryRequired(
                    "Operation was cancelled after the temporary ATA password "
                    "was set, and the password could not be removed. The drive "
                    "may be security-enabled or locked after the next power "
                    "cycle. A recovery credential is available.",
                    credential.recovery_code())
            raise RuntimeError("Cancelled")

        if validation_callback is not None:
            validation_callback()
        if stop_event is not None and stop_event.is_set():
            details["completion_status"] = "CANCELLED"
            disabled, _ = _try_disable_password(
                handle, credential, operations, details,
                "Operation cancelled before ATA erase preparation.")
            if not disabled:
                raise _AtaRecoveryRequired(
                    "Operation was cancelled before ATA erase preparation, and "
                    "the temporary password could not be removed. The drive may "
                    "be security-enabled or locked after the next power cycle. "
                    "A recovery credential is available.",
                    credential.recovery_code())
            raise RuntimeError("Cancelled")

        if progress_callback is not None:
            progress_callback("ata_erase_prepare", 0, 0, None, None)
        try:
            _ata_security_command(
                handle, _ATA_CMD_SECURITY_ERASE_PREPARE, timeout=60,
                expected_identity=expected_identity)
        except Exception as e:
            _record_ssd_operation(
                operations, "ATA SECURITY ERASE PREPARE", "FAILED", str(e))
            details["erase_prepare"] = False
            details["completion_status"] = "FAILED"
            disabled, _ = _try_disable_password(
                handle, credential, operations, details,
                "ATA ERASE PREPARE failed.")
            if not disabled:
                raise _AtaRecoveryRequired(
                    f"ATA ERASE PREPARE failed ({e}) and the temporary password "
                    "could not be removed. The drive may be security-enabled or "
                    "locked after the next power cycle. A recovery credential "
                    "is available.",
                    credential.recovery_code())
            raise
        details["erase_prepare"] = True
        _record_ssd_operation(
            operations, "ATA SECURITY ERASE PREPARE", "SUCCESS",
            "Drive prepared for the immediately following SECURITY ERASE UNIT command.")

        # SECURITY ERASE PREPARE must be immediately followed by ERASE UNIT.
        # No identity query or other command is inserted between them.
        if progress_callback is not None:
            progress_callback(
                "ata_erase_start", 0,
                estimated_seconds if estimated_seconds else 0, None, None)
        details["erase_unit_issued"] = True
        _record_ssd_operation(
            operations,
            "ATA Enhanced Security Erase Unit" if enhanced
            else "ATA Security Erase Unit",
            "STARTED",
            f"Issued SECURITY ERASE UNIT (mode="
            f"{'Enhanced' if enhanced else 'Normal'}); waiting for drive completion.")

        timer_stop = threading.Event()
        timer_thread = None
        if progress_callback is not None:
            def _timer():
                started = time.time()
                while not timer_stop.wait(2):
                    elapsed = time.time() - started
                    try:
                        progress_callback(
                            "ata_erase_wait", elapsed,
                            estimated_seconds if estimated_seconds else 0,
                            None, None)
                    except Exception:
                        pass
            timer_thread = threading.Thread(target=_timer, daemon=True)
            timer_thread.start()
        try:
            _ata_security_command(
                handle, _ATA_CMD_SECURITY_ERASE_UNIT,
                credential.payload(), enhanced=enhanced, timeout=timeout)
        except Exception as e:
            details["erase_unit_status"] = "FAILED"
            details["completion_status"] = "FAILED"
            _record_ssd_operation(
                operations,
                "ATA Enhanced Security Erase Unit" if enhanced
                else "ATA Security Erase Unit",
                "FAILED", str(e))
            disabled, _ = _try_disable_password(
                handle, credential, operations, details,
                "ATA SECURITY ERASE UNIT failed.")
            if not disabled:
                raise _AtaRecoveryRequired(
                    f"ATA SECURITY ERASE UNIT failed ({e}) and the temporary "
                    "password could not be removed. The drive may be "
                    "security-enabled or locked after the next power cycle. "
                    "A recovery credential is available.",
                    credential.recovery_code())
            raise
        finally:
            timer_stop.set()
            if timer_thread is not None:
                timer_thread.join(timeout=1.0)

        details["erase_unit_status"] = "SUCCESS"
        _record_ssd_operation(
            operations,
            "ATA Enhanced Security Erase Unit" if enhanced
            else "ATA Security Erase Unit",
            "SUCCESS",
            "SECURITY ERASE UNIT completed with no ATA error reported.")

        # The standard says security is disabled and the user password is
        # invalidated on success. Verify the drive's reported state instead of
        # assuming it.
        post_identify = None
        post_error = None
        for _attempt in range(5):
            try:
                post_identify = _ata_identify_on_handle(handle)
                break
            except Exception as e:
                post_error = e
                time.sleep(2)
        if post_identify is None:
            details["identify_after_error"] = (
                str(post_error) if post_error else "Unknown")
            details["final_security_state"] = (
                "Unknown (post-erase IDENTIFY failed)")
            details["completion_status"] = (
                "COMMAND COMPLETED - FINAL STATE UNKNOWN")
            details["verification_result"] = (
                "UNKNOWN (post-erase IDENTIFY failed)")
            _record_ssd_operation(
                operations, "Post-erase ATA IDENTIFY DEVICE", "FAILED",
                details["identify_after_error"])
            raise _AtaRecoveryRequired(
                "The ATA erase command reported success, but the drive did not "
                "answer the post-erase identity check. The final security state "
                "is unknown. A temporary recovery credential is available.",
                credential.recovery_code())

        details["identify_after"] = post_identify
        details["security_state_after"] = _ata_security_state_summary(
            post_identify)
        details["final_security_state"] = details["security_state_after"]

        if post_identify.get("security_enabled") or post_identify.get("security_locked"):
            disabled, _ = _try_disable_password(
                handle, credential, operations, details,
                "Post-erase security state still reports enabled/locked.")
            post_identify = None
            try:
                post_identify = _ata_identify_on_handle(handle)
            except Exception:
                pass
            if not disabled:
                details["completion_status"] = (
                    "COMMAND COMPLETED - SECURITY STATE NOT CLEARED")
                details["verification_result"] = (
                    "FAILED (security state not cleared)")
                raise _AtaRecoveryRequired(
                    "The ATA erase command completed, but the drive still "
                    "reports ATA Security enabled or locked. The temporary "
                    "password could not be removed. A recovery credential is "
                    "available.",
                    credential.recovery_code())
            if post_identify is None:
                details["final_security_state"] = (
                    "Unknown (post-disable IDENTIFY failed)")
                details["completion_status"] = (
                    "COMMAND COMPLETED - FINAL STATE UNKNOWN")
                details["verification_result"] = (
                    "UNKNOWN (post-disable IDENTIFY failed)")
                raise _AtaRecoveryRequired(
                    "The ATA erase command completed and the temporary password "
                    "was removed, but the drive did not answer the post-disable "
                    "identity check. The final security state is unknown. A "
                    "recovery credential is available.",
                    credential.recovery_code())
            details["identify_after"] = post_identify
            details["security_state_after"] = _ata_security_state_summary(
                post_identify)
            details["final_security_state"] = details["security_state_after"]
            if (post_identify.get("security_enabled") or
                    post_identify.get("security_locked")):
                details["completion_status"] = (
                    "COMMAND COMPLETED - SECURITY STATE NOT CLEARED")
                details["verification_result"] = (
                    "FAILED (security state not cleared)")
                raise _AtaRecoveryRequired(
                    "The ATA erase command completed, but the drive still "
                    "reports ATA Security enabled or locked after the temporary "
                    "password was removed. A recovery credential is available.",
                    credential.recovery_code())
            details["verification_result"] = "SECURITY DISABLED AFTER ERASE"
        else:
            details["verification_result"] = (
                "PASSED (security disabled after erase)")

        details["completion_status"] = "SUCCESS"
        details["total_duration_seconds"] = round(time.time() - total_start, 2)
        return time.time() - total_start
    finally:
        if credential is not None:
            credential.wipe()
        _close_handle(handle)


# ---------- Sector hashing helpers ----------
def sha256_bytes(data: bytes) -> str:
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()

def sha256_of_zeros(n: int) -> str:
    return sha256_bytes(b'\x00' * n)

def select_random_sector_offsets(index: int, num: int = 30, sector_size: int = 4096):
    """
    Return a list of byte offsets (sector-aligned) to sample on PhysicalDrive{index}.
    Uses determine_disk_size() to pick positions.
    """
    phys_path = rf"\\.\PhysicalDrive{index}"
    size = determine_disk_size(index, phys_path)
    if size <= sector_size:
        return []
    # calculate maximum sector start
    max_start = size - sector_size
    # pick random offsets aligned to sector_size
    offsets = set()
    # ensure reproducibility optionally - here we use random.SystemRandom
    rnd = random.SystemRandom()
    while len(offsets) < num:
        off = rnd.randint(0, max_start)
        # align
        off = (off // sector_size) * sector_size
        offsets.add(off)
    return sorted(offsets)

def read_sector_hashes(index: int, offsets: list, sector_size: int = 4096):
    """
    Read the sectors at the given offsets and return dict { offset: hash or error-string }.
    Requires admin privileges on Windows for raw device reads.
    """
    phys_path = rf"\\.\PhysicalDrive{index}"
    results = {}
    try:
        with open(phys_path, "rb", buffering=0) as f:
            for off in offsets:
                try:
                    f.seek(off)
                    data = f.read(sector_size)
                    if not data:
                        results[off] = {"error": "read_zero_bytes", "hash": None}
                    else:
                        results[off] = {"hash": sha256_bytes(data)}
                except Exception as e:
                    results[off] = {"error": str(e), "hash": None}
    except PermissionError:
        # permission error
        for off in offsets:
            results[off] = {"error": "permission_denied", "hash": None}
    except FileNotFoundError:
        for off in offsets:
            results[off] = {"error": "device_not_found", "hash": None}
    except Exception as e:
        for off in offsets:
            results[off] = {"error": str(e), "hash": None}
    return results

# ---------- Zero-fill overwrite (worker) ----------
def zero_fill_physical_drive(index, progress_callback, stop_event=None, chunk_mb=8,
                             target_path=None, size_bytes=None):
    # target_path / size_bytes are optional and default to the real physical
    # drive. They allow the same code to be exercised safely against a test
    # file without changing the production behaviour.
    phys_path = target_path or r"\\.\PhysicalDrive{}".format(index)
    if size_bytes is None:
        if pythoncom is not None:
            try:
                pythoncom.CoInitialize()
            except Exception:
                pass
        try:
            size_bytes = determine_disk_size(index, phys_path)
        finally:
            if pythoncom is not None:
                try:
                    pythoncom.CoUninitialize()
                except Exception:
                    pass
    if not size_bytes or size_bytes <= 0:
        # Never fake a real wipe when the target size is unknown.
        raise RuntimeError("Unable to determine disk size. Aborting without writing.")
    chunk = chunk_mb * 1024 * 1024
    written = 0
    start = time.time()
    try:
        with open(phys_path, "r+b", buffering=0) as f:
            f.seek(0)
            zero = b'\x00' * chunk
            while written < size_bytes:
                if stop_event is not None and stop_event.is_set():
                    raise RuntimeError("Cancelled")
                to_write = chunk if (size_bytes - written) >= chunk else (size_bytes - written)
                n = f.write(zero[:to_write])
                if n is None:
                    n = to_write
                if n <= 0:
                    raise IOError("short write")
                written += n
                progress_callback(written, size_bytes)
    except PermissionError:
        raise RuntimeError("Permission denied. Run DELitALL as Administrator and ensure the disk is not read-only.")
    except FileNotFoundError:
        raise RuntimeError(f"Device path not found: {phys_path}")
    except RuntimeError:
        raise
    except Exception as e:
        # Do not fall back to simulated progress: a failed real write must not
        # be reported as a successful wipe.
        raise RuntimeError(f"Raw write failed: {e}")
    duration = time.time() - start
    return duration

# ---------- Multi-pass overwrite engine ----------
# Gutmann's 27 fixed patterns (passes 5-31 of the documented 35-pass sequence).
# The full sequence is 4 random passes, these 27 patterns in order, then 4 more
# random passes. Gutmann is a legacy technique; the number of passes alone does
# not provide additional security on modern drives.
GUTMANN_PATTERNS = [
    b"\x55",
    b"\xAA",
    b"\x92\x49\x24",
    b"\x49\x24\x92",
    b"\x24\x92\x49",
    b"\x00\x11\x22",
    b"\x11\x22\x33",
    b"\x22\x33\x44",
    b"\x33\x44\x55",
    b"\x44\x55\x66",
    b"\x55\x66\x77",
    b"\x66\x77\x88",
    b"\x77\x88\x99",
    b"\x88\x99\xAA",
    b"\x99\xAA\xBB",
    b"\xAA\xBB\xCC",
    b"\xBB\xCC\xDD",
    b"\xCC\xDD\xEE",
    b"\xDD\xEE\xFF",
    b"\xEE\xFF\x00",
    b"\xFF\x00\x11",
    b"\x92\x49\x24",
    b"\x49\x24\x92",
    b"\x24\x92\x49",
    b"\x6D\xB6\xDB",
    b"\xB6\xDB\x6D",
    b"\xDB\x6D\xB6",
]
GUTMANN_PASS_COUNT = 35


class _WriteCancelled(RuntimeError):
    def __init__(self, message, passes_completed=0):
        super().__init__(message)
        self.passes_completed = passes_completed


def _normalise_chunk_size(chunk_mb):
    chunk = int(max(1, chunk_mb) * 1024 * 1024)
    # Raw device writes should stay sector aligned.
    chunk = (chunk // 512) * 512
    return max(chunk, 512)


def _zero_pass_builder(chunk_size):
    buf = b"\x00" * chunk_size
    return lambda n: buf[:n]


def _pattern_pass_builder(pattern, chunk_size):
    if not pattern:
        raise ValueError("Empty overwrite pattern.")
    plen = len(pattern)
    # Keep the repeated pattern continuous across chunk boundaries. A 3-byte
    # Gutmann pattern must not restart at every 8 MB write boundary.
    state = {"phase": 0, "cache": {}}

    def build(n):
        phase = state["phase"]
        key = (phase, n)
        buf = state["cache"].get(key)
        if buf is None:
            total = phase + n
            repeats = (total + plen - 1) // plen
            stream = (pattern * repeats)[:total]
            buf = stream[phase:total]
            state["cache"][key] = buf
            # The phase repeats every plen chunks; keep memory bounded.
            if len(state["cache"]) > plen + 1:
                state["cache"].clear()
        state["phase"] = (phase + n) % plen
        return buf

    def release():
        state["cache"].clear()
        state["phase"] = 0

    build.release = release
    return build


def _random_pass_builder():
    # os.urandom is the operating system's cryptographically secure RNG.
    return lambda n: os.urandom(n)


def _write_all(f, data):
    view = memoryview(data)
    total = len(view)
    done = 0
    while done < total:
        n = f.write(view[done:])
        if n is None:
            n = total - done
        if n <= 0:
            raise IOError("short write")
        done += n
    return done


def _run_overwrite_passes(index, pass_builders, progress_callback,
                          stop_event=None, chunk_mb=8,
                          target_path=None, size_bytes=None,
                          total_passes=None, pre_write_check=None):
    """
    Sequentially write every pass across the whole target.

    progress_callback is called as
        progress_callback(total_bytes_written, total_bytes_planned,
                          pass_number, total_passes)

    The target is never switched: the caller-supplied index/path is used for
    the entire operation. Any write error or cancellation raises, so callers
    cannot mistake a failed wipe for a successful one.
    """
    phys_path = target_path or r"\\.\PhysicalDrive{}".format(index)
    chunk_size = _normalise_chunk_size(chunk_mb)

    if size_bytes is None:
        if pythoncom is not None:
            try:
                pythoncom.CoInitialize()
            except Exception:
                pass
        try:
            size_bytes = determine_disk_size(index, phys_path)
        finally:
            if pythoncom is not None:
                try:
                    pythoncom.CoUninitialize()
                except Exception:
                    pass

    if not size_bytes or size_bytes <= 0:
        raise RuntimeError("Unable to determine the target size. Aborting without writing.")

    # Write whole 512-byte sectors only. A physical drive's addressable area
    # is sector based; the final sub-sector padding is not addressable.
    write_size = (int(size_bytes) // 512) * 512
    if write_size <= 0:
        raise RuntimeError("Target is smaller than one sector. Aborting.")

    total_passes = total_passes if total_passes is not None else len(pass_builders)
    if total_passes <= 0 or len(pass_builders) != total_passes:
        raise RuntimeError("Internal error: invalid pass plan.")

    total_bytes = write_size * total_passes
    done_total = 0
    pass_no = 0
    started = time.time()

    try:
        with open(phys_path, "r+b", buffering=0) as f:
            # Optional last-moment identity check on the exact handle that will
            # be written. Used by the SSD path; HDD callers leave it unset.
            if pre_write_check is not None:
                pre_write_check(f)
            for pass_no, builder in enumerate(pass_builders, start=1):
                if stop_event is not None and stop_event.is_set():
                    raise _WriteCancelled("Cancelled", pass_no - 1)

                f.seek(0)
                pass_done = 0
                while pass_done < write_size:
                    if stop_event is not None and stop_event.is_set():
                        raise _WriteCancelled("Cancelled", pass_no - 1)
                    n = min(chunk_size, write_size - pass_done)
                    data = builder(n)
                    if len(data) != n:
                        raise RuntimeError("Internal error: short overwrite buffer.")
                    _write_all(f, data)
                    pass_done += n
                    done_total += n
                    progress_callback(done_total, total_bytes, pass_no, total_passes)

                # Push the pass to the device before starting the next one.
                try:
                    f.flush()
                    os.fsync(f.fileno())
                except OSError as e:
                    # Tolerate handles that do not implement fsync, but let
                    # real I/O failures abort the wipe.
                    if getattr(e, "errno", None) not in (errno.EINVAL, errno.ENOTSUP, errno.EBADF):
                        raise
                except Exception:
                    # Non-OSError flush issues are not meaningful for raw devices.
                    pass

                release = getattr(builder, "release", None)
                if callable(release):
                    release()
    except PermissionError:
        raise RuntimeError("Permission denied. Run DELitALL as Administrator and ensure the disk is not read-only.")
    except FileNotFoundError:
        raise RuntimeError(f"Device path not found: {phys_path}")
    except _WriteCancelled:
        raise
    except RuntimeError:
        raise
    except OSError as e:
        raise RuntimeError(f"Write failed on pass {pass_no}/{total_passes}: {e}")
    except Exception as e:
        raise RuntimeError(f"Write failed: {e}")

    return time.time() - started


def zero_fill_physical_drive_3pass(index, progress_callback, stop_event=None,
                                   chunk_mb=8, target_path=None, size_bytes=None):
    """Three sequential full-surface zero overwrites."""
    chunk_size = _normalise_chunk_size(chunk_mb)
    builders = [_zero_pass_builder(chunk_size) for _ in range(3)]
    return _run_overwrite_passes(
        index, builders, progress_callback,
        stop_event=stop_event, chunk_mb=chunk_mb,
        target_path=target_path, size_bytes=size_bytes, total_passes=3
    )


def random_overwrite_physical_drive(index, progress_callback, stop_event=None,
                                    chunk_mb=8, target_path=None, size_bytes=None):
    """One full-surface overwrite with cryptographically secure random data."""
    builders = [_random_pass_builder()]
    return _run_overwrite_passes(
        index, builders, progress_callback,
        stop_event=stop_event, chunk_mb=chunk_mb,
        target_path=target_path, size_bytes=size_bytes, total_passes=1
    )


def gutmann_pass_builders(chunk_size):
    """Return the documented 35-pass Gutmann plan: R,R,R,R,27 patterns,R,R,R,R."""
    builders = []
    for _ in range(4):
        builders.append(_random_pass_builder())
    for pattern in GUTMANN_PATTERNS:
        builders.append(_pattern_pass_builder(pattern, chunk_size))
    for _ in range(4):
        builders.append(_random_pass_builder())
    return builders


def gutmann_overwrite_physical_drive(index, progress_callback, stop_event=None,
                                     chunk_mb=8, target_path=None, size_bytes=None):
    """Traditional 35-pass Gutmann overwrite (legacy method)."""
    chunk_size = _normalise_chunk_size(chunk_mb)
    builders = gutmann_pass_builders(chunk_size)
    if len(builders) != GUTMANN_PASS_COUNT:
        raise RuntimeError("Internal error: Gutmann plan must contain 35 passes.")
    return _run_overwrite_passes(
        index, builders, progress_callback,
        stop_event=stop_event, chunk_mb=chunk_mb,
        target_path=target_path, size_bytes=size_bytes,
        total_passes=GUTMANN_PASS_COUNT
    )

# ---------- SSD erase orchestration (Phase 2) ----------
def _record_ssd_operation(operations, name, status, detail=""):
    if operations is None:
        return
    operations.append({
        "operation": name,
        "status": status,
        "detail": detail,
        "timestamp": datetime.now().isoformat(),
    })


def _ssd_single_pass(index, progress_callback, stop_event=None, chunk_mb=8,
                     target_path=None, size_bytes=None, expected_identity=None):
    """One logical zero overwrite, recorded separately from TRIM/deallocation."""
    chunk_size = _normalise_chunk_size(chunk_mb)
    builders = [_zero_pass_builder(chunk_size)]

    def verify_open_handle(f):
        if not expected_identity:
            return
        if msvcrt is None:
            raise RuntimeError(
                "Unable to verify the opened target handle on this platform. "
                "Aborting before writing."
            )
        try:
            handle = msvcrt.get_osfhandle(f.fileno())
        except Exception as e:
            raise RuntimeError(
                f"Unable to obtain the opened target handle for identity "
                f"verification: {e}. Aborting before writing."
            )
        _verify_handle_matches_expected(handle, expected_identity)

    return _run_overwrite_passes(
        index, builders, progress_callback,
        stop_event=stop_event, chunk_mb=chunk_mb,
        target_path=target_path, size_bytes=size_bytes, total_passes=1,
        pre_write_check=verify_open_handle if expected_identity else None
    )


def _ssd_resolve_size(index, size_bytes, target_path):
    if size_bytes and int(size_bytes) > 0:
        return int(size_bytes)
    path = target_path or r"\\.\PhysicalDrive{}".format(index)
    if pythoncom is not None:
        try:
            pythoncom.CoInitialize()
        except Exception:
            pass
    try:
        resolved = determine_disk_size(index, path)
    finally:
        if pythoncom is not None:
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass
    if not resolved or resolved <= 0:
        raise RuntimeError("Unable to determine the target size. Aborting without erasing.")
    return int(resolved)


def sata_ssd_trim_single_pass(index, progress_callback, stop_event=None, chunk_mb=8,
                              target_path=None, size_bytes=None,
                              validation_callback=None, operations=None, details=None):
    """
    SATA SSD method: OS TRIM/DISCARD (ATA DSM) followed by one explicitly
    separate logical zero overwrite. TRIM is not treated as physical NAND
    erasure.
    """
    operations = operations if operations is not None else []
    details = details if details is not None else {}
    total_start = time.time()
    size_bytes = _ssd_resolve_size(index, size_bytes, target_path)

    try:
        descriptor = query_device_descriptor(index)
    except _StorageApiError as e:
        details["device_descriptor_error"] = str(e)
        raise RuntimeError(f"Unable to verify the SATA device interface: {e}")
    details["device_descriptor"] = descriptor
    if descriptor.get("bus_type") not in (3, 11):
        raise RuntimeError(
            "The OS reports this device on bus "
            f"'{descriptor.get('bus_type_name')}', not SATA/ATA. Aborting."
        )

    trim_info = query_trim_support(index)
    details["trim_support"] = trim_info
    if trim_info.get("error"):
        details["trim_status"] = "UNKNOWN"
        _record_ssd_operation(operations, "ATA TRIM/DISCARD", "NOT PERFORMED",
                              trim_info["error"])
        raise RuntimeError(
            "Could not confirm TRIM/DISCARD support: " + trim_info["error"])
    if not trim_info.get("enabled"):
        details["trim_status"] = "NOT ENABLED"
        _record_ssd_operation(operations, "ATA TRIM/DISCARD", "NOT PERFORMED",
                              "Windows reports TRIM/DISCARD as disabled or unsupported.")
        raise RuntimeError(
            "Windows reports TRIM/DISCARD as disabled or unsupported for this "
            "device. DELitALL will not silently substitute another method."
        )
    details["trim_status"] = "ISSUED"

    if validation_callback is not None:
        validation_callback()
    if progress_callback is not None:
        progress_callback("trim_start", 0, 0, None, None)
    trim_start = time.time()
    trim_result = {}
    try:
        send_trim_ranges(
            index, size_bytes,
            progress_callback=(lambda done, total: progress_callback(
                "trim", done, total, None, None)) if progress_callback else None,
            stop_event=stop_event, result=trim_result,
            expected_identity=descriptor,
        )
    except Exception as e:
        details["trim_result"] = trim_result
        details["trim_status"] = trim_result.get("status", "FAILED")
        _record_ssd_operation(operations, "ATA TRIM/DISCARD", "FAILED", str(e))
        raise
    details["trim_result"] = trim_result
    details["trim_duration_seconds"] = round(time.time() - trim_start, 2)
    details["trim_status"] = "SUCCESS"
    _record_ssd_operation(
        operations, "ATA TRIM/DISCARD", "SUCCESS",
        f"{trim_result.get('ranges_completed', 0)}/{trim_result.get('ranges_total', 0)} "
        f"ranges; {trim_result.get('bytes_trimmed', 0)} bytes; OS DSM status 0.")

    # A second identity check immediately before the separate overwrite.
    if validation_callback is not None:
        validation_callback()
    if stop_event is not None and stop_event.is_set():
        _record_ssd_operation(operations, "Single-pass logical overwrite",
                              "NOT PERFORMED", "Cancelled after TRIM.")
        raise RuntimeError("Cancelled")
    if progress_callback is not None:
        progress_callback("overwrite_start", 0, 0, 1, 1)
    single_start = time.time()
    try:
        _ssd_single_pass(
            index,
            (lambda done, total, p, tp: progress_callback(
                "overwrite", done, total, p, tp)) if progress_callback else (lambda *a: None),
            stop_event=stop_event, chunk_mb=chunk_mb,
            target_path=target_path, size_bytes=size_bytes,
            expected_identity=descriptor,
        )
    except Exception as e:
        details["single_pass_status"] = "FAILED"
        _record_ssd_operation(operations, "Single-pass logical overwrite",
                              "FAILED", str(e))
        raise
    details["single_pass_duration_seconds"] = round(time.time() - single_start, 2)
    details["single_pass_status"] = "SUCCESS"
    details["single_pass_bytes"] = size_bytes
    _record_ssd_operation(
        operations, "Single-pass logical overwrite", "SUCCESS",
        f"One zero overwrite across {size_bytes} bytes; not a NAND erase proof.")
    details["total_duration_seconds"] = round(time.time() - total_start, 2)
    return time.time() - total_start


def nvme_ssd_trim_single_pass(index, progress_callback, stop_event=None, chunk_mb=8,
                              target_path=None, size_bytes=None,
                              validation_callback=None, operations=None, details=None):
    """
    NVMe SSD method: NVMe Identify capability checks, Dataset Management
    deallocation through the Windows DSM interface, then one explicitly
    separate logical zero overwrite. Deallocation is not Sanitize and is not
    cryptographic erase.
    """
    operations = operations if operations is not None else []
    details = details if details is not None else {}
    total_start = time.time()
    size_bytes = _ssd_resolve_size(index, size_bytes, target_path)

    try:
        descriptor = query_device_descriptor(index)
    except _StorageApiError as e:
        details["device_descriptor_error"] = str(e)
        raise RuntimeError(f"Unable to verify the NVMe device interface: {e}")
    details["device_descriptor"] = descriptor
    if descriptor.get("bus_type") != 17:
        raise RuntimeError(
            "The OS reports this device on bus "
            f"'{descriptor.get('bus_type_name')}', not NVMe. Aborting."
        )

    try:
        nvme_info = get_nvme_device_details(index)
    except _StorageApiError as e:
        details["nvme_error"] = str(e)
        _record_ssd_operation(operations, "NVMe capability check", "FAILED", str(e))
        raise RuntimeError(
            f"Could not read NVMe controller capabilities: {e}. "
            "DELitALL will not issue a deallocation command without confirming support."
        )
    details["nvme"] = nvme_info
    details["namespace_id"] = (
        nvme_info.get("namespace_eui64") or nvme_info.get("namespace_id") or "")
    details["namespace_id_source"] = (
        "EUI64" if nvme_info.get("namespace_eui64") else "NSID")
    if not nvme_info.get("nvme_dsm_supported"):
        details["deallocation_status"] = "NOT SUPPORTED"
        _record_ssd_operation(
            operations, "NVMe Dataset Management (Deallocate)", "NOT PERFORMED",
            "The NVMe controller does not report ONCS Dataset Management support.")
        raise RuntimeError(
            "The NVMe controller does not report Dataset Management (deallocation) "
            "support. DELitALL will not issue an unsupported command."
        )

    trim_info = query_trim_support(index)
    details["trim_support"] = trim_info
    if trim_info.get("error"):
        details["trim_status"] = "UNKNOWN"
        _record_ssd_operation(operations, "NVMe deallocation", "NOT PERFORMED",
                              trim_info["error"])
        raise RuntimeError(
            "Could not confirm OS TRIM/deallocation support: " + trim_info["error"])
    if not trim_info.get("enabled"):
        details["trim_status"] = "NOT ENABLED"
        _record_ssd_operation(operations, "NVMe deallocation", "NOT PERFORMED",
                              "Windows reports TRIM/deallocation as disabled or unsupported.")
        raise RuntimeError(
            "Windows reports TRIM/deallocation as disabled or unsupported for this "
            "NVMe device. DELitALL will not silently substitute another method."
        )
    details["trim_status"] = "ISSUED"

    if validation_callback is not None:
        validation_callback()
    if progress_callback is not None:
        progress_callback("trim_start", 0, 0, None, None)
    trim_start = time.time()
    trim_result = {}
    try:
        send_trim_ranges(
            index, size_bytes,
            progress_callback=(lambda done, total: progress_callback(
                "trim", done, total, None, None)) if progress_callback else None,
            stop_event=stop_event, result=trim_result,
            expected_identity=descriptor,
        )
    except Exception as e:
        details["trim_result"] = trim_result
        details["trim_status"] = trim_result.get("status", "FAILED")
        _record_ssd_operation(operations, "NVMe Dataset Management (Deallocate)",
                              "FAILED", str(e))
        raise
    details["trim_result"] = trim_result
    details["trim_duration_seconds"] = round(time.time() - trim_start, 2)
    details["trim_status"] = "SUCCESS"
    details["deallocation_status"] = "SUCCESS"
    _record_ssd_operation(
        operations, "NVMe Dataset Management (Deallocate)", "SUCCESS",
        f"{trim_result.get('ranges_completed', 0)}/{trim_result.get('ranges_total', 0)} "
        f"ranges; {trim_result.get('bytes_trimmed', 0)} bytes; OS DSM status 0.")

    if validation_callback is not None:
        validation_callback()
    if stop_event is not None and stop_event.is_set():
        _record_ssd_operation(operations, "Single-pass logical overwrite",
                              "NOT PERFORMED", "Cancelled after deallocation.")
        raise RuntimeError("Cancelled")
    if progress_callback is not None:
        progress_callback("overwrite_start", 0, 0, 1, 1)
    single_start = time.time()
    try:
        _ssd_single_pass(
            index,
            (lambda done, total, p, tp: progress_callback(
                "overwrite", done, total, p, tp)) if progress_callback else (lambda *a: None),
            stop_event=stop_event, chunk_mb=chunk_mb,
            target_path=target_path, size_bytes=size_bytes,
            expected_identity=descriptor,
        )
    except Exception as e:
        details["single_pass_status"] = "FAILED"
        _record_ssd_operation(operations, "Single-pass logical overwrite",
                              "FAILED", str(e))
        raise
    details["single_pass_duration_seconds"] = round(time.time() - single_start, 2)
    details["single_pass_status"] = "SUCCESS"
    details["single_pass_bytes"] = size_bytes
    _record_ssd_operation(
        operations, "Single-pass logical overwrite", "SUCCESS",
        f"One zero overwrite across {size_bytes} bytes; not a NAND erase proof.")
    details["total_duration_seconds"] = round(time.time() - total_start, 2)
    return time.time() - total_start


# ---------- Simulated process ----------
def simulated_process(progress_callback, total_mb=1024, stop_event=None):
    total = total_mb * 1024 * 1024
    written = 0
    chunk = 4 * 1024 * 1024
    start = time.time()
    while written < total:
        if stop_event is not None and stop_event.is_set():
            break
        time.sleep(0.02)
        written += chunk
        if written > total:
            written = total
        progress_callback(written, total)
    return time.time() - start

# ---------- Certificate generator (clean layout) ----------
def sign_and_create_certificate(metadata, out_pdf_path):
    """
    Create a professional certificate PDF with blue border, logo, headings, QR and verification URL.
    Writes JSON metadata (with signature if available). Returns path to PDF or fallback file.
    """
    out_pdf_path = out_pdf_path.replace("truwipe", "delitall").replace("certificate_", "delitall_certificate_")
    if rsa is None or canvas is None or qrcode is None:
        fallback = out_pdf_path.replace(".pdf", ".txt")
        with open(fallback, "w", encoding="utf-8") as f:
            f.write("DELitAll CERTIFICATE (FALLBACK)\n")
            f.write(json.dumps(metadata, indent=2))
        return os.path.abspath(fallback)

    cert_id = metadata.get("certificate_id", str(uuid.uuid4()))
    metadata["certificate_id"] = cert_id
    metadata["operator"] = metadata.get("operator", OPERATOR_NAME)
    metadata["verification_url"] = f"{VERIFICATION_BASE_URL}?id={cert_id}"

    # ensure signing keys exist
    priv_path = os.path.abspath("delitall_wipe_private_key.pem")
    pub_path = os.path.abspath("delitall_wipe_public_key.pem")
    if not os.path.exists(priv_path):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with open(priv_path, "wb") as f:
            f.write(key.private_bytes(encoding=serialization.Encoding.PEM,
                                      format=serialization.PrivateFormat.TraditionalOpenSSL,
                                      encryption_algorithm=serialization.NoEncryption()))
        with open(pub_path, "wb") as f:
            f.write(key.public_key().public_bytes(encoding=serialization.Encoding.PEM,
                                                  format=serialization.PublicFormat.SubjectPublicKeyInfo))
    else:
        with open(priv_path, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), password=None)

    # sign metadata
    json_bytes = json.dumps(metadata, sort_keys=True).encode("utf-8")
    try:
        signature = key.sign(json_bytes, padding.PKCS1v15(), hashes.SHA256())
        sig_hex = signature.hex()
    except Exception:
        sig_hex = ""

    qr_payload = {
        "certificate_id": cert_id,
        "verification_url": metadata["verification_url"],
        "signature": sig_hex
    }
    qr_img = qrcode.make(json.dumps(qr_payload))
    qr_path = os.path.abspath("delitall_last_cert_qr.png")
    qr_img.save(qr_path)

    c = canvas.Canvas(out_pdf_path, pagesize=A4)
    W, H = A4
    border_color = colors.HexColor("#0b5cff")
    c.setStrokeColor(border_color)
    c.setLineWidth(4)
    margin = 30
    c.rect(margin, margin, W - 2*margin, H - 2*margin, stroke=1, fill=0)

    # Draw logo
    logo_path = None
    for candidate in [LOGO_UI_FILENAME, "delitall_logo.png", "truwipe logo.png", "truwipe logo.jfif"]:
        p = resource_path(candidate)
        if os.path.exists(p):
            logo_path = p
            break
    if logo_path:
        try:
            c.drawImage(logo_path, margin + 8, H - margin - 90, width=90, height=90, preserveAspectRatio=True)
        except Exception:
            pass

    c.setFillColor(border_color)
    c.setFont("Helvetica-Bold", 22)
    c.drawCentredString(W/2, H - 70, "DELitALL")
    c.setFont("Helvetica-Bold", 14)
    subtitle = metadata.get("certificate_subtitle") or "Certificate of Secure Data Erasure"
    c.drawCentredString(W/2, H - 95, subtitle)
    c.setFont("Helvetica", 9)
    c.setFillColor(colors.black)
    compliance_line = metadata.get("certificate_compliance_line")
    if compliance_line is None:
        compliance_line = "Compliant with NIST SP 800-88 | HIPAA | SOX | GDPR"
    c.drawCentredString(W/2, H - 112, compliance_line)

    left_x = margin + 20
    y = H - 150
    c.setFont("Helvetica-Bold", 12)
    c.drawString(left_x, y, "Device Information:")
    y -= 18
    c.setFont("Helvetica", 10)
    lines_left = [
        ("Model", metadata.get("model", "")),
        ("Serial", metadata.get("serial", "")),
        ("Capacity", metadata.get("capacity", "")),
        ("Interface", metadata.get("interface", "")),
    ]
    # SSD-specific fields are appended only when present, so HDD certificates
    # keep their existing layout and content.
    if metadata.get("device_type"):
        lines_left.append(("Device Type", metadata.get("device_type")))
    lines_left.append(("Health", metadata.get("health", "Unknown")))
    if metadata.get("manufacturer"):
        lines_left.append(("Manufacturer", metadata.get("manufacturer")))
    # ATA-specific fields are appended only for Phase 3A certificates, so HDD
    # and Phase 2 SSD certificate output keeps its existing layout.
    if metadata.get("ata_details"):
        if metadata.get("firmware"):
            lines_left.append(("Firmware", metadata.get("firmware")))
        lines_left.append((
            "ATA Security",
            metadata.get("ata_security_support", "Unknown")))
        lines_left.append((
            "Enhanced Erase",
            metadata.get("ata_enhanced_support", "Unknown")))
    for lbl, val in lines_left:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(left_x, y, f"{lbl}:")
        c.setFont("Helvetica", 10)
        c.drawString(left_x + 110, y, f"{val}")
        y -= 14

    right_x = W/2 + 20
    y2 = H - 150
    c.setFont("Helvetica-Bold", 12)
    c.drawString(right_x, y2, "Erasure Details:")
    y2 -= 18
    c.setFont("Helvetica", 10)
    lines_right = [
        ("Method", metadata.get("method", "")),
    ]
    # Only add the pass count when the operation actually performed passes.
    if metadata.get("passes_completed") is not None:
        lines_right.append(("Passes", str(metadata.get("passes_completed"))))
    if metadata.get("trim_status"):
        lines_right.append(("TRIM/DISCARD", str(metadata.get("trim_status"))))
    if metadata.get("ssd_operations_summary"):
        lines_right.append(("Operations", str(metadata.get("ssd_operations_summary"))))
    if metadata.get("device_type") and metadata.get("trim_support"):
        lines_right.append(("TRIM Support", str(metadata.get("trim_support"))))
    if (metadata.get("device_type") and metadata.get("verification_result")
            and not metadata.get("ata_details")):
        lines_right.append(("Verification", str(metadata.get("verification_result"))))
    if metadata.get("ata_details"):
        lines_right.append((
            "Security Before",
            metadata.get("ata_security_state_before", "Unknown")))
        lines_right.append((
            "Security After",
            metadata.get("ata_security_state_after", "Unknown")))
        lines_right.append((
            "ATA Completion",
            metadata.get("ata_completion_status", "Unknown")))
        lines_right.append((
            "Final State",
            metadata.get("ata_final_security_state", "Unknown")))
        lines_right.append((
            "ATA Verification",
            metadata.get("ata_verification_result", "NOT PERFORMED")))
        if metadata.get("ata_reported_erase_time"):
            lines_right.append((
                "Reported Time",
                metadata.get("ata_reported_erase_time")))
    lines_right.extend([
        ("Start Time", metadata.get("start_time", "")),
        ("End Time", metadata.get("end_time", "")),
        ("Duration", str(metadata.get("duration_seconds", ""))),
        ("Result", metadata.get("result", "")),
    ])
    for lbl, val in lines_right:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(right_x, y2, f"{lbl}:")
        c.setFont("Helvetica", 10)
        # SSD certificates carry longer values (method/operation names); use a
        # slightly tighter label/value gap so they stay inside the page.
        val_x = right_x + (95 if metadata.get("device_type") else 110)
        c.drawString(val_x, y2, f"{val}")
        y2 -= 14

    # Hash verification summary (if present)
    hv = metadata.get("hash_check_summary", None)
    hy = H/2 - 20
    if hv:
        c.setFont("Helvetica-Bold", 12)
        c.drawString(left_x, hy, "Hash Verification:")
        hy -= 14
        c.setFont("Helvetica", 10)
        # show a short summary: total checked, passed
        c.drawString(left_x + 6, hy, hv)
        hy -= 14

    note_title = None
    note_text = None
    if metadata.get("ata_limitation_note"):
        note_title = "ATA Secure Erase Note:"
        note_text = metadata.get("ata_limitation_note")
    elif metadata.get("ssd_limitation_note"):
        note_title = "SSD Erasure Note:"
        note_text = metadata.get("ssd_limitation_note")
    if note_text:
        c.setFont("Helvetica-Bold", 10)
        c.drawString(left_x, hy, note_title)
        hy -= 12
        c.setFont("Helvetica", 9)
        max_lines = 7 if metadata.get("ata_limitation_note") else 5
        for line in textwrap.wrap(note_text, 92)[:max_lines]:
            c.drawString(left_x + 6, hy, line)
            hy -= 11

    meta_y = margin + 120
    c.setFont("Helvetica-Bold", 10)
    c.drawString(left_x, meta_y, f"Certificate ID: {cert_id}")
    c.setFont("Helvetica", 9)
    c.drawString(left_x, meta_y - 14, f"Operator: {metadata.get('operator')}")
    c.drawString(left_x, meta_y - 28, f"Verification URL: {metadata.get('verification_url')}")

    try:
        c.drawImage(qr_path, W - margin - 120, margin + 30, width=100, height=100)
    except Exception:
        pass

    c.setFont("Helvetica-Oblique", 8)
    c.drawCentredString(W/2, margin + 10, "This certificate is digitally signed (prototype keys). Verify signature using the public key file.")
    c.save()

    # write metadata JSON + signature (if possible)
    json_path = out_pdf_path.replace(".pdf", ".json")
    try:
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(metadata, jf, indent=2)
    except Exception:
        pass

    if rsa is not None:
        try:
            with open(os.path.abspath("delitall_wipe_private_key.pem"), "rb") as f:
                key = serialization.load_pem_private_key(f.read(), password=None)
            canonical = json.dumps(metadata, sort_keys=True).encode("utf-8")
            signature = key.sign(canonical, padding.PKCS1v15(), hashes.SHA256())
            # append signature to JSON file
            meta_with_sig = dict(metadata)
            meta_with_sig["signature"] = signature.hex()
            with open(json_path, "w", encoding="utf-8") as jf:
                json.dump(meta_with_sig, jf, indent=2)
        except Exception:
            pass

    return os.path.abspath(out_pdf_path)

# ---------- Disk format via diskpart ----------
def format_disk_via_diskpart(index):
    script = f"select disk {index}\nclean\nconvert gpt\ncreate partition primary\nformat fs=ntfs quick\nassign\nexit\n"
    script_path = "diskpart_script.txt"
    with open(script_path, "w", encoding="utf-8") as f:
        f.write(script)
    proc = subprocess.run(["diskpart", "/s", script_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return proc.returncode, proc.stdout + "\n" + proc.stderr

# ---------- Tkinter GUI ----------
class DELitAllApp:
    def __init__(self, root):
        self.root = root
        root.title(APP_TITLE)
        try:
            root.state("zoomed")
        except Exception:
            try:
                root.attributes("-fullscreen", True)
            except Exception:
                root.geometry("1200x800")
        root.configure(bg="#f4f7fb")

        # try set window icon
        iconpath = resource_path(LOGO_ICON_FILENAME)
        try:
            if os.path.exists(iconpath) and Image is not None:
                ico_img = Image.open(iconpath)
                ico_img = ico_img.resize((64,64), getattr(Image, "Resampling", Image).LANCZOS if hasattr(Image, "Resampling") else Image.ANTIALIAS)
                self.tk_icon = ImageTk.PhotoImage(ico_img)
                try:
                    root.iconphoto(True, self.tk_icon)
                except Exception:
                    pass
        except Exception:
            pass

        # Header
        header = tk.Frame(root, bg="#0b5cff", height=80)
        header.pack(fill=tk.X)
        self.logo_path = None
        logo_try = resource_path(LOGO_UI_FILENAME)
        if os.path.exists(logo_try) and Image is not None:
            try:
                img = Image.open(logo_try)
                img = img.resize((64,64), getattr(Image, "Resampling", Image).LANCZOS if hasattr(Image, "Resampling") else Image.ANTIALIAS)
                self.logo_tk = ImageTk.PhotoImage(img)
                lbl = tk.Label(header, image=self.logo_tk, bg="#0b5cff")
                lbl.image = self.logo_tk
                lbl.pack(side="left", padx=12, pady=8)
            except Exception:
                pass
        tk.Label(header, text="DELitALL", font=("Segoe UI", 18, "bold"), bg="#0b5cff", fg="white").pack(side="left", padx=8)

        # main body
        body = tk.Frame(root, bg="#f4f7fb")
        body.pack(fill=tk.BOTH, expand=True, padx=12, pady=12)

        left = tk.Frame(body, bg="#ffffff", bd=1, relief="solid")
        left.pack(side=tk.LEFT, fill=tk.Y, padx=(0,12), ipadx=6, ipady=6)
        tk.Label(left, text="Detected Disks", font=("Segoe UI", 12, "bold"), bg="white").pack(padx=8, pady=8, anchor="w")
        self.tree = ttk.Treeview(left, columns=("model","serial","size","iface"), show="headings", height=18)
        for col in ("model","serial","size","iface"):
            self.tree.heading(col, text=col.capitalize())
            self.tree.column(col, width=200)
        self.tree.pack(padx=8, pady=(0,8))
        ttk.Button(left, text="Refresh", command=self.refresh_disks).pack(padx=8, pady=(0,8))
        ttk.Button(left, text="Detect USB", command=self.refresh_disks).pack(padx=8, pady=(0,8))

        right = tk.Frame(body, bg="#f4f7fb")
        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        tk.Label(right, text="Device Details & Options", font=("Segoe UI", 14, "bold"), bg="#f4f7fb").pack(anchor="w")
        self.details = tk.Text(right, height=12, width=80, bg="#ffffff", bd=1, relief="solid")
        self.details.pack(pady=8)

        opt = tk.Frame(right, bg="#f4f7fb")
        opt.pack(fill=tk.X, pady=6)
        tk.Label(opt, text="Recommended Method:", bg="#f4f7fb").grid(row=0, column=0, sticky="w")
        self.method_label_var = tk.StringVar(value="—")
        tk.Label(opt, textvariable=self.method_label_var, bg="#f4f7fb", fg="#0b5cff", font=("Segoe UI",10,"bold")).grid(row=0, column=1, sticky="w", padx=6)

        tk.Label(opt, text="Wipe Mode:", bg="#f4f7fb").grid(row=1, column=0, sticky="w")
        self.method_var = tk.StringVar(value="Simulate")
        self.method_combo = ttk.Combobox(opt, textvariable=self.method_var, values=[
            "Simulate",
            "Zero-fill (NIST 1-pass)",
            ATA_METHOD_NORMAL,
            ATA_METHOD_ENHANCED,
            "Zero-fill (3-pass)",
            "Random overwrite (1-pass)",
            "Gutmann (35-pass, legacy)",
            SSD_METHOD_SATA,
            SSD_METHOD_NVME
        ], width=48)
        self.method_combo.grid(row=1, column=1, padx=6, sticky="w")

        self.format_var = tk.BooleanVar(value=True)
        tk.Checkbutton(opt, text="Quick-format after wipe (optional)", variable=self.format_var, bg="#f4f7fb").grid(row=2, column=0, columnspan=2, sticky="w", pady=6)

        prog = tk.Frame(right, bg="#f4f7fb")
        prog.pack(fill=tk.X, pady=6)
        tk.Label(prog, text="Progress:", bg="#f4f7fb").pack(anchor="w")
        self.progress = ttk.Progressbar(prog, orient="horizontal", length=600, mode="determinate")
        self.progress.pack(pady=4)
        self.status_label = tk.Label(prog, text="Idle", bg="#f4f7fb")
        self.status_label.pack(anchor="w")
        self.eta_label = tk.Label(prog, text="ETA: --", bg="#f4f7fb")
        self.eta_label.pack(anchor="w")

        confirm_frame = tk.Frame(right, bg="#f4f7fb")
        confirm_frame.pack(fill=tk.X, pady=8)
        tk.Label(confirm_frame, text="Type SERIAL exactly to enable Real Wipe:", bg="#f4f7fb").pack(anchor="w")
        self.confirm_entry = tk.Entry(confirm_frame, width=40)
        self.confirm_entry.pack(anchor="w", pady=4)

        btn_frame = tk.Frame(right, bg="#f4f7fb")
        btn_frame.pack(fill=tk.X)
        self.start_btn = tk.Button(btn_frame, text="Start Wipe", bg="#6b8e3a", fg="white", command=self.on_start, width=16)
        self.start_btn.pack(side=tk.LEFT, padx=(0,8))
        self.cancel_btn = tk.Button(btn_frame, text="Cancel", bg="#bdbdbd", command=self.on_cancel, width=10)
        self.cancel_btn.pack(side=tk.LEFT, padx=(0,8))
        self.cert_btn = tk.Button(btn_frame, text="Generate Certificate (no wipe)", command=self.cert_no_wipe, width=22)
        self.cert_btn.pack(side=tk.LEFT, padx=(0,8))

        # Hash recheck button (disabled until after wipe)
        self.hash_btn = tk.Button(btn_frame, text="Hash Re-check (Pre/Post)", command=self.show_hash_comparison, state="disabled", width=20)
        self.hash_btn.pack(side=tk.LEFT, padx=(0,8))

        def open_output_folder():
            folder = os.getcwd()
            try:
                subprocess.Popen(["explorer", folder])
            except Exception as e:
                messagebox.showerror("Error", f"Could not open folder:\n{e}")

        self.open_folder_btn = tk.Button(btn_frame, text="Open Output Folder", command=open_output_folder, width=16)
        self.open_folder_btn.pack(side=tk.LEFT)

        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        # internal state
        self.selected = None
        self.disks = []
        self.wipe_thread = None
        self.stop_event = threading.Event()
        self.wipe_start_time = None
        self._current_pass_text = ""

        # store last pre & post hashes keyed by serial or task id
        self.last_hashes = {}  # { "serial": { "pre": {...}, "post": {...}, "sector_size": 4096 } }

        self.refresh_disks()

    def refresh_disks(self):
        self.tree.delete(*self.tree.get_children())
        self.details.delete("1.0", tk.END)
        self.disks = get_physical_disks()
        if not self.disks:
            self.status_label.config(text="No physical disks found (or WMI unavailable).")
        for i, d in enumerate(self.disks):
            size_str = f"{d['size_bytes']/(1024**3):.2f} GB" if d.get('size_bytes') else "Unknown"
            self.tree.insert("", "end", iid=str(i), values=(d.get('model') or "Unknown", d.get('serial') or "Unknown", size_str, d.get('interface') or "Unknown"))
        self.status_label.config(text=f"Refreshed: {len(self.disks)} disk(s) found")
        self.eta_label.config(text="ETA: --")
        self.method_label_var.set("—")
        # disable hash button when refreshing
        self.hash_btn.config(state="disabled")

    def on_select(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx < len(self.disks):
            self.selected = self.disks[idx]
            self.show_details()
            rec = auto_detect_method(self.selected)
            self.method_label_var.set(rec)
            # get health in worker with COM init
            def health_thread(idx_local):
                if pythoncom is not None:
                    try:
                        pythoncom.CoInitialize()
                    except Exception:
                        pass
                try:
                    health = get_disk_health(idx_local)
                finally:
                    if pythoncom is not None:
                        try:
                            pythoncom.CoUninitialize()
                        except Exception:
                            pass
                # update UI on main thread
                self.details.insert(tk.END, f"\nHealth: {health}")
            threading.Thread(target=health_thread, args=(self.selected.get("index"),), daemon=True).start()
        else:
            self.selected = None

    def show_details(self):
        self.details.delete("1.0", tk.END)
        if not self.selected:
            self.details.insert(tk.END, "No disk selected.")
            return
        d = self.selected
        lines = [
            f"Model       : {d.get('model')}",
            f"Serial      : {d.get('serial')}",
            f"Capacity    : {d.get('size_bytes')/(1024**3):.2f} GB" if d.get('size_bytes') else "Capacity    : Unknown",
            f"Interface   : {d.get('interface')}",
            f"DriveLetters: {', '.join(d.get('drive_letters') or [])}",
            f"DeviceID    : {d.get('device_id')}"
        ]
        self.details.insert(tk.END, "\n".join(lines))

    def update_progress(self, written, total, action_label="Wiping", unit="bytes"):
        pct = (written/total)*100 if total>0 else 0
        self.progress['value'] = pct
        now = time.time()
        if not self.wipe_start_time:
            self.wipe_start_time = now
        elapsed = now - self.wipe_start_time if self.wipe_start_time else 0.0001
        rate = (written / elapsed) if elapsed > 0 else 0
        remaining = max(total - written, 0)
        eta_seconds = int(remaining / rate) if rate > 0 else None
        eta_text = format_seconds(eta_seconds) if eta_seconds is not None else "Calculating..."
        self.eta_label.config(text=f"ETA: {eta_text}")
        pass_text = getattr(self, "_current_pass_text", "")
        prefix = f"{pass_text} | " if pass_text else ""
        if unit == "bytes":
            amount_text = f"({written}/{total} bytes)"
            rate_text = f"{rate/1024/1024:.2f} MB/s"
        else:
            amount_text = f"({int(written)}/{int(total)} {unit})"
            rate_text = f"{rate:.1f} {unit}/s"
        self.status_label.config(
            text=f"{prefix}{action_label}... {pct:.2f}% {amount_text} | {rate_text}")
        try:
            self.root.update_idletasks()
        except Exception:
            pass

    def on_start(self):
        if not self.selected:
            messagebox.showwarning("Select disk", "Please select a disk to wipe.")
            return
        method_gui = self.method_var.get()
        if method_gui != "Simulate":
            typed = self.confirm_entry.get().strip()
            if typed == "" or typed != (self.selected.get('serial') or ""):
                messagebox.showerror("Confirmation required", "Type the disk SERIAL exactly to enable real wipe.")
                return
            if not is_admin_windows():
                messagebox.showerror("Administrator required", "Real wipe requires Administrator privileges. Run as Administrator.")
                return

            if self.selected.get("is_read_only") is True:
                messagebox.showerror(
                    "Read-only device",
                    "The selected device is reported as read-only.\n"
                    "Clear the read-only flag in Disk Management/diskpart, then retry.")
                return

            if method_gui in SSD_METHODS or method_gui in ATA_METHODS:
                if method_gui == SSD_METHOD_NVME:
                    expected_type = "NVMe SSD"
                else:
                    expected_type = "SATA SSD"
                actual_type = self.selected.get("device_type") or "Unknown"
                if actual_type != expected_type:
                    messagebox.showerror(
                        "Device type mismatch",
                        f"The selected device is classified as:\n  {actual_type}\n\n"
                        f"'{method_gui}' requires:\n  {expected_type}\n\n"
                        "No erase was started. Select the correct method or device.")
                    return

            # Safety: never allow the running OS disk to be selected.
            try:
                is_os, certain = check_target_is_os_disk(self.selected)
            except Exception as e:
                messagebox.showerror("Safety check failed",
                                     f"Could not verify the target disk:\n{e}\n\nAborting.")
                return
            if is_os:
                messagebox.showerror("OS disk blocked",
                                     "The selected disk contains the running operating system.\n"
                                     "DELitALL will not erase it.")
                return
            if not certain:
                messagebox.showerror("Target not confirmed",
                                     "DELitALL could not confirm that the selected disk is not the OS disk.\n"
                                     "Aborting for safety. Run as Administrator and retry.")
                return

            # Safety: re-confirm that the selected disk is still the same device.
            try:
                verify_target_identity(self.selected)
            except Exception as e:
                messagebox.showerror("Target changed", f"{e}\n\nAborting.")
                return

            d = self.selected
            size_text = f"{d.get('size_bytes')/(1024**3):.2f} GB" if d.get('size_bytes') else "Unknown"
            warning = (
                "This WILL PERMANENTLY ERASE ALL DATA on:\n\n"
                f"Disk index : {d.get('index')}\n"
                f"Model      : {d.get('model')}\n"
                f"Serial     : {d.get('serial')}\n"
                f"Capacity   : {size_text}\n\n"
                f"Method     : {method_gui}\n"
            )
            if method_gui.startswith("Gutmann"):
                warning += ("\nNote: Gutmann is a legacy 35-pass method. "
                            "It does not by itself provide additional security on modern drives.\n")
            if method_gui in SSD_METHODS:
                warning += (
                    f"\nDevice Type : {d.get('device_type') or 'Unknown'}\n"
                    "\nSSD note: TRIM/DISCARD deallocates logical blocks. It does not\n"
                    "guarantee physical NAND erasure and is not equivalent to NVMe\n"
                    "Sanitize or cryptographic erase. A separate single-pass logical\n"
                    "zero overwrite is performed and recorded.\n"
                )
            if method_gui in ATA_METHODS:
                warning += (
                    f"\nDevice Type : {d.get('device_type') or 'Unknown'}\n"
                    "\nATA Secure Erase uses the drive's own firmware command.\n"
                    "The drive must be a direct SATA SSD, not frozen, and must not\n"
                    "already have an ATA security password set. Windows 8+ may block\n"
                    "ATA Security Group commands outside WinPE. If blocked, no erase\n"
                    "occurs and DELitALL will not fall back to another method.\n"
                    "Once the erase command is issued it cannot be cancelled.\n"
                    "The optional Quick-format step is not performed for ATA\n"
                    "Secure Erase.\n"
                )
                if method_gui == ATA_METHOD_ENHANCED:
                    warning += (
                        "Enhanced mode is a separate operation. If the drive does not\n"
                        "report Enhanced support, DELitALL will refuse to run and will\n"
                        "not substitute normal Secure Erase.\n"
                    )
            warning += "\nContinue?"
            if not messagebox.askyesno("FINAL WARNING", warning):
                return

        # Snapshot the selected target so it cannot change while the worker is
        # starting, and so the same physical disk is used for the whole wipe.
        target_snapshot = dict(self.selected)

        self.start_btn.config(state="disabled")
        self.cert_btn.config(state="disabled")
        self.hash_btn.config(state="disabled")
        self.stop_event.clear()
        self.wipe_start_time = None
        self._current_pass_text = ""
        self.progress['value'] = 0
        self.status_label.config(text="Preparing wipe...")

        def worker(method_local, target_local):
            if pythoncom is not None:
                try:
                    pythoncom.CoInitialize()
                except Exception:
                    pass
            try:
                self.run_wipe(method_local, target_local)
            finally:
                if pythoncom is not None:
                    try:
                        pythoncom.CoUninitialize()
                    except Exception:
                        pass

        self.wipe_thread = threading.Thread(target=worker, args=(method_gui, target_snapshot), daemon=True)
        self.wipe_thread.start()

    def on_cancel(self):
        if self.wipe_thread and self.wipe_thread.is_alive():
            if messagebox.askyesno("Cancel wipe", "Are you sure you want to cancel the wipe?"):
                self.stop_event.set()
                self.status_label.config(text="Cancelling...")
        else:
            messagebox.showinfo("Not running", "No wipe running.")

    def _run_ssd_wipe(self, sel, method, meta):
        """Execute a Phase 2 SSD method using the existing progress/certificate UI."""
        expected_type = "SATA SSD" if method == SSD_METHOD_SATA else "NVMe SSD"
        idx = sel.get("index")
        serial = sel.get("serial")

        # Validate before any destructive work, and again before each phase.
        validate_ssd_target(sel, expected_type, expected_size=sel.get("size_bytes"))
        meta["device_type"] = expected_type
        meta["interface"] = "SATA" if method == SSD_METHOD_SATA else "NVMe"
        meta["firmware"] = sel.get("firmware") or ""
        meta["unique_id"] = sel.get("unique_id") or ""
        meta["manufacturer"] = sel.get("manufacturer") or ""

        operations = []
        details = {}
        meta["ssd_operations"] = operations
        meta["ssd_details"] = details

        # Pre-wipe sampling mirrors the existing hash workflow. It is collected
        # before TRIM so the pair represents the target before the operation.
        sector_size = 4096
        offsets = []
        try:
            offsets = select_random_sector_offsets(idx, num=30, sector_size=sector_size)
            if offsets:
                pre_hashes = read_sector_hashes(idx, offsets, sector_size=sector_size)
                self.last_hashes[serial]["pre"] = {str(k): v for k, v in pre_hashes.items()}
                self.last_hashes[serial]["offsets"] = offsets
            else:
                meta["hash_check_summary"] = (
                    "No sample offsets available; post-wipe hash check skipped.")
        except Exception as e:
            meta["hash_check_summary"] = f"Pre-wipe hash sampling error: {e}"

        def ssd_progress(phase, done, total, pass_no=None, total_passes=None):
            if phase == "trim_start":
                self.progress['value'] = 0
                self._current_pass_text = "TRIM/DISCARD phase"
                self.status_label.config(text="TRIM/DISCARD phase: validating target...")
            elif phase == "trim":
                self._current_pass_text = "TRIM/DISCARD phase"
                self.update_progress(done, total, action_label="Trimming", unit="ranges")
            elif phase == "overwrite_start":
                self.progress['value'] = 0
                self._current_pass_text = "Single-pass overwrite"
                self.status_label.config(text="Single-pass logical overwrite: starting...")
            elif phase == "overwrite":
                self._current_pass_text = "Single-pass overwrite"
                self.update_progress(done, total, action_label="Overwriting")

        def validate_again():
            validate_ssd_target(sel, expected_type, expected_size=sel.get("size_bytes"))

        self.wipe_start_time = time.time()
        if method == SSD_METHOD_SATA:
            duration = sata_ssd_trim_single_pass(
                idx, ssd_progress, stop_event=self.stop_event, chunk_mb=8,
                size_bytes=sel.get("size_bytes"),
                validation_callback=validate_again,
                operations=operations, details=details)
        else:
            duration = nvme_ssd_trim_single_pass(
                idx, ssd_progress, stop_event=self.stop_event, chunk_mb=8,
                size_bytes=sel.get("size_bytes"),
                validation_callback=validate_again,
                operations=operations, details=details)

        self._current_pass_text = ""
        meta["duration_seconds"] = int(duration)
        meta["end_time"] = datetime.now().isoformat()
        meta["passes_completed"] = 1
        meta["result"] = "LOGICAL WIPE SUCCESSFUL"
        meta["certificate_id"] = str(uuid.uuid4())
        meta["operator"] = OPERATOR_NAME
        meta["health"] = get_disk_health(idx)

        trim_info = details.get("trim_support") or {}
        if trim_info.get("enabled") is True:
            meta["trim_support"] = "Enabled"
            meta["trim_support_detail"] = "Enabled (OS TRIM/DISCARD descriptor)"
        elif trim_info.get("enabled") is False:
            meta["trim_support"] = "Not enabled"
            meta["trim_support_detail"] = "Not enabled (OS TRIM/DISCARD descriptor)"
        else:
            meta["trim_support"] = "Unknown"
            meta["trim_support_detail"] = "Unknown (OS TRIM/DISCARD descriptor unavailable)"
        if details.get("trim_status") == "SUCCESS":
            meta["trim_status"] = "Success (OS reported)"
        else:
            meta["trim_status"] = str(details.get("trim_status") or "NOT PERFORMED")
        meta["trim_ranges_completed"] = (details.get("trim_result") or {}).get(
            "ranges_completed", 0)
        meta["trim_ranges_total"] = (details.get("trim_result") or {}).get(
            "ranges_total", 0)
        meta["trim_bytes"] = (details.get("trim_result") or {}).get("bytes_trimmed", 0)
        meta["ssd_operations_summary"] = (
            "TRIM + 1 pass" if method == SSD_METHOD_SATA
            else "Deallocate + 1 pass")
        meta["verification_scope"] = (
            "Logical single-pass overwrite; sampled sector read-back only. "
            "Does not verify physical NAND erasure.")

        nvme_info = details.get("nvme") or {}
        if nvme_info:
            meta["nvme_model"] = nvme_info.get("nvme_model", "")
            meta["nvme_serial"] = nvme_info.get("nvme_serial", "")
            meta["nvme_firmware"] = nvme_info.get("nvme_firmware", "")
            meta["nvme_oncs"] = nvme_info.get("nvme_oncs")
            meta["nvme_dsm_supported"] = nvme_info.get("nvme_dsm_supported")
            meta["namespace_id"] = details.get("namespace_id", "")
            meta["namespace_id_source"] = details.get("namespace_id_source", "")
            meta["namespace_eui64"] = nvme_info.get("namespace_eui64", "")
            meta["namespace_size_bytes"] = nvme_info.get("namespace_size_bytes")
            meta["lba_size"] = nvme_info.get("lba_size")
            if nvme_info.get("nvme_manufacturer"):
                meta["manufacturer"] = nvme_info["nvme_manufacturer"]
        if not meta.get("manufacturer"):
            meta["manufacturer"] = "Unknown / not reported by OS"

        # Verify the logical single-pass result with the same sampled sectors.
        try:
            if self.last_hashes[serial].get("offsets"):
                offsets = self.last_hashes[serial]["offsets"]
                post_hashes = read_sector_hashes(idx, offsets, sector_size=sector_size)
                self.last_hashes[serial]["post"] = {
                    str(k): v for k, v in post_hashes.items()}
                total = len(offsets)
                zero_hash = sha256_of_zeros(sector_size)
                zeroed = sum(
                    1 for v in self.last_hashes[serial]["post"].values()
                    if v.get("hash") == zero_hash)
                errors = sum(
                    1 for v in self.last_hashes[serial]["post"].values()
                    if v.get("error") is not None)
                meta["hash_check_summary"] = (
                    f"Checked {total} sampled sectors after single pass: "
                    f"zeroed={zeroed}, errors={errors} (logical read-back only)")
                if errors == 0 and zeroed == total:
                    meta["verification_status"] = (
                        "PASSED (all sampled sectors zeroed after single pass)")
                elif errors:
                    meta["verification_status"] = (
                        "ERROR (could not read all sampled sectors)")
                    meta["result"] = "WIPE COMPLETED - VERIFICATION ERROR"
                else:
                    meta["verification_status"] = (
                        "FAILED (sampled sectors not all zeroed)")
                    meta["result"] = "WIPE COMPLETED - VERIFICATION FAILED"
                meta["pre_hashes"] = self.last_hashes[serial]["pre"]
                meta["post_hashes"] = self.last_hashes[serial]["post"]
            else:
                meta["hash_check_summary"] = (
                    "No pre-wipe sample offsets; post-wipe hash check skipped.")
                meta["verification_status"] = "NOT PERFORMED"
        except Exception as e:
            meta["hash_check_summary"] = f"Post-wipe hash check error: {e}"
            meta["verification_status"] = "ERROR"

        # Keep the existing optional quick-format behaviour, after verification.
        if self.format_var.get() and not self.stop_event.is_set():
            try:
                rc, out_text = format_disk_via_diskpart(idx)
                meta["format_log"] = out_text
            except Exception:
                pass

        meta["ssd_limitation_note"] = (
            "TRIM/DISCARD deallocates logical blocks and is not proof of physical "
            "NAND erasure. It is not equivalent to NVMe Sanitize or cryptographic "
            "erase. Verification covers sampled logical sectors only. This report "
            "is not a NIST certification or formal compliance claim."
        )
        _ver = str(meta.get("verification_status", "NOT PERFORMED"))
        if _ver.startswith("PASSED"):
            meta["verification_result"] = "PASSED (sampled sectors)"
        elif _ver.startswith("FAILED"):
            meta["verification_result"] = "FAILED (sampled sectors)"
        elif _ver.startswith("ERROR"):
            meta["verification_result"] = "ERROR (read-back)"
        else:
            meta["verification_result"] = "NOT PERFORMED"
        meta["certificate_subtitle"] = "Certificate of Logical SSD Data Erasure"
        meta["certificate_compliance_line"] = (
            "SSD logical erasure report | Not a NIST certification or compliance claim")

        slug = "sata_ssd" if method == SSD_METHOD_SATA else "nvme_ssd"
        out = sign_and_create_certificate(
            meta, f"delitall_certificate_{meta.get('serial')}_{slug}.pdf")

        verification = meta.get("verification_status", "NOT PERFORMED")
        if meta.get("result") == "LOGICAL WIPE SUCCESSFUL":
            self.status_label.config(text=f"SSD wipe complete. Certificate: {out}")
            note = ("\n\nNote: TRIM/DISCARD is a logical deallocation operation. "
                    "It does not prove physical NAND erasure.")
            if verification.startswith("PASSED") or verification == "NOT PERFORMED":
                messagebox.showinfo(
                    "Done", f"SSD wipe complete.\nCertificate saved:\n{out}{note}")
            else:
                messagebox.showwarning(
                    "SSD wipe complete - verification warning",
                    f"SSD wipe complete.\nVerification: {verification}\n"
                    f"Certificate saved:\n{out}{note}")
        else:
            self.status_label.config(text=f"{meta.get('result')}. Certificate: {out}")
            messagebox.showwarning(
                "SSD verification warning",
                f"{meta.get('result')}.\nCertificate saved:\n{out}")

        if self.last_hashes[serial].get("pre") or self.last_hashes[serial].get("post"):
            self.hash_btn.config(state="normal")

    def _show_ata_recovery_code(self, code):
        """Display a one-time recovery credential. It is never written to disk."""
        if not code:
            return
        win = tk.Toplevel(self.root)
        win.title("ATA Recovery Credential")
        win.geometry("660x320")
        win.configure(bg="#fff4e5")
        tk.Label(
            win, text="ATA SECURITY RECOVERY CREDENTIAL",
            font=("Segoe UI", 12, "bold"), bg="#fff4e5", fg="#a33"
        ).pack(pady=(12, 6))
        tk.Label(
            win,
            text=(
                "The ATA erase did not leave the drive in a confirmed "
                "security-disabled\nstate. Record this one-time credential now. "
                "It is not written to the\ncertificate, JSON metadata, or any log. "
                "It may be required to unlock\nthe drive with a vendor tool after "
                "a power cycle."),
            justify="left", bg="#fff4e5"
        ).pack(padx=16, pady=6, anchor="w")
        entry = tk.Entry(win, width=64, font=("Consolas", 11))
        entry.insert(0, code)
        entry.configure(state="readonly")
        entry.pack(padx=16, pady=8)

        def copy_code():
            try:
                self.root.clipboard_clear()
                self.root.clipboard_append(code)
                messagebox.showinfo(
                    "Copied", "Recovery credential copied to the clipboard.")
            except Exception as e:
                messagebox.showerror("Copy failed", str(e))

        tk.Button(win, text="Copy to clipboard", command=copy_code).pack(pady=4)
        tk.Button(win, text="I have recorded it", command=win.destroy).pack(
            pady=(4, 12))

    def _run_ata_wipe(self, sel, method, meta):
        """Execute a real ATA Secure Erase using the existing progress UI."""
        enhanced = (method == ATA_METHOD_ENHANCED)
        idx = sel.get("index")
        serial = sel.get("serial")

        meta["device_type"] = "SATA SSD"
        meta["interface"] = "SATA"
        meta["firmware"] = sel.get("firmware") or ""
        meta["unique_id"] = sel.get("unique_id") or ""
        meta["manufacturer"] = (
            sel.get("manufacturer") or "Unknown / not reported by OS")
        meta["ata_method"] = "Enhanced" if enhanced else "Normal"

        try:
            validate_ssd_target(
                sel, "SATA SSD", expected_size=sel.get("size_bytes"))
        except Exception as e:
            self.status_label.config(text=f"ATA Secure Erase refused: {e}")
            messagebox.showerror("ATA Secure Erase refused", str(e))
            return

        operations = []
        details = {}
        meta["ata_operations"] = operations
        meta["ata_details"] = details

        def ata_progress(phase, done, total, pass_no=None, total_passes=None):
            if phase == "ata_identify":
                self._current_pass_text = "ATA IDENTIFY"
                self.progress['value'] = 0
                self.status_label.config(text="Reading ATA IDENTIFY DEVICE...")
            elif phase == "ata_set_password":
                self._current_pass_text = "ATA Security"
                self.status_label.config(
                    text="Setting temporary ATA security credential...")
            elif phase == "ata_erase_prepare":
                self._current_pass_text = "ATA Security"
                self.status_label.config(
                    text="Preparing ATA Security Erase...")
            elif phase == "ata_erase_start":
                self._current_pass_text = "ATA Secure Erase"
                self.progress['value'] = 0
                self.status_label.config(
                    text="ATA Secure Erase issued. The drive does not report "
                         "progress; this may take minutes. Do not power off.")
            elif phase == "ata_erase_wait":
                elapsed = float(done or 0)
                estimated = float(total or 0)
                self._current_pass_text = "ATA Secure Erase"
                if estimated > 0:
                    pct = min(99.0, (elapsed / estimated) * 100.0)
                    self.progress['value'] = pct
                    remaining = max(estimated - elapsed, 0)
                    self.status_label.config(
                        text=f"ATA Secure Erase in progress... elapsed "
                             f"{format_seconds(int(elapsed))}; estimated remaining "
                             f"{format_seconds(int(remaining))}. Do not power off.")
                else:
                    self.status_label.config(
                        text=f"ATA Secure Erase in progress... elapsed "
                             f"{format_seconds(int(elapsed))}. The drive did not "
                             "report an estimated time. Do not power off.")

        def validate_again():
            validate_ssd_target(
                sel, "SATA SSD", expected_size=sel.get("size_bytes"))

        self.wipe_start_time = time.time()
        try:
            duration = ata_secure_erase(
                idx, ata_progress, stop_event=self.stop_event,
                enhanced=enhanced, size_bytes=sel.get("size_bytes"),
                validation_callback=validate_again,
                operations=operations, details=details)
        except Exception as e:
            self._current_pass_text = ""
            meta["end_time"] = datetime.now().isoformat()
            meta["duration_seconds"] = (
                int(time.time() - self.wipe_start_time)
                if self.wipe_start_time else 0)
            meta["certificate_id"] = str(uuid.uuid4())
            meta["operator"] = OPERATOR_NAME
            try:
                meta["health"] = get_disk_health(idx)
            except Exception:
                meta["health"] = "Unknown"
            meta["ata_security_support"] = (
                "Supported" if details.get("ata_security_supported")
                else "Not supported"
                if details.get("ata_security_supported") is False else "Unknown")
            meta["ata_enhanced_support"] = (
                "Supported" if details.get("ata_enhanced_supported")
                else "Not supported"
                if details.get("ata_enhanced_supported") is False else "Unknown")
            meta["ata_security_state_before"] = details.get(
                "security_state_before", "Unknown")
            meta["ata_security_state_after"] = details.get(
                "security_state_after", "Unknown")
            meta["ata_completion_status"] = details.get(
                "completion_status", "FAILED")
            meta["ata_final_security_state"] = details.get(
                "final_security_state", "Unknown")
            meta["ata_verification_result"] = details.get(
                "verification_result", "NOT PERFORMED")
            meta["ssd_operations_summary"] = (
                "ATA Enhanced Secure Erase" if enhanced
                else "ATA Secure Erase")
            meta["certificate_compliance_line"] = (
                "ATA Secure Erase report | Not a NIST certification or "
                "compliance claim")
            meta["ata_limitation_note"] = (
                "ATA Secure Erase is a drive-firmware command, not a host "
                "overwrite. Completion is reported only when the drive returns "
                "success and the post-erase ATA security state can be confirmed. "
                "Windows 8 and later may block ATA Security Group commands "
                "outside WinPE; no fallback method is attempted. This report is "
                "not a NIST certification or formal compliance claim.")

            destructive_issued = bool(
                details.get("password_set") or details.get("erase_unit_issued"))
            cert_note = ""
            if destructive_issued:
                if str(meta["ata_completion_status"]).startswith(
                        "COMMAND COMPLETED"):
                    meta["result"] = "ATA SECURE ERASE COMPLETION UNKNOWN"
                    meta["certificate_subtitle"] = (
                        "Certificate of ATA Secure Erase Completion Unknown")
                elif details.get("erase_unit_issued"):
                    meta["result"] = "ATA SECURE ERASE FAILED"
                    meta["certificate_subtitle"] = (
                        "Certificate of ATA Secure Erase Failure")
                elif (meta["ata_completion_status"] == "CANCELLED" or
                      self.stop_event.is_set() or
                      "cancel" in str(e).lower()):
                    meta["result"] = "CANCELLED"
                    meta["certificate_subtitle"] = (
                        "Certificate of Incomplete ATA Secure Erase")
                else:
                    meta["result"] = "ATA SECURE ERASE FAILED"
                    meta["certificate_subtitle"] = (
                        "Certificate of Incomplete ATA Secure Erase")
                try:
                    out = sign_and_create_certificate(
                        meta,
                        f"delitall_certificate_{meta.get('serial')}_ata_failed.pdf")
                    meta["certificate_created"] = True
                    cert_note = f"\nCertificate saved:\n{out}"
                except Exception as cert_error:
                    cert_note = (
                        f"\nCertificate could not be created: {cert_error}")

            if getattr(e, "recovery_required", False):
                self._show_ata_recovery_code(
                    getattr(e, "recovery_code", ""))
            if self.stop_event.is_set() or "cancel" in str(e).lower():
                self.status_label.config(text="ATA Secure Erase cancelled.")
                messagebox.showinfo(
                    "Cancelled", "ATA Secure Erase cancelled." + cert_note)
            else:
                self.status_label.config(
                    text=f"ATA Secure Erase failed: {e}")
                messagebox.showerror(
                    "ATA Secure Erase failed", f"{e}{cert_note}")
            return

        self._current_pass_text = ""
        meta["duration_seconds"] = int(duration)
        meta["end_time"] = datetime.now().isoformat()
        meta["certificate_id"] = str(uuid.uuid4())
        meta["operator"] = OPERATOR_NAME
        try:
            meta["health"] = get_disk_health(idx)
        except Exception:
            meta["health"] = "Unknown"

        identify_before = details.get("identify_before") or {}
        if identify_before.get("model"):
            meta["model"] = identify_before["model"]
        if identify_before.get("serial"):
            meta["serial"] = identify_before["serial"]
        if identify_before.get("firmware"):
            meta["firmware"] = identify_before["firmware"]
        if identify_before.get("capacity_bytes"):
            meta["capacity"] = (
                f"{identify_before['capacity_bytes'] / (1024 ** 3):.2f} GB")

        meta["ata_security_support"] = (
            "Supported" if details.get("ata_security_supported")
            else "Not supported")
        meta["ata_enhanced_support"] = (
            "Supported" if details.get("ata_enhanced_supported")
            else "Not supported")
        meta["ata_security_state_before"] = details.get(
            "security_state_before", "Unknown")
        meta["ata_security_state_after"] = details.get(
            "security_state_after", "Unknown")
        meta["ata_completion_status"] = details.get(
            "completion_status", "SUCCESS")
        meta["ata_final_security_state"] = details.get(
            "final_security_state", "Unknown")
        meta["ata_verification_result"] = details.get(
            "verification_result", "NOT PERFORMED")
        meta["ata_reported_erase_time"] = (
            f"{details.get('ata_reported_erase_minutes')} min"
            if details.get("ata_reported_erase_minutes") else "Not reported")
        meta["ata_erase_timeout_seconds"] = details.get(
            "ata_erase_timeout_seconds")
        meta["ata_transport"] = identify_before.get("transport", "Unknown")
        meta["ata_rotation_rate"] = identify_before.get(
            "rotation_rate", "Unknown")
        meta["ssd_operations_summary"] = (
            "ATA Enhanced Secure Erase" if enhanced else "ATA Secure Erase")
        meta["verification_result"] = meta["ata_verification_result"]
        meta["certificate_subtitle"] = (
            "Certificate of ATA Enhanced Secure Erase" if enhanced
            else "Certificate of ATA Secure Erase")
        meta["certificate_compliance_line"] = (
            "ATA Secure Erase report | Not a NIST certification or compliance claim")
        meta["ata_limitation_note"] = (
            "ATA Secure Erase is executed by the drive firmware using the ATA "
            "Security feature set. Normal mode writes an all-zero or all-one "
            "pattern to the user-addressable area; Enhanced mode is "
            "vendor-defined and also covers reallocated, spare, and "
            "over-provisioned areas. DELitALL reports success only when the "
            "command completes and the post-erase security state is confirmed "
            "disabled. Windows 8 and later may block ATA Security Group "
            "commands outside WinPE; no fallback method is attempted. This "
            "report is not a NIST certification or formal compliance claim.")

        if details.get("completion_status") == "SUCCESS":
            meta["result"] = "ATA SECURE ERASE SUCCESSFUL"
        else:
            meta["result"] = (
                "ATA SECURE ERASE COMPLETED - VERIFICATION "
                + str(details.get("verification_result", "UNKNOWN")))

        try:
            out = sign_and_create_certificate(
                meta,
                f"delitall_certificate_{meta.get('serial')}_ata_"
                f"{'enhanced' if enhanced else 'normal'}.pdf")
            meta["certificate_created"] = True
            cert_line = f"Certificate saved:\n{out}"
        except Exception as cert_error:
            meta["certificate_created"] = False
            cert_line = f"Certificate could not be created: {cert_error}"
        if meta["certificate_created"]:
            self.status_label.config(
                text=f"ATA Secure Erase complete. Certificate: {out}")
        else:
            self.status_label.config(
                text=f"ATA Secure Erase complete. {cert_line}")
        if meta["result"] == "ATA SECURE ERASE SUCCESSFUL":
            messagebox.showinfo(
                "Done",
                f"ATA Secure Erase completed successfully.\n"
                f"Final ATA security state: {meta['ata_final_security_state']}\n"
                f"{cert_line}")
        else:
            messagebox.showwarning(
                "ATA Secure Erase completed - verification warning",
                f"{meta['result']}\n{cert_line}")

    def run_wipe(self, method, target=None):
        # The target is snapshotted by on_start so a selection change cannot
        # redirect the operation to another physical disk.
        sel = target or self.selected
        if not sel:
            messagebox.showerror("Error", "No target disk selected.")
            return
        serial = sel.get("serial")
        idx = sel.get("index")
        meta = {
            "model": sel.get("model"),
            "serial": serial,
            "capacity": f"{sel.get('size_bytes')/(1024**3):.2f} GB" if sel.get("size_bytes") else "Unknown",
            "interface": sel.get("interface"),
            "disk_index": idx,
            "method": method,
            "start_time": datetime.now().isoformat()
        }

        # Prepare structure for hash storage
        self.last_hashes[serial] = {"pre": {}, "post": {}, "sector_size": 4096, "offsets": []}

        try:
            # Any real wipe re-confirms the target immediately before writing.
            if method in ("Zero-fill (NIST 1-pass)", "Zero-fill (3-pass)",
                          "Random overwrite (1-pass)", "Gutmann (35-pass, legacy)"):
                verify_target_identity(sel)

            if method == "Simulate":
                # For simulation create fake pre/post hashes for UI testing
                # make 30 random "hashes" (deterministic for the run)
                rnd = random.Random(42)
                fake_offsets = [i * 4096 for i in range(30)]
                pre = {off: ("%064x" % rnd.getrandbits(256)) for off in fake_offsets}
                post = {off: sha256_of_zeros(4096) for off in fake_offsets}
                self.last_hashes[serial]["pre"] = {str(k): v for k,v in pre.items()}
                self.last_hashes[serial]["post"] = {str(k): v for k,v in post.items()}
                # run simulated process
                duration = simulated_process(self.update_progress, stop_event=self.stop_event)
                meta["duration_seconds"] = int(duration)
                meta["end_time"] = datetime.now().isoformat()
                meta["result"] = "SIMULATION COMPLETE" if not self.stop_event.is_set() else "CANCELLED"
                meta["certificate_id"] = str(uuid.uuid4())
                meta["operator"] = OPERATOR_NAME
                meta["hash_check_summary"] = f"Simulated: 30 sectors checked; post-hash are zeroed in simulation."
                meta["pre_hashes"] = self.last_hashes[serial]["pre"]
                meta["post_hashes"] = self.last_hashes[serial]["post"]
                out = sign_and_create_certificate(meta, f"delitall_certificate_{meta['serial']}_sim.pdf")
                self.status_label.config(text=f"Simulation complete. Certificate: {out}")
                messagebox.showinfo("Done", f"Simulation complete.\nCertificate saved:\n{out}")
                # enable hash button for simulation
                self.hash_btn.config(state="normal")
            elif method in SSD_METHODS:
                # Phase 2 SSD path: TRIM/DISCARD + separately recorded single
                # pass. All validation and certification live in the handler.
                self._run_ssd_wipe(sel, method, meta)
            elif method in ATA_METHODS:
                # Phase 3A real ATA Security command path. The handler owns
                # validation, completion reporting, and certificate creation.
                self._run_ata_wipe(sel, method, meta)
            elif method == "Zero-fill (NIST 1-pass)":
                # Real wipe path:
                # 1) compute random offsets & pre-hash (requires admin/raw read)
                sector_size = 4096
                offsets = []
                try:
                    offsets = select_random_sector_offsets(idx, num=30, sector_size=sector_size)
                    if not offsets:
                        # we couldn't select offsets (small disk or error)
                        messagebox.showwarning("Hash sample",
                                               "Unable to select sample offsets for hashing (disk too small or size unknown). Continuing without hash sampling.")
                    else:
                        pre_hashes = read_sector_hashes(idx, offsets, sector_size=sector_size)
                        # store pre-hashes
                        self.last_hashes[serial]["pre"] = {str(k): v for k, v in pre_hashes.items()}
                        self.last_hashes[serial]["offsets"] = offsets
                except Exception as e:
                    # log but proceed if operator wants
                    messagebox.showwarning("Hash sample error", f"Pre-wipe hash sampling error: {e}\nProceeding with wipe.")

                # 2) perform zero-fill
                self.wipe_start_time = time.time()
                duration = zero_fill_physical_drive(idx, self.update_progress, stop_event=self.stop_event, chunk_mb=8)
                meta["duration_seconds"] = int(duration)
                meta["end_time"] = datetime.now().isoformat()
                meta["result"] = "WIPE SUCCESSFUL"
                meta["passes_completed"] = 1
                meta["certificate_id"] = str(uuid.uuid4())
                meta["operator"] = OPERATOR_NAME

                # 3) perform quick format if selected
                if self.format_var.get() and not self.stop_event.is_set():
                    try:
                        rc, out_text = format_disk_via_diskpart(idx)
                        meta["format_log"] = out_text
                    except Exception:
                        pass

                # 4) compute post-hashes for same offsets (if collected earlier)
                try:
                    if self.last_hashes[serial].get("offsets"):
                        offsets = self.last_hashes[serial]["offsets"]
                        post_hashes = read_sector_hashes(idx, offsets, sector_size=sector_size)
                        self.last_hashes[serial]["post"] = {str(k): v for k, v in post_hashes.items()}
                        # create summary: count zeroed (post == zeros), match/mismatch
                        total = len(offsets)
                        zero_hash = sha256_of_zeros(sector_size)
                        zeroed = sum(1 for v in self.last_hashes[serial]["post"].values() if v.get("hash") == zero_hash)
                        errors = sum(1 for v in self.last_hashes[serial]["post"].values() if v.get("error") is not None)
                        meta["hash_check_summary"] = f"Checked {total} sectors: zeroed={zeroed}, errors={errors}"
                        meta["pre_hashes"] = self.last_hashes[serial]["pre"]
                        meta["post_hashes"] = self.last_hashes[serial]["post"]
                    else:
                        meta["hash_check_summary"] = "No pre-wipe offsets collected; skipped post-hash check."
                except Exception as e:
                    meta["hash_check_summary"] = f"Post-hash check error: {e}"
                meta["verification_status"] = meta.get("hash_check_summary", "NOT PERFORMED")

                out = sign_and_create_certificate(meta, f"delitall_certificate_{meta['serial']}.pdf")
                self.status_label.config(text=f"Wipe complete. Certificate: {out}")
                messagebox.showinfo("Done", f"Wipe complete.\nCertificate saved:\n{out}")
                # enable hash button if we have hashes
                if self.last_hashes[serial].get("pre") or self.last_hashes[serial].get("post"):
                    self.hash_btn.config(state="normal")
            elif method in ("Zero-fill (3-pass)", "Random overwrite (1-pass)",
                            "Gutmann (35-pass, legacy)"):
                # Shared path for the new multi-pass methods. Progress is based
                # on total bytes written across every pass.
                sector_size = 4096
                offsets = []
                try:
                    offsets = select_random_sector_offsets(idx, num=30, sector_size=sector_size)
                    if offsets:
                        pre_hashes = read_sector_hashes(idx, offsets, sector_size=sector_size)
                        self.last_hashes[serial]["pre"] = {str(k): v for k, v in pre_hashes.items()}
                        self.last_hashes[serial]["offsets"] = offsets
                    else:
                        meta["hash_check_summary"] = "No sample offsets available; post-wipe hash check skipped."
                except Exception as e:
                    meta["hash_check_summary"] = f"Pre-wipe hash sampling error: {e}"

                def multi_progress(done, total, pass_no=None, total_passes=None):
                    if pass_no is not None and total_passes:
                        self._current_pass_text = f"Pass {pass_no}/{total_passes}"
                    else:
                        self._current_pass_text = ""
                    self.update_progress(done, total)

                self.wipe_start_time = time.time()
                if method == "Zero-fill (3-pass)":
                    total_passes = 3
                    duration = zero_fill_physical_drive_3pass(
                        idx, multi_progress, stop_event=self.stop_event, chunk_mb=8)
                elif method == "Random overwrite (1-pass)":
                    total_passes = 1
                    duration = random_overwrite_physical_drive(
                        idx, multi_progress, stop_event=self.stop_event, chunk_mb=8)
                else:
                    total_passes = GUTMANN_PASS_COUNT
                    duration = gutmann_overwrite_physical_drive(
                        idx, multi_progress, stop_event=self.stop_event, chunk_mb=8)
                    meta["legacy_note"] = ("Gutmann is a legacy 35-pass overwrite sequence. "
                                           "The number of passes does not by itself provide "
                                           "additional security on modern drives.")

                self._current_pass_text = ""
                meta["duration_seconds"] = int(duration)
                meta["end_time"] = datetime.now().isoformat()
                meta["passes_completed"] = total_passes
                meta["result"] = "WIPE SUCCESSFUL"
                meta["certificate_id"] = str(uuid.uuid4())
                meta["operator"] = OPERATOR_NAME

                # Verify by re-reading the same sampled sectors. Zero-fill can
                # be checked against the expected all-zero hash; random and
                # Gutmann can only be checked for a pre/post change.
                try:
                    if self.last_hashes[serial].get("offsets"):
                        offsets = self.last_hashes[serial]["offsets"]
                        post_hashes = read_sector_hashes(idx, offsets, sector_size=sector_size)
                        self.last_hashes[serial]["post"] = {str(k): v for k, v in post_hashes.items()}
                        total = len(offsets)
                        errors = sum(1 for v in self.last_hashes[serial]["post"].values()
                                     if v.get("error") is not None)
                        if method == "Zero-fill (3-pass)":
                            zero_hash = sha256_of_zeros(sector_size)
                            zeroed = sum(1 for v in self.last_hashes[serial]["post"].values()
                                         if v.get("hash") == zero_hash)
                            meta["hash_check_summary"] = (
                                f"Checked {total} sampled sectors: zeroed={zeroed}, errors={errors}")
                            if errors == 0 and zeroed == total:
                                meta["verification_status"] = "PASSED (all sampled sectors zeroed)"
                            elif errors:
                                meta["verification_status"] = "ERROR (could not read all sampled sectors)"
                                meta["result"] = "WIPE COMPLETED - VERIFICATION ERROR"
                            else:
                                meta["verification_status"] = "FAILED (sampled sectors not all zeroed)"
                                meta["result"] = "WIPE COMPLETED - VERIFICATION FAILED"
                        else:
                            changed = 0
                            comparable = 0
                            for off in offsets:
                                pre_item = self.last_hashes[serial]["pre"].get(str(off), {})
                                post_item = self.last_hashes[serial]["post"].get(str(off), {})
                                pre_hash = pre_item.get("hash") if isinstance(pre_item, dict) else pre_item
                                post_hash = post_item.get("hash") if isinstance(post_item, dict) else post_item
                                if pre_hash and post_hash:
                                    comparable += 1
                                    if pre_hash != post_hash:
                                        changed += 1
                            meta["hash_check_summary"] = (
                                f"Sampled {total} sectors: changed={changed}/{comparable}, errors={errors} "
                                f"(pre/post hash comparison; not a full verification)")
                            if comparable > 0 and errors == 0 and changed == comparable:
                                meta["verification_status"] = "SAMPLED PASS (all comparable sectors changed)"
                            elif errors:
                                meta["verification_status"] = "SAMPLED ERROR (some sectors could not be read)"
                            else:
                                meta["verification_status"] = "SAMPLED INCONCLUSIVE"
                        meta["pre_hashes"] = self.last_hashes[serial]["pre"]
                        meta["post_hashes"] = self.last_hashes[serial]["post"]
                    else:
                        meta["hash_check_summary"] = "No pre-wipe sample offsets; post-wipe hash check skipped."
                        meta["verification_status"] = "NOT PERFORMED"
                except Exception as e:
                    meta["hash_check_summary"] = f"Post-wipe hash check error: {e}"
                    meta["verification_status"] = "ERROR"

                # Optional quick format, kept after verification so the hash
                # result reflects the post-wipe surface.
                if self.format_var.get() and not self.stop_event.is_set():
                    try:
                        rc, out_text = format_disk_via_diskpart(idx)
                        meta["format_log"] = out_text
                    except Exception:
                        pass

                slug = {
                    "Zero-fill (3-pass)": "zero3",
                    "Random overwrite (1-pass)": "random",
                    "Gutmann (35-pass, legacy)": "gutmann",
                }[method]
                out = sign_and_create_certificate(
                    meta, f"delitall_certificate_{meta['serial']}_{slug}.pdf")

                if meta.get("result") == "WIPE SUCCESSFUL":
                    self.status_label.config(text=f"Wipe complete. Certificate: {out}")
                    verification = meta.get("verification_status", "NOT PERFORMED")
                    if verification.startswith("SAMPLED PASS") or verification.startswith("PASSED") or verification == "NOT PERFORMED":
                        messagebox.showinfo("Done", f"Wipe complete.\nCertificate saved:\n{out}")
                    else:
                        messagebox.showwarning(
                            "Wipe complete - verification warning",
                            f"Wipe complete.\nVerification: {verification}\nCertificate saved:\n{out}")
                else:
                    self.status_label.config(text=f"{meta.get('result')}. Certificate: {out}")
                    messagebox.showwarning(
                        "Verification warning",
                        f"{meta.get('result')}.\nCertificate saved:\n{out}")
                # enable hash button if we have hashes
                if self.last_hashes[serial].get("pre") or self.last_hashes[serial].get("post"):
                    self.hash_btn.config(state="normal")
            else:
                messagebox.showinfo(
                    "Unknown method",
                    "The selected wipe method is not recognized. No operation "
                    "was performed.")
        except Exception as e:
            if "cancel" in str(e).lower() or self.stop_event.is_set():
                if method in SSD_METHODS:
                    meta["duration_seconds"] = (
                        int(time.time() - self.wipe_start_time)
                        if self.wipe_start_time else 0)
                    meta["certificate_subtitle"] = "Certificate of Incomplete SSD Operation"
                    meta["certificate_compliance_line"] = (
                        "SSD logical erasure report | Not a NIST certification or compliance claim")
                    meta["ssd_limitation_note"] = (
                        "This SSD operation did not complete. TRIM/DISCARD deallocates "
                        "logical blocks and is not proof of physical NAND erasure. It is "
                        "not equivalent to NVMe Sanitize or cryptographic erase. This "
                        "report is not a NIST certification or formal compliance claim.")
                    _ssd_details = meta.get("ssd_details") or {}
                    if _ssd_details.get("trim_status"):
                        meta["trim_status"] = str(_ssd_details.get("trim_status"))
                    if not meta.get("verification_status"):
                        meta["verification_status"] = "NOT PERFORMED"
                        meta["verification_result"] = "NOT PERFORMED"
                else:
                    meta["duration_seconds"] = 0
                meta["end_time"] = datetime.now().isoformat()
                meta["result"] = "CANCELLED"
                meta["passes_completed"] = getattr(e, "passes_completed", 0)
                meta["certificate_id"] = str(uuid.uuid4())
                sign_and_create_certificate(meta, f"delitall_certificate_{meta.get('serial')}_cancelled.pdf")
                self.status_label.config(text="Wipe cancelled.")
                messagebox.showinfo("Cancelled", "Wipe cancelled.")
            else:
                messagebox.showerror("Error", f"Wipe failed:\n{e}")
                self.status_label.config(text=f"Error: {e}")
        finally:
            self._current_pass_text = ""
            self.start_btn.config(state="normal")
            self.cert_btn.config(state="normal")
            self.stop_event.clear()
            self.eta_label.config(text="ETA: --")

    def cert_no_wipe(self):
        if not self.selected:
            messagebox.showwarning("Select disk", "Select a disk first.")
            return
        d = self.selected
        meta = {
            "model": d.get("model"),
            "serial": d.get("serial"),
            "capacity": f"{d.get('size_bytes')/(1024**3):.2f} GB" if d.get("size_bytes") else "Unknown",
            "method": "Certificate only",
            "start_time": datetime.now().isoformat(),
            "end_time": datetime.now().isoformat(),
            "duration_seconds": 0,
            "result": "CERTIFICATE ONLY",
            "certificate_id": str(uuid.uuid4()),
            "operator": OPERATOR_NAME
        }
        # include any existing hash data if present
        serial = d.get("serial")
        if serial and self.last_hashes.get(serial):
            meta["pre_hashes"] = self.last_hashes[serial].get("pre")
            meta["post_hashes"] = self.last_hashes[serial].get("post")
            meta["hash_check_summary"] = self.last_hashes[serial].get("summary")
        out = sign_and_create_certificate(meta, f"delitall_certificate_only_{meta['serial']}.pdf")
        messagebox.showinfo("Done", f"Certificate saved:\n{out}")

    # ---------- Hash Comparison UI ----------
    def show_hash_comparison(self):
        """Opens a window showing pre/post hashes and status for the currently selected disk."""
        if not self.selected:
            messagebox.showwarning("Select disk", "Select a disk first.")
            return
        serial = self.selected.get("serial")
        if not serial or serial not in self.last_hashes:
            messagebox.showwarning("No hashes", "No hash data available for this disk.")
            return
        data = self.last_hashes[serial]
        pre = data.get("pre", {})
        post = data.get("post", {})
        offsets = data.get("offsets", list(pre.keys()))
        # offsets may be strings - normalize
        offsets_norm = [int(k) for k in (offsets if offsets else list(pre.keys()))]

        # create window
        win = tk.Toplevel(self.root)
        win.title(f"Hash Pre/Post Comparison - {serial}")
        win.geometry("900x600")
        frame = tk.Frame(win)
        frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        cols = ("offset", "pre_hash", "post_hash", "status")
        tree = ttk.Treeview(frame, columns=cols, show="headings")
        for c in cols:
            tree.heading(c, text=c.capitalize())
            tree.column(c, width=200 if c != "offset" else 120)
        tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)
        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        tree.configure(yscrollcommand=vsb.set)

        # fill rows
        zero_hash = sha256_of_zeros(data.get("sector_size", 4096))
        for off in offsets_norm:
            pre_item = pre.get(str(off), {})
            post_item = post.get(str(off), {})
            pre_hash = pre_item.get("hash") if isinstance(pre_item, dict) else pre_item
            post_hash = post_item.get("hash") if isinstance(post_item, dict) else post_item
            status = "UNKNOWN"
            if post_item.get("error"):
                status = f"ERROR: {post_item.get('error')}"
            else:
                if post_hash == zero_hash:
                    status = "ZEROED"
                elif pre_hash == post_hash:
                    status = "MATCH"
                else:
                    status = "CHANGED"
            tree.insert("", "end", values=(str(off), str(pre_hash), str(post_hash), status))

        # button to export JSON of pre/post
        def export_json():
            out = f"hash_check_{serial}_{int(time.time())}.json"
            jdata = {"serial": serial, "pre": pre, "post": post, "generated_at": datetime.now().isoformat()}
            with open(out, "w", encoding="utf-8") as f:
                json.dump(jdata, f, indent=2)
            messagebox.showinfo("Exported", f"Saved JSON to {out}")

        btn = tk.Button(win, text="Export JSON", command=export_json)
        btn.pack(pady=6)

# ---------- Main ----------
def main():
    if not is_windows():
        tk.messagebox.showerror("Unsupported OS", "This prototype is designed for Windows (WMI / diskpart).")
        raise SystemExit("Non-Windows OS detected")
    root = tk.Tk()
    iconpath = resource_path(LOGO_ICON_FILENAME)
    try:
        if os.path.exists(iconpath) and Image is not None:
            img = Image.open(iconpath)
            img = img.resize((64,64), getattr(Image, "Resampling", Image).LANCZOS if hasattr(Image, "Resampling") else Image.ANTIALIAS)
            tk_icon = ImageTk.PhotoImage(img)
            try:
                root.iconphoto(True, tk_icon)
            except Exception:
                pass
    except Exception:
        pass

    app = DELitAllApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()
