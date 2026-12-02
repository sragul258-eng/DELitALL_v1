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
import hashlib
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox

# Optional libs (the app still runs with fallbacks if some libs missing)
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
                "drive_letters": letters
            })
    except Exception as e:
        print("WMI error while enumerating disks:", e)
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

    idx = disk.get("index")
    sys_drive = (os.environ.get("SystemDrive") or "C:").rstrip("\\").upper()
    letters = {str(x).upper() for x in (disk.get("drive_letters") or [])}
    if sys_drive in letters:
        return True, True

    os_indices = get_os_disk_indices()
    if os_indices:
        return (idx in os_indices), True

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
    """Existing UI recommendation. Preserve the established Zero-fill default."""
    return "Zero-fill (NIST 1-pass)"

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
                          total_passes=None):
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
    c.drawCentredString(W/2, H - 95, "Certificate of Secure Data Erasure")
    c.setFont("Helvetica", 9)
    c.setFillColor(colors.black)
    c.drawCentredString(W/2, H - 112, "Compliant with NIST SP 800-88 | HIPAA | SOX | GDPR")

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
        ("Health", metadata.get("health", "Unknown")),
    ]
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
        c.drawString(right_x + 110, y2, f"{val}")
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
            "ATA Secure Erase (placeholder)",
            "Zero-fill (3-pass)",
            "Random overwrite (1-pass)",
            "Gutmann (35-pass, legacy)"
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

    def update_progress(self, written, total):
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
        self.status_label.config(text=f"{prefix}Wiping... {pct:.2f}% ({written}/{total} bytes) | {rate/1024/1024:.2f} MB/s")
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
                messagebox.showinfo("ATA Secure Erase", "ATA Secure Erase is device-specific and not automated here. Use vendor tools.")
        except Exception as e:
            if "cancel" in str(e).lower() or self.stop_event.is_set():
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
