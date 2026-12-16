import ctypes
import msvcrt
import os
import shutil
import subprocess
import time
from pathlib import Path

LIVE_AG = Path(r'C:\AntigravityData\Programs\antigravity')
TMP_ROOT = Path(__file__).resolve().parent.parent.parent / '.tmp'
RUNTIME_CACHE_DIR = TMP_ROOT / 'electron-runtime-cache'

RUNTIME_FILES = (
    'Antigravity.exe',
    'ffmpeg.dll',
    'icudtl.dat',
    'resources.pak',
    'chrome_100_percent.pak',
    'chrome_200_percent.pak',
    'snapshot_blob.bin',
    'v8_context_snapshot.bin',
    'd3dcompiler_47.dll',
    'dxcompiler.dll',
    'dxil.dll',
    'vk_swiftshader.dll',
    'vulkan-1.dll',
    'vk_swiftshader_icd.json',
)

ELECTRON_LOW_WRITE_FLAGS = (
    '--disk-cache-size=1',
    '--media-cache-size=1',
    '--disable-background-networking',
    '--disable-component-update',
)

FSCTL_SET_SPARSE = 0x000900C4
INVALID_FILE_SIZE = 0xFFFFFFFF


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ('ReadOperationCount', ctypes.c_uint64),
        ('WriteOperationCount', ctypes.c_uint64),
        ('OtherOperationCount', ctypes.c_uint64),
        ('ReadTransferCount', ctypes.c_uint64),
        ('WriteTransferCount', ctypes.c_uint64),
        ('OtherTransferCount', ctypes.c_uint64),
    ]


def _setup_win32() -> ctypes.WinDLL:
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.DeviceIoControl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = ctypes.c_int
    k32.GetCompressedFileSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
    k32.GetCompressedFileSizeW.restype = ctypes.c_uint32
    k32.GetCurrentProcess.argtypes = []
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    k32.GetProcessIoCounters.argtypes = [ctypes.c_void_p, ctypes.POINTER(_IoCounters)]
    k32.GetProcessIoCounters.restype = ctypes.c_int
    k32.SetFilePointerEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int64,
        ctypes.POINTER(ctypes.c_int64),
        ctypes.c_uint32,
    ]
    k32.SetFilePointerEx.restype = ctypes.c_int
    k32.SetEndOfFile.argtypes = [ctypes.c_void_p]
    k32.SetEndOfFile.restype = ctypes.c_int
    return k32


_KERNEL32 = _setup_win32()


def get_allocated_size(path: Path) -> int:
    high = ctypes.c_uint32(0)
    ctypes.set_last_error(0)
    low = _KERNEL32.GetCompressedFileSizeW(str(path), ctypes.byref(high))
    if low == INVALID_FILE_SIZE:
        err = ctypes.get_last_error()
        if err != 0:
            raise OSError(err, f'GetCompressedFileSizeW failed for {path}')
    return (high.value << 32) | low


def get_dir_allocated_bytes(root: Path) -> int:
    if not root.exists():
        return 0
    total = 0
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            total += get_allocated_size(Path(dirpath) / fn)
    return total


def get_self_write_bytes() -> int:
    counters = _IoCounters()
    if not _KERNEL32.GetProcessIoCounters(_KERNEL32.GetCurrentProcess(), ctypes.byref(counters)):
        raise OSError(ctypes.get_last_error(), 'GetProcessIoCounters failed')
    return int(counters.WriteTransferCount)


def write_sparse_file(path: Path, size_bytes: int, mtime_sec: int) -> int:
    if size_bytes < 0:
        raise ValueError(f'Invalid size_bytes: {size_bytes}')
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'wb') as f:
        handle = msvcrt.get_osfhandle(f.fileno())
        returned = ctypes.c_uint32(0)
        ok = _KERNEL32.DeviceIoControl(
            handle,
            FSCTL_SET_SPARSE,
            None,
            0,
            None,
            0,
            ctypes.byref(returned),
            None,
        )
        if not ok:
            raise OSError(ctypes.get_last_error(), f'FSCTL_SET_SPARSE failed for {path}')
        if size_bytes > 0:
            new_pos = ctypes.c_int64(0)
            if not _KERNEL32.SetFilePointerEx(handle, size_bytes, ctypes.byref(new_pos), 0):
                raise OSError(ctypes.get_last_error(), f'SetFilePointerEx failed for {path}')
            if not _KERNEL32.SetEndOfFile(handle):
                raise OSError(ctypes.get_last_error(), f'SetEndOfFile failed for {path}')
    os.utime(path, (mtime_sec, mtime_sec))
    allocated = get_allocated_size(path)
    if allocated != 0:
        raise RuntimeError(f'Expected 0-byte NTFS sparse allocation for {path}, got {allocated} bytes')
    return allocated


def _remove_dir_with_junctions(target: Path) -> None:
    if not target.exists():
        return
    for _ in range(5):
        try:
            loc = target / 'locales'
            if loc.exists() or loc.is_symlink():
                os.rmdir(loc)
            shutil.rmtree(target)
            return
        except OSError:
            time.sleep(0.3)
    loc = target / 'locales'
    if loc.exists() or loc.is_symlink():
        os.rmdir(loc)
    shutil.rmtree(target)


def cleanup_sandbox_dirs(*dirs: Path) -> None:
    for d in dirs:
        _remove_dir_with_junctions(d)


def sync_runtime_cache(src_dir: Path = LIVE_AG, cache_dir: Path = RUNTIME_CACHE_DIR) -> tuple[Path, int]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    copied_bytes = 0
    for name in RUNTIME_FILES:
        src = src_dir / name
        if not src.exists():
            raise FileNotFoundError(f'Missing runtime file: {src}')
        dst = cache_dir / name
        src_st = src.stat()
        need_copy = True
        if dst.exists():
            dst_st = dst.stat()
            if dst_st.st_size == src_st.st_size and abs(dst_st.st_mtime_ns - src_st.st_mtime_ns) < 1_000_000:
                need_copy = False
        if need_copy:
            shutil.copy2(src, dst)
            copied_bytes += src_st.st_size
    return cache_dir, copied_bytes


def prepare_runtime_sandbox(
    sandbox_dir: Path,
    src_dir: Path = LIVE_AG,
    cache_dir: Path = RUNTIME_CACHE_DIR,
) -> int:
    _remove_dir_with_junctions(sandbox_dir)
    sandbox_dir.mkdir(parents=True, exist_ok=True)
    resolved_cache, copied_bytes = sync_runtime_cache(src_dir, cache_dir)
    src_drive = os.path.splitdrive(str(resolved_cache.resolve()))[0].upper()
    dst_drive = os.path.splitdrive(str(sandbox_dir.resolve()))[0].upper()
    if src_drive != dst_drive:
        raise RuntimeError(f'Hardlink requires same volume: cache={src_drive} sandbox={dst_drive}')
    for name in RUNTIME_FILES:
        os.link(resolved_cache / name, sandbox_dir / name)
    locales_src = src_dir / 'locales'
    if not locales_src.exists():
        raise FileNotFoundError(f'Missing locales directory: {locales_src}')
    subprocess.run(
        ['cmd', '/c', 'mklink', '/J', str(sandbox_dir / 'locales'), str(locales_src)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return copied_bytes


def assert_low_write_budget(
    write_bytes_delta: int,
    max_steady_bytes: int,
    cache_cold_bytes: int = 0,
    label: str = 'e2e',
) -> int:
    steady_bytes = max(0, write_bytes_delta - cache_cold_bytes)
    if steady_bytes > max_steady_bytes:
        raise AssertionError(
            f'{label} steady-state write budget exceeded: '
            f'steady={steady_bytes / 1048576:.2f} MiB > limit={max_steady_bytes / 1048576:.2f} MiB '
            f'(total={write_bytes_delta / 1048576:.2f} MiB, cold_cache={cache_cold_bytes / 1048576:.2f} MiB)'
        )
    return steady_bytes


def assert_dir_allocated_budget(root: Path, max_bytes: int, label: str) -> int:
    allocated = get_dir_allocated_bytes(root)
    if allocated > max_bytes:
        raise AssertionError(
            f'{label} on-disk allocated bytes exceeded: '
            f'{allocated / 1048576:.2f} MiB > limit={max_bytes / 1048576:.2f} MiB'
        )
    return allocated
