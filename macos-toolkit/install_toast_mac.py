import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

FUSE_SENTINEL = b'dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX'
FUSE_INDEX_EMBEDDED_ASAR_INTEGRITY = 4


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def resolve_app_bundle(custom_app: Path | None) -> Path:
    if custom_app is not None:
        p = custom_app.expanduser().resolve()
        if not p.is_dir():
            raise FileNotFoundError(f'App bundle not found: {p}')
        return p
    env_app = os.environ.get('AGY_APP_PATH', '').strip()
    if env_app:
        p = Path(env_app).expanduser().resolve()
        if not p.is_dir():
            raise FileNotFoundError(f'AGY_APP_PATH not found: {p}')
        return p
    for cand in (Path('/Applications/Antigravity.app'), Path.home() / 'Applications' / 'Antigravity.app'):
        if cand.is_dir():
            return cand.resolve()
    raise FileNotFoundError('Could not locate Antigravity.app; pass --app or set AGY_APP_PATH.')


def resolve_toast_dir(custom_toast_dir: Path | None) -> Path:
    if custom_toast_dir is not None:
        p = custom_toast_dir.expanduser().resolve()
        if (p / 'asar_patch.py').is_file() and (p / 'app').is_dir():
            return p
        raise FileNotFoundError(f'Invalid toast dir (missing asar_patch.py or app/): {p}')
    script_dir = Path(__file__).resolve().parent
    candidates = [
        script_dir.parent / 'windows' / 'antigravity-zero-write-toast',
        script_dir.parent / 'antigravity-zero-write-toast',
        script_dir / 'antigravity-zero-write-toast',
    ]
    for cand in candidates:
        if (cand / 'asar_patch.py').is_file() and (cand / 'app').is_dir():
            return cand.resolve()
    raise FileNotFoundError('Could not locate antigravity-zero-write-toast; pass --toast-dir explicitly.')


def load_asar_patch(toast_dir: Path):
    spec = importlib.util.spec_from_file_location('asar_patch', toast_dir / 'asar_patch.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_electron_fuse(app_bundle: Path) -> dict:
    candidates = [
        app_bundle / 'Contents' / 'Frameworks' / 'Electron Framework.framework' / 'Versions' / 'Current' / 'Electron Framework',
        app_bundle / 'Contents' / 'Frameworks' / 'Electron Framework.framework' / 'Electron Framework',
        app_bundle / 'Contents' / 'MacOS' / 'Antigravity',
    ]
    for bin_path in candidates:
        if not bin_path.is_file():
            continue
        data = bin_path.read_bytes()
        idx = data.find(FUSE_SENTINEL)
        if idx < 0:
            continue
        off = idx + len(FUSE_SENTINEL)
        cnt = data[off + 1]
        if cnt <= FUSE_INDEX_EMBEDDED_ASAR_INTEGRITY:
            return {'found': True, 'binary': str(bin_path), 'error': f'unexpected fuse count: {cnt}'}
        val = data[off + 2 + FUSE_INDEX_EMBEDDED_ASAR_INTEGRITY]
        return {
            'found': True,
            'binary': str(bin_path),
            'embedded_asar_integrity_value': chr(val),
            'embedded_asar_integrity_disabled': val == 48,
        }
    return {'found': False, 'embedded_asar_integrity_disabled': None}


def ensure_not_running() -> None:
    if sys.platform != 'darwin':
        return
    res = subprocess.run(['pgrep', '-if', 'Antigravity\\.app/Contents/MacOS/'], capture_output=True, text=True)
    if res.returncode == 0 and res.stdout.strip():
        self_pids = {str(os.getpid()), str(os.getppid())}
        pids = [p.strip() for p in res.stdout.strip().splitlines() if p.strip() and p.strip() not in self_pids]
        if pids:
            raise RuntimeError(f'Antigravity is currently running (PIDs: {pids}); quit Antigravity completely first.')


def main() -> None:
    parser = argparse.ArgumentParser(description='Install, inspect, or uninstall zero-write toast overlay on macOS Antigravity.app')
    parser.add_argument('mode', choices=('status', 'install', 'uninstall'))
    parser.add_argument('--app', type=Path, default=None)
    parser.add_argument('--resources-dir', type=Path, default=None)
    parser.add_argument('--toast-dir', type=Path, default=None)
    args = parser.parse_args()

    toast_dir = resolve_toast_dir(args.toast_dir)
    asar_mod = load_asar_patch(toast_dir)

    if args.resources_dir is not None:
        resources_dir = args.resources_dir.expanduser().resolve()
        app_bundle = resources_dir.parent.parent if resources_dir.parent.name == 'Contents' else None
    else:
        app_bundle = resolve_app_bundle(args.app)
        resources_dir = app_bundle / 'Contents' / 'Resources'

    asar_path = resources_dir / 'app.asar'
    bak_path = resources_dir / 'app.asar.original.bak'
    overlay_dst = resources_dir / 'toast-overlay'

    if not asar_path.is_file():
        raise FileNotFoundError(f'app.asar not found: {asar_path}')

    fuse_info = check_electron_fuse(app_bundle) if app_bundle is not None else {'found': False, 'embedded_asar_integrity_disabled': None}

    if args.mode == 'status':
        st = asar_mod.status_asar(asar_path)
        print(json.dumps({
            'mode': 'status',
            'resources_dir': str(resources_dir),
            'asar_status': st,
            'asar_sha256': sha256_file(asar_path),
            'backup_exists': bak_path.is_file(),
            'overlay_dir_exists': overlay_dst.is_dir(),
            'electron_fuse': fuse_info,
        }, indent=2))
        return

    ensure_not_running()

    if args.mode == 'uninstall':
        if not bak_path.is_file():
            raise FileNotFoundError(f'Backup not found: {bak_path}')
        shutil.copy2(bak_path, asar_path)
        if sha256_file(asar_path) != sha256_file(bak_path):
            raise RuntimeError('Restored app.asar SHA256 mismatch.')
        if overlay_dst.is_dir():
            shutil.rmtree(overlay_dst)
        print(json.dumps({
            'mode': 'uninstall',
            'resources_dir': str(resources_dir),
            'asar_status': asar_mod.status_asar(asar_path),
            'restored_sha256': sha256_file(asar_path),
            'overlay_removed': not overlay_dst.exists(),
        }, indent=2))
        return

    if fuse_info.get('found') and not fuse_info.get('embedded_asar_integrity_disabled'):
        raise RuntimeError(
            f'Electron EnableEmbeddedAsarIntegrityValidation is enabled ({fuse_info}); '
            'modifying app.asar would be rejected by Electron.'
        )

    cur_status = asar_mod.status_asar(asar_path)
    if cur_status == 'ORIG':
        shutil.copy2(asar_path, bak_path)
        if sha256_file(bak_path) != sha256_file(asar_path):
            raise RuntimeError('Failed to verify app.asar.original.bak SHA256.')
    elif not bak_path.is_file():
        raise RuntimeError('app.asar is already patched but app.asar.original.bak is missing; aborting.')

    src_app_dir = toast_dir / 'app'
    if overlay_dst.is_dir():
        shutil.rmtree(overlay_dst)
    shutil.copytree(src_app_dir, overlay_dst)

    patch_res = asar_mod.patch_asar(bak_path, asar_path)
    verify_res = asar_mod.verify_asar(bak_path, asar_path)

    print(json.dumps({
        'mode': 'install',
        'resources_dir': str(resources_dir),
        'electron_fuse': fuse_info,
        'patch': patch_res,
        'verify': verify_res,
        'overlay_files': len(list(overlay_dst.rglob('*'))),
        'macos_note': 'Ensure fresh Antigravity.app completed first launch before patching (ShipIt/syspolicyd warmup).',
    }, indent=2))


if __name__ == '__main__':
    main()
