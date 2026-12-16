import argparse
import ctypes
from datetime import datetime
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys

DRS_DIR = Path(r'C:\ProgramData\NVIDIA Corporation\Drs')
NVAPI_DLL = Path(r'C:\Windows\System32\nvapi64.dll')

QID_INITIALIZE = 0x0150E828
QID_CREATE_SESSION = 0x0694D52E
QID_DESTROY_SESSION = 0xDAD9CFF8
QID_LOAD_SETTINGS = 0x375DBD6B
QID_SAVE_SETTINGS = 0xFCBC7E14
QID_CREATE_PROFILE = 0xCC176068
QID_DELETE_PROFILE = 0x17093206
QID_FIND_PROFILE_BY_NAME = 0x7E4A9A0B
QID_GET_PROFILE_INFO = 0x61CD6FD6
QID_FIND_APP_BY_NAME = 0xEEE566B2
QID_CREATE_APP = 0x4347A9DE
QID_SET_SETTING = 0x577DD202
QID_GET_SETTING = 0x73BF8338
QID_DELETE_SETTING = 0xE4A26362

PROFILE_VER = 0x00011014
PROFILE_SIZE = 0x1014
APP_VER = 0x00013008
APP_SIZE = 0x3008
SETTING_VER = 0x00013020
SETTING_SIZE = 0x3020

SETTING_FRL_FPS = 0x10835002
SETTING_LEGACY_IDLE_FRL_FPS = 0x10835016
NVAPI_OK = 0
NVAPI_PROFILE_NOT_FOUND = -163
NVAPI_EXECUTABLE_NOT_FOUND = -166
NVAPI_SETTING_NOT_FOUND = -160


def sha256_file(path: Path) -> str:
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def encode_ustr(text: str) -> bytes:
    raw = text.encode('utf-16-le')
    if len(raw) > 4094:
        raise ValueError('Unicode string exceeds NvAPI_UnicodeString capacity')
    return raw + b'\x00' * (4096 - len(raw))


def decode_ustr(buf: bytes, offset: int) -> str:
    chunk = buf[offset:offset + 4096]
    text = chunk.decode('utf-16-le', errors='ignore')
    nul = text.find('\x00')
    return text[:nul] if nul >= 0 else text


class NvDrs:
    def __init__(self) -> None:
        self.dll = ctypes.WinDLL(str(NVAPI_DLL))
        qi = self.dll.nvapi_QueryInterface
        qi.restype = ctypes.c_void_p
        qi.argtypes = [ctypes.c_uint32]

        def bind(qid: int, restype, *argtypes):
            ptr = qi(qid)
            if not ptr:
                raise RuntimeError(f'nvapi_QueryInterface failed for 0x{qid:08X}')
            return ctypes.WINFUNCTYPE(restype, *argtypes)(ptr)

        self._init = bind(QID_INITIALIZE, ctypes.c_int)
        self._create_session = bind(QID_CREATE_SESSION, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
        self._destroy_session = bind(QID_DESTROY_SESSION, ctypes.c_int, ctypes.c_void_p)
        self._load = bind(QID_LOAD_SETTINGS, ctypes.c_int, ctypes.c_void_p)
        self._save = bind(QID_SAVE_SETTINGS, ctypes.c_int, ctypes.c_void_p)
        self._create_profile = bind(QID_CREATE_PROFILE, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
        self._delete_profile = bind(QID_DELETE_PROFILE, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        self._find_profile = bind(QID_FIND_PROFILE_BY_NAME, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
        self._get_profile = bind(QID_GET_PROFILE_INFO, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
        self._find_app = bind(QID_FIND_APP_BY_NAME, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
        self._create_app = bind(QID_CREATE_APP, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
        self._set_setting = bind(QID_SET_SETTING, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
        self._get_setting = bind(QID_GET_SETTING, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p)
        self._delete_setting = bind(QID_DELETE_SETTING, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32)

        rc = self._init()
        if rc != NVAPI_OK:
            raise RuntimeError(f'NvAPI_Initialize failed: {rc}')

    def open_session(self) -> ctypes.c_void_p:
        h = ctypes.c_void_p()
        rc = self._create_session(ctypes.byref(h))
        if rc != NVAPI_OK:
            raise RuntimeError(f'NvAPI_DRS_CreateSession failed: {rc}')
        rc = self._load(h)
        if rc != NVAPI_OK:
            self._destroy_session(h)
            raise RuntimeError(f'NvAPI_DRS_LoadSettings failed: {rc}')
        return h

    def close_session(self, h: ctypes.c_void_p) -> None:
        if h:
            self._destroy_session(h)

    def read_app_state(self, app_name: str, profile_name: str) -> dict:
        h = self.open_session()
        try:
            name_buf = ctypes.create_string_buffer(encode_ustr(app_name), 4096)
            prof_h = ctypes.c_void_p()
            app_buf = ctypes.create_string_buffer(APP_SIZE)
            struct.pack_into('<I', app_buf, 0, APP_VER)
            rc_app = self._find_app(h, name_buf, ctypes.byref(prof_h), app_buf)
            app_bound = rc_app == NVAPI_OK
            resolved_prof_name = None
            is_predefined = None
            if not app_bound:
                pname_buf = ctypes.create_string_buffer(encode_ustr(profile_name), 4096)
                rc_prof = self._find_profile(h, pname_buf, ctypes.byref(prof_h))
                if rc_prof != NVAPI_OK:
                    return {
                        'app_name': app_name,
                        'app_bound': False,
                        'profile_found': False,
                        'profile_name': None,
                        'max_fps': None,
                        'idle_fps': None,
                    }
            prof_info = ctypes.create_string_buffer(PROFILE_SIZE)
            struct.pack_into('<I', prof_info, 0, PROFILE_VER)
            if self._get_profile(h, prof_h, prof_info) == NVAPI_OK:
                resolved_prof_name = decode_ustr(prof_info.raw, 4)
                is_predefined = bool(struct.unpack_from('<I', prof_info.raw, 4104)[0])
            max_fps = self._read_dword_setting(h, prof_h, SETTING_FRL_FPS)
            idle_fps = self._read_dword_setting(h, prof_h, SETTING_LEGACY_IDLE_FRL_FPS)
            return {
                'app_name': decode_ustr(app_buf.raw, 8) if app_bound else app_name,
                'app_bound': app_bound,
                'profile_found': True,
                'profile_name': resolved_prof_name,
                'profile_is_predefined': is_predefined,
                'max_fps': max_fps,
                'idle_fps': idle_fps,
            }
        finally:
            self.close_session(h)

    def _read_dword_setting(self, h: ctypes.c_void_p, prof_h: ctypes.c_void_p, setting_id: int):
        s_buf = ctypes.create_string_buffer(SETTING_SIZE)
        struct.pack_into('<I', s_buf, 0, SETTING_VER)
        rc = self._get_setting(h, prof_h, setting_id, s_buf)
        if rc == NVAPI_SETTING_NOT_FOUND:
            return None
        if rc != NVAPI_OK:
            raise RuntimeError(f'NvAPI_DRS_GetSetting(0x{setting_id:08X}) failed: {rc}')
        return int(struct.unpack_from('<I', s_buf.raw, 8220)[0])

    def _write_dword_setting(self, h: ctypes.c_void_p, prof_h: ctypes.c_void_p, setting_id: int, value: int) -> None:
        s_buf = ctypes.create_string_buffer(SETTING_SIZE)
        struct.pack_into('<I', s_buf, 0, SETTING_VER)
        struct.pack_into('<I', s_buf, 4100, setting_id)
        struct.pack_into('<I', s_buf, 4104, 0)
        struct.pack_into('<I', s_buf, 4108, 0)
        struct.pack_into('<I', s_buf, 4112, 0)
        struct.pack_into('<I', s_buf, 8220, value)
        rc = self._set_setting(h, prof_h, s_buf)
        if rc != NVAPI_OK:
            raise RuntimeError(f'NvAPI_DRS_SetSetting(0x{setting_id:08X}={value}) failed: {rc}')

    def apply_caps(self, app_name: str, profile_name: str, max_fps: int) -> None:
        h = self.open_session()
        try:
            name_buf = ctypes.create_string_buffer(encode_ustr(app_name), 4096)
            prof_h = ctypes.c_void_p()
            app_buf = ctypes.create_string_buffer(APP_SIZE)
            struct.pack_into('<I', app_buf, 0, APP_VER)
            rc_app = self._find_app(h, name_buf, ctypes.byref(prof_h), app_buf)
            if rc_app == NVAPI_EXECUTABLE_NOT_FOUND:
                pname_buf = ctypes.create_string_buffer(encode_ustr(profile_name), 4096)
                rc_prof = self._find_profile(h, pname_buf, ctypes.byref(prof_h))
                if rc_prof == NVAPI_PROFILE_NOT_FOUND:
                    pcreate_buf = ctypes.create_string_buffer(PROFILE_SIZE)
                    struct.pack_into('<I', pcreate_buf, 0, PROFILE_VER)
                    pcreate_buf[4:4100] = encode_ustr(profile_name)
                    struct.pack_into('<I', pcreate_buf, 4100, 1)
                    struct.pack_into('<I', pcreate_buf, 4104, 0)
                    rc_create = self._create_profile(h, pcreate_buf, ctypes.byref(prof_h))
                    if rc_create != NVAPI_OK:
                        raise RuntimeError(f'NvAPI_DRS_CreateProfile failed: {rc_create}')
                elif rc_prof != NVAPI_OK:
                    raise RuntimeError(f'NvAPI_DRS_FindProfileByName failed: {rc_prof}')
                acreate_buf = ctypes.create_string_buffer(APP_SIZE)
                struct.pack_into('<I', acreate_buf, 0, APP_VER)
                struct.pack_into('<I', acreate_buf, 4, 0)
                acreate_buf[8:4104] = encode_ustr(app_name)
                acreate_buf[4104:8200] = encode_ustr(profile_name)
                rc_add_app = self._create_app(h, prof_h, acreate_buf)
                if rc_add_app != NVAPI_OK:
                    raise RuntimeError(f'NvAPI_DRS_CreateApplication failed: {rc_add_app}')
            elif rc_app != NVAPI_OK:
                raise RuntimeError(f'NvAPI_DRS_FindApplicationByName failed: {rc_app}')

            self._write_dword_setting(h, prof_h, SETTING_FRL_FPS, max_fps)
            if self._read_dword_setting(h, prof_h, SETTING_LEGACY_IDLE_FRL_FPS) is not None:
                rc_del = self._delete_setting(h, prof_h, SETTING_LEGACY_IDLE_FRL_FPS)
                if rc_del not in (NVAPI_OK, NVAPI_SETTING_NOT_FOUND):
                    raise RuntimeError(f'NvAPI_DRS_DeleteProfileSetting(0x{SETTING_LEGACY_IDLE_FRL_FPS:08X}) failed: {rc_del}')
            rc_save = self._save(h)
            if rc_save != NVAPI_OK:
                raise RuntimeError(f'NvAPI_DRS_SaveSettings failed: {rc_save}')
        finally:
            self.close_session(h)

    def delete_user_profile(self, profile_name: str) -> bool:
        h = self.open_session()
        try:
            pname_buf = ctypes.create_string_buffer(encode_ustr(profile_name), 4096)
            prof_h = ctypes.c_void_p()
            rc_prof = self._find_profile(h, pname_buf, ctypes.byref(prof_h))
            if rc_prof == NVAPI_PROFILE_NOT_FOUND:
                return False
            if rc_prof != NVAPI_OK:
                raise RuntimeError(f'NvAPI_DRS_FindProfileByName failed: {rc_prof}')
            rc_del = self._delete_profile(h, prof_h)
            if rc_del != NVAPI_OK:
                raise RuntimeError(f'NvAPI_DRS_DeleteProfile failed: {rc_del}')
            rc_save = self._save(h)
            if rc_save != NVAPI_OK:
                raise RuntimeError(f'NvAPI_DRS_SaveSettings failed: {rc_save}')
            return True
        finally:
            self.close_session(h)


def ensure_backups(backup_dir: Path) -> list[dict]:
    backup_dir.mkdir(parents=True, exist_ok=True)
    records = []
    for name in ('nvdrsdb0.bin', 'nvdrsdb1.bin'):
        src = DRS_DIR / name
        if not src.exists():
            continue
        dst = backup_dir / f'{name}.bak-pre-frl'
        if not dst.exists():
            src_sha = sha256_file(src)
            shutil.copy2(src, dst)
            dst_sha = sha256_file(dst)
            if dst_sha != src_sha:
                dst.unlink(missing_ok=True)
                raise RuntimeError(f'DRS backup SHA mismatch for {dst}')
        records.append({
            'source': str(src),
            'backup': str(dst),
            'backup_sha256': sha256_file(dst),
            'backup_size': dst.stat().st_size,
        })
    return records


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=('status', 'apply', 'ensure', 'rollback'))
    parser.add_argument('--app-name', default='antigravity.exe')
    parser.add_argument('--profile-name', default='Antigravity')
    parser.add_argument('--max-fps', type=int, default=60)
    parser.add_argument('--backup-dir', type=Path, default=Path(__file__).resolve().parent / 'build-2.31.2')
    parser.add_argument('--report', type=Path, default=None)
    args = parser.parse_args()

    sys.stdout.reconfigure(encoding='utf-8')
    drs = NvDrs()
    before = drs.read_app_state(args.app_name, args.profile_name)
    matched = (
        before['app_bound']
        and before['max_fps'] == args.max_fps
        and before['idle_fps'] is None
    )

    if args.command == 'status':
        out = {'matched': matched, 'expected': {'max_fps': args.max_fps, 'idle_fps': None}, 'state': before}
        print(json.dumps(out, indent=2))
        return 0 if matched else 2

    if args.command == 'ensure' and matched:
        return 0

    if args.command in ('apply', 'ensure'):
        backups = ensure_backups(args.backup_dir)
        drs.apply_caps(args.app_name, args.profile_name, args.max_fps)
        fresh = NvDrs()
        after = fresh.read_app_state(args.app_name, args.profile_name)
        if not (after['app_bound'] and after['max_fps'] == args.max_fps and after['idle_fps'] is None):
            raise RuntimeError(f'Read-back verification failed: {after}')
        payload = {
            'applied_at': datetime.now().astimezone().isoformat(timespec='seconds'),
            'app_name': args.app_name,
            'profile_name': args.profile_name,
            'setting_ids': {'max_fps': f'0x{SETTING_FRL_FPS:08X}', 'cleared_legacy': f'0x{SETTING_LEGACY_IDLE_FRL_FPS:08X}'},
            'before': before,
            'after': after,
            'backups': backups,
            'verified_in_fresh_session': True,
        }
        if args.report is not None:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(payload, indent=2), encoding='utf-8')
        print(json.dumps(payload, indent=2))
        return 0

    removed = drs.delete_user_profile(args.profile_name)
    fresh = NvDrs()
    after = fresh.read_app_state(args.app_name, args.profile_name)
    if after['app_bound']:
        raise RuntimeError(f'Profile rollback incomplete: {after}')
    payload = {'removed': removed, 'before': before, 'after': after}
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
