import argparse
import ctypes
from ctypes import wintypes
import importlib.util
import json
from pathlib import Path
import struct

import psutil

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / 'build-2.41.1'
CANDIDATE = BUILD / 'language_server.candidate-l15.exe'
CANDIDATE_SHA = '8867ed9b422e971823c68266b33b11e2783d9f5cdb5ac6f20e2715c38ff48f12'
CANDIDATE_SIZE = 239346328
GOMEMLIMIT_VALUE = '1536MiB'

spec = importlib.util.spec_from_file_location('verify_l14_native_base', ROOT / 'verify-2.39.0-l14-native.py')
l14 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(l14)

l14.m.IMAGE = CANDIDATE
l14.m.SHA = CANDIDATE_SHA
l14.m.SIZE = CANDIDATE_SIZE
l14.m.VERSION = '2.41.1'

STEP_TTL_VA = 0x142A40A80
GEN_TTL_VA = 0x142A40AA0
EXPECTED_STEP_BYTES = bytes.fromhex('488b4a08488b49284885c948b8') + struct.pack('<Q', 1_800_000_000_000) + bytes.fromhex('480f4fc1c3')
EXPECTED_GEN_BYTES = bytes.fromhex('488b4a08488b49304885c948b8') + struct.pack('<Q', 600_000_000_000) + bytes.fromhex('480f4fc1c3')


def _read_process_l15_bytes(pid):
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    psapi = ctypes.WinDLL('psapi', use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    psapi.EnumProcessModulesEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
    psapi.EnumProcessModulesEx.restype = wintypes.BOOL
    h = kernel32.OpenProcess(0x0410, False, pid)
    if not h:
        raise OSError(f'OpenProcess({pid}) failed: {ctypes.get_last_error()}')
    try:
        mods = (wintypes.HMODULE * 256)()
        needed = wintypes.DWORD(0)
        if not psapi.EnumProcessModulesEx(h, mods, ctypes.sizeof(mods), ctypes.byref(needed), 0x03):
            raise OSError(f'EnumProcessModulesEx failed: {ctypes.get_last_error()}')
        base = int(mods[0])
        out = {}
        for key, va, exp in [('step_cache_ttl_fm', STEP_TTL_VA, EXPECTED_STEP_BYTES), ('gen_metadata_cache_ttl_fm', GEN_TTL_VA, EXPECTED_GEN_BYTES)]:
            buf = ctypes.create_string_buffer(len(exp))
            nread = ctypes.c_size_t(0)
            addr = base + (va - 0x140000000)
            if not kernel32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, len(exp), ctypes.byref(nread)) or nread.value != len(exp):
                raise OSError(f'ReadProcessMemory({key}) failed')
            assert buf.raw == exp, f'{key} loaded bytes mismatch'
            out[key] = True
        return out
    finally:
        kernel32.CloseHandle(h)


_orig_isolated_env = l14.m.native.isolated_environment
_orig_launch_with_opts = l14.launch_with_opts
_l15_probe_state = {'gomemlimit_injected': False, 'loaded_ttl_bytes_verified': None}


def _env_with_gomemlimit(case):
    env = _orig_isolated_env(case)
    env['GOMEMLIMIT'] = GOMEMLIMIT_VALUE
    _l15_probe_state['gomemlimit_injected'] = True
    return env


def _launch_and_check(case, gc_stress, enable_sidecars=False):
    owner, port, csrf = _orig_launch_with_opts(case, gc_stress, enable_sidecars=enable_sidecars)
    proc_env = psutil.Process(owner.proc.pid).environ()
    assert proc_env.get('GOMEMLIMIT') == GOMEMLIMIT_VALUE, proc_env.get('GOMEMLIMIT')
    if _l15_probe_state['loaded_ttl_bytes_verified'] is None:
        _l15_probe_state['loaded_ttl_bytes_verified'] = _read_process_l15_bytes(owner.proc.pid)
    return owner, port, csrf


l14.m.native.isolated_environment = _env_with_gomemlimit
l14.launch_with_opts = _launch_and_check


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--gc-stress', action='store_true')
    gc_stress = parser.parse_args().gc_stress
    result = l14.run(gc_stress, out_suffix='')
    assert _l15_probe_state['gomemlimit_injected'] is True
    assert _l15_probe_state['loaded_ttl_bytes_verified'] == {
        'step_cache_ttl_fm': True,
        'gen_metadata_cache_ttl_fm': True,
    }
    result['version'] = '2.41.1'
    result['layer_count'] = 15
    result['gomemlimit_env'] = GOMEMLIMIT_VALUE
    result['checks']['l15_loaded_ttl_bytes_and_gomemlimit_runtime'] = {
        'status': 'producer-checked',
        'gomemlimit_env': GOMEMLIMIT_VALUE,
        'loaded_bytes_verified': _l15_probe_state['loaded_ttl_bytes_verified'],
        'default_gen_metadata_ttl_seconds': 600,
        'default_step_cache_ttl_seconds': 1800,
    }
    result['checks']['l2_native_2411_note'] = 'retired natively in 2.40.1/2.41.1 via task.(*taskImpl).LogProgress Stat+AppendFile, tools.(*taskLogWriter).flush, and fs.(*BattleModeFS).AppendFile'
    result['checks']['l13a_2411_scheme_a_note'] = 'current-turn disk write pruned immediately via 2-arg PruneGeneratorMetadata(meta, t.preserveCustomModelIdentity) while preserving 2.41.1 native previous-turn RAM prune and tail-row heal'
    result['checks']['l14c_native_240_note'] = 'verified natively via 2.40.0+ utils.hasValidAgentAPIShim across all 7 scenarios'
    result['checks']['l4b_native_240_note'] = 'verified natively via 2.40.0+ synchronous UpsertBatch/Delete + flushBatchWithFinal.func2 retry/backoff'
    result['checks']['l15_live_600s_1800s_idle_eviction_note'] = (
        'unverified offline (requires >600s/1800s live idle window post-swap; '
        'static disassembly + truth-table + loaded memory bytes + GOMEMLIMIT=1536MiB runtime verified)'
    )
    out_path = BUILD / ('full-native-gc.json' if gc_stress else 'full-native-regular.json')
    out_path.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps({'l15_native_final': 'ok', 'gc_stress': gc_stress, 'out': str(out_path)}, ensure_ascii=True))


if __name__ == '__main__':
    main()
