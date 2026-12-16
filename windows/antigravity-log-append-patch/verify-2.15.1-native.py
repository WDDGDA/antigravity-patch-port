"""Version-pinned, isolated native session check. Does not install or change config.

Reuses verify.py's session RPCs and existing 30s startup / 20s RPC / 120s
command / 5s cleanup boundaries, 32KiB pipe chunks and 64KiB diagnostic window.
Only run/rerun-pair/candidate-only can send a model task; each stops on failure.
The configured workspace, profile, ports and command are private to each case.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import ntsecuritycon
import psutil
import win32api
import win32con
import win32job
import win32process
import win32security

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / 'build-2.15.1-snapshot'
INSTALLED = Path(r'C:\Users\<USER>\AppData\Local\Programs\antigravity\resources\bin\language_server.exe')
TOKEN_FILE = Path(r'C:\Users\<USER>\.gemini\jetski-standalone-oauth-token')
IMAGES = (
    ('baseline', ROOT / 'build-new/language_server.candidate-fileauth.exe',
     '9c8e73528f107199a7c57e8f5c273e23f39732af97c838c4579adb91e3f9ac5a'),
    ('candidate', BUILD / 'language_server.candidate.exe',
     'b6fdaaca6737f51475d8de372a52e7cba60e89fef060295a7d8664f1e96ad385'),
)
IMAGE_SIZE = 163993088
STARTUP_SECONDS, RPC_SECONDS, TASK_SECONDS, CLEANUP_SECONDS = 30, 20, 120, 5
PIPE_BYTES, DIAGNOSTIC_BYTES, TASK_LOG_BYTES = 32768, 65536, 262144
MARKER = 'AG_NATIVE_LOG_CASE_1'
# Eight one-second events preserve the existing fixture's duration. An incomplete
# UTF-8 sequence tests replacement-vs-prefix handling if both snapshots are seen.
EVENTS = [f'{MARKER}-1\n'.encode(), f'{MARKER}-2\n'.encode(), b'\xe4',
          b'\xb8\xad\n', b'\x1b[0m', f'{MARKER}-6\n'.encode(),
          f'{MARKER}-7\n'.encode(), f'{MARKER}-END\n'.encode()]
EXPECTED = (f'{MARKER}-1\n{MARKER}-2\n\u4e2d\n'
            f'{MARKER}-6\n{MARKER}-7\n{MARKER}-END\n').encode()


def image_check(path, expected):
    if path.stat().st_size != IMAGE_SIZE:
        raise ValueError('unsupported image size')
    with path.open('rb') as stream:
        data = stream.read(IMAGE_SIZE + 1)
    if len(data) != IMAGE_SIZE or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('unsupported or changed image')


def private_directory(path):
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    finally:
        token.Close()
    acl = win32security.ACL()
    inherit = win32con.OBJECT_INHERIT_ACE | win32con.CONTAINER_INHERIT_ACE
    for principal in (sid, win32security.ConvertStringSidToSid('S-1-5-18')):
        acl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit,
                                 ntsecuritycon.FILE_ALL_ACCESS, principal)
    win32security.SetNamedSecurityInfo(str(path), win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, acl, None)


def isolated_environment(case):
    allowed = {'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATH', 'PATHEXT', 'PROGRAMFILES',
               'PROGRAMFILES(X86)', 'PROGRAMW6432', 'OS', 'PROCESSOR_ARCHITECTURE',
               'USERNAME', 'USERDOMAIN', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY',
               'NO_PROXY', 'SSL_CERT_FILE', 'SSL_CERT_DIR'}
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    for name, directory in {'HOME':'home', 'USERPROFILE':'home', 'APPDATA':'roaming',
                            'LOCALAPPDATA':'local', 'TEMP':'temp', 'TMP':'temp'}.items():
        target = case / directory
        target.mkdir(exist_ok=True)
        env[name] = str(target)
    env['PYTHONIOENCODING'] = 'utf-8'
    return env


def account_token():
    # Intended existing file-token route. Never print, copy to a fixture, or save
    # the credential. The native client may create its own private session state.
    size = TOKEN_FILE.stat().st_size
    with TOKEN_FILE.open('rb') as stream:
        data = stream.read(size + 1)
    if not data or len(data) != size:
        raise ValueError('token file changed or is empty')
    parsed = json.loads(data)
    if not isinstance(parsed, dict):
        raise ValueError('unsupported file-token format')
    value = parsed.get('token', parsed)
    access = value.get('access_token') if isinstance(value, dict) else None
    if not isinstance(access, str) or not access or any(c.isspace() for c in access):
        raise ValueError('file-token format has no usable access_token')
    return access


def existing_endpoints():
    # Capture command lines privately; emit no command line or authentication flag.
    script = ('$ErrorActionPreference="Stop"; Get-CimInstance Win32_Process '
              '-Filter "ProcessId=7300" | Select-Object ExecutablePath,CommandLine '
              '| ConvertTo-Json -Compress')
    raw = subprocess.run(['pwsh.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                         check=True, capture_output=True, encoding='utf-8').stdout
    process = json.loads(raw)
    if os.path.normcase(process.get('ExecutablePath', '')) != os.path.normcase(str(INSTALLED)):
        raise ValueError('observed live process identity changed; rebind before testing')
    argc = ctypes.c_int()
    parse = ctypes.windll.shell32.CommandLineToArgvW
    parse.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_int)]
    parse.restype = ctypes.POINTER(ctypes.c_wchar_p)
    pointer = parse(process['CommandLine'], ctypes.byref(argc))
    if not pointer:
        raise ctypes.WinError()
    try:
        args = [pointer[i] for i in range(argc.value)]
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.cast(pointer, ctypes.c_void_p))
    endpoints = {}
    for name in ('api_server_url', 'cloud_code_endpoint'):
        prefix = '--' + name
        hits = [arg[len(prefix)+1:] for arg in args if arg.startswith(prefix + '=')]
        if not hits and prefix in args:
            hits = [args[args.index(prefix) + 1]]
        if len(hits) != 1:
            raise ValueError('live HTTPS endpoint not uniquely identified')
        url = urllib.parse.urlsplit(hits[0])
        if url.scheme != 'https' or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError('live endpoint is not a plain authenticated HTTPS service URL')
        endpoints[name] = hits[0]
    return endpoints


class OwnedProcess:
    """Native Windows ownership: assign suspended child before it can spawn tools."""
    def __init__(self, args, workspace, env):
        self.job = win32job.CreateJobObject(None, 'PiAntigravityNative-'+uuid.uuid4().hex)
        self.proc = None
        self.capture = bytearray()
        self.output_event = threading.Event()
        self.reader_error = None
        info = win32job.QueryInformationJobObject(self.job, win32job.JobObjectExtendedLimitInformation)
        info['BasicLimitInformation']['LimitFlags'] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(self.job, win32job.JobObjectExtendedLimitInformation, info)
        try:
            self.proc = subprocess.Popen(args, cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0,
                creationflags=win32con.CREATE_SUSPENDED | subprocess.CREATE_NO_WINDOW)
            win32job.AssignProcessToJobObject(self.job, int(self.proc._handle))
            threads = psutil.Process(self.proc.pid).threads()
            if len(threads) != 1:
                raise RuntimeError('suspended child has an unexpected initial thread set')
            self.reader = threading.Thread(target=self._drain, daemon=True)
            self.reader.start()
            handle = win32api.OpenThread(win32con.THREAD_SUSPEND_RESUME, False, threads[0].id)
            try:
                win32process.ResumeThread(handle)
            finally:
                handle.Close()
        except BaseException:
            if self.proc is not None:
                self.proc.kill()
                self.proc.wait(timeout=CLEANUP_SECONDS)
            self.job.Close()
            raise

    def _drain(self):
        try:
            with self.proc.stdout:
                while chunk := self.proc.stdout.read(PIPE_BYTES):
                    self.capture.extend(chunk)
                    del self.capture[:-DIAGNOSTIC_BYTES]
                    self.output_event.set()
        except Exception as error:
            self.reader_error = type(error).__name__
        finally:
            self.output_event.set()

    def wait_ready(self, port):
        deadline = time.monotonic() + STARTUP_SECONDS
        while True:
            text = bytes(self.capture).decode('utf-8', 'replace').lower()
            if any(str(port) in line and ('listen' in line or 'serv' in line) for line in text.splitlines()):
                return
            if self.reader_error or self.proc.poll() is not None:
                raise RuntimeError('isolated server exited before readiness; raw output withheld')
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('existing startup deadline reached')
            self.output_event.wait(remaining)
            self.output_event.clear()

    def close(self):
        deadline = time.monotonic() + CLEANUP_SECONDS
        try:
            members = []
            for pid in win32job.QueryInformationJobObject(self.job, win32job.JobObjectBasicProcessIdList):
                try:
                    members.append(psutil.Process(pid))
                except psutil.NoSuchProcess:
                    pass
            win32job.TerminateJobObject(self.job, 1)
            _, alive = psutil.wait_procs(members, timeout=max(0, deadline-time.monotonic()))
            self.proc.wait(timeout=max(0, deadline-time.monotonic()))
            self.reader.join(timeout=max(0, deadline-time.monotonic()))
            accounting = win32job.QueryInformationJobObject(self.job, win32job.JobObjectBasicAccountingInformation)
            if alive or accounting['ActiveProcesses'] or self.reader.is_alive():
                raise RuntimeError('owned process cleanup did not settle')
            return self.proc.returncode
        finally:
            self.job.Close()


def command_step(step):
    legacy = step.get('runCommand')
    generic = step.get('generic')
    tool = ((step.get('metadata') or {}).get('toolCall') or {}).get('name')
    if legacy is not None and generic is not None:
        raise ValueError('conflicting command representations')
    if legacy is not None:
        if tool not in (None, 'run_command') or step.get('type') not in (None, 'CORTEX_STEP_TYPE_RUN_COMMAND'):
            raise ValueError('conflicting legacy command identity')
        if not isinstance(legacy, dict):
            raise ValueError('malformed legacy command')
        return legacy
    if generic is None or tool != 'run_command':
        return None
    if step.get('type') != 'CORTEX_STEP_TYPE_GENERIC' or not isinstance(generic, dict):
        raise ValueError('malformed generic command identity')
    args = generic.get('args')
    if not isinstance(args, dict) or any(not isinstance(args.get(key), str) or not args[key] for key in ('CommandLine', 'Cwd')):
        raise ValueError('malformed generic command arguments')
    return {'commandLine': args['CommandLine'], 'cwd': args['Cwd']}


def command_binding(step, position, cascade, trajectory_id):
    source = (step.get('metadata') or {}).get('sourceTrajectoryStepInfo') or {}
    if not all(isinstance(value, str) and value for value in (cascade, trajectory_id)) or type(source.get('stepIndex')) is not int or source['stepIndex'] != position or source.get('trajectoryId') != trajectory_id or source.get('cascadeId') != cascade:
        raise ValueError('command target identity missing or mismatched')
    return trajectory_id, position


def approved_interaction(step, command, workspace):
    run = command_step(step) or {}
    interaction = step.get('requestedInteraction')
    if not isinstance(interaction, dict) or len(interaction) != 1 or not all(isinstance(value, dict) for value in interaction.values()):
        raise ValueError('malformed command interaction')
    proposed = (interaction.get('runCommand') or {}).get('proposedCommandLine')
    actual = run.get('commandLine') or run.get('proposedCommandLine') or proposed
    cwd = run.get('cwd')
    if actual != command or not isinstance(cwd, str) or Path(cwd).resolve() != workspace.resolve():
        raise ValueError('refusing an unrecognized command or workspace permission')
    if set(interaction) == {'runCommand'}:
        return {'runCommand': {'confirm': True, 'submittedCommandLine': command}}
    if set(interaction) == {'permission'}:
        permission = interaction['permission']
        resource = permission.get('resource') if isinstance(permission, dict) else None
        if not isinstance(resource, dict) or resource != {'action': 'command', 'target': command}:
            raise ValueError('refusing an unknown or broader permission resource')
        if permission.get('persistGrants'):
            raise ValueError('refusing persistent permission grants')
        return {'permission': {'allow': True}}
    raise ValueError('refusing an unrelated interaction')


def rpc(port, csrf, method, payload):
    request = urllib.request.Request(
        f'http://127.0.0.1:{port}/exa.language_server_pb.LanguageServerService/{method}',
        json.dumps(payload).encode(), headers={'Content-Type':'application/json',
        'Connect-Protocol-Version':'1', 'x-codeium-csrf-token':csrf})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                request, timeout=RPC_SECONDS) as response:
            declared_length = response.headers.get('Content-Length', 'unknown')
            bound = TASK_LOG_BYTES if method == 'GetCascadeTrajectory' else DIAGNOSTIC_BYTES
            body = response.read(bound + 1)
    except urllib.error.HTTPError as error:
        error.close()
        raise RuntimeError(f'{method}: HTTP {error.code}; response withheld') from None
    if len(body) > bound:
        raise ValueError(f'{method}: response exceeds existing diagnostic bound; Content-Length={declared_length}')
    return json.loads(body)


def bound_task_output(case, details):
    if not isinstance(details, dict) or not isinstance(details.get('logUri'), str):
        raise ValueError('completed command supplied no bound task log URI')
    identifier = details.get('id')
    if not isinstance(identifier, str) or not identifier:
        raise ValueError('completed command supplied no task identity')
    parsed = urllib.parse.urlsplit(details['logUri'])
    if parsed.scheme != 'file' or parsed.netloc or parsed.query or parsed.fragment:
        raise ValueError('bound task log URI is not a plain local file')
    path = Path(urllib.request.url2pathname(parsed.path)).resolve()
    if not path.is_relative_to(case.resolve()):
        raise ValueError('bound task log escaped the private case')
    with path.open('rb') as stream:
        content = stream.read(TASK_LOG_BYTES + 1)
    if len(content) > TASK_LOG_BYTES:
        raise ValueError('bound task log exceeds existing fixture bound')
    return content, {'id':identifier, 'path':str(path.relative_to(case)), 'bytes':len(content),
                     'sha256':hashlib.sha256(content).hexdigest(), 'content_hex':content.hex()}


def task_output_complete(content):
    normalized = re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]', b'', content).replace(b'\r\n', b'\n')
    if not EXPECTED.startswith(normalized):
        raise ValueError('fixed output is duplicated, reordered, corrupted or unexpected')
    return normalized == EXPECTED


def validate_task_output(content, reference):
    if content != reference:
        raise ValueError('native task log differs from the complete command snapshot')
    if not task_output_complete(content):
        raise ValueError('fixed output is incomplete')


def native_case(label, image, expected_hash, endpoints, help_only=False, version='2.15.1',
                file_token=False, plan_model='MODEL_GOOGLE_GEMINI_2_5_FLASH_LITE'):
    image_check(image, expected_hash)
    result = {'case':label, 'image_sha256':expected_hash, 'accepted':False,
              'model_task_sent':False, 'installed':False, 'native_go':'unverified',
              'writer_ownership':'unverified', 'file_write_reduction':'unverified'}
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='native-case-', dir=BUILD) as temporary:
        case = Path(temporary)
        private_directory(case)
        workspace = case / 'workspace'
        workspace.mkdir()
        gemini = case / 'gemini'
        gemini.mkdir()
        env = isolated_environment(case)
        result['stage'] = 'startup'
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        csrf = uuid.uuid4().hex
        args = [str(image), '--standalone=true', '--headless=true',
                '--override_ide_name=antigravity', '--override_ide_version=' + version,
                '--override_user_agent_name=antigravity', '--gemini_dir='+str(gemini),
                '--config_dir=config', '--app_data_dir=antigravity',
                '--http_server_port='+str(port), '--csrf_token='+csrf,
                '--disable_telemetry=true', '--use_ls_chrome_devtools_mcp=false',
                '--enable_sidecars=false', '--host_bridge_url=', '--host_bridge_token=']
        args += ['--'+name+'='+value for name,value in endpoints.items()]
        if version == '2.19.1':
            args.append('--subclient_type=hub')
        if help_only:
            args.append('--help')  # parse the exact launch flags before printing help
        owner = None
        try:
            if not help_only:
                result['stage'] = 'file-token'
                if file_token:
                    temporary_token = case / 'home/.gemini/jetski-standalone-oauth-token'
                    temporary_token.parent.mkdir()
                    size = TOKEN_FILE.stat().st_size
                    with TOKEN_FILE.open('rb') as stream:
                        token_data = stream.read(size + 1)
                    if not token_data or len(token_data) != size:
                        raise ValueError('credential source changed during bounded read')
                    temporary_token.write_bytes(token_data)
                    del token_data
                else:
                    env['JETSKI_OAUTH_TOKEN'] = account_token()
            result['stage'] = 'startup'
            owner = OwnedProcess(args, workspace, env)
            result['pid'] = owner.proc.pid
            if help_only:
                owner.proc.wait(timeout=STARTUP_SECONDS)
                owner.reader.join(timeout=CLEANUP_SECONDS)
                text = bytes(owner.capture).decode('utf-8', 'replace')
                required = ('gemini_dir','config_dir','headless','http_server_port',
                            'enable_sidecars','host_bridge_url','host_bridge_token')
                result['help_flags_present'] = {name: bool(re.search(r'-'+name+r'\b',text)) for name in required}
                result['help_exit_code'] = owner.proc.returncode
                result['help_error'] = [line.strip()[:200] for line in text.splitlines()
                                        if re.search(r'unknown flag|flag provided but not defined|invalid argument',line,re.I)][:2]
                result['help_has_usage'] = 'usage' in text.lower()
                result['accepted'] = (owner.proc.returncode in (0,2) and
                    result['help_has_usage'] and not result['help_error'] and all(
                    result['help_flags_present'][name] for name in
                    ('gemini_dir','config_dir','headless','http_server_port')))
                result['stage'] = 'help-inspection-only'
                return result
            owner.wait_ready(port)
            result['startup_seconds'] = round(time.monotonic()-started,3)
            if file_token:
                result['stage'] = 'authenticated-model-preflight'
                deadline = started + STARTUP_SECONDS
                status = rpc(port, csrf, 'GetUserStatus', {}).get('userStatus') or {}
                while not status.get('email'):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or owner.proc.poll() is not None or owner.reader_error:
                        raise RuntimeError('native file-token authentication did not complete')
                    owner.output_event.wait(remaining)
                    owner.output_event.clear()
                    status = rpc(port, csrf, 'GetUserStatus', {}).get('userStatus') or {}
                configs = (status.get('cascadeModelConfigData') or {}).get('clientModelConfigs') or []
                matching = [config for config in configs if (config.get('modelOrAlias') or {}).get('model') == plan_model]
                if len(matching) != 1 or (matching[0].get('quotaInfo') or {}).get('remainingFraction', 0) <= 0:
                    raise ValueError('selected model has no verified remaining baseline quota')
                result['authenticated_account'] = True
                result['model_baseline_remaining_fraction'] = matching[0]['quotaInfo']['remainingFraction']
            result['stage'] = 'StartCascade'
            created = rpc(port, csrf, 'StartCascade', {
                'source':'CORTEX_TRAJECTORY_SOURCE_INTERACTIVE_CASCADE',
                'workspaceUris':[workspace.as_uri()]})
            cascade = created.get('cascadeId')
            if not isinstance(cascade,str) or not cascade:
                raise RuntimeError('StartCascade returned no cascadeId')
            known_model = plan_model
            result['chosen_model'] = known_model
            fixture = workspace / 'emit.py'
            fixture.write_text('import sys,time\nfor index,data in enumerate('+repr(EVENTS)+'):\n'
                               ' if index: time.sleep(1)\n'
                               ' sys.stdout.buffer.write(data); sys.stdout.buffer.flush()\n',
                               encoding='ascii')
            fixture_bytes = fixture.read_bytes()
            fixture_hash = hashlib.sha256(fixture_bytes).hexdigest()
            command = 'py -3.11 -I -B -u emit.py'
            arguments = {'CommandLine':command,'Cwd':str(workspace),'IsDaemon':False,
                         'WaitMsBeforeAsync':500,'explanation':'Run the fixed isolated verification command.'}
            prompt = ('Call run_command exactly once with these arguments: '+json.dumps(arguments)+
                      '. Use the tool directly. Do not invoke subagents, agy.exe, other commands, '
                      'or file-editing tools. Do not change files or settings. After run_command returns, '
                      'use only manage_task with Action=status and the returned TaskId to check that same task. '
                      'Do not execute run_command again. Do not call other tools.')
            result['stage'] = 'SendUserCascadeMessage'
            result['model_task_sent'] = True
            rpc(port, csrf, 'SendUserCascadeMessage', {'cascadeId':cascade,'blocking':False,
                'propagateError':True,
                'cascadeConfig':{'plannerConfig':{'planModel':known_model}},
                'items':[{'text':prompt}]})
            result['stage'] = 'fixed-command'
            deadline = time.monotonic() + TASK_SECONDS
            backgrounded = False
            done = False
            task_details = None
            answered_bindings = set()
            command_bindings = set()
            while time.monotonic() < deadline:
                time.sleep(0.3)  # existing verifier's status interval
                response = rpc(port, csrf, 'GetCascadeTrajectory', {'cascadeId':cascade})
                trajectory = response.get('trajectory') or {}
                trajectory_id = trajectory.get('trajectoryId')
                steps = trajectory.get('steps') or []
                result['observed_steps'] = len(steps)
                decoded = [command_step(step) for step in steps]
                result['observed_run_commands'] = sum(run is not None for run in decoded)
                for position, (step, run) in enumerate(zip(steps, decoded)):
                    if run is not None:
                        command_bindings.add(command_binding(step, position, cascade, trajectory_id))
                if len(command_bindings) > 1:
                    raise ValueError('refusing more than one command invocation')
                result['observed_statuses'] = sorted({str(s.get('status')) for s in steps})
                result['observed_step_schemas'] = []
                for position, (step, run) in enumerate(zip(steps, decoded)):
                    generic_schema = step.get('generic')
                    generic_value = generic_schema.get('result') if isinstance(generic_schema, dict) else None
                    result['observed_step_schemas'].append({'type':step.get('type'), 'status':step.get('status'),
                        'tool_name':((step.get('metadata') or {}).get('toolCall') or {}).get('name'), 'fields':sorted(step),
                        'generic_result_type':type(generic_value).__name__,
                        'generic_result_fields':sorted(generic_value) if isinstance(generic_value, dict) else []})
                    status = step.get('status')
                    if step.get('error') or status in ('CORTEX_STEP_STATUS_ERROR', 'CORTEX_STEP_STATUS_FAILED', 'CORTEX_STEP_STATUS_CANCELED', 'CORTEX_STEP_STATUS_INTERRUPTED'):
                        raise RuntimeError('native model/tool trajectory reported a failed step')
                    requested = step.get('requestedInteraction')
                    index = ((step.get('metadata') or {}).get('sourceTrajectoryStepInfo') or {}).get('stepIndex')
                    if requested and status in ('CORTEX_STEP_STATUS_WAITING','CORTEX_STEP_STATUS_PENDING'):
                        def field_paths(value, prefix=''):
                            paths = []
                            if isinstance(value, dict):
                                for key, item in value.items():
                                    path = prefix + '.' + key if prefix else key
                                    paths.append(path)
                                    if isinstance(item, (dict, list)):
                                        paths.extend(field_paths(item, path))
                            elif isinstance(value, list):
                                for item in value:
                                    paths.extend(field_paths(item, prefix + '[]'))
                            return paths
                        actual = (run or {}).get('commandLine') or (run or {}).get('proposedCommandLine') or (requested.get('runCommand') or {}).get('proposedCommandLine')
                        cwd = (run or {}).get('cwd')
                        result['pending_interaction_schema'] = {
                            'step_type': step.get('type'), 'step_fields': sorted(step),
                            'field_paths': field_paths(step), 'actual_command_present': bool(actual),
                            'actual_command_matches': actual == command,
                            'cwd_present': isinstance(cwd, str),
                            'cwd_matches': isinstance(cwd, str) and Path(cwd).resolve() == workspace.resolve(),
                            'interaction_types': sorted(requested)}
                        generic_args = (step.get('generic') or {}).get('args') or {}
                        resource = (requested.get('permission') or {}).get('resource') or {}
                        action = resource.get('action')
                        if action is not None and not (isinstance(action, int) or isinstance(action, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', action)):
                            raise ValueError('permission resource action is not a safe protocol identifier')
                        generic_cwd = generic_args.get('Cwd')
                        result['permission_scope_probe'] = {
                            'generic_tool_matches': ((step.get('metadata') or {}).get('toolCall') or {}).get('name') == 'run_command',
                            'generic_command_matches': generic_args.get('CommandLine') == command,
                            'generic_cwd_matches': isinstance(generic_cwd, str) and Path(generic_cwd).resolve() == workspace.resolve(),
                            'resource_fields': sorted(resource), 'resource_action': action,
                            'resource_target_matches_command': resource.get('target') == command,
                            'resource_target_matches_workspace': resource.get('target') == str(workspace),
                            'resource_target_type': type(resource.get('target')).__name__}
                        approved = approved_interaction(step, command, workspace)
                        binding = command_binding(step, position, cascade, trajectory_id)
                        if binding not in answered_bindings:
                            rpc(port,csrf,'HandleCascadeUserInteraction',{'cascadeId':cascade,
                                'interaction':{'trajectoryId':trajectory_id,'stepIndex':index,**approved}})
                            answered_bindings.add(binding)
                    if ((step.get('metadata') or {}).get('toolCall') or {}).get('name') == 'manage_task':
                        task_args = (step.get('generic') or {}).get('args') or {}
                        if not task_details or task_args.get('Action') != 'status' or task_args.get('TaskId') != task_details['id']:
                            raise ValueError('manage_task is not a read-only query of the bound task')
                    if not run:
                        continue
                    if run.get('commandLine') != command or Path(run.get('cwd','')).resolve() != workspace.resolve():
                        raise ValueError('observed an unexpected command; stopping private instance')
                    if run.get('userRejected') or run.get('timedOut') or run.get('sandboxErrors') or ('exitCode' in run and (type(run['exitCode']) is not int or run['exitCode'] != 0)):
                        raise ValueError('fixed command reports rejection or failure')
                    details = step.get('taskDetails')
                    if details is not None:
                        if not isinstance(details, dict):
                            raise ValueError('malformed bound task details')
                        binding_details = {key: details.get(key) for key in ('id', 'logUri')}
                        if task_details is not None and binding_details != task_details:
                            raise ValueError('bound task identity changed during command execution')
                        task_details = binding_details
                        result['bound_task_seen'] = True
                    if status == 'CORTEX_STEP_STATUS_RUNNING' and not backgrounded and step.get('generic') is None:
                        if index is None:
                            raise ValueError('background target identity missing')
                        rpc(port,csrf,'SendStepsToBackground',{'conversationId':cascade,'stepIndices':[index]})
                        backgrounded = True
                    if status == 'CORTEX_STEP_STATUS_DONE':
                        if type(run.get('exitCode')) is not int or run['exitCode'] != 0:
                            raise ValueError('owning command has no explicit successful exit code')
                        content, authoritative = bound_task_output(case, task_details)
                        if not task_output_complete(content):
                            result['task_output_pending'] = True
                            continue
                        result['terminal_command'] = {'status':status, 'exitCode':run['exitCode']}
                        result['command_completed'] = True
                        result['task_output_pending'] = False
                        result['background_request_sent'] = backgrounded
                        done = True
                if done:
                    break
            if not done:
                raise RuntimeError('fixed command supplied no bound successful terminal status')
            with fixture.open('rb') as stream:
                if hashlib.sha256(stream.read(len(fixture_bytes) + 1)).hexdigest() != fixture_hash:
                    raise RuntimeError('test fixture was modified')
            result['fixture_unchanged'] = True
            result['authoritative_task_log'] = authoritative
            result['bound_task_details'] = {'id':authoritative['id'], 'path':authoritative['path']}
            result['background_task_activated'] = True
            result.update(stage='fixed-command-complete',accepted=True,
                          native_go='producer-checked (bound native task output)',task_logs=[authoritative],
                          permissions='unverified',gc_stress='unverified',replacement_branches='unverified')
        except Exception as error:
            if 'fixture_bytes' in locals():
                try:
                    with fixture.open('rb') as stream:
                        result['fixture_unchanged'] = hashlib.sha256(stream.read(len(fixture_bytes) + 1)).hexdigest() == fixture_hash
                except Exception as fixture_error:
                    result['fixture_unchanged'] = False
                    result['fixture_observation_error_type'] = type(fixture_error).__name__
            if 'task_details' in locals() and task_details and result.get('fixture_unchanged'):
                try:
                    content, observation = bound_task_output(case, task_details)
                    result['failure_task_log_observation'] = observation
                except Exception as observation_error:
                    result['failure_task_log_observation_error_type'] = type(observation_error).__name__
            result['error_type'] = type(error).__name__
            if isinstance(error,(ValueError,RuntimeError,TimeoutError)):
                result['error'] = str(error).replace(csrf,'<redacted>')
        finally:
            env.pop('JETSKI_OAUTH_TOKEN',None)
            if owner is not None:
                try:
                    result['cleanup_exit_code'] = owner.close()
                    result['owned_processes_released'] = True
                except Exception as error:
                    result['accepted'] = False
                    result['owned_processes_released'] = False
                    result['cleanup_error_type'] = type(error).__name__
            result['elapsed_seconds'] = round(time.monotonic()-started,3)
    return result


def self_check():
    with tempfile.TemporaryDirectory(prefix='native-selfcheck-',dir=BUILD) as directory:
        case = Path(directory)
        private_directory(case)
        env = isolated_environment(case)
        child = 'import threading; threading.Event().wait()'
        parent = ('import subprocess,sys; subprocess.Popen([sys.executable,"-I","-B","-c",'+repr(child)+'], '
                  'stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); '
                  'print("OWNED_CHILD_OK")')
        owner = OwnedProcess([sys.executable,'-I','-B','-c',parent],case,env)
        try:
            owner.proc.wait(timeout=STARTUP_SECONDS)
            owner.reader.join(timeout=CLEANUP_SECONDS)
            assert owner.proc.returncode == 0 and b'OWNED_CHILD_OK' in owner.capture
            assert win32job.QueryInformationJobObject(owner.job,win32job.JobObjectBasicProcessIdList)
        finally:
            assert owner.close() == 0
        step = {'runCommand':{'commandLine':'fixed','cwd':str(case)},'requestedInteraction':{'permission':{'resource':{'action':'command','target':'fixed'}}}}
        assert approved_interaction(step,'fixed',case) == {'permission':{'allow':True}}
        step['runCommand']['commandLine'] = 'unexpected'
        try:
            approved_interaction(step,'fixed',case)
        except ValueError:
            pass
        else:
            raise AssertionError('unrelated command approval was accepted')
    print(json.dumps({'self_check':'passed','model_tasks_sent':0,'owned_processes_released':True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=('self-check','help-check','preflight','run','rerun-pair','candidate-only'))
    mode = parser.parse_args().mode
    if mode == 'self-check':
        self_check()
        return
    image_check(INSTALLED, IMAGES[0][2])
    if mode == 'help-check':
        result = native_case(*IMAGES[0],{},help_only=True)
        print(json.dumps(result))
        if not result['accepted']:
            raise SystemExit(1)
        return
    endpoints = existing_endpoints()
    for label,image,sha in IMAGES:
        image_check(image,sha)
    if mode == 'preflight':
        account_token()  # fail closed on unsupported source, never report the value
        print(json.dumps({'preflight':'passed','images_verified':True,
                          'credential_available':True,'model_tasks_sent':0,
                          'endpoint_hosts':{name:urllib.parse.urlsplit(url).hostname
                                            for name,url in endpoints.items()}}))
        return
    previous = list(BUILD.glob('native-baseline-*.json'))
    if mode == 'run' and previous:
        raise ValueError('baseline was already attempted; explicit rerun-pair authorization required')
    if mode in ('rerun-pair','candidate-only'):
        if len(previous) != 1:
            raise ValueError('exactly one recorded baseline attempt is required')
        baseline = json.loads(previous[0].read_text(encoding='utf-8'))
        if (baseline.get('image_sha256') != IMAGES[0][2] or
            baseline.get('accepted') is not False or
            baseline.get('model_task_sent') is not True or
            baseline.get('owned_processes_released') is not True):
            raise ValueError('recorded baseline does not match the prior attempt')
        if mode == 'rerun-pair' and any(json.loads(path.read_text(encoding='utf-8')).get('model_task_sent')
                for path in BUILD.glob('native-candidate-*.json')):
            raise ValueError('candidate model task was already sent; no duplicate pair')
    for label,image,sha in (IMAGES[1:] if mode == 'candidate-only' else IMAGES):
        result = native_case(label,image,sha,endpoints)
        report = BUILD / ('native-'+label+'-'+uuid.uuid4().hex+'.json')
        report.write_text(json.dumps(result,ensure_ascii=True,indent=2),encoding='utf-8')
        print(json.dumps(result),flush=True)
        if not result['accepted']:
            raise SystemExit(1)  # do not spend the second task on a broken route


if __name__ == '__main__':
    main()
