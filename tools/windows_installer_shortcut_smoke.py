"""HELD genuine shipped installer -> actual Desktop link -> installed app check.

Never runs at import. No installer/core/browser substitution, policy override,
profile seed, link creation in this helper, uninstall, or unrelated cleanup.
Only a separately reviewed fresh managed Windows scope may admit main().
"""
import ctypes
from ctypes import wintypes
import hashlib
import html
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import socket
import stat
import subprocess
import sys
import time
import zipfile

from tools import windows_cold_restart_smoke as cold
from tools import windows_frozen_cli_smoke as provision

FORMAT = 'stock-and-sleeve:genuine-installed-desktop-shortcut:v1'
VERSION = '2.6.0'
CMD_BYTES = (b'@echo off\r\ncd /d "%~dp0"\r\npowershell.exe -NoProfile -File '
    b'"Install Shared Pilot.ps1"\r\nset "pilot_exit=%errorlevel%"\r\npause\r\n'
    b'exit /b %pilot_exit%\r\n')
INSTALLER_SHA256 = '82f7db85ef7fc57271ff94b9fde5a8c7c5a7b3082d15f7d7f1aace9257c82679'
REUSE_PINS = {'tools/windows_frozen_cli_smoke.py':
    'e00aff4d84bf65fae06bb178f706c44a59fc8bfc4a11b6da0cee78414fa9e6e8',
    'tools/windows_cold_restart_smoke.py':
    '2577396e450f392c50b9140e59a40023af41ce65ca319a0b35997d5aca08e178'}
SLOT_NAMES = ('Stock & Sleeve Pilot.lnk', 'Stop Stock & Sleeve Pilot.lnk')
EXTRA_FILES = frozenset(('ProgramSHA256.json', 'EvidenceSHA256.json', 'package.json',
    'Install Shared Pilot.ps1', 'Install Shared Pilot.cmd', 'READ ME FIRST.txt'))
STAGES = frozenset(('ENTRY', 'INPUT', 'SOURCE', 'PACKAGE', 'STOCK_OS', 'KNOWN_FOLDERS',
    'PREINSTALL', 'INSTALLER', 'INSTALL_RECORD', 'PROGRAM', 'PROFILE', 'LINKS',
    'CHROME_DISCOVERY', 'CHROME_PROVIDER', 'SHELL_OPEN', 'RUNTIME', 'HTTP', 'BROWSER',
    'SHUTDOWN', 'BROWSER_CLOSE', 'BOOKENDS', 'FINAL_RECEIPT', 'RESTORE_CONTEXT'))
ERROR_TYPES = {Installer: Installer.__name__ for Installer in (
    OSError, FileNotFoundError, FileExistsError, ValueError, KeyError, TypeError,
    TimeoutError, subprocess.TimeoutExpired, json.JSONDecodeError)}


class InstallerShortcutError(RuntimeError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def require(value, code):
    if not value:
        raise InstallerShortcutError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def diagnostic(stage, error=None):
    # Never stringify error/args/paths/URL/token, including unknown SDK errors.
    require(stage in STAGES, 'STAGE_REQUIRED')
    kind = ('InstallerShortcutError' if type(error) is InstallerShortcutError else
        'ColdRestartSmokeError' if type(error) is cold.ColdRestartSmokeError else
        'FrozenCLISmokeError' if type(error) is provision.FrozenCLISmokeError else
        ERROR_TYPES.get(type(error), 'OtherException') if error is not None else None)
    return {'last_entered_stage': stage, 'exception_class': kind,
            'raw_exception_or_private_value_exported': False}


def validate_member_names(names):
    require(type(names) is list and 7 <= len(names) <= 2054
        and len({n.casefold() for n in names}) == len(names), 'PACKAGE_NAMES_REQUIRED')
    for name in names:
        require(type(name) is str and name and '\\' not in name and ':' not in name
            and not name.startswith('/') and not name.endswith('/')
            and all(part not in ('', '.', '..') and not part.endswith(('.', ' '))
                and not re.search(r'[\x00-\x1f<>"|?*]', part)
                and not re.fullmatch(r'(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?', part)
                for part in name.split('/'))
            and (name in EXTRA_FILES or name.startswith('StockAndSleeve/')),
            'PACKAGE_SAFE_EXACT_NAMESPACE_REQUIRED')
    require(EXTRA_FILES <= set(names), 'PACKAGE_SIX_METADATA_FILES_REQUIRED')


def validate_install_record(value, folders, build_id, expected_tag=None):
    keys = {'schema', 'kind', 'tag', 'version', 'build_id', 'program', 'profile',
            'port', 'start', 'stop', 'shortcuts'}
    require(type(value) is dict and set(value) == keys
        and type(value['schema']) is int and value['schema'] == 1
        and value['kind'] == 'shared-pilot' and value['version'] == VERSION
        and value['build_id'] == build_id and type(value['tag']) is str
        and re.fullmatch(re.escape(VERSION) + r'-[a-f0-9]{12}', value['tag'])
        and (expected_tag is None or value['tag'] == expected_tag)
        and type(value['port']) is int and 1024 <= value['port'] <= 65535
        and value['port'] not in (8765, 8876), 'CLOSED_INSTALL_RECORD_REQUIRED')
    tag = value['tag']
    base = PureWindowsPath(folders['localAppData'])
    destination = base / 'Programs' / 'StockAndSleevePilot' / tag
    profile = base / 'StockAndSleeve' / 'Pilots' / tag
    expected = {'program': destination / 'StockAndSleeve' / 'StockAndSleeve.exe',
        'profile': profile, 'start': destination / 'Start Pilot.vbs',
        'stop': destination / 'Stop Pilot.vbs'}
    require(all(type(value[k]) is str and value[k] == str(p) for k, p in expected.items())
        and type(value['shortcuts']) is list
        and value['shortcuts'] == [str(PureWindowsPath(folders[folder]) / name)
            for folder in ('desktop', 'programs') for name in SLOT_NAMES],
        'EXACT_NEW_DEFAULT_INSTALL_PATHS_REQUIRED')
    return value


def launcher_bytes(program, profile, port, stop=False):
    require(all(type(v) is str and not re.search('["\r\n\x00]', v)
                for v in (program, profile)) and type(port) is int and 1024 <= port <= 65535,
                'LAUNCHER_PARAMETERS_REQUIRED')
    lines = ['Set s=CreateObject("WScript.Shell")',
        's.Environment("Process")("ROCA_DATA_HOME")="' + profile + '"',
        's.Environment("Process")("ROCA_STATION_PORT")="' + str(port) + '"',
        's.Run Chr(34) & "' + program + '" & Chr(34) & "' +
            (' --stop' if stop else '') + '", 0, False']
    return b'\xff\xfe' + ('\r\n'.join(lines) + '\r\n').encode('utf-16-le')


def validate_link_rows(rows, record, folders):
    require(type(rows) is list and len(rows) == 4, 'FOUR_REAL_LINK_ROWS_REQUIRED')
    destination = str(PureWindowsPath(record['program']).parent.parent)
    expected_target = str(PureWindowsPath(folders['windows']) / 'System32' / 'wscript.exe')
    expected_icon = str(PureWindowsPath(record['program']).parent /
        '_internal' / 'assets' / 'stock-and-sleeve.ico') + ',0'
    keys = {'path', 'target', 'arguments', 'workingDirectory', 'icon', 'description',
            'appUserModelIdSupported', 'appUserModelId'}
    for index, row in enumerate(rows):
        require(type(row) is dict and set(row) == keys
            and row['path'] == record['shortcuts'][index]
            and row['target'] == expected_target
            and row['arguments'] == '"' + record['start' if index % 2 == 0 else 'stop'] + '"'
            and row['workingDirectory'] == destination and row['icon'] == expected_icon
            and row['description'] == 'Stock & Sleeve isolated shared pilot - ' + record['tag']
            and type(row['appUserModelIdSupported']) is bool
            and row['appUserModelId'] in (None, '')
            and (row['appUserModelIdSupported'] or row['appUserModelId'] is None),
            'EXACT_GENERATED_LINK_SEMANTICS_REQUIRED')
    return True


# A fixed read-only inspector, not the installer and not a replacement link.
# WScript.Shell.CreateShortcut reads EXISTING .lnk only; there is no Save call.
# Shell.Application is used only for the optional AppUserModelId property.
INSPECT_POWERSHELL = r'''$ErrorActionPreference = 'Stop'
$out = $env:SS_INSTALLER_INSPECT_OUTPUT
try {
    $folders = [ordered]@{
        desktop=[Environment]::GetFolderPath('Desktop'); programs=[Environment]::GetFolderPath('Programs')
        localAppData=[Environment]::GetFolderPath('LocalApplicationData')
        roamingAppData=[Environment]::GetFolderPath('ApplicationData')
        userProfile=[Environment]::GetFolderPath('UserProfile'); windows=$env:WINDIR
        programFiles=$env:ProgramFiles; programFilesX86=${env:ProgramFiles(x86)}
    }
    $links = @()
    if ($env:SS_INSTALLER_INSPECT_REQUEST) {
        $request = Get-Content -LiteralPath $env:SS_INSTALLER_INSPECT_REQUEST -Raw -Encoding UTF8 | ConvertFrom-Json
        $ws = New-Object -ComObject WScript.Shell
        $app = New-Object -ComObject Shell.Application
        try {
            foreach ($path in $request.paths) {
                if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'LINK_REQUIRED' }
                $link = $ws.CreateShortcut($path)
                $supported = $false; $id = $null; $folder = $null; $item = $null
                try {
                    $folder = $app.Namespace([IO.Path]::GetDirectoryName($path))
                    $item = $folder.ParseName([IO.Path]::GetFileName($path))
                    $id = $item.ExtendedProperty('System.AppUserModel.ID')
                    $supported = $true
                } catch { $id = $null }
                $links += [ordered]@{path=$path; target=$link.TargetPath; arguments=$link.Arguments
                    workingDirectory=$link.WorkingDirectory; icon=$link.IconLocation; description=$link.Description
                    appUserModelIdSupported=$supported; appUserModelId=$id}
                foreach ($obj in @($item,$folder,$link)) {
                    if ($null -ne $obj) { [Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj) | Out-Null }
                }
            }
        } finally {
            foreach ($obj in @($app,$ws)) {
                if ($null -ne $obj) { [Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj) | Out-Null }
            }
        }
    }
    $value = [ordered]@{format='stock-and-sleeve:installer-inspection:v1'; folders=$folders; links=@($links)}
    $raw = [Text.UTF8Encoding]::new($false).GetBytes(($value | ConvertTo-Json -Depth 7 -Compress))
    if ($raw.Length -gt 32768) { throw 'INSPECTION_BOUND' }
    $stream = [IO.File]::Open($out,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($raw,0,$raw.Length); $stream.Flush($true) } finally { $stream.Dispose() }
} catch { exit 1 }
'''


def _stock_image(path):
    # Explicit new stock cmd/wscript roles; uses the reviewed positive-stable
    # OS-file guard, not the private single-link reader. No signature claim.
    provision._ancestors(path.parent)
    require(path == path.resolve(strict=True), 'STOCK_OS_CANONICAL_REQUIRED')
    before = path.lstat()
    cold.validate_stock_os_file_info(before)
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(cold.OS_POWERSHELL_MAX_BYTES + 1)
        finished = os.fstat(stream.fileno())
    after = path.lstat()
    cold.validate_stock_os_read_bookends(before, opened, finished, after, len(raw))
    cold.validate_stock_os_exe_structure(raw)
    return {'bytes': len(raw), 'sha256': digest(raw), 'stamp': tuple(getattr(after, k)
        for k in ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
                  'st_mtime_ns', 'st_ctime_ns', 'st_birthtime_ns'))}


def _invoke(command, environment, cwd, control, report, phase, timeout, input_bytes=None):
    row = {'phase': phase, 'pid_from_Popen': None, 'wait_completed': False,
        'returncode': None, 'timeout': False, 'direct_child_kill_requested': False,
        'started': time.monotonic(), 'stdout_bytes': None, 'stderr_bytes': None}
    report['processes'].append(row)
    out, err = control / (phase + '.stdout.private'), control / (phase + '.stderr.private')
    with out.open('xb') as stdout, err.open('xb') as stderr:
        process = subprocess.Popen(command, cwd=cwd, env=environment,
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=stdout, stderr=stderr, close_fds=True,
            creationflags=subprocess.CREATE_NO_WINDOW)
        row['pid_from_Popen'] = process.pid
        try:
            process.communicate(input=input_bytes, timeout=timeout)
            row.update(wait_completed=True, returncode=process.returncode)
        except subprocess.TimeoutExpired:
            row['timeout'] = row['direct_child_kill_requested'] = True
            process.kill()  # direct owned child only; no descendant cleanup claim
            try:
                process.communicate(timeout=10)
                row.update(wait_completed=True, returncode=process.returncode)
            except subprocess.TimeoutExpired:
                pass
        finally:
            row['finished'] = time.monotonic()
    for name, path in (('stdout', out), ('stderr', err)):
        raw = provision._read(path, 1024 * 1024)
        row[name + '_bytes'], row[name + '_sha256'] = len(raw), digest(raw)
    require(row['wait_completed'] and not row['timeout'] and row['returncode'] == 0,
            'ORIGINAL_CONTROL_CHILD_EXIT_ZERO_REQUIRED')


def _inspect(powershell, environment, work, report, phase, request=None):
    script = work / 'inspect-links.ps1'
    if not script.exists():
        with script.open('x', encoding='utf-8', newline='\n') as stream:
            stream.write(INSPECT_POWERSHELL)
            stream.flush(); os.fsync(stream.fileno())
    require(provision._read(script, 16384) == INSPECT_POWERSHELL.encode('utf-8'),
            'EXACT_LINK_INSPECTOR_SOURCE_REQUIRED')
    output = work / (phase + '.private.json')
    env = dict(environment, SS_INSTALLER_INSPECT_OUTPUT=str(output))
    if request is not None:
        path = work / (phase + '-request.private.json')
        cold._write_private_json(path, {'paths': request}, 16384)
        env['SS_INSTALLER_INSPECT_REQUEST'] = str(path)
    _invoke([str(powershell), '-NoLogo', '-NoProfile', '-NonInteractive', '-File', str(script)],
        env, work, work, report, phase, 60)
    value = provision._json(provision._read(output, 32768))
    require(type(value) is dict and set(value) == {'format', 'folders', 'links'}
        and value['format'] == 'stock-and-sleeve:installer-inspection:v1',
        'CLOSED_LINK_INSPECTION_REQUIRED')
    return value


def _folders(value, environment):
    require(type(value) is dict and set(value) == {'desktop', 'programs', 'localAppData',
        'roamingAppData', 'userProfile', 'windows', 'programFiles', 'programFilesX86'},
        'ACTUAL_KNOWN_FOLDERS_REQUIRED')
    paths = {}
    for key, raw in value.items():
        path = provision._lexical(raw)
        provision._ancestors(path)
        require(path == path.resolve(strict=True), 'ACTUAL_KNOWN_FOLDER_CANONICAL_REQUIRED')
        paths[key] = path
    require(len({paths[k] for k in ('desktop', 'programs', 'localAppData')}) == 3
        and paths['localAppData'].is_relative_to(paths['userProfile'])
        and paths['roamingAppData'].is_relative_to(paths['userProfile'])
        and paths['desktop'].is_relative_to(paths['userProfile'])
        and paths['programs'].is_relative_to(paths['roamingAppData'])
        and all(environment[k] == value[v] for k, v in {
            'LOCALAPPDATA': 'localAppData', 'APPDATA': 'roamingAppData',
            'USERPROFILE': 'userProfile', 'HOME': 'userProfile', 'WINDIR': 'windows',
            'SystemRoot': 'windows', 'PROGRAMFILES': 'programFiles',
            'PROGRAMFILES(X86)': 'programFilesX86'}.items()),
        'ACTUAL_DEFAULT_USER_AND_SHELL_CONTEXT_REQUIRED')
    return paths


def _extract_archive(archive, expected_sha, hashes, build_id, target):
    require(digest(provision._read(archive, 256 * 1024 * 1024)) == expected_sha,
            'SAME_JOB_VERIFIED_ARCHIVE_REQUIRED')
    require(not os.path.lexists(target), 'FRESH_EXTRACTION_REQUIRED')
    with zipfile.ZipFile(archive) as package:
        infos = package.infolist()
        validate_member_names([row.filename for row in infos])
        require(sum(row.file_size for row in infos) <= 512 * 1024 * 1024
            and all(0 <= row.file_size <= 256 * 1024 * 1024 and not row.flag_bits & 1
                and not stat.S_ISLNK(row.external_attr >> 16) for row in infos),
            'PACKAGE_BOUNDED_REGULAR_ENTRIES_REQUIRED')
        expected_names = EXTRA_FILES | {'StockAndSleeve/' + name for name in hashes}
        require({row.filename for row in infos} == expected_names,
                'EXACT_SAME_JOB_PACKAGE_NAMESPACE_REQUIRED')
        require(provision._json(package.read('ProgramSHA256.json')) == hashes
            and provision._json(package.read('EvidenceSHA256.json')) == {},
            'ACTUAL_PACKAGE_PROGRAM_MAP_REQUIRED')
        metadata = provision._json(package.read('package.json'))
        require(metadata == {'kind': 'shared-pilot', 'version': VERSION,
            'build_id': build_id, 'schema': 1}, 'ACTUAL_SHARED_PILOT_METADATA_REQUIRED')
        require(package.read('Install Shared Pilot.cmd') == CMD_BYTES
            and digest(package.read('Install Shared Pilot.ps1')) == INSTALLER_SHA256,
            'ACTUAL_SHIPPED_INSTALLER_BYTES_REQUIRED')
        target.mkdir()
        for row in infos:
            path = target.joinpath(*PurePosixPath(row.filename).parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with package.open(row) as source, path.open('xb') as output:
                total, h = 0, hashlib.sha256()
                while True:
                    raw = source.read(1024 * 1024)
                    if not raw: break
                    total += len(raw)
                    require(total <= row.file_size, 'EXTRACTED_ENTRY_BOUND')
                    h.update(raw); output.write(raw)
                output.flush(); os.fsync(output.fileno())
            require(total == row.file_size and digest(provision._read(path, 256 * 1024 * 1024))
                == h.hexdigest(), 'EXTRACTED_ENTRY_READBACK_REQUIRED')
            if row.filename.startswith('StockAndSleeve/'):
                require(h.hexdigest() == hashes[row.filename.removeprefix('StockAndSleeve/')],
                        'EXTRACTED_PROGRAM_PIN_REQUIRED')
    return target


class ObservedProcessHandle:
    """A real opened process handle, never a fabricated Popen/parent relation."""
    def __init__(self, ps, process, executable):
        self.pid, self.birth, self.executable = process.pid, process.create_time(), executable
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.kernel.OpenProcess.restype = wintypes.HANDLE
        self.kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self.kernel.WaitForSingleObject.restype = wintypes.DWORD
        self.kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        self.kernel.GetExitCodeProcess.restype = wintypes.BOOL
        self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel.CloseHandle.restype = wintypes.BOOL
        require(cold._same(ps, self.pid, self.birth, executable), 'INSTALLED_PROCESS_IDENTITY_REQUIRED')
        self.handle = self.kernel.OpenProcess(0x00100000 | 0x1000, False, self.pid)
        require(self.handle and cold._same(ps, self.pid, self.birth, executable),
                'INSTALLED_PROCESS_HANDLE_REQUIRED')
        self.returncode = None

    def wait(self, timeout):
        require(self.kernel.WaitForSingleObject(self.handle, int(timeout * 1000)) == 0,
                'OWNED_ORIGINAL_HANDLE_WAIT_REQUIRED')
        value = wintypes.DWORD()
        require(self.kernel.GetExitCodeProcess(self.handle, ctypes.byref(value)),
                'OWNED_ORIGINAL_EXIT_CODE_REQUIRED')
        self.returncode = value.value
        return self.returncode

    def close(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None


def _shell_open(link, working_directory, report):
    # One real .lnk open through Windows ShellExecuteExW; no direct EXE/VBS call,
    # no security-prompt bypass/zone flag and no retry/default/Edge fallback.
    class EXECUTE(ctypes.Structure):
        _fields_ = [('cbSize', wintypes.DWORD), ('fMask', ctypes.c_ulong),
            ('hwnd', wintypes.HWND), ('lpVerb', wintypes.LPCWSTR),
            ('lpFile', wintypes.LPCWSTR), ('lpParameters', wintypes.LPCWSTR),
            ('lpDirectory', wintypes.LPCWSTR), ('nShow', ctypes.c_int),
            ('hInstApp', wintypes.HINSTANCE), ('lpIDList', ctypes.c_void_p),
            ('lpClass', wintypes.LPCWSTR), ('hkeyClass', wintypes.HKEY),
            ('dwHotKey', wintypes.DWORD), ('hIcon', wintypes.HANDLE),
            ('hProcess', wintypes.HANDLE)]
    shell = ctypes.WinDLL('shell32', use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(EXECUTE)]
    shell.ShellExecuteExW.restype = wintypes.BOOL
    request = EXECUTE()
    request.cbSize = ctypes.sizeof(request)
    request.fMask = 0x40 | 0x100 | 0x400  # NOCLOSEPROCESS, NOASYNC, FLAG_NO_UI
    request.lpVerb, request.lpFile = 'open', str(link)
    request.lpDirectory, request.nShow = str(working_directory), 1
    report['shortcut_activation'].update(requested=True, requested_count=1,
        native_function='ShellExecuteExW', verb='open', started=time.monotonic())
    ok = shell.ShellExecuteExW(ctypes.byref(request))
    report['shortcut_activation'].update(api_success=bool(ok),
        returned_process_handle=bool(request.hProcess))
    require(ok, 'GENUINE_DESKTOP_LINK_OPEN_REQUIRED')
    # Brokered activation may not supply a handle. Do not label a WSH handle as
    # the app or invent parenthood. Runtime/image/listener proof is mandatory.
    return request.hProcess


def _wait_shell(handle, report):
    if not handle: return
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel.GetExitCodeProcess.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    try:
        completed = kernel.WaitForSingleObject(handle, 30000) == 0
        value = wintypes.DWORD()
        read = completed and kernel.GetExitCodeProcess(handle, ctypes.byref(value))
        report['shortcut_activation'].update(returned_handle_wait_completed=completed,
            returned_handle_exit_code=value.value if read else None)
        require(read and value.value == 0, 'RETURNED_SHELL_HANDLE_EXIT_ZERO_REQUIRED')
    finally:
        kernel.CloseHandle(handle)


def _installed_journey(record, folders, environment, roots, chrome, chrome_sha, report, state):
    import psutil as ps
    require(ps.__version__ == '7.2.2', 'REVIEWED_PSUTIL_REQUIRED')
    exe, profile = Path(record['program']), Path(record['profile'])
    expected_context, auth_hash, policy_hash = cold._auth(profile)
    cold._empty_work(profile)
    plan = cold.browser_profile_plan(profile, exe.parent / '_internal', exe.parent,
        lexical_data_home=record['profile'], environ=environment, system='Windows')
    require(not os.path.lexists(plan.owner_directory), 'NEW_DEDICATED_BROWSER_OWNER_REQUIRED')
    runtime_path = profile / 'station_data/runtime.json'
    require(not os.path.lexists(runtime_path), 'NO_PREEXISTING_INSTALLED_RUNTIME_REQUIRED')
    expected_html = provision._read(exe.parent / '_internal/roca_square_label_app.html', 2 * 1024 * 1024)
    brand = provision._json(provision._read(exe.parent / '_internal/product_brand.json', 4096))
    expected_html = expected_html.decode('utf-8').replace(
        '{{PRODUCT_NAME}}', html.escape(brand['display_name'])).encode('utf-8')
    app = record_private = browser = opened = None
    shell_handle, handles = None, []
    members, runtime_birth = {}, None
    dispatch_wall = time.time()
    try:
        state['stage'] = 'SHELL_OPEN'
        require(cold._production_chrome(roots) == chrome, 'PREOPEN_CHROME_SELECTION_REQUIRED')
        shell_handle = _shell_open(Path(record['shortcuts'][0]), exe.parent.parent, report)
        state['stage'] = 'RUNTIME'
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if os.path.lexists(runtime_path):
                current = cold.validate_runtime_record(provision._read(runtime_path, 4096),
                    record['build_id'], record['port'])
                candidate = ps.Process(current['pid'])
                require(candidate.create_time() >= dispatch_wall
                    and Path(candidate.exe()).resolve(strict=True) == exe,
                    'FRESH_INSTALLED_RUNTIME_PROCESS_REQUIRED')
                root = candidate
                for unused in range(4):
                    parent = root.parent()
                    if parent is None or Path(parent.exe()).resolve(strict=True) != exe: break
                    require(parent.create_time() >= dispatch_wall, 'FRESH_INSTALLED_PARENT_REQUIRED')
                    root = parent
                runtime_birth = cold._runtime_owner(ps, root, exe, current)
                app, record_private = root, current
                break
            time.sleep(.1)
        require(record_private is not None, 'GENUINE_INSTALLED_RUNTIME_DEADLINE')
        # Open and immediately rejoin genuine root/runtime handles; no Popen
        # fiction for the asynchronous VBS launch and no parent claim for shell.
        for current in {app.pid: app, record_private['pid']: ps.Process(record_private['pid'])}.values():
            handles.append(ObservedProcessHandle(ps, current, exe))
        opened = next(h for h in handles if h.pid == app.pid)
        report['installed_runtime'].update(pid=record_private['pid'], birth=runtime_birth,
            app_root_pid=app.pid, app_root_birth=app.create_time(), image_verified=True,
            actual_listener_owner_verified=True, opened_original_process_handles=len(handles))
        state['stage'] = 'HTTP'
        status, _, raw = cold._http(record['port'], 'GET', '/api/runtime', limit=4096)
        value = provision._json(raw)
        require(status == 200 and value == {'instance': record_private['instance'],
            'version': VERSION, 'build': 'package:' + record['build_id'], 'stopping': False},
            'ACTUAL_INSTALLED_RUNTIME_HTTP_REQUIRED')
        status, content_type, raw = cold._http(record['port'], 'GET', '/')
        require(status == 200 and content_type.startswith('text/html') and raw == expected_html,
                'ACTUAL_INSTALLED_BRANDED_HTML_REQUIRED')
        report['installed_runtime'].update(html_bytes=len(raw), html_sha256=digest(raw))
        status, _, auth = cold._http(record['port'], 'GET', '/api/cloud/auth-context', limit=16384)
        require(status == 200, 'ACTUAL_INSTALLED_AUTH_HTTP_REQUIRED')
        status, _, setup = cold._http(record['port'], 'GET', '/api/cloud/setup-status', limit=65536)
        require(status == 200, 'ACTUAL_INSTALLED_SETUP_HTTP_REQUIRED')
        cold.validate_signed_out_readiness(provision._json(auth), provision._json(setup), expected_context)
        report['installed_runtime']['actual_signed_out_setup'] = True
        state['stage'] = 'BROWSER'
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            browser = cold._browser(ps, app, exe, chrome,
                'http://127.0.0.1:' + str(record['port']), plan.data_directory)
            if browser is not None:
                birth = browser.create_time()
                members = cold._browser_members(ps, browser, birth, chrome)
                windows = cold._windows(ps, members, chrome)
                if windows: break
            time.sleep(.1)
        require(browser is not None and windows, 'ACTUAL_INSTALLED_OWNED_CHROME_WINDOW_REQUIRED')
        require(digest(provision._read(chrome, 128 * 1024 * 1024)) == chrome_sha,
                'ACTUAL_INSTALLED_CHROME_IMAGE_REQUIRED')
        report['installed_runtime'].update(browser_pid=browser.pid, browser_birth=birth,
            owned_visible_windows=len(windows), observed_browser_members=len(members),
            dedicated_profile_arguments_verified=True)
        state['stage'] = 'SHUTDOWN'
        cold._shutdown(ps, opened, app, exe, record_private, runtime_path)
        waits = []
        for handle in handles:
            require(handle.wait(30) == 0, 'ALL_OBSERVED_INSTALLED_ORIGINAL_HANDLES_EXIT_ZERO_REQUIRED')
            waits.append({'pid': handle.pid, 'birth': handle.birth, 'wait_completed': True,
                'returncode': handle.returncode, 'handle_origin': 'OpenProcess-rejoined-runtime-family'})
        report['installed_runtime'].update(shutdown_http202=True, original_process_waits=waits,
            runtime_removed=True, listener_closed=True)
        state['stage'] = 'BROWSER_CLOSE'
        closes, observed = cold._close_browser(ps, browser, birth, chrome, members)
        report['installed_runtime'].update(owned_window_close_requests=closes,
            observed_browser_members_at_close=observed, observed_browser_members_exited=True)
        _, final_auth, final_policy = cold._auth(profile)
        require((final_auth, final_policy) == (auth_hash, policy_hash),
                'INSTALLED_DURABLE_PROFILE_CONTINUITY_REQUIRED')
        cold._empty_work(profile)
        report['installed_runtime'].update(durable_profile_unchanged=True, successful=True)
    except BaseException:
        if opened is not None and record_private is not None:
            try:
                cold._shutdown(ps, opened, app, exe, record_private, runtime_path)
                report['failure_cleanup'] = 'OBSERVED_APP_GRACEFUL_SHUTDOWN_ONLY'
            except BaseException: pass
        raise
    finally:
        try:
            _wait_shell(shell_handle, report)
        finally:
            for handle in handles: handle.close()


def main():
    report = {'format': FORMAT, 'successful': False, 'safe_code': 'INSTALLER_SHORTCUT_CONTROL_FAILED',
        'diagnostic': None, 'processes': [], 'stock_os_images': {}, 'provider': None,
        'metadata_process': None, 'os_powershell_provider': None,
        'installer': {'requested_count': 0, 'original_cmd_exit_zero': False},
        'shortcuts': {'actual_known_folder_links': 0, 'semantic_bookends_equal': False},
        'shortcut_activation': {'requested': False, 'requested_count': 0},
        'installed_runtime': {'successful': False}, 'bookends': {},
        'complete_process_census': False, 'loaded_native_ABI_or_signing_accepted': False,
        'rendered_DOM_or_human_GUI_accepted': False, 'standard_user_entitlement_accepted': False,
        'live_provider_or_commerce_accepted': False, 'owned_installation_preserved': True,
        'private_URL_token_path_or_exception_exported': False,
        'failure_cleanup': 'OWNED_INSTALLATION_PRESERVED_NO_UNINSTALL'}
    state, output = {'stage': 'ENTRY'}, None
    previous_cwd, previous_environment = Path.cwd(), dict(os.environ)
    try:
        require(sys.platform == 'win32' and os.name == 'nt'
            and sys.implementation.name == 'cpython' and sys.version_info[:3] == (3, 14, 10)
            and ctypes.sizeof(ctypes.c_void_p) == 8 and len(sys.argv) == 1
            and not sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_user_site,
            'EXACT_MANAGED_VENV_MODULE_REQUIRED')
        state['stage'] = 'INPUT'
        path = provision._lexical(os.environ['SS_MANAGED_INSTALLER_INPUT'])
        provision._ancestors(path.parent)
        raw = provision._read(path, 512 * 1024)
        require(digest(raw) == os.environ['SS_MANAGED_INSTALLER_INPUT_SHA256'], 'INPUT_PIN_REQUIRED')
        data = provision._json(raw)
        require(type(data) is dict and set(data) == {'format', 'archive', 'archive_sha256',
            'program_hashes', 'build_id', 'actual_user_environment', 'project_root',
            'interpreter', 'output_directory', 'control_source_sha256', 'preceding_normal_receipt_sha256'}
            and data['format'] == 'stock-and-sleeve:managed-installer-shortcut-input:v1',
            'CLOSED_INSTALLER_INPUT_REQUIRED')
        state['stage'] = 'SOURCE'
        root = provision._lexical(data['project_root'])
        module = Path(__file__).resolve(strict=True)
        require(root == root.resolve(strict=True) and Path.cwd() == root
            and module == root / 'tools/windows_installer_shortcut_smoke.py'
            and sys.path and Path(sys.path[0]).resolve(strict=True) == root and '' not in sys.path
            and Path(sys.executable).resolve(strict=True)
                == provision._lexical(data['interpreter']).resolve(strict=True)
            and digest(provision._read(module, 128 * 1024)) == data['control_source_sha256']
            and all(digest(provision._read(root / name, 128 * 1024)) == pin
                for name, pin in REUSE_PINS.items()), 'EXACT_REVIEWED_INSTALLER_SOURCES_REQUIRED')
        output = provision._lexical(data['output_directory'])
        provision._ancestors(output)
        control = path.parent
        require(not control.is_relative_to(root) and not output.is_relative_to(root)
            and output != control, 'PRIVATE_INSTALLER_CONTROL_REQUIRED')
        prior = provision._read(output / 'normal-cold-control.json', 32768)
        preceding = provision._json(prior)
        require(digest(prior) == data['preceding_normal_receipt_sha256']
            and preceding['successful'] is True and preceding['safe_code'] == 'PASS'
            and preceding['normal']['successful'] is True
            and preceding['normal']['normal_starts_requested'] == 2,
            'PRECEDING_NORMAL_COLD_PASS_REQUIRED')
        environment = data['actual_user_environment']
        require(type(environment) is dict and set(environment) == provision.ENV_KEYS |
            {'PROGRAMFILES', 'PROGRAMFILES(X86)'} and all(type(v) is str and '\x00' not in v
                for v in environment.values()), 'CLOSED_ACTUAL_DEFAULT_USER_ENVIRONMENT_REQUIRED')
        state['stage'] = 'PACKAGE'
        package = _extract_archive(provision._lexical(data['archive']), data['archive_sha256'],
            data['program_hashes'], data['build_id'], control / 'actual-package')
        state['stage'] = 'STOCK_OS'
        system = provision._lexical(environment['SystemRoot'])
        powershell, ps_pin = cold.read_stock_os_powershell(environment)
        cmd, wscript = system / 'System32/cmd.exe', system / 'System32/wscript.exe'
        pins = {'cmd': _stock_image(cmd), 'wscript': _stock_image(wscript)}
        require(environment['COMSPEC'] == str(cmd)
            and environment['PATH'] == os.pathsep.join(str(p) for p in (
                system / 'System32', powershell.parent, system / 'System32/Wbem')),
            'FIXED_STOCK_OS_COMMAND_RESOLUTION_REQUIRED')
        for key, pin in pins.items():
            report['stock_os_images'][key] = {k: pin[k] for k in ('bytes', 'sha256')}
        state['stage'] = 'KNOWN_FOLDERS'
        first = _inspect(powershell, environment, control, report, 'known-folders')
        require(first['links'] == [], 'READ_ONLY_PREINSTALL_INSPECTION_REQUIRED')
        folders = first['folders']; paths = _folders(folders, environment)
        roots = {'PROGRAMFILES': folders['programFiles'], 'PROGRAMFILES(X86)': folders['programFilesX86']}
        state['stage'] = 'PREINSTALL'
        program_base = paths['localAppData'] / 'Programs/StockAndSleevePilot'
        profile_base = paths['localAppData'] / 'StockAndSleeve/Pilots'
        for new in (program_base, profile_base):
            require(not os.path.lexists(new), 'DEFAULT_INSTALL_BASE_MUST_BE_NEW_REQUIRED')
            existing = new.parent
            while not existing.exists(): existing = existing.parent
            provision._ancestors(existing)
        slots = [paths[folder] / name for folder in ('desktop', 'programs') for name in SLOT_NAMES]
        require(all(not os.path.lexists(slot) for slot in slots), 'ALL_FOUR_ACTUAL_SHORTCUT_SLOTS_MUST_BE_ABSENT')
        entry = package / 'Install Shared Pilot.cmd'
        require(not re.search(r'[&|<>^%!()"\r\n]', str(entry)), 'FIXED_CMD_ENTRY_QUOTING_REQUIRED')
        state['stage'] = 'INSTALLER'
        report['installer']['requested_count'] = 1
        _invoke('"' + str(cmd) + '" /D /S /C ""' + str(entry) + '""', environment,
            package, control, report, 'genuine-shipped-installer-cmd', 240, b'\r\n')
        report['installer']['original_cmd_exit_zero'] = True
        state['stage'] = 'INSTALL_RECORD'
        for base in (program_base, profile_base): provision._ancestors(base)
        program_entries = list(program_base.iterdir())
        profile_entries = list(profile_base.iterdir())
        require(len(program_entries) == 1 and len(profile_entries) == 2
            and {p.name for p in profile_entries} == {program_entries[0].name, '.ports'},
            'EXACT_ONE_FRESH_INSTALL_NAMESPACE_REQUIRED')
        tag = program_entries[0].name
        profile = profile_base / tag
        provision._ancestors(profile)
        install_path = profile / 'pilot-install.json'
        install_raw = provision._read(install_path, 16384)
        # Actual Windows PowerShell Set-Content UTF8 may emit one UTF8 BOM.
        install = provision._json(install_raw.removeprefix(b'\xef\xbb\xbf'))
        validate_install_record(install, folders, data['build_id'], tag)
        exe = Path(install['program']); provision._ancestors(exe.parent)
        state['stage'] = 'PROGRAM'
        before = provision._tree(exe.parent, 256 * 1024 * 1024, 512 * 1024 * 1024, 2048)
        require({k: v['sha256'] for k, v in before['files'].items()} == data['program_hashes'],
                'GENUINE_INSTALLED_PROGRAM_MAP_REQUIRED')
        cold.validate_compiled_source_binding(provision._json(provision._read(
            exe.parent / '_internal/desktop_build.json', 512 * 1024)), data['build_id'])
        state['stage'] = 'PROFILE'
        provision.validate_report(provision._read(profile / 'pilot-provision.json', 4096),
            data['build_id'], install['profile'])
        cold._auth(profile); cold._empty_work(profile)
        state['stage'] = 'LINKS'
        for stop, key in ((False, 'start'), (True, 'stop')):
            require(provision._read(Path(install[key]), 16384) == launcher_bytes(
                install['program'], install['profile'], install['port'], stop),
                'EXACT_REAL_INSTALLER_VBS_REQUIRED')
        link_raw = [provision._read(path, 65536) for path in slots]
        inspected = _inspect(powershell, environment, control, report, 'links-before', install['shortcuts'])
        require(inspected['folders'] == folders, 'KNOWN_FOLDERS_BOOKENDS_REQUIRED')
        validate_link_rows(inspected['links'], install, folders)
        report['shortcuts'].update(actual_known_folder_links=4, actual_desktop_links=2,
            actual_start_menu_links=2, all_target_arguments_workdir_icon_description_verified=True,
            app_user_model_id_supported=[r['appUserModelIdSupported'] for r in inspected['links']],
            app_user_model_id_absent=True, before_raw_sha256=[digest(raw) for raw in link_raw])
        state['stage'] = 'CHROME_DISCOVERY'
        os.chdir(exe.parent.parent)
        os.environ.clear(); os.environ.update(environment)
        chrome = cold._production_chrome(roots)
        state['stage'] = 'CHROME_PROVIDER'
        provider_state = {'last_entered_stage': 'CHROME_DISCOVERY'}
        chrome_sha, stamp = cold._provider_metadata(chrome, environment, control, control, report, provider_state)
        _installed_journey(install, folders, environment, roots, chrome, chrome_sha, report, state)
        state['stage'] = 'BOOKENDS'
        final = _inspect(powershell, environment, control, report, 'links-after', install['shortcuts'])
        require(final == inspected and [provision._read(path, 65536) for path in slots] == link_raw
            and provision._read(install_path, 16384) == install_raw
            and provision._tree(exe.parent, 256 * 1024 * 1024, 512 * 1024 * 1024, 2048) == before,
            'INSTALLED_PROGRAM_RECORD_AND_LINK_BOOKENDS_REQUIRED')
        for stop, key in ((False, 'start'), (True, 'stop')):
            require(provision._read(Path(install[key]), 16384) == launcher_bytes(
                install['program'], install['profile'], install['port'], stop), 'VBS_FINAL_BOOKENDS_REQUIRED')
        require(cold._production_chrome(roots) == chrome and cold._provider_stamp(chrome) == stamp
            and digest(provision._read(chrome, 128 * 1024 * 1024)) == chrome_sha,
            'CHROME_SELECTION_FINAL_BOOKENDS_REQUIRED')
        _, final_ps_pin = cold.read_stock_os_powershell(environment)
        cold.validate_stock_os_child_bookends(ps_pin, final_ps_pin)
        require(_stock_image(cmd) == pins['cmd'] and _stock_image(wscript) == pins['wscript'],
                'STOCK_OS_IMAGE_FINAL_BOOKENDS_REQUIRED')
        report['shortcuts']['semantic_bookends_equal'] = True
        report['bookends'] = {'program_unchanged': True, 'install_record_unchanged': True,
            'launchers_unchanged': True, 'links_raw_unchanged': True, 'stock_os_images_unchanged': True}
        report.update(successful=True, safe_code='PASS', build_id=data['build_id'])
    except BaseException as error:
        report['diagnostic'] = diagnostic(state['stage'], error)
        if type(error) is InstallerShortcutError:
            # Only source literals matching this fixed finite grammar are sent.
            # No provider/helper exception text is exported as a substitute.
            if error.code in SAFE_CODES: report['safe_code'] = error.code
    finally:
        try:
            os.chdir(previous_cwd)
            os.environ.clear(); os.environ.update(previous_environment)
        except BaseException:
            report['successful'] = False
            report['safe_code'] = 'CONTEXT_RESTORE_FAILED'
    if report['diagnostic'] is None: report['diagnostic'] = diagnostic('FINAL_RECEIPT')
    if output is not None:
        try: cold._write_private_json(output / 'installer-shortcut-control.json', report, 65536)
        except BaseException: report['successful'] = False
    print(json.dumps({'successful': report['successful'], 'safe_code': report['safe_code']}, sort_keys=True))
    return 0 if report['successful'] else 1


# Explicit privacy enum. Keep additions in source review; never expose an
# arbitrary exception message merely because it resembles a code.
SAFE_CODES = frozenset(('INSTALLER_SHORTCUT_CONTROL_FAILED', 'CONTEXT_RESTORE_FAILED',
    'EXACT_MANAGED_VENV_MODULE_REQUIRED', 'INPUT_PIN_REQUIRED', 'CLOSED_INSTALLER_INPUT_REQUIRED',
    'EXACT_REVIEWED_INSTALLER_SOURCES_REQUIRED', 'PRIVATE_INSTALLER_CONTROL_REQUIRED',
    'PRECEDING_NORMAL_COLD_PASS_REQUIRED', 'CLOSED_ACTUAL_DEFAULT_USER_ENVIRONMENT_REQUIRED',
    'SAME_JOB_VERIFIED_ARCHIVE_REQUIRED', 'FRESH_EXTRACTION_REQUIRED', 'PACKAGE_NAMES_REQUIRED',
    'PACKAGE_SAFE_EXACT_NAMESPACE_REQUIRED', 'PACKAGE_SIX_METADATA_FILES_REQUIRED',
    'PACKAGE_BOUNDED_REGULAR_ENTRIES_REQUIRED', 'EXACT_SAME_JOB_PACKAGE_NAMESPACE_REQUIRED',
    'ACTUAL_PACKAGE_PROGRAM_MAP_REQUIRED', 'ACTUAL_SHARED_PILOT_METADATA_REQUIRED',
    'ACTUAL_SHIPPED_INSTALLER_BYTES_REQUIRED', 'EXTRACTED_ENTRY_BOUND',
    'EXTRACTED_ENTRY_READBACK_REQUIRED', 'EXTRACTED_PROGRAM_PIN_REQUIRED',
    'STOCK_OS_CANONICAL_REQUIRED', 'FIXED_STOCK_OS_COMMAND_RESOLUTION_REQUIRED',
    'EXACT_LINK_INSPECTOR_SOURCE_REQUIRED', 'CLOSED_LINK_INSPECTION_REQUIRED',
    'ACTUAL_KNOWN_FOLDERS_REQUIRED', 'ACTUAL_KNOWN_FOLDER_CANONICAL_REQUIRED',
    'ACTUAL_DEFAULT_USER_AND_SHELL_CONTEXT_REQUIRED', 'DEFAULT_INSTALL_BASE_MUST_BE_NEW_REQUIRED',
    'ALL_FOUR_ACTUAL_SHORTCUT_SLOTS_MUST_BE_ABSENT', 'FIXED_CMD_ENTRY_QUOTING_REQUIRED',
    'ORIGINAL_CONTROL_CHILD_EXIT_ZERO_REQUIRED', 'EXACT_ONE_FRESH_INSTALL_NAMESPACE_REQUIRED',
    'CLOSED_INSTALL_RECORD_REQUIRED', 'EXACT_NEW_DEFAULT_INSTALL_PATHS_REQUIRED',
    'GENUINE_INSTALLED_PROGRAM_MAP_REQUIRED', 'EXACT_REAL_INSTALLER_VBS_REQUIRED',
    'FOUR_REAL_LINK_ROWS_REQUIRED', 'EXACT_GENERATED_LINK_SEMANTICS_REQUIRED',
    'KNOWN_FOLDERS_BOOKENDS_REQUIRED', 'REVIEWED_PSUTIL_REQUIRED',
    'NEW_DEDICATED_BROWSER_OWNER_REQUIRED', 'NO_PREEXISTING_INSTALLED_RUNTIME_REQUIRED',
    'PREOPEN_CHROME_SELECTION_REQUIRED', 'GENUINE_DESKTOP_LINK_OPEN_REQUIRED',
    'RETURNED_SHELL_HANDLE_EXIT_ZERO_REQUIRED', 'FRESH_INSTALLED_RUNTIME_PROCESS_REQUIRED',
    'FRESH_INSTALLED_PARENT_REQUIRED', 'GENUINE_INSTALLED_RUNTIME_DEADLINE',
    'INSTALLED_PROCESS_IDENTITY_REQUIRED', 'INSTALLED_PROCESS_HANDLE_REQUIRED',
    'OWNED_ORIGINAL_HANDLE_WAIT_REQUIRED', 'OWNED_ORIGINAL_EXIT_CODE_REQUIRED',
    'ACTUAL_INSTALLED_RUNTIME_HTTP_REQUIRED', 'ACTUAL_INSTALLED_BRANDED_HTML_REQUIRED',
    'ACTUAL_INSTALLED_AUTH_HTTP_REQUIRED', 'ACTUAL_INSTALLED_SETUP_HTTP_REQUIRED',
    'ACTUAL_INSTALLED_OWNED_CHROME_WINDOW_REQUIRED', 'ACTUAL_INSTALLED_CHROME_IMAGE_REQUIRED',
    'ALL_OBSERVED_INSTALLED_ORIGINAL_HANDLES_EXIT_ZERO_REQUIRED',
    'INSTALLED_DURABLE_PROFILE_CONTINUITY_REQUIRED', 'INSTALLED_PROGRAM_RECORD_AND_LINK_BOOKENDS_REQUIRED',
    'VBS_FINAL_BOOKENDS_REQUIRED', 'CHROME_SELECTION_FINAL_BOOKENDS_REQUIRED',
    'STOCK_OS_IMAGE_FINAL_BOOKENDS_REQUIRED', 'STAGE_REQUIRED', 'LAUNCHER_PARAMETERS_REQUIRED',
    'READ_ONLY_PREINSTALL_INSPECTION_REQUIRED'))


if __name__ == '__main__':
    raise SystemExit(main())
