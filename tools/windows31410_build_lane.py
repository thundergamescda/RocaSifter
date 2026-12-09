"""HELD Windows QA/build plus conditional genuine compiled CLI and normal cold/restart acceptance."""
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import ssl
import stat
import struct
import subprocess
import sys
import sysconfig
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ROOT_ADMISSION = {'source_review_sha256': 'a421745535cf360c1cbc0481d24895cc94ed9d5b363f7cac1f4daab5d99b0a7e', 'root_scope_sha256': '53771109fa31233af5335043756a6f47e6df9eb5e1b8887a5ab0c3fd9e4e763d'}
BOOTSTRAP_SOURCE_REVIEW_SHA256 = 'c434de58077a7b99d274900778fad2db0db35a107065725d6d5812d426ee76ec'
BOOTSTRAP_PIP = {'version': '26.2.2', 'filename': 'pip-26.2.2-py3-none-any.whl',
                 'bytes': 1819850, 'sha256': 'fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70'}
WHEELS = json.loads(r'''[{"name":"PyInstaller","version":"6.22.3","filename":"pyinstaller-6.22.3-py3-none-win_amd64.whl","bytes":1454907,"sha256":"500bd58c7bf7e584a8435adccbd763a0b918d5c12b08d74ff50fd79b2915458b","url":"https://files.pythonhosted.org/packages/24/83/c5422204772a27aef643280fdc887b7ef55679989096b21dceb1b9625fc4/pyinstaller-6.22.3-py3-none-win_amd64.whl"},{"name":"PyYAML","version":"6.0.3","filename":"pyyaml-6.0.3-cp314-cp314-win_amd64.whl","bytes":156429,"sha256":"4a2e8cebe2ff6ab7d1050ecd59c25d4c8bd7e6f400f5f82b96557ac0abafd0ac","url":"https://files.pythonhosted.org/packages/23/20/bb6982b26a40bb43951265ba29d4c246ef0ff59c9fdcdf0ed04e0687de4d/pyyaml-6.0.3-cp314-cp314-win_amd64.whl"},{"name":"certifi","version":"2026.10.23","filename":"certifi-2026.10.23-py3-none-any.whl","bytes":135082,"sha256":"e9b54de76e530bb6cf0ccd036787103acb58fd42ba930ea8bf948ddbaa2f61d1","url":"https://files.pythonhosted.org/packages/32/d1/a3652fe2c19134d0d15922177821d863cbd7e842d53a21bbe7e8e3a1b5ac/certifi-2026.10.23-py3-none-any.whl"},{"name":"cffi","version":"2.1.1","filename":"cffi-2.1.1-cp314-cp314-win_amd64.whl","bytes":187949,"sha256":"3222ba5d678f80a030e6afbcc33dc1ae5cb45facabb61cee2c7016b8432fde48","url":"https://files.pythonhosted.org/packages/a7/06/1c3e01e3ba14c39f6d10bfbac52753b7e22259e38088e5cfe1d704918690/cffi-2.1.1-cp314-cp314-win_amd64.whl"},{"name":"charset-normalizer","version":"3.5.2","filename":"charset_normalizer-3.5.2-cp314-cp314-win_amd64.whl","bytes":210965,"sha256":"e4e81e09c1578b8df602e3db08b0b3ea0a6947ad612f52bf8dc5ea8d47691f0c","url":"https://files.pythonhosted.org/packages/d1/78/5ed86f743d4bc350db307e7636419a0a5ee1d91806d30c7f667bd5c80dae/charset_normalizer-3.5.2-cp314-cp314-win_amd64.whl"},{"name":"cryptography","version":"50.0.2","filename":"cryptography-50.0.2-cp311-abi3-win_amd64.whl","bytes":3824692,"sha256":"7afa5a6602a9f29af1f3a2965f831bae7c9d5d597b7cbb716d41ab3b7d89879c","url":"https://files.pythonhosted.org/packages/9a/4f/adfc442765721292fff86d314ce385d3249d22db42295c0dd057727b60f3/cryptography-50.0.2-cp311-abi3-win_amd64.whl"},{"name":"idna","version":"3.20","filename":"idna-3.20-py3-none-any.whl","bytes":69583,"sha256":"ab7ae7122974553370f0bdb919e1a960b2cd1bc1ef0276416d896db81c14582c","url":"https://files.pythonhosted.org/packages/58/a2/bb081bab032533a855d44de1d56f8e8426114ff1ba5d1f07a438a0a654f8/idna-3.20-py3-none-any.whl"},{"name":"numpy","version":"2.5.4","filename":"numpy-2.5.4-cp314-cp314-win_amd64.whl","bytes":12703552,"sha256":"2ca144f15135b6212a5c47b1e2aeca6e412f102f95a2d5d88d8aec77eb255de3","url":"https://files.pythonhosted.org/packages/52/9a/e1e512ebc948d5b9dd33b08736760f0ebbed2848fd4eda1f553088a6dcee/numpy-2.5.4-cp314-cp314-win_amd64.whl"},{"name":"packaging","version":"26.3","filename":"packaging-26.3-py3-none-any.whl","bytes":129956,"sha256":"d7193f7c8e4e93f444fde0262bf90af30e16fa0ad0ad44cb553c87339b23cd1c","url":"https://files.pythonhosted.org/packages/63/34/ba1c580383c9eada3711951fef0795c80b829a078d72188184bcab9dd527/packaging-26.3-py3-none-any.whl"},{"name":"pillow","version":"13.0.0","filename":"pillow-13.0.0-cp314-cp314-win_amd64.whl","bytes":7281830,"sha256":"f7cbb7a64e7ec664775195e4f81923bc8a93d9451b963f844e59118f63147a7a","url":"https://files.pythonhosted.org/packages/50/e2/7ad17747517e4c813dca78257d6bb593466f8231baf1384bc98d92745edb/pillow-13.0.0-cp314-cp314-win_amd64.whl"},{"name":"psutil","version":"7.2.2","filename":"psutil-7.2.2-cp37-abi3-win_amd64.whl","bytes":137737,"sha256":"eb7e81434c8d223ec4a219b5fc1c47d0417b12be7ea866e24fb5ad6e84b3d988","url":"https://files.pythonhosted.org/packages/b4/90/e2159492b5426be0c1fef7acba807a03511f97c5f86b3caeda6ad92351a7/psutil-7.2.2-cp37-abi3-win_amd64.whl"},{"name":"reportlab","version":"5.1.0","filename":"reportlab-5.1.0-py3-none-any.whl","bytes":2018647,"sha256":"59fdbaec5efe437095ad1d7292ec9a271c8ca2d3ec75e889c6e61400929b90df","url":"https://files.pythonhosted.org/packages/4a/3c/bf68d44f160b44685fc714f746a954c71d0091b3dc4fd3c8670154b44841/reportlab-5.1.0-py3-none-any.whl"},{"name":"requests","version":"2.34.2","filename":"requests-2.34.2-py3-none-any.whl","bytes":73075,"sha256":"2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0","url":"https://files.pythonhosted.org/packages/a0/f4/c67b0b3f1b9245e8d266f0f112c500d50e5b4e83cb6f3b71b6528104182a/requests-2.34.2-py3-none-any.whl"},{"name":"setuptools","version":"84.2.1","filename":"setuptools-84.2.1-py3-none-any.whl","bytes":876263,"sha256":"ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2","url":"https://files.pythonhosted.org/packages/ef/55/6dc6d6bb953bdfc52519a0059592c52b6e3b8ad51cf8256dffceb55b0610/setuptools-84.2.1-py3-none-any.whl"},{"name":"typing_extensions","version":"4.16.0","filename":"typing_extensions-4.16.0-py3-none-any.whl","bytes":45571,"sha256":"481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8","url":"https://files.pythonhosted.org/packages/49/d3/b8441a820a491ddfc024b0b0cf0393375b75ea13866d9c66727e54c2fc80/typing_extensions-4.16.0-py3-none-any.whl"},{"name":"urllib3","version":"2.8.0","filename":"urllib3-2.8.0-py3-none-any.whl","bytes":135717,"sha256":"0cf3cae568d36aa9576b28dfb35f11328f1cb974ca7647d9475ebb86c75ac6e3","url":"https://files.pythonhosted.org/packages/92/9d/c4e665119135114480843e7ab388fa94d8480650450e6f8e26b70d323a4c/urllib3-2.8.0-py3-none-any.whl"},{"name":"pycparser","version":"3.12","filename":"pycparser-3.12-py3-none-any.whl","bytes":62600,"sha256":"a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e","url":"https://files.pythonhosted.org/packages/b6/ae/315bbeee126a769cbde43cf4908acb4b40408d8bf8bbf334dd7368d8dadf/pycparser-3.12-py3-none-any.whl"},{"name":"altgraph","version":"0.17.5","filename":"altgraph-0.17.5-py2.py3-none-any.whl","bytes":21228,"sha256":"f3a22400bce1b0c701683820ac4f3b159cd301acab067c51c653e06961600597","url":"https://files.pythonhosted.org/packages/a9/ba/000a1996d4308bc65120167c21241a3b205464a2e0b58deda26ae8ac21d1/altgraph-0.17.5-py2.py3-none-any.whl"},{"name":"pyinstaller-hooks-contrib","version":"2026.9","filename":"pyinstaller_hooks_contrib-2026.9-py3-none-any.whl","bytes":462931,"sha256":"fb3e67dd64122561724c48ad0366ac9e8c16e638b63bf7d85de03bf3fdbf06c3","url":"https://files.pythonhosted.org/packages/93/fe/ded0e20de0580257d97dbabb4db7ab4d96ad8ade7d41149e66308057cf52/pyinstaller_hooks_contrib-2026.9-py3-none-any.whl"},{"name":"pefile","version":"2024.8.26","filename":"pefile-2024.8.26-py3-none-any.whl","bytes":74766,"sha256":"76f8b485dcd3b1bb8166f1128d395fa3d87af26360c2358fb75b80019b957c6f","url":"https://files.pythonhosted.org/packages/54/16/12b82f791c7f50ddec566873d5bdd245baa1491bac11d15ffb98aecc8f8b/pefile-2024.8.26-py3-none-any.whl"},{"name":"pywin32-ctypes","version":"0.2.3","filename":"pywin32_ctypes-0.2.3-py3-none-any.whl","bytes":30756,"sha256":"8a1513379d709975552d202d942d9837758905c8d01eb82b8bcc30918929e7b8","url":"https://files.pythonhosted.org/packages/de/3d/8161f7711c017e01ac9f008dfddd9410dff3674334c233bde66e7ba65bbf/pywin32_ctypes-0.2.3-py3-none-any.whl"}]''')
PRIMARY16 = json.loads(r'''["PyInstaller","PyYAML","certifi","cffi","charset-normalizer","cryptography","idna","numpy","packaging","pillow","psutil","reportlab","requests","setuptools","typing_extensions","urllib3"]''')
EXPECTED_SOURCE = json.loads(r'''{"tools/build_desktop.py":"fbf8e3a6daef282d6e008d9a0a138b7b856499dee0a98d2346200db121b08b45","Install shortcuts.cmd":"c31b0c01196c3352ff1217c2946feec8f75b4494e22fdea92a8d9c330ef10bd4","tools/package_preview.py":"653f48a882d4e5472a1022f59ce1dfb2ce83e2e7bf60fd4eecded0122e44499c","test_package_preview.py":"a470d3fd60cfdb942a4847b8ffb2212a8c4eb0c04538b629a7443878ba20e4f6","test_build_environment.py":"d79349c735e7ef18e95f90c14447ae3346208658d6de28ff6dd7e9554c71282c","test_distribution_notices.py":"b855ef887ec1f6fdc73468e72e96d1b2dca049c92bb520612200a34168ab672e","test_notice_packaging.py":"1a9da46e845f6873e7f1878eea3a423755317f5b688ef5ef33a3d55d6f98cbd6","station_desktop.py":"53cea18f27ff93cb85ea5b9d791752f3badd528bb051e6935ac04852c8df9bce","station_pilot_provision.py":"4fb27c6dd0f75f3aa9ef161efc5b8bdbc47192914fc90dccac09e00fd0aa90cd","tools/pilot_installer.ps1":"82f7db85ef7fc57271ff94b9fde5a8c7c5a7b3082d15f7d7f1aace9257c82679","test_station_pilot_provision.py":"bd760173201309d0b7a3aaeb807983725d622749870c24790a0cb1207b728088","tools/windows_frozen_cli_smoke.py":"e00aff4d84bf65fae06bb178f706c44a59fc8bfc4a11b6da0cee78414fa9e6e8","test_windows_frozen_cli_smoke.py":"09727799bb1b42ed451ffe0862caf3cb997ba75ef447e64a6169016099b07f21","roca_to_square.py":"f87711c32cfbbc9fac692eb43420490852bb9f9750a434e17054ad0dec6d82dd","station_browser.py":"5f6f9587e0da609de7ace54aa76e9136c1cd94d33c9c6c8d567a3bea6fc8aadb","test_station_browser.py":"b54cb78f453c318386383ab2f319b0b74c49a391a1624ca510d1f6706d1de2c8","tools/windows_cold_restart_smoke.py":"2577396e450f392c50b9140e59a40023af41ce65ca319a0b35997d5aca08e178","test_windows_cold_restart_smoke.py":"26b300059043fb0cde312bbf7054c145f520a5a62a8b3a75a4ba2c767b245174","tools/windows_installer_shortcut_smoke.py":"529686a12b7968af0e0b01eb51d0256f0296b14953dcdd2a3f5dd5f1a0154381","test_windows_installer_shortcut_smoke.py":"1792e24e8abe8c9900096d737f67c321ce3c0b403aea92937188b9e51d8cd5a9"}''')
MAX_LOG = 16 * 1024 * 1024
MAX_ZIP = 256 * 1024 * 1024
POWERSHELL_STAGES = ('DOTSOURCE_BEGIN', 'DOTSOURCE_DONE', 'BODY_BEGIN', 'BODY_DONE')
POWERSHELL_CALL_COUNTS = json.loads(r'''{"test_package_preview.WindowsInstallerTests.test_installer_rejects_tampered_payload_before_install":1,"test_package_preview.WindowsInstallerTests.test_installer_accepts_exact_sbom_pair_and_rejects_tamper_or_extra_json":3,"test_package_preview.WindowsInstallerTests.test_installer_post_copy_hash_check_rejects_changed_copy":1,"test_package_preview.WindowsInstallerTests.test_installer_rejects_path_escape_and_nested_unlisted_data":2,"test_package_preview.WindowsInstallerTests.test_junction_payload_rejected_without_following_target":2,"test_package_preview.WindowsInstallerTests.test_unique_profiles_ports_start_stop_and_preserved_shortcuts":1,"test_package_preview.WindowsInstallerTests.test_port_selection_skips_active_and_reserved_ports":1,"test_notice_packaging.ReviewedNoticePackagingTests.test_windows_installer_accepts_the_exact_source_bound_notice_payload":1,"test_notice_packaging.ReviewedNoticePackagingTests.test_windows_installer_does_not_let_a_forged_hash_map_relabel_notice_changes":2,"test_notice_packaging.ReviewedNoticePackagingTests.test_windows_installer_rejects_encrypted_intake_and_receiving_journals_even_in_hash_map":2,"test_station_pilot_provision.PilotInstallerProvisioningTests.test_bootstrap_failure_cannot_publish_launchers_or_install_receipt":1,"test_station_pilot_provision.PilotInstallerProvisioningTests.test_wrong_profile_completion_cannot_publish_launchers_or_receipt":1,"test_station_pilot_provision.PilotInstallerProvisioningTests.test_genuine_ready_report_matches_actual_installer_validator":1,"test_windows_cold_restart_smoke.ColdRestartControlValidationTests.test_exact_provider_script_parses_in_real_stock_powershell_without_execution":1}''')

class LaneFailure(RuntimeError):
    pass

def require(value, code):
    if not value:
        raise LaneFailure(code)

def sha(path, limit=256 * 1024 * 1024):
    before = Path(path).lstat()
    require(stat.S_ISREG(before.st_mode) and not before.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            and before.st_size <= limit, 'HASH_REGULAR_BOUNDED_FILE_REQUIRED')
    digest, count = hashlib.sha256(), 0
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            count += len(chunk)
            require(count <= limit, 'HASH_READ_BOUND_EXCEEDED')
            digest.update(chunk)
    after = Path(path).lstat()
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    require(count == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields),
            'HASH_FILE_BOOKENDS_CHANGED')
    return digest.hexdigest()

def regular(path, directory=False):
    info = Path(path).lstat()
    require(not stat.S_ISLNK(info.st_mode)
            and not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)),
            'REGULAR_NONREPARSE_PATH_REQUIRED')
    return info

def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')
    require(len(raw) <= 4 * 1024 * 1024, 'EVIDENCE_JSON_BOUND')
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def powershell_call_evidence(evidence, report, complete=False):
    path = evidence / 'windows-powershell-calls.jsonl'
    require(regular(path).st_size <= 32768, 'POWERSHELL_CALL_EVIDENCE_BOUND')
    raw = path.read_bytes()
    digest_value = hashlib.sha256(raw).hexdigest()
    require(len(raw) <= 32768 and digest_value == sha(path, 32768),
            'POWERSHELL_CALL_EVIDENCE_READBACK')
    require(not raw or raw.endswith(b'\n'), 'COMPLETE_POWERSHELL_RECEIPT_LINES')
    lines = raw.decode('utf-8', errors='strict').splitlines()
    require(len(lines) <= 20 and all(0 < len(line.encode('utf-8')) <= 2048 for line in lines),
            'POWERSHELL_RECEIPT_COUNT_BOUND')
    rows, counts = [], {}
    keys = {'case_id', 'call_ordinal', 'timeout_seconds', 'elapsed_seconds', 'status',
            'error_type', 'returncode', 'stdout_bytes', 'stdout_sha256', 'stdout_representation',
            'stderr_bytes', 'stderr_sha256', 'stderr_representation', 'stages'}
    for line in lines:
        row = json.loads(line)
        require(type(row) is dict and set(row) == keys
                and row['case_id'] in POWERSHELL_CALL_COUNTS
                and type(row['call_ordinal']) is int
                and row['call_ordinal'] == counts.get(row['case_id'], 0) + 1
                and row['call_ordinal'] <= POWERSHELL_CALL_COUNTS[row['case_id']]
                and type(row['timeout_seconds']) is int and row['timeout_seconds'] == 60
                and type(row['elapsed_seconds']) in (int, float) and 0 <= row['elapsed_seconds'] <= 3900
                and row['status'] in ('completed', 'timeout', 'error')
                and type(row['stages']) is list
                and row['stages'] == list(POWERSHELL_STAGES[:len(row['stages'])]),
                'CLOSED_ORDERED_POWERSHELL_CALL_RECEIPT')
        if row['status'] == 'completed':
            require(row['error_type'] is None and type(row['returncode']) is int
                    and -(2 ** 31) <= row['returncode'] < 2 ** 32,
                    'ACTUAL_POWERSHELL_COMPLETION_REQUIRED')
        else:
            require(row['returncode'] is None
                    and row['error_type'] in (('TimeoutExpired',) if row['status'] == 'timeout'
                                             else ('OSError', 'OtherException')),
                    'TYPED_POWERSHELL_ADVERSE_OUTCOME_REQUIRED')
        for name in ('stdout', 'stderr'):
            size, fingerprint, representation = (row[name + suffix]
                for suffix in ('_bytes', '_sha256', '_representation'))
            require((representation == 'UNAVAILABLE' and size is None and fingerprint is None)
                    or (representation in ('CAPTURED_BYTES', 'CAPTURED_TEXT_UTF8')
                        and type(size) is int and 0 <= size <= MAX_LOG
                        and type(fingerprint) is str and re.fullmatch(r'[a-f0-9]{64}', fingerprint)),
                    'SANITIZED_POWERSHELL_STREAM_FACTS_REQUIRED')
        counts[row['case_id']] = row['call_ordinal']
        rows.append(row)
    value = {'format': 'stock-and-sleeve:windows-powershell-call-evidence:v1',
             'filename': path.name, 'bytes': len(raw), 'sha256': digest_value,
             'expected_calls': 20, 'actual_calls': len(rows), 'case_call_counts': counts,
             'timeout_calls': sum(row['status'] == 'timeout' for row in rows),
             'error_calls': sum(row['status'] == 'error' for row in rows),
             'complete': False}
    report['powershell_call_evidence'] = value
    if complete:
        require(counts == POWERSHELL_CALL_COUNTS and len(rows) == 20
                and all(row['status'] == 'completed'
                        and row['stages'] == list(POWERSHELL_STAGES[:4 if row['returncode'] == 0 else 3])
                        for row in rows), 'ALL20_POWERSHELL_CALL_RECEIPTS_REQUIRED')
        value['complete'] = True

def normalized(name):
    return re.sub(r'[-_.]+', '-', name).lower()

def snapshot():
    rows = {}
    for path in sorted(ROOT.rglob('*')):
        relative = path.relative_to(ROOT)
        if relative.parts[0] in ('.git', 'build'):
            continue
        info = regular(path, directory=path.is_dir())
        if path.is_file():
            require(len(rows) < 2048 and info.st_size <= 16 * 1024 * 1024, 'SOURCE_SNAPSHOT_BOUND')
            rows[relative.as_posix()] = {'bytes': info.st_size, 'sha256': sha(path)}
    return rows

def tool_environment(work):
    from tools.build_desktop import windows_directory
    system = windows_directory()
    regular(system, directory=True)
    require((system / 'System32' / 'cmd.exe').is_file(), 'WINDOWS_SYSTEM_DIRECTORY_REQUIRED')
    # Keep genuine managed-VM common-data paths available to Windows path
    # expansion. These are not redirected into the checkout or the private work.
    require(re.fullmatch(r'[A-Za-z]:', system.drive), 'LOCAL_WINDOWS_SYSTEM_DRIVE_REQUIRED')
    common_paths = []
    for name in ('ProgramData', 'ALLUSERSPROFILE'):
        raw = os.environ.get(name)
        require(type(raw) is str and raw == raw.strip() and '%' not in raw,
                'STANDARD_WINDOWS_COMMON_DATA_REQUIRED')
        candidate = Path(raw)
        require(candidate.is_absolute() and re.fullmatch(r'[A-Za-z]:', candidate.drive)
                and '..' not in candidate.parts, 'LOCAL_WINDOWS_COMMON_DATA_REQUIRED')
        for ancestor in (candidate, *candidate.parents):
            regular(ancestor, directory=True)
        common_paths.append(candidate.resolve(strict=True))
    common = common_paths[0]
    require(common == common_paths[1]
            and not common.is_relative_to(ROOT) and not ROOT.is_relative_to(common)
            and not common.is_relative_to(work) and not work.is_relative_to(common),
            'STANDARD_COMMON_DATA_OUTSIDE_SOURCE_AND_WORK_REQUIRED')
    profile = work / 'tool-profile'
    for directory in (profile, profile / 'AppData' / 'Roaming',
                      profile / 'AppData' / 'Local', work / 'tmp'):
        directory.mkdir(parents=True, exist_ok=True)
        regular(directory, directory=True)
    base = Path(sys.base_prefix).resolve(strict=True)
    return {'SystemRoot': str(system), 'WINDIR': str(system),
            'SystemDrive': system.drive, 'ProgramData': str(common), 'ALLUSERSPROFILE': str(common),
            'COMSPEC': str(system / 'System32' / 'cmd.exe'),
            'PATH': os.pathsep.join((str(base), str(base / 'Scripts'), str(system / 'System32'),
                                    str(system), str(system / 'System32' / 'WindowsPowerShell' / 'v1.0'))),
            'TEMP': str(work / 'tmp'), 'TMP': str(work / 'tmp'),
            'USERPROFILE': str(profile), 'HOME': str(profile),
            'APPDATA': str(profile / 'AppData' / 'Roaming'),
            'LOCALAPPDATA': str(profile / 'AppData' / 'Local'),
            'PYTHONNOUSERSITE': '1', 'PYTHONUTF8': '1', 'PYTHONDONTWRITEBYTECODE': '1'}

FROZEN_CLI_SAFE_CODES = frozenset(["DUPLICATE_JSON_KEY","STRICT_JSON_REQUIRED","CANONICAL_UUID_REQUIRED","NORMAL_OWNED_PATH_REQUIRED","EXPLICIT_LOCAL_ABSOLUTE_PATH_REQUIRED","FILE_READ_BOUND","FILE_READ_BOOKEND_CHANGED","DIRECTORY_COUNT_BOUND","FILE_COUNT_OR_SIZE_BOUND","TOTAL_BYTE_BOUND","TREE_OWNER_CHANGED","EXACT_GENUINE_COMPLETION_REPORT_REQUIRED","EXACT_NEW_PROFILE_POLICY_REQUIRED","PROFILE_POLICY_DIGEST_REQUIRED","UTC_PROFILE_CREATION_REQUIRED","DURABLE_NEW_READY_UNBOUND_PROTOCOL_REQUIRED","DURABLE_SIGNED_OUT_ENVELOPE_REQUIRED","DURABLE_INITIAL_INTENT_REQUIRED","REAL_WINDOWS_DP1_VAULT_REQUIRED","REAL_DPAPI_READ_REQUIRED","DPAPI_PLAINTEXT_BOUND","GENUINE_CLI_WAIT_TIMEOUT","MANAGED_WINDOWS_ONLY","EXACT_VERIFIED_BUILD_ID_REQUIRED","VERIFIED_FULL_PROGRAM_HASH_MAP_REQUIRED","GENUINE_PROGRAM_NAME_REQUIRED","NEW_OWNED_SMOKE_ROOT_REQUIRED","ACTUAL_PROGRAM_MATCHES_VERIFIED_PACKAGE_REQUIRED","PROGRAM_BUILD_ID_BINDING_REQUIRED","REVIEWED_CLOSED_ENVIRONMENT_REQUIRED","NEW_PROFILE_LEAF_REQUIRED","GENUINE_NEW_PROFILE_CLI_MUST_SUCCEED","SMOKE_ROOT_OWNER_CHANGED","EXISTING_PROFILE_CLI_MUST_REFUSE","REFUSAL_MUST_PRESERVE_EXACT_PROFILE","COMPILED_PROGRAM_BOOKENDS_CHANGED"])

def frozen_cli_process_projection(rows, complete=False):
    require(type(rows) is list and len(rows) <= 2, 'BOUNDED_FROZEN_CLI_PROCESS_ROWS')
    result = []
    phases = ('fresh-profile', 'existing-profile-refusal')
    for index, row in enumerate(rows):
        require(type(row) is dict and row.get('phase') == phases[index],
                'FIXED_FROZEN_CLI_PHASE_ORDER')
        pid, status = row.get('pid'), row.get('returncode')
        require((pid is None or type(pid) is int and 0 < pid <= 0xFFFFFFFF)
                and (status is None or type(status) is int and -0x80000000 <= status <= 0xFFFFFFFF)
                and all(type(row.get(key)) is bool for key in (
                    'wait_completed', 'timeout', 'direct_child_kill_requested'))
                and row.get('descendant_census') == 'NOT_OBSERVED',
                'SAFE_FROZEN_CLI_PROCESS_SCALARS')
        start, finish = row.get('started'), row.get('finished')
        require(type(start) in (int, float) and type(finish) in (int, float)
                and math.isfinite(start) and math.isfinite(finish)
                and 0 <= start <= finish, 'FINITE_FROZEN_CLI_PROCESS_TIMES')
        if complete:
            require(pid is not None and row['wait_completed'] is True
                    and row['timeout'] is False and row['direct_child_kill_requested'] is False
                    and status == (0 if index == 0 else 1), 'BOTH_ORIGINAL_FROZEN_CLI_TERMINALS')
        result.append({'phase': phases[index], 'pid': pid, 'returncode': status,
            'wait_completed': row['wait_completed'], 'timeout': row['timeout'],
            'direct_child_kill_requested': row['direct_child_kill_requested'],
            'started': start, 'finished': finish, 'elapsed_seconds': finish - start,
            'descendant_census': 'NOT_OBSERVED'})
    require(not complete or len(result) == 2, 'EXACTLY_TWO_FROZEN_CLI_TERMINALS')
    return result

def frozen_cli_acceptance(program, files, archive_sha, environment, work, evidence, report):
    """Project only bounded known fields; never export generic exception text."""
    started, error_type = time.monotonic(), None
    receipt = {'format': 'stock-and-sleeve:managed-frozen-cli-receipt:v1',
        'successful': False, 'safe_code': 'FROZEN_CLI_CONTROL_FAILED',
        'expected_direct_compiled_invocations': 2, 'processes': [],
        'program_archive_sha256': archive_sha, 'normal_app_or_browser_launch_requested': False,
        'cleanup': 'NOT_PERFORMED_OWNED_PROFILE_PRESERVED',
        'complete_process_census': False}
    try:
        from tools.windows_frozen_cli_smoke import (
            FrozenCLISmokeError, run_genuine_frozen_cli_smoke)
        error_type = FrozenCLISmokeError
        full_map = {name: sha(path) for name, path in files.items()}
        metadata = program / '_internal' / 'desktop_build.json'
        require(regular(metadata).st_size <= 512 * 1024, 'FROZEN_BUILD_METADATA_BOUND')
        build = json.loads(metadata.read_text(encoding='utf-8'))
        require(type(build) is dict and type(build.get('build_id')) is str
                and re.fullmatch(r'[a-f0-9]{64}', build['build_id']),
                'FROZEN_COMPILED_BUILD_ID_REQUIRED')
        result = run_genuine_frozen_cli_smoke(program / 'StockAndSleeve.exe', full_map,
            build['build_id'], work / 'genuine-frozen-cli-smoke', environment)
        require(type(result) is dict and set(result) == {'format', 'build_id', 'processes',
            'durable', 'program_file_count', 'profile_files', 'fresh_profile_cli_passed',
            'existing_profile_refused_unchanged', 'program_bookends_unchanged',
            'normal_app_or_browser_launched', 'dpapi_plaintext_exported', 'cleanup'},
            'CLOSED_FROZEN_CLI_RESULT_SCHEMA')
        projection = {'protocol_state': 'READY', 'protocol_epoch': 1, 'auth_phase': 'SIGNED_OUT',
            'auth_generation': 0, 'session_present': False, 'store_bound': False}
        require(result['format'] == 'stock-and-sleeve:genuine-frozen-cli-smoke:v1'
                and result['build_id'] == build['build_id']
                and json.dumps(result['durable'], sort_keys=True, allow_nan=False)
                    == json.dumps(projection, sort_keys=True, allow_nan=False)
                and type(result['program_file_count']) is int
                and result['program_file_count'] == len(full_map)
                and all(result[key] is True for key in ('fresh_profile_cli_passed',
                    'existing_profile_refused_unchanged', 'program_bookends_unchanged'))
                and result['normal_app_or_browser_launched'] is False
                and result['dpapi_plaintext_exported'] is False
                and result['cleanup'] == 'NOT_PERFORMED_PRESERVED',
                'GENUINE_FROZEN_CLI_ALL_ASSERTIONS_REQUIRED')
        profile_files = result['profile_files']
        require(type(profile_files) is dict and 1 <= len(profile_files) <= 64,
                'FROZEN_PROFILE_INVENTORY_BOUND')
        total = 0
        for name, item in profile_files.items():
            require(type(name) is str and len(name) <= 240
                    and re.fullmatch(r'[A-Za-z0-9_. /-]+', name)
                    and not name.startswith('/') and '..' not in name.split('/')
                    and type(item) is dict and set(item) == {'bytes', 'sha256'}
                    and type(item['bytes']) is int and 0 <= item['bytes'] <= 16 * 1024 * 1024
                    and type(item['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}', item['sha256']),
                    'SAFE_FROZEN_PROFILE_INVENTORY')
            total += item['bytes']
        require(total <= 32 * 1024 * 1024, 'FROZEN_PROFILE_TOTAL_BOUND')
        receipt.update(successful=True, safe_code='PASS',
            processes=frozen_cli_process_projection(result['processes'], complete=True),
            build_id=build['build_id'], program_file_count=len(full_map),
            program_map_sha256=hashlib.sha256(json.dumps(full_map, sort_keys=True,
                separators=(',', ':')).encode('utf-8')).hexdigest(),
            durable=projection, profile_file_count=len(profile_files), profile_total_bytes=total,
            profile_inventory_sha256=hashlib.sha256(json.dumps(profile_files, sort_keys=True,
                separators=(',', ':')).encode('utf-8')).hexdigest(),
            fresh_profile_cli_passed=True, existing_profile_refused_unchanged=True,
            program_bookends_unchanged=True, dpapi_plaintext_exported=False)
    except BaseException as error:
        # Generic OSError/ctypes/path exceptions may embed paths/data. Do not
        # stringify them, serialize args/locals, or publish a traceback here.
        if error_type is not None and type(error) is error_type:
            code = error.code
            if type(code) is str and code in FROZEN_CLI_SAFE_CODES:
                receipt['safe_code'] = code
            try:
                facts = error.evidence
                if type(facts) is dict and set(facts) == {'processes'}:
                    receipt['processes'] = frozen_cli_process_projection(facts['processes'])
            except BaseException:
                receipt['processes'] = []
        elif type(error) is LaneFailure:
            receipt['safe_code'] = 'FROZEN_CLI_CONTROL_GUARD_FAILED'
    receipt['started'] = started
    receipt['finished'] = time.monotonic()
    receipt['elapsed_seconds'] = receipt['finished'] - started
    require(len(json.dumps(receipt, allow_nan=False).encode('utf-8')) <= 16 * 1024,
            'FROZEN_CLI_RECEIPT_BOUND')
    path = evidence / 'frozen-cli-smoke.json'
    save(path, receipt)
    report['frozen_cli_smoke'] = {'successful': receipt['successful'],
        'safe_code': receipt['safe_code'], 'expected_direct_compiled_invocations': 2,
        'receipt_bytes': regular(path).st_size, 'receipt_sha256': sha(path),
        'normal_app_or_browser_launch_requested': False, 'complete_process_census': False}
    require(receipt['successful'] is True, 'GENUINE_FROZEN_CLI_SMOKE_FAILED')


def normal_cold_acceptance(interpreter, program, files, environment, work, evidence, report):
    """The only venv control entry; child diagnostics are fixed/sanitized."""
    control = work / 'normal-cold-control'
    require(not os.path.lexists(control), 'FRESH_NORMAL_COLD_CONTROL_DIRECTORY_REQUIRED')
    control.mkdir()
    regular(control, directory=True)
    roots = {}
    for name in ('PROGRAMFILES', 'PROGRAMFILES(X86)'):
        raw = os.environ.get(name)
        require(type(raw) is str and raw == raw.strip() and '%' not in raw,
                'GENUINE_PROGRAMFILES_REQUIRED')
        path = Path(raw)
        require(path.is_absolute() and re.fullmatch(r'[A-Za-z]:', path.drive)
            and '..' not in path.parts and path == path.resolve(strict=True),
            'CANONICAL_PROGRAMFILES_REQUIRED')
        for ancestor in (path, *path.parents):
            regular(ancestor, directory=True)
        require(not path.is_relative_to(ROOT) and not path.is_relative_to(work),
                'STANDARD_PROGRAMFILES_OUTSIDE_SOURCE_AND_WORK_REQUIRED')
        roots[name] = str(path)
    metadata = program / '_internal' / 'desktop_build.json'
    require(regular(metadata).st_size <= 512 * 1024, 'NORMAL_BUILD_METADATA_BOUND')
    build = json.loads(metadata.read_text(encoding='utf-8'))
    require(type(build) is dict and type(build.get('build_id')) is str
            and re.fullmatch('[a-f0-9]{64}', build['build_id']),
            'ACTUAL_NORMAL_COMPILED_BUILD_ID_REQUIRED')
    prior = evidence / 'frozen-cli-smoke.json'
    require(report['frozen_cli_smoke']['successful'] is True
        and sha(prior) == report['frozen_cli_smoke']['receipt_sha256'],
        'PRECEDING_GENUINE_CLI_PASS_REQUIRED')
    data = {'format': 'stock-and-sleeve:managed-normal-cold-input:v1',
        'program_directory': str(program),
        'program_hashes': {name: sha(path) for name, path in files.items()},
        'build_id': build['build_id'],
        'profile_path': str(work / 'genuine-frozen-cli-smoke' / 'new-profile'),
        'cli_receipt_path': str(prior), 'cli_receipt_sha256': sha(prior),
        'closed_environment': environment, 'standard_program_directories': roots,
        'project_root': str(ROOT), 'interpreter': str(interpreter),
        'output_directory': str(evidence),
        'control_source_sha256': EXPECTED_SOURCE['tools/windows_cold_restart_smoke.py']}
    descriptor = control / 'input.private.json'
    save(descriptor, data)
    require(regular(descriptor).st_size <= 512 * 1024, 'BOUNDED_NORMAL_COLD_INPUT_REQUIRED')
    child_environment = dict(environment, SS_MANAGED_COLD_INPUT=str(descriptor),
        SS_MANAGED_COLD_INPUT_SHA256=sha(descriptor))
    # No PYTHONPATH/PYTHONHOME, user-site or injected package search path. The
    # reviewed venv resolves this ordinary -m entry from exact ROOT.
    value = None
    try:
        wrapper('normal-cold-control',
            [str(interpreter), '-B', '-m', 'tools.windows_cold_restart_smoke'],
            child_environment, work, evidence, report, 600, sanitized_json=True)
    finally:
        path = evidence / 'normal-cold-control.json'
        if path.exists():
            require(regular(path).st_size <= 32768, 'BOUNDED_NORMAL_COLD_RECEIPT_REQUIRED')
            value = json.loads(path.read_text(encoding='utf-8'))
            require(type(value) is dict and set(value) == {
                'format', 'successful', 'safe_code', 'metadata_process', 'provider', 'normal',
                'complete_process_census', 'owned_work_preserved', 'private_URL_token_or_payload_exported',
                'diagnostic', 'os_powershell_provider'}
                and value['format'] == 'stock-and-sleeve:managed-normal-cold-control:v1'
                and type(value['successful']) is bool and type(value['safe_code']) is str
                and re.fullmatch('[A-Z][A-Z0-9_]{1,120}', value['safe_code']),
                'CLOSED_NORMAL_CONTROL_RECEIPT_REQUIRED')
            from tools.windows_cold_restart_smoke import (
                validate_control_diagnostic, validate_stock_os_provider)
            diagnostic = validate_control_diagnostic(value['diagnostic'], value['successful'])
            os_provider = validate_stock_os_provider(value['os_powershell_provider'], value['successful'])
            report['normal_cold_smoke'] = {'successful': value['successful'],
                'safe_code': value['safe_code'], 'diagnostic': diagnostic,
                'os_powershell_provider': os_provider,
                'receipt_bytes': regular(path).st_size,
                'receipt_sha256': sha(path), 'expected_normal_compiled_invocations': 2,
                'expected_metadata_only_powershell_children': 1,
                'complete_process_census': False}
    selected = report['wrappers'][-1]
    require(type(value) is dict and selected['phase'] == 'normal-cold-control'
        and selected.get('stdout_closed_schema') is True
        and selected.get('stdout_projection') == {
            'successful': value['successful'], 'safe_code': value['safe_code']},
        'NORMAL_COLD_STDOUT_AND_SELECTED_RECEIPT_MUST_AGREE')
    require(value['successful'] is True and value['safe_code'] == 'PASS'
        and type(value['normal']) is dict and value['normal'].get('successful') is True
        and value['normal'].get('normal_starts_requested') == 2
        and type(value['provider']) is dict and value['provider'].get('successful') is True,
        'GENUINE_NORMAL_COLD_RESTART_SMOKE_REQUIRED')

def installer_shortcut_acceptance(interpreter, archive, archive_sha, program, files,
                                  environment, work, evidence, report):
    """Future managed role only: real default-user installer and Desktop link.

    The existing CLI/normal checks must finish first. No replacement installer,
    synthetic profile or direct EXE launch substitutes for the generated link.
    """
    control = work / 'installer-shortcut-control'
    require(not os.path.lexists(control), 'FRESH_INSTALLER_CONTROL_DIRECTORY_REQUIRED')
    control.mkdir()
    regular(control, directory=True)
    actual = dict(environment)
    for name in ('USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)'):
        raw = os.environ.get(name)
        require(type(raw) is str and raw == raw.strip() and '%' not in raw,
                'ACTUAL_DEFAULT_USER_PATH_REQUIRED')
        path = Path(raw)
        require(path.is_absolute() and re.fullmatch(r'[A-Za-z]:', path.drive)
                and '..' not in path.parts and path == path.resolve(strict=True),
                'ACTUAL_DEFAULT_USER_CANONICAL_PATH_REQUIRED')
        for ancestor in (path, *path.parents):
            regular(ancestor, directory=True)
        require(not path.is_relative_to(ROOT) and not path.is_relative_to(work),
                'ACTUAL_USER_PATH_OUTSIDE_SOURCE_AND_WORK_REQUIRED')
        actual[name] = str(path)
    actual['HOME'] = actual['USERPROFILE']
    system = Path(actual['SystemRoot'])
    actual['PATH'] = os.pathsep.join(str(path) for path in (
        system / 'System32', system / 'System32/WindowsPowerShell/v1.0',
        system / 'System32/Wbem'))
    metadata = program / '_internal' / 'desktop_build.json'
    require(regular(metadata).st_size <= 512 * 1024, 'INSTALLER_BUILD_METADATA_BOUND')
    build = json.loads(metadata.read_text(encoding='utf-8'))
    require(type(build) is dict and type(build.get('build_id')) is str
            and re.fullmatch('[a-f0-9]{64}', build['build_id']),
            'ACTUAL_INSTALLER_BUILD_ID_REQUIRED')
    prior = evidence / 'normal-cold-control.json'
    require(report['normal_cold_smoke']['successful'] is True
            and sha(prior) == report['normal_cold_smoke']['receipt_sha256'],
            'PRECEDING_NORMAL_COLD_PASS_REQUIRED')
    data = {'format': 'stock-and-sleeve:managed-installer-shortcut-input:v1',
        'archive': str(archive), 'archive_sha256': archive_sha,
        'program_hashes': {name: sha(path) for name, path in files.items()},
        'build_id': build['build_id'], 'actual_user_environment': actual,
        'project_root': str(ROOT), 'interpreter': str(interpreter),
        'output_directory': str(evidence),
        'control_source_sha256': sha(ROOT / 'tools/windows_installer_shortcut_smoke.py'),
        'preceding_normal_receipt_sha256': sha(prior)}
    descriptor = control / 'input.json'
    save(descriptor, data)
    require(regular(descriptor).st_size <= 512 * 1024, 'BOUNDED_INSTALLER_INPUT_REQUIRED')
    child_environment = dict(environment, SS_MANAGED_INSTALLER_INPUT=str(descriptor),
        SS_MANAGED_INSTALLER_INPUT_SHA256=sha(descriptor))
    failure = None
    try:
        wrapper('installer-shortcut-control',
            [str(interpreter), '-B', '-m', 'tools.windows_installer_shortcut_smoke'],
            child_environment, work, evidence, report, 600, sanitized_json=True)
    except BaseException as error:
        failure = error
    value = None
    try:
        path = evidence / 'installer-shortcut-control.json'
        require(path.exists() and regular(path).st_size <= 65536,
                'BOUNDED_INSTALLER_SHORTCUT_RECEIPT_REQUIRED')
        from tools.windows_frozen_cli_smoke import _json as strict_json
        from tools import windows_installer_shortcut_smoke as installed
        value = strict_json(path.read_bytes())
        keys = {'format', 'successful', 'safe_code', 'diagnostic', 'processes',
            'stock_os_images', 'provider', 'metadata_process', 'os_powershell_provider',
            'installer', 'shortcuts', 'shortcut_activation', 'installed_runtime', 'bookends',
            'complete_process_census', 'loaded_native_ABI_or_signing_accepted',
            'rendered_DOM_or_human_GUI_accepted', 'standard_user_entitlement_accepted',
            'live_provider_or_commerce_accepted', 'owned_installation_preserved',
            'private_URL_token_path_or_exception_exported', 'failure_cleanup'}
        require(type(value) is dict and keys <= set(value) <= keys | {'build_id'}
                and value['format'] == installed.FORMAT and type(value['successful']) is bool
                and type(value['safe_code']) is str
                and value['safe_code'] in installed.SAFE_CODES | {'PASS'},
                'CLOSED_INSTALLER_SHORTCUT_RECEIPT_REQUIRED')
        diagnostic = value['diagnostic']
        classes = set(installed.ERROR_TYPES.values()) | {
            'InstallerShortcutError', 'ColdRestartSmokeError', 'FrozenCLISmokeError', 'OtherException'}
        require(type(diagnostic) is dict and set(diagnostic) == {
                'last_entered_stage', 'exception_class', 'raw_exception_or_private_value_exported'}
                and type(diagnostic['last_entered_stage']) is str
                and diagnostic['last_entered_stage'] in installed.STAGES
                and (diagnostic['exception_class'] is None or
                     type(diagnostic['exception_class']) is str and diagnostic['exception_class'] in classes)
                and diagnostic['raw_exception_or_private_value_exported'] is False,
                'CLOSED_INSTALLER_DIAGNOSTIC_REQUIRED')
        require(all(value[name] is False for name in (
                'complete_process_census', 'loaded_native_ABI_or_signing_accepted',
                'rendered_DOM_or_human_GUI_accepted', 'standard_user_entitlement_accepted',
                'live_provider_or_commerce_accepted', 'private_URL_token_path_or_exception_exported'))
                and value['owned_installation_preserved'] is True,
                'INSTALLER_SCOPE_AND_PRIVACY_LIMITS_REQUIRED')
        report['installer_shortcut_smoke'] = {'successful': value['successful'],
            'safe_code': value['safe_code'], 'diagnostic': diagnostic,
            'receipt_bytes': regular(path).st_size, 'receipt_sha256': sha(path),
            'expected_real_installer_requests': 1, 'expected_desktop_link_activations': 1,
            'expected_actual_shortcut_links': 4,
            'complete_process_census': False, 'signing_or_customer_release_accepted': False}
    except BaseException:
        if failure is not None:
            raise failure
        raise
    if failure is not None:
        raise failure
    selected = report['wrappers'][-1]
    require(selected['phase'] == 'installer-shortcut-control'
            and selected.get('stdout_closed_schema') is True
            and selected.get('stdout_projection') == {
                'successful': value['successful'], 'safe_code': value['safe_code']},
            'INSTALLER_STDOUT_AND_SELECTED_RECEIPT_MUST_AGREE')
    runtime, links, activation = value['installed_runtime'], value['shortcuts'], value['shortcut_activation']
    require(value['successful'] is True and value['safe_code'] == 'PASS'
            and value.get('build_id') == build['build_id']
            and diagnostic == {'last_entered_stage': 'FINAL_RECEIPT', 'exception_class': None,
                               'raw_exception_or_private_value_exported': False}
            and type(value['installer']) is dict
            and value['installer'] == {'requested_count': 1, 'original_cmd_exit_zero': True}
            and type(value['installer']['requested_count']) is int
            and type(links) is dict and type(links.get('actual_known_folder_links')) is int
            and links['actual_known_folder_links'] == 4
            and type(links.get('actual_desktop_links')) is int and links['actual_desktop_links'] == 2
            and type(links.get('actual_start_menu_links')) is int and links['actual_start_menu_links'] == 2
            and links.get('all_target_arguments_workdir_icon_description_verified') is True
            and links.get('semantic_bookends_equal') is True
            and type(activation) is dict and activation.get('requested') is True
            and type(activation.get('requested_count')) is int and activation['requested_count'] == 1
            and activation.get('native_function') == 'ShellExecuteExW' and activation.get('verb') == 'open'
            and activation.get('api_success') is True
            and type(activation.get('returned_process_handle')) is bool
            and type(runtime) is dict and all(runtime.get(name) is True for name in (
                'successful', 'image_verified', 'actual_listener_owner_verified', 'actual_signed_out_setup',
                'dedicated_profile_arguments_verified', 'shutdown_http202', 'runtime_removed',
                'listener_closed', 'observed_browser_members_exited', 'durable_profile_unchanged'))
            and type(runtime.get('owned_visible_windows')) is int and runtime['owned_visible_windows'] > 0
            and type(runtime.get('original_process_waits')) is list
            and 1 <= len(runtime['original_process_waits']) <= 2
            and type(runtime.get('opened_original_process_handles')) is int
            and runtime['opened_original_process_handles'] == len(runtime['original_process_waits'])
            and type(runtime.get('pid')) is int and runtime['pid'] > 0
            and type(runtime.get('app_root_pid')) is int and runtime['app_root_pid'] > 0
            and all(type(row) is dict and type(row.get('pid')) is int and row['pid'] > 0
                    and row.get('wait_completed') is True and type(row.get('returncode')) is int
                    and row['returncode'] == 0 for row in runtime['original_process_waits'])
            and len({row['pid'] for row in runtime['original_process_waits']}) == len(runtime['original_process_waits'])
            and {row['pid'] for row in runtime['original_process_waits']} == {runtime['pid'], runtime['app_root_pid']}
            and type(value['bookends']) is dict and set(value['bookends']) == {
                'program_unchanged', 'install_record_unchanged', 'launchers_unchanged',
                'links_raw_unchanged', 'stock_os_images_unchanged'}
            and all(item is True for item in value['bookends'].values()),
            'GENUINE_INSTALLER_DESKTOP_LINK_JOURNEY_REQUIRED')
    processes = value['processes']
    require(type(processes) is list and len(processes) == 4
            and [row.get('phase') for row in processes if type(row) is dict] == [
                'known-folders', 'genuine-shipped-installer-cmd', 'links-before', 'links-after']
            and all(type(row.get('pid_from_Popen')) is int and row['pid_from_Popen'] > 0
                    and row.get('wait_completed') is True and row.get('timeout') is False
                    and row.get('direct_child_kill_requested') is False
                    and type(row.get('returncode')) is int and row['returncode'] == 0
                    for row in processes),
            'EXACT_FOUR_ORIGINAL_INSTALLER_CONTROL_CHILDREN_REQUIRED')
    if activation.get('returned_process_handle') is True:
        require(activation.get('returned_handle_wait_completed') is True
                and type(activation.get('returned_handle_exit_code')) is int
                and activation['returned_handle_exit_code'] == 0,
                'ORIGINAL_RETURNED_SHELL_HANDLE_ZERO_REQUIRED')
    from tools.windows_cold_restart_smoke import validate_stock_os_provider, validate_provider_metadata
    validate_stock_os_provider(value['os_powershell_provider'], True)
    provider, process = value['provider'], value['metadata_process']
    require(type(provider) is dict and type(process) is dict
            and process.get('wait_completed') is True and process.get('timeout') is False
            and type(process.get('returncode')) is int and process['returncode'] == 0,
            'INSTALLER_ORIGINAL_PROVIDER_CHILD_ZERO_REQUIRED')
    validate_provider_metadata(provider, provider['bytes'], provider['sha256'])


def wrapper(name, command, environment, work, evidence, report, timeout, sanitized_json=False):
    log, start = work / (name + '.private-log'), time.monotonic()
    row = {'phase': name, 'pid_from_Popen': None, 'raw_returncode': None,
           'wait_completed': False, 'termination_requested': False,
           'timeout_or_log_bound': False, 'complete_process_census': False,
           'descendant_cleanup': 'NOT_OBSERVED'}
    report['wrappers'].append(row)
    with log.open('xb') as output:
        process = subprocess.Popen(command, cwd=ROOT, env=environment, stdin=subprocess.DEVNULL,
            stdout=output, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
        row['pid_from_Popen'] = process.pid
        while process.poll() is None:
            if time.monotonic() - start > timeout or log.stat().st_size > MAX_LOG:
                row['timeout_or_log_bound'] = row['termination_requested'] = True
                process.terminate()
                break
            time.sleep(0.2)
        try:
            row['raw_returncode'] = process.wait(timeout=30)
            row['wait_completed'] = True
        except subprocess.TimeoutExpired:
            process.kill()
            row['raw_returncode'] = process.wait(timeout=30)
            row['wait_completed'] = row['timeout_or_log_bound'] = True
    row.update(elapsed_seconds=time.monotonic() - start,
               log_bytes=regular(log).st_size, log_sha256=sha(log, MAX_LOG))
    require(row['log_bytes'] <= MAX_LOG, 'WRAPPER_LOG_BOUND_EXCEEDED')
    if sanitized_json:
        # An import/OS failure could print a private traceback before managed
        # main is reached. Keep that original only in owned work; never export it.
        projected = {'successful': False, 'safe_code': 'COLD_CONTROL_LOG_NOT_CLOSED_SCHEMA'}
        closed_schema = False
        try:
            from tools.windows_frozen_cli_smoke import _json as strict_json
            value = strict_json(log.read_bytes())
            if (type(value) is dict and set(value) == {'successful', 'safe_code'}
                    and type(value['successful']) is bool and type(value['safe_code']) is str
                    and re.fullmatch('[A-Z][A-Z0-9_]{1,120}', value['safe_code'])):
                projected = value
                closed_schema = True
        except BaseException:
            pass
        published = (json.dumps(projected, sort_keys=True) + '\n').encode('utf-8')
        with (evidence / (name + '.log')).open('xb') as stream:
            stream.write(published)
        row.update(raw_log_exported=False, published_log_bytes=len(published),
            published_log_sha256=hashlib.sha256(published).hexdigest(),
            stdout_closed_schema=closed_schema, stdout_projection=dict(projected))
    else:
        shutil.copyfile(log, evidence / (name + '.log'))
    require(row['wait_completed'] and row['raw_returncode'] == 0
            and not row['timeout_or_log_bound'], 'OWNED_WRAPPER_FAILED')
    if sanitized_json:
        require(closed_schema and projected == {'successful': True, 'safe_code': 'PASS'},
                'COLD_CONTROL_CLOSED_PASS_STDOUT_REQUIRED')

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        raise LaneFailure('FIXED_WHEEL_REDIRECT_DENIED')

def download_wheels(work):
    wheelhouse = work / 'wheelhouse'
    wheelhouse.mkdir()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    deadline, total, rows = time.monotonic() + 180, 0, []
    require(len(WHEELS) == 21, 'EXACT21_WHEEL_GRAPH')
    for wheel in WHEELS:
        url = urllib.parse.urlsplit(wheel['url'])
        require(url.scheme == 'https' and url.hostname == 'files.pythonhosted.org'
                and not url.username and not url.password and not url.query and not url.fragment
                and wheel['filename'].endswith('.whl')
                and re.fullmatch(r'[A-Za-z0-9_.-]+', wheel['filename'])
                and 0 < wheel['bytes'] <= 32 * 1024 * 1024, 'FIXED_SOURCE_WHEEL_REQUIRED')
        target, count, digest = wheelhouse / wheel['filename'], 0, hashlib.sha256()
        request = urllib.request.Request(wheel['url'], headers={'User-Agent': 'StockSleeve-owned-build/1'})
        with opener.open(request, timeout=30) as response, target.open('xb') as output:
            require(response.status == 200, 'EXACT_WHEEL_HTTP200')
            while True:
                require(time.monotonic() <= deadline, 'WHEEL_DOWNLOAD_COOPERATIVE_DEADLINE')
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                count, total = count + len(chunk), total + len(chunk)
                require(count <= wheel['bytes'] and total <= 40 * 1024 * 1024, 'WHEEL_SIZE_BOUND')
                digest.update(chunk)
                output.write(chunk)
        require(count == wheel['bytes'] and digest.hexdigest() == wheel['sha256']
                and sha(target) == wheel['sha256'], 'EXACT_WHEEL_BYTES_SHA256')
        rows.append({k: wheel[k] for k in ('name', 'version', 'filename', 'bytes', 'sha256')})
    return wheelhouse, rows

def preflight(report):
    require(len(sys.argv) == 1 and sys.platform == 'win32' and os.name == 'nt'
            and platform.python_implementation() == 'CPython'
            and platform.python_version() == '3.14.10' and struct.calcsize('P') == 8
            and sysconfig.get_platform() == 'win-amd64'
            and not sysconfig.get_config_var('Py_GIL_DISABLED')
            and not sysconfig.get_config_var('Py_DEBUG'), 'EXACT_REGULAR_WINDOWS31410_X64_REQUIRED')
    require(os.environ.get('GITHUB_ACTIONS') == 'true'
            and os.environ.get('GITHUB_REPOSITORY') == 'thundergamescda/RocaSifter'
            and os.environ.get('RUNNER_OS') == 'Windows'
            and os.environ.get('GITHUB_EVENT_NAME') == 'push'
            and os.environ.get('GITHUB_RUN_ATTEMPT') == '1', 'FRESH_MANAGED_WINDOWS_JOB_REQUIRED')
    require(not (ROOT / 'build').exists(), 'FRESH_BUILDER_OUTPUT_NAMESPACE_REQUIRED')
    for relative, expected in EXPECTED_SOURCE.items():
        regular(ROOT / relative)
        require(sha(ROOT / relative) == expected, 'REVIEWED_BUILDER_AND_POLICY_R2_REQUIRED')
    notice = ROOT / 'third_party_notices'
    regular(notice, directory=True)
    manifest_path = notice / 'source-manifest.json'
    require(regular(manifest_path).st_size <= 512 * 1024, 'SHIPPING_MANIFEST_BOUND')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    require(manifest.get('python') == '3.14.10', 'REVIEWED_SHIPPING_31410_SUCCESSOR_REQUIRED')
    expected = {normalized(w['name']): w['version'] for w in WHEELS}
    reviewed = manifest.get('reviewed_packages')
    require(type(reviewed) is dict and len(reviewed) >= 16, 'REVIEWED_SHIPPING_PACKAGE_ROLES_REQUIRED')
    roles = {normalized(k): v for k, v in reviewed.items()}
    require(len(roles) == len(reviewed)
            and {normalized(n) for n in PRIMARY16} <= set(roles) <= set(expected)
            and all(roles[n] == expected[n] for n in roles), 'SHIPPING_ROLES_MATCH_FIXED21_VERSIONS')
    sys.path.insert(0, str(ROOT))
    from distribution_notices import validate_notice_payload
    notice_files = validate_notice_payload(notice)
    report['shipping_preflight'] = {'python': manifest['python'], 'manifest_sha256': sha(manifest_path),
                                   'notice_files': len(notice_files), 'shipping_package_roles': len(roles)}
    require(all(type(value) is str and re.fullmatch(r'[a-f0-9]{64}', value)
                for value in ROOT_ADMISSION.values()), 'SOURCE_REVIEW_AND_FRESH_SCOPE_REQUIRED')
    require(type(BOOTSTRAP_SOURCE_REVIEW_SHA256) is str
            and re.fullmatch(r'[a-f0-9]{64}', BOOTSTRAP_SOURCE_REVIEW_SHA256),
            'SEPARATE_STOCK_ENSUREPIP_SOURCE_REVIEW_REQUIRED')
    require(sysconfig.get_config_var('WHEEL_PKG_DIR') in (None, ''),
            'NO_CONFIGURED_ALTERNATIVE_ENSUREPIP_WHEELS')
    ensurepip_source = Path(sys.base_prefix).resolve(strict=True) / 'Lib' / 'ensurepip' / '__init__.py'
    report['ensurepip_source_before_guard'] = {
        'bytes': regular(ensurepip_source).st_size, 'sha256': None}
    report['ensurepip_source_before_guard']['sha256'] = sha(ensurepip_source)
    require((report['ensurepip_source_before_guard']['bytes'],
             report['ensurepip_source_before_guard']['sha256']) in (
                (8240, '095dfd9fb261f36c2ec34ae4c7014dbb5fa383f0bd9e98384bbc0d05c333677f'),
                (8505, 'ca23f1718f28f867b40233f29eb4ffb8ae09453c8a1ff07f40390484cbe79e92')),
            'EXACT_REVIEWED_STOCK_ENSUREPIP_SOURCE')
    import ensurepip
    require(Path(ensurepip.__file__).resolve(strict=True) == ensurepip_source.resolve(strict=True)
            and ensurepip._WHEEL_PKG_DIR is None, 'ACTUAL_STOCK_ENSUREPIP_SELECTION_REQUIRED')
    bundle = Path(ensurepip.__file__).resolve(strict=True).parent / '_bundled' / BOOTSTRAP_PIP['filename']
    require(ensurepip.version() == BOOTSTRAP_PIP['version']
            and regular(bundle).st_size == BOOTSTRAP_PIP['bytes']
            and sha(bundle) == BOOTSTRAP_PIP['sha256'], 'EXACT_REVIEWED_ENSUREPIP_BUNDLE_REQUIRED')
    report['bootstrap'] = {'role': 'stock ensurepip, separate from21',
                          'version': ensurepip.version(), 'bytes': BOOTSTRAP_PIP['bytes'],
                          'sha256': BOOTSTRAP_PIP['sha256'],
                          'source_review_sha256': BOOTSTRAP_SOURCE_REVIEW_SHA256}

def execute(work, evidence, package, report):
    preflight(report)
    before = snapshot()
    save(evidence / 'source-before.json', before)
    environment = tool_environment(work)
    wheelhouse, wheels = download_wheels(work)
    save(evidence / 'exact21-wheel-downloads.json', wheels)
    venv = work / 'venv'
    report['dependency_install_started'] = True
    wrapper('venv', [sys.executable, '-I', '-S', '-B', '-m', 'venv', str(venv)],
            environment, work, evidence, report, 180)
    interpreter = venv / 'Scripts' / 'python.exe'
    regular(interpreter)
    require({entry.name for entry in wheelhouse.iterdir()} == {wheel['filename'] for wheel in WHEELS},
            'EXACT21_WHEELHOUSE_NAMESPACE_REQUIRED')
    lock = work / 'owned-exact21-requirements.txt'
    with lock.open('x', encoding='utf-8', newline='\n') as stream:
        for wheel in WHEELS:
            stream.write(wheel['name'] + '==' + wheel['version'] + ' --hash=sha256:' + wheel['sha256'] + '\n')
    wrapper('install21', [str(interpreter), '-I', '-B', '-m', 'pip', '--isolated', 'install',
            '--no-index', '--find-links', str(wheelhouse), '--no-deps', '--require-hashes',
            '--only-binary=:all:', '--no-cache-dir',
            '--disable-pip-version-check', '-r', str(lock)], environment, work, evidence, report, 300)
    installed = {}
    for dist in importlib.metadata.distributions(path=[str(venv / 'Lib' / 'site-packages')]):
        name = normalized(dist.metadata['Name'])
        require(name not in installed, 'DUPLICATE_INSTALLED_DISTRIBUTION')
        records = dist.files
        require(records is not None, 'INSTALLED_WHEEL_RECORDS_REQUIRED')
        require(not any(record.name.casefold() == 'direct_url.json' for record in records),
                'INSTALL_ORIGIN_METADATA_NOT_EXPECTED')
        installed[name] = dist.version
    expected = {normalized(w['name']): w['version'] for w in WHEELS}
    expected['pip'] = BOOTSTRAP_PIP['version']
    require(installed == expected, 'EXACT21_PLUS_SEPARATE_BOOTSTRAP_INSTALLED')
    save(evidence / 'installed-versions.json', installed)
    report['installation_origin_metadata'] = {
        'mode': 'named_exact_hashed_offline_wheelhouse',
        'record_listings_inspected': len(installed),
        'direct_url_records': 0, 'origin_file_contents_read': False}
    with (evidence / 'windows-powershell-calls.jsonl').open('xb') as stream:
        stream.flush()
        os.fsync(stream.fileno())
    for phase, pattern, expected_count, test_timeout in (
            ('unit-build-environment', 'test_build_environment.py', 7, 120),
            ('unit-distribution-notices', 'test_distribution_notices.py', 14, 120),
            ('unit-notice-packaging', 'test_notice_packaging.py', 8, 420),
            ('unit-package-preview', 'test_package_preview.py', 25, 840),
            ('unit-pilot-provision', 'test_station_pilot_provision.py', 13, 240),
            ('unit-frozen-cli-validator', 'test_windows_frozen_cli_smoke.py', 4, 120),
            ('unit-dedicated-browser', 'test_station_browser.py', 9, 120),
            ('unit-cold-restart-validator', 'test_windows_cold_restart_smoke.py', 6, 120),
            ('unit-installer-shortcut-validator', 'test_windows_installer_shortcut_smoke.py', 5, 120)):
        test_environment = dict(environment)
        if pattern in ('test_notice_packaging.py', 'test_package_preview.py', 'test_station_pilot_provision.py', 'test_windows_cold_restart_smoke.py'):
            test_environment['STOCK_SLEEVE_WINDOWS_PS_EVIDENCE'] = '1'
        try:
            wrapper(phase, [str(interpreter), '-I', '-B', '-m', 'unittest', 'discover', '-v',
                    '-s', str(ROOT), '-t', str(ROOT), '-p', pattern],
                    test_environment, work, evidence, report, test_timeout)
        except BaseException:
            try:
                powershell_call_evidence(evidence, report)
            except BaseException as evidence_error:
                report['powershell_call_evidence'] = {
                    'expected_calls': 20, 'complete': False,
                    'validation_code': str(evidence_error) if isinstance(evidence_error, LaneFailure)
                                       else 'POWERSHELL_EVIDENCE_INVALID'}
            raise
        powershell_call_evidence(evidence, report)
        log = evidence / (phase + '.log')
        raw = log.read_bytes()
        current = report['wrappers'][-1]
        require(current['phase'] == phase and len(raw) == current['log_bytes'] <= MAX_LOG
                and hashlib.sha256(raw).hexdigest() == current['log_sha256'],
                'EXACT_UNITTEST_WRAPPER_LOG_REQUIRED')
        lines = [line for line in raw.decode('utf-8', errors='strict').splitlines() if line]
        summaries = [line for line in lines
                     if re.fullmatch(r'Ran [0-9]+ tests? in [0-9]+(?:\.[0-9]+)?s', line)]
        require(len(lines) >= 2 and len(summaries) == 1 and lines[-2] == summaries[0]
                and lines[-1] == 'OK'
                and re.fullmatch(r'Ran ' + str(expected_count)
                                 + r' tests? in [0-9]+(?:\.[0-9]+)?s', summaries[0])
                and not any(re.match(r'^(?:FAILED\b|OK \(|ERROR:|FAIL:)', line) for line in lines),
                'EXACT_UNITTEST_COUNT_PLAIN_OK_NO_SKIPS_REQUIRED')
        report['delivery_tests']['modules'].append({
            'pattern': pattern, 'expected_count': expected_count,
            'actual_count': expected_count, 'plain_OK': True,
            'log_bytes': len(raw), 'log_sha256': current['log_sha256']})
        report['delivery_tests']['verified'] += expected_count
    require(report['delivery_tests']['verified'] == 91
            and len(report['delivery_tests']['modules']) == 9, 'ALL91_DELIVERY_TESTS_REQUIRED')
    powershell_call_evidence(evidence, report, complete=True)
    report['delivery_tests']['all_passed'] = True
    output = work / 'onedir'
    wrapper('build-onedir', [str(interpreter), '-I', '-B', str(ROOT / 'tools' / 'build_desktop.py'),
            '--output-directory', str(output)], environment, work, evidence, report, 1200)
    program = output / 'StockAndSleeve'
    regular(program, directory=True)
    from tools.package_preview import PackageError, program_files
    try:
        files = program_files(program)
    except PackageError as error:
        safe_codes = {
            'Choose a regular standalone program directory.': 'ROOT_NOT_REGULAR',
            'Unsafe payload path.': 'UNSAFE_RELATIVE_PATH',
            'Credential or merchant paths cannot be packaged.': 'FORBIDDEN_PATH_COMPONENT',
            'Data or credential files cannot be packaged.': 'FORBIDDEN_SUFFIX',
            'Unexpected certificate or credential file.': 'UNAPPROVED_CERTIFICATE',
            'Unexpected top-level program payload.': 'UNAPPROVED_TOPLEVEL',
            'Unapproved JSON data in program payload.': 'UNAPPROVED_JSON',
            'Links and junctions cannot be packaged.': 'REDIRECTED_ENTRY',
            'Case-aliased payload paths.': 'CASE_ALIAS',
            'Only regular program files can be packaged.': 'NONREGULAR_ENTRY',
        }
        report['program_payload_preflight'] = {
            'stage': 'PROGRAM_FILES', 'status': 'failed',
            'safe_code': safe_codes.get(str(error), 'OTHER_PACKAGE_ERROR')}
        raise
    require(len(files) <= 8192 and sum(regular(p).st_size for p in files.values()) <= 1024 * 1024 * 1024,
            'OWNED_PROGRAM_NAMESPACE_BOUND')
    archive = work / 'StockAndSleeve-managed-Windows31410-build.zip'
    wrapper('package-verified', [str(interpreter), '-I', '-B', str(ROOT / 'tools' / 'package_preview.py'),
            '--program-directory', str(program), '--output', str(archive), '--source-root', str(ROOT)],
            environment, work, evidence, report, 180)
    require(regular(archive).st_size <= MAX_ZIP, 'BOUNDED_VERIFIED_BUILD_ZIP')
    archive_sha = sha(archive)
    require(archive.with_suffix('.sha256').read_text(encoding='ascii').strip()
            == archive_sha + '  ' + archive.name, 'PACKAGER_ARCHIVE_CHECKSUM_REQUIRED')
    frozen_cli_acceptance(program, files, archive_sha, environment, work, evidence, report)
    normal_cold_acceptance(interpreter, program, files, environment, work, evidence, report)
    installer_shortcut_acceptance(interpreter, archive, archive_sha, program, files,
                                  environment, work, evidence, report)
    require(len(report['wrappers']) == 15, 'EXACT13_BUILD_TEST_PLUS_COLD_AND_INSTALLER_WRAPPERS_REQUIRED')
    after = snapshot()
    save(evidence / 'source-after.json', after)
    require(after == before, 'SOURCE_BOOKENDS_CHANGED')
    partial = work / 'verified-copy.partial'
    with archive.open('rb') as source, partial.open('xb') as target:
        shutil.copyfileobj(source, target, 1024 * 1024)
    require(sha(partial) == archive_sha, 'DELIVERY_COPY_HASH_REQUIRED')
    partial.rename(package / archive.name)
    with (package / archive.with_suffix('.sha256').name).open('x', encoding='ascii') as stream:
        stream.write(archive_sha + '  ' + archive.name + '\n')
    report['artifact'] = {'filename': archive.name, 'bytes': archive.stat().st_size,
                          'sha256': archive_sha, 'packager_success_exit': True,
                          'packager_archive_verification': 'Existing packager executed verify_archive before exit0',
                          'source_bookends_equal': True}
    report['successful'] = True

def main():
    require(re.fullmatch(r'[0-9]{1,20}', os.environ.get('GITHUB_RUN_ID', '')) is not None
            and re.fullmatch(r'[a-f0-9]{40}', os.environ.get('GITHUB_SHA', '')) is not None
            and os.environ.get('GITHUB_RUN_ATTEMPT') == '1', 'FIXED_NUMERIC_JOB_IDENTITY')
    parent = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    regular(parent, directory=True)
    work = parent / ('stock-sleeve-windows-build-' + os.environ['GITHUB_RUN_ID'] + '-1')
    require(not work.exists() and not work.is_symlink(), 'FRESH_OWNED_BUILD_ROOT')
    work.mkdir()
    evidence, package = work / 'delivery' / 'evidence', work / 'delivery' / 'package'
    evidence.mkdir(parents=True)
    package.mkdir()
    report = {'format': 'stock-and-sleeve:managed-windows-build-result:v1',
              'successful': False, 'dependency_install_started': False, 'artifact': None,
              'wrappers': [], 'source_sha_reported_by_workflow': os.environ.get('GITHUB_SHA'),
              'delivery_tests': {'expected': 91, 'verified': 0, 'modules': [], 'all_passed': False},
              'frozen_cli_smoke': {'successful': False, 'status': 'NOT_REACHED',
                  'expected_direct_compiled_invocations': 2, 'normal_app_or_browser_launch_requested': False},
              'normal_cold_smoke': {'successful': False, 'status': 'NOT_REACHED',
                  'expected_normal_compiled_invocations': 2,
                  'expected_metadata_only_powershell_children': 1},
              'installer_shortcut_smoke': {'successful': False, 'status': 'NOT_REACHED',
                  'expected_real_installer_requests': 1, 'expected_desktop_link_activations': 1,
                  'expected_actual_shortcut_links': 4, 'signing_or_customer_release_accepted': False},
              'phase_budget': {'build_test_wrappers': 13, 'cold_control_wrappers': 1,
                  'installer_control_wrappers': 1, 'installer_control_timeout_seconds': 600,
                  'genuine_shipped_installer_cmd_requests': 1, 'genuine_desktop_ShellExecute_requests': 1,
                  'additional_installer_provisioning_app_requests': 1,
                  'additional_installed_normal_app_requests': 1,
                  'nominal_build_test_timeout_seconds': 4080, 'cold_control_timeout_seconds': 600,
                  'separate_frozen_cli_invocations': 2, 'separate_normal_invocations': 2,
                  'metadata_powershell_children': 1, 'pytest_powershell_sidecar_calls': 20},
              'standard_user_desktop_icon_installer_signing_production_acceptance': False,
              'complete_process_census': False,
              'resource_cleanup_claim': 'NOT_OBSERVED; owned work preserved',
              'remaining_limits': '91 source QA cases plus genuine compiled CLI2, normal cold/restart2 and a distinct real shipped-installer/generated-Desktop-link journey only. Installer and shortcut acceptance requires its own positive receipt and original wrapper zero exit. No DOM/human usability, standard-user entitlement, signing, live provider or production acceptance. Conditional OS trust can use Windows trust/revocation caches and network; fresh revocation is not asserted. Owned observed browser graphs are not a full census; failures preserve data and may retain owned processes.'}
    try:
        execute(work, evidence, package, report)
    except BaseException as error:
        report['error_type'] = type(error).__name__ if type(error).__name__ in (
            'LaneFailure', 'OSError', 'FileNotFoundError', 'FileExistsError', 'ValueError',
            'NoticePayloadError', 'PackageError', 'TimeoutExpired') else 'UnexpectedException'
        report['code'] = str(error) if isinstance(error, LaneFailure) else 'BUILD_LANE_FAILED'
        report['successful'] = False
    report['blocked_before_dependency_install'] = not report['dependency_install_started']
    save(evidence / 'build-result.json', report)
    print(json.dumps({'successful': report['successful'],
                      'blocked_before_dependency_install': report['blocked_before_dependency_install']}))
    return 0 if report['successful'] else 1

if __name__ == '__main__':
    raise SystemExit(main())

