"""Keep each application data profile in a separate ordinary Chrome profile.

Only our small owner marker outside Chrome's data is read. Chrome owns the
contents of its data directory; no profile contents are copied, read or deleted.
"""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
from urllib.parse import urlsplit

OWNER_FORMAT = 'stock-and-sleeve:chrome-user-data:v1'
CHROME_FLAGS = ('--no-first-run', '--no-default-browser-check',
                '--disable-sync', '--disable-background-mode')


class BrowserProfileError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__("Stock & Sleeve cannot verify its separate Chrome profile. "
                         "Keep your saved work and ask the store owner for help.")


def _require(value, code):
    if not value:
        raise BrowserProfileError(code)


def _lexical(value):
    raw = os.fspath(value)
    path = Path(raw)
    _require(raw == raw.strip() and path.is_absolute()
             and not path.anchor.startswith(('\\\\', '//'))
             and not any(p in ('.', '..') for p in raw.replace('\\', '/').split('/')),
             'BROWSER_ABSOLUTE_LOCAL_PATH_REQUIRED')
    return path


def _normal_directory(path):
    info = path.lstat()
    _require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
             and not getattr(info, 'st_file_attributes', 0) & 0x400,
             'BROWSER_NORMAL_DIRECTORY_REQUIRED')
    return info


def _ancestors(path):
    for ancestor in reversed(path.parents):
        _normal_directory(ancestor)
    _normal_directory(path)


def _identity(info):
    return info.st_dev, info.st_ino, info.st_mode


def _child(parent, name):
    _normal_directory(parent)
    path = parent / name
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    _normal_directory(path)
    return path


def _owner_bytes(digest):
    # Exact ASCII bytes, no raw data-home path or store/customer identifier.
    return ('{"format":"' + OWNER_FORMAT + '","profile_sha256":"' + digest
            + '","version":1}\n').encode('ascii')


def _read_owner(path):
    before = path.lstat()
    _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and not getattr(before, 'st_file_attributes', 0) & 0x400
             and before.st_size <= 1024, 'BROWSER_OWNER_FILE_REQUIRED')
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(1025)
        finished = os.fstat(stream.fileno())
    after = path.lstat()
    _require(stat.S_ISREG(after.st_mode) and after.st_nlink == 1
             and not getattr(after, 'st_file_attributes', 0) & 0x400,
             'BROWSER_OWNER_FILE_REQUIRED')
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size',
              'st_mtime_ns', 'st_ctime_ns')
    # Preserve full metadata within each API; Windows path/descriptor mode and
    # ctime have distinct meanings. Match their common identity plus birthtime.
    path_stable = all(getattr(before, k) == getattr(after, k) for k in fields)
    descriptor_stable = all(getattr(opened, k) == getattr(finished, k) for k in fields)
    cross_fields = fields
    if os.name == 'nt':
        cross_fields = ('st_dev', 'st_ino', 'st_nlink', 'st_size',
                        'st_mtime_ns', 'st_birthtime_ns')
    _require(len(raw) == before.st_size <= 1024
             and path_stable and descriptor_stable
             and stat.S_ISREG(opened.st_mode) and stat.S_ISREG(finished.st_mode)
             and all(getattr(before, k) == getattr(item, k)
                     for k in cross_fields for item in (opened, finished, after)),
             'BROWSER_OWNER_BOOKEND_CHANGED')
    return raw


@dataclass(frozen=True)
class BrowserProfilePlan:
    anchor: Path
    base_parts: tuple
    owner_directory: Path
    data_directory: Path
    profile_sha256: str


def browser_profile_plan(data_home, resources_directory, program_directory, *,
                         lexical_data_home=None, environ=None, system=None):
    env = os.environ if environ is None else environ
    system = platform.system() if system is None else system
    data = _lexical(data_home)
    lexical = _lexical(data_home if lexical_data_home is None else lexical_data_home)
    resources, program = _lexical(resources_directory), _lexical(program_directory)
    for root in (data, lexical, resources, program):
        _ancestors(root)
    data = data.resolve(strict=True)
    _require(lexical.resolve(strict=True) == data, 'BROWSER_PROFILE_IDENTITY_CHANGED')
    if system == 'Windows':
        anchor, parts = _lexical(env.get('LOCALAPPDATA', '')), ()
    elif system == 'Darwin':
        anchor, parts = _lexical(env.get('HOME', '')), ('Library', 'Application Support')
    else:
        override = env.get('XDG_CONFIG_HOME', '')
        anchor, parts = (_lexical(override), ()) if override else (
            _lexical(env.get('HOME', '')), ('.config',))
    _ancestors(anchor)
    digest = hashlib.sha256(os.path.normcase(str(data)).encode('utf-8')).hexdigest()
    owner = anchor.joinpath(*parts, 'StockAndSleeve', 'BrowserProfiles', digest)
    destination = owner / 'data'
    for boundary in (data, resources.resolve(strict=True), program.resolve(strict=True)):
        _require(destination != boundary and boundary not in destination.parents
                 and destination not in boundary.parents, 'BROWSER_OUTSIDE_PROGRAM_AND_DATA_REQUIRED')
    # This function is read-only; a smoke controller may derive the expected
    # command-line directory without creating or seeding Chrome's profile.
    return BrowserProfilePlan(anchor, parts, owner, destination, digest)


def prepare_browser_data(data_home, resources_directory, program_directory, **options):
    plan = browser_profile_plan(data_home, resources_directory, program_directory, **options)
    parent = plan.anchor
    for name in (*plan.base_parts, 'StockAndSleeve', 'BrowserProfiles'):
        parent = _child(parent, name)
    try:
        plan.owner_directory.mkdir(mode=0o700)
        new_owner = True
    except FileExistsError:
        new_owner = False
    identity = _identity(_normal_directory(plan.owner_directory))
    marker = plan.owner_directory / 'owner.json'
    expected = _owner_bytes(plan.profile_sha256)
    if new_owner:
        # Unknown/partial old owner directories are never adopted or repaired.
        with marker.open('xb') as stream:
            stream.write(expected)
            stream.flush()
            os.fsync(stream.fileno())
    _require(os.path.lexists(marker), 'BROWSER_OWNER_FILE_REQUIRED')
    _require(_read_owner(marker) == expected, 'BROWSER_OWNER_IDENTITY_REQUIRED')
    if os.path.lexists(plan.data_directory):
        _normal_directory(plan.data_directory)
    _require(_identity(_normal_directory(plan.owner_directory)) == identity,
             'BROWSER_OWNER_DIRECTORY_CHANGED')
    return plan.data_directory


def _validated_url(url):
    try:
        parsed = urlsplit(url)
        port = parsed.port
        valid = (type(url) is str and parsed.scheme == 'http'
                 and parsed.hostname == '127.0.0.1' and type(port) is int and 1 <= port <= 65535
                 and parsed.netloc == '127.0.0.1:' + str(port)
                 and url in ('http://127.0.0.1:' + str(port), 'http://127.0.0.1:' + str(port) + '/')
                 and parsed.path in ('', '/') and not parsed.query and not parsed.fragment
                 and parsed.username is None and parsed.password is None)
    except (ValueError, TypeError, AttributeError):
        valid = False
    _require(valid, 'BROWSER_LOOPBACK_APP_URL_REQUIRED')
    return url


def browser_command(browser_executable, url, user_data_directory):
    url = _validated_url(url)
    directory = _lexical(user_data_directory)
    return [os.fspath(browser_executable), '--user-data-dir=' + str(directory),
            *CHROME_FLAGS, '--app=' + url, '--window-size=1150,820']


def _chrome_candidates():
    candidates = []
    if platform.system() == 'Windows':
        candidates.append(shutil.which('chrome.exe'))
        import winreg
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
                try:
                    with winreg.OpenKey(hive,
                            r'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe',
                            0, winreg.KEY_READ | view) as key:
                        candidates.append(winreg.QueryValueEx(key, '')[0].strip('"'))
                except OSError:
                    pass
        for variable in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'LOCALAPPDATA'):
            directory = os.environ.get(variable)
            if directory:
                candidates.append(os.path.join(directory, 'Google', 'Chrome', 'Application', 'chrome.exe'))
    elif platform.system() == 'Darwin':
        candidates = ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
                      os.path.expanduser('~/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')]
    else:
        candidates = [shutil.which('google-chrome'), shutil.which('google-chrome-stable')]
    return candidates


def open_station_browser(url, *, data_home, resources_directory, program_directory,
                         lexical_data_home=None, _native_launch_observer=None):
    _validated_url(url)
    directory = None
    for browser_exe in _chrome_candidates():
        if browser_exe and os.path.isfile(browser_exe):
            if directory is None:
                directory = prepare_browser_data(data_home, resources_directory, program_directory,
                                                 lexical_data_home=lexical_data_home)
            if _native_launch_observer is not None:
                # The sealed owner creates this process inside its Job at creation.
                # Unknown managed launch effects propagate; never fall back to Popen.
                _native_launch_observer.launch(browser_command(browser_exe, url, directory))
                return True
            try:
                subprocess.Popen(browser_command(browser_exe, url, directory))
                return True
            except OSError:
                # The first existing production candidate owns this attempt.
                # Do not execute a later image that a managed caller did not attest.
                return False
    return False
