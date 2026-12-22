"""Windowless Windows start/stop entry point. Uses the installer's own Python."""
from contextlib import redirect_stderr, redirect_stdout
import ctypes
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import sys
import time
from product_brand import display_name


def message(text, *, error=False, confirm=False):
    if os.name == 'nt':
        flags = 0x10 if error else (0x21 if confirm else 0x40)
        return ctypes.windll.user32.MessageBoxW(None, text, display_name(), flags) == 1
    print(text, file=sys.__stderr__)
    return True


class LogStream:
    def __init__(self, logger):
        self.logger = logger

    def write(self, text):
        for line in text.rstrip().splitlines():
            self.logger.info('%s', line)
        return len(text)

    def flush(self):
        for handler in self.logger.handlers:
            handler.flush()


def stop_station(core):
    from station_runtime import read_runtime, running_status, runtime_request
    record = read_runtime(core)
    if not running_status(record):
        message('No background station is running from this application folder.\n\n'
                'If an older Roca command window is open, close that window to stop the older version.')
        return
    if not message('Save your card edits and close the Stock & Sleeve window before stopping.\n\n'
                   'Stop Stock & Sleeve and folder pickup? Any inventory operation already running will finish first.',
                   confirm=True):
        return
    runtime_request(record, '/api/shutdown', {'token': record['shutdownToken']})
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        current = read_runtime(core)
        if not current or current['instance'] != record['instance']:
            message('Stock & Sleeve has stopped. Saved receipts and settings are kept.')
            return
        time.sleep(.25)
    message('Stop requested. Stock & Sleeve is finishing its current work and will then stop.\n\n'
            'Wait before updating, moving or backing up the application folder.')



class NativeEntryError(RuntimeError):
    """Finite entry/control errors; never expose a runtime token or private path."""

    def __init__(self, code):
        allowed = {
            'NATIVE_ENTRY_ARGUMENTS', 'NATIVE_ENTRY_ENVIRONMENT',
            'NATIVE_RUNTIME_INVALID', 'NATIVE_RUNTIME_CHANGED',
            'NATIVE_STOP_RESPONSE', 'NATIVE_STOP_TIMEOUT',
        }
        self.code = code if code in allowed else 'NATIVE_STOP_RESPONSE'
        super().__init__(self.code)


def _absolute_entry_path(value):
    if (not isinstance(value, str) or not value or value != value.strip()
            or any(ord(char) < 32 for char in value) or '\x7f' in value):
        raise NativeEntryError('NATIVE_ENTRY_ARGUMENTS')
    path = Path(value)
    if not path.is_absolute():
        raise NativeEntryError('NATIVE_ENTRY_ARGUMENTS')
    return path


def _native_entry_failure(installer=None, error=None, *, stop=False):
    text = ('Stock & Sleeve could not confirm that this workspace stopped. Use Quit app inside its window, and wait before updating or moving files.'
            if stop else 'Stock & Sleeve could not verify this installation. Use its original download or installed workspace shortcut.')
    if installer is not None and not stop:
        try:
            text = installer.safe_message(error)
        except Exception:
            pass
    try:
        message(text, error=True)
    except Exception:
        pass
    return 1, None


def _validated_environment(installation):
    expected = {
        'ROCA_DATA_HOME': str(installation.profile),
        'ROCA_STATION_PORT': str(installation.port),
    }
    environment = installation.environment
    if (type(environment) is not dict or environment != expected
            or type(installation.port) is not int or not 0 < installation.port < 65536
            or not installation.profile.is_absolute()):
        raise NativeEntryError('NATIVE_ENTRY_ENVIRONMENT')
    # Set precisely these two validated entries. No READY/auth/session marker is
    # created or inferred; genuine provision/SUCCESS validation is installer-owned.
    return expected


def _closed_json(raw):
    import json
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    return json.loads(raw.decode('utf-8', errors='strict'), object_pairs_hook=object_pairs)


def _runtime_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns, getattr(info, 'st_file_attributes', 0))


def _runtime_views_match(before, opened, finished, after):
    # Keep each complete API view stable. Windows path/fd mode, ctime and
    # attributes can differ; common identity/content and birth must agree.
    import stat
    try:
        for info in (before, opened, finished, after):
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or getattr(info, 'st_file_attributes', 0) & 0x400
                    or not 0 < info.st_size <= 4096):
                return False
        if (_runtime_stamp(before) != _runtime_stamp(after)
                or _runtime_stamp(opened) != _runtime_stamp(finished)):
            return False
        if os.name != 'nt':
            return all(_runtime_stamp(before) == _runtime_stamp(info)
                       for info in (opened, finished, after))
        if any(type(getattr(info, 'st_birthtime_ns', None)) is not int
               for info in (before, opened, finished, after)):
            return False
        fields = ('st_dev', 'st_ino', 'st_nlink', 'st_size',
                  'st_mtime_ns', 'st_birthtime_ns')
        return all(getattr(before, field) == getattr(info, field)
                   for field in fields for info in (opened, finished, after))
    except (AttributeError, TypeError, ValueError):
        return False

def _read_installed_runtime(installation):
    """Read only this validated profile's bounded private runtime control record."""
    import re
    import stat
    path = installation.profile / 'station_data' / 'runtime.json'
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise NativeEntryError('NATIVE_RUNTIME_INVALID') from None
    try:
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or getattr(before, 'st_file_attributes', 0) & 0x400
                or not 0 < before.st_size <= 4096):
            raise ValueError()
        with path.open('rb') as stream:
            opened = os.fstat(stream.fileno())
            if not _runtime_views_match(before, opened, opened, before):
                raise ValueError()
            raw = stream.read(4097)
            finished = os.fstat(stream.fileno())
            if not _runtime_views_match(before, opened, finished, before):
                raise ValueError()
        if (len(raw) != before.st_size
                or not _runtime_views_match(before, opened, finished, path.lstat())):
            raise ValueError()
        record = _closed_json(raw)
        keys = {'instance', 'shutdownToken', 'port', 'version', 'pid', 'build'}
        if (type(record) is not dict or set(record) != keys
                or type(record['port']) is not int or record['port'] != installation.port
                or type(record['pid']) is not int or record['pid'] <= 0
                or type(record['instance']) is not str
                or re.fullmatch('[a-f0-9]{48}', record['instance']) is None
                or type(record['shutdownToken']) is not str
                or re.fullmatch('[a-f0-9]{64}', record['shutdownToken']) is None
                or type(record['version']) is not str or not 0 < len(record['version']) <= 64
                or any(ord(char) < 32 for char in record['version'])
                or record['build'] != 'package:' + installation.build_id):
            raise ValueError()
        return record
    except (OSError, ValueError, TypeError, KeyError, UnicodeError):
        raise NativeEntryError('NATIVE_RUNTIME_INVALID') from None


def _installed_runtime_request(record, path, data, expected_status):
    """Exact existing HTTP protocol, bounded and no proxy/redirect/environment URL."""
    import json
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, file, code, message, headers, newurl):
            return None

    if (type(record) is not dict or type(record.get('port')) is not int
            or not 0 < record['port'] < 65536
            or type(record.get('shutdownToken')) is not str):
        raise NativeEntryError('NATIVE_STOP_RESPONSE')
    if ((path, data is None, expected_status) not in
            (('/api/runtime', True, 200), ('/api/shutdown', False, 202))):
        raise NativeEntryError('NATIVE_STOP_RESPONSE')
    if data is not None and data != {'token': record['shutdownToken']}:
        raise NativeEntryError('NATIVE_STOP_RESPONSE')
    raw = None if data is None else json.dumps(data, sort_keys=True,
        separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
    request = urllib.request.Request(
        'http://127.0.0.1:' + str(record['port']) + path, data=raw,
        method='GET' if data is None else 'POST',
        headers={'Content-Type': 'application/json', 'Accept': 'application/json'},
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(request, timeout=3) as response:
            if response.status != expected_status:
                raise ValueError()
            length = response.headers.get('Content-Length')
            if length is not None and (not length.isascii() or not length.isdigit()
                    or not 0 < int(length) <= 4096):
                raise ValueError()
            body = response.read(4097)
            if not 0 < len(body) <= 4096 or length is not None and len(body) != int(length):
                raise ValueError()
            value = _closed_json(body)
        if type(value) is not dict:
            raise ValueError()
        return value
    except Exception:
        raise NativeEntryError('NATIVE_STOP_RESPONSE') from None


def _stop_installed(installation):
    """Authenticate only this installed instance; no core import, process kill or census.

    Runtime removal is the existing graceful-shutdown completion witness. This
    function does not claim a kernel process-wait or global process cleanup.
    """
    record = _read_installed_runtime(installation)
    if record is None:
        message('No background station is running for this installed workspace.')
        return 0
    status = _installed_runtime_request(record, '/api/runtime', None, 200)
    if (set(status) != {'instance', 'version', 'build', 'stopping'}
            or status.get('instance') != record['instance']
            or status.get('version') != record['version']
            or status.get('build') != record['build']
            or type(status.get('stopping')) is not bool):
        raise NativeEntryError('NATIVE_STOP_RESPONSE')
    if not message('Save your card edits and close the Stock & Sleeve window before stopping.\n\n'
                   'Stop this installed workspace? Accepted work will finish first.', confirm=True):
        return 2
    # Re-read the exact private ownership before sending its shutdown capability.
    if _read_installed_runtime(installation) != record:
        raise NativeEntryError('NATIVE_RUNTIME_CHANGED')
    if not status['stopping']:
        result = _installed_runtime_request(record, '/api/shutdown',
                                            {'token': record['shutdownToken']}, 202)
        if result != {'status': 'stopping'}:
            raise NativeEntryError('NATIVE_STOP_RESPONSE')
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        current = _read_installed_runtime(installation)
        if current is None:
            message('Stock & Sleeve has stopped. Saved receipts and settings are kept.')
            return 0
        if current != record:
            raise NativeEntryError('NATIVE_RUNTIME_CHANGED')
        time.sleep(.25)
    raise NativeEntryError('NATIVE_STOP_TIMEOUT')


def _native_update_outcome(outcome):
    """Report a finite transaction result, never infer readiness from selection."""
    messages = {
        'COMMITTED_UNSTARTED': 'The update is installed. Open the workspace shortcut when you are ready. It has not been restarted.',
        'RECOVERED_COMMITTED': 'The completed update has been recovered. Open the workspace shortcut when you are ready.',
        'RECOVERED_OLD': 'The previous release has been recovered. Your saved workspace was kept. It has not been restarted.',
        'ROLLED_BACK_UNSTARTED': 'The unstarted update was rolled back. Open the workspace shortcut when you are ready.',
        'NO_CHANGE': 'No update was installed. Your current workspace was kept.',
    }
    status = getattr(outcome, 'status', None)
    if status not in messages or type(getattr(outcome, 'committed', None)) is not bool:
        raise NativeEntryError('NATIVE_ENTRY_ENVIRONMENT')
    if outcome.committed != (status in {'COMMITTED_UNSTARTED', 'RECOVERED_COMMITTED'}):
        raise NativeEntryError('NATIVE_ENTRY_ENVIRONMENT')
    message(messages[status])
    return 0


def _native_workspace_choice():
    """Ordinary launcher choice, used only with enabled publisher policy."""
    import tkinter as tk
    from tkinter import ttk
    root = tk.Tk()
    root.title('Stock & Sleeve workspace')
    root.resizable(False, False)
    choice = {'value': 'cancel'}
    frame = ttk.Frame(root, padding=20)
    frame.grid()
    ttk.Label(frame, text='Open this workspace or install an offline update.').grid(
        row=0, column=0, columnspan=3, sticky='w', pady=(0, 12))

    def select(value):
        choice['value'] = value
        root.destroy()

    start = ttk.Button(frame, text='Start workspace', underline=0,
                       command=lambda: select('start'))
    update = ttk.Button(frame, text='Update workspace', underline=0,
                        command=lambda: select('update'))
    cancel = ttk.Button(frame, text='Not now', underline=0,
                        command=lambda: select('cancel'))
    for column, button in enumerate((start, update, cancel)):
        button.grid(row=1, column=column, padx=4)
    root.bind('<Alt-s>', lambda event: start.invoke())
    root.bind('<Alt-u>', lambda event: update.invoke())
    root.bind('<Alt-n>', lambda event: cancel.invoke())
    root.bind('<Escape>', lambda event: cancel.invoke())
    root.protocol('WM_DELETE_WINDOW', lambda: select('cancel'))
    start.focus_set()
    try:
        root.mainloop()
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass
    return choice['value']


def _native_update_ui(startup):
    """Select trusted offline inputs and consent before any updater gate."""
    import station_native_update as native_update
    if not native_update.publisher_enabled():
        message('Updates aren’t available for this installation yet.')
        return 2
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    root = tk.Tk()
    root.title('Stock & Sleeve update')
    root.resizable(False, False)
    action = {'value': 'cancel'}
    frame = ttk.Frame(root, padding=20)
    frame.grid()
    ttk.Label(frame, text='Your saved workspace stays in place.\n'
              'An update will stop this workspace after accepted work finishes.').grid(
        row=0, column=0, columnspan=3, sticky='w', pady=(0, 12))

    def select(value):
        action['value'] = value
        root.quit()

    update_buttons = []
    for row, (label, value) in enumerate((
            ('Choose offline update', 'update'),
            ('Recover interrupted update', 'recover'),
            ('Roll back an unstarted update', 'rollback'),
            ('Not now', 'cancel')), start=1):
        button = ttk.Button(frame, text=label, command=lambda selected=value: select(selected))
        button.grid(row=row, column=0, sticky='ew', pady=3)
        update_buttons.append(button)
    import station_windows_shell as shell
    native_button_text = shell.mirror_update_action_buttons(tuple(update_buttons))
    update_buttons[0].focus_set()
    root.protocol('WM_DELETE_WINDOW', lambda: select('cancel'))
    try:
        root.mainloop()
        selected = action['value']
        if selected == 'cancel':
            return 2
        if selected == 'update':
            archive = filedialog.askopenfilename(parent=root, title='Choose the offline update package',
                                                 filetypes=[('Stock & Sleeve package', '*.zip')])
            if not archive:
                return 2
            descriptor = filedialog.askopenfilename(parent=root, title='Choose the update release description',
                                                    filetypes=[('Release description', '*.json')])
            if not descriptor:
                return 2
            preview = native_update.preview_offline_update(startup, Path(archive), Path(descriptor))
            text = ('Workspace: ' + preview.workspace_label + '\n\n'
                    + 'Current release: ' + preview.current_version + '\n'
                    + 'New release: ' + preview.candidate_version + '\n\n'
                    + 'Close this workspace’s browser windows before continuing. '
                    'Leave its background service running; the update will stop it after accepted work finishes. '
                    'Install this update for the same workspace? Saved work stays in place. '
                    'The workspace will not restart automatically.')
            if not messagebox.askyesno('Install workspace update', text, parent=root):
                return 2
            outcome = native_update.perform_update(preview, consent=True)
        elif selected == 'recover':
            if not messagebox.askyesno('Recover interrupted update',
                    'Close this workspace’s browser windows before continuing. Recover this workspace’s interrupted update? The workspace will not restart automatically.',
                    parent=root):
                return 2
            outcome = native_update.recover_update(startup, consent=True)
        elif selected == 'rollback':
            if not messagebox.askyesno('Roll back unstarted update',
                    'Close this workspace’s browser windows before continuing. Return to the retained release only if this update has never opened the workspace? '
                    'Saved work will not be restored or replaced. The workspace will not restart automatically.',
                    parent=root):
                return 2
            outcome = native_update.rollback_unstarted(startup, consent=True)
        else:
            raise NativeEntryError('NATIVE_ENTRY_ARGUMENTS')
        return _native_update_outcome(outcome)
    except Exception as error:
        message('Stock & Sleeve could not finish this update. Your saved workspace was kept. '
                'Do not replace or remove its files. Use this update window to recover an interrupted update. '
                + native_update.safe_message(error), error=True)
        return 1
    finally:
        root.destroy()


def _native_update_for_installation(installation):
    import station_native_update as native_update
    if not native_update.publisher_enabled():
        message('Updates aren’t available for this installation yet.')
        return 2
    startup = native_update.classify_startup(
        record_path=installation.record_path, profile=installation.profile,
        running_executable=Path(sys.executable))
    if startup.kind != 'managed':
        message('Updates aren’t available for this installation yet.')
        return 2
    return _native_update_ui(startup)


def _prepare_native_startup(installation):
    """Read-only classification precedes every desktop log/profile/Core effect."""
    import station_native_update as native_update
    raw_profile = os.environ.get('ROCA_DATA_HOME')
    profile = _absolute_entry_path(raw_profile) if raw_profile is not None else None
    startup = native_update.classify_startup(
        record_path=installation.record_path if installation is not None else None,
        profile=profile, running_executable=Path(sys.executable))
    if startup.kind == 'legacy':
        return None, None
    if startup.kind != 'managed':
        raise NativeEntryError('NATIVE_ENTRY_ENVIRONMENT')
    # A Stop request never impersonates a startup or takes the updater's gate.
    if '--stop' in sys.argv[1:]:
        return _stop_installed(native_update.selected_installation(startup)), None
    if native_update.publisher_enabled():
        choice = _native_workspace_choice()
        if choice == 'cancel':
            return 2, None
        if choice == 'update':
            return _native_update_ui(startup), None
        if choice != 'start':
            raise NativeEntryError('NATIVE_ENTRY_ARGUMENTS')
    capability = native_update.acquire_startup(startup)
    try:
        active = native_update.begin_admission(capability)
        for key, value in _validated_environment(active).items():
            os.environ[key] = value
        return None, capability
    except BaseException:
        capability.close()
        raise

def _native_entry(arguments):
    """Return (exit_code, install) before any core import; None code continues."""
    arguments = list(arguments)
    running = Path(sys.executable)
    installer = None
    try:
        if '--installed-record' in arguments:
            if (len(arguments) not in (2, 3) or arguments[0] != '--installed-record'
                    or arguments[1].startswith('--')
                    or len(arguments) == 3 and arguments[2] not in ('--stop', '--update')):
                return 2, None
            record = _absolute_entry_path(arguments[1])
            import station_installer as installer
            installation = installer.validate_installed_record(record, running)
            environment = _validated_environment(installation)
            for key, value in environment.items():
                os.environ[key] = value
            if len(arguments) == 3:
                if arguments[2] == '--stop':
                    return _stop_installed(installation), None
                return _native_update_for_installation(installation), None
            return None, installation
        if '--install' in arguments:
            if (len(arguments) not in (1, 2) or arguments[0] != '--install'
                    or len(arguments) == 2 and arguments[1].startswith('--')):
                return 2, None
            root = _absolute_entry_path(arguments[1]) if len(arguments) == 2 else running.parent.parent
            import station_installer as installer
            # Explicit CLI and automatic prompt have the same verified package
            # and exact six-key NativeInstall marker boundary.
            installer.validate_distribution(root, running_executable=running)
            result = installer.run_install_wizard(root, running_executable=running)
            return (result if type(result) is int and result in (0, 1, 2) else 1), None
        if '--stop' in arguments:
            # Preserve the shipped VBS launcher's explicit-profile stop path.
            # It retains stop_station's existing authenticated runtime behavior.
            if arguments != ['--stop'] or 'ROCA_DATA_HOME' not in os.environ:
                return 2, None
            _absolute_entry_path(os.environ['ROCA_DATA_HOME'])
            return None, None
        # Explicit profile or CLI use is legacy/application intent, never an
        # implicit installer prompt. This includes the existing self-check mode.
        if arguments or 'ROCA_DATA_HOME' in os.environ:
            return None, None
        if (getattr(sys, 'frozen', False) is not True
                or running.name.casefold() != 'stockandsleeve.exe'
                or running.parent.name.casefold() != 'stockandsleeve'):
            return None, None
        root = running.parent.parent
        if os.path.lexists(root / 'native-install.json'):
            # Installed program metadata is not a distribution prompt marker.
            return None, None
        if not os.path.lexists(root / 'NativeInstall.json'):
            return None, None
        import station_installer as installer
        installer.validate_distribution(root, running_executable=running)
        result = installer.run_install_wizard(root, running_executable=running)
        return (result if type(result) is int and result in (0, 1, 2) else 1), None
    except Exception as error:
        if isinstance(error, NativeEntryError):
            return _native_entry_failure(stop=error.code in {
                'NATIVE_RUNTIME_INVALID', 'NATIVE_RUNTIME_CHANGED',
                'NATIVE_STOP_RESPONSE', 'NATIVE_STOP_TIMEOUT',
            })
        return _native_entry_failure(installer, error)


def _is_native_gui_error(error):
    if isinstance(error, NativeEntryError):
        return True
    try:
        from station_native_update import NativeUpdateError
        return isinstance(error, NativeUpdateError)
    except (ImportError, AttributeError):
        return False


def _native_gui_failure(error):
    """Fixed consumer boundary for guard failures, including before log setup."""
    text = ('Stock & Sleeve could not open this workspace safely. Keep its saved files '
            'unchanged and use its installed shortcut or recovery window.')
    try:
        import station_native_update as native_update
        if isinstance(error, native_update.NativeUpdateError):
            text = native_update.safe_message(error)
    except Exception:
        pass
    try:
        message(text, error=True)
    except Exception:
        pass
    return 1

def _reject_managed_ancestor(path):
    """Read-only, bounded refusal even for malformed or partial managed markers."""
    roots = (path.absolute(), path.resolve(strict=False))
    for root in roots:
        ancestors = (root, *root.parents)
        if len(ancestors) > 128:
            raise NativeEntryError('NATIVE_ENTRY_ARGUMENTS')
        for ancestor in ancestors:
            if any(os.path.lexists(ancestor / name) for name in (
                    'native-install.json', 'native-update-capability.json',
                    'active-release.json', 'NativeInstall.json',
                    'station_data/update.lock')):
                raise NativeEntryError('NATIVE_ENTRY_ARGUMENTS')


def _guard_fresh_initializer():
    # A missing/invalid profile still follows the genuine initializer's existing
    # refusal contract. No new profile or fallback is invented here.
    raw_profile = os.environ.get('ROCA_DATA_HOME')
    if raw_profile is not None:
        _reject_managed_ancestor(_absolute_entry_path(raw_profile))


def _diagnostic_destination(path, startup, native_update):
    requested = path.absolute()
    _reject_managed_ancestor(requested)
    parent = requested.parent.resolve(strict=True)
    destination = parent / requested.name
    _reject_managed_ancestor(destination)
    if startup.kind == 'managed':
        active = native_update.selected_installation(startup)
        origin = startup.origin.installation
        # Protect all native profiles/receipts and both original/current program
        # namespaces, not only files in this currently selected workspace.
        protected = (origin.profile.parent.parent,
                     origin.program.parent.parent.parent,
                     active.program.parent.parent.parent)
        for root in protected:
            boundary = root.resolve(strict=False)
            if destination == boundary or boundary in destination.parents:
                raise NativeEntryError('NATIVE_ENTRY_ARGUMENTS')
    if os.path.lexists(destination):
        raise NativeEntryError('NATIVE_ENTRY_ARGUMENTS')
    return destination


def _native_self_check(arguments):
    """Noninteractive diagnostics: serialize managed reads, never admit startup."""
    import argparse
    import json
    import station_native_update as native_update
    parser = argparse.ArgumentParser(description='Read-only Stock & Sleeve desktop readiness check')
    parser.add_argument('--self-check', action='store_true')
    parser.add_argument('--report', type=Path, help='Exclusively create a safe report outside workspace/application folders')
    args = parser.parse_args(arguments)
    capability = None
    try:
        raw_profile = os.environ.get('ROCA_DATA_HOME')
        profile = _absolute_entry_path(raw_profile) if raw_profile is not None else None
        options = {'profile': profile, 'running_executable': Path(sys.executable)}
        startup = native_update.classify_startup(**options)
        if startup.kind == 'managed':
            capability = native_update.acquire_startup(startup)
            # Revalidate the actual selected image while the existing descriptor
            # is held. Do NOT call begin_admission or write a sticky marker.
            startup = native_update.classify_startup(**options)
            if startup.kind != 'managed':
                raise NativeEntryError('NATIVE_ENTRY_ENVIRONMENT')
            native_update.selected_installation(startup)
        elif startup.kind != 'legacy':
            raise NativeEntryError('NATIVE_ENTRY_ENVIRONMENT')
        destination = (_diagnostic_destination(args.report, startup, native_update)
                       if args.report is not None else None)
        from station_diagnostics import readiness
        try:
            report = readiness()
        except RuntimeError as exc:
            message('Stock & Sleeve could not verify this pilot.\n\n' + str(exc), error=True)
            return 1
        content = json.dumps(report, indent=2)
        if destination is not None:
            # Exclusive create never truncates or follows an existing final link.
            # No parent mkdir, replacement, cleanup or partial overwrite.
            with destination.open('x', encoding='utf-8') as stream:
                stream.write(content + '\n')
        elif sys.stdout is not None:
            print(content)
        return 0 if report['ready'] else 1
    except (OSError, NativeEntryError):
        message('Stock & Sleeve could not save this diagnostic report. Choose a new file outside the application and workspace folders.',
                error=True)
        return 1
    except Exception:
        return _native_entry_failure()[0]
    finally:
        if capability is not None:
            try:
                capability.close()
            except Exception as error:
                # Keep an adverse primary adverse; cleanup can never return success.
                # The ordinary fixed GUI boundary also protects windowed diagnostics.
                return _native_gui_failure(error)

def main():
    # Explicit installer-only new-profile mode is noninteractive and never
    # upgrades an existing profile. Its completion file is the installer ACK.
    if '--initialize-new-pilot-profile' in sys.argv[1:]:
        if sys.argv[1:] != ['--initialize-new-pilot-profile']:
            return 2
        try:
            _guard_fresh_initializer()
            from station_pilot_provision import initialize_new_pilot
            initialize_new_pilot()
        except Exception:
            return 1
        return 0
    entry_code, installation = _native_entry(sys.argv[1:])
    if entry_code is not None:
        return entry_code
    # Read-only diagnostics hold the existing managed gate without startup admission.
    if '--self-check' in sys.argv[1:]:
        return _native_self_check(sys.argv[1:])
    capability = None
    try:
        try:
            startup_code, capability = _prepare_native_startup(installation)
        except Exception:
            return _native_entry_failure()[0]
        if startup_code is not None:
            return startup_code
        return _main_admitted(capability)
    except Exception as error:
        return _native_gui_failure(error)
    finally:
        if capability is not None:
            try:
                capability.close()
            except Exception as error:
                return _native_gui_failure(error)


def _verify_native_entry_admission(capability):
    """Even the private worker refuses forged/absent managed admission."""
    import station_native_update as native_update
    raw_profile = os.environ.get('ROCA_DATA_HOME')
    profile = _absolute_entry_path(raw_profile) if raw_profile is not None else None
    if capability is None:
        startup = native_update.classify_startup(
            profile=profile, running_executable=Path(sys.executable))
        if startup.kind != 'legacy':
            raise NativeEntryError('NATIVE_ENTRY_ENVIRONMENT')
        return
    if profile is None:
        raise NativeEntryError('NATIVE_ENTRY_ENVIRONMENT')
    installation = native_update.verify_admission_capability(
        capability, profile=profile, running_executable=Path(sys.executable))
    for key, value in _validated_environment(installation).items():
        if os.environ.get(key) != value:
            raise NativeEntryError('NATIVE_ENTRY_ENVIRONMENT')


def _main_admitted(capability):
    _verify_native_entry_admission(capability)
    from station_paths import resolve_paths
    log_path = None
    logger = logging.getLogger('roca.desktop')
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        root = resolve_paths().data
        log_path = root / 'station_data' / 'station.log'
        if getattr(sys, 'frozen', False):
            os.environ.setdefault('ROCA_STATION_PORT', '8877')
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(log_path, maxBytes=2_000_000, backupCount=2, encoding='utf-8', delay=True)
        handler.setFormatter(logging.Formatter('%(asctime)s %(message)s'))
        logger.addHandler(handler)
        with redirect_stdout(LogStream(logger)), redirect_stderr(LogStream(logger)):
            import roca_to_square as core
            if '--stop' in sys.argv[1:]:
                stop_station(core)
            else:
                if capability is None:
                    core.launch_desktop_station(reuse_existing=True)
                else:
                    core.launch_desktop_station(reuse_existing=True,
                                                _native_admission=capability)
    except Exception as exc:
        if _is_native_gui_error(exc):
            return _native_gui_failure(exc)
        logger.exception('Roca desktop launcher could not complete')
        detail = str(exc)+'\n\n' if isinstance(exc, RuntimeError) else ''
        guidance = (f'Check {log_path} for details. ' if log_path else
                    'No store profile was opened. Use the installed Pilot shortcut. ')
        recovery = ('Extract the complete pilot download again if files are missing.\n\n'
                    if getattr(sys, 'frozen', False) else
                    'If dependencies are missing, run Install dependencies.cmd.\n\n')
        message('Stock & Sleeve could not complete this action.\n\n'+detail+guidance+
                recovery+
                'Keep station_data and outputs; they contain your saved work.', error=True)
        return 1
    finally:
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)
    return 0


if __name__ == '__main__':
    sys.exit(main())
