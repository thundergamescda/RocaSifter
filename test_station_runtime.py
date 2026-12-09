"""Real loopback HTTP checks for background launch, identity and graceful stopping."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

import requests
import roca_to_square as core
import station_desktop
from station_runtime import RuntimeControl, current_build, read_runtime, running_status
from station_service import StationService


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.settings = patch.object(core, 'SETTINGS_FILE', str(Path(self.directory.name)/'settings.json'))
        self.settings.start()
        self.server = core.HTTPServer(('127.0.0.1', 0), core.RocaStationHandler)
        self.server.station = StationService(core)
        self.control = self.server.runtime_control = RuntimeControl(self.server, core)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f'http://127.0.0.1:{self.server.server_port}'
        self.client = requests.Session()
        self.client.trust_env = False

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.control.close()
        self.thread.join(timeout=3)
        self.client.close()
        self.settings.stop()
        self.directory.cleanup()

    def post(self, path, data, **kwargs):
        return self.client.post(self.base+path, json=data, timeout=4, **kwargs)

    def test_runtime_identity_hides_stop_secret_and_rejects_other_instances(self):
        record = read_runtime(core)
        self.assertEqual(running_status(record)['version'], core.APP_VERSION)
        public = self.client.get(self.base+'/api/runtime', timeout=3)
        self.assertNotIn(record['shutdownToken'], public.text)
        self.assertNotIn('pid', public.json())
        self.assertIsNone(running_status(dict(record, instance='another-station')))
        self.assertEqual(self.post('/api/shutdown', {'token':'incorrect'}).status_code, 403)
        self.assertEqual(self.post('/api/shutdown', {'token':'\u2603'}).status_code, 403)
        foreign = self.post('/api/shutdown', {'token':record['shutdownToken']},
                            headers={'Origin':'https://unrelated.example'})
        self.assertEqual(foreign.status_code, 403)
        self.assertFalse(self.control.stopping.is_set())

    def test_start_again_reopens_same_instance_without_another_service(self):
        with patch.object(core,'PORT',self.server.server_port), patch.object(core,'open_station_browser',return_value=True) as browser:
            core.launch_desktop_station(reuse_existing=True)
        browser.assert_called_once_with(self.base)
        self.assertEqual(read_runtime(core)['instance'], self.control.record['instance'])

    def test_in_app_quit_rejects_foreign_missing_and_stale_actions(self):
        data={'instance':self.control.record['instance']}
        headers={'Origin':self.base,'X-SS-User-Action':'quit'}
        self.assertEqual(self.post('/api/quit',data).status_code,403)
        self.assertEqual(self.post('/api/quit',data,headers={'Origin':self.base}).status_code,403)
        self.assertEqual(self.post('/api/quit',data,headers=headers|{'Origin':'https://other.example'}).status_code,403)
        self.assertEqual(self.post('/api/quit',{'instance':'previous-session'},headers=headers).status_code,409)
        self.assertFalse(self.control.stopping.is_set())
        self.assertEqual(self.post('/api/quit',data,headers=headers).status_code,202)
        self.thread.join(timeout=3)
        self.assertFalse(self.thread.is_alive())
        self.assertTrue(self.server.station.stop_event.is_set())

    def test_old_version_is_not_reopened(self):
        self.control.record['version'] = 'older-test-release'
        with patch.object(core,'PORT',self.server.server_port), patch.object(core,'open_station_browser') as browser:
            with self.assertRaisesRegex(RuntimeError,'older Roca version'):
                core.launch_desktop_station(reuse_existing=True)
        browser.assert_not_called()

    def test_another_build_with_same_version_is_not_silently_reopened(self):
        self.control.record['build']='package:'+'a'*64
        with patch.object(core,'PORT',self.server.server_port),patch.object(core,'open_station_browser') as browser:
            with self.assertRaisesRegex(RuntimeError,'different Stock & Sleeve build'):
                core.launch_desktop_station(reuse_existing=True)
        browser.assert_not_called()

    def test_stop_waits_for_active_receiving_and_refuses_new_writes(self):
        started = threading.Event()
        release = threading.Event()
        result = []

        def receive(_):
            started.set()
            if not release.wait(4):
                raise AssertionError('Test did not release receiving')
            return {'id':'in-flight','inventory_status':'received'}

        def do_receive():
            # A separate session avoids sharing the pool with the stop request.
            with requests.Session() as client:
                client.trust_env = False
                result.append(client.post(self.base+'/api/receipts/in-flight/receive',json={},timeout=6))

        worker = threading.Thread(target=do_receive)
        with patch.object(self.server.station,'receive',side_effect=receive) as receiving:
            worker.start()
            try:
                self.assertTrue(started.wait(2))
                response = self.post('/api/shutdown',{'token':self.control.record['shutdownToken']})
                self.assertEqual(response.status_code,202)
                self.assertTrue(self.thread.is_alive(),'Shutdown must wait for the active operation')
                self.assertTrue(self.server.station.stop_event.is_set())
                self.assertEqual(self.post('/api/import',{'csv':'must not import'}).status_code,503)
            finally:
                release.set()
                worker.join(timeout=6)
            self.thread.join(timeout=3)
            self.assertFalse(self.thread.is_alive())
            self.assertEqual(result[0].status_code,200)
            self.assertEqual(result[0].json()['receipt']['inventory_status'],'received')
            receiving.assert_called_once()

    def test_stop_waits_for_active_cloud_work_without_holding_local_save_lock(self):
        started=threading.Event();release=threading.Event();local_access=threading.Event();result=[]
        station=self.server.station

        def create_customer(data,**_):
            with station.cloud.lock:
                started.set()
                if not station.stop_event.wait(4):raise AssertionError('Stop was not requested')
                # Teardown must not hold this lock while waiting for cloud work.
                with station.lock:local_access.set()
                if not release.wait(4):raise AssertionError('Test did not release cloud operation')
                return {'customer_id':'fictional-finished-customer'}

        def cloud_request():
            with requests.Session() as client:
                client.trust_env=False
                result.append(client.post(self.base+'/api/cloud/customer',json={'request_key':'fixture','sessionId':'a'*32},timeout=7))

        worker=threading.Thread(target=cloud_request)
        with patch.object(station.cloud,'create_customer',side_effect=create_customer) as creating:
            worker.start()
            try:
                self.assertTrue(started.wait(2))
                response=self.post('/api/shutdown',{'token':self.control.record['shutdownToken']})
                self.assertEqual(response.status_code,202)
                self.assertTrue(local_access.wait(2),'Shutdown must release the local lock before draining cloud work')
                self.assertTrue(self.thread.is_alive(),'Stop must wait for the active cloud operation')
                self.assertEqual(self.post('/api/cloud/customer',{'request_key':'too-late','sessionId':'a'*32}).status_code,503)
                self.assertEqual(self.post('/api/import',{'csv':'must not import'}).status_code,503)
            finally:
                release.set();worker.join(timeout=7)
            self.thread.join(timeout=3)
            self.assertFalse(worker.is_alive());self.assertFalse(self.thread.is_alive())
            self.assertEqual(len(result),1);self.assertEqual(result[0].status_code,200)
            self.assertEqual(result[0].json(),{'customer_id':'fictional-finished-customer'})
            creating.assert_called_once()

    def test_cloud_requests_queued_before_stop_are_rejected_after_lock_is_released(self):
        class ObservedLock:
            def __init__(self):
                self.lock=threading.RLock();self.condition=threading.Condition();self.blocked=0
            def __enter__(self):
                if not self.lock.acquire(blocking=False):
                    with self.condition:
                        self.blocked+=1;self.condition.notify_all()
                    self.lock.acquire()
                return self
            def __exit__(self,*_):self.lock.release()
            def wait_for_blocked(self,count):
                with self.condition:return self.condition.wait_for(lambda:self.blocked>=count,timeout=3)

        gate=ObservedLock();results=[]

        def cloud_request(method,path):
            with requests.Session() as client:
                client.trust_env=False
                results.append(client.request(method,self.base+path,json={} if method=='POST' else None,timeout=7))

        station=self.server.station
        with patch.object(station.cloud,'lock',gate),patch.object(station.cloud,'status') as status, \
             patch.object(station.cloud,'create_customer') as creating:
            writer=threading.Thread(target=cloud_request,args=('POST','/api/cloud/customer'))
            reader=threading.Thread(target=cloud_request,args=('GET','/api/cloud/session'))
            with gate:
                writer.start();reader.start()
                self.assertTrue(gate.wait_for_blocked(2),'Both requests must reach cloud admission before stop')
                self.assertEqual(self.post('/api/shutdown',{'token':self.control.record['shutdownToken']}).status_code,202)
                self.assertTrue(self.thread.is_alive(),'Shutdown must drain the occupied cloud lock')
            writer.join(timeout=7);reader.join(timeout=7);self.thread.join(timeout=3)
            self.assertFalse(writer.is_alive());self.assertFalse(reader.is_alive());self.assertFalse(self.thread.is_alive())
            self.assertEqual(len(results),2)
            self.assertEqual(sorted(result.status_code for result in results),[503,503])
            status.assert_not_called();creating.assert_not_called()

    def test_stop_shortcut_can_be_cancelled(self):
        with patch.object(station_desktop,'message',return_value=False):
            station_desktop.stop_station(core)
        self.assertFalse(self.control.stopping.is_set())

    def test_updater_stops_only_the_identified_station_through_its_local_endpoint(self):
        import roca_update
        def close_when_stopped():
            self.thread.join()
            self.server.server_close()
        closer=threading.Thread(target=close_when_stopped,daemon=True)
        closer.start()
        roca_update.stop_existing_station(Path(core.SETTINGS_FILE).parent,self.server.server_port,lambda *_:None,timeout=4)
        closer.join(timeout=2)
        self.assertFalse(closer.is_alive())
        self.assertTrue(self.control.stopping.is_set())
        self.assertTrue(self.server.station.stop_event.is_set())

    def test_runtime_cleanup_preserves_newer_instance_record(self):
        replacement = dict(self.control.record,instance='new-instance')
        self.control.path.write_text(json.dumps(replacement),encoding='utf-8')
        self.control.close()
        self.assertEqual(read_runtime(core)['instance'],'new-instance')

    @unittest.skipUnless(os.name=='nt','Windows file sharing regression')
    def test_runtime_cleanup_retries_a_stop_poll_reader_sharing_violation(self):
        reader=self.control.path.open('rb')
        started=threading.Event();finished=threading.Event()
        def close():
            started.set();self.control.close();finished.set()
        closer=threading.Thread(target=close)
        closer.start()
        try:
            self.assertTrue(started.wait(2))
            self.assertFalse(finished.wait(.1),'Cleanup must retry while a Stop reader denies deletion')
        finally:
            reader.close();closer.join(timeout=3)
        self.assertTrue(finished.is_set());self.assertFalse(self.control.path.exists())


class DesktopLifecycleTests(unittest.TestCase):
    def test_build_identity_tracks_program_inputs_and_requires_packaged_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);fixture=SimpleNamespace(APP_DIR=str(root))
            (root/'station.js').write_text('first',encoding='utf-8')
            first=current_build(fixture)
            (root/'settings.json').write_text('merchant fixture must not affect program identity',encoding='utf-8')
            self.assertEqual(first,current_build(fixture))
            (root/'station.js').write_text('changed',encoding='utf-8')
            self.assertNotEqual(first,current_build(fixture))
            with patch.object(sys,'frozen',True,create=True):
                with self.assertRaisesRegex(RuntimeError,'build record'):current_build(fixture)
                (root/'desktop_build.json').write_text(json.dumps({'build_id':'b'*64}),encoding='utf-8')
                self.assertEqual(current_build(fixture),'package:'+'b'*64)
                (root/'desktop_build.json').write_text(json.dumps({'build_id':'invalid'}),encoding='utf-8')
                with self.assertRaisesRegex(RuntimeError,'build record'):current_build(fixture)

    def test_launch_finally_drains_cloud_before_closing_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory)/'station_data').mkdir()
            station=SimpleNamespace(lock=threading.RLock(),cloud=SimpleNamespace(lock=threading.RLock()),
                                    stop_event=threading.Event(),watcher=None,start_watcher=Mock(),
                                    pricing=SimpleNamespace(start=Mock(),worker=None))
            cloud_started=threading.Event();release_cloud=threading.Event();local_access=threading.Event()
            serving=threading.Event();exit_loop=threading.Event();errors=[]

            def serve_forever():
                serving.set()
                if not exit_loop.wait(4):raise AssertionError('Test did not exit fake serve loop')

            server=SimpleNamespace(server_port=23456,serve_forever=serve_forever,server_close=Mock())

            def cloud_work():
                with station.cloud.lock:
                    cloud_started.set()
                    if not station.stop_event.wait(4):raise AssertionError('Launcher cleanup did not start')
                    with station.lock:local_access.set()
                    if not release_cloud.wait(4):raise AssertionError('Test did not release cloud work')

            def launch():
                try:core.launch_desktop_station()
                except BaseException as error:errors.append(error)

            with patch.object(core,'SETTINGS_FILE',str(Path(directory)/'settings.json')), \
                 patch.object(core,'PORT',23456),patch.object(core,'HTTPServer',return_value=server), \
                 patch.object(core,'open_station_browser',return_value=True), \
                 patch('station_service.StationService',return_value=station),patch('roca_update.update_in_progress',return_value=False):
                worker=threading.Thread(target=cloud_work);launcher=threading.Thread(target=launch)
                worker.start();self.assertTrue(cloud_started.wait(2));launcher.start()
                try:
                    self.assertTrue(serving.wait(2));exit_loop.set()
                    self.assertTrue(station.stop_event.wait(2))
                    self.assertTrue(local_access.wait(2),'Launcher must not nest local/cloud drain locks')
                    self.assertTrue(launcher.is_alive(),'Launcher must wait for its cloud operation')
                    self.assertTrue(server.runtime_control.stopping.is_set())
                    server.server_close.assert_not_called()
                    self.assertIsNotNone(read_runtime(core),'Runtime identity must remain until work drains')
                finally:
                    exit_loop.set();release_cloud.set();worker.join(timeout=4);launcher.join(timeout=4)
                self.assertFalse(worker.is_alive());self.assertFalse(launcher.is_alive());self.assertEqual(errors,[])
                server.server_close.assert_called_once();self.assertIsNone(read_runtime(core))

    def test_separate_process_reopens_and_stops_without_losing_saved_records(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = str(Path(directory)/'settings.json')
            with socket.socket() as listener:
                listener.bind(('127.0.0.1',0))
                port = listener.getsockname()[1]
            script = '''import sys
import faulthandler
import station_runtime
import roca_to_square as core
core.SETTINGS_FILE=sys.argv[1]
core.PORT=int(sys.argv[2])
core.open_station_browser=lambda url: True
original_stop=station_runtime.RuntimeControl.request_stop
def diagnostic_stop(self):
    faulthandler.dump_traceback_later(8)
    return original_stop(self)
station_runtime.RuntimeControl.request_stop=diagnostic_stop
try:
    core.launch_desktop_station(reuse_existing=True)
finally:
    faulthandler.cancel_dump_traceback_later()
'''
            command = [sys.executable,'-c',script,settings,str(port)]
            process = subprocess.Popen(command,cwd=Path(core.__file__).parent,
                                       stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
            try:
                with patch.object(core,'SETTINGS_FILE',settings):
                    deadline = time.monotonic()+6
                    record = None
                    while time.monotonic()<deadline:
                        record=read_runtime(core)
                        if running_status(record):
                            break
                        time.sleep(.05)
                    self.assertIsNotNone(running_status(record),'Background station did not start')
                    service=StationService(core)
                    service.store.put('lifecycle-test','saved before stopping')
                    reopened=subprocess.run(command,cwd=Path(core.__file__).parent,
                                            capture_output=True,text=True,timeout=6)
                    self.assertEqual(reopened.returncode,0,reopened.stdout+reopened.stderr)
                    self.assertIsNone(process.poll(),'Original background process must keep running')
                    self.assertEqual(read_runtime(core)['instance'],record['instance'])
                    with patch.object(station_desktop,'message',return_value=True) as notice:
                        station_desktop.stop_station(core)
                    stopped_notice=notice.call_args.args[0]
                    if 'has stopped' not in stopped_notice:
                        exit_before_cleanup=process.poll()
                        if process.poll() is None:process.kill()
                        diagnostics,_=process.communicate(timeout=3)
                        self.fail(f'{stopped_notice}\nChild exit before test cleanup: {exit_before_cleanup!r}\nChild diagnostics:\n{diagnostics}')
                    output,_=process.communicate(timeout=6)
                    self.assertEqual(process.returncode,0,output)
                    self.assertIsNone(read_runtime(core))
                    self.assertEqual(service.store.get('lifecycle-test'),'saved before stopping')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=3)


class NativeManagedAdmissionTests(unittest.TestCase):
    """No native process/file/browser effects: test actual Core orchestration."""
    def setUp(self):
        self.profile = Path(os.path.abspath(os.path.join(os.sep, 'native-runtime-fixture')))
        self.installation = SimpleNamespace(profile=self.profile, port=23456)
        self.startup = SimpleNamespace(kind='managed')
        self.capability = Mock()
        self.order = []
        self.observer = SimpleNamespace(
            finish_runtime=Mock(side_effect=lambda: (
                self.order.append('browser-finish'), self.observer.seal())),
            seal=Mock(side_effect=lambda: self.order.append('browser-seal')),
            close=Mock(side_effect=lambda: self.order.append('browser-close')))
        self.api = SimpleNamespace(
            classify_startup=Mock(side_effect=lambda **kwargs:
                self.order.append('classify') or self.startup),
            selected_installation=Mock(return_value=self.installation),
            acquire_startup=Mock(side_effect=lambda startup:
                self.order.append('acquire') or self.capability),
            begin_admission=Mock(side_effect=lambda cap:
                self.order.append('sticky') or self.installation),
            verify_admission_capability=Mock(side_effect=lambda *args, **kwargs:
                self.order.append('verify') or self.installation),
            complete_admission=Mock(side_effect=lambda *args, **kwargs:
                self.order.append('complete')),
            complete_cli=Mock(side_effect=lambda cap: self.order.append('cli-complete')),
            browser_observer=Mock(return_value=self.observer),
        )
        self.capability.close.side_effect = lambda: self.order.append('cap-close')
        for patcher in (
                patch.dict(sys.modules, {'station_native_update': self.api}),
                patch.object(core, 'SETTINGS_FILE', str(self.profile / 'roca_settings.json')),
                patch.object(core, 'DATA_DIR', str(self.profile)),
                patch.object(core, 'PORT', 23456)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def launch_fixture(self, *, browser=True, bind_error=False):
        from contextlib import ExitStack
        stack = ExitStack()
        station = SimpleNamespace(lock=threading.RLock(),
            cloud=SimpleNamespace(lock=threading.RLock()), stop_event=threading.Event(),
            watcher=None, start_watcher=Mock(),
            pricing=SimpleNamespace(start=Mock(), worker=None))
        record = {'instance': 'a' * 48, 'shutdownToken': 'b' * 64, 'port': 23456,
                  'version': core.APP_VERSION, 'pid': 12345, 'build': 'package:' + 'c' * 64}
        control = SimpleNamespace(record=record, stopping=threading.Event(),
            close=Mock(side_effect=lambda: self.order.append('runtime-close')))
        server = SimpleNamespace(server_port=23456,
            serve_forever=Mock(side_effect=lambda: self.order.append('serve')),
            server_close=Mock(side_effect=lambda: self.order.append('server-close')))
        def bind(*args):
            self.order.append('bind')
            if bind_error:
                raise OSError('owned port already bound')
            return server
        def open_browser(*args, **kwargs):
            self.order.append('browser')
            return browser
        stack.enter_context(patch.object(core, 'HTTPServer', side_effect=bind))
        browser_mock = stack.enter_context(patch.object(core, 'open_station_browser',
                                                        side_effect=open_browser))
        stack.enter_context(patch('station_service.StationService',
            side_effect=lambda *args: self.order.append('service') or station))
        stack.enter_context(patch('station_runtime.RuntimeControl',
            side_effect=lambda *args: self.order.append('runtime') or control))
        probe = stack.enter_context(patch('roca_update.update_in_progress',
            side_effect=AssertionError('MANAGED_MUST_NOT_SELF_PROBE')))
        self.addCleanup(stack.close)
        return SimpleNamespace(stack=stack, station=station, control=control,
            server=server, record=record, browser=browser_mock, probe=probe)

    def test_direct_managed_start_marks_before_effects_and_completes_only_after_real_owner_and_browser(self):
        fixture = self.launch_fixture()
        with fixture.stack:
            core.launch_desktop_station()
        self.assertLess(self.order.index('sticky'), self.order.index('bind'))
        self.assertLess(self.order.index('sticky'), self.order.index('service'))
        self.assertLess(self.order.index('runtime'), self.order.index('browser'))
        self.assertLess(self.order.index('browser'), self.order.index('complete'))
        self.assertLess(self.order.index('complete'), self.order.index('serve'))
        self.api.complete_admission.assert_called_once_with(self.capability, fixture.record)
        self.capability.close.assert_called_once_with()
        fixture.probe.assert_not_called()

    def test_entry_owned_capability_is_verified_not_reacquired_or_probed(self):
        fixture = self.launch_fixture()
        with fixture.stack:
            core.launch_desktop_station(_native_admission=self.capability)
        self.api.verify_admission_capability.assert_called_once_with(
            self.capability, profile=self.profile, running_executable=Path(sys.executable))
        self.api.classify_startup.assert_not_called()
        self.api.acquire_startup.assert_not_called()
        self.api.begin_admission.assert_not_called()
        self.api.complete_admission.assert_called_once_with(self.capability, fixture.record)
        fixture.probe.assert_not_called()

    def test_forged_or_stale_capability_fails_before_bind_service_or_legacy_probe(self):
        self.api.verify_admission_capability.side_effect = RuntimeError('NU_CAPABILITY_INVALID')
        with patch.object(core, 'HTTPServer') as bind, \
                patch('station_service.StationService') as service, \
                patch('roca_update.update_in_progress') as probe:
            with self.assertRaisesRegex(RuntimeError, 'NU_CAPABILITY_INVALID'):
                core.launch_desktop_station(_native_admission={'skip': True})
        bind.assert_not_called()
        service.assert_not_called()
        probe.assert_not_called()
        self.api.acquire_startup.assert_not_called()

    def test_poisoned_managed_profile_or_port_fails_before_sticky_write_and_service(self):
        self.installation.port = 23457
        with patch.object(core, 'HTTPServer') as bind:
            with self.assertRaisesRegex(RuntimeError, 'profile or port'):
                core.launch_desktop_station()
        self.api.acquire_startup.assert_not_called()
        self.api.begin_admission.assert_not_called()
        bind.assert_not_called()
        self.capability.close.assert_not_called()
        # A genuinely verified transferred descriptor must not leak on a later
        # effective profile/port mismatch. A forged descriptor is never called.
        with patch.object(core, 'HTTPServer') as bind:
            with self.assertRaisesRegex(RuntimeError, 'profile or port'):
                core.launch_desktop_station(_native_admission=self.capability)
        bind.assert_not_called()
        self.capability.close.assert_called_once_with()

    def test_browser_failure_preserves_original_cleanup_and_never_completes_admission(self):
        fixture = self.launch_fixture(browser=False)
        with fixture.stack, self.assertRaisesRegex(RuntimeError, 'Chrome could not be launched'):
            core.launch_desktop_station(reuse_existing=True)
        self.api.complete_admission.assert_not_called()
        self.assertTrue(fixture.station.stop_event.is_set())
        self.assertTrue(fixture.control.stopping.is_set())
        fixture.server.server_close.assert_called_once_with()
        fixture.control.close.assert_called_once_with()
        self.capability.close.assert_called_once_with()

    def test_owner_validation_failure_never_serves_and_still_drains_before_runtime_close(self):
        self.api.complete_admission.side_effect = RuntimeError('NU_RUNTIME_OWNER_INVALID')
        fixture = self.launch_fixture()
        with fixture.stack, self.assertRaisesRegex(RuntimeError, 'NU_RUNTIME_OWNER_INVALID'):
            core.launch_desktop_station()
        fixture.server.serve_forever.assert_not_called()
        self.assertTrue(fixture.station.stop_event.is_set())
        fixture.control.close.assert_called_once_with()
        self.capability.close.assert_called_once_with()

    def test_reused_runtime_completes_only_after_current_status_build_and_browser_match(self):
        fixture = self.launch_fixture(bind_error=True)
        status = {key: fixture.record[key] for key in ('instance', 'version', 'build')}
        status['stopping'] = False
        with fixture.stack, patch('station_runtime.read_runtime', return_value=fixture.record), \
                patch('station_runtime.running_status', return_value=status), \
                patch('station_runtime.current_build', return_value=fixture.record['build']):
            core.launch_desktop_station(reuse_existing=True)
        self.api.complete_admission.assert_called_once_with(
            self.capability, fixture.record, reused=True)
        self.assertLess(self.order.index('browser'), self.order.index('complete'))
        self.capability.close.assert_called_once_with()
        fixture.probe.assert_not_called()

    def test_only_positive_legacy_classification_reaches_original_two_update_probes(self):
        self.api.classify_startup.return_value = SimpleNamespace(kind='legacy')
        with patch('roca_update.update_in_progress', return_value=False) as probe, \
                patch.object(core, 'HTTPServer', side_effect=OSError('occupied')):
            with self.assertRaisesRegex(RuntimeError, 'already in use'):
                core.launch_desktop_station()
        self.assertEqual([item.args for item in probe.call_args_list], [
            (core.APP_DIR,), (str(self.profile),)])
        self.api.acquire_startup.assert_not_called()
        self.api.begin_admission.assert_not_called()

    def test_direct_csv_classification_failure_precedes_csv_read_labels_and_upload(self):
        self.api.classify_startup.side_effect = RuntimeError('NU_ORIGIN_INVALID')
        with patch.object(sys, 'argv', ['roca_to_square.py', '--csv', 'fixture.csv', '--dry-run']), \
                patch.object(core, 'parse_roca_csv') as read, \
                patch.object(core, 'generate_zebra_pdf_labels') as pdf, \
                patch.object(core, 'generate_zebra_zpl') as zpl, \
                patch.object(core, 'upload_to_square') as upload:
            with self.assertRaisesRegex(RuntimeError, 'NU_ORIGIN_INVALID'):
                core.main()
        read.assert_not_called()
        pdf.assert_not_called()
        zpl.assert_not_called()
        upload.assert_not_called()

    def test_direct_csv_completion_holds_original_gate_until_all_outputs_finish(self):
        with patch.object(sys, 'argv', ['roca_to_square.py', '--csv', 'fixture.csv', '--dry-run']), \
                patch.object(core, 'parse_roca_csv',
                    side_effect=lambda *a, **k: self.order.append('csv') or [{'sku': 'fictional'}]), \
                patch.object(core, 'generate_zebra_pdf_labels',
                    side_effect=lambda *a, **k: self.order.append('pdf')), \
                patch.object(core, 'generate_zebra_zpl',
                    side_effect=lambda *a, **k: self.order.append('zpl')), \
                patch.object(core, 'upload_to_square') as upload:
            core.main()
        self.assertEqual(self.order, [
            'classify', 'acquire', 'sticky', 'csv', 'pdf', 'zpl', 'cli-complete', 'cap-close'])
        self.api.complete_cli.assert_called_once_with(self.capability)
        upload.assert_not_called()

    def test_direct_csv_error_closes_original_gate_without_claiming_completion(self):
        with patch.object(sys, 'argv', ['roca_to_square.py', '--csv', 'fixture.csv', '--dry-run']), \
                patch.object(core, 'parse_roca_csv', side_effect=RuntimeError('CSV fixture failure')):
            with self.assertRaisesRegex(RuntimeError, 'CSV fixture failure'):
                core.main()
        self.api.complete_cli.assert_not_called()
        self.capability.close.assert_called_once_with()

    def test_new_owner_browser_observer_gets_same_capability_record_and_is_sealed_before_owner_removal(self):
        fixture = self.launch_fixture()
        with fixture.stack:
            core.launch_desktop_station()
        self.api.browser_observer.assert_called_once_with(
            self.capability, fixture.record, _runtime_control=fixture.control)
        fixture.browser.assert_called_once_with(
            'http://127.0.0.1:23456', _native_launch_observer=self.observer)
        self.observer.seal.assert_called_once_with()
        self.observer.close.assert_called_once_with()
        self.assertLess(self.order.index('serve'), self.order.index('browser-seal'))
        self.assertLess(self.order.index('browser-seal'), self.order.index('runtime-close'))

    def test_managed_browser_owner_factory_failure_never_uses_legacy_popen_fallback(self):
        self.api.browser_observer.side_effect = RuntimeError('NU_BROWSER_OWNER_UNCERTAIN')
        fixture = self.launch_fixture()
        with fixture.stack, self.assertRaisesRegex(RuntimeError, 'NU_BROWSER_OWNER_UNCERTAIN'):
            core.launch_desktop_station()
        fixture.browser.assert_not_called()
        self.observer.seal.assert_not_called()
        self.observer.close.assert_not_called()
        self.api.complete_admission.assert_not_called()
        fixture.server.serve_forever.assert_not_called()
        fixture.control.close.assert_called_once_with()
        self.capability.close.assert_called_once_with()

    def test_observer_seal_failure_still_closes_original_observer_and_runtime(self):
        error = RuntimeError('NU_BROWSER_OWNER_UNCERTAIN')
        self.observer.seal.side_effect = error
        fixture = self.launch_fixture()
        with fixture.stack, self.assertRaises(RuntimeError) as raised:
            core.launch_desktop_station()
        self.assertIs(raised.exception, error)
        self.observer.finish_runtime.assert_called_once_with()
        self.observer.seal.assert_called_once_with()
        self.observer.close.assert_called_once_with()
        fixture.control.close.assert_called_once_with()
        fixture.server.server_close.assert_called_once_with()
        self.capability.close.assert_called_once_with()
        self.assertEqual(fixture.browser.call_count, 1)

    def test_reused_browser_observer_is_sealed_before_admission_and_never_closes_other_runtime(self):
        fixture = self.launch_fixture(bind_error=True)
        status = {key: fixture.record[key] for key in ('instance', 'version', 'build')}
        status['stopping'] = False
        with fixture.stack, patch('station_runtime.read_runtime', return_value=fixture.record), \
                patch('station_runtime.running_status', return_value=status), \
                patch('station_runtime.current_build', return_value=fixture.record['build']):
            core.launch_desktop_station(reuse_existing=True)
        self.api.browser_observer.assert_called_once_with(self.capability, fixture.record)
        self.assertLess(self.order.index('browser-seal'), self.order.index('complete'))
        fixture.control.close.assert_not_called()
        self.capability.close.assert_called_once_with()

    def test_original_custody_retains_runtime_and_bound_socket_until_finish_then_releases_gate_last(self):
        fixture = self.launch_fixture()
        def finish():
            self.order.append('browser-finish')
            fixture.control.close.assert_not_called()
            fixture.server.server_close.assert_not_called()
            self.observer.close.assert_not_called()
            self.observer.seal()
        self.observer.finish_runtime.side_effect = finish
        with fixture.stack:
            core.launch_desktop_station()
        self.observer.finish_runtime.assert_called_once_with()
        self.assertLess(self.order.index('browser-finish'), self.order.index('runtime-close'))
        self.assertLess(self.order.index('runtime-close'), self.order.index('server-close'))
        self.assertLess(self.order.index('server-close'), self.order.index('browser-close'))

    def test_custody_failure_remains_adverse_after_every_owned_cleanup_is_attempted(self):
        fixture = self.launch_fixture()
        primary = RuntimeError('custody must stay adverse')
        self.observer.finish_runtime.side_effect = primary
        fixture.control.close.side_effect = RuntimeError('runtime cleanup secondary')
        fixture.server.server_close.side_effect = RuntimeError('socket cleanup secondary')
        self.observer.close.side_effect = RuntimeError('gate cleanup secondary')
        with fixture.stack, self.assertRaises(RuntimeError) as raised:
            core.launch_desktop_station()
        self.assertIs(raised.exception, primary)
        self.observer.finish_runtime.assert_called_once_with()
        fixture.control.close.assert_called_once_with()
        fixture.server.server_close.assert_called_once_with()
        self.observer.close.assert_called_once_with()
        self.assertEqual(primary.__notes__, ['Workspace shutdown also needs attention.'] * 3)
        self.capability.close.assert_called_once_with()

    def test_partial_launch_owner_survives_original_failure_and_custody_error_never_masks_it(self):
        fixture = self.launch_fixture()
        primary = RuntimeError('original managed launch failure')
        fixture.browser.side_effect = primary
        self.observer.finish_runtime.side_effect = RuntimeError('custody secondary')
        self.observer.close.side_effect = RuntimeError('owner cleanup secondary')
        with fixture.stack, self.assertRaises(RuntimeError) as raised:
            core.launch_desktop_station()
        self.assertIs(raised.exception, primary)
        self.api.browser_observer.assert_called_once_with(
            self.capability, fixture.record, _runtime_control=fixture.control)
        self.observer.finish_runtime.assert_called_once_with()
        self.observer.close.assert_called_once_with()
        fixture.control.close.assert_called_once_with()
        fixture.server.server_close.assert_called_once_with()
        fixture.server.serve_forever.assert_not_called()
        self.api.complete_admission.assert_not_called()
        self.assertEqual(primary.__notes__, ['Workspace shutdown also needs attention.'] * 2)
        self.capability.close.assert_called_once_with()

    def test_legacy_and_reused_entries_never_take_original_runtime_custody(self):
        legacy = self.launch_fixture()
        legacy.probe.side_effect = None
        legacy.probe.return_value = False
        with legacy.stack, patch.object(self.api, 'classify_startup',
                                       return_value=SimpleNamespace(kind='legacy')):
            core.launch_desktop_station()
        self.api.browser_observer.assert_not_called()
        self.observer.finish_runtime.assert_not_called()
        self.observer.seal.assert_not_called()
        self.observer.close.assert_not_called()
        legacy.control.close.assert_called_once_with()
        reused = self.launch_fixture(bind_error=True)
        status = {key: reused.record[key] for key in ('instance', 'version', 'build')}
        status['stopping'] = False
        with reused.stack, patch('station_runtime.read_runtime', return_value=reused.record), \
                patch('station_runtime.running_status', return_value=status), \
                patch('station_runtime.current_build', return_value=reused.record['build']):
            core.launch_desktop_station(reuse_existing=True)
        self.api.browser_observer.assert_called_once_with(self.capability, reused.record)
        self.observer.finish_runtime.assert_not_called()
        self.observer.seal.assert_called_once_with()
        self.observer.close.assert_called_once_with()
        reused.control.close.assert_not_called()
        reused.server.server_close.assert_not_called()

    def test_managed_predrain_failure_keeps_first_primary_and_always_attempts_custody_teardown(self):
        for partial_launch in (False, True):
            with self.subTest(partial_launch=partial_launch):
                self.order.clear()
                self.capability.close.reset_mock()
                self.observer.finish_runtime.reset_mock()
                self.observer.seal.reset_mock()
                self.observer.close.reset_mock()
                self.api.complete_admission.reset_mock()
                fixture = self.launch_fixture()
                drain_error = RuntimeError('managed drain fixture failure')
                launch_error = RuntimeError('original partial managed launch failure')
                if partial_launch:
                    fixture.browser.side_effect = launch_error
                with fixture.stack, patch('station_runtime.drain_station_work',
                                          side_effect=drain_error) as drain, \
                        self.assertRaises(RuntimeError) as raised:
                    core.launch_desktop_station()
                primary = launch_error if partial_launch else drain_error
                self.assertIs(raised.exception, primary)
                drain.assert_called_once_with(fixture.station)
                self.assertTrue(fixture.control.stopping.is_set())
                self.assertTrue(fixture.station.stop_event.is_set())
                self.observer.finish_runtime.assert_called_once_with()
                self.observer.seal.assert_called_once_with()
                fixture.control.close.assert_called_once_with()
                fixture.server.server_close.assert_called_once_with()
                self.observer.close.assert_called_once_with()
                self.capability.close.assert_called_once_with()
                self.assertLess(self.order.index('browser-finish'), self.order.index('runtime-close'))
                self.assertLess(self.order.index('runtime-close'), self.order.index('server-close'))
                self.assertLess(self.order.index('server-close'), self.order.index('browser-close'))
                self.assertEqual(getattr(primary, '__notes__', []),
                    ['Workspace shutdown also needs attention.'] if partial_launch else [])
                if partial_launch:
                    fixture.server.serve_forever.assert_not_called()
                    self.api.complete_admission.assert_not_called()
                else:
                    fixture.server.serve_forever.assert_called_once_with()
                    self.api.complete_admission.assert_called_once_with(
                        self.capability, fixture.record)
                self.assertEqual(fixture.browser.call_count, 1)

    def test_original_capability_close_fault_preserves_adverse_primaries_and_rejects_successful_exit(self):
        scenarios = ('transferred-profile', 'owned-begin', 'desktop-factory',
                     'desktop-success', 'cli-error', 'cli-success', 'cli-no-cards',
                     'cli-exit-none', 'cli-exit-nonzero', 'cli-interrupt')
        for scenario in scenarios:
            with self.subTest(scenario=scenario):
                self.capability.close.reset_mock()
                self.observer.finish_runtime.reset_mock()
                self.observer.seal.reset_mock()
                self.observer.close.reset_mock()
                self.api.complete_admission.reset_mock()
                self.api.complete_cli.reset_mock()
                cleanup_error = RuntimeError('private capability cleanup detail')
                self.capability.close.side_effect = cleanup_error
                primary = None
                if scenario == 'transferred-profile':
                    with patch.object(self.installation, 'port', 23457), \
                            self.assertRaises(RuntimeError) as raised:
                        core._native_core_startup(self.capability)
                    primary = cleanup_error.__context__
                    self.assertIn('profile or port', str(primary))
                elif scenario == 'owned-begin':
                    primary = RuntimeError('original owned admission error')
                    with patch.object(self.api, 'begin_admission', side_effect=primary), \
                            self.assertRaises(RuntimeError) as raised:
                        core._native_core_startup()
                elif scenario.startswith('desktop-'):
                    fixture = self.launch_fixture()
                    if scenario == 'desktop-factory':
                        primary = RuntimeError('original owner factory error')
                        with fixture.stack, patch.object(self.api, 'browser_observer',
                                                       side_effect=primary), \
                                self.assertRaises(RuntimeError) as raised:
                            core.launch_desktop_station()
                        fixture.server.serve_forever.assert_not_called()
                        self.observer.finish_runtime.assert_not_called()
                    else:
                        with fixture.stack, self.assertRaises(RuntimeError) as raised:
                            core.launch_desktop_station()
                        self.observer.finish_runtime.assert_called_once_with()
                    fixture.control.close.assert_called_once_with()
                    fixture.server.server_close.assert_called_once_with()
                else:
                    if scenario == 'cli-error':
                        primary = RuntimeError('original CSV error')
                    elif scenario == 'cli-exit-none':
                        primary = SystemExit(None)
                    elif scenario == 'cli-exit-nonzero':
                        primary = SystemExit(7)
                    elif scenario == 'cli-interrupt':
                        primary = KeyboardInterrupt()
                    read = (Mock(side_effect=primary) if primary is not None
                            else Mock(return_value=[] if scenario == 'cli-no-cards'
                                      else [{'sku': 'fictional'}]))
                    with patch.object(sys, 'argv',
                                      ['roca_to_square.py', '--csv', 'fixture.csv', '--dry-run']), \
                            patch.object(core, 'parse_roca_csv', read), \
                            patch.object(core, 'generate_zebra_pdf_labels') as pdf, \
                            patch.object(core, 'generate_zebra_zpl') as zpl, \
                            patch.object(core, 'upload_to_square') as upload, \
                            self.assertRaises(BaseException) as raised:
                        core.main()
                    upload.assert_not_called()
                    if scenario in ('cli-error', 'cli-exit-none', 'cli-exit-nonzero',
                                    'cli-interrupt', 'cli-no-cards'):
                        pdf.assert_not_called()
                        zpl.assert_not_called()
                        self.api.complete_cli.assert_not_called()
                    else:
                        self.api.complete_cli.assert_called_once_with(self.capability)
                self.capability.close.assert_called_once_with()
                adverse = (primary is not None
                           and not isinstance(primary, SystemExit)
                           or isinstance(primary, SystemExit) and primary.code not in (None, 0))
                if adverse:
                    self.assertIs(raised.exception, primary)
                    self.assertIsNot(raised.exception, cleanup_error)
                    self.assertEqual(primary.__notes__,
                                     ['Workspace shutdown also needs attention.'])
                else:
                    self.assertIs(raised.exception, cleanup_error)
                self.assertNotIn('private capability cleanup detail',
                                 ' '.join(getattr(raised.exception, '__notes__', [])))

if __name__ == '__main__':
    unittest.main()
