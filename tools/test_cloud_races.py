"""Deferred-response browser regressions for shared-credit identity/session races.

Loads real cloud.js with a small desktop shell. Auth/session/intents/adjustment
requests continue unchanged to the real owned loopback production handler and
CloudClient/encrypted protocol. Only upstream staff service is fictional; deferred
credit READ bodies remain component fixtures, not hosted finance/TOTP acceptance.
No public host, real provider or existing customer data is used.
"""
from datetime import datetime, timezone
import hashlib
import io
import os
import re
import stat
import requests
import uuid
import json
from pathlib import Path
import sys
import time
import unittest
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import tempfile
import threading
from unittest.mock import patch
import roca_to_square as core
from station_service import StationService
from station_cloud import CloudClient,ORIGIN
from test_station_cloud import SharedFixtureTransport,AdjustmentResolutionFixtureTransport,seed_historical_profile,installed_client,auth_login
from test_station_mfa import MfaFixtureTransport
REPORT=ROOT.parent/'evidence'/'auth-native'
A='11111111-1111-4111-8111-111111111111'
B='22222222-2222-4222-8222-222222222222'
C='33333333-3333-4333-8333-333333333333'
HTML='''<!doctype html><html><head><meta charset="utf-8"></head><body><nav id="navigation"></nav><section id="workflowContent"></section><div id="toast"></div><script>
const $=id=>document.getElementById(id),state={mode:'cloud',settings:{profile:{profileMode:__OWNED_PROFILE_MODE_JSON__}}};
function hostedProfile(){return state.settings.profile?.profileMode==='hosted'}
const icon=()=>'',usd=n=>Number(n||0).toLocaleString('en-US',{style:'currency',currency:'USD'});
const escapeHTML=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(message){$('toast').textContent=message}
function navigate(){ $('cloudView').hidden=false;window.enterCloudWorkspace() }
</script><script src="/cloud.js"></script></body></html>'''


class OwnedProviderTransport(SharedFixtureTransport):
    """Only the fictional upstream service; no local auth/context is fabricated."""
    def __init__(self):
        super().__init__();self.owner=None;self.logout_entered=threading.Event()
        self.logout_release=threading.Event()

    def request(self,method,url,**options):
        if urlsplit(url).path=='/api/auth/logout' and self.owner is not None and ('logout','') in self.owner.deferred:
            self.logout_entered.set()
            if not self.logout_release.wait(10):raise AssertionError('OWNED_LOGOUT_RELEASE_TIMEOUT')
        return super().request(method,url,**options)


class OwnedAdjustmentResolutionTransport(AdjustmentResolutionFixtureTransport):
    def __init__(self):
        super().__init__();self.owner=None;self.logout_entered=threading.Event();self.logout_release=threading.Event()


class OwnedMfaProviderTransport(MfaFixtureTransport):
    def __init__(self):
        super().__init__();self.owner=None;self.logout_entered=threading.Event()
        self.logout_release=threading.Event()
    def request(self,method,url,**options):
        if urlsplit(url).path=='/api/auth/logout' and self.owner is not None and ('logout','') in self.owner.deferred:
            self.logout_entered.set()
            if not self.logout_release.wait(10):raise AssertionError('OWNED_MFA_LOGOUT_RELEASE_TIMEOUT')
        return super().request(method,url,**options)


class BoundedReplyBuffer(io.BytesIO):
    LIMIT=262144
    def write(self,data):
        if self.tell()+len(data)>self.LIMIT:raise AssertionError('OWNED_REPLY_BUFFER_LIMIT')
        return super().write(data)


class LatestRefreshGate:
    """Capture actual completed HTTP bytes; never fabricate an auth reply."""
    def __init__(self):
        self.lock=threading.Lock();self.armed=False;self.used=False
        self.ready=threading.Event();self.release=threading.Event();self.delivered=threading.Event()
        self.post_rows=[];self.pending_rows=[];self.released_at=None
    @staticmethod
    def parse(wire):
        if len(wire)>BoundedReplyBuffer.LIMIT:raise AssertionError('OWNED_WIRE_LIMIT')
        head,body=wire.split(b'\r\n\r\n',1)
        if len(head)>16384:raise AssertionError('OWNED_HEADER_LIMIT')
        lines=head.decode('ascii').split('\r\n');status=int(lines[0].split(' ',2)[1])
        lengths=[int(line.split(':',1)[1].strip()) for line in lines[1:] if line.lower().startswith('content-length:')]
        if len(lengths)!=1 or lengths[0]!=len(body):raise AssertionError('OWNED_ORIGINAL_LENGTH')
        payload=json.loads(body.decode('utf-8'))
        if not isinstance(payload,dict):raise AssertionError('OWNED_REAL_JSON_REPLY')
        return status,payload,hashlib.sha256(wire).hexdigest(),hashlib.sha256(body).hexdigest()
    def release_original(self):
        if self.released_at is not None:raise AssertionError('OWNED_RELEASE_ONCE')
        self.released_at=time.monotonic();self.release.set()


def latest_refresh_handler(gate):
    class Handler(core.RocaStationHandler):
        def dispatch_post(self,data):
            if self.path in ('/api/cloud/mfa-verify','/api/cloud/mfa-cancel'):
                receipt=data.get('authReceipt') if isinstance(data,dict) else None
                if not isinstance(receipt,dict) or set(receipt)!={'installationId','generation','intentId'}:
                    raise AssertionError('OWNED_REAL_RECEIPT_REQUIRED')
                self._auth_case_request={'receipt':dict(receipt),'challengeId':data.get('challengeId')}
            return super().dispatch_post(data)

        def _actual_reply(self,method,kind):
            original=self.wfile;private=BoundedReplyBuffer();self.wfile=private
            try:method()
            except BaseException:
                private.close();raise
            finally:self.wfile=original
            try:
                wire=private.getvalue()
                status,payload,wire_sha,body_sha=gate.parse(wire)
                cloud_free=not self.station.cloud.lock._is_owned()
                service_free=not self.station.lock._is_owned()
                if not cloud_free or not service_free:raise AssertionError('REAL_HANDLER_LOCKS_NOT_RELEASED')
                row={'status':status,'context':payload.get('authContext'),'wire_sha256':wire_sha,
                     'body_sha256':body_sha,'completed_at':time.monotonic(),
                     'cloud_lock_released':cloud_free,'service_lock_released':service_free}
                if kind=='pending':
                    headers=self.headers.get_all('X-SS-Auth-Context',[])
                    row['request_context']=json.loads(headers[0]) if len(headers)==1 and len(headers[0])<=2048 else None
                    row['operation_ids']=[item.get('requestId') for item in payload.get('operations',[])]
                    with gate.lock:
                        if len(gate.pending_rows)>=64:raise AssertionError('OWNED_PENDING_LEDGER_LIMIT')
                        gate.pending_rows.append(row)
                else:
                    row.update(getattr(self,'_auth_case_request',{}));row['path']=self.path
                    with gate.lock:
                        if len(gate.post_rows)>=16:raise AssertionError('OWNED_AUTH_LEDGER_LIMIT')
                        gate.post_rows.append(row)
                    if kind=='verify':
                        if not gate.armed or gate.used or status!=200 or payload.get('signedIn') is not True:
                            raise AssertionError('ONE_REAL_SUCCESSFUL_VERIFY_REQUIRED')
                        if row['context'] is None or row['context']['phase']!='SIGNED_IN':
                            raise AssertionError('REAL_SIGNED_IN_COMMIT_REQUIRED')
                        if any(row['receipt'][key]!=row['context'][field] for key,field in
                               (('installationId','installationId'),('generation','generation'),('intentId','intentId'))):
                            raise AssertionError('REAL_REQUEST_REPLY_OWNER')
                        gate.used=True;gate.ready.set()
                        if not gate.release.wait(20):raise AssertionError('OWNED_ORIGINAL_REPLY_RELEASE_TIMEOUT')
                written=original.write(wire);original.flush()
                if written!=len(wire):raise AssertionError('ORIGINAL_WIRE_SHORT_WRITE')
                row['delivered_at']=time.monotonic()
                row['delivered_wire_sha256']=hashlib.sha256(wire).hexdigest()
                if kind=='verify':gate.delivered.set()
            finally:private.close()

        def do_POST(self):
            if self.path in ('/api/cloud/mfa-verify','/api/cloud/mfa-cancel'):
                return self._actual_reply(super().do_POST,'verify' if self.path.endswith('mfa-verify') else 'cancel')
            return super().do_POST()
        def do_GET(self):
            if self.path=='/api/manual-items/pending':
                return self._actual_reply(super().do_GET,'pending')
            return super().do_GET()
    return Handler


class OwnedCloudFixture:
    MAX_REQUESTS=512
    MAX_PENDING=32
    def __init__(self,page,service,remote,base,full_app=False):
        self.page=page;self.service=service;self.remote=remote;self.base=base;self.full_app=full_app
        self.deferred=set();self.pending={};self.adjustments=[];self.requests=[]
        self.customers={ident:{'id':ident,'display_name':name,'contact':'','square_customer_id':'',
                              'balance_cents':5000,'available_cents':5000,'reserved_cents':0,'version':1,
                              'store':'other-store' if ident==C else 'fictional-store'}
                        for ident,name in ((A,'Customer Alpha'),(B,'Customer Beta'),(C,'Customer Gamma'))}
        remote.customers=self.customers;remote.entries={ident:[] for ident in self.customers}
        remote.owner=self
        page.route('**/*',self.route)

    def reply(self,route,data,status=200):
        route.fulfill(status=status,content_type='application/json',body=json.dumps(data))

    def account(self,ident):return {'customer':dict(self.customers[ident]),'entries':[]}

    def rows(self):
        saved=self.service.cloud._saved()
        return [self.customers[C]] if saved and saved['store']=='other-store' else [self.customers[A],self.customers[B]]

    def route(self,route):
        request=route.request;uri=urlsplit(request.url)
        if len(self.requests)>=self.MAX_REQUESTS or len(request.url)>2048:
            raise AssertionError('Owned fixture request budget exceeded')
        self.requests.append(request.url)
        if uri.scheme!='http' or uri.netloc!=urlsplit(self.base).netloc:
            raise AssertionError('Unexpected non-owned fixture request')
        if self.full_app and request.method=='GET':
            static={'/','/station.js','/station.css','/preview.js','/cloud.js','/cloud.css',
                    '/intake.js','/import.js','/import.css','/shared-trade.js','/shared-trade.css',
                    '/intake-claim.js','/intake-claim.css','/receiving.js','/receiving.css','/setup.js','/setup.css',
                    '/trade-recovery.js','/trade-recovery.css','/receiving-restore.js','/receiving-restore.css',
                    '/receiving-labels.js','/receiving-labels.css','/receiving-actions.js','/receiving-actions.css',
                    '/receiving-intake-actions.js','/receiving-intake-actions.css',
                    '/assets/stock-and-sleeve.png','/assets/stock-and-sleeve.ico'}
            local={'/api/version','/api/settings','/api/receipts','/api/auth',
                   '/api/cloud/setup-status','/api/manual-items/pending'}
            if uri.path in static|local and not uri.query and not uri.fragment:return route.continue_()
        if uri.path=='/':return route.fulfill(status=200,content_type='text/html',body=HTML.replace('__OWNED_PROFILE_MODE_JSON__',json.dumps(self.service.profile.safe_snapshot()['profileMode'])))
        if uri.path=='/cloud.js':
            return route.fulfill(status=200,content_type='text/javascript',body=(ROOT/'cloud.js').read_text(encoding='utf-8'))
        if uri.path=='/cloud.css':
            return route.fulfill(status=200,content_type='text/css',body=(ROOT/'cloud.css').read_text(encoding='utf-8'))
        if uri.path=='/favicon.ico':return route.fulfill(status=204,body='')
        if not uri.path.startswith('/api/cloud/'):raise AssertionError('Unexpected owned fixture path')
        action=uri.path.rsplit('/',1)[-1]
        if uri.path=='/api/cloud/pending/resolve':
            if request.method!='POST' or uri.query or uri.fragment:raise AssertionError('EXACT_OWNED_RESOLUTION_ROUTE_REQUIRED')
            return route.continue_()
        # Auth is never fulfilled or rewritten. All original method/header/body
        # bytes and production Host/Origin/nonce/owner validation remain real.
        actual={'session','pending','auth-context','auth-intents','login','logout',
                 'mfa-verify','mfa-cancel','mfa-clear-local','adjust','recover'}
        if action in actual:
            if action=='adjust':self.adjustments.append(request.post_data_json)
            return route.continue_()
        if action not in ('search','account') or request.method!='POST' or uri.query or uri.fragment:
            raise AssertionError('Unexpected credit component route')
        body=request.post_data_json
        key=(action,body.get('customerId') if action=='account' else body.get('query',''))
        if key in self.deferred:
            if sum(len(rows) for rows in self.pending.values())>=self.MAX_PENDING:
                raise AssertionError('Owned deferred-read budget exceeded')
            self.pending.setdefault(key,[]).append(route);return
        if self.full_app:return route.continue_()
        if action=='search':return self.reply(route,{'customers':self.rows()})
        return self.reply(route,self.account(body['customerId']))

    def wait(self,key):
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if key==('logout',''):
                if self.remote.logout_entered.is_set():return
            elif self.pending.get(key):return
            self.page.wait_for_timeout(10)
        raise AssertionError('Expected owned deferred request did not arrive')

    def release(self,key,data,status=200):
        self.wait(key);self.deferred.discard(key)
        if key==('logout',''):
            # Release real provider I/O, then production returns its own response.
            # Supplied old fixture-shaped data is not sent or adopted.
            if status!=200:raise AssertionError('Auth response overrides are forbidden')
            self.remote.logout_release.set();return
        route=self.pending[key].pop(0)
        self.reply(route,data,status)

def require_native_admission():
    # This marker is a prerequisite, never a substitute for Root's exact source scope.
    if (os.environ.get('SS_AUTH_PROTOCOL_NATIVE_ACCEPTANCE')!='1'
            or sys.platform!='linux' or not hasattr(os,'geteuid') or os.geteuid()==0):
        raise RuntimeError('Separately admitted Linux nonroot auth native scope is required')


def native_browser_binding():
    """Same-job custody DATA, never inherited approval from an older root_grant."""
    require_native_admission()
    fields={name:os.environ.get(name,'') for name in
            ('SS_AUTH_NATIVE_BOOTSTRAP_PATH','SS_AUTH_NATIVE_BOOTSTRAP_SHA256',
             'SS_CI_SOURCE_SHA','SS_DESKTOP_OWNER_NONCE','SS_PLATFORM_JOB_ID')}
    for name,pattern in (('SS_AUTH_NATIVE_BOOTSTRAP_SHA256',r'[a-f0-9]{64}'),
                         ('SS_CI_SOURCE_SHA',r'[a-f0-9]{40}'),
                         ('SS_DESKTOP_OWNER_NONCE',r'[a-f0-9]{32}'),
                         ('SS_PLATFORM_JOB_ID',r'[0-9]{1,24}')):
        if re.fullmatch(pattern,fields[name]) is None:raise RuntimeError('FRESH_NATIVE_BINDING_INPUT_REQUIRED')
    runroot=ROOT.parent
    if ROOT.name!='source' or runroot.name!='s-'+fields['SS_DESKTOP_OWNER_NONCE']:
        raise RuntimeError('FRESH_NATIVE_OWNED_STAGE_REQUIRED')
    receipt=Path(fields['SS_AUTH_NATIVE_BOOTSTRAP_PATH'])
    if (not receipt.is_absolute() or receipt.resolve(strict=True)!=receipt
            or not receipt.is_relative_to(runroot/'runtime')):
        raise RuntimeError('OWNED_SAME_JOB_BOOTSTRAP_PATH_REQUIRED')
    info=receipt.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
            or info.st_mode & 0o022 or not 0<info.st_size<=65536):
        raise RuntimeError('OWNED_BOOTSTRAP_FILE_REQUIRED')
    raw=receipt.read_bytes()
    if len(raw)!=info.st_size or hashlib.sha256(raw).hexdigest()!=fields['SS_AUTH_NATIVE_BOOTSTRAP_SHA256']:
        raise RuntimeError('EXACT_BOOTSTRAP_BYTES_REQUIRED')
    observed=receipt.stat()
    if (observed.st_dev,observed.st_ino,observed.st_size,observed.st_mtime_ns)!=(info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns):
        raise RuntimeError('BOOTSTRAP_CHANGED_DURING_READ')
    bootstrap=json.loads(raw.decode('utf-8'));metadata=bootstrap['metadata']
    if (bootstrap.get('successful') is not True or metadata['source_sha']!=fields['SS_CI_SOURCE_SHA']
            or metadata['nonce']!=fields['SS_DESKTOP_OWNER_NONCE']
            or metadata['job_id']!=fields['SS_PLATFORM_JOB_ID']):
        raise RuntimeError('SAME_JOB_SOURCE_OWNER_BOOTSTRAP_REQUIRED')
    manifest_path=ROOT/'tools/desktop_label_platform_host_source.json'
    if not 0<manifest_path.stat().st_size<=1048576:raise RuntimeError('HOST_MANIFEST_BYTE_LIMIT')
    manifest_raw=manifest_path.read_bytes()
    if (len(manifest_raw)!=bootstrap['source_manifest']['bytes']
            or hashlib.sha256(manifest_raw).hexdigest()!=bootstrap['source_manifest']['sha256']):
        raise RuntimeError('EXACT_CURRENT_HOST_MANIFEST_REQUIRED')
    manifest=json.loads(manifest_raw.decode('utf-8'));tool=(ROOT/'tools/test_cloud_races.py').read_bytes()
    selected=[row for row in manifest['files'] if row['path']=='tools/test_cloud_races.py']
    if (len(selected)!=1 or selected[0]['bytes']!=len(tool)
            or selected[0]['sha256']!=hashlib.sha256(tool).hexdigest()):
        raise RuntimeError('EXACT_NATIVE_TEST_SOURCE_BINDING_REQUIRED')
    configuration=[row for row in manifest['files'] if row['path']=='tools/desktop_label_browser_platform.json']
    platform_path=ROOT/'tools/desktop_label_browser_platform.json'
    if not 0<platform_path.stat().st_size<=1048576:raise RuntimeError('PLATFORM_DATA_BYTE_LIMIT')
    platform_raw=platform_path.read_bytes()
    if (len(configuration)!=1 or configuration[0]['bytes']!=len(platform_raw)
            or configuration[0]['sha256']!=hashlib.sha256(platform_raw).hexdigest()):
        raise RuntimeError('EXACT_EXISTING_BROWSER_DATA_REQUIRED')
    platform=json.loads(platform_raw.decode('utf-8'))
    browser=Path('/opt/google/chrome/chrome')
    pins=[row for row in bootstrap['tool_files'] if row['path']==str(browser)]
    if (len(pins)!=1 or platform['browser_path']!=str(browser)
            or browser.resolve(strict=True)!=browser or browser.is_symlink()):
        raise RuntimeError('EXACT_EXISTING_PROVIDER_CHROME_REQUIRED')
    expected=pins[0];before=browser.stat()
    identity_fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_uid','st_gid','st_nlink')
    # Functional QA uses this exclusive trusted managed image, not a hostile-writer fence.
    # Known stock mode0777 is recorded explicitly; no permissions are changed.
    if (not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or before.st_uid==os.geteuid()
            or before.st_nlink!=1 or stat.S_IMODE(before.st_mode) not in (0o755,0o777)
            or not 0<before.st_size<=384*1024*1024 or before.st_size!=309624136
            or expected['bytes']!=309624136
            or expected['sha256']!='4d7a44aee38b1a1aa1f8d52b13b76208c6230098dc9a29b47a65d3f3a9c42998'
            or (before.st_dev,before.st_ino,before.st_size)!=(expected['device'],expected['inode'],expected['bytes'])):
        raise RuntimeError('EXACT_PROVIDER_CHROME_FILE_REQUIRED')
    hashed=hashlib.sha256()
    with browser.open('rb') as stream:
        for chunk in iter(lambda:stream.read(65536),b''):hashed.update(chunk)
    after=browser.stat()
    if (any(getattr(after,name)!=getattr(before,name) for name in identity_fields)
            or hashed.hexdigest()!=expected['sha256']):
        raise RuntimeError('EXACT_PROVIDER_CHROME_BYTES_REQUIRED')
    pattern=platform['browser_version_pattern']
    if not isinstance(pattern,str) or len(pattern)>128:raise RuntimeError('EXISTING_BROWSER_VERSION_DATA_REQUIRED')
    return {'path':str(browser),'bytes':before.st_size,'sha256':hashed.hexdigest(),
            'bootstrap_sha256':fields['SS_AUTH_NATIVE_BOOTSTRAP_SHA256'],
            'manifest_sha256':bootstrap['source_manifest']['sha256'],'source_sha':metadata['source_sha'],
            'version_pattern':pattern,
            'provider_stat_before':{name:getattr(before,name) for name in identity_fields},
            'provider_stat_after':{name:getattr(after,name) for name in identity_fields},
            'trusted_exclusive_managed_QA_mutable_provider':True,
            'hostile_writer_or_continuous_TOCTOU_fence_claim':False}


class CloudRaceAcceptance(unittest.TestCase):
    latest_refresh_evidence=None
    browser_binding=None
    observed_browser_version=None
    @classmethod
    def setUpClass(cls):
        cls.browser_binding=native_browser_binding()
        cls.playwright=sync_playwright().start()
        try:
            cls.browser=cls.playwright.chromium.launch(executable_path=cls.browser_binding['path'],
                                                      headless=True,chromium_sandbox=True)
            cls.observed_browser_version=cls.browser.version
            if (not isinstance(cls.observed_browser_version,str) or len(cls.observed_browser_version)>64
                    or re.fullmatch(cls.browser_binding['version_pattern'],cls.observed_browser_version) is None):
                cls.browser.close();raise RuntimeError('ACTUAL_PROVIDER_BROWSER_VERSION_REQUIRED')
        except BaseException:
            cls.playwright.stop();raise

    @classmethod
    def tearDownClass(cls):
        try:cls.browser.close()
        finally:cls.playwright.stop()
        if native_browser_binding()!=cls.browser_binding:
            raise RuntimeError('PROVIDER_OR_SOURCE_BINDING_CHANGED_AFTER_NATIVE_CASES')

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        settings=patch.object(core,'SETTINGS_FILE',str(root/'settings.json'))
        settings.start();self.addCleanup(settings.stop)
        outputs=patch.object(core,'OUTPUT_DIR',str(root/'outputs'))
        outputs.start();self.addCleanup(outputs.stop)
        if self._testMethodName=='test_logout_immediately_hides_balances_and_discards_old_store_responses':
            # This original cross-store race uses an actual historical legacy
            # profile; fresh hosted profiles keep immutable first-store binding.
            seed_historical_profile(root/'station_data')
        self.full_app=self._testMethodName=='test_latest_cancel_settled_before_old_verify_refreshes_pending_once'
        for name,value in (('APP_DIR',str(ROOT)),('HTML_APP_FILE',str(ROOT/'roca_square_label_app.html'))):
            resource=patch.object(core,name,value);resource.start();self.addCleanup(resource.stop)
        self.service=StationService(core,auth_protocol_quiescent=True)
        self.addCleanup(self.service.stop_event.set)
        resolution_case=self._testMethodName.startswith('test_GIRUI')
        self.remote=OwnedMfaProviderTransport() if self.full_app else OwnedAdjustmentResolutionTransport() if resolution_case else OwnedProviderTransport()
        self.addCleanup(self.remote.logout_release.set)
        self.reply_gate=LatestRefreshGate() if self.full_app else None
        if self.reply_gate is not None:self.addCleanup(self.reply_gate.release.set)
        self.service.cloud.transport=self.remote;self.service.cloud.transport.trust_env=False
        self.server=core.HTTPServer(('127.0.0.1',0),latest_refresh_handler(self.reply_gate) if self.full_app else core.RocaStationHandler)
        self.server.station=self.service;self.addCleanup(self.server.server_close)
        self.server_thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.server_thread.start()
        def close_server():
            self.remote.logout_release.set()
            if self.reply_gate is not None:self.reply_gate.release.set()
            self.server.shutdown();self.server_thread.join(10)
            self.assertFalse(self.server_thread.is_alive(),'Owned browser fixture server did not stop')
        self.addCleanup(close_server)
        self.base=f'http://127.0.0.1:{self.server.server_port}'
        self.context=self.browser.new_context(viewport={'width':1280,'height':900});self.addCleanup(self.context.close)
        self.page=self.context.new_page();self.errors=[]
        self.page.on('pageerror',lambda error:self.errors.append(str(error)))
        self.cloud=OwnedCloudFixture(self.page,self.service,self.remote,self.base,self.full_app)
        bootstrap_finished=threading.Event()
        def bootstrap_terminal(request):
            uri=urlsplit(request.url)
            if (self.full_app and uri.netloc==urlsplit(self.base).netloc
                    and request.method=='GET' and uri.path=='/api/auth' and not uri.query):
                bootstrap_finished.set()
        self.page.on('requestfinished',bootstrap_terminal)
        self.page.goto(self.base+'/')
        if self.full_app:
            deadline=time.monotonic()+5
            while not bootstrap_finished.is_set() and time.monotonic()<deadline:self.page.wait_for_timeout(10)
            self.assertTrue(bootstrap_finished.is_set(),'Current native bootstrap auth request must finish')
        self.page.get_by_role('button',name='Shared credit',exact=True).click()
        self.page.locator('#cloudStore').fill('fictional-store')
        self.page.locator('#cloudEmail').fill('manager@example.invalid')
        self.page.locator('#cloudPassword').fill('fixture-staff-password')
        self.page.locator('#cloudLoginForm button[type=submit]').click()
        expect(self.page.locator('#cloudStoreName')).to_have_text('fictional-store')
        expect(self.page.locator('[data-cloud-customer]')).to_have_count(2)
        if self.full_app:
            deadline=time.monotonic()+5
            while self.page.locator('#cloudLoginForm').get_attribute('inert') is not None and time.monotonic()<deadline:
                self.page.wait_for_timeout(10)
            self.assertIsNone(self.page.locator('#cloudLoginForm').get_attribute('inert'),'Initial native login must settle')
        actual=self.service.cloud.auth_context()
        self.assertEqual(actual['phase'],'SIGNED_IN')
        self.assertEqual(actual['sessionId'],self.service.cloud._saved()['session_id'])

    def tearDown(self):
        self.remote.logout_release.set()
        self.assertEqual(self.errors,[],'Unexpected JavaScript errors')

    def select(self,ident):self.page.locator('[data-cloud-customer="'+ident+'"]').click()

    def test_reverse_account_responses_cannot_correct_the_wrong_customer(self):
        self.cloud.deferred.update({('account',A),('account',B)})
        self.select(A);self.cloud.wait(('account',A));self.select(B);self.cloud.wait(('account',B))
        expect(self.page.locator('#cloudAccount')).to_contain_text('Checking this customer')
        self.cloud.release(('account',B),self.cloud.account(B))
        expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Beta')
        self.cloud.release(('account',A),self.cloud.account(A))
        expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Beta')
        self.page.locator('#cloudOpenEntry').click()
        expect(self.page.locator('#cloudEntryCustomer')).to_have_text('Customer Beta')
        # Model an unrelated late selection change: the dialog's identity must
        # remain the captured customer, independent of this navigation global.
        self.page.evaluate('cloudSelected="'+A+'"')
        self.page.locator('#cloudEntryKind').select_option('adjust_add')
        self.page.locator('#cloudEntryAmount').fill('10.00');self.page.locator('#cloudEntryReference').fill('RACE TEST')
        self.page.locator('#cloudEntryReason').fill('Fictional correction identity check')
        self.page.get_by_role('button',name='Save shared entry',exact=True).click()
        expect(self.page.locator('#toast')).to_have_text('Shared entry saved and balance refreshed.')
        self.assertEqual(len(self.cloud.adjustments),1)
        self.assertEqual(self.cloud.adjustments[0]['customerId'],B)
        self.assertEqual(self.cloud.adjustments[0]['version'],1)

    def test_old_account_error_cannot_sign_out_the_newer_selection(self):
        self.cloud.deferred.update({('account',A),('account',B)})
        self.select(A);self.cloud.wait(('account',A));self.select(B);self.cloud.wait(('account',B))
        self.cloud.release(('account',B),self.cloud.account(B))
        expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Beta')
        self.cloud.release(('account',A),{'errors':['Old expired request'],'offline':False},401)
        expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Beta')
        expect(self.page.locator('#cloudConnection')).to_have_text('Signed in · fictional-store')
        expect(self.page.locator('#cloudMessage')).to_have_text('')

    def test_reverse_search_results_keep_the_latest_query(self):
        self.cloud.deferred.update({('search','alpha'),('search','beta')})
        self.page.locator('#cloudSearch').fill('alpha');self.cloud.wait(('search','alpha'))
        self.page.locator('#cloudSearch').fill('beta');self.cloud.wait(('search','beta'))
        self.cloud.release(('search','beta'),{'customers':[self.cloud.customers[B]]})
        expect(self.page.locator('#cloudCustomers')).to_contain_text('Customer Beta')
        self.cloud.release(('search','alpha'),{'customers':[self.cloud.customers[A]]})
        expect(self.page.locator('#cloudCustomers')).not_to_contain_text('Customer Alpha')
        expect(self.page.locator('#cloudCustomers')).to_contain_text('Customer Beta')

    def test_logout_immediately_hides_balances_and_discards_old_store_responses(self):
        self.cloud.deferred.update({('account',A),('search','old'),('logout','')})
        self.select(A);self.cloud.wait(('account',A))
        self.page.locator('#cloudSearch').fill('old');self.cloud.wait(('search','old'))
        self.page.locator('#cloudSignOut').click();self.cloud.wait(('logout',''))
        expect(self.page.locator('#cloudWorkspace')).to_be_hidden()
        self.assertTrue(self.page.locator('#cloudLoginForm').evaluate('(form)=>form.inert'))
        self.cloud.release(('search','old'),{'customers':[self.cloud.customers[A]]})
        expect(self.page.locator('#cloudCustomers')).to_have_text('')
        self.cloud.release(('logout',''),{'signedIn':False,'serverRevoked':True,'message':'Signed out.'})
        expect(self.page.locator('#cloudMessage')).to_have_text('Signed out and the server session was revoked.')
        self.page.locator('#cloudStore').fill('other-store');self.page.locator('#cloudEmail').fill('fixture@example.invalid')
        self.page.locator('#cloudPassword').fill('fixture-staff-password')
        self.page.locator('#cloudLoginForm button[type=submit]').click()
        expect(self.page.locator('#cloudStoreName')).to_have_text('other-store')
        expect(self.page.locator('#cloudCustomers')).to_contain_text('Customer Gamma')
        self.select(C);expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Gamma')
        self.cloud.release(('account',A),self.cloud.account(A))
        expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Gamma')
        expect(self.page.locator('#cloudCustomers')).not_to_contain_text('Customer Alpha')

    def test_selection_clears_old_balance_before_outage_response(self):
        self.select(A);expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Alpha')
        self.cloud.deferred.add(('account',B));self.select(B);self.cloud.wait(('account',B))
        expect(self.page.locator('#cloudAccount')).not_to_contain_text('Customer Alpha')
        expect(self.page.locator('#cloudAccount')).not_to_contain_text('$50.00')
        self.cloud.release(('account',B),{'errors':['Fictional service outage'],'offline':True},503)
        expect(self.page.locator('#cloudAccount')).to_contain_text('balance cannot be confirmed')
        expect(self.page.locator('#cloudNewCustomer')).to_be_disabled()
        expect(self.page.locator('#cloudOpenEntry')).to_have_count(0)


    def _other_credit_station(self):
        other=Path(self.temp.name)/'other-credit-station';other.mkdir()
        client=installed_client(other,transport=self.remote)
        auth_login(client,{'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'})
        return client

    def _fill_correction(self,amount,reference,reason):
        self.page.locator('#cloudEntryKind').select_option('adjust_add')
        self.page.locator('#cloudEntryAmount').fill(amount)
        self.page.locator('#cloudEntryReference').fill(reference)
        self.page.locator('#cloudEntryReason').fill(reason)

    def _resolution_real_account(self):
        """Exact case-owned route; pass original bytes to production unchanged."""
        saved=self.service.cloud._saved();rows=[];url=self.base+'/api/cloud/account'
        def actual(route):
            request=route.request
            if (request.url!=url or request.method!='POST'
                    or request.post_data_json!={'customerId':A,'sessionId':saved['session_id']}
                    or request.headers.get('x-ss-local-session')!=saved['session_id'] or len(rows)>=32):
                raise AssertionError('GIRUI_REAL_CURRENT_ACCOUNT_REQUEST_REQUIRED')
            rows.append(request);return route.continue_()
        self.page.route(url,actual);return rows

    def _resolution_wait(self,event,label):
        deadline=time.monotonic()+5
        while not event.is_set() and time.monotonic()<deadline:self.page.wait_for_timeout(10)
        self.assertTrue(event.is_set(),label)

    def _resolution_dialog(self):
        self.page.get_by_role('button',name='Close unapplied correction',exact=True).click()
        expect(self.page.locator('#cloudResolutionDialog')).to_be_visible()
        self.assertFalse(self.page.locator('#cloudResolutionConfirm').is_checked())

    def test_GIRUI01_explicit_no_effect_keeps_unknown_then_refreshes_real_account_before_blank_action(self):
        reads=self._resolution_real_account();self.select(A)
        expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Alpha')
        self.page.locator('#cloudOpenEntry').click();self._fill_correction('7.00','ORIGINAL HELD','Original staff correction remains immutable')
        original=self.remote.request
        def lost_original(method,url,**options):
            if method=='POST' and url.endswith('/adjust'):raise requests.Timeout('Owned original uncertainty before commit')
            return original(method,url,**options)
        with patch.object(self.remote,'request',side_effect=lost_original):
            self.page.get_by_role('button',name='Save shared entry',exact=True).click()
            expect(self.page.locator('#cloudPending')).to_contain_text('ORIGINAL HELD')
        row=json.loads(json.dumps(self.service.cloud._pending()[0]));encrypted=self.service.cloud.pending_vault.path.read_bytes()
        other=self._other_credit_station()
        other.adjust(A,{'request_key':'girui-other','version':1,'kind':'adjust_add','amount_cents':500,'reference':'OTHER STATION','reason':'Independent current correction'})
        for enabled in (False,True):
            self.remote.resolution_enabled=enabled
            self.page.get_by_role('button',name='Check terminal proof',exact=True).click()
            expect(self.page.locator('#cloudMessage')).to_contain_text('original action is still unresolved')
            self.assertEqual(self.remote.terminals,{})
            self.assertEqual(self.service.cloud._pending(),[row]);self.assertEqual(self.service.cloud.pending_vault.path.read_bytes(),encrypted)
            expect(self.page.locator('#cloudNewCustomer')).to_be_disabled()
            expect(self.page.get_by_role('button',name='Finish saved action',exact=True)).to_be_disabled()
        self._resolution_dialog();expect(self.page.locator('#cloudResolutionOriginal')).to_contain_text('ORIGINAL HELD')
        before=len(self.remote.resolution_calls)
        self.page.get_by_role('button',name='Confirm no effect',exact=True).click()
        self.assertEqual(len(self.remote.resolution_calls),before,'Unchecked native form must not dispatch confirmation')
        entered=threading.Event();release=threading.Event();self.addCleanup(release.set);held={};owner=threading.Lock()
        def real_account_gate(method,url,**options):
            actual=original(method,url,**options)
            if method=='GET' and urlsplit(url).path=='/api/credit/customers/'+A:
                with owner:
                    if held:return actual
                    held.update(response=actual,body=bytes(actual.content),value=actual.json())
                entered.set()
                if not release.wait(10):raise AssertionError('GIRUI01_REAL_ACCOUNT_RELEASE_TIMEOUT')
                self.assertIs(actual,held['response']);self.assertEqual(actual.content,held['body'])
            return actual
        with patch.object(self.remote,'request',side_effect=real_account_gate):
            try:
                self.page.locator('#cloudResolutionConfirm').check()
                self.page.get_by_role('button',name='Confirm no effect',exact=True).click()
                self._resolution_wait(entered,'Original owned account response must be reached after terminal proof/CAS')
                expect(self.page.locator('#cloudOpenEntry')).to_have_count(0)
                expect(self.page.locator('#cloudEntryDialog')).to_be_hidden()
                self.assertEqual(held['value']['customer']['balance_cents'],5500)
                self.assertEqual(held['value']['customer']['version'],2)
                self.assertEqual(held['value']['entries'][0]['reference'],'OTHER STATION')
            finally:release.set()
            expect(self.page.locator('#cloudMessage')).to_contain_text('Original correction was not applied; no credit changed.')
        proof=self.remote.terminals[('fictional-store',row['request_key'])]
        expect(self.page.locator('#cloudMessage')).to_contain_text(proof['resolution_id'])
        expect(self.page.locator('#toast')).not_to_have_text('Shared entry saved and balance refreshed.')
        self.assertFalse(self.service.cloud.pending_vault.path.exists());self.assertEqual(len(self.remote.resolution_audits),1)
        self.assertEqual(self.remote.customers[A]['balance_cents'],5500);self.assertEqual(len(self.remote.entries[A]),1)
        self.page.locator('#cloudOpenEntry').click()
        expect(self.page.locator('#cloudEntryAmount')).to_have_value('');expect(self.page.locator('#cloudEntryReference')).to_have_value('')
        expect(self.page.locator('#cloudEntryReason')).to_have_value('')
        self.assertNotEqual(self.page.evaluate('cloudEntryKey'),row['request_key'])
        self._fill_correction('3.00','FRESH THREE','New staff decision after actual current history')
        self.page.get_by_role('button',name='Save shared entry',exact=True).click()
        expect(self.page.locator('#toast')).to_have_text('Shared entry saved and balance refreshed.')
        expect(self.page.locator('#cloudAccount')).to_contain_text('$58.00')
        self.assertEqual(len(self.remote.entries[A]),2);self.assertEqual(self.remote.entries[A][0]['reference'],'FRESH THREE')
        self.assertGreaterEqual(len(reads),3)

    def test_GIRUI02_lost_terminal_reply_restart_writer_wins_and_new_row_barrier_require_real_proof(self):
        reads=self._resolution_real_account();self.select(A)
        expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Alpha')
        self.page.locator('#cloudOpenEntry').click();self._fill_correction('7.00','LOST TERMINAL','Original no-effect receipt will be recovered')
        original=self.remote.request
        def lost_before(method,url,**options):
            if method=='POST' and url.endswith('/adjust'):raise requests.Timeout('Owned original before commit')
            return original(method,url,**options)
        with patch.object(self.remote,'request',side_effect=lost_before):
            self.page.get_by_role('button',name='Save shared entry',exact=True).click()
            expect(self.page.locator('#cloudPending')).to_contain_text('LOST TERMINAL')
        row=json.loads(json.dumps(self.service.cloud._pending()[0]));encrypted=self.service.cloud.pending_vault.path.read_bytes()
        other=self._other_credit_station()
        other.adjust(A,{'request_key':'girui02-other','version':1,'kind':'adjust_add','amount_cents':500,'reference':'OTHER STATION','reason':'Current independent correction'})
        self.remote.resolution_enabled=True;self._resolution_dialog()
        def lose_terminal(method,url,**options):
            actual=original(method,url,**options)
            if url.endswith('/resolution') and options['headers']['X-SS-Confirm-No-Effect']=='1':raise requests.Timeout('Owned lost committed no-effect reply')
            return actual
        with patch.object(self.remote,'request',side_effect=lose_terminal):
            self.page.locator('#cloudResolutionConfirm').check();self.page.get_by_role('button',name='Confirm no effect',exact=True).click()
            expect(self.page.locator('#cloudResolutionMessage')).to_contain_text('unavailable')
        self.assertEqual(self.service.cloud.pending_vault.path.read_bytes(),encrypted)
        proof=json.loads(json.dumps(self.remote.terminals[('fictional-store',row['request_key'])]))
        # Reopen the real existing protocol/journal, never fabricate a session.
        self.service.cloud=CloudClient(self.service.cloud.pending_vault.path.parent,transport=self.remote,profile=self.service.profile)
        self.page.reload();self.page.get_by_role('button',name='Shared credit',exact=True).click()
        expect(self.page.locator('#cloudPending')).to_contain_text('LOST TERMINAL')
        self.page.get_by_role('button',name='Check terminal proof',exact=True).click()
        expect(self.page.locator('#cloudMessage')).to_contain_text(proof['resolution_id'])
        self.assertEqual(len(self.remote.resolution_audits),1);self.assertEqual(self.remote.customers[A]['balance_cents'],5500)
        self.page.locator('#cloudOpenEntry').click();self._fill_correction('4.00','WRITER WINS','Original completed writer must win')
        def lose_committed(method,url,**options):
            actual=original(method,url,**options)
            if method=='POST' and url.endswith('/adjust'):raise requests.Timeout('Owned lost successful original reply')
            return actual
        with patch.object(self.remote,'request',side_effect=lose_committed):
            self.page.get_by_role('button',name='Save shared entry',exact=True).click()
            expect(self.page.locator('#cloudPending')).to_contain_text('WRITER WINS')
        committed_row=self.service.cloud._pending()[0];expected=dict(self.remote.requests[('fictional-store',committed_row['request_key'])][1])
        other.adjust(A,{'request_key':'later-other','version':3,'kind':'adjust_add','amount_cents':100,'reference':'LATER OTHER','reason':'Later independent correction'})
        self.page.get_by_role('button',name='Check terminal proof',exact=True).click()
        expect(self.page.locator('#cloudMessage')).to_contain_text('Original saved correction confirmed')
        self.assertEqual(self.remote.requests[('fictional-store',committed_row['request_key'])][1],expected)
        self.assertNotIn(('fictional-store',committed_row['request_key']),self.remote.terminals)
        self.assertEqual(self.remote.customers[A]['balance_cents'],6000);self.assertEqual(len(self.remote.entries[A]),3)
        self.page.locator('#cloudOpenEntry').click();self._fill_correction('3.00','NEW RESERVE','Terminal code alone is not clearance')
        entered=threading.Event();release=threading.Event();self.addCleanup(release.set);captured={}
        local=self.service.cloud._saved();other_saved=other._saved()
        def newly_reserved_barrier(method,url,**options):
            current=options['headers'].get('Authorization')=='Bearer '+local['token']
            if method=='POST' and url.endswith('/adjust') and current and not captured:
                pending=self.service.cloud._pending()[0]
                captured.update(row=json.loads(json.dumps(pending)),encrypted=self.service.cloud.pending_vault.path.read_bytes())
                other.adjust(A,{'request_key':'barrier-other','version':4,'kind':'adjust_add','amount_cents':100,'reference':'BARRIER OTHER','reason':'Current account makes original stale'})
                response=original('POST',ORIGIN+'/api/credit/customers/'+A+'/adjustments/'+pending['request_key']+'/resolution',
                    headers={'Authorization':'Bearer '+other_saved['token'],'X-SS-Adjustment-Resolution-Protocol':'1','X-SS-Confirm-No-Effect':'1'},
                    json=pending['body'],allow_redirects=False)
                self.assertEqual(response.status_code,200)
            actual=original(method,url,**options)
            if url.endswith('/resolution') and current:
                captured.update(response=actual,body=bytes(actual.content));entered.set()
                if not release.wait(10):raise AssertionError('GIRUI02_REAL_PROOF_RELEASE_TIMEOUT')
                self.assertIs(actual,captured['response']);self.assertEqual(actual.content,captured['body'])
            return actual
        with patch.object(self.remote,'request',side_effect=newly_reserved_barrier):
            try:
                self.page.get_by_role('button',name='Save shared entry',exact=True).click()
                self._resolution_wait(entered,'New saved row must meet typed409 then reach real versioned lookup')
                self.assertEqual(self.service.cloud._pending(),[captured['row']])
                self.assertEqual(self.service.cloud.pending_vault.path.read_bytes(),captured['encrypted'])
                expect(self.page.locator('#cloudEntryDialog')).to_be_visible()
                expect(self.page.locator('#cloudEntryForm')).to_have_attribute('inert','')
            finally:release.set()
            expect(self.page.locator('#cloudMessage')).to_contain_text('Original correction was not applied; no credit changed.')
        expect(self.page.locator('#toast')).not_to_have_text('Shared entry saved and balance refreshed.')
        self.assertEqual(self.remote.customers[A]['balance_cents'],6100);self.assertEqual(len(self.remote.entries[A]),4)
        self.assertFalse(self.service.cloud.pending_vault.path.exists());self.assertEqual(len(self.remote.resolution_audits),2)
        self.assertGreaterEqual(len(reads),5)

    def test_GIUI01_changed_account_keeps_original_checkable_and_replacement_blocked(self):
        self.select(A);expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Alpha')
        self.page.locator('#cloudOpenEntry').click()
        self._fill_correction('7.00','UNCERTAIN ORIGINAL','Original staff decision needs confirmation')
        original=self.remote.request
        def lose_before_commit(method,url,**options):
            if method=='POST' and urlsplit(url).path.endswith('/adjust'):
                raise requests.Timeout('Owned uncertainty before fictional commit')
            return original(method,url,**options)
        with patch.object(self.remote,'request',side_effect=lose_before_commit):
            self.page.get_by_role('button',name='Save shared entry',exact=True).click()
            expect(self.page.locator('#cloudPending')).to_contain_text('UNCERTAIN ORIGINAL')
        saved=self.service.cloud._pending()[0]
        encrypted=self.service.cloud.pending_vault.path.read_bytes()
        self.assertEqual(saved['body']['version'],1)
        self._other_credit_station().adjust(A,{'request_key':'other-station-change','version':1,'kind':'adjust_add','amount_cents':500,'reference':'OTHER STATION','reason':'Other station current correction'})
        self.page.locator('#cloudRefresh').click()
        self.page.get_by_role('button',name='Check server',exact=True).click()
        expect(self.page.locator('#cloudPending')).to_contain_text('original action is still unresolved')
        expect(self.page.get_by_role('button',name='Finish saved action',exact=True)).to_be_disabled()
        expect(self.page.locator('#cloudNewCustomer')).to_be_disabled()
        self.page.get_by_role('button',name='Review customer history',exact=True).click()
        expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Alpha')
        expect(self.page.locator('#cloudAccount')).to_contain_text('$55.00')
        expect(self.page.locator('#cloudOpenEntry')).to_be_disabled()
        expect(self.page.locator('#cloudMessage')).to_contain_text('does not clear the unresolved action')
        self.page.reload()
        self.page.get_by_role('button',name='Shared credit',exact=True).click()
        expect(self.page.locator('#cloudPending')).to_contain_text('UNCERTAIN ORIGINAL')
        self.page.get_by_role('button',name='Check server',exact=True).click()
        expect(self.page.get_by_role('button',name='Finish saved action',exact=True)).to_be_disabled()
        self.assertEqual(self.service.cloud._pending()[0],saved)
        self.assertEqual(self.service.cloud.pending_vault.path.read_bytes(),encrypted)
        self.assertEqual(len(self.cloud.adjustments),1)
        self.assertEqual(len(self.remote.entries[A]),1)
        self.assertEqual(self.remote.customers[A]['balance_cents'],5500)

    def test_GIUI04_conflict_closes_stale_form_and_requires_fresh_staff_entry(self):
        self.select(A);expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Alpha')
        self.page.locator('#cloudOpenEntry').click()
        self._fill_correction('7.00','STALE FORM','Old staff decision must not silently replay')
        self._other_credit_station().adjust(A,{'request_key':'other-station-change','version':1,'kind':'adjust_add','amount_cents':500,'reference':'OTHER STATION','reason':'Other station current correction'})
        saved=self.service.cloud._saved();account_url=self.base+'/api/cloud/account'
        actual_reads=[]
        def actual_account(route):
            request=route.request
            if (request.url!=account_url or request.method!='POST'
                    or request.post_data_json!={'customerId':A,'sessionId':saved['session_id']}
                    or request.headers.get('x-ss-local-session')!=saved['session_id']
                    or len(actual_reads)>=8 or len(self.cloud.requests)>=self.cloud.MAX_REQUESTS):
                raise AssertionError('GIUI04_EXACT_OWNED_ACCOUNT_REQUEST_REQUIRED')
            actual_reads.append(request);self.cloud.requests.append(request.url)
            # Case-owned passthrough: no synthetic account body or route.fulfill.
            return route.continue_()
        self.page.route(account_url,actual_account)
        entered=threading.Event();release=threading.Event();returned=threading.Event()
        self.addCleanup(release.set)
        owner=threading.Lock();held={};original=self.remote.request
        def hold_original_account(method,url,**options):
            response=original(method,url,**options)
            uri=urlsplit(url)
            if method!='GET' or uri.path!='/api/credit/customers/'+A or uri.query or uri.fragment:
                return response
            if options.get('headers',{}).get('Authorization')!='Bearer '+saved['token']:
                raise AssertionError('GIUI04_CURRENT_UPSTREAM_OWNER_REQUIRED')
            with owner:
                if held:return response
                held.update(response=response,body=bytes(response.content),account=response.json())
            entered.set()
            try:
                if not release.wait(10):raise AssertionError('GIUI04_OWNED_ACCOUNT_RELEASE_TIMEOUT')
                self.assertIs(response,held['response'])
                self.assertEqual(response.content,held['body'])
                held['released_body_sha256']=hashlib.sha256(response.content).hexdigest()
                return response
            finally:returned.set()
        with patch.object(self.remote,'request',side_effect=hold_original_account):
            try:
                self.page.get_by_role('button',name='Save shared entry',exact=True).click()
                end=time.monotonic()+5
                while not entered.is_set() and time.monotonic()<end:self.page.wait_for_timeout(10)
                self.assertTrue(entered.is_set(),'Real handler/CloudClient account read must reach the owned upstream gate.')
                self.assertEqual(len(actual_reads),1)
                self.assertFalse(returned.is_set())
                self.assertEqual(held['response'].status_code,200)
                self.assertEqual(held['account']['customer']['id'],A)
                self.assertEqual(held['account']['customer']['version'],2)
                self.assertEqual(held['account']['customer']['balance_cents'],5500)
                self.assertEqual([row['reference'] for row in held['account']['entries']],['OTHER STATION'])
                expect(self.page.locator('#cloudEntryForm')).to_be_hidden()
                expect(self.page.locator('#cloudOpenEntry')).to_have_count(0)
            finally:release.set()
            expect(self.page.locator('#cloudMessage')).to_contain_text('This correction was not saved. The current account has been refreshed.')
            self.assertTrue(returned.is_set())
            self.assertEqual(held['released_body_sha256'],hashlib.sha256(held['body']).hexdigest())
            expect(self.page.locator('#cloudAccount')).to_contain_text('$55.00')
            expect(self.page.locator('#cloudAccount')).to_contain_text('OTHER STATION')
            self.assertEqual(len(self.cloud.adjustments),1)
            rejected=dict(self.cloud.adjustments[0]);self.assertEqual(rejected['version'],1)
            self.assertEqual(self.service.cloud.pending()['pending'],[])
            self.page.locator('#cloudOpenEntry').click()
            expect(self.page.locator('#cloudEntryTerms')).to_contain_text('$55.00')
            expect(self.page.locator('#cloudEntryAmount')).to_have_value('')
            expect(self.page.locator('#cloudEntryReference')).to_have_value('')
            expect(self.page.locator('#cloudEntryReason')).to_have_value('')
            self.assertEqual(len(self.cloud.adjustments),1,'Opening the fresh form must not submit an old correction.')
            self._fill_correction('3.00','FRESH STAFF DECISION','Staff reviewed the current shared account')
            self.page.get_by_role('button',name='Save shared entry',exact=True).click()
            expect(self.page.locator('#toast')).to_have_text('Shared entry saved and balance refreshed.')
            expect(self.page.locator('#cloudAccount')).to_contain_text('$58.00')
            expect(self.page.locator('#cloudAccount')).to_contain_text('FRESH STAFF DECISION')
            self.assertEqual(len(self.cloud.adjustments),2)
            fresh=self.cloud.adjustments[1]
            self.assertNotEqual(fresh['request_key'],rejected['request_key'])
            self.assertEqual(fresh['version'],2);self.assertEqual(fresh['amount_cents'],300)
            self.assertEqual(rejected['version'],1);self.assertEqual(rejected['amount_cents'],700)
            self.assertEqual(self.remote.customers[A]['balance_cents'],5800)
            self.assertEqual(len(self.remote.entries[A]),2)

    def test_latest_cancel_settled_before_old_verify_refreshes_pending_once(self):
        """Real native A verify reply held after commit; B cancel ends first."""
        def until(predicate,label,seconds=5):
            end=time.monotonic()+seconds
            while time.monotonic()<end:
                if predicate():return
                self.page.wait_for_timeout(10)
            raise AssertionError(label)
        # First prove immediate redaction against genuinely outstanding provider I/O.
        self.select(A);expect(self.page.locator('#cloudAccount h2')).to_have_text('Customer Alpha')
        self.cloud.deferred.add(('logout',''));self.page.locator('#cloudSignOut').click()
        self.cloud.wait(('logout',''))
        expect(self.page.locator('#cloudWorkspace')).to_be_hidden()
        expect(self.page.locator('#cloudCustomers')).to_have_text('')
        self.cloud.release(('logout',''),{'signedIn':False})
        until(lambda:self.page.locator('#cloudLoginForm').get_attribute('inert') is None,'INITIAL_LOGOUT_FINALLY')
        expect(self.page.locator('#cloudLoginForm')).to_be_visible()
        # Genuine public HTTP registration seeds owned pending work after first binding.
        operation=str(uuid.uuid4())
        data={'requestId':operation,'game':'Magic','mode':'labels',
              'item':{'card_name':'Owned latest-refresh fixture','condition':'Near Mint',
                      'printing':'Normal','final_price':'3.13','qty':'1'}}
        with requests.Session() as seed:
            seed.trust_env=False
            current=seed.get(self.base+'/api/cloud/auth-context',timeout=5).json()
            registered=seed.post(self.base+'/api/manual-items/register',json=data,
                headers={'Origin':self.base,'X-SS-Auth-Context':json.dumps(current,separators=(',',':'))},timeout=5)
            self.assertEqual(registered.status_code,200)
            self.assertEqual(registered.json()['authContext'],current)

        auth={};pending=[];admissions=[]
        def request_seen(request):
            uri=urlsplit(request.url)
            if uri.netloc!=urlsplit(self.base).netloc:return
            if uri.path=='/api/cloud/auth-intents' and request.method=='POST':
                body=request.post_data_json
                if len(admissions)>=16:raise AssertionError('NATIVE_ADMISSION_LEDGER_LIMIT')
                admissions.append({'request':request,'kind':body['kind'],'intentId':body['intentId'],
                                   'expectedContext':body['expectedContext']})
            elif uri.path in ('/api/cloud/login','/api/cloud/mfa-verify','/api/cloud/mfa-cancel') and request.method=='POST':
                kind='login' if uri.path.endswith('/login') else 'verify' if uri.path.endswith('mfa-verify') else 'cancel'
                if kind in auth:raise AssertionError('EXACT_ONE_NATIVE_AUTH_REQUEST')
                body=request.post_data_json
                auth[kind]={'request':request,'receipt':dict(body['authReceipt']),'challengeId':body.get('challengeId'),
                            'started_at':time.monotonic(),'finished':False,'failed':False,'response':None}
            elif uri.path=='/api/manual-items/pending' and request.method=='GET':
                if len(pending)>=64:raise AssertionError('NATIVE_PENDING_LEDGER_LIMIT')
                header=request.headers.get('x-ss-auth-context')
                pending.append({'request':request,'context':json.loads(header) if header else None,
                                'started_at':time.monotonic(),'finished':False,'failed':False,'response':None})
        def response_seen(response):
            for row in list(auth.values())+pending:
                if response.request is row['request']:row['response']=response
        def request_finished(request):
            for row in list(auth.values())+pending:
                if request is row['request']:
                    row['finished']=True;row['finished_at']=time.monotonic()
        def request_failed(request):
            for row in list(auth.values())+pending:
                if request is row['request']:row['failed']=True
        self.page.on('request',request_seen);self.page.on('response',response_seen)
        self.page.on('requestfinished',request_finished);self.page.on('requestfailed',request_failed)

        # Native MFA login must project its first challenge without a status workaround.
        self.page.locator('#cloudStore').fill('fictional-store')
        self.page.locator('#cloudEmail').fill('mfa-manager@example.invalid')
        self.page.locator('#cloudPassword').fill('fixture-staff-password')
        self.page.locator('#cloudLoginForm button[type=submit]').click()
        expect(self.page.locator('#cloudMfaForm')).to_be_visible()
        until(lambda:'login' in auth and auth['login']['finished']
              and self.page.locator('#cloudLoginForm').get_attribute('inert') is None,'MFA_LOGIN_FINALLY')
        login=auth['login'];self.assertFalse(login['failed']);self.assertEqual(login['response'].status,200)
        first_reply=json.loads(login['response'].body().decode('utf-8'))
        self.assertTrue(first_reply['mfaRequired']);self.assertIn('totp',first_reply['methods'])
        self.assertEqual(len(first_reply['challengeId']),32)
        self.assertEqual(first_reply['authContext']['intentId'],login['receipt']['intentId'])
        self.assertEqual(first_reply['authContext']['phase'],'MFA_REQUIRED')
        self.assertFalse(any(key in first_reply for key in ('access_token','challenge_token','csrf_token')))
        expect(self.page.locator('#manualRecoveryCount')).to_have_text(' · 1')

        self.reply_gate.armed=True
        self.page.locator('#cloudMfaCode').fill(self.remote.current_code)
        self.page.get_by_role('button',name='Verify & sign in',exact=True).click()
        until(lambda:self.reply_gate.ready.is_set() and 'verify' in auth,'REAL_A_HANDLER_COMPLETE')
        a=auth['verify']
        with self.reply_gate.lock:
            a_server=[row for row in self.reply_gate.post_rows if row['path']=='/api/cloud/mfa-verify'][0]
        self.assertEqual(a['receipt'],a_server['receipt']);self.assertEqual(a['challengeId'],a_server['challengeId'])
        self.assertTrue(a_server['cloud_lock_released'] and a_server['service_lock_released'])
        self.assertFalse(a['finished']);self.assertFalse(a['failed'])
        expect(self.page.locator('#cloudMfaCode')).to_have_value('')
        expect(self.page.locator('#cloudWorkspace')).to_be_hidden()
        # Cancel is a real native control outside the inert verification form.
        self.page.locator('#cloudMfaCancel').click()
        until(lambda:'cancel' in auth and auth['cancel']['finished']
              and self.page.locator('#cloudLoginForm').get_attribute('inert') is None,'B_REPLY_AND_FINALLY_BEFORE_A')
        b=auth['cancel'];self.assertFalse(b['failed']);self.assertFalse(a['finished'])
        self.assertIsNotNone(b['response']);self.assertEqual(b['response'].status,200)
        b_body=b['response'].body();b_reply=json.loads(b_body.decode('utf-8'));b_context=b_reply['authContext']
        self.assertFalse(b_reply['signedIn']);self.assertTrue(b_reply['serverRevoked'])
        self.assertEqual(b_context['phase'],'SIGNED_OUT');self.assertTrue(b_context['settled'])
        self.assertEqual(self.service.cloud.auth_context(),b_context)
        b_admissions=[row for row in admissions if row['intentId']==b['receipt']['intentId']]
        self.assertEqual(len(b_admissions),1)
        self.assertEqual(b_admissions[0]['expectedContext']['intentId'],a['receipt']['intentId'])
        self.assertEqual(b_admissions[0]['expectedContext']['generation'],a['receipt']['generation'])
        self.assertGreater(b_context['generation'],a['receipt']['generation'])
        with self.reply_gate.lock:
            b_server=[row for row in self.reply_gate.post_rows if row['path']=='/api/cloud/mfa-cancel']
            before_release=[row for row in self.reply_gate.pending_rows if row['request_context']==b_context]
        self.assertEqual(len(b_server),1)
        self.assertEqual(b_server[0]['context'],b_context)
        self.assertEqual(b_server[0]['body_sha256'],hashlib.sha256(b_body).hexdigest())
        self.assertEqual(before_release,[])
        self.assertEqual([row for row in pending if row['context']==b_context],[])
        expect(self.page.locator('#cloudLoginForm')).to_be_visible()
        expect(self.page.locator('#cloudMfa')).to_be_hidden()

        self.reply_gate.release_original()
        until(lambda:a['finished'] and self.reply_gate.delivered.is_set(),'A_ORIGINAL_WIRE_FINISHED')
        until(lambda:len([row for row in pending if row['context']==b_context and row['finished']])>=1,
              'LATEST_B_AUTOMATIC_PENDING_REFRESH')
        expect(self.page.locator('#manualRecoveryCount')).to_have_text(' · 1')
        self.assertFalse(a['failed']);self.assertIsNotNone(a['response'])
        a_body=a['response'].body();a_reply=json.loads(a_body.decode('utf-8'))
        self.assertEqual(a['response'].status,200);self.assertTrue(a_reply['signedIn'])
        self.assertEqual(a_reply['authContext'],a_server['context'])
        self.assertEqual(hashlib.sha256(a_body).hexdigest(),a_server['body_sha256'])
        self.assertEqual(a_server['wire_sha256'],a_server['delivered_wire_sha256'])
        actual_pending=[row for row in pending if row['context']==b_context]
        with self.reply_gate.lock:
            server_pending=[row for row in self.reply_gate.pending_rows if row['request_context']==b_context]
        self.assertEqual(len(actual_pending),1);self.assertEqual(len(server_pending),1)
        fetched=actual_pending[0]
        self.assertTrue(fetched['finished']);self.assertFalse(fetched['failed'])
        self.assertEqual(json.loads(fetched['request'].all_headers()['x-ss-auth-context']),b_context)
        self.assertEqual(fetched['response'].status,200)
        pending_body=fetched['response'].body();pending_reply=json.loads(pending_body.decode('utf-8'))
        self.assertEqual(pending_reply['authContext'],b_context)
        self.assertEqual([row['requestId'] for row in pending_reply['operations']],[operation])
        self.assertEqual(server_pending[0]['context'],b_context)
        self.assertEqual(server_pending[0]['operation_ids'],[operation])
        self.assertEqual(server_pending[0]['body_sha256'],hashlib.sha256(pending_body).hexdigest())
        expect(self.page.locator('#cloudWorkspace')).to_be_hidden()
        expect(self.page.locator('#cloudLoginForm')).to_be_visible()
        self.assertEqual(self.service.cloud.auth_context(),b_context)
        self.assertLess(b['finished_at'],self.reply_gate.released_at)
        type(self).latest_refresh_evidence={
            'a_request_intent':a['receipt']['intentId'],'b_request_intent':b['receipt']['intentId'],
            'a_handler_completed_at':a_server['completed_at'],'b_browser_finished_at':b['finished_at'],
            'a_release_at':self.reply_gate.released_at,'a_browser_finished_at':a['finished_at'],
            'a_original_wire_sha256':a_server['wire_sha256'],'a_client_body_sha256':hashlib.sha256(a_body).hexdigest(),
            'b_client_body_sha256':hashlib.sha256(b_body).hexdigest(),
            'pending_client_body_sha256':hashlib.sha256(pending_body).hexdigest(),
            'b_pending_browser_requests':len(actual_pending),'b_pending_server_requests':len(server_pending),
            'old_success_not_adopted':True,'original_auth_bytes_released_unchanged':True,
            'private_global_hooks':0,'auth_route_fulfillments':0}


def main():
    require_native_admission()
    parent=REPORT.parent
    parent_info=parent.stat()
    if (parent.resolve(strict=True)!=parent or not stat.S_ISDIR(parent_info.st_mode)
            or parent_info.st_uid!=os.geteuid() or parent_info.st_mode & 0o077
            or REPORT.exists() or REPORT.is_symlink()):
        raise RuntimeError('FRESH_PRIVATE_NATIVE_EVIDENCE_REQUIRED')
    REPORT.mkdir(mode=0o700)
    output=io.StringIO();suite=unittest.defaultTestLoader.loadTestsFromTestCase(CloudRaceAcceptance)
    result=unittest.TextTestRunner(stream=output,verbosity=2).run(suite)
    with (REPORT/'cloud-races.log').open('x',encoding='utf-8') as stream:stream.write(output.getvalue())
    summary={'timestamp_utc':datetime.now(timezone.utc).isoformat(),'tests_run':result.testsRun,
             'passed':result.wasSuccessful(),'provider_binding':CloudRaceAcceptance.browser_binding,'observed_browser_version':CloudRaceAcceptance.observed_browser_version,'latest_refresh_evidence':CloudRaceAcceptance.latest_refresh_evidence,'cloud_js_sha256':hashlib.sha256((ROOT/'cloud.js').read_bytes()).hexdigest(),
             'scope':'Actual cloud.js and native login/logout via owned real loopback StationService/CloudClient/encrypted auth protocol; fictional upstream auth and deferred credit READ fixtures. No live hosted auth/TOTP/Square or financial acceptance.'}
    with (REPORT/'cloud-races-summary.json').open('x',encoding='utf-8') as stream:stream.write(json.dumps(summary,indent=2))
    print(output.getvalue());return 0 if result.wasSuccessful() else 1


if __name__=='__main__':sys.exit(main())
