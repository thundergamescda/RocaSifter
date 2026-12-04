"""Isolated desktop/shared-service relay tests. All identities and tokens are fictional."""
import json
import copy
import multiprocessing
import queue
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit
import uuid
import requests
from station_cloud import CloudClient, CloudError, ORIGIN
from station_store import Vault
from station_profile import initialize_profile

TOKEN='fictional-session-token-1234567890'


def fixture_tenant_id(store):
    """Stable fictional store UUID, matching the real full-session contract."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL,'https://store-fixture.invalid/'+store))


def seed_historical_profile(root):
    """A real pre-policy preferences database, only for legacy compatibility cases."""
    from station_store import Store
    Store(root).put('preferences',{'labelLayout':'side','printerDpi':203,'minPrice':.70,
        'cashPercent':35,'creditPercent':50,'squareEnvironment':'sandbox',
        'squareLocationId':'FICTIONAL-HISTORICAL-LOCATION','watchFolder':'','watchMode':'labels'})


def response(status,body):
    result=requests.Response();result.status_code=status
    result._content=json.dumps(body).encode();result.headers['Content-Type']='application/json'
    return result


class FixtureVault(Vault):
    """Real encrypted vault, retained exported fixture name; no fake auth record."""
    def __init__(self,root):
        super().__init__(root)
        self.path=Path(root)/'cloud.session'


class SharedFixtureTransport:
    """Deterministic fake API for two desktop clients and browser walkthroughs.

    The real PostgreSQL service is tested independently. This fake never contacts
    a provider or stores real people; it exercises client/desktop UI behavior.
    """
    def __init__(self):
        self.trust_env=False;self.lock=threading.Lock();self.offline=False
        self.sessions={};self.customers={};self.entries={};self.requests={};self.calls=[]
    def request(self,method,url,*,headers,json=None,**options):
        if self.offline:raise requests.ConnectionError('fictional outage')
        uri=urlsplit(url)
        assert url.startswith(ORIGIN+'/') and options['allow_redirects'] is False
        with self.lock:
            self.calls.append((method,uri.path))
            if uri.path=='/api/auth/login':
                if json['password']!='fixture-staff-password':return response(401,{'error':'Store, email or password is incorrect.'})
                token='fixture-session-'+uuid.uuid4().hex
                role='cashier' if json['email'].startswith('cashier') else 'manager'
                actor={'tenant_id':fixture_tenant_id(json['store_slug']),'store':json['store_slug'],'role':role,
                       'mfa_enabled':False,'mfa_authenticated':False}
                self.sessions[token]=actor
                return response(200,actor|{'expires_in':28800,'access_token':token})
            token=headers.get('Authorization','').removeprefix('Bearer ')
            actor=self.sessions.get(token)
            if not actor:return response(401,{'error':'Sign in to your store.'})
            store=actor['store']
            if uri.path=='/api/me':return response(200,actor)
            if uri.path=='/api/auth/logout':
                self.sessions.pop(token);return response(200,{'signed_out':True})
            if uri.path.startswith('/api/credit/requests/'):
                record=self.requests.get((store,uri.path.rsplit('/',1)[1]))
                return response(200,{'found':bool(record),'result':record[1] if record else None})
            if uri.path=='/api/credit/customers' and method=='GET':
                query=parse_qs(uri.query).get('q',[''])[0].casefold()
                return response(200,{'customers':[c for c in self.customers.values() if c['store']==store and query in (c['display_name']+' '+c['contact']).casefold()]})
            key=(store,(json or {}).get('request_key'))
            if method=='POST' and key[1] in (None,''):return response(400,{'error':'Request key is required.'})
            if method=='POST' and key in self.requests:
                old_body,old_response=self.requests[key]
                if old_body!=json:return response(409,{'error':'Request key was reused with different details.'})
                return response(200,old_response)
            if uri.path=='/api/credit/customers' and method=='POST':
                if json.get('permission_confirmed') is not True:return response(400,{'error':'Confirm authority to record this customer.'})
                ident=str(uuid.uuid4());self.customers[ident]={'id':ident,'store':store,'display_name':json['display_name'],'contact':json.get('contact') or '',
                    'square_customer_id':json.get('square_customer_id'),'balance_cents':0,'available_cents':0,'reserved_cents':0,'version':0}
                self.entries[ident]=[];result={'customer_id':ident};self.requests[key]=(dict(json),result)
                return response(201,result)
            parts=uri.path.split('/');ident=parts[4] if len(parts)>4 else ''
            customer=self.customers.get(ident)
            if not customer or customer['store']!=store:return response(404,{'error':'Customer not found.'})
            if method=='GET':return response(200,{'customer':customer,'entries':self.entries[ident]})
            if actor['role'] not in ('owner','manager'):return response(403,{'error':'Your store role cannot perform this action.'})
            if json['version']!=customer['version']:return response(409,{'error':'The balance changed. Refresh before adjusting.'})
            amount=json['amount_cents']*(-1 if json['kind']=='adjust_remove' else 1)
            if customer['available_cents']+amount<0:return response(409,{'error':'Insufficient available credit.'})
            customer['balance_cents']+=amount;customer['available_cents']+=amount;customer['version']+=1
            entry={'id':str(uuid.uuid4()),'at':'2026-10-28T12:00:00+00:00','kind':json['kind'],'amount_cents':amount,
                   'balance_after_cents':customer['balance_cents'],'reference':json['reference'],'reason':json['reason']}
            self.entries[ident].insert(0,entry);result={'entry_id':entry['id'],'balance_cents':customer['balance_cents'],'version':customer['version']}
            self.requests[key]=(dict(json),result);return response(200,result)


def installed_client(root,**options):
    """Explicit owned setup only; final protocol is real, never a fabricated receipt."""
    profile=options.pop('profile',None)
    policy=CloudClient.install_auth_protocol(root,profile=profile,vault=options.get('vault'),quiescent=True)
    return CloudClient(root,profile=policy,**options)


def admit(client,kind,*,expected_context=None,challenge_id=None,intent_id=None):
    body={'intentId':intent_id or str(uuid.uuid4()),'kind':kind,
          'expectedContext':copy.deepcopy(client.auth_context() if expected_context is None else expected_context)}
    if challenge_id is not None:body['challengeId']=challenge_id
    return client.admit_auth(body)


def auth_login(client,data,*,expected_context=None):
    accepted=admit(client,'login',expected_context=expected_context)
    return client.login(dict(data,authReceipt=accepted['authReceipt']))


def auth_verify(client,data,*,expected_context=None):
    accepted=admit(client,'mfa-verify',expected_context=expected_context,challenge_id=data.get('challengeId'))
    return client.verify_mfa(dict(data,authReceipt=accepted['authReceipt']))


def auth_cancel(client,data,*,expected_context=None):
    accepted=admit(client,'mfa-cancel',expected_context=expected_context,challenge_id=data.get('challengeId'))
    return client.cancel_mfa(dict(data,authReceipt=accepted['authReceipt']))


def auth_clear(client,data,*,expected_context=None):
    accepted=admit(client,'mfa-clear-local',expected_context=expected_context,challenge_id=data.get('challengeId'))
    return client.clear_mfa_local(dict(data,authReceipt=accepted['authReceipt']))


def auth_logout(client,*,expected_session_id=None,expected_challenge_id=None,expected_context=None):
    context=client.auth_context() if expected_context is None else copy.deepcopy(expected_context)
    if expected_session_id is None:expected_session_id=context['sessionId']
    accepted=admit(client,'logout',expected_context=context,challenge_id=expected_challenge_id)
    return client.logout(expected_session_id=expected_session_id,expected_challenge_id=expected_challenge_id,
                         auth_receipt=accepted['authReceipt'])


def http_auth_post(session,base,kind,body,*,expected_context=None):
    """Use both real local HTTP endpoints; errors remain actual HTTP responses."""
    if expected_context is None:
        current=session.get(base+'/api/cloud/auth-context',timeout=5)
        if current.status_code!=200:return current
        expected_context=current.json()
    data={'intentId':str(uuid.uuid4()),'kind':kind,'expectedContext':expected_context}
    if body.get('challengeId') is not None:data['challengeId']=body['challengeId']
    accepted=session.post(base+'/api/cloud/auth-intents',json=data,timeout=5)
    if accepted.status_code!=200:return accepted
    return session.post(base+'/api/cloud/'+kind,
                        json=dict((body if kind!='logout' or 'sessionId' in body else dict(body,sessionId=expected_context['sessionId'] or '')),authReceipt=accepted.json()['authReceipt']),timeout=5)


def delayed_admission_process(root,body,ready,go,result):
    """A genuine second process opens only the owned ready profile and real vault."""
    try:
        client=CloudClient(Path(root),transport=SharedFixtureTransport())
        ready.set()
        if not go.wait(10):raise AssertionError('ADMISSION_RELEASE_TIMEOUT')
        try:
            accepted=client.admit_auth(body)
        except CloudError as error:
            result.put({'code':error.code,'status':error.status,'context':client.auth_context()})
        else:
            result.put({'admitted_context':accepted['authContext']})
    except BaseException as error:
        result.put({'fixture_error':type(error).__name__})


def interrupted_installer_process(root,phase,ready,go):
    """Crash at real owned storage boundaries, no provider and no token output."""
    import os
    import station_store
    root=Path(root);actual=station_store.private_write
    def write(path,data):
        target=Path(path)==root/'cloud.session'
        if target and phase=='before_replace':os._exit(72)
        actual(path,data)
        if target and phase=='after_replace_before_readback':os._exit(73)
    ready.set()
    if not go.wait(10):os._exit(75)
    with patch.object(station_store,'private_write',side_effect=write):
        CloudClient.install_auth_protocol(root,quiescent=True)
    os._exit(74 if phase=='after_ready_before_ack' else 76)


class CloudTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.vault=FixtureVault(self.root)
        self.transport=Mock();self.transport.request.return_value=response(200,{'access_token':TOKEN,'store':'fictional-store','tenant_id':fixture_tenant_id('fictional-store'),'role':'manager','expires_in':28800})
        self.client=installed_client(self.root,transport=self.transport,vault=self.vault,clock=lambda:1000)
    def login(self):return auth_login(self.client,{'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'})
    def test_login_fixed_origin_no_password_or_token_in_public_result(self):
        result=self.login();self.assertTrue(result['signedIn']);self.assertNotIn(TOKEN,json.dumps(result))
        self.assertNotIn('fixture-staff-password',self.vault.read())
        args,options=self.transport.request.call_args
        self.assertEqual(args,('POST',ORIGIN+'/api/auth/login'));self.assertFalse(options['allow_redirects']);self.assertFalse(self.transport.trust_env)
        self.assertEqual(self.client._saved()['expires_at'],29800)
    def test_redirect_and_malformed_login_never_save_session(self):
        self.transport.request.return_value=response(302,{'location':'https://attacker.invalid'})
        with self.assertRaises(CloudError):self.login()
        self.assertTrue(self.vault.path.exists());self.assertIsNone(self.client._saved())
        self.transport.request.return_value=response(200,{'access_token':TOKEN,'store':'other-store','role':'manager','expires_in':28800})
        with self.assertRaises(CloudError):self.login()
        self.assertTrue(self.vault.path.exists());self.assertIsNone(self.client._saved())
    def test_expired_and_revoked_sessions_clear_and_do_not_reuse(self):
        self.login();self.client.clock=lambda:30000
        self.assertFalse(self.client.status()['signedIn']);self.assertTrue(self.vault.path.exists());self.assertIsNone(self.client._saved())
        self.client.clock=lambda:1000;self.login();self.transport.request.return_value=response(401,{'error':'Expired'})
        self.assertFalse(self.client.status()['signedIn']);self.assertTrue(self.vault.path.exists());self.assertIsNone(self.client._saved())
    def test_tampered_origin_never_transmits_token(self):
        self.login();saved=json.loads(self.vault.read());saved['session']['origin']='https://attacker.invalid';self.vault.set(json.dumps(saved))
        self.transport.request.reset_mock()
        with self.assertRaises(CloudError):self.client.customers()
        self.transport.request.assert_not_called()
    def test_uncertain_write_keeps_session_and_request_key_for_retry(self):
        self.login();self.transport.request.side_effect=requests.Timeout('fictional sensitive error')
        ident=str(uuid.uuid4());body={'request_key':'same-key','amount_cents':500,'kind':'adjust_add','reference':'FIXTURE','reason':'Fixture correction','version':1}
        with self.assertRaises(CloudError) as error:self.client.adjust(ident,body)
        self.assertTrue(error.exception.offline);self.assertNotIn('sensitive',str(error.exception));self.assertTrue(self.vault.path.exists())
        self.transport.request.side_effect=None;self.transport.request.return_value=response(200,{'balance_cents':500})
        self.client.adjust(ident,body)
        self.assertEqual(self.transport.request.call_args.kwargs['json']['request_key'],'same-key')
    def test_offline_logout_clears_local_session_without_claiming_revocation(self):
        self.login();self.transport.request.side_effect=requests.ConnectionError('fixture')
        result=auth_logout(self.client,);self.assertFalse(result['serverRevoked']);self.assertTrue(self.vault.path.exists());self.assertIsNone(self.client._saved())
        self.assertIn('expires within eight hours',result['message'])
    def test_query_is_encoded_invalid_id_and_trade_do_not_call_remote(self):
        self.login();self.transport.request.return_value=response(200,{'customers':[]})
        self.client.customers('a&tenant=other?')
        self.assertTrue(self.transport.request.call_args.args[1].endswith('q=a%26tenant%3Dother%3F'))
        self.transport.request.reset_mock()
        for call in (lambda:self.client.account('../other'),lambda:self.client.adjust(str(uuid.uuid4()),{'kind':'trade_credit'})):
            with self.assertRaises(CloudError):call()
        self.transport.request.assert_not_called()
    def test_windows_vault_encrypts_staff_session_and_reopens(self):
        import os
        if os.name!='nt':self.skipTest('Windows DPAPI acceptance')
        client=installed_client(self.root,transport=self.transport,clock=lambda:1000)
        auth_login(client,{'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'})
        content=(self.root/'cloud.session').read_bytes();self.assertTrue(content.startswith(b'DP1'));self.assertNotIn(TOKEN.encode(),content)
        self.assertFalse((self.root/'square.secret').exists());self.assertEqual(client._saved()['token'],TOKEN)
    def test_two_desktops_share_state_and_other_store_cannot_read_it(self):
        remote=SharedFixtureTransport();other_root=self.root/'till-b';other_root.mkdir()
        first=installed_client(self.root,transport=remote,vault=self.vault)
        second=installed_client(other_root,transport=remote,vault=FixtureVault(other_root))
        credentials={'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'}
        auth_login(first,credentials);auth_login(second,credentials)
        created=first.create_customer({'request_key':'customer','display_name':'Fictional customer','permission_confirmed':True})
        ident=created['customer_id'];entry={'request_key':'opening','amount_cents':5000,'kind':'opening','reference':'FIXTURE','reason':'Fixture opening','version':0}
        first.adjust(ident,entry);self.assertEqual(second.account(ident)['customer']['balance_cents'],5000)
        second.adjust(ident,{'request_key':'remove','amount_cents':2000,'kind':'adjust_remove','reference':'FIXTURE','reason':'Fixture correction','version':1})
        self.assertEqual(first.account(ident)['customer']['balance_cents'],3000)
        auth_logout(second,)
        with self.assertRaises(CloudError) as bound:auth_login(second,credentials|{'storeSlug':'another-store'})
        self.assertEqual(bound.exception.code,'PROFILE_STORE_MISMATCH')
        third_root=self.root/'another-store-profile';third_root.mkdir()
        third=installed_client(third_root,transport=remote,vault=FixtureVault(third_root))
        auth_login(third,credentials|{'storeSlug':'another-store'})
        with self.assertRaises(CloudError) as error:third.account(ident)
        self.assertEqual(error.exception.status,404)

    def test_crash_after_server_commit_recovers_original_key_without_double_correction(self):
        remote=SharedFixtureTransport();client=installed_client(self.root,transport=remote,vault=self.vault)
        auth_login(client,{'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'})
        ident=client.create_customer({'request_key':'fixture-customer','display_name':'Fictional account','permission_confirmed':True})['customer_id']
        original=remote.request
        def commit_then_lose_response(method,url,**options):
            result=original(method,url,**options)
            if url.endswith('/adjust'):raise requests.Timeout('Fictional lost response after commit')
            return result
        remote.request=commit_then_lose_response
        body={'request_key':'durable-original','amount_cents':5000,'kind':'opening','reference':'FIXTURE','reason':'Fixture opening','version':0}
        with self.assertRaises(CloudError):client.adjust(ident,body)
        self.assertEqual(remote.customers[ident]['balance_cents'],5000)
        self.assertTrue((self.root/'cloud.pending').exists())
        remote.request=original
        restarted=installed_client(self.root,transport=remote,vault=self.vault)
        self.assertEqual(restarted.pending()['pending'][0]['requestKey'],'durable-original')
        with self.assertRaises(CloudError):restarted.adjust(ident,body|{'request_key':'dangerous-new-key','version':1})
        result=restarted.recover('durable-original',retry=True)
        self.assertTrue(result['alreadyCompleted']);self.assertEqual(remote.customers[ident]['balance_cents'],5000)
        self.assertEqual(restarted.pending()['pending'],[]);self.assertFalse((self.root/'cloud.pending').exists())

    def test_pending_retry_after_no_commit_and_new_staff_session_uses_same_key(self):
        remote=SharedFixtureTransport();client=installed_client(self.root,transport=remote,vault=self.vault)
        credentials={'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'}
        auth_login(client,credentials)
        remote.offline=True
        with self.assertRaises(CloudError):client.create_customer({'request_key':'pending-customer','display_name':'Fictional account','permission_confirmed':True})
        auth_logout(client,);remote.offline=False;auth_login(client,credentials)
        self.assertFalse(client.recover('pending-customer')['resolved'])
        result=client.recover('pending-customer',retry=True)
        self.assertTrue(result['resolved']);self.assertFalse(result['alreadyCompleted']);self.assertEqual(len(remote.customers),1)

    def test_pending_actions_are_not_exposed_or_replayed_to_another_store(self):
        # Historical mixed-store journals must remain isolated even on the legacy route.
        legacy=self.root/'historical';seed_historical_profile(legacy)
        remote=SharedFixtureTransport();client=installed_client(legacy,transport=remote,vault=FixtureVault(legacy))
        self.assertEqual(client.profile.mode,'legacy_compatibility')
        credentials={'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'}
        auth_login(client,credentials);remote.offline=True
        with self.assertRaises(CloudError):client.create_customer({'request_key':'pending-customer','display_name':'Private fictional account','permission_confirmed':True})
        auth_logout(client,);remote.offline=False;auth_login(client,credentials|{'storeSlug':'another-store'})
        result=client.pending();self.assertEqual(result['pending'],[]);self.assertTrue(result['hasOtherPending'])
        with self.assertRaises(CloudError):client.recover('pending-customer',retry=True)

    def test_corrupt_pending_journal_blocks_mutations_and_signed_out_details_stay_private(self):
        remote=SharedFixtureTransport();client=installed_client(self.root,transport=remote,vault=self.vault)
        session=auth_login(client,{'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'})
        remote.offline=True
        with self.assertRaises(CloudError):
            client.create_customer({'request_key':'original-private-key','display_name':'Private fictional pending customer','permission_confirmed':True})
        original=client.pending_vault.read();payload=json.loads(original)
        altered=json.loads(original);altered['operations'][0]['body']['display_name']='Changed without its original fingerprint'
        corruptions={'malformed_json':'not JSON',
                     'wrong_origin':json.dumps(payload|{'origin':'https://attacker.invalid'}),
                     'changed_body':json.dumps(altered)}
        calls=len(remote.calls)
        for name,corrupt in corruptions.items():
            with self.subTest(corruption=name):
                client.pending_vault.set(corrupt)
                encrypted_before=client.pending_vault.path.read_bytes()
                with self.assertRaises(CloudError) as error:
                    client.create_customer({'request_key':'must-not-send','display_name':'Must not be transmitted','permission_confirmed':True})
                self.assertEqual(error.exception.status,409);self.assertTrue(error.exception.pending)
                self.assertEqual(len(remote.calls),calls,'A corrupt recovery journal must stop new network mutations.')
                self.assertEqual(client.pending_vault.path.read_bytes(),encrypted_before,'Keep the journal unchanged for recovery.')
        client.pending_vault.set(original)
        auth_logout(client,expected_session_id=session['sessionId'])
        details=client.pending(expected_session_id=session['sessionId'])
        self.assertEqual(details,{'pending':[],'hasOtherPending':True})
        self.assertNotIn('original-private-key',json.dumps(details))
        self.assertNotIn('Private fictional pending customer',json.dumps(details))
        self.assertEqual(client.pending_vault.read(),original,'Signing out must not discard an uncertain action.')

    def test_stale_window_cannot_write_read_or_sign_out_new_staff_session(self):
        remote=SharedFixtureTransport();client=installed_client(self.root,transport=remote,vault=self.vault)
        credentials={'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'}
        old=auth_login(client,credentials);auth_logout(client,expected_session_id=old['sessionId'])
        fresh=auth_login(client,credentials|{'email':'second-manager@example.invalid'})
        calls=len(remote.calls)
        for action in (lambda:client.create_customer({'request_key':'stale','display_name':'Wrong store','permission_confirmed':True},expected_session_id=old['sessionId']),
                       lambda:client.customers(expected_session_id=old['sessionId']),
                       lambda:auth_logout(client,expected_session_id=old['sessionId'],expected_context=old['authContext'])):
            with self.assertRaises(CloudError) as error:action()
            self.assertTrue(error.exception.session_changed)
        self.assertEqual(len(remote.calls),calls);self.assertEqual(client.status()['sessionId'],fresh['sessionId'])
        self.assertFalse((self.root/'cloud.pending').exists());self.assertEqual(remote.customers,{})

    def test_expired_session_cannot_reveal_pending_action_details(self):
        remote=SharedFixtureTransport();client=installed_client(self.root,transport=remote,vault=self.vault,clock=lambda:1000)
        session=auth_login(client,{'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'})
        remote.offline=True
        with self.assertRaises(CloudError):client.create_customer({'request_key':'private-pending','display_name':'Private fictional customer','permission_confirmed':True})
        client.clock=lambda:100000
        result=client.pending(expected_session_id=session['sessionId'])
        self.assertEqual(result['pending'],[]);self.assertNotIn('Private',json.dumps(result));self.assertTrue(self.vault.path.exists());self.assertIsNone(self.client._saved())


class DurableAuthIntentTests(unittest.TestCase):
    """Real encrypted local protocol; only upstream staff service is fictional."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.remote=SharedFixtureTransport()
        self.client=installed_client(self.root,transport=self.remote)
        self.credentials={'storeSlug':'fictional-store','email':'manager@example.invalid',
                          'password':'fixture-staff-password'}

    def open_client(self):
        # READY reload only: no migration or policy hot-swap while another writer runs.
        return CloudClient(self.root,transport=self.remote)

    def assert_empty(self,client=None):
        client=client or self.client
        self.assertIsNone(client._saved());self.assertTrue(client.vault.path.exists())
        self.assertIsNone(json.loads(client.vault.read())['session'])

    def start_owned(self,action,release):
        outcome=[]
        def run():
            try:outcome.append({'result':action()})
            except CloudError as error:outcome.append({'code':error.code,'status':error.status})
            except BaseException as error:outcome.append({'fixture_error':type(error).__name__})
        thread=threading.Thread(target=run,daemon=True)
        def close():
            release.set();thread.join(10)
            self.assertFalse(thread.is_alive(),'Owned auth thread did not stop')
        self.addCleanup(close);thread.start()
        return thread,outcome

    def test_DAI01_delayed_login_reply_after_newer_empty_logout_never_binds(self):
        entered=threading.Event();release=threading.Event();actual=self.remote.request
        def delayed(method,url,**options):
            result=actual(method,url,**options)
            if url.endswith('/api/auth/login'):
                entered.set()
                if not release.wait(10):raise AssertionError('PROVIDER_RELEASE_TIMEOUT')
            return result
        self.remote.request=delayed
        receipt=admit(self.client,'login')['authReceipt']
        thread,outcome=self.start_owned(lambda:self.client.login(dict(self.credentials,authReceipt=receipt)),release)
        self.assertTrue(entered.wait(5))
        other=self.open_client();newer=admit(other,'logout')
        after_admission=other.auth_context()
        self.assertEqual(after_admission['generation'],receipt['generation']+1)
        self.assert_empty(other);self.assertIsNone(other.profile.binding())
        other.logout(auth_receipt=newer['authReceipt'])
        committed=other.auth_context()
        release.set();thread.join(10);self.assertFalse(thread.is_alive())
        self.assertEqual(outcome,[{'code':'AUTH_INTENT_CHANGED','status':409}])
        self.assertIsNone(other.profile.binding());self.assert_empty(other)
        self.assertEqual(self.open_client().auth_context(),committed)

    def test_DAI02_completed_login_then_logout_keeps_durable_tombstone_on_restart(self):
        signed=auth_login(self.client,self.credentials);before=self.client.auth_context()
        result=auth_logout(self.client,expected_session_id=signed['sessionId'])
        current=self.client.auth_context()
        self.assertTrue(result['serverRevoked']);self.assertGreater(current['generation'],before['generation'])
        self.assertEqual(current['phase'],'SIGNED_OUT');self.assertTrue(current['settled'])
        self.assert_empty();self.assertEqual(self.open_client().auth_context(),current)
        self.assertNotIn(signed['sessionId'],json.dumps(current))
        self.assertEqual(len(self.remote.sessions),0)

    def test_DAI03_old_logout_provider_completion_cannot_clear_newer_login(self):
        signed=auth_login(self.client,self.credentials)
        entered=threading.Event();release=threading.Event();actual=self.remote.request
        def delayed(method,url,**options):
            result=actual(method,url,**options)
            if url.endswith('/api/auth/logout'):
                entered.set()
                if not release.wait(10):raise AssertionError('LOGOUT_RELEASE_TIMEOUT')
            return result
        self.remote.request=delayed
        receipt=admit(self.client,'logout')['authReceipt']
        thread,outcome=self.start_owned(lambda:self.client.logout(expected_session_id=signed['sessionId'],auth_receipt=receipt),release)
        self.assertTrue(entered.wait(5))
        other=self.open_client();fresh=auth_login(other,self.credentials)
        current=other.auth_context()
        release.set();thread.join(10);self.assertFalse(thread.is_alive())
        self.assertEqual(outcome,[{'code':'AUTH_INTENT_CHANGED','status':409}])
        self.assertEqual(other._saved()['session_id'],fresh['sessionId'])
        self.assertEqual(other.auth_context(),current)

    def test_DAI04_delayed_old_registration_in_distinct_process_loses_to_empty_logout(self):
        before=self.client.auth_context()
        body={'intentId':str(uuid.uuid4()),'kind':'login','expectedContext':before}
        process_context=multiprocessing.get_context('spawn')
        ready=process_context.Event();go=process_context.Event();result=process_context.Queue(1)
        worker=process_context.Process(target=delayed_admission_process,
                                      args=(str(self.root),body,ready,go,result))
        def close():
            go.set()
            if worker.pid is not None:
                worker.join(10)
                if worker.is_alive():worker.terminate();worker.join(5)
                worker.close()
            result.close();result.join_thread()
        self.addCleanup(close);worker.start();self.assertTrue(ready.wait(10))
        accepted=admit(self.client,'logout')
        self.client.logout(auth_receipt=accepted['authReceipt'])
        current=self.client.auth_context();go.set()
        observed=result.get(timeout=10);worker.join(10)
        self.assertFalse(worker.is_alive());self.assertEqual(worker.exitcode,0)
        self.assertEqual(observed,{'code':'AUTH_INTENT_CHANGED','status':409,'context':current})
        self.assertEqual(self.client.auth_context(),current);self.assert_empty()
        self.assertEqual(self.remote.calls,[]);self.assertIsNone(self.client.profile.binding())

    def test_DAI05_two_clients_same_generation_have_one_admission_winner(self):
        other=self.open_client();before=self.client.auth_context();barrier=threading.Barrier(3)
        results=[];release=threading.Event()
        def enter(client):
            barrier.wait(timeout=5)
            return admit(client,'login',expected_context=before)
        first,one=self.start_owned(lambda:enter(self.client),release)
        second,two=self.start_owned(lambda:enter(other),release)
        barrier.wait(timeout=5);first.join(10);second.join(10)
        self.assertFalse(first.is_alive() or second.is_alive())
        results=one+two
        self.assertEqual(sum('result' in value for value in results),1)
        self.assertEqual([value for value in results if 'code' in value],
                         [{'code':'AUTH_INTENT_CHANGED','status':409}])
        self.assertEqual(self.client.auth_context()['generation'],before['generation']+1)
        self.assertEqual(self.remote.calls,[]);self.assert_empty()
        # Repeat the CAS competition using two genuine spawned processes.
        current=self.client.auth_context();process_context=multiprocessing.get_context('spawn')
        go=process_context.Event();ready=[process_context.Event(),process_context.Event()]
        outputs=[process_context.Queue(1),process_context.Queue(1)];workers=[]
        try:
            for index in range(2):
                body={'intentId':str(uuid.uuid4()),'kind':'logout','expectedContext':current}
                worker=process_context.Process(target=delayed_admission_process,
                    args=(str(self.root),body,ready[index],go,outputs[index]))
                workers.append(worker);worker.start()
            self.assertTrue(all(event.wait(10) for event in ready));go.set()
            observed=[output.get(timeout=10) for output in outputs]
            for worker in workers:
                worker.join(10);self.assertFalse(worker.is_alive());self.assertEqual(worker.exitcode,0)
            winners=[value['admitted_context'] for value in observed if 'admitted_context' in value]
            losers=[value for value in observed if 'code' in value]
            self.assertEqual(len(winners),1);self.assertEqual(len(losers),1)
            self.assertEqual(losers[0],{'code':'AUTH_INTENT_CHANGED','status':409,'context':winners[0]})
            self.assertEqual(winners[0]['generation'],current['generation']+1)
            self.assertEqual(self.client.auth_context(),winners[0]);self.assert_empty()
            self.assertEqual(self.remote.calls,[])
        finally:
            go.set()
            for worker in workers:
                if worker.pid is not None:
                    worker.join(10)
                    if worker.is_alive():worker.terminate();worker.join(5)
                    worker.close()
            for output in outputs:output.close();output.join_thread()

    def test_DAI06_lost_admission_ack_exact_uuid_recovers_without_duplicate_dispatch(self):
        before=self.client.auth_context()
        body={'intentId':str(uuid.uuid4()),'kind':'login','expectedContext':before}
        first=self.client.admit_auth(body)
        # Model a missing delivery ACK by discarding it, then use exact same body.
        recovered=self.client.admit_auth(copy.deepcopy(body))
        self.assertEqual(recovered,first);self.assertEqual(self.client.auth_context(),first['authContext'])
        with self.assertRaises(CloudError):self.client.admit_auth(body|{'kind':'logout'})
        with self.assertRaises(CloudError):
            self.client.admit_auth(body|{'expectedContext':before|{'sessionId':'0'*32}})
        self.client.login(dict(self.credentials,authReceipt=recovered['authReceipt']))
        calls=list(self.remote.calls);current=self.client.auth_context()
        with self.assertRaises(CloudError) as caught:
            self.client.login(dict(self.credentials,authReceipt=recovered['authReceipt']))
        self.assertEqual(caught.exception.code,'AUTH_INTENT_CHANGED')
        self.assertEqual(self.remote.calls,calls);self.assertEqual(self.client.auth_context(),current)
        self.assertEqual(sum(path=='/api/auth/login' for _,path in calls),1)

    def test_DAI07_delayed_old_401_cannot_clear_newer_session(self):
        auth_login(self.client,self.credentials)
        entered=threading.Event();release=threading.Event();actual=self.remote.request
        def stale_me(method,url,**options):
            if url.endswith('/api/me'):
                entered.set()
                if not release.wait(10):raise AssertionError('STATUS_RELEASE_TIMEOUT')
                return response(401,{'error':'Old owned session expired'})
            return actual(method,url,**options)
        self.remote.request=stale_me
        thread,outcome=self.start_owned(self.client.status,release)
        self.assertTrue(entered.wait(5))
        other=self.open_client();auth_logout(other);fresh=auth_login(other,self.credentials)
        current=other.auth_context()
        release.set();thread.join(10);self.assertFalse(thread.is_alive())
        self.assertEqual(outcome,[{'code':'AUTH_INTENT_CHANGED','status':409}])
        self.assertEqual(other._saved()['session_id'],fresh['sessionId'])
        self.assertEqual(other.auth_context(),current)

    def test_DAI08_missing_or_corrupt_installed_envelope_is_preserved_not_reinitialized(self):
        path=self.client.vault.path;original=path.read_bytes()
        policy=(self.root/'profile-policy.json').read_bytes()
        for corruption in ('missing','unreadable_cipher','invalid_json','wrong_installation','raw_oversize','plaintext_oversize'):
            with self.subTest(corruption=corruption):
                path.write_bytes(original)
                if corruption=='missing':path.unlink()
                elif corruption=='unreadable_cipher':path.write_bytes(b'fictional damaged ciphertext')
                elif corruption=='invalid_json':self.client.vault.set('not JSON')
                elif corruption=='raw_oversize':path.write_bytes(b'X'*262145)
                elif corruption=='plaintext_oversize':self.client.vault.set('X'*32769)
                else:
                    envelope=json.loads(self.client.vault.read());envelope['installation_id']=str(uuid.uuid4())
                    self.client.vault.set(json.dumps(envelope))
                before=path.read_bytes() if path.exists() else None
                for action in (self.client.auth_context,
                               lambda:admit(self.client,'logout'),
                               lambda:CloudClient.install_auth_protocol(self.root,quiescent=True)):
                    with self.assertRaises(CloudError) as caught:action()
                    self.assertEqual(caught.exception.code,'AUTH_STATE_INVALID')
                    self.assertEqual(path.read_bytes() if path.exists() else None,before)
                    self.assertEqual((self.root/'profile-policy.json').read_bytes(),policy)
        self.assertEqual(self.remote.calls,[])

    def test_DAI09_admission_strict_schema_owner_and_generation_never_mutate_on_rejection(self):
        auth_login(self.client,self.credentials);current=self.client.auth_context()
        body={'intentId':str(uuid.uuid4()),'kind':'logout','expectedContext':current}
        candidates=[body|{'extra':True},body|{'kind':'unknown'},body|{'intentId':'not-a-uuid'},
                    body|{'expectedContext':current|{'generation':True}},
                    body|{'expectedContext':current|{'generation':current['generation']-1}},
                    body|{'expectedContext':current|{'installationId':str(uuid.uuid4())}},
                    body|{'expectedContext':current|{'sessionId':'0'*32}}]
        before=self.client.vault.path.read_bytes();calls=list(self.remote.calls)
        for candidate in candidates:
            with self.subTest(shape=sorted(candidate)):
                with self.assertRaises(CloudError) as caught:self.client.admit_auth(candidate)
                self.assertEqual(caught.exception.status,409)
                self.assertEqual(self.client.vault.path.read_bytes(),before)
                self.assertEqual(self.client.auth_context(),current)
        self.assertEqual(self.remote.calls,calls)

    def test_DAI10_generation_overflow_rejects_without_wrap_or_provider_dispatch(self):
        # Keep the real envelope valid so this reaches admission's overflow guard.
        prior=self.client.auth_context();envelope=json.loads(self.client.vault.read())
        envelope['generation']=9007199254740991;envelope['intent']['parent_generation']=9007199254740990
        self.client.vault.set(json.dumps(envelope));before=self.client.vault.path.read_bytes();calls=list(self.remote.calls)
        current=self.client.auth_context();self.assertEqual(current,prior|{'generation':9007199254740991})
        self.assertIsNone(current['sessionId'])
        with self.assertRaises(CloudError) as caught:admit(self.client,'logout',expected_context=current)
        self.assertEqual(caught.exception.status,409);self.assertEqual(caught.exception.code,'AUTH_INTENT_CHANGED')
        self.assertEqual(self.client.vault.path.read_bytes(),before)
        self.assertEqual(self.client.auth_context(),current)
        self.assertEqual(self.remote.calls,calls)

    def test_DAI11_protocol_install_requires_explicit_quiescence_without_writes(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);before=list(root.iterdir())
            with self.assertRaises(CloudError) as caught:CloudClient.install_auth_protocol(root)
            self.assertEqual(caught.exception.status,426)
            self.assertEqual(caught.exception.code,'AUTH_PROTOCOL_QUIESCENCE_REQUIRED')
            self.assertEqual(list(root.iterdir()),before)
            uninstalled=CloudClient(root,transport=SharedFixtureTransport())
            policy=(root/'profile-policy.json').read_bytes()
            for action in (uninstalled.auth_context,uninstalled._saved):
                with self.assertRaises(CloudError) as required:action()
                self.assertEqual(required.exception.status,426)
                self.assertEqual(required.exception.code,'AUTH_PROTOCOL_REQUIRED')
                self.assertFalse(uninstalled.vault.path.exists())
                self.assertEqual((root/'profile-policy.json').read_bytes(),policy)

    def test_DAI12_interrupted_installer_resumes_exact_envelope_or_preimage_only(self):
        for when in ('before_vault_write','after_vault_write'):
            with self.subTest(when=when),tempfile.TemporaryDirectory() as folder:
                root=Path(folder);profile=initialize_profile(root,store_root=root)
                with profile.manual_recovery_guard() as anchor:original_anchor=anchor
                vault=Vault(root);vault.path=root/'cloud.session';actual=vault.set
                def interrupted(value):
                    if when=='after_vault_write':actual(value)
                    raise OSError('Owned installer fault')
                with patch.object(vault,'set',side_effect=interrupted),self.assertRaises(OSError):
                    CloudClient.install_auth_protocol(root,profile=profile,vault=vault,quiescent=True)
                fresh=initialize_profile(root,store_root=root)
                self.assertEqual(fresh.auth_protocol()['state'],'INSTALLING')
                with self.assertRaises(CloudError) as required:CloudClient(root).auth_context()
                self.assertEqual(required.exception.status,426)
                self.assertEqual(required.exception.code,'AUTH_PROTOCOL_REQUIRED')
                ready=CloudClient.install_auth_protocol(root,profile=fresh,vault=vault,quiescent=True)
                self.assertEqual(ready.auth_protocol()['state'],'READY')
                with ready.manual_recovery_guard() as anchor:self.assertEqual(anchor,original_anchor)
                client=CloudClient(root,profile=ready,vault=vault)
                self.assertEqual(client.auth_context()['generation'],0);self.assert_empty(client)
                committed=vault.path.read_bytes()
                self.assertEqual(CloudClient.install_auth_protocol(root,quiescent=True).auth_protocol()['state'],'READY')
                self.assertEqual(vault.path.read_bytes(),committed)


    def test_DAI13_genuine_process_crashes_resume_without_loss_reset_or_false_ready(self):
        phases=[('before_replace',72),('after_replace_before_readback',73),('after_ready_before_ack',74)]
        process_context=multiprocessing.get_context('spawn')
        for phase,expected_exit in phases:
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as folder:
                root=Path(folder);profile=initialize_profile(root,store_root=root)
                with profile.manual_recovery_guard() as anchor:original_anchor=anchor
                ready=process_context.Event();go=process_context.Event()
                worker=process_context.Process(target=interrupted_installer_process,
                                              args=(str(root),phase,ready,go))
                try:
                    worker.start();self.assertTrue(ready.wait(10));go.set();worker.join(15)
                    self.assertFalse(worker.is_alive());self.assertEqual(worker.exitcode,expected_exit)
                    before=(root/'cloud.session').read_bytes() if (root/'cloud.session').exists() else None
                    fresh=initialize_profile(root,store_root=root)
                    marker=fresh.auth_protocol()
                    self.assertEqual(marker['state'],'READY' if phase=='after_ready_before_ack' else 'INSTALLING')
                    policy=CloudClient.install_auth_protocol(root,profile=fresh,quiescent=True)
                    self.assertEqual(policy.auth_protocol()['installation_id'],marker['installation_id'])
                    self.assertEqual(policy.auth_protocol()['state'],'READY')
                    with policy.manual_recovery_guard() as anchor:self.assertEqual(anchor,original_anchor)
                    client=CloudClient(root,profile=policy)
                    self.assert_empty(client);self.assertEqual(client.auth_context()['generation'],0)
                    if before is not None:self.assertEqual(client.vault.path.read_bytes(),before)
                finally:
                    go.set()
                    if worker.pid is not None:
                        if worker.is_alive():worker.terminate();worker.join(5)
                        worker.close()


if __name__=='__main__':unittest.main(verbosity=2)
