"""Real local HTTP boundary rejects stale/null staff-session bindings before cloud calls."""
import tempfile
import http.client
import json
import copy
import uuid
import threading
from pathlib import Path
import unittest
from unittest.mock import patch
import requests
import roca_to_square as core
from station_service import StationService
from station_cloud import CloudClient
from test_station_cloud import SharedFixtureTransport,http_auth_post,seed_historical_profile


class CloudHTTPBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name)
        for name,value in (('SETTINGS_FILE',root/'settings.json'),('OUTPUT_DIR',root/'outputs')):
            owned=patch.object(core,name,str(value));owned.start();self.addCleanup(owned.stop)
        # Only this pre-existing mixed-store compatibility case owns legacy setup.
        if self._testMethodName=='test_missing_null_malformed_and_old_nonce_cannot_create_under_current_staff':
            seed_historical_profile(root/'station_data')
        self.service=StationService(core,auth_protocol_quiescent=True)
        self.addCleanup(self.service.stop_event.set)
        self.remote=SharedFixtureTransport()
        self.service.cloud.transport=self.remote;self.service.cloud.transport.trust_env=False
        self.server=core.HTTPServer(('127.0.0.1',0),core.RocaStationHandler)
        self.server.station=self.service;self.addCleanup(self.server.server_close)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        def close_server():
            self.server.shutdown();self.thread.join(10)
            self.assertFalse(self.thread.is_alive(),'Owned auth HTTP server did not stop')
        self.addCleanup(close_server)
        self.session=requests.Session();self.session.trust_env=False;self.addCleanup(self.session.close)
        self.base=f'http://127.0.0.1:{self.server.server_port}'
    def close(self):
        self.session.close();self.service.stop_event.set();self.server.shutdown();self.server.server_close();self.thread.join(timeout=5)
    def post(self,path,body):
        if path in ('login','logout','mfa-verify','mfa-cancel','mfa-clear-local'):
            return http_auth_post(self.session,self.base,path,body)
        return self.session.post(self.base+'/api/cloud/'+path,json=body,timeout=5)
    def test_missing_null_malformed_and_old_nonce_cannot_create_under_current_staff(self):
        credentials={'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'}
        old=self.post('login',credentials).json()['sessionId']
        self.post('logout',{'sessionId':old})
        accepted=self.post('login',credentials|{'storeSlug':'another-store'})
        self.assertEqual(accepted.status_code,200,accepted.text);fresh=accepted.json()['sessionId']
        self.assertNotEqual(fresh,old);self.assertEqual(self.service.cloud.auth_context()['sessionId'],fresh)
        body={'request_key':'stale-window','display_name':'Fictional customer','permission_confirmed':True}
        calls=len(self.remote.calls)
        for marker in ('missing',None,False,1,[],{},old,'\u2603'*32):
            with self.subTest(nonce=marker):
                payload=body if marker=='missing' else body|{'sessionId':marker}
                result=self.post('customer',payload)
                self.assertEqual(result.status_code,409,result.text);self.assertTrue(result.json()['sessionChanged'])
        self.assertEqual(len(self.remote.calls),calls);self.assertEqual(self.remote.customers,{})
        good=self.post('customer',body|{'sessionId':fresh});self.assertEqual(good.status_code,200,good.text)
        self.assertEqual(len(self.remote.customers),1)
    def test_cross_origin_cannot_sign_in_or_read_shared_session(self):
        result=self.session.get(self.base+'/api/cloud/session',headers={'Origin':'https://attacker.invalid'},timeout=5)
        self.assertEqual(result.status_code,403)
        result=self.session.post(self.base+'/api/cloud/login',json={},headers={'Origin':'https://attacker.invalid'},timeout=5)
        self.assertEqual(result.status_code,403);self.assertEqual(self.remote.calls,[])


    def test_DAIHTTP01_bare_or_forged_dispatch_never_contacts_provider_or_changes_owner(self):
        credentials={'storeSlug':'fictional-store','email':'manager@example.invalid','password':'fixture-staff-password'}
        before=self.service.cloud.vault.path.read_bytes();current=self.service.cloud.auth_context()
        bodies=[credentials,credentials|{'authReceipt':None},
                credentials|{'authReceipt':{'installationId':str(uuid.uuid4()),'generation':0,'intentId':str(uuid.uuid4())}},
                credentials|{'authReceipt':{'installationId':current['installationId'],'generation':True,'intentId':current['intentId']}}]
        for body in bodies:
            with self.subTest(keys=sorted(body)):
                result=self.session.post(self.base+'/api/cloud/login',json=body,timeout=5)
                self.assertEqual(result.status_code,409)
                self.assertEqual(result.json()['code'],'AUTH_INTENT_CHANGED')
                self.assertEqual(self.service.cloud.vault.path.read_bytes(),before)
        self.assertEqual(self.remote.calls,[]);self.assertIsNone(self.service.profile.binding())

    def test_DAIHTTP02_auth_admission_preserves_real_origin_schema_and_owner_guards(self):
        current=self.service.cloud.auth_context()
        good={'intentId':str(uuid.uuid4()),'kind':'logout','expectedContext':current}
        before=self.service.cloud.vault.path.read_bytes()
        foreign=self.session.post(self.base+'/api/cloud/auth-intents',json=good,
                                  headers={'Origin':'https://foreign.invalid'},timeout=5)
        self.assertEqual(foreign.status_code,403)
        for bad in (good|{'extra':True},good|{'expectedContext':None},
                    good|{'expectedContext':current|{'generation':False}},
                    good|{'expectedContext':current|{'installationId':str(uuid.uuid4())}},
                    good|{'intentId':'x'*1000}):
            with self.subTest(keys=sorted(bad)):
                result=self.session.post(self.base+'/api/cloud/auth-intents',json=bad,timeout=5)
                self.assertEqual(result.status_code,409)
                self.assertEqual(self.service.cloud.vault.path.read_bytes(),before)
        foreign_get=self.session.get(self.base+'/api/cloud/auth-context',
                                     headers={'Origin':'https://foreign.invalid'},timeout=5)
        self.assertEqual(foreign_get.status_code,403)
        self.assertEqual(self.remote.calls,[])

    def test_DAIHTTP03_delayed_old_admission_after_new_logout_rejects_without_rebase(self):
        old=self.session.get(self.base+'/api/cloud/auth-context',timeout=5).json()
        delayed={'intentId':str(uuid.uuid4()),'kind':'login','expectedContext':old}
        signed_out=http_auth_post(self.session,self.base,'logout',{})
        self.assertEqual(signed_out.status_code,200)
        current=self.session.get(self.base+'/api/cloud/auth-context',timeout=5).json()
        result=self.session.post(self.base+'/api/cloud/auth-intents',json=delayed,timeout=5)
        self.assertEqual(result.status_code,409);self.assertEqual(result.json()['code'],'AUTH_INTENT_CHANGED')
        self.assertGreater(current['generation'],old['generation'])
        self.assertEqual(self.service.cloud.auth_context(),current)
        self.assertEqual(self.remote.calls,[])

    def test_DAIHTTP04_all_six_manual_routes_require_exact_actual_request_owner(self):
        data={'requestId':str(uuid.uuid4()),'game':'Magic','mode':'labels',
              'item':{'card_name':'Private owned fixture input','condition':'Near Mint','printing':'Normal',
                      'final_price':'3.13','qty':'1'}}
        current=self.service.cloud.auth_context()
        header={'X-SS-Auth-Context':json.dumps(current,separators=(',',':'))}
        registered=self.session.post(self.base+'/api/manual-items/register',json=data,headers=header,timeout=5)
        self.assertEqual(registered.status_code,200);self.assertEqual(registered.json()['authContext'],current)
        self.assertEqual(self.service.store.summaries(),[])
        routes=[('GET','/api/manual-items/pending',None),
                ('GET','/api/manual-items/requests/'+data['requestId'],None),
                ('POST','/api/manual-items/register',data),
                ('POST','/api/manual-items',data),
                ('POST','/api/manual-items/reconcile',data),
                ('POST','/api/manual-items/acknowledge',{'requestId':data['requestId']})]
        malformed=[None,'not JSON',json.dumps(current|{'installationId':str(uuid.uuid4())}),
                   json.dumps(current|{'generation':True}),json.dumps(current|{'extra':False})]
        for method,path,body in routes:
            for value in malformed:
                with self.subTest(method=method,path=path,header_present=value is not None):
                    headers={} if value is None else {'X-SS-Auth-Context':value}
                    response=self.session.request(method,self.base+path,json=body,headers=headers,timeout=5)
                    self.assertEqual(response.status_code,409)
                    self.assertEqual(response.json()['code'],'AUTH_CONTEXT_CHANGED')
                    self.assertNotIn('Private owned fixture input',response.text)
                    self.assertEqual(self.service.store.summaries(),[])
                    retained=self.service.manual_item_status(data['requestId'])
                    self.assertEqual(retained['state'],'pending')
                    self.assertEqual(retained['input']['item'],data['item'])
        # A genuine signed-out owner may save offline local inventory.
        saved=self.session.post(self.base+'/api/manual-items',json=data,headers=header,timeout=5)
        self.assertEqual(saved.status_code,200);self.assertEqual(saved.json()['authContext'],current)
        self.assertEqual(len(saved.json()['receipt']['cards']),1)
        self.assertEqual(len(self.service.store.summaries()),1)
        self.assertEqual(self.remote.calls,[])

    def test_DAIHTTP05_pending_and_stale_manual_context_cannot_reveal_or_save(self):
        old=self.service.cloud.auth_context()
        admission=self.session.post(self.base+'/api/cloud/auth-intents',
                                    json={'intentId':str(uuid.uuid4()),'kind':'login','expectedContext':old},timeout=5)
        self.assertEqual(admission.status_code,200);pending=admission.json()['authContext']
        self.assertFalse(pending['settled'])
        for context in (old,pending):
            result=self.session.get(self.base+'/api/manual-items/pending',
                                    headers={'X-SS-Auth-Context':json.dumps(context)},timeout=5)
            self.assertEqual(result.status_code,409)
            self.assertEqual(result.json()['code'],'AUTH_CONTEXT_CHANGED')
            self.assertNotIn('operations',result.json())
        finished=http_auth_post(self.session,self.base,'logout',{})
        self.assertEqual(finished.status_code,200)
        current=self.service.cloud.auth_context()
        result=self.session.get(self.base+'/api/manual-items/pending',
                                headers={'X-SS-Auth-Context':json.dumps(current)},timeout=5)
        self.assertEqual(result.status_code,200);self.assertEqual(result.json()['authContext'],current)
        self.assertEqual(result.json()['operations'],[]);self.assertEqual(self.remote.calls,[])


    def test_DAIHTTP06_auth_body_and_manual_header_limits_preserve_strict_framing(self):
        current=self.service.cloud.auth_context();before=self.service.cloud.vault.path.read_bytes()
        oversized={'intentId':'x'*5000,'kind':'logout','expectedContext':current}
        result=self.session.post(self.base+'/api/cloud/auth-intents',json=oversized,timeout=5)
        self.assertEqual(result.status_code,413)
        body=json.dumps({'intentId':str(uuid.uuid4()),'kind':'logout','expectedContext':current}).encode('utf-8')
        connection=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=5)
        try:
            connection.putrequest('POST','/api/cloud/auth-intents')
            connection.putheader('Content-Type','application/json')
            connection.putheader('Content-Length',str(len(body)))
            connection.putheader('Content-Length',str(len(body)))
            connection.putheader('Connection','close');connection.endheaders(body)
            reply=connection.getresponse();self.assertEqual(reply.status,400);reply.read()
        finally:connection.close()
        encoded=json.dumps(current,separators=(',',':'))
        connection=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=5)
        try:
            connection.putrequest('GET','/api/manual-items/pending')
            connection.putheader('X-SS-Auth-Context',encoded)
            connection.putheader('X-SS-Auth-Context',encoded)
            connection.putheader('Connection','close');connection.endheaders()
            reply=connection.getresponse();payload=json.loads(reply.read().decode('utf-8'))
            self.assertEqual(reply.status,409);self.assertEqual(payload['code'],'AUTH_CONTEXT_CHANGED')
        finally:connection.close()
        result=self.session.get(self.base+'/api/manual-items/pending',
                                headers={'X-SS-Auth-Context':'x'*2049},timeout=5)
        self.assertEqual(result.status_code,409)
        self.assertEqual(result.json()['code'],'AUTH_CONTEXT_CHANGED')
        self.assertEqual(self.service.cloud.vault.path.read_bytes(),before)
        self.assertEqual(self.remote.calls,[]);self.assertEqual(self.service.store.summaries(),[])


if __name__=='__main__':unittest.main(verbosity=2)
