"""Seven UNRUN native-current-desktop flows. No direct JS action invocation.

Fixtures seed fictional reviewed receiving through real service methods; these
flows begin at saved work. CSV/manual entry UI and physical devices are separate.
"""
import re

from tools.desktop_label_browser_fixture import DEVICE_PASSWORD, STAFF_PASSWORD


def saved_receipt(ctx, page=None):
    from playwright.sync_api import expect
    page = page or ctx.page
    ctx.bootstrap(page)
    expect(page.locator('#version')).to_have_text('2.6.0')
    page.locator('#openHistory').click()
    expect(page.locator('#historyDialog')).to_be_visible()
    page.locator('#historyList button[data-open="' + ctx.fixture.ident + '"]').click()
    expect(page.locator('#historyDialog')).not_to_be_visible()
    expect(page.locator('#receiptReference')).to_contain_text(ctx.fixture.ident)
    expect(page.locator('#reviewView')).to_be_visible()
    page.locator('#reviewContinue').click()
    expect(page.locator('#finishView')).to_be_visible()
    page.locator('#printOptions > summary').click()
    expect(page.locator('#labelCopyStart')).to_be_visible()
    page.locator('#labelCopyStart').fill('1')
    page.locator('#labelCopyCount').fill('1')
    page.locator('#labelSeparateReprint').check()
    expect(page.locator('#labelsOnly')).to_be_enabled()
    ctx.check(ctx.fixture.durable()['jobs'] == 0, 'NATIVE_SAVED_RECEIPT_WITHOUT_PRIOR_PAIR')


def no_adoption_after_error(ctx, reads_before, text):
    from playwright.sync_api import expect
    expect(ctx.page.locator('#toast')).to_be_visible()
    expect(ctx.page.locator('#toast')).to_contain_text(text)
    expect(ctx.page.locator('#toast')).to_contain_text('retry the same pair or use saved-job recovery')
    expect(ctx.page.locator('#doneView')).not_to_be_visible()
    expect(ctx.page.locator('#labelSeparateReprint')).to_be_checked()
    expect(ctx.page.locator('#labelsOnly')).to_be_enabled()
    # The catch has completed when its visible error appears. Pump real event
    # delivery, including the normal receipt-list/pricing poll, without issuing
    # any test GET or calling an application action function.
    ctx.page.wait_for_timeout(300)
    ctx.check(ctx.generic_reads() == reads_before, 'ZERO_AUTOMATIC_GENERIC_RECEIPT_REFRESH_AFTER_DENIAL')
    ctx.check(ctx.page.locator('#outputFiles a').count() == 0, 'NO_REJECTED_RECEIPT_FILE_ADOPTION')
    pair = ctx.fixture.durable()
    ctx.check(pair['jobs'] == pair['published_events'] == pair['renders'] == 1,
              'DENIAL_PRESERVES_ONE_REAL_COMMITTED_PAIR')
    return pair


def explicit_retry(ctx, original, capture_name):
    from playwright.sync_api import expect
    index = len(ctx.label_requests)
    ctx.page.locator('#labelsOnly').click()
    second = ctx.label_terminal(index, 200)
    ctx.check(second['job_key_sha256'] == original['job_key_sha256'], 'NATIVE_RETRY_RETAINS_ORIGINAL_JOB_KEY')
    ctx.check(second['staff_context_sha256'] == original['staff_context_sha256'], 'SAME_NATIVE_STAFF_CONTEXT_FOR_RETRY')
    expect(ctx.page.locator('#doneView')).to_be_visible()
    expect(ctx.page.locator('#printLabels')).to_be_visible()
    pair = ctx.fixture.durable()
    ctx.check(pair['job_key_sha256'] == original['job_key_sha256'] and pair['renders'] == 1
              and pair['published_events'] == 1, 'EXPLICIT_RETRY_DOES_NOT_DUPLICATE_JOB_RENDER_OR_PUBLICATION')
    ctx.capture(ctx.page, capture_name)
    ctx.download(ctx.page, 'pdf')


def native_pair(ctx):
    from playwright.sync_api import expect
    saved_receipt(ctx)
    before = ctx.generic_reads()
    ctx.page.locator('#labelsOnly').click()
    request = ctx.label_terminal(0, 200)
    expect(ctx.page.locator('#doneView')).to_be_visible()
    expect(ctx.page.locator('#doneSummary')).to_contain_text('No inventory changed.')
    ctx.check(ctx.generic_reads() == before, 'SUCCESS_HAS_NO_GENERIC_RECEIPT_RELOAD')
    pair = ctx.fixture.durable()
    ctx.check(pair['job_key_sha256'] == request['job_key_sha256'], 'NATIVE_REQUEST_MATCHES_DURABLE_JOB')
    ctx.capture(ctx.page, 'DUI01_done')
    ctx.download(ctx.page, 'pdf')
    ctx.download(ctx.page, 'zpl')
    ctx.check(len(ctx.label_requests) == 1, 'ONE_NATIVE_LABEL_REQUEST')


def denial_and_retry(ctx, *, change, status, prefix):
    saved_receipt(ctx)
    hold = ctx.fixture.arm('pair_read')
    before_reads = ctx.generic_reads()
    before_session = ctx.fixture.session_hash()
    ctx.page.locator('#labelsOnly').click()
    ctx.wait(ctx.page, lambda: hold.ready, 'REAL_FINAL_PAIR_READ_HOLD_REQUIRED')
    ctx.check(hold.observation['published_events'] == 1 and hold.observation['renders'] == 1,
              'REAL_PAIR_COMMITTED_BEFORE_REMOTE_CHANGE')
    if change == 'role':
        ctx.fixture.remote_role('cashier')
        message = 'staff role changed'
    else:
        ctx.fixture.source_state('outcome_unknown')
        message = 'hosted receiving plan does not match'
    ctx.check(ctx.fixture.session_hash() == before_session, 'REMOTE_DENIAL_KEEPS_LOCAL_SESSION_ID')
    hold.release()
    first = ctx.label_terminal(0, status)
    original = no_adoption_after_error(ctx, before_reads, message)
    ctx.check(first['job_key_sha256'] == original['job_key_sha256'], 'DENIED_REQUEST_REMAINS_DURABLY_IDENTICAL')
    ctx.capture(ctx.page, prefix + '_denied')
    if change == 'role':
        ctx.fixture.remote_role('manager')
    else:
        ctx.fixture.source_state('received')
    explicit_retry(ctx, first, prefix + '_recovered')


def remote_role_denial(ctx):
    denial_and_retry(ctx, change='role', status=400, prefix='DUI02')


def remote_source_denial(ctx):
    denial_and_retry(ctx, change='source', status=502, prefix='DUI03')


def native_admin_workspace_change(ctx):
    from playwright.sync_api import expect
    saved_receipt(ctx)
    hold = ctx.fixture.arm('completed_reply')
    before_reads = ctx.generic_reads()
    ctx.page.locator('#labelsOnly').click()
    ctx.wait(ctx.page, lambda: hold.ready, 'REAL_SERVER_SUCCESS_COMPLETED_BEFORE_DELIVERY')
    ctx.check(hold.observation['published_events'] == 1, 'SERVER_SUCCESS_IS_REAL_COMMITTED_PUBLICATION')
    # Navigation/history/new-batch handlers deliberately refuse work while busy.
    # Device Admin is a genuinely reachable native control in the current UI.
    # Unlock uses real local auth/cookie handling; no cookie injection or JS state.
    expect(ctx.page.locator('#openAdmin')).to_be_visible()
    expect(ctx.page.locator('#openAdmin')).to_be_enabled()
    ctx.page.locator('#openAdmin').click()
    expect(ctx.page.locator('#adminAuth')).to_be_visible()
    ctx.page.locator('#adminPassword').fill(DEVICE_PASSWORD)
    ctx.page.locator('#authSubmit').click()
    expect(ctx.page.locator('#adminSettings')).to_be_visible()
    ctx.check(ctx.fixture.service.auth.configured(), 'NATIVE_DEVICE_ADMIN_USES_REAL_AUTH_CONFIGURATION')
    ctx.capture(ctx.page, 'DUI04_admin_context')
    hold.release()
    first = ctx.label_terminal(0, 200)
    expect(ctx.page.locator('#toast')).to_contain_text('workspace changed')
    # Observe rejection before closing the native modal resets local admin state.
    expect(ctx.page.locator('#doneView')).not_to_be_visible()
    ctx.page.locator('#closeAdmin').click()
    expect(ctx.page.locator('#adminDialog')).not_to_be_visible()
    no_adoption_after_error(ctx, before_reads, 'workspace changed')
    ctx.capture(ctx.page, 'DUI04_rejected')
    explicit_retry(ctx, first, 'DUI04_recovered')


def wait_native_logout_setup(ctx, page, cap):
    page_id = ctx.pages.index(page)
    ctx.check(cap['_page'] is page and cap['old_service_context_sha256'] is not None
              and cap['_admission_request'] is None and cap['_auth_request'] is None,
              'OLD_SIGNED_IN_CONTEXT_REQUIRED_FOR_PRIMING')

    def ready():
        target = ctx._requests.get(cap['_target_request'])
        if target is None:
            return False
        return (target is ctx.network[cap['target_request_sequence']]
                and target['owned_page_id'] == page_id and target['terminal'] is None
                and target['request_started_at'] >= cap['gesture_started_at']
                and target['session_context_sha256'] == cap['old_service_context_sha256']
                and cap['_admission_request'] is None and cap['_auth_request'] is None
                and any(row['contract_id'] == cap['id'] and row['target']
                    and row['client_request_sequence'] == target['sequence']
                    and row['nonce_sha256'] == target['setup_nonce_sha256']
                    and row['request_identity_sha256'] == target['setup_request_identity_sha256']
                    and row['request_session_context_sha256'] == cap['old_service_context_sha256']
                    and row['registered_service_context_sha256'] == cap['old_service_context_sha256']
                    and row['server_service_context_sha256'] == cap['old_service_context_sha256']
                    and row['handler_completed_at'] is not None
                    and row['service_cloud_locks_released'] is True
                    and row['original_headers_match'] is True and row['status'] == 200
                    and row['wire_finished_at'] is None and row['wire_outcome'] is None
                    for row in ctx.fixture.setup_evidence()['reads']))

    ctx.wait(page, ready, 'REAL_NATIVE_OLD_CONTEXT_REPLY_HELD_BEFORE_LOGOUT')


def native_staff_logout(ctx):
    from playwright.sync_api import expect
    saved_receipt(ctx)
    other = ctx.context.new_page()
    ctx.bootstrap(other)
    hold = ctx.fixture.arm('pair_read')
    before_reads = ctx.generic_reads()
    before_session = ctx.fixture.session_hash()
    ctx.page.locator('#labelsOnly').click()
    ctx.wait(ctx.page, lambda: hold.ready, 'REAL_PAIR_HOLD_BEFORE_NATIVE_LOGOUT')
    setup_cancel = ctx.arm_setup_cancellation(other, '/api/cloud/logout', transition_name='DUI05_NATIVE_LOGOUT')
    other.locator('#cloudNav').click()
    expect(other.locator('#cloudWorkspace')).to_be_visible()
    expect(other.locator('#cloudSignOut')).to_be_enabled()
    wait_native_logout_setup(ctx, other, setup_cancel)
    other.locator('#cloudSignOut').click()
    expect(other.locator('#cloudSignin')).to_be_visible()
    ctx.wait(other, lambda: ctx.fixture.session_hash() is None, 'REAL_NATIVE_STAFF_SESSION_CLEARED')
    ctx.release_setup_cancellation(setup_cancel)
    ctx.complete_setup_cancellation(setup_cancel, signed_in=False)
    hold.release()
    first = ctx.label_terminal(0, 409)
    no_adoption_after_error(ctx, before_reads, 'workspace changed')
    ctx.capture(ctx.page, 'DUI05_signed_out')
    other.close()
    # Real native re-login and explicit saved-batch reopening. The busy first
    # page cannot natively expose same-page staff sign-out; no control is forced.
    ctx.page.locator('#cloudNav').click()
    expect(ctx.page.locator('#cloudLoginForm')).to_be_visible()
    ctx.page.locator('#cloudStore').fill('fictional-store')
    ctx.page.locator('#cloudEmail').fill('manager@example.invalid')
    ctx.page.locator('#cloudPassword').fill(STAFF_PASSWORD)
    ctx.page.locator('#cloudLoginForm button[type=submit]').click()
    expect(ctx.page.locator('#cloudWorkspace')).to_be_visible()
    ctx.wait(ctx.page, lambda: ctx.fixture.session_hash() not in (None, before_session), 'REAL_NATIVE_NEW_STAFF_SESSION')
    ctx.page.locator('#openHistory').click()
    ctx.page.locator('#historyList button[data-open="' + ctx.fixture.ident + '"]').click()
    expect(ctx.page.locator('#doneView')).to_be_visible()
    pair = ctx.fixture.durable()
    ctx.check(pair['job_key_sha256'] == first['job_key_sha256'] and pair['jobs'] == 1,
              'EXPLICIT_REOPEN_RECOVERS_ORIGINAL_JOB_AFTER_NATIVE_LOGOUT')
    ctx.check(len(ctx.label_requests) == 1 and pair['renders'] == 1 and pair['published_events'] == 1,
              'NATIVE_LOGOUT_RECOVERY_ADDS_NO_LABEL_REQUEST_OR_STOCK')
    ctx.capture(ctx.page, 'DUI05_reopened')
    ctx.download(ctx.page, 'pdf')



def completed_download_workspace_change(ctx, *, change, prefix):
    from playwright.sync_api import expect
    saved_receipt(ctx)
    ctx.page.locator('#labelsOnly').click()
    ctx.label_terminal(0, 200)
    expect(ctx.page.locator('#doneView')).to_be_visible()
    expect(ctx.page.locator('#printLabels')).to_be_visible()
    original = ctx.fixture.durable()
    ctx.check(original['jobs'] == original['published_events'] == original['renders'] == 1,
              'REAL_PAIR_EXISTS_BEFORE_DOWNLOAD_CONTEXT_CHANGE')
    hold = ctx.fixture.arm('completed_download')
    before_events = len(ctx.download_events)
    ctx.page.locator('#printLabels').click()
    ctx.wait(ctx.page, lambda: hold.ready, 'REAL_AUTHORIZED_DOWNLOAD_COMPLETE_BEFORE_DELIVERY')
    completed = hold.observation['completed_download']
    ctx.check(completed['status'] == 200 and completed['kind'] == 'pdf'
              and completed['bytes'] == original['files']['pdf']['bytes']
              and completed['sha256'] == original['files']['pdf']['sha256'],
              'HELD_DOWNLOAD_IS_ORIGINAL_AUTHORIZED_200_BYTES')
    before_session = ctx.fixture.session_hash()
    if change == 'same_receipt':
        expect(ctx.page.locator('#openHistory')).to_be_enabled()
        ctx.page.locator('#openHistory').click()
        expect(ctx.page.locator('#historyDialog')).to_be_visible()
        ctx.page.locator('#historyList button[data-open="' + ctx.fixture.ident + '"]').click()
        expect(ctx.page.locator('#historyDialog')).not_to_be_visible()
        expect(ctx.page.locator('#receiptReference')).to_contain_text(ctx.fixture.ident)
        expect(ctx.page.locator('#doneView')).to_be_visible()
        ctx.check(ctx.fixture.session_hash() == before_session,
                  'SAME_RECEIPT_REOPEN_PRESERVES_STAFF_SESSION')
    else:
        ctx.check(change == 'device_admin', 'FIXED_DOWNLOAD_CONTEXT_CHANGE_KIND')
        expect(ctx.page.locator('#openAdmin')).to_be_enabled()
        ctx.page.locator('#openAdmin').click()
        expect(ctx.page.locator('#adminAuth')).to_be_visible()
        ctx.page.locator('#adminPassword').fill(DEVICE_PASSWORD)
        ctx.page.locator('#authSubmit').click()
        expect(ctx.page.locator('#adminSettings')).to_be_visible()
        ctx.check(ctx.fixture.service.auth.configured(), 'DOWNLOAD_CHANGE_USES_REAL_DEVICE_AUTH')
        ctx.check(ctx.fixture.session_hash() == before_session,
                  'DEVICE_ADMIN_CHANGE_PRESERVES_STAFF_SESSION')
    hold.release()
    expect(ctx.page.locator('#toast')).to_be_visible()
    expect(ctx.page.locator('#toast')).to_contain_text('workspace changed')
    # The client rejection follows response.blob(). Keep observers active through
    # final context/server/browser close as well, so a late anchor cannot escape.
    ctx.page.wait_for_timeout(300)
    ctx.check(len(ctx.download_events) == before_events,
              'COMPLETED_STALE_DOWNLOAD_EMITS_NO_BROWSER_DOWNLOAD_EVENT')
    ctx.check(ctx.fixture.durable() == original,
              'REJECTED_DOWNLOAD_PRESERVES_PAIR_RENDER_PUBLICATION_AND_STOCK')
    ctx.capture(ctx.page, prefix + '_rejected')
    if change == 'device_admin':
        ctx.page.locator('#closeAdmin').click()
        expect(ctx.page.locator('#adminDialog')).not_to_be_visible()
    expect(ctx.page.locator('#doneView')).to_be_visible()
    ctx.download(ctx.page, 'pdf')
    ctx.check(len(ctx.download_events) == before_events + 1,
              'ONE_FRESH_EXPLICIT_DOWNLOAD_AFTER_CONTEXT_REJECTION')
    ctx.check(len(ctx.label_requests) == 1 and ctx.fixture.durable() == original,
              'FRESH_DOWNLOAD_RECOVERY_ADDS_NO_LABEL_JOB_OR_STOCK')
    ctx.capture(ctx.page, prefix + '_recovered')


def same_receipt_download_change(ctx):
    completed_download_workspace_change(ctx, change='same_receipt', prefix='DUI06')
    ctx.complete_natural_receipt_poll()


def device_admin_download_change(ctx):
    completed_download_workspace_change(ctx, change='device_admin', prefix='DUI07')


CASES = (
    ('DUI01', native_pair),
    ('DUI02', remote_role_denial),
    ('DUI03', remote_source_denial),
    ('DUI04', native_admin_workspace_change),
    ('DUI05', native_staff_logout),
    ('DUI06', same_receipt_download_change),
    ('DUI07', device_admin_download_change),
)


# Original seven functions and LABEL_CASES remain literal predecessors.
LABEL_CASES = CASES
AUTH_SETUP_IDS = ('ASUI01', 'ASUI02')


def auth_setup_quiescent(ctx):
    import time
    end, previous, quiet_since = time.monotonic() + 20, None, None
    while time.monotonic() < end:
        owned = ctx.fixture.evidence()
        count = len(ctx.network)
        idle = (all(row['terminal'] is not None for row in ctx.network)
                and not owned['active_threads'] and not owned['pending_threads'])
        if idle and count == previous:
            quiet_since = quiet_since or time.monotonic()
            if time.monotonic() - quiet_since >= .2:
                return
        else:
            quiet_since = None
        previous = count
        ctx.page.wait_for_timeout(50)
    ctx.check(False, 'AUTH_SETUP_NATIVE_REQUESTS_NOT_QUIESCENT')


def public_auth_reply(ctx, response, *, challenge):
    import hashlib
    import json
    raw = response.body()
    ctx.check(response.status == 200 and 1 <= len(raw) <= 16384, 'BOUNDED_REAL_AUTH_REPLY')
    body = json.loads(raw.decode('utf-8'))
    stack, count = [body], 0
    forbidden = {'access_token', 'csrf_token', 'challenge_token', 'password', 'recovery_code', 'code'}
    while stack:
        value = stack.pop()
        count += 1
        ctx.check(count <= 512, 'BOUNDED_PUBLIC_AUTH_REPLY_SHAPE')
        if type(value) is dict:
            ctx.check(not (set(value) & forbidden), 'PUBLIC_AUTH_REPLY_HAS_NO_REMOTE_CREDENTIAL_FIELDS')
            stack.extend(value.values())
        elif type(value) is list:
            stack.extend(value)
    ctx.check(type(body) is dict and body.get('signedIn') is (not challenge), 'EXPECTED_NATIVE_AUTH_STATE')
    from tools.desktop_label_browser_fixture import auth_context_value
    context = auth_context_value(body.get('authContext'))
    ctx.check(context['settled'] and context['phase'] == ('MFA_REQUIRED' if challenge else 'SIGNED_IN'),
              'NATIVE_AUTH_REPLY_HAS_REAL_SETTLED_DURABLE_OWNER')
    if challenge:
        ctx.check(body.get('mfaRequired') is True and 'totp' in body.get('methods', [])
                  and re.fullmatch(r'[a-f0-9]{32}', body.get('challengeId', '')) is not None,
                  'REAL_LOCAL_MFA_CHALLENGE_NONCE')
    return hashlib.sha256(raw).hexdigest()


def mfa_verified_workspace(ctx):
    from playwright.sync_api import expect
    ctx.bootstrap(ctx.page)
    auth_setup_quiescent(ctx)
    ctx.page.locator('#cloudNav').click()
    expect(ctx.page.locator('#cloudLoginForm')).to_be_visible()
    auth_setup_quiescent(ctx)
    ctx.page.locator('#cloudStore').fill('fictional-store')
    ctx.page.locator('#cloudEmail').fill('mfa-manager@example.invalid')
    ctx.page.locator('#cloudPassword').fill(STAFF_PASSWORD)
    with ctx.page.expect_response(lambda r: r.url == ctx.fixture.origin + '/api/cloud/login'
                                  and r.request.method == 'POST') as login:
        setup_cancel = ctx.arm_setup_cancellation(ctx.page, '/api/cloud/login', transition_name='ASUI01_NATIVE_SIGNIN')
        ctx.page.locator('#cloudLoginForm button[type=submit]').click()
    challenge_reply_sha = public_auth_reply(ctx, login.value, challenge=True)
    expect(ctx.page.locator('#cloudPassword')).to_have_value('')
    expect(ctx.page.locator('#cloudMfa')).to_be_visible()
    expect(ctx.page.locator('#cloudWorkspace')).not_to_be_visible()
    ctx.check(ctx.fixture.session_hash() is None, 'MFA_CHALLENGE_HAS_NO_SAVED_AUTHENTICATED_SESSION')
    ctx.release_setup_cancellation(setup_cancel)
    auth_setup_quiescent(ctx)
    ctx.capture(ctx.page, 'ASUI01_challenge')
    ctx.page.locator('#cloudMfaMethod').select_option('totp')
    ctx.page.locator('#cloudMfaCode').fill(ctx.fixture.mfa_remote.current_code)
    at = len(ctx.network)
    with ctx.page.expect_response(lambda r: r.url == ctx.fixture.origin + '/api/cloud/mfa-verify'
                                  and r.request.method == 'POST') as verification:
        ctx.page.locator('#cloudMfaForm button[type=submit]').click()
    verified_reply_sha = public_auth_reply(ctx, verification.value, challenge=False)
    expect(ctx.page.locator('#cloudMfaCode')).to_have_value('')
    expect(ctx.page.locator('#cloudMfa')).not_to_be_visible()
    expect(ctx.page.locator('#cloudWorkspace')).to_be_visible()
    expect(ctx.page.locator('#cloudStoreName')).to_have_text('fictional-store')
    auth_setup_quiescent(ctx)
    setup = [row for row in ctx.network[at:] if row['route'] == '/api/cloud/setup-status']
    session = ctx.fixture.session_hash()
    ctx.check(session is not None and len(setup) == 1 and setup[0]['status'] == 200
              and setup[0]['terminal'] == 'finished' and setup[0]['session_context_sha256'] == session,
              'MFA_SUCCESS_OWNS_ONE_CURRENT_SESSION_SETUP_REFRESH')
    facts = ctx.fixture.auth_setup_evidence()
    ctx.check(facts['saved_mfa_authenticated'] and facts['mfa_supported']
              and facts['challenge_count'] == facts['completed_challenges'] == facts['verify_calls'] == facts['used_totp_count'] == 1,
              'ACTUAL_FICTIONAL_MFA_CHALLENGE_VERIFY_AND_COMMIT')
    expect(ctx.page.locator('#storeSetupGuide .store-setup-card')).to_have_count(4)
    pair = ctx.fixture.durable()
    ctx.check(pair['jobs'] == pair['published_events'] == pair['renders'] == 0
              and facts['financial_unchanged'], 'AUTH_SETUP_NO_LABEL_WORKER_OR_FINANCIAL_CHANGE')
    ctx.complete_setup_cancellation(setup_cancel, signed_in=True)
    ctx.capture(ctx.page, 'ASUI01_workspace')
    ctx.auth_setup = {'journey': 'fictional-MFA-protocol-native-UI', 'setup_refreshes_after_verify': 1,
        'challenge_reply_sha256': challenge_reply_sha, 'verified_reply_sha256': verified_reply_sha,
        'facts': facts, 'zero_render_workers': True, 'live_MFA_device_or_cryptographic_acceptance': False}


def setup_error_refresh_recovery(ctx):
    from playwright.sync_api import expect
    ctx.bootstrap(ctx.page)
    auth_setup_quiescent(ctx)
    ctx.page.locator('#cloudNav').click()
    expect(ctx.page.locator('#cloudWorkspace')).to_be_visible()
    auth_setup_quiescent(ctx)
    before_session, before_pair = ctx.fixture.session_hash(), ctx.fixture.durable()
    ctx.check(before_session is not None, 'SETUP_RETRY_STARTS_IN_CURRENT_STORE_SESSION')
    ctx.fixture.arm_setup_failure()
    at = len(ctx.network)
    refresh = ctx.page.locator('#storeSetupGuide [data-setup-action=refresh]')
    expect(refresh).to_be_visible()
    refresh.click()
    expect(ctx.page.locator('#storeSetupGuide .store-setup-error')).to_be_visible()
    expect(ctx.page.locator('#storeSetupGuide')).to_contain_text('Store setup could not be confirmed.')
    auth_setup_quiescent(ctx)
    failed = [row for row in ctx.network[at:] if row['route'] == '/api/cloud/setup-status']
    ctx.check(len(failed) == 1 and failed[0]['status'] == 503 and failed[0]['terminal'] == 'finished'
              and failed[0]['session_context_sha256'] == before_session,
              'ONE_REAL_COMPLETED_CURRENT_SESSION_SETUP_503')
    facts = ctx.fixture.auth_setup_evidence()
    fault = facts['fault']
    ctx.check(fault is not None and fault['used'] == 1 and fault['id'] == 'ASUI02_SETUP_TRANSIENT_1'
              and ctx.fixture.session_hash() == before_session and ctx.fixture.durable() == before_pair,
              'SETUP_FAULT_CONSUMED_WITHOUT_SESSION_OR_RECEIPT_CHANGE')
    expect(refresh).to_have_count(1)
    ctx.capture(ctx.page, 'ASUI02_error')
    retry_at, navigations = len(ctx.network), sum(row['route'] == '/' for row in ctx.network)
    refresh.click()
    expect(ctx.page.locator('#storeSetupGuide .store-setup-error')).to_have_count(0)
    expect(ctx.page.locator('#storeSetupGuide .store-setup-card')).to_have_count(4)
    auth_setup_quiescent(ctx)
    recovered = [row for row in ctx.network[retry_at:] if row['route'] == '/api/cloud/setup-status']
    facts = ctx.fixture.auth_setup_evidence()
    ctx.check(len(recovered) == 1 and recovered[0]['status'] == 200 and recovered[0]['terminal'] == 'finished'
              and recovered[0]['session_context_sha256'] == before_session
              and sum(row['route'] == '/' for row in ctx.network) == navigations,
              'SAME_PANEL_EXPLICIT_REFRESH_RECOVERS_WITHOUT_RELOAD')
    ctx.check(facts['fault']['used'] == 1 and facts['active_setup_requests'] == 0
              and facts['financial_unchanged'] and ctx.fixture.session_hash() == before_session
              and ctx.fixture.durable() == before_pair and before_pair['renders'] == 0,
              'SETUP_RETRY_PRESERVES_AUTHORITY_STOCK_CREDIT_AND_ZERO_WORKERS')
    ctx.capture(ctx.page, 'ASUI02_recovered')
    ctx.auth_setup = {'journey': 'one-real-upstream-503-then-same-panel-retry',
        'failed_setup_requests': 1, 'recovery_setup_requests': 1, 'facts': facts,
        'zero_render_workers': True, 'no_page_reload': True}


AUTH_SETUP_CASES = (('ASUI01', mfa_verified_workspace), ('ASUI02', setup_error_refresh_recovery))
CASES = LABEL_CASES + AUTH_SETUP_CASES


# Append-only MRUI01--07 source compartment. All target flows are UNRUN.
# This block follows the exact frozen nine-case file; no predecessor bytes change.
# Fixture mutations use real services/SQLite and never stand in for UI success.
# No evaluate, init script, DOM mutation, forced click, or private app action call.

MANUAL_IDS = ('MRUI01', 'MRUI02', 'MRUI03', 'MRUI04', 'MRUI05', 'MRUI06', 'MRUI07')


def manual_quiet(ctx, page=None):
    import time
    page = page or ctx.page
    until, previous, quiet = time.monotonic() + 20, None, None
    while time.monotonic() < until:
        facts = ctx.fixture.evidence()
        count = len(ctx.network)
        idle = (all(row['terminal'] is not None for row in ctx.network)
                and not facts['active_threads'] and not facts['pending_threads'])
        if idle and previous == count:
            quiet = quiet or time.monotonic()
            if time.monotonic() - quiet >= .2:
                return
        else:
            quiet = None
        previous = count
        page.wait_for_timeout(50)
    ctx.check(False, 'MANUAL_NATIVE_REQUESTS_NOT_QUIESCENT')


def manual_batch(ctx, slot='A', page=None):
    from playwright.sync_api import expect
    page = page or ctx.page
    page.locator('[data-mode=labels]').click()
    page.locator('#openHistory').click()
    expect(page.locator('#historyDialog')).to_be_visible()
    page.locator('#historyList button[data-open="' + ctx.fixture.manual_id(slot) + '"]').click()
    expect(page.locator('#historyDialog')).not_to_be_visible()
    expect(page.locator('#receiptReference')).to_contain_text(ctx.fixture.manual_id(slot))
    expect(page.locator('#reviewView')).to_be_visible()


def manual_begin(ctx, *, name='Fictional graded card', page=None):
    from playwright.sync_api import expect
    page = page or ctx.page
    page.locator('#addManualItem').click()
    expect(page.locator('#manualItemDialog')).to_be_visible()
    page.locator('#manualName').fill(name)
    page.locator('#manualPrice').fill('27.50')
    page.locator('#manualQty').fill('1')
    page.locator('#manualCondition').fill('PSA 10')
    details = page.locator('#manualItemForm details:not(.intake-identity)')
    if details.get_attribute('open') is None:
        details.locator('summary').click()
    page.locator('#manualNumber').fill('0007')
    page.locator('#manualSet').fill('Fictional collection')
    page.locator('#manualFinish').fill('Normal')
    page.locator('#manualLanguage').fill('English')


def manual_review(ctx, key, page=None, *, order=None):
    from playwright.sync_api import expect
    page = page or ctx.page
    if page.locator('#manualItemDialog').is_visible():
        page.locator('#closeManualItem').click()
    with page.expect_response(lambda r: r.url == ctx.fixture.origin + '/api/manual-items/pending'
                              and r.request.method == 'GET') as pending:
        page.locator('#manualRecoveryOpen').click()
    ctx.check(pending.value.status == 200 and pending.value.finished() is None,
              'REAL_NATIVE_PENDING_REPLY_FINISHED')
    # This awaits only the exact native pending reply, so another deliberately
    # held completed response cannot deadlock an unrelated Review action.
    # Existing map entries in these sequences use the same stable created/key
    # order; the post-adopt case below names its known insertion order directly.
    pending_keys = ctx.fixture.pending_keys()
    keys = pending_keys if order is None else list(order)
    ctx.check(set(keys) == set(pending_keys), 'EXACT_NATIVE_RECOVERY_INSERTION_ORDER_MEMBERS')
    ctx.check(key in keys, 'REAL_COMPACT_PENDING_LIST_CONTAINS_REQUEST')
    rows = page.locator('#manualRecoveryList .manual-recovery-row')
    expect(rows).to_have_count(len(keys))
    review = rows.nth(keys.index(key)).get_by_role('button', name='Review', exact=True)
    expect(review).to_be_enabled()
    review.click()
    expect(page.locator('#manualItemDialog')).to_be_visible()


def manual_resolve(ctx, page=None):
    from playwright.sync_api import expect
    page = page or ctx.page
    page.locator('#manualRecovery-reconcile').click()
    expect(page.locator('#confirmDialog')).to_be_visible()
    expect(page.locator('#confirmOkay')).to_have_text('Check and resolve')
    page.locator('#confirmOkay').click()


def manual_records(ctx, *, kind=None, key=None):
    return [row for row in ctx.fixture.manual_requests()
            if (kind is None or row['kind'] == kind)
            and (key is None or row['request_id'] == key)]


def manual_saved(ctx, key, *, acknowledged=True):
    ctx.wait(ctx.page, lambda: ctx.fixture.manual_state(key).get('state') == 'saved'
             and (not acknowledged or ctx.fixture.manual_state(key).get('acknowledged') is True),
             'REAL_MANUAL_SAVE_AND_EXPECTED_ACK_REQUIRED')
    manual_quiet(ctx)
    return ctx.fixture.manual_state(key)


def manual_no_submit(ctx, before):
    ctx.page.wait_for_timeout(250)
    ctx.check(len(manual_records(ctx, kind='register')) == before['register']
              and len(manual_records(ctx, kind='save')) == before['save']
              and len(manual_records(ctx, kind='autosave')) == before['autosave'],
              'INVALID_NATIVE_FIELDS_CAUSE_ZERO_REGISTER_SAVE_OR_AUTOSAVE_REQUESTS')


def manual_submit_counts(ctx):
    return {kind: len(manual_records(ctx, kind=kind)) for kind in ('register', 'save', 'autosave')}


def manual_finish(ctx, journey):
    manual_quiet(ctx)
    candidate = ctx.provisional_setup_cancellation() if ctx.case_id == 'MRUI06' else set()
    ctx.check(not any(row['terminal'] == 'failed' and row['sequence'] not in candidate for row in ctx.network),
              'ALL_MANUAL_FAILURES_REQUIRE_EXACT_PROVISIONAL_READ_OWNERSHIP')
    ctx.check(all(row['terminal'] == 'finished' and row['status'] is not None
                  or row['sequence'] in candidate for row in ctx.network),
              'NO_UNCLASSIFIED_MANUAL_STATUS_NULL_OR_TERMINAL_ALLOWANCE')
    ctx.check(all(row['delivered'] for row in ctx.fixture.manual_requests()),
              'ALL_COMPLETED_MANUAL_FIXTURE_REPLIES_DELIVERED')
    pair = ctx.fixture.durable()
    ctx.check(pair['jobs'] == pair['renders'] == pair['published_events'] == 0
              and not ctx.label_requests and not ctx.downloads and not ctx.download_events,
              'MANUAL_JOURNEY_ADDS_NO_LABEL_WORKER_OR_DOWNLOAD')
    ctx.manual_recovery = {
        'journey': journey,
        'facts': ctx.fixture.manual_snapshot(),
        'zero_label_workers': True,
        'zero_downloads': True,
        'prewire_UUID_comparison_claimed': False,
        'unsent_identity_has_separate_source_proof': True,
    }


def manual_lost_usable_ack_restart(ctx):
    from playwright.sync_api import expect
    f, p, holds = ctx.fixture, ctx.page, []
    try:
        ctx.bootstrap(p)
        manual_batch(ctx)
        baseline = f.manual_counts()
        manual_begin(ctx, name='MRUI01 fictional slab 0007')
        slab = p.locator('#manualItemForm details.intake-identity')
        if slab.get_attribute('open') is None:
            slab.locator('summary').click()
        p.locator('#manualGrader').fill('PSA')
        p.locator('#manualGrade').fill('10')
        p.locator('#manualCertNumber').fill('000012345')
        hold = f.arm_manual('save', fault='malformed_json')
        holds.append(hold)
        p.locator('#saveManualItem').click()
        ctx.wait(p, lambda: hold.ready, 'REAL_SAVE_COMMITTED_BEFORE_UNUSABLE_ACK')
        key = f.manual_key('ui1')
        state = f.manual_state(key)
        ctx.check(state['state'] == 'saved' and not state['acknowledged'],
                  'LOST_USABLE_ACK_FOLLOWS_GENUINE_ONE_ITEM_COMMIT')
        register, save = manual_records(ctx, kind='register', key=key), manual_records(ctx, kind='save', key=key)
        ctx.check(len(register) == len(save) == 1 and register[0]['sequence'] < save[0]['sequence']
                  and register[0]['delivered'] and register[0]['body_hash'] == save[0]['body_hash'],
                  'DURABLE_REGISTER_ACK_PRECEDES_EXACT_NATIVE_SAVE')
        hold.release()
        expect(p.locator('#manualRecoveryMessage')).not_to_have_text('')
        manual_quiet(ctx)
        ctx.capture(p, 'MRUI01_unusable_ack')
        p.locator('#closeManualItem').click()
        f.restart_manual_service()
        # One owned native beforeunload is consumed by the global handler.
        ctx.reload_manual_restart(p)
        manual_quiet(ctx)
        manual_review(ctx, key)
        expect(p.locator('#manualItemDescription')).to_contain_text('This item is saved.')
        expect(p.locator('#manualRecovery-open')).to_be_visible()
        p.locator('#manualRecovery-open').click()
        manual_saved(ctx, key)
        expect(p.locator('#receiptReference')).to_contain_text(f.manual_id('A'))
        ctx.check(f.manual_card(key)['card_name'] == 'MRUI01 fictional slab 0007'
                  and f.manual_card(key)['card_num'] == '0007'
                  and f.manual_card(key)['grader'] == 'PSA' and f.manual_card(key)['grade'] == '10'
                  and f.manual_card(key)['cert_number'] == '000012345'
                  and f.manual_counts()['manual_events'] == baseline['manual_events'] + 1
                  and f.manual_counts()['receipts'] == baseline['receipts']
                  and len(manual_records(ctx, kind='save', key=key)) == 1,
                  'RESTART_CHECK_OPEN_ACK_PRESERVES_ONE_ORIGINAL_ITEM_AND_AUDIT')
        ctx.capture(p, 'MRUI01_recovered')
        manual_finish(ctx, 'genuine-commit-unusable-JSON-ACK-same-SQLite-restart')
    finally:
        for hold in holds:
            hold.release()


def manual_held_save_original_target(ctx):
    from playwright.sync_api import expect
    f, p, holds = ctx.fixture, ctx.page, []
    try:
        ctx.bootstrap(p)
        manual_batch(ctx)
        before_b = f.manual_receipt('B')
        manual_begin(ctx, name='MRUI02 original A only')
        save = f.arm_manual('save')
        holds.append(save)
        p.locator('#saveManualItem').click()
        ctx.wait(p, lambda: save.ready, 'COMMITTED_SAVE_A_REPLY_HELD')
        key = f.manual_key('ui1')
        p.locator('#closeManualItem').click()
        manual_batch(ctx, 'B')
        p.locator('#receiptTitle').fill('MRUI02 native B edit')
        save.release()
        manual_quiet(ctx)
        expect(p.locator('#receiptReference')).to_contain_text(f.manual_id('B'))
        expect(p.locator('#receiptTitle')).to_have_value('MRUI02 native B edit')
        ctx.check(len(f.manual_receipt('B')['cards']) == len(before_b['cards'])
                  and f.manual_state(key)['state'] == 'saved'
                  and not f.manual_state(key)['acknowledged'],
                  'LATE_A_SAVE_NEITHER_ADOPTS_INTO_NOR_ACKS_OVER_NATIVE_B')
        ctx.capture(p, 'MRUI02_other_batch')
        manual_review(ctx, key)
        record = f.arm_manual('record', receipt=f.manual_id('A'))
        holds.append(record)
        p.locator('#manualRecovery-open').click()
        ctx.wait(p, lambda: record.ready, 'REAL_ORIGINAL_BATCH_OPEN_READ_HELD')
        expect(p.locator('#receiptTitle')).to_be_disabled()
        expect(p.locator('#addManualItem')).to_be_disabled()
        ctx.check(f.manual_state(key)['acknowledged'] is False,
                  'BUSY_SAVED_OPEN_HAS_NO_PREMATURE_ACK_OR_FORCED_EDIT')
        record.release()
        manual_saved(ctx, key)
        expect(p.locator('#receiptReference')).to_contain_text(f.manual_id('A'))
        ctx.check(f.manual_card(key)['card_name'] == 'MRUI02 original A only'
                  and f.manual_receipt('B')['title'] == 'MRUI02 native B edit',
                  'EXPLICIT_OPEN_RETURNS_TO_EXACT_ORIGINAL_BATCH')
        ctx.capture(p, 'MRUI02_original_opened')
        manual_finish(ctx, 'held-save-original-target-and-native-busy-Open-defenses')
    finally:
        for hold in holds:
            hold.release()


def manual_register_retire_correct(ctx):
    from playwright.sync_api import expect
    f, p, holds, other = ctx.fixture, ctx.page, [], None
    try:
        ctx.bootstrap(p)
        manual_batch(ctx)
        manual_begin(ctx, name='MRUI03 register fence')
        register = f.arm_manual('register')
        holds.append(register)
        p.locator('#saveManualItem').click()
        ctx.wait(p, lambda: register.ready, 'REAL_DURABLE_REGISTER_ACK_HELD')
        key = f.manual_key('ui1')
        p.locator('#closeManualItem').click()
        p.locator('#manualRecoveryOpen').click()
        keys = f.pending_keys()
        review = p.locator('#manualRecoveryList .manual-recovery-row').nth(keys.index(key)).get_by_role(
            'button', name='Review', exact=True)
        expect(review).to_be_disabled()
        register.release()
        manual_quiet(ctx)
        ctx.check(f.manual_state(key)['state'] == 'pending'
                  and not manual_records(ctx, kind='save', key=key),
                  'CLOSED_HELD_REGISTER_CONTINUATION_CANNOT_AUTOEXECUTE')
        manual_review(ctx, key)
        p.locator('#manualRecovery-retry').click()
        manual_saved(ctx, key)
        retired = f.seed_manual('retire', target='A', item={'card_name': 'MRUI03 retained original'})
        manual_review(ctx, retired)
        other = ctx.context.new_page()
        ctx.bootstrap(other)
        manual_review(ctx, retired, other)
        manual_resolve(ctx)
        ctx.wait(p, lambda: f.manual_state(retired)['state'] == 'retired',
                 'EXPLICIT_REAL_RESOLVE_RETIRES_UNSAVED_REQUEST')
        expect(p.locator('#manualRecovery-correct')).to_be_visible()
        f.expect_manual_error(retired, kind='retired')
        other.locator('#manualRecovery-retry').click()
        expect(other.locator('#manualRecoveryMessage')).not_to_have_text('')
        manual_quiet(ctx, other)
        ctx.check(f.manual_state(retired)['state'] == 'retired' and 'saved' not in f.manual_state(retired),
                  'SECOND_NATIVE_PAGE_LATE_RETRY_CANNOT_EXECUTE_TOMBSTONE')
        other.close()
        other = None
        ctx.capture(p, 'MRUI03_retired')
        p.locator('#manualRecovery-correct').click()
        expect(p.locator('#manualName')).to_have_value('MRUI03 retained original')
        p.locator('#manualName').fill('MRUI03 explicit corrected successor')
        successor = f.arm_manual('register')
        holds.append(successor)
        p.locator('#saveManualItem').click()
        ctx.wait(p, lambda: successor.ready, 'CORRECTED_SUCCESSOR_GENUINELY_REGISTERED_BEFORE_ACK')
        new_key = f.manual_key('ui2')
        ctx.check(new_key != retired and f.manual_state(new_key)['state'] == 'pending'
                  and not f.manual_state(retired)['acknowledged'],
                  'OLD_CORRECTION_RETAINED_UNTIL_SUCCESSOR_DURABLE_ACK')
        successor.release()
        manual_saved(ctx, new_key)
        ctx.check(f.manual_state(retired)['acknowledged']
                  and f.manual_card(new_key)['card_name'] == 'MRUI03 explicit corrected successor',
                  'NEW_REGISTER_ACK_THEN_OLD_ACK_THEN_EXACT_SUCCESSOR_SAVE')
        ctx.capture(p, 'MRUI03_corrected')
        manual_finish(ctx, 'native-busy-register-close-and-two-page-retired-replay')
    finally:
        for hold in holds:
            hold.release()
        if other is not None:
            other.close()


def manual_native_preflight_and_retained_errors(ctx):
    from playwright.sync_api import expect
    f, p = ctx.fixture, ctx.page
    ctx.bootstrap(p)
    manual_batch(ctx)
    manual_begin(ctx, name='MRUI04 same editable draft')
    before = manual_submit_counts(ctx)
    original = {field: p.locator('#' + field).input_value()
                for field in ('manualName', 'manualPrice', 'manualQty', 'manualCondition',
                              'manualSet', 'manualNumber', 'manualFinish', 'manualLanguage')}
    for field in ('manualCondition', 'manualFinish', 'manualLanguage'):
        p.locator('#' + field).fill('x' * 2050)
        p.locator('#saveManualItem').click()
        expect(p.locator('#manualRecoveryMessage')).to_contain_text('2,048')
        expect(p.locator('#' + field)).to_have_value('x' * 2050)
        expect(p.locator('#saveManualItem')).to_be_enabled()
        manual_no_submit(ctx, before)
        p.locator('#' + field).fill(original[field])
    p.locator('#manualCondition').fill('界' * 2000)
    p.locator('#manualFinish').fill('界' * 2000)
    p.locator('#saveManualItem').click()
    expect(p.locator('#manualRecoveryMessage')).to_contain_text('too long')
    manual_no_submit(ctx, before)
    p.locator('#manualCondition').fill(original['manualCondition'])
    p.locator('#manualFinish').fill(original['manualFinish'])
    for field, invalid in (('manualQty', '0'), ('manualPrice', '-1')):
        p.locator('#' + field).fill(invalid)
        p.locator('#saveManualItem').click()
        expect(p.locator('#' + field + ':invalid')).to_have_count(1)
        manual_no_submit(ctx, before)
        p.locator('#' + field).fill(original[field])
    for field, value in original.items():
        expect(p.locator('#' + field)).to_have_value(value)
    ctx.capture(p, 'MRUI04_invalid_editable')
    p.locator('#saveManualItem').click()
    ctx.wait(p, lambda: f.manual_key('ui1') is not None, 'CORRECTED_NATIVE_DRAFT_CAN_REGISTER')
    accepted = f.manual_key('ui1')
    manual_saved(ctx, accepted)
    ctx.check(len(manual_records(ctx, kind='register')) == before['register'] + 1
              and len(manual_records(ctx, kind='save')) == before['save'] + 1
              and f.manual_card(accepted)['card_name'] == original['manualName'],
              'SHORTENED_SAME_NATIVE_FORM_CAN_SAVE_ONCE_WITH_ONE_OBSERVED_WIRE_KEY')
    stale = f.seed_manual('stale', target='A', item={'card_name': 'MRUI04 retained stale input'})
    f.stale_receipt('A')
    manual_review(ctx, stale)
    expect(p.locator('#manualName')).to_have_value('MRUI04 retained stale input')
    f.expect_manual_error(stale, kind='stale')
    p.locator('#manualRecovery-retry').click()
    expect(p.locator('#manualRecoveryMessage')).not_to_have_text('')
    ctx.check(f.manual_state(stale)['state'] == 'pending' and 'saved' not in f.manual_state(stale),
              'REGISTERED_VALIDATION_ERROR_RETAINS_EXACT_UNSAVED_REQUEST')
    manual_resolve(ctx)
    expect(p.locator('#manualRecovery-correct')).to_be_visible()
    p.locator('#manualRecovery-correct').click()
    expect(p.locator('#manualName')).to_have_value('MRUI04 retained stale input')
    expect(p.locator('#saveManualItem')).to_be_enabled()
    ctx.capture(p, 'MRUI04_correctable')
    p.locator('#manualRecovery-discard').click()
    manual_review(ctx, stale)
    p.locator('#manualRecovery-done').click()
    manual_quiet(ctx)
    deleted = f.seed_manual('deleted', target='B', item={'card_name': 'MRUI04 deleted original target'})
    f.delete_manual_receipt('B')
    manual_review(ctx, deleted)
    f.expect_manual_error(deleted, kind='deleted')
    p.locator('#manualRecovery-retry').click()
    expect(p.locator('#manualRecoveryMessage')).not_to_have_text('')
    ctx.check(f.manual_state(deleted)['state'] == 'pending' and 'saved' not in f.manual_state(deleted),
              'DELETED_TARGET_IS_NOT_IMPLICITLY_RETARGETED_OR_SAVED')
    manual_resolve(ctx)
    expect(p.locator('#manualRecovery-done')).to_be_visible()
    p.locator('#manualRecovery-done').click()
    manual_finish(ctx, 'native-preflight-zero-wire-and-real-retained-target-errors')


def manual_saved_history_fence(ctx):
    from playwright.sync_api import expect
    f, p, holds = ctx.fixture, ctx.page, []
    try:
        ctx.bootstrap(p)
        manual_batch(ctx)
        f.fail_pricing_once()
        manual_begin(ctx, name='MRUI05 saved despite research enqueue')
        save = f.arm_manual('save')
        holds.append(save)
        p.locator('#saveManualItem').click()
        ctx.wait(p, lambda: save.ready, 'SAVED_ITEM_EXISTS_BEFORE_HISTORY_PRESENTATION')
        key = f.manual_key('ui1')
        ctx.check(f.manual_state(key)['state'] == 'saved'
                  and f.manual_state(key)['pricingState'] == 'retry_required',
                  'POSTCOMMIT_PRICING_ENQUEUE_FAILURE_REMAINS_SAVED')
        bkey = f.seed_manual('B-review', target='B', item={'card_name': 'MRUI05 untouched B recovery'})
        history = f.arm_manual('history', key=key)
        holds.append(history)
        save.release()
        ctx.wait(p, lambda: history.ready, 'REAL_POST_ADOPTION_HISTORY_REPLY_HELD')
        p.locator('#closeManualItem').click()
        p.locator('#manualRecoveryOpen').click()
        # History is deliberately held, so use native pending rows without
        # asking the whole context to become quiescent until it is released.
        ctx.wait(p, lambda: p.locator('#manualRecoveryList .manual-recovery-row').count()
                 == len(f.pending_keys()), 'NATIVE_B_RECOVERY_ROW_ARRIVED')
        # ui1 was already locally inserted by native registration before B
        # was seeded; Map order is explicitly [ui1, B], not a guessed re-sort.
        ctx.check(set(f.pending_keys()) == {key, bkey}, 'EXACT_TWO_POST_ADOPT_RECOVERY_KEYS')
        bindex = 1
        p.locator('#manualRecoveryList .manual-recovery-row').nth(bindex).get_by_role(
            'button', name='Review', exact=True).click()
        expect(p.locator('#manualName')).to_have_value('MRUI05 untouched B recovery')
        history.release()
        manual_quiet(ctx)
        expect(p.locator('#manualItemDialog')).to_be_visible()
        expect(p.locator('#manualName')).to_have_value('MRUI05 untouched B recovery')
        ctx.check(f.manual_state(key)['state'] == 'saved'
                  and not f.manual_state(key)['acknowledged']
                  and f.manual_state(bkey)['state'] == 'pending'
                  and 'saved' not in f.manual_state(bkey),
                  'SAVED_A_AND_PENDING_B_REMAIN_DISTINCT_UNACKNOWLEDGED_OUTCOMES')
        ctx.check(len(manual_records(ctx, kind='save', key=key)) == 1
                  and not manual_records(ctx, kind='ack', key=bkey)
                  and 'saved' not in f.manual_state(bkey),
                  'OLD_POST_ADOPT_REFRESH_NEITHER_CLOSES_ACKS_NOR_SAVES_B')
        ctx.capture(p, 'MRUI05_saved_other_context')
        manual_review(ctx, key, order=[key, bkey])
        expect(p.locator('#manualRecoveryMessage')).to_contain_text('saved')
        p.locator('#manualRecovery-open').click()
        manual_saved(ctx, key)
        ctx.check(f.manual_state(key)['pricingState'] == 'retry_required'
                  and len(manual_records(ctx, kind='save', key=key)) == 1,
                  'EXPLICIT_SAVED_OPEN_DOES_NOT_REPEAT_FAILED_RESEARCH_SAVE')
        ctx.capture(p, 'MRUI05_saved_recovered')
        manual_finish(ctx, 'positive-Saved-before-held-history-and-pricing-failure')
    finally:
        for hold in holds:
            hold.release()


def manual_native_login(ctx, *, store='fictional-store'):
    from playwright.sync_api import expect
    p = ctx.page
    p.locator('#cloudNav').click()
    expect(p.locator('#cloudLoginForm')).to_be_visible()
    p.locator('#cloudStore').fill(store)
    p.locator('#cloudEmail').fill('manager@example.invalid')
    p.locator('#cloudPassword').fill(STAFF_PASSWORD)
    p.locator('#cloudLoginForm button[type=submit]').click()


def manual_first_binding_and_reauth(ctx):
    from playwright.sync_api import expect
    f, p, holds = ctx.fixture, ctx.page, []
    try:
        offline = f.seed_manual('offline', target='A', item={'card_name': 'MRUI06 offline original'})
        ctx.bootstrap(p)
        f.expect_cloud_error('first_binding')
        manual_native_login(ctx)
        expect(p.locator('#cloudLoginMessage button')).to_have_text('Open pending items')
        expect(p.locator('#cloudWorkspace')).not_to_be_visible()
        ctx.check(f.session_hash() is None and f.manual_state(offline)['state'] == 'pending',
                  'FIRST_BINDING_REJECTED_WITH_REAL_UNRESOLVED_OFFLINE_REQUEST')
        p.locator('#cloudLoginMessage button').click()
        p.locator('[data-mode=labels]').click()
        manual_review(ctx, offline)
        expect(p.locator('#manualName')).to_have_value('MRUI06 offline original')
        ctx.capture(p, 'MRUI06_unbound_recovery')
        manual_resolve(ctx)
        expect(p.locator('#manualRecovery-done')).to_be_visible()
        p.locator('#manualRecovery-done').click()
        manual_quiet(ctx)
        offline_ack = f.manual_state(offline)
        ctx.check(offline_ack['state'] == 'retired' and offline_ack['acknowledged']
                  and not any(name in offline_ack for name in ('input', 'requestBodyJson', 'inputDisplay')),
                  'OFFLINE_REQUEST_RETIRED_ACKED_AND_INPUT_CLEARED_BEFORE_FIRST_BINDING')
        manual_native_login(ctx)
        expect(p.locator('#cloudWorkspace')).to_be_visible()
        before_session = f.session_hash()
        ctx.check(before_session is not None and f.manual_state(offline) == {
                      'requestId': offline, 'state': 'held', 'identityMatches': False},
                  'EXPLICIT_LOGIN_ONLY_AFTER_OFFLINE_REQUEST_RESOLVED_AND_ACKED')
        p.locator('[data-mode=labels]').click()
        key = f.seed_manual('reauth', target='A', item={'card_name': 'MRUI06 protected status input'})
        p.locator('#manualRecoveryOpen').click()
        manual_quiet(ctx)
        status = f.arm_manual('status', key=key)
        holds.append(status)
        keys = f.pending_keys()
        p.locator('#manualRecoveryList .manual-recovery-row').nth(keys.index(key)).get_by_role(
            'button', name='Review', exact=True).click()
        ctx.wait(p, lambda: status.ready, 'SAME_PROFILE_PRIVATE_STATUS_REPLY_HELD')
        setup_cancel = ctx.arm_setup_cancellation(p, '/api/cloud/logout', transition_name='MRUI06_NATIVE_LOGOUT')
        p.locator('#cloudNav').click()
        expect(p.locator('#cloudSignOut')).to_be_enabled()
        wait_native_logout_setup(ctx, p, setup_cancel)
        p.locator('#cloudSignOut').click()
        expect(p.locator('#cloudLoginForm')).to_be_visible()
        ctx.wait(p, lambda: f.session_hash() is None, 'MRUI06_REAL_SIGNOUT_CONTEXT_CLEARED')
        ctx.release_setup_cancellation(setup_cancel)
        ctx.complete_setup_cancellation(setup_cancel, signed_in=False)
        manual_native_login(ctx)
        expect(p.locator('#cloudWorkspace')).to_be_visible()
        ctx.check(f.session_hash() not in (None, before_session), 'NATIVE_REAUTH_HAS_NEW_SESSION')
        status.release()
        manual_quiet(ctx)
        expect(p.locator('#manualItemDialog')).not_to_be_visible()
        p.locator('[data-mode=labels]').click()
        manual_review(ctx, key)
        expect(p.locator('#manualName')).to_have_value('MRUI06 protected status input')
        ctx.check(f.manual_state(key)['state'] == 'pending' and 'saved' not in f.manual_state(key),
                  'FRESH_STATUS_AFTER_REAUTH_RECOVERS_WITHOUT_AUTOEXECUTE')
        ctx.capture(p, 'MRUI06_reauthed_status')
        manual_resolve(ctx)
        expect(p.locator('#manualRecovery-done')).to_be_visible()
        p.locator('#manualRecovery-done').click()
        manual_quiet(ctx)
        p.locator('#cloudNav').click()
        manual_quiet(ctx)
        p.locator('#cloudSignOut').click()
        expect(p.locator('#cloudLoginForm')).to_be_visible()
        f.expect_cloud_error('wrong_store')
        manual_native_login(ctx, store='different-fictional-store')
        expect(p.locator('#cloudLoginMessage')).not_to_have_text('')
        expect(p.locator('#cloudWorkspace')).not_to_be_visible()
        ctx.check(f.session_hash() is None, 'WRONG_STORE_LOGIN_CANNOT_REBIND_OR_REVEAL_MANUAL_INPUT')
        # Finish native navigation reads before arming only the final valid submit.
        p.locator('#cloudNav').click()
        expect(p.locator('#cloudLoginForm')).to_be_visible()
        manual_quiet(ctx)
        p.locator('#cloudStore').fill('fictional-store')
        p.locator('#cloudEmail').fill('manager@example.invalid')
        p.locator('#cloudPassword').fill(STAFF_PASSWORD)
        final_signin = ctx.arm_setup_cancellation(p, '/api/cloud/login',
            transition_name='MRUI06_FINAL_CORRECT_SIGNIN')
        p.locator('#cloudLoginForm button[type=submit]').click()
        expect(p.locator('#cloudWorkspace')).to_be_visible()
        ctx.release_setup_cancellation(final_signin)
        ctx.complete_setup_cancellation(final_signin, signed_in=True)
        manual_finish(ctx, 'offline-first-binding-resolution-and-real-session-status-fence')
    finally:
        for hold in holds:
            hold.release()


def manual_precise_replay_and_stale_resolve(ctx):
    from playwright.sync_api import expect
    f, p, holds = ctx.fixture, ctx.page, []
    try:
        precise = f.seed_manual('precise', target='A', item={
            'card_name': 'MRUI07 precise historical scalars', 'card_num': 9007199254740993,
            'condition': 'Near Mint', 'printing': 'Normal', 'language': 'English',
            'qty': '1', 'final_price': 1.0})
        original = f.manual_state(precise)
        ctx.bootstrap(p)
        manual_batch(ctx)
        manual_review(ctx, precise)
        expect(p.locator('#manualNumber')).to_have_value('9007199254740993')
        expect(p.locator('#manualPrice')).to_have_value('1.0')
        expect(p.locator('#manualCondition')).to_have_value('Near Mint')
        expect(p.locator('#manualItemForm')).to_have_attribute('inert', '')
        ctx.check(f.manual_state(precise)['state'] == 'pending'
                  and not manual_records(ctx, kind='save', key=precise),
                  'STARTUP_PENDING_DISCOVERY_NEVER_EXECUTES_A_RETAINED_REQUEST')
        ctx.capture(p, 'MRUI07_precise_display')
        f.require_raw_replay(precise)
        p.locator('#manualRecovery-retry').click()
        manual_saved(ctx, precise)
        replay = manual_records(ctx, kind='save', key=precise)
        ctx.check(len(replay) == 1 and replay[0]['body_hash'] == original['bodyHash']
                  and f.manual_card(precise)['card_num'] == '9007199254740993'
                  and f.manual_state(precise).get('requestBodyJson') is None
                  and f.manual_state(precise).get('inputDisplay') is None,
                  'EXACT_R4_RAW_BODY_REPLAY_THEN_ACK_OMITS_RETAINED_INPUT')
        akey = f.seed_manual('resolve-A', target='A', item={
            'card_name': 'MRUI07 resolve A', 'final_price': -0.0, 'card_num': '0007'})
        bkey = f.seed_manual('resolve-B', target='B', item={
            'card_name': 'MRUI07 keep B visible', 'final_price': 1e-7, 'card_num': '0008'})
        a_original, b_original = f.manual_state(akey), f.manual_state(bkey)
        manual_review(ctx, akey)
        expect(p.locator('#manualPrice')).to_have_value('-0.0')
        # A completed real status200 becomes an unusable application JSON ACK.
        # It is held only after the service lock is released. The existing
        # Check control has no busy flag, so closing and reviewing B is native.
        old_status = f.arm_manual('status', key=akey, fault='malformed_json')
        holds.append(old_status)
        p.locator('#manualRecovery-check').click()
        ctx.wait(p, lambda: old_status.ready, 'REAL_STATUS_A_COMPLETED_BEFORE_NATIVE_B_REVIEW')
        p.locator('#closeManualItem').click()
        manual_review(ctx, bkey)
        b_message = p.locator('#manualRecoveryMessage').inner_text()
        b_description = p.locator('#manualItemDescription').inner_text()
        b_reference = p.locator('#receiptReference').inner_text()
        b_toast = p.locator('#toast').inner_text()
        expect(p.locator('#manualName')).to_have_value('MRUI07 keep B visible')
        expect(p.locator('#manualPrice')).to_have_value('1e-07')
        old_status.release()
        manual_quiet(ctx)
        expect(p.locator('#manualItemDialog')).to_be_visible()
        expect(p.locator('#manualName')).to_have_value('MRUI07 keep B visible')
        expect(p.locator('#manualPrice')).to_have_value('1e-07')
        expect(p.locator('#manualRecoveryMessage')).to_have_text(b_message)
        expect(p.locator('#manualItemDescription')).to_have_text(b_description)
        expect(p.locator('#receiptReference')).to_have_text(b_reference)
        expect(p.locator('#toast')).to_have_text(b_toast)
        ctx.check(f.manual_state(akey)['state'] == f.manual_state(bkey)['state'] == 'pending'
                  and not manual_records(ctx, kind='save', key=akey)
                  and not manual_records(ctx, kind='save', key=bkey),
                  'STALE_STATUS_ERROR_NEITHER_REPAINTS_B_NOR_MUTATES_EITHER_REQUEST')
        manual_review(ctx, akey)
        expect(p.locator('#manualPrice')).to_have_value('-0.0')
        resolve = f.arm_manual('reconcile', key=akey)
        holds.append(resolve)
        f.require_raw_replay(akey)
        manual_resolve(ctx)
        ctx.wait(p, lambda: resolve.ready, 'GENUINE_RETIRED_A_RESOLVE_REPLY_HELD')
        p.locator('#closeManualItem').click()
        manual_review(ctx, bkey)
        expect(p.locator('#manualName')).to_have_value('MRUI07 keep B visible')
        expect(p.locator('#manualPrice')).to_have_value('1e-07')
        resolve.release()
        manual_quiet(ctx)
        expect(p.locator('#manualItemDialog')).to_be_visible()
        expect(p.locator('#manualName')).to_have_value('MRUI07 keep B visible')
        ctx.check(f.manual_state(akey)['state'] == 'retired'
                  and f.manual_state(bkey)['state'] == 'pending' and 'saved' not in f.manual_state(bkey),
                  'STALE_RECONCILE_UPDATES_ONLY_A_AND_DOES_NOT_REOPEN_OVER_B')
        ctx.capture(p, 'MRUI07_stale_resolve')
        f.require_raw_replay(bkey)
        manual_resolve(ctx)
        expect(p.locator('#manualRecovery-done')).to_be_visible()
        p.locator('#manualRecovery-done').click()
        expect(p.locator('#manualItemDialog')).to_be_hidden()
        manual_review(ctx, akey)
        p.locator('#manualRecovery-done').click()
        expect(p.locator('#manualItemDialog')).to_be_hidden()
        manual_quiet(ctx)
        a_replay = manual_records(ctx, kind='reconcile', key=akey)
        b_replay = manual_records(ctx, kind='reconcile', key=bkey)
        ctx.check(len(a_replay) == len(b_replay) == 1
                  and a_replay[0]['body_hash'] == a_original['bodyHash']
                  and b_replay[0]['body_hash'] == b_original['bodyHash']
                  and not manual_records(ctx, kind='save', key=akey)
                  and not manual_records(ctx, kind='save', key=bkey),
                  'RETAINED_NEGATIVE_ZERO_AND_EXPONENT_USE_EXACT_RAW_RESOLVE_NOT_SAVE_CLAIMS')
        manual_batch(ctx)
        manual_begin(ctx, name='MRUI07 exact fixed price after paused research')
        price = f.arm_manual('price')
        holds.append(price)
        p.locator('#compareManualPrices').click()
        ctx.wait(p, lambda: price.ready, 'GENUINE_PAUSED_RESEARCH_ERROR_HELD')
        expect(p.locator('#approveSuggestedPrice')).to_be_disabled()
        p.locator('#closePriceResearch').click()
        p.locator('#manualPrice').fill('27.50')
        p.locator('#saveManualItem').click()
        ctx.wait(p, lambda: f.manual_key('ui1') is not None, 'NATIVE_FIXED_PRICE_REGISTERED')
        key = f.manual_key('ui1')
        ctx.wait(p, lambda: f.manual_state(key).get('state') == 'saved'
                 and f.manual_state(key).get('acknowledged') is True,
                 'FIXED_PRICE_SAVE_AND_ACK_COMPLETE_WHILE_OLD_RESEARCH_REPLY_HELD')
        price.release()
        manual_saved(ctx, key)
        manual_quiet(ctx)
        expect(p.locator('#priceResearchDialog')).not_to_be_visible()
        ctx.check(str(f.manual_card(key)['final_price']) in ('27.5', '27.50')
                  and len(manual_records(ctx, kind='save', key=key)) == 1,
                  'STALE_PAUSED_PRICE_ERROR_CANNOT_REPLACE_FIXED_SAVED_PRICE')
        manual_finish(ctx, 'lossless-numeric-replay-stale-resolve-and-paused-price-error')
    finally:
        for hold in holds:
            hold.release()


MANUAL_CASES = (
    ('MRUI01', manual_lost_usable_ack_restart),
    ('MRUI02', manual_held_save_original_target),
    ('MRUI03', manual_register_retire_correct),
    ('MRUI04', manual_native_preflight_and_retained_errors),
    ('MRUI05', manual_saved_history_fence),
    ('MRUI06', manual_first_binding_and_reauth),
    ('MRUI07', manual_precise_replay_and_stale_resolve),
)
CASES = CASES + MANUAL_CASES
