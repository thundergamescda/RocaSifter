"""Held portable183 standard-unittest child; Windows DPAPI remains separate."""
import hashlib
from types import ModuleType, FunctionType, TracebackType
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import sys
import threading
import time
import traceback
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNROOT = ROOT.parent
TOOLS = ROOT / 'tools'
PACKAGES = RUNROOT / 'packages'
EVIDENCE = RUNROOT / 'evidence'
HELPER_SHA = '90810e98f0b56a4e35804262758bb54fcf297a37bab86bd1ff67e374e528de97'
INSTALLED_SHA = '4cf1ea2652049a7d5e6ff30141c1413813c076093ce30a7b4f38de5e85249d96'
CLOCK = time.perf_counter
EXPECTED_IDS = (
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_register_ack_never_saves_and_public_execute_cannot_auto_register",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_lost_saved_response_restart_exact_retry_and_reconcile_create_one_batch",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_existing_target_is_immutable_even_after_another_batch_is_selected",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retire_before_execute_and_late_register_are_monotonic",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_reconcile_absent_key_tombstones_late_register_and_execute",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_changed_body_target_and_revision_reuse_never_saves",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_invalid_input_stale_and_deleted_target_can_retire_without_frozen_draft",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_atomic_writer_fault_rolls_back_receipt_summary_event_and_leaves_registered_pending",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_pricing_or_lost_presentation_after_commit_cannot_unsave_or_duplicate",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_legacy_existing_hash_and_row_id_are_observed_without_rewrite",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_deleted_saved_receipt_remains_saved_and_never_becomes_replacement",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_sports_slab_and_leading_zero_certificate_survive_lost_ack_restart",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_actual_same_store_signout_and_reauthentication_preserve_durable_ownership",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_new_store_binding_holds_old_unbound_draft_without_disclosing_body_or_mutating",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_unknown_json_and_credentials_are_not_retained",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_commit_retire_race_has_one_monotonic_outcome",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_exact_duplicate_commits_one_receipt_and_audit",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_exact_legacy_source_without_card_marker_remains_saved_review",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_actual_legacy_offline_profile_reopens_new_journal_without_new_authority",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_other_local_profile_cannot_see_input_and_return_to_original_recovers",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_unknown_profile_schema_stays_rejected_and_pending_ack_cannot_clear_input",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_independent_sqlite_writer_blocks_execute_until_its_transaction_releases",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_large_unrelated_history_does_not_block_registration_or_retirement",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_correlated_legacy_after_large_history_keeps_deleted_saved_source",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_candidate_bounds_ambiguity_and_text_false_positives_remain_closed",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_first_store_binding_requires_local_resolution_and_terminal_ack",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_distinct_process_registration_and_first_binding_linearize_without_orphaning",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_default_discovery_contains_only_declared_recovery_classes",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retained_replay_keeps_unsafe_int_target_and_roundtrip_integrity",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retained_float_replay_keeps_type_zero_sign_and_exponent_forms",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retained_display_preserves_strings_leadingzeros_and_scalar_format",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_retained_raw_display_privacy_for_saved_ack_held_unknown_and_lists",
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_public_register_execute_lookup_reconcile_ack_and_late_execute",
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_registered_public_save_keeps_successful_receipt_response_shape",
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_unregistered_public_save_message_keeps_legacy_outcome_unknown",
    "test_station_manual_recovery.ManualRecoveryHTTPTests.test_public_status_raw_replay_preserves_unsafe_int_and_float_save_once",
    "test_catalog_receive.CatalogReceivingTests.test_catalog_confirmation_is_not_inventory_and_explicit_fresh_stock_authorization_is_separate",
    "test_catalog_receive.CatalogReceivingTests.test_new_price_store_flag_and_frozen_template_proof_gate_all_provider_steps",
    "test_catalog_receive.CatalogReceivingTests.test_source_sku_spaces_punctuation_and_unicode_are_preserved_in_deterministic_new_price_family",
    "test_catalog_receive.CatalogReceivingTests.test_two_computers_explicitly_authorize_same_catalog_operation_once",
    "test_catalog_receive.CatalogReceivingTests.test_two_price_split_rows_share_one_resolved_variation_and_each_quantity_is_proved",
    "test_catalog_receive.CatalogReceivingTests.test_unknown_catalog_recovers_read_only_then_lost_stock_response_restarts_without_resend",
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP01_bare_or_forged_dispatch_never_contacts_provider_or_changes_owner",
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP02_auth_admission_preserves_real_origin_schema_and_owner_guards",
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP03_delayed_old_admission_after_new_logout_rejects_without_rebase",
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP04_all_six_manual_routes_require_exact_actual_request_owner",
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP05_pending_and_stale_manual_context_cannot_reveal_or_save",
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_DAIHTTP06_auth_body_and_manual_header_limits_preserve_strict_framing",
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_cross_origin_cannot_sign_in_or_read_shared_session",
    "test_cloud_http_boundary.CloudHTTPBoundaryTests.test_missing_null_malformed_and_old_nonce_cannot_create_under_current_staff",
    "test_hosted_receive.HostedReceivingTests.test_accepted_trade_uses_immutable_financial_lines_and_copied_import_does_not_issue_credit",
    "test_hosted_receive.HostedReceivingTests.test_corrupt_journal_is_owner_recovery_not_token_replacement",
    "test_hosted_receive.HostedReceivingTests.test_disabled_flags_label_fit_and_server_mfa_prevent_stock",
    "test_hosted_receive.HostedReceivingTests.test_exact_opaque_provider_ids_are_preserved_without_decoding_or_regex_adoption",
    "test_hosted_receive.HostedReceivingTests.test_excluded_financial_lines_and_unconfirmed_zero_fail_before_receiving_intent",
    "test_hosted_receive.HostedReceivingTests.test_existing_operation_conflict_can_explicitly_handoff_without_retiring_or_redispatch",
    "test_hosted_receive.HostedReceivingTests.test_explicit_cancel_correction_revises_same_operation_and_frozen_profile",
    "test_hosted_receive.HostedReceivingTests.test_fresh_csv_prices_cannot_replace_frozen_retail_plan",
    "test_hosted_receive.HostedReceivingTests.test_fresh_reimport_shuffled_order_new_row_ids_recovers_original_profile_no_key_or_stock",
    "test_hosted_receive.HostedReceivingTests.test_intent_and_encrypted_journal_failures_prevent_mutation",
    "test_hosted_receive.HostedReceivingTests.test_legacy_journal_and_pending_bytes_are_unchanged_and_claimed_financial_route_is_locked",
    "test_hosted_receive.HostedReceivingTests.test_listing_retains_exact_ascii_sku_but_blocks_formula_prefix_without_rewriting",
    "test_hosted_receive.HostedReceivingTests.test_lost_plan_and_commit_response_restart_original_key_no_second_stock",
    "test_hosted_receive.HostedReceivingTests.test_malformed_terminal_proof_never_sets_local_received",
    "test_hosted_receive.HostedReceivingTests.test_marker_injection_is_stripped_and_received_storage_save_restores_proof",
    "test_hosted_receive.HostedReceivingTests.test_plan_is_read_only_and_commit_mirrors_only_exact_proof_and_invalidates_files",
    "test_hosted_receive.HostedReceivingTests.test_retirement_mirror_failure_keeps_proof_and_existing_operation_cannot_be_retired",
    "test_hosted_receive.HostedReceivingTests.test_server_retirement_lost_reply_unlocks_only_after_exact_tombstone_and_fences_old_key",
    "test_hosted_receive.HostedReceivingTests.test_source_profile_session_and_store_changes_cannot_transfer_intent",
    "test_hosted_receive.HostedReceivingTests.test_terminal_result_retained_until_local_mirror_is_durable",
    "test_hosted_receive.HostedReceivingTests.test_unknown_operation_never_replans_rekeys_commits_cancels_or_issues_credit",
    "test_intake_claim.CentralIntakeClaimTests.test_additional_delivery_needs_link_reason_and_server_mfa_and_preserves_failed_intent",
    "test_intake_claim.CentralIntakeClaimTests.test_claim_is_encrypted_and_legacy_journal_bytes_are_never_rewritten",
    "test_intake_claim.CentralIntakeClaimTests.test_confirmed_claim_remains_encrypted_until_local_mirror_is_durable",
    "test_intake_claim.CentralIntakeClaimTests.test_corrupt_journal_and_changed_manifest_remain_locked_without_network",
    "test_intake_claim.CentralIntakeClaimTests.test_equivalent_reordered_source_requires_explicit_existing_selection",
    "test_intake_claim.CentralIntakeClaimTests.test_intent_or_journal_disk_failure_prevents_any_claim_io",
    "test_intake_claim.CentralIntakeClaimTests.test_legacy_provider_binding_blocks_claim_without_rekey_or_io",
    "test_intake_claim.CentralIntakeClaimTests.test_legacy_uncommitted_accept_can_void_and_retains_exact_journal_until_terminal_mirror",
    "test_intake_claim.CentralIntakeClaimTests.test_lost_claim_response_restarts_and_recovers_original_key_and_reference",
    "test_intake_claim.CentralIntakeClaimTests.test_manual_requires_explicit_physical_tag_and_delivery_confirmation",
    "test_intake_claim.CentralIntakeClaimTests.test_same_source_on_other_pc_selects_same_central_claim_and_consumed_source_cannot_reissue",
    "test_intake_claim.CentralIntakeClaimTests.test_server_mfa_rejection_can_void_without_changing_original_accept_body",
    "test_intake_claim.CentralIntakeClaimTests.test_unreadable_encrypted_journal_keeps_original_bytes_and_owner_recovery_guidance",
    "test_intake_claim.OriginalIntakeCaptureTests.test_large_or_incomplete_source_keeps_entire_local_intake_without_partial_capture",
    "test_intake_claim.OriginalIntakeCaptureTests.test_legacy_receipt_never_gets_fabricated_source_on_save_or_manual_append",
    "test_intake_claim.OriginalIntakeCaptureTests.test_manual_append_keeps_previous_original_facts_after_reviewed_corrections",
    "test_intake_claim.OriginalIntakeCaptureTests.test_mixed_manual_addition_does_not_rewrite_a_csv_original",
    "test_intake_claim.OriginalIntakeCaptureTests.test_original_import_is_captured_before_edits_and_cannot_be_replaced_by_save",
    "test_intake_claim.OriginalIntakeCaptureTests.test_split_and_reordered_rows_keep_original_identity_group_keys",
    "test_shared_trade.SharedTradeTests.test_accept_lost_response_restarts_and_mirrors_one_credit",
    "test_shared_trade.SharedTradeTests.test_cancel_after_uncertain_acceptance_recovers_acceptance_instead_of_voiding",
    "test_shared_trade.SharedTradeTests.test_cancel_uncertain_create_confirms_void_before_unlock_and_explicit_replacement",
    "test_shared_trade.SharedTradeTests.test_changed_hosted_offer_requires_fresh_confirmation",
    "test_shared_trade.SharedTradeTests.test_compact_list_summary_excludes_shared_customer_and_retry_payload",
    "test_shared_trade.SharedTradeTests.test_confirmed_network_result_survives_local_mirror_save_failure",
    "test_shared_trade.SharedTradeTests.test_confirmed_shared_purchase_cannot_be_issued_into_local_wallet",
    "test_shared_trade.SharedTradeTests.test_corrupt_trade_journal_stays_locked_without_network_or_new_credit",
    "test_shared_trade.SharedTradeTests.test_create_lost_response_recovers_same_draft_after_restart",
    "test_shared_trade.SharedTradeTests.test_customer_agreement_items_and_manager_role_are_all_required",
    "test_shared_trade.SharedTradeTests.test_included_sports_slab_keeps_grade_certificate_and_serial_identity",
    "test_shared_trade.SharedTradeTests.test_known_hosted_constraints_fail_before_local_intent_or_remote_mutation",
    "test_shared_trade.SharedTradeTests.test_legacy_graded_condition_requires_explicit_slab_identity_and_certificate",
    "test_shared_trade.SharedTradeTests.test_local_intent_save_failure_prevents_hosted_mutation",
    "test_shared_trade.SharedTradeTests.test_mismatched_accepted_receipt_evidence_never_creates_local_purchase",
    "test_shared_trade.SharedTradeTests.test_only_selected_rows_are_sent_and_excluded_uncertified_slab_does_not_block",
    "test_shared_trade.SharedTradeTests.test_pending_intent_blocks_save_manual_add_prices_delete_local_accept_and_outputs",
    "test_shared_trade.SharedTradeTests.test_reviewed_trade_selects_customer_and_uses_saved_hosted_offer_exactly_once",
    "test_shared_trade.SharedTradeTests.test_selected_limit_applies_to_selected_rows_not_full_collection",
    "test_shared_trade.SharedTradeTests.test_snapshot_or_hosted_line_mismatch_locks_for_owner_recovery",
    "test_shared_trade.SharedTradeTests.test_source_namespace_distinguishes_id_collision_and_copy_binds_accepted_trade",
    "test_shared_trade.SharedTradeTests.test_unreviewed_unpriced_or_accepted_local_trade_never_creates_hosted_receipt",
    "test_shared_trade.SharedTradeTests.test_void_lost_response_stays_locked_until_restart_confirms_cancel",
    "test_shared_trade.SharedTradeTests.test_wrong_store_or_stale_session_cannot_recover_or_change_trade",
    "test_station_cloud.CloudTests.test_corrupt_pending_journal_blocks_mutations_and_signed_out_details_stay_private",
    "test_station_cloud.CloudTests.test_crash_after_server_commit_recovers_original_key_without_double_correction",
    "test_station_cloud.CloudTests.test_expired_and_revoked_sessions_clear_and_do_not_reuse",
    "test_station_cloud.CloudTests.test_expired_session_cannot_reveal_pending_action_details",
    "test_station_cloud.CloudTests.test_login_fixed_origin_no_password_or_token_in_public_result",
    "test_station_cloud.CloudTests.test_offline_logout_clears_local_session_without_claiming_revocation",
    "test_station_cloud.CloudTests.test_pending_actions_are_not_exposed_or_replayed_to_another_store",
    "test_station_cloud.CloudTests.test_pending_retry_after_no_commit_and_new_staff_session_uses_same_key",
    "test_station_cloud.CloudTests.test_query_is_encoded_invalid_id_and_trade_do_not_call_remote",
    "test_station_cloud.CloudTests.test_redirect_and_malformed_login_never_save_session",
    "test_station_cloud.CloudTests.test_stale_window_cannot_write_read_or_sign_out_new_staff_session",
    "test_station_cloud.CloudTests.test_tampered_origin_never_transmits_token",
    "test_station_cloud.CloudTests.test_two_desktops_share_state_and_other_store_cannot_read_it",
    "test_station_cloud.CloudTests.test_uncertain_write_keeps_session_and_request_key_for_retry",
    "test_station_cloud.DurableAuthIntentTests.test_DAI01_delayed_login_reply_after_newer_empty_logout_never_binds",
    "test_station_cloud.DurableAuthIntentTests.test_DAI02_completed_login_then_logout_keeps_durable_tombstone_on_restart",
    "test_station_cloud.DurableAuthIntentTests.test_DAI03_old_logout_provider_completion_cannot_clear_newer_login",
    "test_station_cloud.DurableAuthIntentTests.test_DAI04_delayed_old_registration_in_distinct_process_loses_to_empty_logout",
    "test_station_cloud.DurableAuthIntentTests.test_DAI05_two_clients_same_generation_have_one_admission_winner",
    "test_station_cloud.DurableAuthIntentTests.test_DAI06_lost_admission_ack_exact_uuid_recovers_without_duplicate_dispatch",
    "test_station_cloud.DurableAuthIntentTests.test_DAI07_delayed_old_401_cannot_clear_newer_session",
    "test_station_cloud.DurableAuthIntentTests.test_DAI08_missing_or_corrupt_installed_envelope_is_preserved_not_reinitialized",
    "test_station_cloud.DurableAuthIntentTests.test_DAI09_admission_strict_schema_owner_and_generation_never_mutate_on_rejection",
    "test_station_cloud.DurableAuthIntentTests.test_DAI10_generation_overflow_rejects_without_wrap_or_provider_dispatch",
    "test_station_cloud.DurableAuthIntentTests.test_DAI11_protocol_install_requires_explicit_quiescence_without_writes",
    "test_station_cloud.DurableAuthIntentTests.test_DAI12_interrupted_installer_resumes_exact_envelope_or_preimage_only",
    "test_station_cloud.DurableAuthIntentTests.test_DAI13_genuine_process_crashes_resume_without_loss_reset_or_false_ready",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_DAIM01_auth_tombstone_changes_request_owner_without_changing_journal_owner",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_DAIM02_pending_read_proof_stays_request_bound_after_auth_owner_changes",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_DAIM03_saved_outcome_and_old_reply_survive_auth_during_postcommit_pricing_error",
    "test_station_manual_recovery.ManualRecoveryServiceTests.test_DAIM04_quiescent_upgrade_reconstructs_consumers_and_preserves_real_manual_anchor",
    "test_station_mfa.DesktopMfaHTTPTests.test_loopback_mfa_requires_nonce_proof_and_same_origin_before_session",
    "test_station_mfa.DesktopMfaTests.test_authentication_error_messages_never_reflect_supplied_password_or_proof",
    "test_station_mfa.DesktopMfaTests.test_cancel_after_completed_verify_clears_only_that_session",
    "test_station_mfa.DesktopMfaTests.test_cancel_racing_verification_does_not_leave_durable_session",
    "test_station_mfa.DesktopMfaTests.test_cancel_signout_and_restart_clear_challenge_without_touching_credit_journal",
    "test_station_mfa.DesktopMfaTests.test_exhausted_attempts_clear_local_challenge_and_require_wait",
    "test_station_mfa.DesktopMfaTests.test_expired_local_challenge_restarts_without_transmitting_a_code",
    "test_station_mfa.DesktopMfaTests.test_failed_cancel_retains_exact_handle_until_reconnect_and_one_revocation",
    "test_station_mfa.DesktopMfaTests.test_lost_verify_response_keeps_no_session_and_cancel_revokes_exact_server_session",
    "test_station_mfa.DesktopMfaTests.test_malformed_challenge_store_methods_expiry_or_mixed_session_fail_closed",
    "test_station_mfa.DesktopMfaTests.test_malformed_verified_store_role_strength_or_session_revokes_issued_challenge",
    "test_station_mfa.DesktopMfaTests.test_mixed_session_challenge_payloads_fail_closed_before_vault_save",
    "test_station_mfa.DesktopMfaTests.test_old_client_gets_actionable_upgrade_error_without_challenge_or_session",
    "test_station_mfa.DesktopMfaTests.test_password_only_challenge_is_memory_only_and_public_result_has_no_credentials",
    "test_station_mfa.DesktopMfaTests.test_recovery_code_is_consumed_by_server_and_cannot_be_reused",
    "test_station_mfa.DesktopMfaTests.test_replacement_login_cannot_silently_abandon_an_uncertain_verification",
    "test_station_mfa.DesktopMfaTests.test_server_expiry_disabled_staff_or_auth_version_change_never_save_session",
    "test_station_mfa.DesktopMfaTests.test_session_file_write_interruption_remains_cancelable",
    "test_station_mfa.DesktopMfaTests.test_stale_nonce_cannot_verify_or_cancel_a_new_flow",
    "test_station_mfa.DesktopMfaTests.test_uncertain_response_keeps_cancel_handle_after_local_challenge_expiry",
    "test_station_mfa.DesktopMfaTests.test_unenrolled_existing_pilot_login_stays_compatible",
    "test_station_mfa.DesktopMfaTests.test_unreadable_success_keeps_exact_cancel_handle_for_issued_session",
    "test_station_mfa.DesktopMfaTests.test_verified_session_is_encrypted_durable_and_codes_are_not_persisted",
    "test_station_mfa.DesktopMfaTests.test_wrong_address_cancel_has_explicit_local_clear_escape_without_claiming_revocation",
    "test_station_mfa.DesktopMfaTests.test_wrong_code_invalid_format_and_replayed_totp_never_issue_another_session",
    "test_station_mfa.DurableMfaIntentTests.test_DAIMFA01_cancel_admitted_before_queued_verify_blocks_proof_dispatch",
    "test_station_mfa.DurableMfaIntentTests.test_DAIMFA02_duplicate_verified_receipt_never_replays_totp_or_issues_again",
    "test_station_mfa.DurableMfaIntentTests.test_DAIMFA03_restart_cannot_admit_verify_without_memory_secret_or_invent_revocation",
    "test_station_mfa.DurableMfaIntentTests.test_DAIMFA04_old_completed_cancel_receipt_cannot_clear_replacement_staff_session",
    "test_station_mfa.DurableMfaIntentTests.test_DAIMFA05_local_clear_requires_real_prior_uncertain_cancel_and_stays_nonremote",
    "test_station_cloud.CloudTests.test_GI01_changed_account_retains_exact_unresolved_action_and_blocks_replacement",
    "test_station_cloud.CloudTests.test_GI01_original_completion_wins_after_later_account_change",
    "test_station_cloud.CloudTests.test_GI01_untrusted_account_view_cannot_release_original_journal",
    "test_station_cloud.CloudTests.test_GI04_definite_conflict_requires_new_explicit_current_action",
    "test_station_cloud.AdjustmentResolutionClientTests.test_GIRCU01_unknown_and_corrupt_original_binding_never_release_encrypted_row",
    "test_station_cloud.AdjustmentResolutionClientTests.test_GIRCU02_new_reservation_and_saved_retry_require_lookup_after_typed409",
    "test_station_cloud.AdjustmentResolutionClientTests.test_GIRCU03_lost_proof_restart_authority_and_cas_keep_original_until_verified",
    "test_station_cloud.AdjustmentResolutionClientTests.test_GIRCU04_bounds_encoder_ordinary_rejection_and_nonadjustment_controls",
)
WINDOWS_REQUIRED_IDS = ('test_station_cloud.CloudTests.test_windows_vault_encrypts_staff_session_and_reopens',)

REPORTS = frozenset(('manual36-summary.json', 'manual36-cases.json', 'manual36-custody-before.json', 'manual36-custody-after.json', 'manual36-processes.json'))


def require(value, code):
    if not value:
        raise RuntimeError(code)


def load_helper():
    path = TOOLS / 'scanner_intake79_desktop_runtime_helper.py'
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'MANUAL36_HELPER_LINK')
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    stable_fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
                     'st_size', 'st_mtime_ns', 'st_ctime_ns')
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_mode & 0o222 == 0
        and len(raw) == 79894 and hashlib.sha256(raw).hexdigest() == HELPER_SHA
        and all(getattr(after, field) == getattr(before, field) for field in stable_fields), 'MANUAL36_HELPER_PIN')
    module = ModuleType('_manual36_runtime_helpers')
    module.__file__ = str(path)
    module.__package__ = ''
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    return module


def save(name, value):
    require(name in REPORTS, 'MANUAL36_FIXED_REPORT')
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
    require(len(raw) <= 4 * 1024 * 1024, 'MANUAL36_REPORT_BOUND')
    fd = os.open(EVIDENCE / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def custody(r, controls, control_pin):
    inputs, _ = r.pinned_json(TOOLS / 'manual_recovery36_inputs.json')
    require(set(inputs) == {'format', 'sources'} and inputs['format'] == 'stock-and-sleeve:portable-auth183-inputs:v1'
        and type(inputs['sources']) is list and len(inputs['sources']) == 119, 'MANUAL36_INPUTS115')
    expected, folded, pins = {}, set(), []
    for row in inputs['sources'] + controls['files']:
        require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'MANUAL36_PIN_ROW')
        name = row['path']
        require(type(name) is str and 0 < len(name) <= 512 and not Path(name).is_absolute()
            and '\\' not in name and ':' not in name and all(p not in ('', '.', '..') for p in name.split('/'))
            and not name.lower().endswith(('.pth', '.pyc', '.pyo', '.egg-link'))
            and '__pycache__' not in name.split('/') and Path(name).name not in ('sitecustomize.py', 'usercustomize.py'), 'MANUAL36_CANONICAL_SOURCE')
        if name in expected:
            require(expected[name] == row, 'MANUAL36_CONFLICTING_SOURCE_CONTROL_PIN')
            continue
        require(name.casefold() not in folded and type(row['bytes']) is int and row['bytes'] >= 0
            and re.fullmatch(r'[a-f0-9]{64}', row['sha256']), 'MANUAL36_UNIQUE_TYPED_PIN')
        expected[name] = row
        folded.add(name.casefold())
    expected['tools/manual_recovery36_controls.json'] = {'path': 'tools/manual_recovery36_controls.json',
        'sha256': control_pin['sha256'], 'bytes': control_pin['bytes']}
    actual_names, actual_dirs, entry_count = set(), set(), 0
    expected_dirs = {parent.as_posix() for name in expected for parent in Path(name).parents if parent != Path('.')}
    for path in ROOT.rglob('*'):
        entry_count += 1
        require(entry_count <= 2048, 'MANUAL36_SOURCE_ENTRY_BOUND')
        info = path.lstat()
        require(not path.is_symlink() and info.st_uid == os.geteuid(), 'MANUAL36_SOURCE_OWNERSHIP')
        name = path.relative_to(ROOT).as_posix()
        if stat.S_ISDIR(info.st_mode):
            require(name in expected_dirs, 'MANUAL36_UNDECLARED_SOURCE_DIRECTORY')
            actual_dirs.add(name)
        else:
            require(stat.S_ISREG(info.st_mode) and name in expected, 'MANUAL36_UNDECLARED_SOURCE_FILE')
            actual_names.add(name)
            pin = r.pin_file(path, 4 * 1024 * 1024)
            require(pin['bytes'] == expected[name]['bytes'] and pin['sha256'] == expected[name]['sha256'], 'MANUAL36_SOURCE_BYTES')
            pins.append(pin)
    require(actual_names == set(expected) and actual_dirs == expected_dirs, 'MANUAL36_EXACT_SOURCE_NAMESPACE')
    installed_pin, package_pins = r.verify_python_payload({'installed_files_sha256': INSTALLED_SHA})
    return {'source_inputs': 119, 'source_files': sorted(pins, key=lambda row: row['path']),
        'installed_ledger': installed_pin, 'package_files': sorted(package_pins, key=lambda row: row['path']), 'distributions': 18, 'regular_package_files': 1202}


# These are literal guard tags from the pinned runtime and spawn adapter only.
CONTROL_CODES = frozenset("""
AUTH175_ACTUAL_HTTP_CONNECTION
AUTH175_ACTUAL_UNPICKLED_TARGET_RECEIPT
AUTH175_ADMISSION_ARG_COUNT
AUTH175_ARGUMENT_TUPLE
AUTH175_CASE_METHOD_PATH
AUTH175_CRASH_OWNED_HOME
AUTH175_CRASH_PARENT_STATE_CUSTODY
AUTH175_CRASH_PROFILE_PRESENT
AUTH175_CRASH_PROTOCOL_MARKER
AUTH175_CRASH_STATE_BOOKEND
AUTH175_CRASH_STATE_FILE
AUTH175_EXACT_ADMISSION_BODY
AUTH175_EXACT_CRASH_TARGET
AUTH175_EXACT_NAMED_CRASH
AUTH175_EXACT_PARENT_CONTEXT
AUTH175_EXACT_RAW_FRAMING_CASE
AUTH175_EXACT_ROLE_PRE_RECEIPT
AUTH175_HOME_STRING
AUTH175_HTTP_RELATIVE_TARGET
AUTH175_HTTP_TARGET_BOUND
AUTH175_MANUAL_ARGS
AUTH175_MANUAL_ARG_COUNT
AUTH175_NAMED_CRASH_PHASE
AUTH175_ONE_ACTUAL_TERMINAL
AUTH175_OWNED_TARGET_ARGUMENTS
AUTH175_PINNED_HTTP_CLIENT
AUTH175_REAL_REAPED_TERMINAL
AUTH175_REGISTERED_CASE
AUTH175_REQUEST_BODY_BOUND
AUTH175_TARGET_SOURCE_CUSTODY
AUTH175_WAIT_OWNED_REGISTERED_CHILD
AUTH175_ACTUAL_TRACKER_STOP_COMPLETE
AUTH175_OWNED_TRACKER_STOP_BINDING
AUTH175_TRACKER_STDLIB_STOP_SOURCE
AUTH175_TRACKER_CACHED_WAITPID_SEAM
AUTH175_ONE_OWNED_TRACKER_STOP
MANUAL36_ACTUAL_FIXED_KERNEL_ARGV
MANUAL36_ACTUAL_IMPORT_PIN
MANUAL36_ACTUAL_OWNED_SEMAPHORE
MANUAL36_ACTUAL_PRIVATE_IMPORT_DECLARED
MANUAL36_ACTUAL_RUNTIME_PIN
MANUAL36_ADAPTER_EXEC_BYTES
MANUAL36_ADAPTER_SOURCE
MANUAL36_ALL_EXPECTED_WORKERS
MANUAL36_AT_MOST_TWO_LIVE_WORKERS
MANUAL36_BASE_PROVIDER_FINAL_BOOKEND
MANUAL36_BASE_PROVIDER_IMPORT_BOOKEND
MANUAL36_BASE_PROVIDER_ROOT
MANUAL36_CANONICAL_SOURCE
MANUAL36_CASE_COMPLETION_ID
MANUAL36_CASE_DEADLINE
MANUAL36_CHILD_BIRTH_BOOKEND
MANUAL36_CHILD_ENV_IDENTITY_BOOKEND
MANUAL36_CHILD_FINAL_CUSTODY
MANUAL36_CHILD_KERNEL_ENV_BOOKEND
MANUAL36_CHILD_THREADS_QUIET
MANUAL36_CLOSED_ENVIRONMENT
MANUAL36_COLD_PROBE_PIN
MANUAL36_COMPLETE_ROLE_RECEIPTS
MANUAL36_CONFLICTING_SOURCE_CONTROL_PIN
MANUAL36_CONTROL_SCOPE
MANUAL36_DENIAL_BOUND
MANUAL36_ENV_PROCESS_BOOKEND
MANUAL36_EVENT_BOUND
MANUAL36_EXACT_CASE_BIRTHS
MANUAL36_EXACT_CHILD
MANUAL36_EXACT_CHILD_BOOTSTRAP
MANUAL36_EXACT_DECLARED_TARGET
MANUAL36_EXACT_HTTP_REQUEST
MANUAL36_EXACT_INHERITED_FD_SET
MANUAL36_EXACT_KERNEL_ENVIRONMENT
MANUAL36_EXACT_LITERAL_IDS
MANUAL36_EXACT_LOADER
MANUAL36_EXACT_SEMAPHORE_UNREGISTER
MANUAL36_EXACT_SOURCE_NAMESPACE
MANUAL36_FINAL_SOURCE_PACKAGE_CUSTODY
MANUAL36_FINITE_BIRTH_FD_BOUNDS
MANUAL36_FINITE_CHILD_ENVIRONMENT
MANUAL36_FIXED_REPORT
MANUAL36_FIXED_SPAWN_EXECUTABLE
MANUAL36_FIXED_STDLIB_PROVIDER
MANUAL36_FIXED_WORKER_COMMAND
MANUAL36_FRESH_EMPTY_RUNTIME
MANUAL36_FRESH_HOME
MANUAL36_FRESH_OWNED_ROOT
MANUAL36_GATE_COMPLETE
MANUAL36_HELPER_LINK
MANUAL36_HELPER_PIN
MANUAL36_HTTP_SOCKET_BOUND
MANUAL36_IMMUTABLE_REQUEST
MANUAL36_INHERITED_FD
MANUAL36_INHERITED_FLAGS
MANUAL36_INHERITED_PIPE
MANUAL36_INPUTS115
MANUAL36_LIVE_PARENT_SOURCE_BINDING
MANUAL36_MODULE_COUNT_BOUND
MANUAL36_MODULE_ORIGIN_FORM
MANUAL36_NONCASE_LOADER_RESULT
MANUAL36_NO_NESTED_CASE
MANUAL36_NO_OWNED_SEMAPHORE_RESIDUE
MANUAL36_ONE_RESOURCE_TRACKER
MANUAL36_ONLY_TRUSTED_BASE_STDLIB
MANUAL36_ORIGINAL_PIPE_TRACKER_FDS
MANUAL36_OWNED_EPHEMERAL_ENDPOINT
MANUAL36_OWNED_HTTP_BIND
MANUAL36_OWNED_SEMAPHORE_NAME
MANUAL36_PARENT_AUTHORIZATION
MANUAL36_PARENT_BINDS_ACTUAL_CHILD
MANUAL36_PARENT_GATE_BOUND
MANUAL36_PARENT_GATE_EOF
MANUAL36_PARENT_KERNEL_ENV_BOOKEND
MANUAL36_PIN_ROW
MANUAL36_PRIVATE_CANONICAL
MANUAL36_PRIVATE_DIRECTORY
MANUAL36_PRIVATE_IDENTITY
MANUAL36_PRIVATE_JSON_BOUND
MANUAL36_PRIVATE_NAME
MANUAL36_PRIVATE_PATH
MANUAL36_PRIVATE_PIN
MANUAL36_PRIVATE_READ_BOOKEND
MANUAL36_PROBE_CLOSED
MANUAL36_PROBE_FINAL
MANUAL36_PROCESS_BOUNDARY
MANUAL36_REPORT_BOUND
MANUAL36_SEMAPHORE_BIRTH_BOUND
MANUAL36_SIGNAL_INTERRUPTION
MANUAL36_SOURCE_BYTES
MANUAL36_SOURCE_ENTRY_BOUND
MANUAL36_SOURCE_OWNERSHIP
MANUAL36_SOURCE_PACKAGE_BOOKENDS
MANUAL36_SOURCE_PATH
MANUAL36_SOURCE_PIN
MANUAL36_STANDARD_SPAWN_PROGRAM
MANUAL36_STDLIB_FINAL_PIN
MANUAL36_STDLIB_SOURCE_BOOKEND
MANUAL36_STDLIB_SPAWN_ORIGIN
MANUAL36_TEST_THREADS_NOT_QUIET
MANUAL36_TRACKER_FDS
MANUAL36_TYPED_LAUNCH
MANUAL36_UNDECLARED_PROCESS_OR_NETWORK
MANUAL36_UNDECLARED_SOURCE_DIRECTORY
MANUAL36_UNDECLARED_SOURCE_FILE
MANUAL36_UNIQUE_TYPED_PIN
MANUAL36_UNPICKLED_ARGUMENT_BINDING
MANUAL36_UNPICKLED_EXACT_TARGET
""".split())


def primary_control_code(error, guard_codes):
    # Read one literal argument only AFTER exact built-in type and original
    # require code-object ownership are established. Generic errors expose none.
    if type(error) is not RuntimeError:
        return None
    node = error.__traceback__
    last = None
    for _ in range(64):
        if node is None:
            break
        last = node.tb_frame.f_code
        node = node.tb_next
    else:
        return None
    if not any(last is owned for owned in guard_codes):
        return None
    args = error.args
    return args[0] if (type(args) is tuple and len(args) == 1 and type(args[0]) is str
        and args[0] in CONTROL_CODES) else None


def diagnostic_source_paths(custody_before):
    # Custody has already checked this exact closed source namespace. Match
    # co_filename literally: no resolution, file access or unknown path export.
    prefix = str(ROOT) + '/'
    result = {}
    for row in custody_before['source_files']:
        name = row['path']
        if type(name) is str and name.startswith(prefix):
            relative = name[len(prefix):]
            if relative.endswith('.py'):
                result[name] = relative
    return result


class Result(unittest.TextTestResult):
    def __init__(self, *args, diagnostic_paths, **kwargs):
        super().__init__(*args, **kwargs)
        self.records, self.active, self.events, self.extra_events = [], {}, [], []
        self.diagnostic_paths = diagnostic_paths
        self.error_diagnostics, self.diagnostic_errors = [], []

    def diagnostic_failure(self, code):
        if code not in self.diagnostic_errors:
            self.diagnostic_errors.append(code)

    def error_diagnostic(self, test, error, outcome):
        # Metadata collection cannot abort or replace the real result callback.
        # Never inspect subtest IDs/parameters, messages, args, locals or source.
        try:
            if len(self.error_diagnostics) >= 128:
                self.diagnostic_failure('AUTH175_DIAGNOSTIC_RECORD_BOUND')
                return
            record = self.active.get(id(test))
            if record is None or record['id'] not in EXPECTED_IDS or outcome not in ('ERROR', 'FAILURE', 'SUBTEST_FAILURE'):
                self.diagnostic_failure('AUTH175_DIAGNOSTIC_PARENT_IDENTITY')
                return
            event_index = len(self.events) - 1
            if event_index < 0 or self.events[event_index]['id'] != record['id'] or self.events[event_index]['event'] != outcome:
                self.diagnostic_failure('AUTH175_DIAGNOSTIC_EVENT_IDENTITY')
                return
            if type(error) is not tuple or len(error) != 3 or not isinstance(error[0], type):
                self.diagnostic_failure('AUTH175_DIAGNOSTIC_ERROR_TUPLE')
                return
            exception_type = type.__getattribute__(error[0], '__name__')
            if type(exception_type) is not str or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', exception_type) is None:
                self.diagnostic_failure('AUTH175_DIAGNOSTIC_EXCEPTION_IDENTIFIER')
                return
            frames, omitted, walked = [], 0, 0
            node = error[2]
            while node is not None:
                if type(node) is not TracebackType or walked >= 64:
                    self.diagnostic_failure('AUTH175_DIAGNOSTIC_TRACEBACK_BOUND_OR_TYPE')
                    return
                walked += 1
                code = node.tb_frame.f_code
                relative = self.diagnostic_paths.get(code.co_filename)
                if relative is None:
                    omitted += 1
                else:
                    function = code.co_name
                    if (len(frames) >= 16 or type(relative) is not str
                            or re.fullmatch(r'[A-Za-z0-9_./-]{1,128}', relative) is None
                            or type(function) is not str
                            or (re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}', function) is None
                                and function not in ('<module>', '<lambda>', '<listcomp>', '<dictcomp>', '<setcomp>', '<genexpr>'))
                            or type(node.tb_lineno) is not int or not 1 <= node.tb_lineno <= 1000000000):
                        self.diagnostic_failure('AUTH175_DIAGNOSTIC_PROJECT_FRAME_BOUND_OR_IDENTIFIER')
                        return
                    frames.append({'file': relative, 'line': node.tb_lineno, 'function': function})
                node = node.tb_next
            entry = {'parent_id': record['id'], 'event': outcome, 'event_index': event_index,
                'exception_type': exception_type, 'project_frames': frames,
                'nonproject_frames_omitted': omitted, 'traceback_nodes': walked}
            candidate = self.error_diagnostics + [entry]
            raw = json.dumps(candidate, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
            if len(raw) > 1024 * 1024:
                self.diagnostic_failure('AUTH175_DIAGNOSTIC_JSON_BOUND')
                return
            self.error_diagnostics.append(entry)
        except BaseException:
            self.diagnostic_failure('AUTH175_DIAGNOSTIC_METADATA_FAILURE')


    def event(self, test, outcome):
        require(len(self.events) < 20000, 'MANUAL36_EVENT_BOUND')
        entry = {'id': test.id(), 'event': outcome, 'at': CLOCK()}
        record = self.active.get(id(test))
        if record is None:
            self.extra_events.append(entry)
        elif outcome not in ('START', 'STOP', 'SUBTEST_PASS'):
            record['outcomes'].append(outcome)
        self.events.append(entry)

    def startTest(self, test):
        require(CLOCK() - BEGAN < 900, 'MANUAL36_CASE_DEADLINE')
        record = {'id': test.id(), 'start': CLOCK(), 'stop': None, 'elapsed': None, 'outcomes': []}
        self.records.append(record)
        self.active[id(test)] = record
        self.event(test, 'START')
        if ACTIVE_SPAWN:
            ACTIVE_SPAWN[0].begin(test.id())
        super().startTest(test)

    def stopTest(self, test):
        record = self.active.get(id(test))
        if record is not None:
            record['stop'] = CLOCK()
            record['elapsed'] = record['stop'] - record['start']
        self.event(test, 'STOP')
        if ACTIVE_SPAWN:
            try:
                ACTIVE_SPAWN[0].end(test.id())
            except BaseException:
                self.event(test, 'PROCESS_POSTFLIGHT_FAILURE')
                raise
        super().stopTest(test)
        self.active.pop(id(test), None)

    def addSuccess(self, test):
        self.event(test, 'PASS')
        super().addSuccess(test)

    def addFailure(self, test, error):
        self.event(test, 'FAILURE')
        super().addFailure(test, error)
        self.error_diagnostic(test, error, 'FAILURE')

    def addError(self, test, error):
        self.event(test, 'ERROR')
        super().addError(test, error)
        self.error_diagnostic(test, error, 'ERROR')

    def addSkip(self, test, reason):
        self.event(test, 'SKIP')
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, error):
        self.event(test, 'EXPECTED_FAILURE')
        super().addExpectedFailure(test, error)

    def addUnexpectedSuccess(self, test):
        self.event(test, 'UNEXPECTED_SUCCESS')
        super().addUnexpectedSuccess(test)

    def addSubTest(self, test, subtest, error):
        self.event(test, 'SUBTEST_PASS' if error is None else 'SUBTEST_FAILURE')
        super().addSubTest(test, subtest, error)
        if error is not None:
            self.error_diagnostic(test, error, 'SUBTEST_FAILURE')


def flatten(suite):
    result = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            result.extend(flatten(item))
        else:
            require(isinstance(item, unittest.TestCase), 'MANUAL36_NONCASE_LOADER_RESULT')
            result.append(item)
    return result


BEGAN = CLOCK()
ACTIVE_SPAWN = []


def main():
    report = {'source_sha': os.environ.get('SS_CI_SOURCE_SHA'), 'primary_outcome': 'UNRUN_PRECONDITION',
        'successful': False, 'required_windows_ids': list(WINDOWS_REQUIRED_IDS),
        'windows_acceptance': 'REQUIRED_OPEN_SEPARATE_PLATFORM',
        'candidate_import_attempted': False, 'loaded_ids': [], 'loader_errors': [],
        'postflight_errors': [], 'diagnostic_errors': [], 'error_diagnostic_count': 0,
        'counts': {'run': 0, 'failures': 0, 'errors': 0, 'skips': 0, 'expected_failures': 0, 'unexpected_successes': 0},
        'process_network_denials': [], 'consumer_ready_claim': False, 'physical_scanner_claim': False}
    observed, before, controls, control_pin, foundation, initial_native, environment = None, None, None, None, None, None, None
    r, phase = None, 'preflight'
    def diagnose():
        try:
            traceback.print_exc()
        except BaseException:
            pass
    adapter, network, spawned = None, None, None
    guard_codes = [require.__code__]
    def load_adapter():
        rows = {row['path']: row for row in controls['files']}
        expected = rows['tools/manual_recovery36_spawn.py']
        path = TOOLS / 'manual_recovery36_spawn.py'
        actual = r.pin_file(path, 1048576)
        require(actual['bytes'] == expected['bytes'] and actual['sha256'] == expected['sha256'],
                'MANUAL36_ADAPTER_SOURCE')
        value = ModuleType('_manual36_spawn_adapter')
        value.__file__, value.__package__ = str(path), ''
        sys.modules[value.__name__] = value
        raw = path.read_bytes()
        require(len(raw) == actual['bytes'] and hashlib.sha256(raw).hexdigest() == actual['sha256'],
                'MANUAL36_ADAPTER_EXEC_BYTES')
        exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), value.__dict__)
        return value
    interruption_requested = False
    finalizing = False
    def interrupted(signum, frame):
        nonlocal interruption_requested
        already_requested = interruption_requested
        interruption_requested = True
        report['interrupted_signal'] = signum
        report['successful'] = False
        report['intended_exit_code'] = 1 if report['candidate_import_attempted'] else 2
        if not finalizing and not already_requested:
            raise KeyboardInterrupt('MANUAL36_SIGNAL_INTERRUPTION')
    try:
        for selected_signal in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(selected_signal, interrupted)
        r = load_helper()
        require(len(sys.argv) == 1 and sys.platform == 'linux' and sys.version.split()[0] == '3.12.16'
            and Path.cwd() == ROOT and ROOT.name == 'source' and os.geteuid() > 0 and os.getegid() > 0
            and sys.flags.isolated and sys.flags.no_site and sys.flags.ignore_environment and sys.dont_write_bytecode
            and sys.base_prefix == '/opt/hostedtoolcache/Python/3.12.16/x64'
            and Path(sys.executable).resolve(strict=True).is_relative_to(Path(sys.base_prefix)), 'MANUAL36_EXACT_CHILD')
        fixed = dict(r.FIXED_ENV)
        receipts = {'SS_CI_SOURCE_SHA': r'[a-f0-9]{40}', 'SS_MANUAL36_CONTROLS_SHA256': r'[a-f0-9]{64}',
            'SS_MANUAL36_RUNTIME_SHA256': r'[a-f0-9]{64}', 'SS_DESKTOP_OWNER_NONCE': r'[a-f0-9]{32}',
            'SS_PLATFORM_RUNNER_TEMP': r'/[A-Za-z0-9_./-]{1,240}', 'SS_PLATFORM_IMAGE_VERSION': r'[0-9]{8}\.[0-9]+\.[0-9]+',
            'SS_PLATFORM_JOB_ID': r'[0-9]{1,24}'}
        require(set(os.environ) == set(fixed) | set(receipts) and all(os.environ[key] == value for key, value in fixed.items())
            and all(re.fullmatch(pattern, os.environ[key]) for key, pattern in receipts.items()), 'MANUAL36_CLOSED_ENVIRONMENT')
        environment = dict(os.environ)
        temporary = Path(environment['SS_PLATFORM_RUNNER_TEMP'])
        require(temporary.resolve(strict=True) == temporary and RUNROOT.parent == temporary
            and RUNROOT.name == 'manual36-' + environment['SS_DESKTOP_OWNER_NONCE'], 'MANUAL36_FRESH_OWNED_ROOT')
        for path in (RUNROOT, ROOT, PACKAGES, EVIDENCE, RUNROOT / 'runtime', RUNROOT / 'tmp'):
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and not path.is_symlink() and info.st_uid == os.geteuid()
                and info.st_mode & 0o077 == 0, 'MANUAL36_PRIVATE_DIRECTORY')
        require(not list(EVIDENCE.iterdir()) and not list((RUNROOT / 'runtime').iterdir())
            and not list((RUNROOT / 'tmp').iterdir()), 'MANUAL36_FRESH_EMPTY_RUNTIME')
        identity = r.process_identity(os.getpid())
        require(identity['no_new_privileges'] == 1 and identity['seccomp'] in (0, 2)
            and all(int(identity['capabilities'][name], 16) == 0 for name in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')), 'MANUAL36_PROCESS_BOUNDARY')
        controls, control_pin = r.pinned_json(TOOLS / 'manual_recovery36_controls.json', environment['SS_MANUAL36_CONTROLS_SHA256'])
        require(set(controls) == {'format', 'source_count', 'files'} and controls['format'] == 'stock-and-sleeve:portable-auth183-controls:v1'
            and type(controls['source_count']) is int and controls['source_count'] == 119, 'MANUAL36_CONTROL_SCOPE')
        runtime_pin = r.pin_file(Path(__file__).resolve(), 1048576)
        require(runtime_pin['sha256'] == environment['SS_MANUAL36_RUNTIME_SHA256'], 'MANUAL36_ACTUAL_RUNTIME_PIN')
        cases, _ = r.pinned_json(TOOLS / 'manual_recovery36_cases.json')
        require(set(cases) == {'format', 'expected_ids', 'required_windows_ids'} and cases['format'] == 'stock-and-sleeve:portable-auth183-cases:v1'
            and cases['expected_ids'] == list(EXPECTED_IDS) and len(EXPECTED_IDS) == len(set(EXPECTED_IDS)) == 183
            and cases['required_windows_ids'] == list(WINDOWS_REQUIRED_IDS)
            and not set(EXPECTED_IDS).intersection(WINDOWS_REQUIRED_IDS), 'MANUAL36_EXACT_LITERAL_IDS')
        before = custody(r, controls, control_pin)
        home = Path(fixed['HOME'])
        require(not os.path.lexists(home), 'MANUAL36_FRESH_HOME')
        home.mkdir(mode=0o700)
        foundation = r.foundation_files()
        with Path('/sys/module/apparmor/parameters/enabled').open('rb') as stream:
            require(stream.read(17).strip() == b'Y', 'PLATFORM_DEFAULT_APPARMOR_ENABLED')
        sysctls = {}
        for path in ('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', '/proc/sys/user/max_user_namespaces'):
            with Path(path).open('rb') as stream:
                raw = stream.read(65)
            require(len(raw) <= 64 and raw.strip().isdigit(), 'PLATFORM_EXISTING_USERNS_POLICY_VALUE')
            sysctls[path] = int(raw.strip())
        require(sysctls['/proc/sys/kernel/apparmor_restrict_unprivileged_userns'] == 1
            and sysctls['/proc/sys/user/max_user_namespaces'] > 0, 'PLATFORM_RESTRICTED_USERNS_POLICY_REMAINS_ENABLED')
        report['observed_userns_sysctls'] = sysctls
        initial_native = r.mapped_native_providers([os.getpid()])
        r.recheck_platform_files(initial_native['files'])
        save('manual36-custody-before.json', dict(before, process=identity, foundation=foundation, native=initial_native))
        sys.path[:0] = [str(PACKAGES), str(ROOT)]
        adapter = load_adapter()
        guard_codes.append(adapter.__dict__['require'].__code__)
        report['platform_spawn_providers'] = adapter.preload_platform(r)
        network = adapter.Network('root')
        sys.addaudithook(network.audit)
        phase = 'dependency-bootstrap'
        network.dependency_bootstrap(r)
        network.install_http()
        spawned = adapter.Spawn(sys.modules[__name__], r, controls, control_pin, before, network)
        ACTIVE_SPAWN.append(spawned)
        phase = 'loader'
        report['candidate_import_attempted'] = True
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromNames(list(EXPECTED_IDS))
        report['loaded_ids'] = [case.id() for case in flatten(suite)]
        report['loader_errors'] = list(loader.errors)
        require(not loader.errors and report['loaded_ids'] == list(EXPECTED_IDS), 'MANUAL36_EXACT_LOADER')
        def make_result(*args, **kwargs):
            nonlocal observed
            observed = Result(*args, diagnostic_paths=diagnostic_source_paths(before), **kwargs)
            return observed
        phase = 'tests'
        completed = unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=make_result, failfast=False, buffer=False).run(suite)
        passed = completed.testsRun == 183 and [row['id'] for row in completed.records] == list(EXPECTED_IDS)
        passed = passed and all(row['stop'] is not None and row['outcomes'] == ['PASS'] for row in completed.records)
        passed = passed and not any((completed.failures, completed.errors, completed.skipped, completed.expectedFailures,
            completed.unexpectedSuccesses, completed.extra_events, completed.shouldStop, completed.diagnostic_errors))
        report['primary_outcome'] = 'PASS' if passed else 'FAILED_OR_PARTIAL'
        phase = 'process-completion'
        report['process_completion'] = spawned.finish()
    except BaseException as error:
        report['primary_error'] = {'type': type(error).__name__, 'phase': phase}
        control_code = primary_control_code(error, guard_codes)
        if control_code is not None:
            report['primary_error']['control_code'] = control_code
        if report['candidate_import_attempted']:
            report['primary_outcome'] = 'INTERRUPTED' if isinstance(error, (KeyboardInterrupt, SystemExit)) else 'LOADER_ERROR' if phase == 'loader' else 'FAILED_OR_PARTIAL'
        diagnose()
    finally:
        finalizing = True
        if observed is not None:
            report['counts'] = {'run': observed.testsRun, 'failures': len(observed.failures), 'errors': len(observed.errors),
                'skips': len(observed.skipped), 'expected_failures': len(observed.expectedFailures), 'unexpected_successes': len(observed.unexpectedSuccesses)}
            report['diagnostic_errors'] = list(observed.diagnostic_errors)
            report['error_diagnostic_count'] = len(observed.error_diagnostics)
        try:
            save('manual36-cases.json', {'expected_ids': list(EXPECTED_IDS), 'records': observed.records if observed else [],
                'events': observed.events if observed else [], 'extra_events': observed.extra_events if observed else [],
                'error_diagnostics': observed.error_diagnostics if observed else [],
                'diagnostic_errors': observed.diagnostic_errors if observed else []})
        except BaseException as error:
            report['postflight_errors'].append({'phase': 'case-evidence', 'type': type(error).__name__})
            diagnose()
        if network is not None:
            report['process_network_denials'] = list(network.denials)
            report['approved_network_events'] = list(network.events)
        try:
            save('manual36-processes.json', report.get('process_completion') or {
                'successful': False, 'worker_births': sum(row['role'] == 'worker' for row in spawned.records) if spawned else 0,
                'tracker_births': sum(row['role'] == 'tracker' for row in spawned.records) if spawned else 0,
                'records': [{key: value for key, value in row.items() if key not in ('process', 'pidfd')}
                            for row in spawned.records] if spawned else []})
        except BaseException as error:
            report['postflight_errors'].append({'phase': 'process-evidence', 'type': type(error).__name__})
        if before is not None:
            after, providers = None, None
            for label in ('source-packages', 'foundation', 'initial-native', 'final-native', 'environment-process', 'threads'):
                try:
                    if label == 'source-packages':
                        after = custody(r, controls, control_pin)
                        require(after == before, 'MANUAL36_SOURCE_PACKAGE_BOOKENDS')
                    elif label == 'foundation':
                        r.recheck_platform_files(foundation or [])
                    elif label == 'initial-native':
                        r.recheck_platform_files((initial_native or {}).get('files', []))
                    elif label == 'final-native':
                        providers = r.mapped_native_providers([os.getpid()])
                        r.recheck_platform_files(providers['files'])
                    elif label == 'environment-process':
                        require(dict(os.environ) == environment and r.process_identity(os.getpid()) == identity, 'MANUAL36_ENV_PROCESS_BOOKEND')
                    else:
                        require(not [thread for thread in threading.enumerate() if thread is not threading.main_thread()], 'MANUAL36_TEST_THREADS_NOT_QUIET')
                except BaseException as error:
                    report['postflight_errors'].append({'phase': label, 'type': type(error).__name__})
                    diagnose()
            try:
                save('manual36-custody-after.json', {'custody': after, 'native': providers,
                    'process': identity, 'bookend_errors': list(report['postflight_errors'])})
            except BaseException as error:
                report['postflight_errors'].append({'phase': 'postflight-evidence', 'type': type(error).__name__})
                diagnose()
        report['successful'] = (report['primary_outcome'] == 'PASS' and not report['postflight_errors'] and not report['diagnostic_errors']
            and not report['process_network_denials'] and report.get('process_completion', {}).get('successful') is True
            and not interruption_requested and not report.get('interrupted_signal'))
        report['intended_exit_code'] = 0 if report['successful'] else 1 if report['candidate_import_attempted'] else 2
        try:
            save('manual36-summary.json', report)
        except BaseException:
            diagnose()
            return 1 if report['candidate_import_attempted'] else 2
    return report['intended_exit_code']


if __name__ == '__main__':
    raise SystemExit(main())

