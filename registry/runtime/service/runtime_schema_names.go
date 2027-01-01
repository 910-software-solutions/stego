package service

// This file holds what the releases before the schema stego made in the schema public, for the move of an older
// database (runtime_schema_move.go). The lists are fixed: a table or a function that a later release adds is in the
// schema stego from the start.

// publicTable is a table that the runtime of a release before made in the schema public, with columns that it had in
// each of these releases, by which the move knows it: the name alone does not tell it from a table of an entity or
// from one that a person made.
//
// common tells that the name is a common word, such as accounts, so a table with it and with other columns is not one of
// the runtime that the move does not know, but one of somebody else, and stays.
type publicTable struct {
	name    string
	columns []string
	common  bool
}

var publicTables = []publicTable{
	{name: "accounts", columns: []string{"tenant_id", "ledger_id", "id", "code", "normal", "currency"}, common: true},
	{name: "attempt_counts", columns: []string{"tenant_id", "counter", "row_id", "checks"}},
	{name: "audit_anchor_boundaries", columns: []string{"tenant_id", "boundary"}},
	{name: "audit_chain_heads", columns: []string{"tenant_id", "seq", "head", "last_recorded_at"}},
	{name: "audit_event", columns: []string{"tenant_id", "seq", "id", "occurred_at", "recorded_at"}},
	{name: "audit_retention_checkpoints", columns: []string{"tenant_id", "seq", "hash", "partition_name", "written_at"}},
	{name: "authz_floor", columns: []string{"only_row", "token", "sequence"}},
	{name: "authz_revocation_tuples", columns: []string{"message_id", "revocation_id", "tenant_id", "state"}},
	{name: "authz_revocations", columns: []string{"id", "tenant_id", "principal", "tuple_count", "done"}},
	{name: "balance_snapshots", columns: []string{"tenant_id", "ledger_id", "account_id", "through_xid", "fence_token"}, common: true},
	{name: "entries", columns: []string{"tenant_id", "ledger_id", "transfer_id", "seq", "account_id", "side"}, common: true},
	{name: "idempotency_keys", columns: []string{"tenant_id", "principal_id", "key", "fingerprint", "status"}},
	{name: "idempotency_rows", columns: []string{"tenant_id", "resource_type", "row_id", "principal_id", "key"}},
	{name: "leases", columns: []string{"name", "holder", "expires_at", "token"}},
	{name: "stego_accounts", columns: []string{"account_id", "created_at"}},
	{name: "stego_admin_losses", columns: []string{"tenant_id", "loss_id", "lost_at", "closed"}},
	{name: "stego_backup_persons", columns: []string{"tenant_id", "person", "place"}},
	{name: "stego_company_notices", columns: []string{"notice_id", "tenant_id", "event", "person", "domain"}},
	{name: "stego_company_proofs", columns: []string{"proof_id", "tenant_id", "person", "sign_in_id", "kind"}},
	{name: "stego_company_sign_in", columns: []string{"tenant_id", "any_sign_in"}},
	{name: "stego_directories", columns: []string{"directory_id", "tenant_id", "issuer", "company", "default_role"}},
	{name: "stego_directory_grants", columns: []string{"tenant_id", "person", "role", "by_hand"}},
	{name: "stego_directory_group_members", columns: []string{"group_id", "user_id"}},
	{name: "stego_directory_groups", columns: []string{"group_id", "directory_id", "external_id", "display_name", "roles"}},
	{name: "stego_directory_secrets", columns: []string{"secret_id", "directory_id", "of_secret", "digest", "made_by"}},
	{name: "stego_directory_users", columns: []string{"user_id", "directory_id", "external_id", "user_name", "name_key"}},
	{name: "stego_domains", columns: []string{"domain_id", "tenant_id", "domain", "record", "token"}},
	{name: "stego_guest_choices", columns: []string{"tenant_id"}},
	{name: "stego_invitations", columns: []string{"invitation_id", "tenant_id", "digest", "roles", "inviter"}},
	{name: "stego_join_blocks", columns: []string{"tenant_id", "person", "sign_in", "blocked_at"}},
	{name: "stego_joins", columns: []string{"tenant_id", "person", "way", "source_id", "sign_in_id"}},
	{name: "stego_member_roles", columns: []string{"tenant_id", "person", "role"}},
	{name: "stego_members", columns: []string{"person", "tenant_id", "added_at"}},
	{name: "stego_openings", columns: []string{"tenant_id", "person", "key_digest", "opened_at"}},
	{name: "stego_recoveries", columns: []string{"recovery_id", "tenant_id", "person", "digest", "maker"}},
	{name: "stego_release_identity", columns: []string{"only_row", "release", "workers", "written_at"}},
	{name: "stego_share_invitations", columns: []string{"invitation_id", "tenant_id", "digest", "entity", "row_id"}},
	{name: "stego_shares", columns: []string{"tenant_id", "entity", "row_id", "person", "relation"}},
	{name: "stego_sign_in_changes", columns: []string{"change_id", "changed_at", "change", "account_id", "sign_in_id"}},
	{name: "stego_sign_ins", columns: []string{"issuer", "subject", "sign_in_id", "account_id", "attached_at"}},
	{name: "stego_tenants", columns: []string{"tenant_id", "provisioned_at", "retired_at"}},
	{name: "transfers", columns: []string{"tenant_id", "ledger_id", "id", "idempotency_key", "fingerprint", "kind"}, common: true},
}

// publicFunctions are the names of the functions that the runtime of a release before made in the schema public.
var publicFunctions = []string{
	"audit_boundary_guard", "audit_create_partition", "audit_maintain", "audit_reject_change",
	"audit_sink_maintain", "authz_revocation_state", "authz_revocation_tuple_check",
	"idempotency_guest_close", "idempotency_guest_keys", "idempotency_keys_purge",
	"ledger_balance", "ledger_call", "ledger_check_change", "ledger_check_entries", "ledger_check_sums", "ledger_check_transfers", "ledger_declared", "ledger_declared_account", "ledger_entries", "ledger_fingerprint", "ledger_guard", "ledger_holds", "ledger_insert", "ledger_key", "ledger_limit", "ledger_lock_limited", "ledger_open", "ledger_pend", "ledger_post", "ledger_post_pending", "ledger_replay", "ledger_reverse", "ledger_settle", "ledger_snapshot", "ledger_text", "ledger_void", "ledger_write",
	"stego_accept", "stego_accept_to_row",
	"stego_account_exists", "stego_account_of", "stego_add_member", "stego_admin_again", "stego_admit",
	"stego_allow_guests", "stego_alone", "stego_any_sign_in", "stego_attach_sign_in", "stego_block_join", "stego_claim_refuse",
	"stego_claims_of", "stego_company_member", "stego_company_sign_in_of", "stego_detach_sign_in",
	"stego_directory", "stego_directory_alone", "stego_directory_bind", "stego_directory_connect",
	"stego_directory_disconnect", "stego_directory_drift", "stego_directory_drop_group",
	"stego_directory_drop_user", "stego_directory_forget", "stego_directory_gives_admin", "stego_directory_grant",
	"stego_directory_group_roles", "stego_directory_groups_page", "stego_directory_joinable",
	"stego_directory_joined", "stego_directory_means", "stego_directory_members", "stego_directory_members_of",
	"stego_directory_of_secret", "stego_directory_opens", "stego_directory_out", "stego_directory_put_group",
	"stego_directory_put_user", "stego_directory_secret_add", "stego_directory_secret_end",
	"stego_directory_secrets_known", "stego_directory_secrets_of", "stego_directory_set", "stego_directory_shut",
	"stego_directory_tenants", "stego_directory_token_add", "stego_directory_users_page", "stego_domain_add",
	"stego_domain_checked", "stego_domain_end", "stego_domain_opens", "stego_domain_set", "stego_domains_due",
	"stego_domains_of", "stego_drop_member", "stego_end_invitations", "stego_end_members", "stego_end_share",
	"stego_end_shares", "stego_end_shares_of", "stego_ensure_account", "stego_first_guest_choice", "stego_guest_sharing", "stego_guest_tenants_of", "stego_guests_allowed",
	"stego_hold_directory", "stego_invitation", "stego_invitation_of", "stego_invitation_to_row_of",
	"stego_invitations_open", "stego_invitations_to_rows", "stego_invite", "stego_invite_to_row", "stego_joinable",
	"stego_last_recovery", "stego_lock_members", "stego_make_recovery", "stego_member_room", "stego_members_page",
	"stego_notice_add", "stego_notices_of", "stego_open_recovery", "stego_open_tenant", "stego_places_of",
	"stego_proof_ask", "stego_proof_kind", "stego_proof_of", "stego_proof_seen", "stego_provision_tenant",
	"stego_raise_backup", "stego_recover_account", "stego_recovery_of", "stego_retire_tenant", "stego_roles_of",
	"stego_set_admins", "stego_set_any_sign_in", "stego_set_backups", "stego_set_roles", "stego_settle_shares",
	"stego_shares_of", "stego_shares_page", "stego_sign_ins_of", "stego_standing", "stego_tenants_of",
	"stego_withdraw", "stego_withdraw_recovery", "stego_withdraw_to_row",
}
