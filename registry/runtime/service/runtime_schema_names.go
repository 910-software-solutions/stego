package service

// This file holds what the releases before the schema stego made in the schema public, for the move of an older
// database (runtime_schema_move.go). The lists are fixed: a table or a function that a later release adds is in the
// schema stego from the start.

// publicTable is a table that the runtime of a release before made in the schema public, with columns that it had in
// each of these releases, by which the move knows it: the name alone does not tell it from a table of an entity or
// from one that a person made.
type publicTable struct {
	name    string
	columns []string
}

var publicTables = []publicTable{
	{"attempt_counts", []string{"tenant_id", "counter", "row_id", "checks"}},
	{"audit_anchor_boundaries", []string{"tenant_id", "boundary"}},
	{"audit_chain_heads", []string{"tenant_id", "seq", "head", "last_recorded_at"}},
	{"audit_event", []string{"tenant_id", "seq", "id", "occurred_at", "recorded_at"}},
	{"audit_retention_checkpoints", []string{"tenant_id", "seq", "hash", "partition_name", "written_at"}},
	{"authz_floor", []string{"only_row", "token", "sequence"}},
	{"authz_revocation_tuples", []string{"message_id", "revocation_id", "tenant_id", "state"}},
	{"authz_revocations", []string{"id", "tenant_id", "principal", "tuple_count", "done"}},
	{"idempotency_keys", []string{"tenant_id", "principal_id", "key", "fingerprint", "status"}},
	{"idempotency_rows", []string{"tenant_id", "resource_type", "row_id", "principal_id", "key"}},
	{"leases", []string{"name", "holder", "expires_at", "token"}},
	{"stego_accounts", []string{"account_id", "created_at"}},
	{"stego_admin_losses", []string{"tenant_id", "loss_id", "lost_at", "closed"}},
	{"stego_backup_persons", []string{"tenant_id", "person", "place"}},
	{"stego_company_notices", []string{"notice_id", "tenant_id", "event", "person", "domain"}},
	{"stego_company_proofs", []string{"proof_id", "tenant_id", "person", "sign_in_id", "kind"}},
	{"stego_company_sign_in", []string{"tenant_id", "any_sign_in"}},
	{"stego_directories", []string{"directory_id", "tenant_id", "issuer", "company", "default_role"}},
	{"stego_directory_grants", []string{"tenant_id", "person", "role", "by_hand"}},
	{"stego_directory_group_members", []string{"group_id", "user_id"}},
	{"stego_directory_groups", []string{"group_id", "directory_id", "external_id", "display_name", "roles"}},
	{"stego_directory_secrets", []string{"secret_id", "directory_id", "of_secret", "digest", "made_by"}},
	{"stego_directory_users", []string{"user_id", "directory_id", "external_id", "user_name", "name_key"}},
	{"stego_domains", []string{"domain_id", "tenant_id", "domain", "record", "token"}},
	{"stego_guest_choices", []string{"tenant_id"}},
	{"stego_invitations", []string{"invitation_id", "tenant_id", "digest", "roles", "inviter"}},
	{"stego_join_blocks", []string{"tenant_id", "person", "sign_in", "blocked_at"}},
	{"stego_joins", []string{"tenant_id", "person", "way", "source_id", "sign_in_id"}},
	{"stego_member_roles", []string{"tenant_id", "person", "role"}},
	{"stego_members", []string{"person", "tenant_id", "added_at"}},
	{"stego_openings", []string{"tenant_id", "person", "key_digest", "opened_at"}},
	{"stego_recoveries", []string{"recovery_id", "tenant_id", "person", "digest", "maker"}},
	{"stego_release_identity", []string{"only_row", "release", "workers", "written_at"}},
	{"stego_share_invitations", []string{"invitation_id", "tenant_id", "digest", "entity", "row_id"}},
	{"stego_shares", []string{"tenant_id", "entity", "row_id", "person", "relation"}},
	{"stego_sign_in_changes", []string{"change_id", "changed_at", "change", "account_id", "sign_in_id"}},
	{"stego_sign_ins", []string{"issuer", "subject", "sign_in_id", "account_id", "attached_at"}},
	{"stego_tenants", []string{"tenant_id", "provisioned_at", "retired_at"}},
}

// publicFunctions are the names of the functions that the runtime of a release before made in the schema public.
var publicFunctions = []string{
	"audit_boundary_guard", "audit_create_partition", "audit_maintain", "audit_reject_change",
	"audit_sink_maintain", "authz_revocation_state", "authz_revocation_tuple_check",
	"idempotency_guest_close", "idempotency_guest_keys", "idempotency_keys_purge", "stego_accept", "stego_accept_to_row",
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
