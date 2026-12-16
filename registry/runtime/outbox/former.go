package outbox

// The step of a service's migration that replaces the queue table of the former outbox component (ST-SUP-RC18-OC30).
// It moved from the outbox package that the outbox component emitted into each service (ST-STD-RUNTIME-R05,
// 01a27760-0cb1).

// formerTable is the step that comes before the runtime migration in MigrationAfterFormer. A database that the
// outbox component of an earlier STEGO version served holds its own stego_outbox.messages, with no tenant_id, no
// state and no row-level security. Migration keeps a table that is there (CREATE TABLE IF NOT EXISTS) and then fails
// on its tenant_id index. This step drops that former table when it is empty, so Migration creates its own; when it
// still holds messages, it stops the migration, so no message is lost, and the former worker must deliver them
// first. It locks the former table (ACCESS EXCLUSIVE, in the transaction of the migration) before it checks for
// messages, so a writer of the former release that still runs cannot add a message between the check and the drop.
// A table of Migration has tenant_id, so the step leaves it.
const formerTable = `-- The queue table of the former outbox component, with no tenant_id, is replaced by the runtime's queue table.
DO $former$ BEGIN
	IF pg_catalog.to_regclass('stego_outbox.messages') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
		WHERE attrelid = pg_catalog.to_regclass('stego_outbox.messages') AND attname = 'tenant_id' AND NOT attisdropped) THEN
		-- A writer of the former release can still run: the lock waits for its transaction, and holds off its next
		-- insert, until this transaction ends, so the check below sees each message that the drop would lose.
		LOCK TABLE stego_outbox.messages IN ACCESS EXCLUSIVE MODE;
		IF EXISTS (SELECT 1 FROM stego_outbox.messages) THEN
			RAISE EXCEPTION 'outbox: stego_outbox.messages holds messages of the former outbox component'
				USING HINT = 'deliver them with the former outbox worker until the table is empty, then run this migration again';
		END IF;
		DROP TABLE stego_outbox.messages;
	END IF;
END $former$;

`

// MigrationAfterFormer returns the statements of Migration for relayRole, runtimeRole and workerRole after the step
// that replaces the queue table of the former outbox component: it drops that table, which has no tenant_id, when it
// is empty, and stops the migration with an error that names it when it holds messages. The owner role runs the text
// in the migration job, in one transaction. It refuses the roles that Migration refuses.
func MigrationAfterFormer(relayRole, runtimeRole, workerRole string) (string, error) {
	text, err := Migration(relayRole, runtimeRole, workerRole)
	if err != nil {
		return "", err
	}
	return formerTable + text, nil
}
