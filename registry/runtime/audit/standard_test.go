package audit

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
	"testing"
)

// The proof of ST-STD-TXN-R07 (a hash chain over redacted records, anchored outside) on one database of the local
// PostgreSQL server with the audit DDL: each part of the rule in one test.

func TestAuditChainStandard(t *testing.T) {
	t.Run("ST-STD-TXN-R07-T01 Each audit row chains a hash over its redacted record, keeps no pii value or secret, and the anchor job publishes the head and the count that find a truncation", func(t *testing.T) {
		f := newPG(t)
		w := f.writer()
		const piiValue, secretValue = "alice@example.com", "tok-SECRET-4711"
		fields := Fields{"email": PII, "api_token": Secret, "plan": Plain}
		var stored []Event
		for i, plan := range []string{"free", "pro", "team"} {
			e := sampleEvent("t1", "update")
			e.RequestID = fmt.Sprintf("r-chain-%d", i)
			before := map[string]any{"email": piiValue, "api_token": secretValue, "plan": "trial"}
			after := map[string]any{"email": piiValue + ".new", "api_token": secretValue + "-2", "plan": plan}
			if err := e.SetStates(Settings{Level: LevelChange, PII: PIIKeep}, fields, before, after); err != nil {
				t.Fatal(err)
			}
			tx := f.begin("t1")
			rows, err := w.Record(f.ctx, tx, f.tn("t1"), []Event{e})
			if err != nil {
				t.Fatal(err)
			}
			if err := f.commit(tx, "t1"); err != nil {
				t.Fatal(err)
			}
			stored = append(stored, rows...)
		}

		// Part 1: each row carries prev_hash, the hash of the row before it (32 zero bytes for the first), and hash,
		// SHA-256 over its canonical redacted record and its prev_hash, as the table holds them.
		prev := ZeroHash()
		for i, e := range stored {
			var prevHash, hash []byte
			if err := f.inTx(f.owner, "t1", func(tx *sql.Tx) error {
				return tx.QueryRowContext(f.ctx, "SELECT prev_hash, hash FROM "+RecordSchema+"."+EventsTable+" WHERE id = $1", e.ID.String()).Scan(&prevHash, &hash)
			}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(prevHash, prev) {
				t.Errorf("row %d has the prev_hash %x, want %x", i+1, prevHash, prev)
			}
			record, err := CanonicalRecord(e)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(append(append([]byte(nil), record...), prevHash...))
			if !bytes.Equal(hash, sum[:]) || !bytes.Equal(hash, e.Hash) {
				t.Errorf("row %d has the hash %x, want SHA-256 over its canonical record and prev_hash, %x", i+1, hash, sum)
			}
			// Part 2: the record that is hashed is the redacted one: the pii value is the marker and the secret is gone.
			if strings.Contains(string(record), piiValue) || strings.Contains(string(record), secretValue) || strings.Contains(string(record), "api_token") {
				t.Errorf("the canonical record of row %d holds a pii value or a secret field: %s", i+1, record)
			}
			if !strings.Contains(string(record), RedactionMarker) {
				t.Errorf("the canonical record of row %d does not hold the redaction marker of the pii field: %s", i+1, record)
			}
			prev = hash
		}

		// Part 2, as stored: no column of any row holds the pii value, the secret value or the secret field's name,
		// though audit.pii is keep.
		var text string
		if err := f.inTx(f.owner, "t1", func(tx *sql.Tx) error {
			return tx.QueryRowContext(f.ctx, "SELECT string_agg(row_to_json(e)::text, ' ') FROM "+RecordSchema+"."+EventsTable+" e").Scan(&text)
		}); err != nil {
			t.Fatal(err)
		}
		for _, held := range []string{piiValue, secretValue, "api_token"} {
			if strings.Contains(text, held) {
				t.Errorf("the audit table holds %q: %s", held, text)
			}
		}
		if got := f.verify("t1", nil); len(got) != 0 {
			t.Fatalf("the verifier finds %v on the untouched chain, want nothing", got)
		}

		// Part 3: the anchor job publishes the chain head and the row count to the sink. A chain alone does not
		// find a truncation; the anchor does.
		sink := f.publishAnchor("t1")
		anchors := sink.of("t1")
		if len(anchors) != 1 || anchors[0].Kind != AnchorPeriodic || anchors[0].Count != int64(len(stored)) || !bytes.Equal(anchors[0].Head, stored[len(stored)-1].Hash) {
			t.Fatalf("the sink holds the anchors %+v, want one periodic anchor with the head %x and the count %d", anchors, stored[len(stored)-1].Hash, len(stored))
		}
		f.tamper("t1", "DELETE FROM "+RecordSchema+"."+EventsTable+" WHERE seq = $1", int64(len(stored)))
		if got := f.verify("t1", nil); len(got) != 0 {
			t.Fatalf("the chain walk alone finds %v after the last row was cut, want nothing: the rule asks for the anchor because of this", got)
		}
		if got := f.verify("t1", anchors); !hasFinding(got, Finding{Kind: FindingTruncated, Anchored: int64(len(stored)), Found: int64(len(stored) - 1)}) {
			t.Fatalf("the verifier with the anchor finds %v, want the truncation from %d to %d rows", got, len(stored), len(stored)-1)
		}
	})
}
