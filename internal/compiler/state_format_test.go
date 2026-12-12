package compiler

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
	"gopkg.in/yaml.v3"
)

// completeApplied fills, in a record that a test writes by hand, the parts that every compiler since format version
// 3 records and decodeState requires (ST-GEN-UC09-R04): an input manifest that agrees with the service hash and the
// registry reference, a generated file, the archetype rest-crud 3.0.0 with no runtime pin, and a component digest
// for each component. A part the test gives is kept. The values stand for no particular apply.
func completeApplied(a *AppliedState) {
	if !isFileDigest(a.ServiceHash) {
		a.ServiceHash = HashBytes([]byte(a.ServiceHash))
	}
	if a.Inputs == nil {
		if a.RegistrySHA == "" {
			a.RegistrySHA = "r1"
		}
		m := &InputManifest{Version: 1, Options: InputOptions{ModuleName: "example.com/record", GoVersion: "1.26.12", OutputDir: "out", RegistryRef: a.RegistrySHA},
			Files: map[string]InputFile{"service.yaml": {Exists: true, SHA256: a.ServiceHash, Mode: 0o644}, "go.mod": {}, "go.sum": {}, ".stego/config.yaml": {}}}
		m.SHA256 = m.digest()
		a.Inputs = m
	}
	if len(a.Files) == 0 {
		a.Files = map[string]string{"main.go": HashBytes([]byte("package main\n"))}
	}
	if a.Archetype == nil {
		a.Archetype = &ArchetypeState{Name: "rest-crud", Version: "3.0.0"}
	}
	for name, component := range a.Components {
		if component.SHA == "" {
			component.SHA = HashBytes([]byte(name))
			a.Components[name] = component
		}
	}
}

// completeRecord gives a record that a test wrote by hand, of any format version, with the parts of completeApplied,
// in the same format version and with no digest line.
func completeRecord(t *testing.T, record []byte) []byte {
	t.Helper()
	var state State
	if err := yaml.Unmarshal(record, &state); err != nil {
		t.Fatal(err)
	}
	if state.LastApplied == nil {
		t.Fatal("the record records no apply")
	}
	completeApplied(state.LastApplied)
	data, err := yaml.Marshal(&state)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// asLegacyRecord gives a record that the compiler wrote, as a record of format version 0 or another version before 7:
// without its format version line and its digest line, and with the version given when it is not 0.
func asLegacyRecord(record []byte, version int) []byte {
	if i := bytes.LastIndex(record, []byte("\n"+recordDigestKey)); i >= 0 {
		record = record[:i+1]
	}
	record = bytes.Replace(record, []byte(fmt.Sprintf("format_version: %d\n", StateFormatVersion)), nil, 1)
	if version != 0 {
		record = append([]byte(fmt.Sprintf("format_version: %d\n", version)), record...)
	}
	return record
}

func TestStateFormatRejectsUnsupportedVersionsBeforeWrites(t *testing.T) {
	t.Run("ST-GEN-INV25-T a record of an unsupported format version is refused before any write", func(t *testing.T) {
		for _, value := range []string{"-1", "8", "999999999999999999999999", "null", "1.0", "true", "\"1\"", "[1]"} {
			t.Run(value, func(t *testing.T) {
				if _, err := decodeState([]byte("format_version: "+value+"\n"), "state.yaml"); err == nil {
					t.Fatal("invalid state version was accepted")
				}
			})
		}
		for _, version := range []int{-1, 8} {
			path := filepath.Join(t.TempDir(), "absent", "state.yaml")
			if err := SaveState(path, &State{FormatVersion: version}); err == nil {
				t.Fatal("unsupported state was saved")
			}
			if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
				t.Fatal("rejected state created a directory", err)
			}
		}
	})
}

func TestStateFormatLegacyReadAndSave(t *testing.T) {
	t.Run("ST-GEN-INV25-T a record of an older format is read and saved in the current format", func(t *testing.T) {
		for _, prefix := range []string{"", "format_version: 0\n", "format_version: 1\n", "format_version: 2\n", "format_version: 3\n", "format_version: 4\n", "format_version: 5\n", "format_version: 6\n"} {
			prefix := prefix
			t.Run(fmt.Sprintf("prefix-%q", prefix), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "state.yaml")
				// The hash of a file in a record is a SHA-256 digest in every format version.
				digest := HashBytes([]byte("main"))
				original := completeRecord(t, []byte(prefix+"last_applied:\n  service_hash: original\n  files: {main.go: "+digest+"}\n"))
				if err := os.WriteFile(path, original, 0600); err != nil {
					t.Fatal(err)
				}
				state, err := LoadState(path)
				if err != nil {
					t.Fatal(err)
				}
				before := state.FormatVersion
				unchanged, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(unchanged, original) {
					t.Fatal("read changed state", err)
				}
				if err := SaveState(path, state); err != nil {
					t.Fatal(err)
				}
				if state.FormatVersion != before {
					t.Fatal("save changed caller state")
				}
				current, err := LoadState(path)
				if err != nil {
					t.Fatal(err)
				}
				if current.FormatVersion != StateFormatVersion || current.LastApplied.ServiceHash != HashBytes([]byte("original")) || current.LastApplied.Files["main.go"] != digest {
					t.Fatal("save did not preserve legacy records")
				}
			})
		}
	})
}

// A record of format version 4 held the data path of its run; the compiler drops the key when it reads the record,
// whatever its value, and the next save writes format version 7 without it (ST-SUP-RC20-OC39). Any other version
// with the key is refused as an unknown field.
func TestStateFormatDropsTheDataPathOfVersion4(t *testing.T) {
	t.Run("ST-GEN-INV25-T the data path of a format version 4 record is dropped, and another version with it is refused", func(t *testing.T) {
		for _, value := range []string{"runtime", "store"} {
			path := filepath.Join(t.TempDir(), "state.yaml")
			record := completeRecord(t, []byte("format_version: 4\nlast_applied:\n  service_hash: original\n"))
			record = bytes.Replace(record, []byte("last_applied:\n"), []byte("last_applied:\n    data_path: "+value+"\n"), 1)
			if err := os.WriteFile(path, record, 0600); err != nil {
				t.Fatal(err)
			}
			state, err := LoadState(path)
			if err != nil {
				t.Fatalf("the record of format version 4 with data_path %s is refused: %v", value, err)
			}
			if err := SaveState(path, state); err != nil {
				t.Fatal(err)
			}
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(saved, []byte("data_path")) || !bytes.Contains(saved, []byte("format_version: 7\n")) || !bytes.Contains(saved, []byte("service_hash: "+HashBytes([]byte("original")))) {
				t.Fatalf("the saved record keeps the data path or loses a field:\n%s", saved)
			}
		}
		// The strict reader sees the whole record before the key goes: a second document and a value other than
		// runtime or store are refused.
		for name, record := range map[string]string{
			"a second document": "format_version: 4\nlast_applied:\n  service_hash: original\n  data_path: runtime\n---\nformat_version: 4\n",
			"a bogus data path": "format_version: 4\nlast_applied:\n  service_hash: original\n  data_path: bogus\n",
			"an alias":          "format_version: 4\nlast_applied: &a\n  service_hash: original\n  data_path: runtime\nother: *a\n",
		} {
			if _, err := decodeState([]byte(record), "state.yaml"); err == nil {
				t.Errorf("a record of format version 4 with %s was accepted", name)
			}
		}
		for _, version := range []string{"3", "5"} {
			if _, err := decodeState([]byte("format_version: "+version+"\nlast_applied:\n  service_hash: original\n  data_path: runtime\n"), "state.yaml"); err == nil {
				t.Fatalf("a record of format version %s with a data path was accepted", version)
			}
		}
	})
}

func TestStateFormatUpgradeUsesRecoveryJournal(t *testing.T) {
	t.Run("ST-GEN-INV25-T the upgrade of an older record goes through the recovery journal", func(t *testing.T) {
		input := snapshotTestInput(t)
		applyInitialSnapshot(t, input)
		applyInitialSnapshot(t, input)
		path := filepath.Join(input.ProjectDir, ".stego/state.yaml")
		current, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		legacy := asLegacyRecord(current, 0)
		if bytes.Equal(legacy, current) || bytes.HasPrefix(legacy, []byte("format_version")) {
			t.Fatal("new state has no format version")
		}
		if err := os.WriteFile(path, legacy, 0600); err != nil {
			t.Fatal(err)
		}
		plan, err := Reconcile(input)
		if err != nil {
			t.Fatal(err)
		}
		if !plan.StateChanged || !plan.HasChanges() {
			t.Fatal("legacy upgrade is absent from the plan")
		}
		for _, file := range plan.Files {
			if file.Action != ActionUnchanged {
				t.Fatal("format upgrade changes generated files", file.Path)
			}
		}
		prepareInterruptedApply(t, input, "prepared")
		unchanged, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(unchanged, legacy) {
			t.Fatal("journal preparation changed legacy state", err)
		}
		if err := Recover(input.ProjectDir); err != nil {
			t.Fatal(err)
		}
		restored, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(restored, current) {
			t.Fatal("recovery did not save the current state", err)
		}
		plan, err = Reconcile(input)
		if err != nil || plan.HasChanges() {
			t.Fatal("repeated plan has changes after upgrade", err)
		}
	})
}

func TestStateFormatRecoveryPreservesLegacyAndRejectsFutureRecords(t *testing.T) {
	t.Run("ST-GEN-INV25-T recovery keeps an older journal and refuses a record of a later format", func(t *testing.T) {
		for _, version := range []int{0, 8} {
			t.Run(fmt.Sprint(version), func(t *testing.T) {
				input := transactionInput(t)
				prepareInterruptedApply(t, input, "prepared")
				path := filepath.Join(input.ProjectDir, transactionPath)
				original, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var tx transaction
				if err := parser.DecodeStrictWithLimit(original, path, &tx, maxTransactionBytes); err != nil {
					t.Fatal(err)
				}
				op := &tx.Operations[len(tx.Operations)-1]
				data, err := base64.StdEncoding.DecodeString(op.Data)
				if err != nil {
					t.Fatal(err)
				}
				data = asLegacyRecord(data, version)
				op.Data = base64.StdEncoding.EncodeToString(data)
				op.After.Hash = HashBytes(data)
				modified, err := yaml.Marshal(&tx)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, modified, 0600); err != nil {
					t.Fatal(err)
				}
				outputPath := filepath.Join(input.ProjectDir, "out/internal/api/a.go")
				before, err := os.ReadFile(outputPath)
				if err != nil {
					t.Fatal(err)
				}
				err = Recover(input.ProjectDir)
				if version == 0 {
					if err != nil {
						t.Fatal(err)
					}
					actual, err := os.ReadFile(filepath.Join(input.ProjectDir, ".stego/state.yaml"))
					if err != nil || !bytes.Equal(actual, data) {
						t.Fatal("recovery changed legacy journal bytes", err)
					}
					plan, err := Reconcile(input)
					if err != nil || !plan.StateChanged {
						t.Fatal("legacy journal recovery did not retain the later upgrade", err)
					}
				} else {
					if err == nil {
						t.Fatal("future state was recovered")
					}
					actual, err := os.ReadFile(outputPath)
					if err != nil || !bytes.Equal(actual, before) {
						t.Fatal("future state changed output", err)
					}
					retained, err := os.ReadFile(path)
					if err != nil || !bytes.Equal(retained, modified) {
						t.Fatal("rejected journal was not retained", err)
					}
				}
			})
		}
	})
}
