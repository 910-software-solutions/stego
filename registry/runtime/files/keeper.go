package files

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/lease"
)

// The mark of the owner of a store outside the database (ST-SUP-RP31-LC05). The store and the database of the service
// hold the same mark: the ID of the installation and a beat, which the owner changes every beatEvery. A copy of the
// database holds the mark of its time, so it is told apart in three ways:
//
//   - it is another database (stego_files.cluster: the system identifier of the server, and the OIDs of the database and
//     of the table), as after a restore from a dump: it holds the mark no more, at once;
//   - it runs in a server that started at another time, as each copy does, and as the live database does after a restart
//     or a failover: it holds the mark no more for beatGrace, and then only when nobody changed the beat in that time;
//   - the beat in the store is another one, because the live service went on: it holds the mark no more.
//
// What stays open, and the docs say so: a copy of the files of the database server, with the settings of the live
// store, that starts while the live service does not run for beatGrace.
const (
	beatEvery = 10 * time.Minute
	beatHolds = 30 * time.Minute
	beatGrace = time.Hour
)

// NoMark is what TakeOver names for a store that has objects and no mark.
const NoMark = "none"

// NotHeldError tells that this installation must not write to the store or remove from it: it only reads. Reason tells
// why, and Mark is the mark that the store holds, which an operator names to take the store over, or NoMark. Waits is
// true while the installation only waits after a start of its database server.
type NotHeldError struct {
	Store, Reason, Mark string
	Waits               bool
}

func (e *NotHeldError) Error() string {
	if e.Waits {
		return "files: the store " + e.Store + " is only read for now: " + e.Reason
	}
	return "files: the store " + e.Store + " is only read: " + e.Reason + "; to take it over, name its mark " + e.Mark
}

// Keeper holds the mark of one store for this installation. One process uses it, under the lease of the controller.
type Keeper struct {
	outside  Outside
	db       *sql.DB
	takeOver string

	beatEvery, grace time.Duration
}

// NewKeeper makes the keeper of the store outside. takeOver is the mark of the store that an operator names to take the
// store over from another installation, or empty (ST-SUP-RP31-LC05). It does nothing any more once this installation
// took the store, because the store then has another mark.
func NewKeeper(db *sql.DB, outside Outside, takeOver string) *Keeper {
	return &Keeper{outside: outside, db: db, takeOver: takeOver, beatEvery: beatEvery, grace: beatGrace}
}

// mark is the object MarkName.
type mark struct {
	Installation string `json:"installation"`
	Beat         string `json:"beat"`
}

// storeState is the row of one store.
type storeState struct {
	installation, beat, nextBeat string
	sameCluster, sameStart       bool
	armedFor, beatAge, sweptAge  time.Duration
	armed, beating, swept        bool
	waiting                      int64
}

// held tells whether the installation holds the store now, as its database alone says it.
func (s storeState) held() bool {
	return s.installation != "" && s.sameCluster && s.sameStart && !s.armed && s.beating && s.beatAge < beatHolds
}

func readState(ctx context.Context, tx Tx, store string) (storeState, error) {
	var s storeState
	var installation, beat, next sql.NullString
	var armed, beatAge, swept sql.NullFloat64
	err := tx.QueryRowContext(ctx, `SELECT installation, beat, next_beat, same_cluster, same_start, armed_for, beat_age, swept_age, waiting FROM stego_files.store_read($1)`, store).
		Scan(&installation, &beat, &next, &s.sameCluster, &s.sameStart, &armed, &beatAge, &swept, &s.waiting)
	if errors.Is(err, sql.ErrNoRows) {
		return storeState{}, nil
	}
	if err != nil {
		return storeState{}, fmt.Errorf("files: read the state of the store %s: %w", store, err)
	}
	seconds := func(v sql.NullFloat64) time.Duration { return time.Duration(v.Float64 * float64(time.Second)) }
	s.installation, s.beat, s.nextBeat = installation.String, beat.String, next.String
	s.armed, s.beating, s.swept = armed.Valid, beatAge.Valid, swept.Valid
	s.armedFor, s.beatAge, s.sweptAge = seconds(armed), seconds(beatAge), seconds(swept)
	return s, nil
}

// Holds gives a *NotHeldError unless this installation holds the store by its last beat. It asks its database alone, so
// a copy of the database holds nothing from its first second.
func Holds(ctx context.Context, tx Tx, store string) error {
	state, err := readState(ctx, tx, store)
	if err == nil && !state.held() {
		return &NotHeldError{Store: store, Reason: "this installation does not hold the mark of the store now", Waits: true}
	}
	return err
}

func (k *Keeper) write(ctx context.Context, held *lease.Held, step string, id, beat any, waiting int64) error {
	return held.WithToken(ctx, func(ctx context.Context, tx *sql.Tx, _ int64) error {
		_, err := tx.ExecContext(ctx, `SELECT stego_files.store_write($1, $2, $3::uuid, $4::uuid, $5)`, k.outside.Name(), step, id, beat, waiting)
		return err
	})
}

// Hold makes, checks and renews the mark. It gives a *NotHeldError when this installation does not hold the store, and
// another error when the store or the database does not answer: then the installation holds the store until its last beat
// is beatHolds old. The caller asks it before each file that it writes or removes, and it asks the store only when a
// beat is due.
func (k *Keeper) Hold(ctx context.Context, held *lease.Held) error {
	state, err := readState(ctx, k.db, k.outside.Name())
	if err != nil {
		return err
	}
	if state.held() && state.beatAge < k.beatEvery {
		return nil
	}
	found, tag, err := k.read(ctx)
	if err != nil {
		return err
	}
	ours := found != nil && state.installation != "" && found.Installation == state.installation && found.Beat != "" && (found.Beat == state.beat || found.Beat == state.nextBeat)
	refuse := func(waits bool, reason string) error {
		out := &NotHeldError{Store: k.outside.Name(), Reason: reason, Mark: NoMark, Waits: waits}
		if found != nil {
			out.Mark = found.Installation
		}
		if !waits && k.takeOver != "" && k.takeOver == out.Mark {
			return k.claim(ctx, held, tag)
		}
		if state.beating {
			if err := k.write(ctx, held, "lost", nil, nil, 0); err != nil {
				return err
			}
		}
		return out
	}
	switch {
	case found == nil && (state.installation == "" || state.sameCluster && state.beat == ""):
		// Nobody marked the store, and this database never held it: a new store, or a claim that stopped in the middle.
		some, _, err := k.outside.List(ctx, ObjectPrefix, "")
		if err != nil {
			return err
		}
		if len(some) > 0 {
			return refuse(false, "it holds objects and no mark of an owner")
		}
		return k.claim(ctx, held, "")
	case state.installation == "":
		return refuse(false, "another installation owns it")
	case !state.sameCluster:
		return refuse(false, "this database is a restored copy, or its server was replaced")
	case found == nil:
		return refuse(false, "the mark of its owner is gone")
	case !ours:
		return refuse(false, "another installation went on with it, so this database is a copy, or the store was taken over")
	case !state.sameStart:
		if err := k.write(ctx, held, "arm", nil, nil, 0); err != nil {
			return err
		}
		return refuse(true, "the database server started again, and for "+k.grace.String()+" it can be a copy")
	case state.armed && state.armedFor < k.grace:
		return refuse(true, "the database server started again, and for "+k.grace.String()+" it can be a copy")
	}
	if found.Beat == state.nextBeat {
		// The write of this beat ended with no answer: it holds now, before the next one replaces it.
		if err := k.write(ctx, held, "beat", nil, found.Beat, 0); err != nil {
			return err
		}
	}
	next := uuid.NewString()
	if err := k.write(ctx, held, "next", nil, next, 0); err != nil {
		return err
	}
	return k.beat(ctx, held, mark{Installation: state.installation, Beat: next}, tag)
}

// claim makes this installation the owner, over the mark with the tag, or of a store with no mark.
func (k *Keeper) claim(ctx context.Context, held *lease.Held, tag string) error {
	m := mark{Installation: uuid.NewString(), Beat: uuid.NewString()}
	if err := k.write(ctx, held, "claim", m.Installation, m.Beat, 0); err != nil {
		return err
	}
	return k.beat(ctx, held, m, tag)
}

// beat writes the mark, whose beat the database holds as the next one, reads it back, because a store can take a
// condition of a write and not apply it, and then sets the beat in the database.
func (k *Keeper) beat(ctx context.Context, held *lease.Held, m mark, tag string) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := k.outside.WriteMark(ctx, MarkName, data, tag); err != nil && !errors.Is(err, ErrChanged) {
		return err
	}
	found, _, err := k.read(ctx)
	if err != nil {
		return err
	}
	if found == nil || *found != m {
		out := &NotHeldError{Store: k.outside.Name(), Reason: "another installation wrote its mark at the same time", Mark: NoMark}
		if found != nil {
			out.Mark = found.Installation
		}
		return errors.Join(out, k.write(ctx, held, "lost", nil, nil, 0))
	}
	return k.write(ctx, held, "beat", nil, m.Beat, 0)
}

// read reads the mark of the store: nil for a store with none. A mark of another form is one of another owner.
func (k *Keeper) read(ctx context.Context) (*mark, string, error) {
	data, tag, err := k.outside.ReadMark(ctx, MarkName)
	if errors.Is(err, ErrNoObject) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	m := &mark{}
	if json.Unmarshal(data, m) != nil || uuid.Validate(m.Installation) != nil {
		return &mark{Installation: "unknown"}, tag, nil
	}
	return m, tag, nil
}
