package files

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// place is one store outside the database that a setting names, with the permanent ID that the mark of the store holds.
// Each record names its store by this ID, never by its address or by a setting, so a store that gets another address
// keeps its files (ST-SUP-RP31-LC02).
type place struct {
	Outside
	mu sync.Mutex
	id string
}

// identify gives the ID that the mark of the store holds, or empty text for a store with no mark. It asks the store once.
func (p *place) identify(ctx context.Context) (string, error) {
	if id := p.known(); id != "" {
		return id, nil
	}
	found, _, err := readMark(ctx, p.Outside)
	if err != nil || found == nil {
		return "", err
	}
	p.learn(found.Store)
	return found.Store, nil
}

func (p *place) known() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.id
}

func (p *place) learn(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.id = id
}

// unmarked is a store with no mark of an owner. An object that is not in it says nothing: the file can be elsewhere.
type unmarked struct{ Outside }

// WithOutside gives the store that also reads the files in the stores outside. The name of each one is a word of the
// settings and of the health signals alone.
func (s *Store) WithOutside(outside ...Outside) (*Store, error) {
	out := &Store{ring: s.ring}
	for _, o := range outside {
		if o.Name() == InDatabase || o.Name() == "" || out.named(o.Name()) != nil {
			return nil, fmt.Errorf("files: %q is not the name of one more store", o.Name())
		}
		out.outside = append(out.outside, &place{Outside: o})
	}
	return out, nil
}

// named gives the store outside with the name of the settings, or nil.
func (s *Store) named(name string) *place {
	for _, p := range s.outside {
		if p.Name() == name {
			return p
		}
	}
	return nil
}

// at gives the store outside with the ID that a record names. It asks each store that did not tell its ID yet, so the
// caller holds no transaction. It fails with ErrOtherStore when none has this ID, and with ErrUnreachable when one that
// can have it does not answer. A store whose mark is gone is taken when it is the only one: its objects have random
// names, so one that is there is the right one.
func (s *Store) at(ctx context.Context, id string) (Outside, error) {
	for _, p := range s.outside {
		if p.known() == id {
			return p, nil
		}
	}
	var silent error
	var bare []Outside
	for _, p := range s.outside {
		if p.known() != "" {
			continue
		}
		switch found, err := p.identify(ctx); {
		case err != nil:
			silent = err
		case found == id:
			return p, nil
		case found == "":
			bare = append(bare, p)
		}
	}
	if silent != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, silent)
	}
	if len(bare) == 1 {
		return unmarked{bare[0]}, nil
	}
	return nil, ErrOtherStore
}

// lost tells whether err says that the object of a file is gone from the store o.
func lost(o Outside, err error) bool {
	_, bare := o.(unmarked)
	return errors.Is(err, ErrNoObject) && !bare
}
