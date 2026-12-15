package registry

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
)

// SlotError is a slot that stego registry declare-slot refuses: the component, the slot and the reason.
type SlotError struct {
	Component string
	Slot      string
	Reason    string
}

func (e *SlotError) Error() string {
	return fmt.Sprintf("stego registry declare-slot refuses the slot %s of the component %s: %s", e.Slot, e.Component, e.Reason)
}

// DeclaredSlot is a slot that stego registry declare-slot accepted: its entry in the component's declaration and the
// path of its contract in the checkout.
type DeclaredSlot struct {
	Component string
	Slot      SlotDefinition
	Contract  string
}

// DeclareSlot is the check and the write of stego registry declare-slot (ST-SUP-CMD10) in the registry checkout root.
// The component's component.yaml states the slot's entry, with its proto, phase and operations, and the generator's
// template data invokes it; DeclareSlot puts the contract at slots/<slot>.proto of the component's folder
// (Registry.checkSlots, ST-SUP-CMD10-H). It refuses a contract that holds no service (ST-SUP-INV11), a slot that
// component.yaml does not state, and a slot that the component's own generator never invokes, naming the slot and the
// component (ST-SUP-INV06, ST-SUP-UC08-R03). A contract that changes the one the slot holds must pass Buf's FILE
// breaking rules against the contract of the component's last release, run by the pinned Buf binary
// (slotContractFaults, ST-SUP-INV14, ST-SUP-UC08-R02); it refuses one that fails a rule, naming the slot and each
// rule, and refuses when the pinned buf is missing or not the pinned one. It writes through os.Root, refuses a
// symbolic link, loads the checkout again with the contract, and puts back the contract the slot held (or removes the
// new one) when the checkout does not load or a check refuses the slot, so a refused slot leaves the checkout as it
// was.
func DeclareSlot(root, component, slot string, contract []byte, generators map[string]gen.Generator) (*DeclaredSlot, error) {
	refuse := func(format string, args ...any) error {
		return &SlotError{Component: component, Slot: slot, Reason: fmt.Sprintf(format, args...)}
	}
	file := path.Join("slots", slot+".proto")
	if slot == "" || strings.ContainsAny(slot, `/\`) || strings.HasPrefix(slot, ".") || gen.ValidatePath(path.Join("components", component, file)) != nil {
		return nil, refuse("the slot name does not make a safe path components/%s/%s", component, file)
	}
	if !declaresService(contract) {
		return nil, refuse("the contract holds no service; a slot's contract is the protobuf service it declares")
	}
	checkout, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer checkout.Close()
	folder, err := checkout.OpenRoot(path.Join("components", component))
	if err != nil {
		return nil, refuse("the registry checkout holds no component folder components/%s", component)
	}
	defer folder.Close()
	declaration, err := folder.ReadFile("component.yaml")
	if err != nil {
		return nil, refuse("the component folder components/%s has no component.yaml that can be read: %v", component, err)
	}
	parsed, err := ParseComponentFromBytes(declaration, path.Join("components", component, "component.yaml"))
	if err != nil {
		return nil, refuse("%v", err)
	}
	index := slices.IndexFunc(parsed.Slots, func(s SlotDefinition) bool { return s.Name == slot })
	if index < 0 {
		return nil, refuse("components/%s/component.yaml states no slot %s; state its entry with its proto, phase and operations, and invoke it from the generator's template data, before the contract is declared", component, slot)
	}
	previous, err := folder.ReadFile(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, refuse("the contract components/%s/%s cannot be read: %v", component, file, err)
	}
	held := err == nil
	written := !held || !bytes.Equal(previous, contract)
	if written {
		if err := folder.MkdirAll("slots", 0o755); err != nil {
			return nil, err
		}
		slots, err := folder.OpenRoot("slots")
		if err != nil {
			return nil, err
		}
		err = replaceFile(slots, slot+".proto", contract)
		slots.Close()
		if err != nil {
			return nil, refuse("%v", err)
		}
	}
	restore := func(cause error) error {
		if written && held {
			slots, err := folder.OpenRoot("slots")
			if err == nil {
				err = replaceFile(slots, slot+".proto", previous)
				slots.Close()
			}
			if err != nil {
				return fmt.Errorf("%w; the contract components/%s/%s the slot held could not be put back: %v", cause, component, file, err)
			}
		} else if written {
			if err := folder.Remove(file); err != nil {
				return fmt.Errorf("%w; the contract components/%s/%s could not be removed: %v", cause, component, file, err)
			}
		}
		return cause
	}
	reg, err := LoadDirectories(root)
	if err != nil {
		return nil, restore(refuse("the registry checkout does not load with the slot: %v", err))
	}
	if err := slotInvoked(reg, component, slot, generators); err != nil {
		return nil, restore(refuse("%v", err))
	}
	if faults := slotContractFaults(reg, component, slot); len(faults) > 0 {
		return nil, restore(refuse("%s", strings.Join(faults, "; ")))
	}
	return &DeclaredSlot{Component: component, Slot: parsed.Slots[index], Contract: path.Join("components", component, file)}, nil
}

// slotInvoked refuses a slot that the component's own generator never invokes (deadSlots), and a component whose
// generator is not in this binary or does not declare what it reads, since then no check shows that the slot is
// invoked.
func slotInvoked(reg *Registry, name, slot string, generators map[string]gen.Generator) error {
	component := reg.Component(name)
	if component == nil {
		return fmt.Errorf("the registry checkout holds no component %s", name)
	}
	generator := generators[name]
	if generator == nil {
		return fmt.Errorf("this stego binary holds no generator for the component %s, so no check shows that it invokes the slot %s", name, slot)
	}
	declarer, ok := generator.(gen.ReadsDeclarer)
	if !ok {
		return fmt.Errorf("the generator of the component %s does not declare the slots it invokes, so no check shows that it invokes the slot %s", name, slot)
	}
	reads, err := declarer.Reads(reg.ComponentTemplates(name))
	if err != nil {
		return fmt.Errorf("the template data of the component %s does not parse: %v", name, err)
	}
	only := *component
	only.Slots = slices.DeleteFunc(slices.Clone(component.Slots), func(s SlotDefinition) bool { return s.Name != slot })
	if faults := deadSlots(&only, reads); len(faults) > 0 {
		return errors.New(strings.Join(faults, "; "))
	}
	return nil
}
