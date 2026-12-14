package registry

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// Withdrawal is a component that stego registry retire removes from the active registry (ST-SUP-CMD06): the
// component with its stage and sunset, and each recorded service that uses it among the checkouts the run was given
// (ST-SUP-RM03), so that each consumer is told (ST-SUP-UC12-R01).
type Withdrawal struct {
	Component string
	Stage     types.Stage
	Sunset    string
	Consumers []ServiceUse
}

// Withdraw is the check of stego registry retire (ST-SUP-CMD06, ST-SUP-UC12): the component name of the loaded
// registry checkout leaves the active registry. Only a component that did not graduate or that reached its sunset is
// withdrawn, so it refuses a ga component, and it refuses a component that an archetype or a mixin of the checkout
// still names, naming each. consumers is the component consumers value of the run (ST-SUP-RM03-RD); the withdrawal
// names every recorded use of the component it holds. It writes nothing; the caller removes the folder with
// WriteWithdrawal.
func Withdraw(reg *Registry, name string, consumers *ConsumersReader) (*Withdrawal, error) {
	component := reg.Component(name)
	if component == nil {
		return nil, fmt.Errorf("the registry checkout holds no component %s", name)
	}
	if component.Stage == types.StageGA {
		return nil, fmt.Errorf("the component %s is ga; only a component that did not graduate or that reached its sunset is retired", name)
	}
	var users []string
	for _, archetypeName := range slices.Sorted(maps.Keys(reg.archetypes)) {
		archetype := reg.archetypes[archetypeName]
		if slices.Contains(archetype.Components, name) || archetype.DefaultAuth == name || slices.Contains(slices.Collect(maps.Values(archetype.Bindings)), name) {
			users = append(users, "the archetype "+archetypeName)
		}
	}
	for _, mixinName := range slices.Sorted(maps.Keys(reg.mixins)) {
		if slices.Contains(reg.mixins[mixinName].AddsComponents, name) {
			users = append(users, "the mixin "+mixinName)
		}
	}
	if len(users) > 0 {
		return nil, fmt.Errorf("the component %s is still named by %s; remove it there first", name, strings.Join(users, ", "))
	}
	return &Withdrawal{Component: name, Stage: component.Stage, Sunset: component.Sunset, Consumers: ListConsumers(consumers, name)}, nil
}

// WriteWithdrawal removes the folder components/<name>/ of the withdrawn component from the registry checkout root
// through os.Root, refusing a symbolic link in it, and makes no commit, so the removal is a change the platform team
// reviews. It then loads the checkout again and checks that it no longer holds the component. When the checkout does
// not load, it writes every removed file back with its mode and gives the reason, so a refused withdrawal leaves the
// checkout as it was.
func WriteWithdrawal(root string, withdrawal *Withdrawal) error {
	tree, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer tree.Close()
	folder := path.Join("components", withdrawal.Component)
	type kept struct {
		data []byte
		mode fs.FileMode
	}
	files := map[string]kept{}
	var folders []string
	err = fs.WalkDir(tree.FS(), folder, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case entry.IsDir():
			folders = append(folders, name)
		case entry.Type().IsRegular():
			data, err := tree.ReadFile(name)
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			files[name] = kept{data: data, mode: info.Mode().Perm()}
		default:
			return fmt.Errorf("%s is not a regular file or a folder (a symbolic link is refused); the component is not retired", name)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := tree.RemoveAll(folder); err != nil {
		return err
	}
	reloaded, err := LoadDirectories(root)
	if err == nil && reloaded.Component(withdrawal.Component) != nil {
		err = fmt.Errorf("the checkout still holds the component %s after its folder was removed", withdrawal.Component)
	}
	if err == nil {
		return nil
	}
	var restore []error
	for _, name := range folders {
		if mkdir := tree.MkdirAll(name, 0o755); mkdir != nil {
			restore = append(restore, mkdir)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if write := tree.WriteFile(name, files[name].data, files[name].mode); write != nil {
			restore = append(restore, write)
		}
	}
	if len(restore) > 0 {
		return fmt.Errorf("the checkout does not load without the component %s (%v), and %s could not be put back: %w", withdrawal.Component, err, folder, errors.Join(restore...))
	}
	return fmt.Errorf("the checkout does not load without the component %s, so %s is left as it was: %w", withdrawal.Component, folder, err)
}
