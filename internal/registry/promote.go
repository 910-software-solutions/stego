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
	"time"

	"github.com/910-software-solutions/stego/internal/types"
)

// Promotion is the copy of a component that stego registry promote writes into a checkout of the common registry
// (ST-SUP-CMD12): each input file of the component's folder in the local registry, by its path in the registry,
// byte for byte, except component.yaml, whose stage is alpha and whose sunset is Sunset (ST-SUP-UC06-R01, R02).
type Promotion struct {
	Component string
	// Source is the registry source that holds the component in the active registry.
	Source string
	// LocalStage is the stage of the component in the local registry.
	LocalStage types.Stage
	Sunset     string
	Files      map[string][]byte
	// Skipped are the files of the component's folder in the local registry that are no registry input (such as a
	// README.md), by their path in the registry: the registry neither reads nor digests them, so they are not copied
	// and the caller names them (sec-82 G5).
	Skipped []string
}

// Promote gives the promotion of the component name of the active registry into the common registry checkout
// target (ST-SUP-CMD12-H). It refuses a component that the active registry does not hold or that its common
// registry supplies, and a name that the checkout already holds, as a component or as a folder. The copy enters at
// alpha (ST-SUP-UC06-R02); its sunset is the one given, or else the local sunset, and it must come after today: a
// component that is ga in its local registry has no sunset, so its promotion needs one given (ST-SUP-Q248). Promote
// writes nothing; the caller writes the files into the checkout and makes no commit (ST-SUP-UC06-R03).
func Promote(active, target *Registry, name, sunset string, today time.Time) (*Promotion, error) {
	component := active.Component(name)
	if component == nil {
		return nil, fmt.Errorf("the active registry holds no component %s to promote", name)
	}
	source, ok := active.componentSource[name]
	if !ok || source >= len(active.captured) {
		return nil, fmt.Errorf("the component %s has no registry source in the active registry", name)
	}
	if TrustOf(source) == TrustCommon {
		return nil, fmt.Errorf("the component %s is supplied by the common registry %s already; promote takes a component of a local registry", name, active.loaded[source].Name)
	}
	folder := path.Join("components", name)
	if target.Component(name) != nil || target.hasFolder(folder) {
		return nil, fmt.Errorf("the common registry checkout holds a component named %s already (%s); a promoted component takes a name the common registry does not hold", name, folder)
	}
	if sunset == "" && component.Stage != types.StageGA {
		sunset = component.Sunset
	}
	if sunset == "" {
		return nil, fmt.Errorf("the component %s is %s in its local registry and states no sunset date; a promoted component enters at alpha, which states the date it stops working: give it with --sunset YYYY-MM-DD", name, component.Stage)
	}
	date, err := time.Parse(sunsetLayout, sunset)
	if err != nil {
		return nil, fmt.Errorf("the sunset date %q of the promoted component %s is not a date of the form 2006-01-02", sunset, name)
	}
	if !date.After(today.UTC().Truncate(24 * time.Hour)) {
		return nil, fmt.Errorf("the sunset date %s of the promoted component %s is not after today; give a later date with --sunset", sunset, name)
	}
	promotion := &Promotion{Component: name, Source: active.loaded[source].Name, LocalStage: component.Stage, Sunset: sunset, Files: map[string][]byte{}}
	for file, record := range active.captured[source].files {
		if strings.HasPrefix(file, folder+"/") {
			promotion.Files[file] = slices.Clone(record.data)
		}
	}
	if dir := active.loaded[source].Dir; dir != "" {
		_ = fs.WalkDir(os.DirFS(dir), folder, func(file string, entry fs.DirEntry, err error) error {
			if err == nil && entry.Type().IsRegular() {
				if _, copied := promotion.Files[file]; !copied {
					promotion.Skipped = append(promotion.Skipped, file)
				}
			}
			return nil
		})
	}
	definition := path.Join(folder, "component.yaml")
	text, err := stagedDeclaration(promotion.Files[definition], types.StageAlpha, sunset)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", definition, err)
	}
	promotion.Files[definition] = text
	return promotion, nil
}

// WritePromotion writes the files of a promotion into the checkout root through os.Root, in a component folder
// that did not exist under the checkout's components folder, which must exist (sec-82 G1), and loads the checkout
// again. When the checkout does not load with the copy at alpha, or the component digest of the copy as loaded from
// the checkout (digest, compiler.ComponentDigest) is not want, the digest in the local registry (sec-82 G4), it
// removes the folder again and gives the reason, so a refused promotion leaves the checkout as it was. It makes no
// commit and writes nothing else (ST-SUP-UC06-R03).
func WritePromotion(root string, promotion *Promotion, digest func(files map[string][]byte, name string) (string, error), want string) error {
	tree, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer tree.Close()
	if info, err := tree.Lstat("components"); err != nil || !info.IsDir() {
		return fmt.Errorf("the checkout %s holds no components folder, so it is no checkout of a common registry; the promotion is not written", root)
	}
	folder := path.Join("components", promotion.Component)
	if _, err := tree.Lstat(folder); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the checkout holds %s already; the promotion is not written", folder)
	}
	written := func() error {
		for _, file := range slices.Sorted(maps.Keys(promotion.Files)) {
			if err := tree.MkdirAll(path.Dir(file), 0o755); err != nil {
				return err
			}
			if err := tree.WriteFile(file, promotion.Files[file], 0o644); err != nil {
				return err
			}
		}
		reloaded, err := LoadDirectories(root)
		if err != nil {
			return err
		}
		if copied := reloaded.Component(promotion.Component); copied == nil || copied.Stage != types.StageAlpha || copied.Sunset != promotion.Sunset {
			return fmt.Errorf("the component %s is not at alpha with the sunset %s after the write", promotion.Component, promotion.Sunset)
		}
		got, err := digest(reloaded.InputFiles(), promotion.Component)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("the copy of the component %s in the checkout has the digest %s, not its digest %s in the local registry", promotion.Component, got, want)
		}
		return nil
	}()
	if written != nil {
		if err := tree.RemoveAll(folder); err != nil {
			return fmt.Errorf("the checkout does not load with the promoted component %s (%v), and %s could not be removed: %w", promotion.Component, written, folder, err)
		}
		return fmt.Errorf("the checkout does not load with the promoted component %s, so it is left as it was: %w", promotion.Component, written)
	}
	return nil
}
