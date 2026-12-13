package fill

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/parser"
	"gopkg.in/yaml.v3"
)

// ManifestUpgrade is one fill manifest that UpgradeManifests changed: the fill
// and the old fields that it removed, in the order of the manifest.
type ManifestUpgrade struct {
	Fill    string
	Removed []string
}

// OldFieldNotice is a fill whose manifest holds old fields of an earlier STEGO,
// in the order of the manifest (ST-EXT-UC04-R04).
type OldFieldNotice struct {
	Fill   string
	Fields []string
}

// String gives the notice as stego prints it: the fill, each old field and the
// way to upgrade the manifest.
func (n OldFieldNotice) String() string {
	return fmt.Sprintf("fill %q: fill.yaml holds %s of an earlier STEGO, which count as no evidence and no sign-off; run stego fill upgrade to remove them, then stego test and stego fill sign %s", n.Fill, strings.Join(n.Fields, " and "), n.Fill)
}

// OldFieldNotices gives each fill under fills/ of the project whose manifest
// holds an old field of OldManifestFields, in the order of the fill names. It
// writes nothing. A manifest that does not load gives no notice: the reader
// that loads it names its fault.
func OldFieldNotices(projectDir string) ([]OldFieldNotice, error) {
	names, err := fillFolders(projectDir)
	if err != nil {
		return nil, err
	}
	var notices []OldFieldNotice
	for _, name := range names {
		f, err := parseFillIn(filepath.Join(projectDir, "fills"), name)
		if err != nil || len(f.OldFields) == 0 {
			continue
		}
		notices = append(notices, OldFieldNotice{Fill: name, Fields: f.OldFields})
	}
	return notices, nil
}

// pendingUpgrade is a manifest that UpgradeManifests is to change: what it read
// and what it writes in its place.
type pendingUpgrade struct {
	name     string
	old, new []byte
	removed  []string
	dir      *os.Root
	mode     os.FileMode
	temp     string
}

// UpgradeManifests is the handler of ST-EXT-CMD04: it removes the old fields
// qualified_by and qualified_at from each fill manifest under fills/ of the
// project, and gives each fill it changed, in the order of the fill names
// (ST-EXT-UC04-R05).
//
// It removes only the line of each old field and keeps each other byte of the
// manifest, so every other field keeps its order and its comments. It writes no
// evidence and no sign-off. A manifest without an old field stays byte for byte
// as it was. It reads every manifest before it writes: when one cannot be read,
// or its old field is not on one line of its own, it changes no manifest and
// names the fill. It writes each changed manifest to a temporary file in the
// fill's folder, and renames the temporary files over the manifests only after
// all of them are written, so a failure while writing leaves every manifest as
// it was and no temporary file.
//
// beforeWrite, when it is not nil, runs before the write of each temporary file
// with the fill's name, and its error stops the upgrade as a failed write does.
// It is a seam for the tests: the product build of stego gives nil.
func UpgradeManifests(projectDir string, beforeWrite func(fill string) error) (upgrades []ManifestUpgrade, err error) {
	fills := filepath.Join(projectDir, "fills")
	names, err := fillFolders(projectDir)
	if err != nil {
		return nil, err
	}
	var pending []*pendingUpgrade
	for _, name := range names {
		data, err := readFillManifest(fills, name)
		if err != nil {
			return nil, err
		}
		upgraded, removed, err := removeOldFields(data, filepath.Join(fills, name, ManifestFile))
		if err != nil {
			return nil, fmt.Errorf("fill %q: %w", name, err)
		}
		if len(removed) > 0 {
			pending = append(pending, &pendingUpgrade{name: name, old: data, new: upgraded, removed: removed})
		}
	}
	if len(pending) == 0 {
		return nil, nil
	}
	root, err := openFills(fills)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	renamed := 0
	defer func() {
		for _, p := range pending[renamed:] {
			if p.dir == nil {
				continue
			}
			if p.temp != "" {
				if removed := p.dir.Remove(p.temp); removed != nil && !errors.Is(removed, os.ErrNotExist) && err == nil {
					err = fmt.Errorf("fill %q: remove the temporary file %s: %w", p.name, p.temp, removed)
				}
			}
		}
		for _, p := range pending {
			if p.dir != nil {
				p.dir.Close()
			}
		}
	}()
	for _, p := range pending {
		if err := p.writeTemp(root, beforeWrite); err != nil {
			return nil, fmt.Errorf("fill %q: the manifests stay as they were: %w", p.name, err)
		}
	}
	for _, p := range pending {
		if err := p.unchanged(); err != nil {
			return nil, fmt.Errorf("fill %q: the manifests stay as they were: %w", p.name, err)
		}
	}
	for _, p := range pending {
		if err := p.dir.Rename(p.temp, ManifestFile); err != nil {
			return upgrades, fmt.Errorf("fill %q: %w", p.name, err)
		}
		renamed++
		upgrades = append(upgrades, ManifestUpgrade{Fill: p.name, Removed: p.removed})
	}
	return upgrades, nil
}

// writeTemp opens the fill's folder through root and writes the upgraded
// manifest to a new temporary file there, with the mode of the manifest.
func (p *pendingUpgrade) writeTemp(root *os.Root, beforeWrite func(string) error) error {
	dir, err := root.OpenRoot(p.name)
	if err != nil {
		return err
	}
	p.dir = dir
	info, err := dir.Stat(ManifestFile)
	if err != nil {
		return err
	}
	p.mode = info.Mode().Perm()
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	temp := ".fill-" + hex.EncodeToString(random[:]) + ".yaml"
	file, err := dir.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, p.mode)
	if err != nil {
		return err
	}
	p.temp = temp
	if beforeWrite != nil {
		if err := beforeWrite(p.name); err != nil {
			file.Close()
			return err
		}
	}
	if _, err := file.Write(p.new); err != nil {
		file.Close()
		return err
	}
	if err := file.Chmod(p.mode); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// unchanged refuses a manifest that changed since UpgradeManifests read it, so
// the rename cannot put back what another process wrote in the meantime.
func (p *pendingUpgrade) unchanged() error {
	file, err := p.dir.Open(ManifestFile)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, parser.MaxDocumentBytes+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(data, p.old) {
		return errors.New("fill.yaml changed while stego fill upgrade ran; run it again")
	}
	return nil
}

// removeOldFields gives data, the fill manifest at path, without the line of
// each old field of OldManifestFields, and the old fields it removed. It
// refuses a manifest that does not load as a fill, and an old field that is not
// a top-level key with its value on its own line, as only such a field can be
// removed with each other byte kept. It checks that the result loads as the
// same fill with no old field.
func removeOldFields(data []byte, path string) ([]byte, []string, error) {
	f, err := decodeFill(data, path)
	if err != nil {
		return nil, nil, err
	}
	if len(f.OldFields) == 0 {
		return data, nil, nil
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, nil, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("the fill manifest is not a mapping")
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	drop := map[int]bool{}
	top := document.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		key, value := top.Content[i], top.Content[i+1]
		if !slices.Contains(OldManifestFields, key.Value) {
			continue
		}
		next := len(lines) + 1
		if i+2 < len(top.Content) {
			next = top.Content[i+2].Line
		}
		line := key.Line - 1
		if value.Kind != yaml.ScalarNode || value.Line != key.Line || next <= key.Line || line >= len(lines) || !bytes.HasPrefix(lines[line], []byte(key.Value+":")) {
			return nil, nil, fmt.Errorf("%s: line %d: %s is not one line of its own, so stego fill upgrade cannot remove it alone; remove it by hand", path, key.Line, key.Value)
		}
		drop[line] = true
	}
	var out []byte
	for i, line := range lines {
		if !drop[i] {
			out = append(out, line...)
		}
	}
	upgraded, err := decodeFill(out, path)
	if err != nil || len(upgraded.OldFields) != 0 {
		return nil, nil, fmt.Errorf("%s: the manifest without %s does not load as the same fill; remove them by hand", path, strings.Join(f.OldFields, " and "))
	}
	before := *f
	before.OldFields = nil
	if !reflect.DeepEqual(before, *upgraded) {
		return nil, nil, fmt.Errorf("%s: the manifest without %s does not load as the same fill; remove them by hand", path, strings.Join(f.OldFields, " and "))
	}
	return out, f.OldFields, nil
}
