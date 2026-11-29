package fill

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"golang.org/x/mod/modfile"
)

// localModulePrefix starts the name of a file of a local fill module in the
// files of a fill digest: "module:<module path>/<path in the module folder>".
// fillFiles refuses a file of the fill folder whose path starts with it, so
// the two kinds of names never meet.
const localModulePrefix = "module:"

// maxModuleFiles and maxModuleBytes bound the files of the local fill modules
// that one fill digest reads: their number, with the folders that the walk
// reads, and the sum of their sizes.
const (
	maxModuleFiles = 5000
	maxModuleBytes = 64 << 20
)

// localModule is a fill module that the go command builds from a folder of the
// project, by a replace directive of go.mod such as replace <module> => ./dir:
// its module path, its folder and the folder as go.mod names it.
type localModule struct {
	path, dir, replace string
}

// fillFiles gives the digest of each file that a fill digest counts: each file
// of the fill folder dir (FileDigests), and each file of each local fill
// module that the fill reaches (localModuleFiles). hasTests tells whether the
// fill folder holds a test file; a test file of a module does not count. It
// refuses a file of the fill folder whose path starts with localModulePrefix.
//
// A local fill module is code of the project that the fill runs, as its own
// files are, so a change to it must make the evidence of the fill stale and
// its sign-off void (spike-localfill, 2026-11-27).
func fillFiles(check compiler.FillCheck, dir string) (map[string]string, bool, error) {
	files, err := FileDigests(dir)
	if err != nil {
		return nil, false, err
	}
	hasTests := false
	for name := range files {
		if strings.HasPrefix(name, localModulePrefix) {
			return nil, false, fmt.Errorf("fill file %s: a path in a fill folder may not start with %q, which the fill digest gives to the files of a local fill module", name, localModulePrefix)
		}
		if strings.HasSuffix(name, "_test.go") {
			hasTests = true
		}
	}
	modules, err := localModuleFiles(check, dir)
	if err != nil {
		return nil, false, err
	}
	for name, digest := range modules {
		files[name] = digest
	}
	return files, hasTests, nil
}

// localModuleFiles gives the digest of each file of each local fill module that
// the fill in the folder dir reaches, by its name localModulePrefix + module
// path + "/" + its slash-separated path in the module folder. A local fill
// module is a fill module (inFillModule) that the go command builds from a
// folder (localModules). The module counts whole: each file of its folder,
// outside a sub-folder that holds a go.mod of its own. It refuses a module
// folder that holds a symbolic link or another file that is not regular, as
// FileDigests refuses it in the fill folder, and modules that hold more than
// maxModuleFiles files and folders or maxModuleBytes bytes together.
func localModuleFiles(check compiler.FillCheck, dir string) (map[string]string, error) {
	modules, err := localModules(check, dir)
	if err != nil || len(modules) == 0 {
		return map[string]string{}, err
	}
	files := map[string]string{}
	var count int
	var size int64
	for _, module := range modules {
		if err := moduleFolderFiles(module, files, &count, &size); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// localModules gives each local fill module that the fill in the folder dir
// reaches, in the order of the module paths. The go command decides it, as for
// the build of the service: go list -deps of the fill's packages and their
// tests gives each package that the fill reaches, directly or through another
// package of any module, with the module that the go command builds it from
// and that module's replacement. A fill module (inFillModule: by the same
// rule as the closure check, N1) whose replacement is a folder is a local
// fill module. So the replace directive
// that counts is the one that the go command uses, such as the one with the
// version of the module that the build selects before the one with no
// version, and a local module that the fill reaches only through a module
// that is not local counts too (security review of PR #15, M1 and L1). It
// refuses a module folder that go.mod names by an absolute path, and one
// outside the project folder (L2).
//
// The go command runs only when go.mod, or the go.mod that apply plans,
// replaces with a folder a module that can be a fill module
// (replacesListedModule): else no fill module is local. It runs offline, with the module cache of the host, or with the
// module cache that stego build download recorded (check.ModuleCache), so the
// digest reads no network.
func localModules(check compiler.FillCheck, dir string) ([]localModule, error) {
	if len(check.FillModules) == 0 {
		return nil, nil
	}
	replaced, err := replacesListedModule(check)
	if err != nil || !replaced {
		return nil, err
	}
	relative, err := filepath.Rel(check.ProjectDir, dir)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("the fill folder %s is not in the project folder %s", dir, check.ProjectDir)
	}
	pattern := "./" + filepath.ToSlash(relative) + "/..."
	overlay, remove, err := StageOverlay(check)
	if err != nil {
		return nil, err
	}
	defer remove()
	stdout, stderr, err := listModules(check, check.ModFile, "readonly", "", overlay, pattern)
	if err != nil && check.ModFile == "" && check.ModuleCache == "" && unresolvedModules(stderr) {
		// The project's go.mod does not hold every module that the fill reaches yet, as for listFills: a copy
		// that go list completes, from the module cache only.
		stdout, stderr, err = listModulesResolved(check, overlay, pattern)
	}
	if err != nil {
		return nil, fmt.Errorf("the go command cannot list the packages that the fill reaches, to find its local fill modules: %w: %s", err, strings.TrimSpace(stderr))
	}
	found := map[string]localModule{}
	decoder := json.NewDecoder(bytes.NewReader(stdout))
	for {
		var p modulePackage
		err := decoder.Decode(&p)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the go list output of the fill cannot be read: %w", err)
		}
		if p.Error != nil && !p.Standard && inFillModule(p, check.FillModules) {
			// The imports of this package of a listed fill module, and so the local modules that the fill reaches
			// through it, are not known: the digest cannot be computed. A package that does not load in another
			// module is not followed into a fill module (a fill reaches a listed module only through its own
			// packages and those of listed modules), and the closure check of the fill names it.
			return nil, fmt.Errorf("the go command cannot load the package %s, which the fill reaches, to find its local fill modules: %s; run stego deps", p.ImportPath, strings.TrimSpace(p.Error.Err))
		}
		m := p.Module
		if m == nil || m.Main || !inFillModule(p, check.FillModules) || m.Replace == nil || m.Replace.Version != "" {
			continue
		}
		if _, ok := found[m.Path]; ok {
			continue
		}
		folder := m.Replace.Dir
		if folder == "" {
			folder = m.Dir
		}
		module := localModule{path: m.Path, dir: folder, replace: m.Replace.Path}
		if err := insideProject(check.ProjectDir, module); err != nil {
			return nil, err
		}
		found[m.Path] = module
	}
	modules := make([]localModule, 0, len(found))
	for _, module := range found {
		modules = append(modules, module)
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].path < modules[j].path })
	return modules, nil
}

// inFillModule tells whether the package is in a fill module of fillModules (the fill_modules entries): its import
// path is an entry or under one, as the closure check of the fill takes it (inModules); or its module path, as go
// list gives it, is an entry, under one, or above one. So an entry that is a parent path of the module
// (example.com/erp for the module example.com/erp/workflow) or a package path in it (example.com/erp/workflow for
// the module example.com/erp) makes the module a fill module, as the closure check follows its packages (security
// review of PR #15, N1).
func inFillModule(p modulePackage, fillModules []string) bool {
	if inModules(p.ImportPath, fillModules) {
		return true
	}
	return p.Module != nil && relatedModule(p.Module.Path, fillModules)
}

// relatedModule tells whether the module path is a fill_modules entry, under one or above one (N1).
func relatedModule(path string, fillModules []string) bool {
	for _, module := range fillModules {
		if module != "" && (underPath(path, module) || underPath(module, path)) {
			return true
		}
	}
	return false
}

// modulePackage is one package as go list -deps -json reports it, with the module that the go command builds it
// from.
type modulePackage struct {
	ImportPath string
	Standard   bool
	Module     *listedModule
	Error      *struct{ Err string }
}

// listedModule is a module as go list reports it: its path, version and folder, and its replacement.
type listedModule struct {
	Path, Version, Dir string
	Main               bool
	Replace            *listedModule
}

// modulePackageFields are the fields of modulePackage that go list writes.
const modulePackageFields = "ImportPath,Standard,Module,Error"

// replacesListedModule tells whether the module file that the go command reads for the check (check.ModFile, else
// the project's go.mod), or the go.mod that apply plans, replaces with a folder (a replace directive with no version
// on its right side) a module whose path is a fill_modules entry, under one or above one, as inFillModule matches
// them: a package that inFillModule takes has an import path under both its module path and an entry, so one of the
// two paths is under the other. With none, no fill module is local.
func replacesListedModule(check compiler.FillCheck) (bool, error) {
	name := check.ModFile
	if name == "" {
		name = filepath.Join(check.ProjectDir, "go.mod")
	}
	sources := map[string][]byte{}
	data, err := os.ReadFile(name)
	if err == nil {
		sources[name] = data
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if planned, ok := check.Planned[filepath.Join(check.ProjectDir, "go.mod")]; ok {
		sources[filepath.Join(check.ProjectDir, "go.mod")+" (planned)"] = planned
	}
	for source, data := range sources {
		// Parse, not ParseLax: ParseLax leaves out the replace directives.
		file, err := modfile.Parse(source, data, nil)
		if err != nil {
			return false, err
		}
		for _, replace := range file.Replace {
			if replace.New.Version == "" && relatedModule(replace.Old.Path, check.FillModules) {
				return true, nil
			}
		}
	}
	return false, nil
}

// insideProject refuses a local fill module that go.mod names by an absolute path, or whose folder is not in the
// project folder: the project folder, as a copy of a source revision holds it, is what the fill digest counts and
// what the image build copies.
func insideProject(projectDir string, module localModule) error {
	refuse := func() error {
		return fmt.Errorf("go.mod replaces the fill module %s with %s, a folder outside the project folder; the fill digest counts a local fill module only in a folder of the project, named from go.mod, such as ./workflow", module.path, module.replace)
	}
	if filepath.IsAbs(filepath.FromSlash(module.replace)) || module.dir == "" {
		return refuse()
	}
	project, err := filepath.EvalSymlinks(projectDir)
	if err != nil {
		return err
	}
	folder, err := filepath.EvalSymlinks(module.dir)
	if err != nil {
		return fmt.Errorf("the folder of the fill module %s: %w", module.path, err)
	}
	relative, err := filepath.Rel(project, folder)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return refuse()
	}
	return nil
}

// listModules runs go list -e -deps -test -json on pattern in the project folder, offline, with the module mode
// mode and, when modFile is set, that module file in place of the project's go.mod, and the go -overlay file overlay
// when it is set: the same settings as the fill check (runList), with the go command of the check and the module
// sources of moduleSources replaced by offline ones. With check.ModuleCache, the modules come from the download
// folder of that cache into a module cache of the call's own, which goes when the call ends. It gives the standard
// output and the standard error.
func listModules(check compiler.FillCheck, modFile, mode, runtimeProxy, overlay, pattern string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), closureTimeout)
	defer cancel()
	args := []string{"list", "-e", "-deps", "-test", "-json=" + modulePackageFields}
	if modFile != "" {
		args = append(args, "-modfile="+modFile)
	}
	if overlay != "" {
		args = append(args, "-overlay="+overlay)
	}
	goCommand := GoCommand
	if check.Go != "" {
		goCommand = check.Go
	}
	cmd := exec.CommandContext(ctx, goCommand, append(args, pattern)...)
	cmd.Dir = check.ProjectDir
	flags := "-mod=" + mode
	privateCache := ""
	if check.ModuleCache != "" {
		cache, err := os.MkdirTemp("", "stego-fill-module-cache-")
		if err != nil {
			return nil, "", err
		}
		defer os.RemoveAll(cache)
		privateCache = cache
		// A module cache of the call's own is writable, so it can be removed.
		flags += " -modcacherw"
	} else if slices.Contains(strings.Fields(os.Getenv("GOFLAGS")), "-modcacherw") {
		flags += " -modcacherw"
	}
	cmd.Env = append(os.Environ(), "GOFLAGS="+flags)
	for key, value := range compiler.TargetBuildSettings() {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	// The later entry of a key wins: the module sources of the fill check, then no network.
	cmd.Env = append(cmd.Env, moduleSources(runtimeProxy)...)
	proxy := "off"
	if runtimeProxy != "" {
		proxy = (&url.URL{Scheme: "file", Path: filepath.ToSlash(runtimeProxy)}).String() + ",off"
	}
	if privateCache != "" {
		proxy = (&url.URL{Scheme: "file", Path: filepath.ToSlash(filepath.Join(check.ModuleCache, "cache", "download"))}).String() + ",off"
		cmd.Env = append(cmd.Env, "GOMODCACHE="+privateCache)
	}
	cmd.Env = append(cmd.Env, "GOPROXY="+proxy, "GOSUMDB=off")
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.String(), err
}

// listModulesResolved lists the packages of pattern with a copy of the project's go.mod and go.sum in a folder of
// its own, which go list may complete from the module cache (-mod=mod), as listResolved does for the fill check. The
// project's files do not change.
func listModulesResolved(check compiler.FillCheck, overlay, pattern string) ([]byte, string, error) {
	stage, err := os.MkdirTemp("", "stego-fill-modules-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(stage)
	if err := stageModuleFiles(check, stage); err != nil {
		return nil, "", err
	}
	runtimeProxy := ""
	if check.RuntimeProxy != nil {
		if runtimeProxy, err = check.RuntimeProxy(stage); err != nil {
			return nil, "", err
		}
	}
	return listModules(check, filepath.Join(stage, "go.mod"), "mod", runtimeProxy, overlay, pattern)
}

// moduleFolderFiles adds the digest of each file of the folder of the local
// module to files, by its name in the files of a fill digest. count and size
// are the number and the bytes of the module files that the digest has read;
// it refuses more than maxModuleFiles files and folders, or maxModuleBytes
// bytes. A folder counts, so a module of very many folders, each a nested
// module that the walk passes over, is refused too (N2).
func moduleFolderFiles(module localModule, files map[string]string, count *int, size *int64) error {
	err := filepath.WalkDir(module.dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(module.dir, name)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			if relative == "." {
				return nil
			}
			// Each folder, and so each nested module that the walk passes over, counts against the file limit,
			// as the walk reads it (security review of PR #15, N2).
			*count++
			if *count > maxModuleFiles {
				return fmt.Errorf("the local fill modules that the fill reaches hold more than %d files and folders, the most that the fill digest reads", maxModuleFiles)
			}
			if nestedModule(name) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("file %s of the fill module %s is not a regular file", relative, module.path)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		*count++
		*size += info.Size()
		if *count > maxModuleFiles {
			return fmt.Errorf("the local fill modules that the fill reaches hold more than %d files and folders, the most that the fill digest reads", maxModuleFiles)
		}
		if *size > maxModuleBytes {
			return fmt.Errorf("the local fill modules that the fill reaches hold more than %d bytes, the most that the fill digest reads", maxModuleBytes)
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		files[localModulePrefix+module.path+"/"+relative] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		return fmt.Errorf("the fill module %s: %w", module.path, err)
	}
	return nil
}

// nestedModule tells whether the folder holds a go.mod: a module of its own.
func nestedModule(dir string) bool {
	info, err := os.Lstat(filepath.Join(dir, "go.mod"))
	return err == nil && info.Mode().IsRegular()
}
