package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/registry"
)

// runFix parses stego fix (ST-GEN-CLI05) and runs the command Fix a declaration (ST-GEN-CMD06) on service.yaml in
// the working folder.
func runFix(args []string) error {
	dir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getting working directory: %w", err)
	}
	return runFixIn(dir, args, os.Stdout)
}

// runFixIn rewrites the declaration in the project folder to the next declaration version the registry accepts
// (compiler.Fix). It prints each change and each construct it cannot rewrite, with its path. With --dry-run it
// prints the rewrite and writes nothing. Without it, it writes service.yaml alone, through a new file beside it and
// a rename, and only when every construct is rewritten: it changes no generated file and no record
// (ST-GEN-UC10-R05). It fails, and writes nothing, when a construct cannot be rewritten (ST-GEN-UC10-R02).
func runFixIn(dir string, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "print the rewrite and write nothing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("fix does not accept positional arguments")
	}
	result, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: dir})
	if err != nil {
		return err
	}
	reg, err := registry.LoadSources(result.Sources...)
	if err != nil {
		return err
	}
	versions, err := reg.AcceptedDeclarationVersions()
	if err != nil {
		return err
	}
	path := dir + string(os.PathSeparator) + "service.yaml"
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	fixed, err := compiler.Fix(data, versions)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Rewrite of service.yaml from declaration version %s to %s:\n", fixed.From, fixed.To)
	for _, change := range fixed.Changes {
		fmt.Fprintf(stdout, "  %s: %s\n", change.Path, change.Change)
	}
	if len(fixed.Unfixable) > 0 {
		var paths []string
		for _, fault := range fixed.Unfixable {
			fmt.Fprintf(stdout, "  cannot rewrite %s: %s\n", fault.Path, fault.Reason)
			paths = append(paths, fault.Path)
		}
		return fmt.Errorf("stego fix cannot rewrite %d construct(s), %s, and wrote nothing; rewrite them by hand to version %s, then run stego validate", len(paths), strings.Join(paths, ", "), fixed.To)
	}
	if *dryRun {
		fmt.Fprintln(stdout, "With --dry-run, stego fix wrote nothing.")
		return nil
	}
	if err := replaceDeclarationIn(dir, fixed.Data, info.Mode().Perm()); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "stego fix wrote service.yaml at declaration version %s and no other file. Review its diff, then run stego plan.\n", fixed.To)
	return nil
}

// replaceDeclarationIn writes service.yaml in the folder through a new file beside it and a rename, so a crash
// leaves the old or the new declaration whole.
func replaceDeclarationIn(dir string, data []byte, mode os.FileMode) error {
	file, err := os.CreateTemp(dir, ".service.yaml.*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(name, dir+string(os.PathSeparator)+"service.yaml")
}
