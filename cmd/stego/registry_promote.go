package main

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/registry"
)

// runRegistryPromote implements `stego registry promote <component> --to <common registry checkout> [--sunset
// <date>]` (ST-SUP-CLI01) in the project that is the working folder. It composes the registry sources the project
// pins, as stego registry compose does, takes the component from its local registry, and copies it into the checkout
// at its exact component digest at stage alpha (registry.Promote, ST-SUP-CMD12-H): it checks that the digest of the
// copy is the digest of the component in the local registry (ST-GEN-DS01 leaves out the stage and the sunset), writes
// the copy (registry.WritePromotion) and prints what it copied. It makes no commit and no push: the change is
// reviewed and accepted in the common registry by a platform engineer (ST-SUP-UC06-R03).
func runRegistryPromote(args []string, stdout, stderr io.Writer, now time.Time) error {
	flags := flag.NewFlagSet("registry promote", flag.ContinueOnError)
	flags.SetOutput(stderr)
	to := flags.String("to", "", "a checkout of the common registry")
	sunset := flags.String("sunset", "", "the sunset date of the promoted component, YYYY-MM-DD (the local one by default)")
	name, rest := "", args
	if len(rest) > 0 && len(rest[0]) > 0 && rest[0][0] != '-' {
		name, rest = rest[0], rest[1:]
	}
	if err := flags.Parse(rest); err != nil {
		return err
	}
	if name == "" && flags.NArg() == 1 {
		name = flags.Arg(0)
	} else if flags.NArg() != 0 {
		name = ""
	}
	if name == "" || *to == "" {
		return fmt.Errorf("usage: stego registry promote <component> --to <common registry checkout> [--sunset YYYY-MM-DD]")
	}
	projectDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getting working directory: %w", err)
	}
	resolved, err := registry.ResolveRegistry(registry.ResolveOptions{ProjectDir: projectDir, Stderr: stderr})
	if err != nil {
		return err
	}
	active, err := registry.LoadSources(resolved.Sources...)
	if err != nil {
		return err
	}
	// The checkout is a separate copy that a reviewed change brings into the common registry: a folder that the
	// project's composition reads, such as a plain-folder source, STEGO_REGISTRY, the cache or a vendored copy, is
	// refused, so promote never writes into a registry in use (ST-SUP-UC06-R03, sec-82 G8).
	if err := promoteTargetFree(*to, resolved.Sources); err != nil {
		return err
	}
	target, err := registry.LoadDirectories(*to)
	if err != nil {
		return fmt.Errorf("stego registry promote cannot load the common registry checkout %s: %w", *to, err)
	}
	promotion, err := registry.Promote(active, target, name, *sunset, now)
	if err != nil {
		return err
	}
	local, err := compiler.ComponentDigest(active.InputFiles(), name)
	if err != nil {
		return err
	}
	copied, err := compiler.ComponentDigest(promotion.Files, name)
	if err != nil {
		return err
	}
	if copied != local {
		return fmt.Errorf("the copy of the component %s has the digest %s, not its digest %s in the local registry; nothing is written", name, copied, local)
	}
	if err := registry.WritePromotion(*to, promotion, compiler.ComponentDigest, local); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Promoted the component %s from %s into %s at stage alpha (it was %s), sunset %s, digest %s\n", name, promotion.Source, *to, promotion.LocalStage, promotion.Sunset, local)
	for _, file := range slices.Sorted(maps.Keys(promotion.Files)) {
		fmt.Fprintf(stdout, "  %s\n", file)
	}
	for _, file := range promotion.Skipped {
		fmt.Fprintf(stdout, "  not copied (no registry input): %s\n", file)
	}
	fmt.Fprintln(stdout, "Nothing is committed: commit the change in the checkout and open it for review by the platform team.")
	return nil
}

// promoteTargetFree refuses a promotion checkout that is, holds or lies inside a folder of a registry source that
// the project's composition reads, comparing the folders after their symbolic links are resolved.
func promoteTargetFree(to string, sources []registry.Source) error {
	target, err := filepath.EvalSymlinks(to)
	if err != nil {
		return fmt.Errorf("the common registry checkout %s: %w", to, err)
	}
	if target, err = filepath.Abs(target); err != nil {
		return err
	}
	for _, source := range sources {
		dir, err := filepath.EvalSymlinks(source.Dir)
		if err != nil {
			continue
		}
		if dir, err = filepath.Abs(dir); err != nil {
			continue
		}
		if promoteFolderWithin(target, dir) || promoteFolderWithin(dir, target) {
			return fmt.Errorf("the checkout %s is, holds or lies inside the folder of the registry source %s that this project reads; promote writes only into a separate checkout of the common registry, whose change is reviewed", to, source.Name)
		}
	}
	return nil
}

// promoteFolderWithin tells whether the folder child is the folder parent or inside it.
func promoteFolderWithin(child, parent string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
