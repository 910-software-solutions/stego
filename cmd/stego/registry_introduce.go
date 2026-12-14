package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

// runRegistryIntroduce implements `stego registry introduce <component folder> --stage <alpha|beta> --sunset <date>`
// (ST-SUP-CLI10). The folder is components/<name> of a registry checkout and holds the component with the outcome it
// serves, its references or why none exists, and its promise list as output contracts; no generator is needed. It
// writes the stage and the sunset into component.yaml (registry.IntroducedDeclaration), loads the checkout again and
// calls registry.Introduce (ST-SUP-CMD04-H) on it, with today in UTC as checking reads it. A refusal names what is
// missing or past and puts the former component.yaml back, so the component is not added; an acceptance prints the
// component with its stage and sunset.
func runRegistryIntroduce(args []string, stdout, stderr io.Writer, now time.Time) error {
	flags := flag.NewFlagSet("registry introduce", flag.ContinueOnError)
	flags.SetOutput(stderr)
	stageFlag := flags.String("stage", "", "the stage the component enters at: alpha or beta")
	sunset := flags.String("sunset", "", "the date the component stops working, YYYY-MM-DD")
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		args = append(args[1:], args[0])
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return fmt.Errorf("usage: stego registry introduce <component folder> --stage <alpha|beta> --sunset <date>")
	}
	if *stageFlag == "" || *sunset == "" {
		return fmt.Errorf("stego registry introduce needs --stage <alpha|beta> and --sunset <date>; both are required")
	}
	stage, err := types.ParseStage(*stageFlag)
	if err != nil {
		return err
	}
	folder, err := filepath.Abs(flags.Arg(0))
	if err != nil {
		return err
	}
	if info, err := os.Stat(folder); err != nil || !info.IsDir() {
		return fmt.Errorf("the component folder %s is not a folder", flags.Arg(0))
	}
	if filepath.Base(filepath.Dir(folder)) != "components" {
		return fmt.Errorf("the component folder %s is not a folder components/<name> of a registry checkout", flags.Arg(0))
	}
	root, name := filepath.Dir(filepath.Dir(folder)), filepath.Base(folder)
	before, err := os.ReadFile(filepath.Join(folder, "component.yaml"))
	if err != nil {
		return fmt.Errorf("stego registry introduce refuses the component %s: %w", name, err)
	}
	text, err := registry.IntroducedDeclaration(before, stage, *sunset)
	if err != nil {
		return fmt.Errorf("stego registry introduce refuses the component %s: components/%s/component.yaml: %w", name, name, err)
	}
	today := now.UTC()
	check := func(reg *registry.Registry) error { return registry.Introduce(reg, name, stage, *sunset, today) }
	if err := registry.WriteIntroduction(root, name, before, text, check); err != nil {
		if refused := (*registry.IntroduceError)(nil); errors.As(err, &refused) {
			return err
		}
		return fmt.Errorf("stego registry introduce refuses the component %s; it is not added: %w", name, err)
	}
	fmt.Fprintf(stdout, "Introduced the component %s at %s; its sunset is %s\n", name, stage, *sunset)
	return nil
}
