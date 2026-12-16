package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/910-software-solutions/stego/registry/runtime/buildidentity"
)

// CompilerBuild gives the build record of the stego compiler that generated the CLI, from the CompilerBuild of
// options. The record does not prove artifact integrity or the state of application code.
func CompilerBuild(options Options) (buildidentity.Record, error) {
	var record buildidentity.Record
	if json.Unmarshal([]byte(options.CompilerBuild), &record) != nil || record.Validate() != nil {
		return buildidentity.Record{}, errors.New("invalid generated compiler build record")
	}
	return record, nil
}

func versionReport(ctx context.Context, args []string, output io.Writer) error {
	if len(args) != 0 {
		return errArguments
	}
	compiler, err := CompilerBuild(runOptions(ctx))
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(struct {
		Application buildidentity.Record `json:"application"`
		Compiler    buildidentity.Record `json:"compiler"`
	}{buildidentity.Current(), compiler})
}
