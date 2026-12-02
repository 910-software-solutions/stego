package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/910-software-solutions/stego/internal/delivery"
)

// migrationUsage is the usage of stego migration identity (ST-DLV-CLI03).
const migrationUsage = `Usage: stego migration identity [--parts] [<project-dir>]

Prints the migration identity of the release of the service project (the current folder when no folder is given):
one line with the lower-case hex SHA-256 of all that the migration job of the release does. It is the same for two
releases that differ only in hand-written code or in STEGO_SERVICE_VERSION, and differs when a migration, the
SpiceDB schema, the release identity row or another input of the job differs. With --parts, it first prints one
line for each part, "<sha256> <part>", in byte order of the parts, and then the identity.
It reads the files of the project and changes none. Exits 1 when the project has no migration job or its inputs
cannot be read, and 2 on a usage error.
`

// runMigration implements stego migration and its one subcommand, identity (ST-DLV-CH03).
func runMigration(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "identity" {
		if len(args) > 0 && (args[0] == "--help" || args[0] == "-h") {
			fmt.Fprint(stdout, migrationUsage)
			return nil
		}
		fmt.Fprint(stderr, migrationUsage)
		return exitStatus{code: 2, reason: "stego migration needs the subcommand identity"}
	}
	fs := flag.NewFlagSet("migration identity", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, migrationUsage) }
	parts := fs.Bool("parts", false, "print each part of the identity before it")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return err
		}
		return exitStatus{code: 2, reason: err.Error()}
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return exitStatus{code: 2, reason: "stego migration identity takes at most one project folder"}
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	id, err := delivery.ComputeMigrationIdentity(os.DirFS(dir))
	if err != nil {
		return exitStatus{code: 1, reason: "migration identity: " + err.Error()}
	}
	if *parts {
		for _, part := range id.Parts {
			fmt.Fprintf(stdout, "%s %s\n", part.Digest, part.Name)
		}
	}
	fmt.Fprintln(stdout, id.Digest)
	return nil
}
