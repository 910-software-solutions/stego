//go:build ignore

// generator-modules prints the package selection for one group of
// generator tests. The test binaries still check the module cache.
package main

import (
	"fmt"
	"os"

	"github.com/910-software-solutions/stego/internal/localtest"
)

func main() {
	selection, err := localtest.GeneratorModules()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(selection)
}
