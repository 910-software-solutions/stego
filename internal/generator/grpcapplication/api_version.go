package grpcapplication

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
)

// deprecatedMethods gives the part of the transport options that names each gRPC method of a command or a query whose
// last version is an earlier one, with the header metadata of its answers (ST-SUP-RP34). It gives nothing for a
// service with no such method.
func deprecatedMethods(ctx gen.Context) (string, error) {
	last := map[string]int{}
	for _, c := range ctx.Commands {
		if c.Method != "" && c.LastVersion != 0 {
			last["/"+c.Method] = c.LastVersion
		}
	}
	for _, q := range ctx.Queries {
		if q.Method != "" && q.LastVersion != 0 {
			last["/"+q.Method] = q.LastVersion
		}
	}
	if len(last) == 0 {
		return "", nil
	}
	var entries []string
	for _, method := range slices.Sorted(maps.Keys(last)) {
		for _, version := range ctx.EarlierVersions {
			if version.Version != last[method] {
				continue
			}
			deprecation, sunset, err := version.Headers()
			if err != nil {
				return "", err
			}
			entries = append(entries, fmt.Sprintf("%q: {%q, %q}", method, deprecation, sunset))
		}
	}
	return ", Deprecated: map[string][2]string{" + strings.Join(entries, ", ") + "}", nil
}
