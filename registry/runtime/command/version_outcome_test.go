package command

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/rowversion"
)

func TestVersionOutcome(t *testing.T) {
	t.Run("ST-SUP-RP33-LC02-T02 A change with no version is 428 and one with another version 412, over gRPC INVALID_ARGUMENT and ABORTED", func(t *testing.T) {
		for _, c := range []struct {
			err  error
			want Outcome
			rpc  codes.Code
		}{
			{rowversion.ErrRequired, Outcome{Status: http.StatusPreconditionRequired, Code: "row.version_required", Audit: audit.OutcomeFailed}, codes.InvalidArgument},
			{rowversion.ErrChanged, Outcome{Status: http.StatusPreconditionFailed, Code: "row.version_changed", Audit: audit.OutcomeFailed}, codes.Aborted},
		} {
			o := OutcomeOf(fmt.Errorf("the fill: %w", c.err))
			if o != c.want {
				t.Errorf("%v gives %+v, want %+v", c.err, o, c.want)
			}
			if st, _ := status.FromError(o.RPCStatus()); st.Code() != c.rpc || st.Message() != c.want.Code {
				t.Errorf("%v gives the gRPC status %v, want %v %s", c.err, st, c.rpc, c.want.Code)
			}
			// A provider that cannot answer now stays the 503 that the client may try again.
			if o := OutcomeOf(errors.Join(c.err, ErrUndecided)); o.Status != http.StatusServiceUnavailable {
				t.Errorf("%v with an undecided permission gives %+v, want 503", c.err, o)
			}
		}
	})
}
