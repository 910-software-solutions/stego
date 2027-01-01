package transport

import (
	"reflect"
	"testing"

	"google.golang.org/grpc/metadata"
)

func TestAnnounce(t *testing.T) {
	options := Options{Deprecated: map[string][2]string{"/shop.v1.Orders/Close": {"@1799539200", "Thu, 01 Jul 2027 00:00:00 GMT"}}}
	t.Run("ST-SUP-RP34-LC02-T02 An answer of a method of an earlier version says when the version ends", func(t *testing.T) {
		var got []metadata.MD
		set := func(md metadata.MD) error { got = append(got, md); return nil }
		options.announce("/shop.v2.Orders/Close", set)
		options.announce("/shop.v1.Orders/Close", set)
		if want := []metadata.MD{{"deprecation": {"@1799539200"}, "sunset": {"Thu, 01 Jul 2027 00:00:00 GMT"}}}; !reflect.DeepEqual(got, want) {
			t.Errorf("the calls set %v, want %v", got, want)
		}
	})
}
