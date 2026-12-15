package controller

import (
	"context"
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

// NamedCursorSource gives a stable name to one source in a scan sequence.
type NamedCursorSource[T any] struct {
	Name string
	Read CursorSource[T]
}

// SequenceCursorSources combines 1 through 16 sources under one cursor. A page
// can cross source boundaries. Each source is read at most once per page, with
// the remaining page limit and the caller's context. Source cursors have a
// 320-byte limit. The combined cursor fits the durable cycle's 512-byte limit.
//
// Change the cycle Source version when source order, names, or inputs change.
// Sources must retain keys and permit a read after their last item. New earlier
// items require another full cycle. Completion is not proof of convergence.
func SequenceCursorSources[T any](sources []NamedCursorSource[T]) (CursorSource[T], error) {
	if len(sources) < 1 || len(sources) > 16 {
		return nil, ErrScanContract
	}
	sources = append([]NamedCursorSource[T](nil), sources...)
	names := map[string]int{}
	for i, source := range sources {
		if source.Read == nil || len(source.Name) < 1 || len(source.Name) > 32 {
			return nil, ErrScanContract
		}
		for _, b := range []byte(source.Name) {
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_') {
				return nil, ErrScanContract
			}
		}
		if _, exists := names[source.Name]; exists {
			return nil, ErrScanContract
		}
		names[source.Name] = i
	}
	return func(ctx context.Context, after string, limit int) (CursorPage[T], error) {
		empty := CursorPage[T]{}
		if ctx == nil || limit < 1 || limit > 1000 {
			return empty, ErrScanContract
		}
		index, inner := 0, ""
		if after != "" {
			if len(after) > 512 {
				return empty, ErrScanContract
			}
			parts := strings.Split(after, ".")
			if len(parts) != 3 || parts[0] != "1" {
				return empty, ErrScanContract
			}
			var found bool
			index, found = names[parts[1]]
			if !found {
				return empty, ErrScanContract
			}
			decoded, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
			inner = string(decoded)
			if err != nil || !sequenceCursorValid(inner) || sequenceCursor(sources[index].Name, inner) != after {
				return empty, ErrScanContract
			}
		}
		page := CursorPage[T]{}
		for ; index < len(sources); index++ {
			if err := ctx.Err(); err != nil {
				return empty, err
			}
			if len(page.Items) == limit {
				page.More = true
				return page, nil
			}
			source := sources[index]
			part, err := source.Read(ctx, inner, limit-len(page.Items))
			if err != nil {
				return empty, err
			}
			if err := ctx.Err(); err != nil {
				return empty, err
			}
			if validateCursorPage(part, inner, limit-len(page.Items)) != nil {
				return empty, ErrScanContract
			}
			for _, item := range part.Items {
				if !sequenceCursorValid(item.Cursor) {
					return empty, ErrScanContract
				}
				page.Items = append(page.Items, CursorItem[T]{Cursor: sequenceCursor(source.Name, item.Cursor), Value: item.Value})
			}
			if part.More {
				page.More = true
				return page, nil
			}
			inner = ""
		}
		return page, nil
	}, nil
}
func sequenceCursorValid(value string) bool {
	return value != "" && len(value) <= 320 && utf8.ValidString(value) && strings.IndexByte(value, 0) < 0
}
func sequenceCursor(name, cursor string) string {
	return "1." + name + "." + base64.RawURLEncoding.EncodeToString([]byte(cursor))
}
