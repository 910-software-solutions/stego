// Package addcoversheet is the fill of the command add-cover-sheet: it writes a small PDF and adds it to an album.
package addcoversheet

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	commands "example.com/shop/out/commands"
)

// New gives the fill of add-cover-sheet.
func New() commands.AddCoverSheetFill { return addCoverSheet }

func addCoverSheet(ctx context.Context, request *commands.AddCoverSheetRequest, h *commands.AddCoverSheetHandle) (*commands.AddCoverSheetResponse, error) {
	albums, err := commands.AlbumRepository(h)
	if err != nil {
		return nil, err
	}
	album, err := albums.Get(ctx, request.AlbumId)
	if err != nil {
		return nil, err
	}
	file, err := h.NewFile("application/pdf", sheet(album.Value().Title))
	if err != nil {
		return nil, err
	}
	documents, err := commands.DocumentRepository(h)
	if err != nil {
		return nil, err
	}
	document, err := documents.Create(ctx, commands.Document{AlbumID: album.ID(), Name: "cover.pdf", Content: file}, album)
	if err != nil {
		return nil, err
	}
	return &commands.AddCoverSheetResponse{DocumentId: document.ID()}, nil
}

// sheet gives a PDF of one page with the title on it.
func sheet(title string) []byte {
	plain := strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' || strings.ContainsRune(`()\`, r) {
			return '?'
		}
		return r
	}, title)
	text := "BT /F1 24 Tf 72 720 Td (" + plain + ") Tj ET"
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(text), text),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n")
	starts := make([]int, len(objects))
	for i, object := range objects {
		starts[i] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", i+1, object)
	}
	table := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, start := range starts {
		fmt.Fprintf(&out, "%010d 00000 n \n", start)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, table)
	return out.Bytes()
}
