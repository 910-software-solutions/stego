// Package signdocument is the fill of the command sign-document of the test service: it writes one note under the
// document, and leaves a message about the document for the worker stamp-documents.
package signdocument

import (
	"context"
	"encoding/json"

	commands "example.com/shop/out/commands"
)

// New gives the fill of the command sign-document.
func New() commands.SignDocumentFill {
	return func(ctx context.Context, request *commands.SignDocumentRequest, h *commands.SignDocumentHandle) (*commands.SignDocumentResponse, error) {
		documents, err := commands.DocumentRepository(h)
		if err != nil {
			return nil, err
		}
		document, err := documents.Get(ctx, request.DocumentId)
		if err != nil {
			return nil, err
		}
		notes, err := commands.NoteRepository(h)
		if err != nil {
			return nil, err
		}
		note, err := notes.Create(ctx, commands.Note{DocumentID: document.ID(), Label: "signed", Text: request.Text}, document)
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(map[string]string{"document": document.ID(), "by": request.Text})
		if err != nil {
			return nil, err
		}
		if err := h.Effects().Stage(ctx, "signs", "signed", document, payload); err != nil {
			return nil, err
		}
		return &commands.SignDocumentResponse{NoteId: note.ID()}, nil
	}
}
