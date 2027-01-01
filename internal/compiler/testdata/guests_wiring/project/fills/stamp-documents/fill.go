// Package stampdocuments is the fill of the worker stamp-documents of the test service: it puts the text of the message
// at the end of the title of the document. While the title is "wait", it asks for the message again, so the check can end
// a share between the command and the worker.
package stampdocuments

import (
	"context"
	"encoding/json"
	"errors"

	workers "example.com/shop/out/workers"
)

// New gives the fill of the worker stamp-documents.
func New() workers.StampDocumentsFill {
	return func(ctx context.Context, message json.RawMessage, _ string, h *workers.StampDocumentsHandle) error {
		var sign struct {
			Document string `json:"document"`
			By       string `json:"by"`
		}
		if err := json.Unmarshal(message, &sign); err != nil {
			return workers.Refused(err)
		}
		documents, err := workers.DocumentRepository(h)
		if err != nil {
			return err
		}
		document, err := documents.Get(ctx, sign.Document)
		if err != nil {
			return err
		}
		value := document.Value()
		if value.Title == "wait" {
			return errors.New("the document waits")
		}
		value.Title += " +" + sign.By
		_, err = documents.Update(ctx, document, value)
		return err
	}
}
