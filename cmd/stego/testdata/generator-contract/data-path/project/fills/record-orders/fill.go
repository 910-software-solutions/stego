package record_orders

import (
	"context"
	"encoding/json"
	"errors"

	workers "example.com/datapath/out/workers"
)

func New() workers.RecordOrdersFill {
	return func(ctx context.Context, message json.RawMessage, effect string, h *workers.RecordOrdersHandle) error {
		return errors.New("record-orders: not written")
	}
}
