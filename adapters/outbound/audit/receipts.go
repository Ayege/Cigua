package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/cigua/cigua/core/domain"
	"github.com/cigua/cigua/core/ports"
)

// Anchor receipts (Rekor) are kept next to the checkpoints they prove, in
// the same store, as one JSON document each (Phase 20, G10).

// ReceiptsFile holds a file log's receipts.
const ReceiptsFile = "anchors.jsonl"

type receiptJSON struct {
	Checkpoint     int             `json:"checkpoint"`
	Digest         string          `json:"digest"`
	Log            string          `json:"log"`
	EntryID        string          `json:"entry_id"`
	LogIndex       int64           `json:"log_index"`
	IntegratedTime time.Time       `json:"integrated_time"`
	Entry          json.RawMessage `json:"entry"`
}

func marshalReceipt(r domain.AnchorReceipt) ([]byte, error) {
	return json.Marshal(receiptJSON{r.Checkpoint, r.Digest, r.Log, r.EntryID, r.LogIndex, r.IntegratedTime.UTC(), r.Entry})
}

func unmarshalReceipt(b []byte) (domain.AnchorReceipt, error) {
	var j receiptJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return domain.AnchorReceipt{}, err
	}
	return domain.AnchorReceipt{Checkpoint: j.Checkpoint, Digest: j.Digest, Log: j.Log, EntryID: j.EntryID,
		LogIndex: j.LogIndex, IntegratedTime: j.IntegratedTime, Entry: j.Entry}, nil
}

var (
	_ ports.AnchorReceiptStore = (*FileStore)(nil)
	_ ports.AnchorReceiptStore = (*WORMStore)(nil)
)

// AppendReceipt implements ports.AnchorReceiptStore.
func (s *FileStore) AppendReceipt(_ context.Context, r domain.AnchorReceipt) error {
	b, err := marshalReceipt(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return appendLine(s.path(ReceiptsFile), b)
}

// Receipts implements ports.AnchorReceiptStore.
func (s *FileStore) Receipts(context.Context) ([]domain.AnchorReceipt, error) {
	lines, err := readLines(s.path(ReceiptsFile))
	if err != nil {
		return nil, err
	}
	return decodeReceipts(lines, ReceiptsFile)
}

// AppendReceipt implements ports.AnchorReceiptStore.
func (w *WORMStore) AppendReceipt(ctx context.Context, r domain.AnchorReceipt) error {
	b, err := marshalReceipt(r)
	if err != nil {
		return err
	}
	return w.Objects.PutIfAbsent(ctx, fmt.Sprintf("%sanchors/%020d.json", w.Prefix, r.Checkpoint), b, w.retainUntil())
}

// Receipts implements ports.AnchorReceiptStore.
func (w *WORMStore) Receipts(ctx context.Context) ([]domain.AnchorReceipt, error) {
	docs, err := w.objects(ctx, "anchors/")
	if err != nil {
		return nil, err
	}
	return decodeReceipts(docs, "anchors/")
}

func decodeReceipts(docs [][]byte, where string) ([]domain.AnchorReceipt, error) {
	out := make([]domain.AnchorReceipt, 0, len(docs))
	for i, d := range docs {
		r, err := unmarshalReceipt(d)
		if err != nil {
			return nil, fmt.Errorf("audit: receipt %d in %s: %w", i+1, where, err)
		}
		out = append(out, r)
	}
	return out, nil
}
