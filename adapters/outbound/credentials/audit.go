package credentials

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"sync"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// FileAuditor appends one JSON line per issuance or denial. Records never
// carry credential values (the use case builds them without). It is the
// per-component log of SEC-12 until the hash-chained audit log (Phase 20)
// implements ports.MintAuditor.
type FileAuditor struct {
	mu sync.Mutex
	w  io.Writer
	f  *os.File
}

// NewFileAuditor opens path for appending (0600). "-" writes to stdout.
func NewFileAuditor(path string) (*FileAuditor, error) {
	if path == "-" {
		return &FileAuditor{w: os.Stdout}, nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- operator-configured path
	if err != nil {
		return nil, err
	}
	return &FileAuditor{w: f, f: f}, nil
}

// NewWriterAuditor writes records to w.
func NewWriterAuditor(w io.Writer) *FileAuditor { return &FileAuditor{w: w} }

// Record implements ports.MintAuditor. A record is written and synced
// before the credential is handed out.
func (a *FileAuditor) Record(_ context.Context, r domain.AuditRecord) error {
	b, err := json.Marshal(map[string]any{"time": r.Time.UTC(), "actor": r.Actor, "action": r.Action, "subject": r.Subject, "detail": r.Detail})
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.w.Write(append(b, '\n')); err != nil {
		return err
	}
	if a.f != nil {
		return a.f.Sync()
	}
	return nil
}

// Close closes the file.
func (a *FileAuditor) Close() error {
	if a.f != nil {
		return a.f.Close()
	}
	return nil
}

var _ ports.MintAuditor = (*FileAuditor)(nil)
