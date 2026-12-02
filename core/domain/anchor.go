package domain

import "time"

// AnchorReceipt proves that a signed audit checkpoint was recorded in an
// external transparency log (Rekor) at a point in time (Phase 20, threat
// T120). With it, rewriting the audit history needs more than the signing
// key: the log holds an independent, append-only copy of every checkpoint.
type AnchorReceipt struct {
	// Checkpoint is the 1-based position of the checkpoint in the audit log.
	Checkpoint int
	// Digest is the hex SHA-256 of the checkpoint's DSSE pre-authentication
	// encoding: the value the log recorded.
	Digest string
	Log    string // transparency log URL
	// EntryID, LogIndex and IntegratedTime identify the log entry.
	EntryID        string
	LogIndex       int64
	IntegratedTime time.Time
	// Entry is the log's raw entry (JSON), kept so the receipt verifies
	// offline: inclusion proof and signed entry timestamp.
	Entry []byte
}
