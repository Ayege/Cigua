package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// PayloadType is the DSSE payload type for in-toto statements.
const PayloadType = "application/vnd.in-toto+json"

// StatementType is the in-toto Statement v1 type.
const StatementType = "https://in-toto.io/Statement/v1"

// algSHA256 names the digest algorithm in statements and log entries.
const algSHA256 = "sha256"

// Signer signs with a private key and verifies against trusted public keys.
type Signer struct {
	Private *ecdsa.PrivateKey  // nil for verify-only
	Trusted []*ecdsa.PublicKey // verification keys (Private's key is trusted implicitly)
}

var _ ports.AttestationSigner = (*Signer)(nil)

// PAE is the DSSE v1 pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

type statementJSON struct {
	Type          string         `json:"_type"`
	Subject       []subjectJSON  `json:"subject"`
	PredicateType string         `json:"predicateType"`
	Predicate     map[string]any `json:"predicate"`
}

type subjectJSON struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// MarshalStatement renders an in-toto v1 statement.
func MarshalStatement(s domain.Statement) ([]byte, error) {
	st := statementJSON{Type: StatementType, PredicateType: s.PredicateType, Predicate: s.Predicate}
	if st.Predicate == nil {
		st.Predicate = map[string]any{}
	}
	for _, sub := range s.Subjects {
		st.Subject = append(st.Subject, subjectJSON{Name: sub.Name, Digest: sub.Digest})
	}
	return json.Marshal(st)
}

// UnmarshalStatement parses an in-toto v1 statement.
func UnmarshalStatement(b []byte) (domain.Statement, error) {
	var st statementJSON
	if err := json.Unmarshal(b, &st); err != nil {
		return domain.Statement{}, err
	}
	if st.Type != StatementType {
		return domain.Statement{}, fmt.Errorf("unsupported statement type %q", st.Type)
	}
	out := domain.Statement{PredicateType: st.PredicateType, Predicate: st.Predicate}
	for _, s := range st.Subject {
		out.Subjects = append(out.Subjects, domain.Subject{Name: s.Name, Digest: s.Digest})
	}
	return out, nil
}

// Sign implements ports.AttestationSigner.
func (s *Signer) Sign(_ context.Context, st domain.Statement) (domain.Envelope, error) {
	if s.Private == nil {
		return domain.Envelope{}, errors.New("no private key configured")
	}
	payload, err := MarshalStatement(st)
	if err != nil {
		return domain.Envelope{}, err
	}
	h := sha256.Sum256(PAE(PayloadType, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, s.Private, h[:])
	if err != nil {
		return domain.Envelope{}, err
	}
	return domain.Envelope{PayloadType: PayloadType, Payload: payload,
		Signatures: []domain.Signature{{KeyID: KeyID(&s.Private.PublicKey), Sig: sig}}}, nil
}

// Verify implements ports.AttestationSigner: at least one signature must
// verify against a trusted key.
func (s *Signer) Verify(_ context.Context, e domain.Envelope) (domain.Statement, error) {
	keys := append([]*ecdsa.PublicKey{}, s.Trusted...)
	if s.Private != nil {
		keys = append(keys, &s.Private.PublicKey)
	}
	st, _, err := verifyKeys(e, keys)
	return st, err
}

// verifyKeys checks that at least one signature of e verifies against one
// of keys, and returns the statement and the key that verified.
func verifyKeys(e domain.Envelope, keys []*ecdsa.PublicKey) (domain.Statement, *ecdsa.PublicKey, error) {
	if e.PayloadType != PayloadType {
		return domain.Statement{}, nil, fmt.Errorf("unexpected payload type %q", e.PayloadType)
	}
	if len(keys) == 0 {
		return domain.Statement{}, nil, errors.New("no trusted keys configured")
	}
	h := sha256.Sum256(PAE(e.PayloadType, e.Payload))
	for _, sig := range e.Signatures {
		for _, k := range keys {
			if ecdsa.VerifyASN1(k, h[:], sig.Sig) {
				st, err := UnmarshalStatement(e.Payload)
				return st, k, err
			}
		}
	}
	return domain.Statement{}, nil, errors.New("no signature verified against a trusted key")
}

type envelopeJSON struct {
	PayloadType string    `json:"payloadType"`
	Payload     []byte    `json:"payload"` // base64 by encoding/json
	Signatures  []sigJSON `json:"signatures"`
}

type sigJSON struct {
	KeyID string `json:"keyid"`
	Sig   []byte `json:"sig"`
}

// MarshalEnvelope renders a DSSE envelope as JSON (base64 payload and sigs).
func MarshalEnvelope(e domain.Envelope) ([]byte, error) {
	out := envelopeJSON{PayloadType: e.PayloadType, Payload: e.Payload}
	for _, s := range e.Signatures {
		out.Signatures = append(out.Signatures, sigJSON{KeyID: s.KeyID, Sig: s.Sig})
	}
	return json.MarshalIndent(out, "", "  ")
}

// UnmarshalEnvelope parses a DSSE envelope JSON.
func UnmarshalEnvelope(b []byte) (domain.Envelope, error) {
	var in envelopeJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return domain.Envelope{}, err
	}
	out := domain.Envelope{PayloadType: in.PayloadType, Payload: in.Payload}
	for _, s := range in.Signatures {
		out.Signatures = append(out.Signatures, domain.Signature{KeyID: s.KeyID, Sig: s.Sig})
	}
	return out, nil
}
