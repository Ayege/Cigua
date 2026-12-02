package attest

import "testing"

// FuzzDecode feeds untrusted bytes (admission inputs, OCI referrers) to the
// DSSE envelope and in-toto statement decoders.
func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"k","sig":"AAAA"}]}`))
	f.Add([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"m","digest":{"sha256":"aa"}}],"predicateType":"https://thureon.dev/scan/v1","predicate":{"passed":true}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if e, err := UnmarshalEnvelope(b); err == nil {
			_, _ = UnmarshalStatement(e.Payload)
			_ = PAE(e.PayloadType, e.Payload)
		}
		_, _ = UnmarshalStatement(b)
		_, _ = ParsePublicKey(b)
	})
}
