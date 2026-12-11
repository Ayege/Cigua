// Package keyfile holds the one rule for the white space around a key read
// from a file, such as a mounted Secret: the guard's session keys (B483) and
// the JetStream flow store's HMAC keys (B512) read their files through it.
package keyfile

import "bytes"

// Space is the white space dropped around a key: ASCII only, as every SDK
// drops it from its session key. Other white space, such as U+00A0, is
// part of the key, so a key never comes out shorter than its bytes.
const Space = " \t\n\v\f\r"

// Trim returns b without the Space around it.
func Trim(b []byte) []byte { return bytes.Trim(b, Space) }
