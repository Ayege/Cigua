// Package sys provides real implementations of the Clock and IDGen ports,
// and random keys.
package sys

import (
	"crypto/rand"
	"fmt"
	"time"
)

// Clock is the wall clock.
type Clock struct{}

// Now returns the current time.
func (Clock) Now() time.Time { return time.Now() }

// IDGen generates random UUIDv4 strings.
type IDGen struct{}

// NewID returns a random UUIDv4.
func (IDGen) NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// RandomKey returns n random bytes from the operating system's generator.
func RandomKey(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("random key: %w", err)
	}
	return b, nil
}
