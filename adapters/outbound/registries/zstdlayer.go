package registries

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// maxZstdWindow is the largest window one zstd frame may declare, and so what
// decoding it may hold in memory: what `zstd -d` accepts by default and what
// the format's highest level needs. A frame states its window, so without a
// cap a layer of a few bytes would have the decoder allocate gigabytes.
const maxZstdWindow = 128 << 20

// zstdReader reads the content of a zstd layer. It only decodes (ADR-0084).
type zstdReader struct{ d *zstd.Decoder }

// newZstdReader starts decoding r, which must start with a zstd or a
// skippable frame. The window cap is checked for each frame before its
// buffers are allocated, frame checksums are verified, no dictionary is
// loaded, and a concurrency of 1 decodes in the caller, with no goroutines.
func newZstdReader(r io.Reader) (*zstdReader, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(4)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var h zstd.Header
	if len(magic) < 4 || h.Decode(magic) == zstd.ErrMagicMismatch {
		return nil, fmt.Errorf("%w: a layer whose media type says zstd does not hold a zstd frame", ErrBadResponse)
	}
	d, err := zstd.NewReader(br,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(maxZstdWindow),
		zstd.WithDecoderMaxMemory(maxZstdWindow))
	if err != nil {
		return nil, err
	}
	return &zstdReader{d: d}, nil
}

func (z *zstdReader) Read(p []byte) (int, error) {
	n, err := z.d.Read(p)
	switch {
	case errors.Is(err, zstd.ErrWindowSizeExceeded), errors.Is(err, zstd.ErrDecoderSizeExceeded):
		err = fmt.Errorf("%w: a zstd frame needs a window of more than %d MiB", ErrLimit, maxZstdWindow>>20)
	case errors.Is(err, zstd.ErrUnknownDictionary):
		err = fmt.Errorf("%w: a zstd frame needs a dictionary", ErrBadResponse)
	}
	return n, err
}

func (z *zstdReader) close() { z.d.Close() }
