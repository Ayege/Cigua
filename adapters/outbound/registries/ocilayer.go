package registries

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// Layer annotations that name a layer's file or mark a packed directory.
const (
	ociFilePath = "org.cncf.model.filepath"     // ModelPack and KitOps raw layers
	orasUnpack  = "io.deis.oras.content.unpack" // ORAS: a directory packed as tar+gzip
	whiteout    = ".wh."                        // OCI whiteout file prefix
	// tarEntryOverhead is what one archive entry may add to the decompressed
	// stream besides file content: its header blocks, PAX records, a long
	// name and padding.
	tarEntryOverhead = 8 << 10
)

// layerPlan says how one OCI layer is written.
type layerPlan struct {
	name string // the one file the layer is written as; "" when it is unpacked
	tar  bool   // the layer is a tar archive to unpack
	gzip bool   // the layer is gzip-compressed
	blob bool   // name is the layer's digest (blobs/sha256/HEX)
}

// planLayer decides how a layer is written:
//   - a layer with an org.opencontainers.image.title annotation is one file of
//     that name (ORAS pushes files that way, with a tar media type whatever
//     they hold), unless ORAS marks it as a packed directory;
//   - a tar layer (media type format "tar", compressed with gzip or not:
//     container image layers such as a modelcar's, KitOps ModelKit and
//     ModelPack layers) is unpacked;
//   - a raw layer (KitOps and ModelPack ".raw") is one file, named by its
//     org.cncf.model.filepath annotation, gunzipped when it is "+gzip";
//   - any other layer is one file, blobs/sha256/HEX.
//
// zstd and encrypted tar and raw layers are refused: the standard library has
// no zstd decoder, and storing the compressed bytes would hide the files from
// every scanner.
func planLayer(d ociDescriptor) (layerPlan, error) {
	format, compression := layerMediaType(d.MediaType)
	byDigest := layerPlan{name: "blobs/sha256/" + d.Digest[len(digestPrefix):], blob: true}
	title, titled := d.Annotations[ociTitle]
	switch {
	case titled && d.Annotations[orasUnpack] == "true":
		format = "tar"
	case titled:
		name, err := safeRelPath(title)
		return layerPlan{name: name}, err
	case format != "tar" && format != "raw":
		return byDigest, nil
	}
	if compression != "" && compression != "gzip" {
		return layerPlan{}, fmt.Errorf("%w: layer media type %q is not supported (only uncompressed and gzip layers are unpacked)",
			ErrBadResponse, truncate(d.MediaType, 128))
	}
	p := layerPlan{tar: format == "tar", gzip: compression == "gzip"}
	if p.tar {
		return p, nil
	}
	fp, named := d.Annotations[ociFilePath]
	if !named {
		byDigest.gzip = p.gzip
		return byDigest, nil
	}
	var err error
	p.name, err = entryName(fp)
	if err == nil && p.name == "" {
		err = fmt.Errorf("%w: empty file path", ErrUnsafePath)
	}
	return p, err
}

// layerMediaType returns the format ("tar", "raw" or the last dotted part of
// the type) and the compression suffix ("" when none) of a layer media type.
func layerMediaType(mt string) (format, compression string) {
	base, compression, _ := strings.Cut(strings.ToLower(mt), "+")
	if b, ok := strings.CutSuffix(base, ".tar.gzip"); ok && compression == "" { // Docker image layers
		base, compression = b+".tar", "gzip"
	}
	return base[strings.LastIndexByte(base, '.')+1:], compression
}

// entryName validates an archive entry or file path annotation. A leading
// "./" and a trailing "/" are dropped; "" is the archive's root.
func entryName(name string) (string, error) {
	for strings.HasPrefix(name, "./") {
		name = name[2:]
	}
	name = strings.TrimSuffix(name, "/")
	if name == "" || name == "." {
		return "", nil
	}
	return safeRelPath(name)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// unpack downloads a layer that is compressed or an archive, writes what it
// holds into dst, and checks the size and digest of the bytes as stored. A
// check that fails after files were written fails the fetch, which removes
// the whole directory. It returns the number of archive entries not written
// (links, devices, whiteouts).
func (s *ociSession) unpack(ctx context.Context, dst *dest, l ociDescriptor, p layerPlan) (skipped int, err error) {
	body, err := s.blobBody(ctx, l.Digest)
	if err != nil {
		return 0, err
	}
	defer drainClose(body)
	h := sha256.New()
	stored := &countReader{r: io.TeeReader(io.LimitReader(body, l.Size+1), h)}
	var content io.Reader = stored
	if p.gzip {
		zr, zerr := gzip.NewReader(stored)
		if zerr != nil {
			return 0, layerErr(zerr)
		}
		content = zr
	}
	if p.tar {
		skipped, err = unpackTar(dst, content)
	} else {
		err = layerErr(dst.write(p.name, content, -1, ""))
	}
	if err != nil {
		return skipped, err
	}
	// The rest of the stored bytes (an archive's trailing padding) for the
	// digest: read as stored, not decompressed.
	if _, err := io.Copy(io.Discard, stored); err != nil {
		return skipped, layerErr(err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); stored.n != l.Size || got != l.Digest[len(digestPrefix):] {
		return skipped, fmt.Errorf("%w: layer %s is %d bytes with sha256 %s", ErrDigestMismatch, l.Digest, stored.n, got)
	}
	return skipped, nil
}

// unpackTar writes the directories and regular files of one tar layer into
// dst through its os.Root, under the fetch limits. Every entry counts toward
// MaxFiles. Symbolic and hard links, devices, FIFOs and whiteouts are never
// created; a link's target, when it is in the image, is written under its own
// name. A whiteout does not remove anything, so a file a later layer deletes
// is still scanned. A regular file replaces one of the same name from an
// earlier layer, as in the image's file system; a name twice in one layer is
// refused. The decompressed stream is bounded by what the remaining byte
// budget and the entry count allow, so a flood of headers is a limit error.
func unpackTar(dst *dest, r io.Reader) (skipped int, err error) {
	budget := dst.lim.MaxTotalBytes - dst.total + int64(dst.lim.MaxFiles)*tarEntryOverhead
	tr := tar.NewReader(&capReader{r: r, left: budget})
	inLayer := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return skipped, nil
		}
		if err != nil {
			return skipped, layerErr(err)
		}
		if dst.entries++; dst.entries > dst.lim.MaxFiles {
			return skipped, fmt.Errorf("%w: more than %d archive entries", ErrLimit, dst.lim.MaxFiles)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name, err := entryName(hdr.Name)
		if err != nil {
			return skipped, err
		}
		if name == "" {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := dst.mkdir(name); err != nil {
				return skipped, err
			}
		case tar.TypeReg, tar.TypeGNUSparse:
			if strings.HasPrefix(path.Base(name), whiteout) {
				skipped++
				continue
			}
			if inLayer[name] {
				return skipped, fmt.Errorf("%w: %q is twice in one layer", ErrUnsafePath, name)
			}
			inLayer[name] = true
			if err := dst.drop(name); err != nil {
				return skipped, err
			}
			if err := dst.write(name, tr, hdr.Size, ""); err != nil {
				return skipped, layerErr(err)
			}
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			skipped++
		default:
			return skipped, fmt.Errorf("%w: archive entry %q has unsupported type %q", ErrBadResponse, name, hdr.Typeflag)
		}
	}
}

// layerErr marks an error reading a layer (a truncated or corrupt archive or
// compression) as ErrBadResponse. A limit, name or digest error keeps its own.
func layerErr(err error) error {
	if err == nil || errors.Is(err, ErrLimit) || errors.Is(err, ErrUnsafePath) || errors.Is(err, ErrDigestMismatch) || errors.Is(err, ErrBadResponse) {
		return err
	}
	return fmt.Errorf("%w: layer: %w", ErrBadResponse, err)
}

// countReader counts the bytes read through it.
type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// capReader fails with ErrLimit once more than left bytes were read.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return n, fmt.Errorf("%w: a layer archive decompresses to more than its files and entries allow", ErrLimit)
	}
	return n, err
}
