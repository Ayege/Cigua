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
	"slices"
	"strings"
)

// Layer annotations that name a layer's file or mark a packed directory.
const (
	ociFilePath = "org.cncf.model.filepath"     // ModelPack and KitOps raw layers
	orasUnpack  = "io.deis.oras.content.unpack" // ORAS: a directory packed as tar+gzip
	whiteout    = ".wh."                        // OCI whiteout file prefix
	opaque      = ".wh..wh..opq"                // OCI opaque whiteout: hides its directory's children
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
	zstd bool   // the layer is zstd-compressed
	blob bool   // name is the layer's digest (blobs/sha256/HEX)
	// changeset: a container image layer, which the runtime applies, so its
	// whiteouts remove what earlier layers wrote. KitOps, ModelPack
	// and ORAS layers are extracted, and a .wh. name there is a file.
	changeset bool
}

// planLayer decides how a layer is written:
//   - a layer with an org.opencontainers.image.title annotation is one file of
//     that name (ORAS pushes files that way, with a tar media type whatever
//     they hold), unless ORAS marks it as a packed directory;
//   - a tar layer (media type format "tar", uncompressed or compressed with
//     gzip or zstd: container image layers such as a modelcar's, KitOps
//     ModelKit and ModelPack layers) is unpacked;
//   - a raw layer (KitOps and ModelPack ".raw") is one file, named by its
//     org.cncf.model.filepath annotation, decompressed when it is "+gzip"
//     or "+zstd";
//   - any other layer is one file, blobs/sha256/HEX.
//
// Only container image layers (OCI image and Docker layer media types, not
// packed by ORAS) are changesets whose whiteouts apply.
//
// The media type decides the compression, and the bytes must agree with it. A
// tar or raw layer in any other compression, or encrypted, is refused: storing
// its bytes would hide the files from every scanner.
func planLayer(d ociDescriptor) (layerPlan, error) {
	format, compression := layerMediaType(d.MediaType)
	byDigest := layerPlan{name: "blobs/sha256/" + d.Digest[len(digestPrefix):], blob: true}
	title, titled := d.Annotations[ociTitle]
	packed := titled && d.Annotations[orasUnpack] == "true"
	switch {
	case packed:
		format = "tar"
	case titled:
		name, err := safeRelPath(title)
		return layerPlan{name: name}, err
	case format != "tar" && format != "raw":
		return byDigest, nil
	}
	if compression != "" && compression != "gzip" && compression != "zstd" {
		return layerPlan{}, fmt.Errorf("%w: layer media type %q is not supported (only uncompressed, gzip and zstd layers are unpacked)",
			ErrBadResponse, truncate(d.MediaType, 128))
	}
	p := layerPlan{tar: format == "tar", gzip: compression == "gzip", zstd: compression == "zstd"}
	if p.tar {
		p.changeset = !packed && imageLayer(d.MediaType)
		return p, nil
	}
	fp, named := d.Annotations[ociFilePath]
	if !named {
		byDigest.gzip, byDigest.zstd = p.gzip, p.zstd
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
	for _, c := range []string{"gzip", "zstd"} { // Docker image layers
		if b, ok := strings.CutSuffix(base, ".tar."+c); ok && compression == "" {
			base, compression = b+".tar", c
		}
	}
	return base[strings.LastIndexByte(base, '.')+1:], compression
}

// imageLayer reports whether mt is a container image layer media type: the
// OCI image spec's (nondistributable included) or Docker's.
func imageLayer(mt string) bool {
	mt = strings.ToLower(mt)
	return strings.HasPrefix(mt, "application/vnd.oci.image.layer.") || strings.HasPrefix(mt, "application/vnd.docker.image.rootfs.")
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

// unpacked is what writing one layer left out: archive entries not written
// (links and devices) and the files of earlier layers its whiteouts removed,
// in name order.
type unpacked struct {
	skipped int
	removed []string
}

// unpack downloads a layer that is compressed or an archive, writes what it
// holds into dst, and checks the size and digest of the bytes as stored. A
// check that fails after files were written fails the fetch, which removes
// the whole directory.
func (s *ociSession) unpack(ctx context.Context, dst *dest, l ociDescriptor, p layerPlan) (u unpacked, err error) {
	body, err := s.blobBody(ctx, l.Digest)
	if err != nil {
		return u, err
	}
	defer drainClose(body)
	h := sha256.New()
	limited := &io.LimitedReader{R: body, N: l.Size + 1}
	stored := io.TeeReader(limited, h)
	content := stored
	if p.gzip {
		zr, zerr := gzip.NewReader(stored)
		if zerr != nil {
			return u, layerErr(zerr)
		}
		content = zr
	}
	if p.zstd {
		zr, zerr := newZstdReader(stored)
		if zerr != nil {
			return u, layerErr(zerr)
		}
		defer zr.close()
		content = zr
	}
	if p.tar {
		u, err = unpackTar(dst, content, p.changeset)
		if err == nil && p.zstd {
			// What follows the archive's end, so that every frame is read and
			// its checksum checked.
			_, err = io.Copy(io.Discard, &capReader{r: content, left: archiveBudget(dst)})
			err = layerErr(err)
		}
	} else {
		err = layerErr(dst.write(p.name, content, -1, ""))
	}
	if err != nil {
		return u, err
	}
	// The rest of the stored bytes (an archive's trailing padding) for the
	// digest: read as stored, not decompressed.
	if _, err := io.Copy(io.Discard, stored); err != nil {
		return u, layerErr(err)
	}
	n := l.Size + 1 - limited.N
	if got := hex.EncodeToString(h.Sum(nil)); n != l.Size || got != l.Digest[len(digestPrefix):] {
		return u, fmt.Errorf("%w: layer %s is %d bytes with sha256 %s", ErrDigestMismatch, l.Digest, n, got)
	}
	return u, nil
}

// unpackTar writes the directories and regular files of one tar layer into
// dst through its os.Root, under the fetch limits. Every entry counts toward
// MaxFiles. Symbolic and hard links, devices and FIFOs are never created.
// A regular file replaces one of the same name from an earlier layer, as in
// the image's file system; a name twice in one layer is refused. In a
// changeset (a container image layer) the whiteouts are applied once the
// archive is read, to what earlier layers wrote only (OCI image spec,
// layer.md): .wh.NAME removes the file or directory NAME beside it,
// .wh..wh..opq the children of its directory. The decompressed stream is
// bounded by the remaining byte budget plus tarEntryOverhead for each entry
// MaxFiles allows, so a flood of headers is a limit error.
func unpackTar(dst *dest, r io.Reader, changeset bool) (u unpacked, err error) {
	tr := tar.NewReader(&capReader{r: r, left: archiveBudget(dst)})
	inLayer := map[string]bool{}
	var hides []hidden
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return u, layerErr(err)
		}
		if dst.entries++; dst.entries > dst.lim.MaxFiles {
			return u, fmt.Errorf("%w: more than %d archive entries", ErrLimit, dst.lim.MaxFiles)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name, err := entryName(hdr.Name)
		if err != nil {
			return u, err
		}
		if name == "" {
			continue
		}
		if changeset && strings.HasPrefix(path.Base(name), whiteout) {
			h, ok, err := whiteoutOf(name)
			if err != nil {
				return u, err
			}
			if ok {
				hides = append(hides, h)
			}
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := dst.mkdir(name); err != nil {
				return u, err
			}
		case tar.TypeReg, tar.TypeGNUSparse:
			if inLayer[name] {
				return u, fmt.Errorf("%w: %q is twice in one layer", ErrUnsafePath, name)
			}
			inLayer[name] = true
			if err := dst.drop(name); err != nil {
				return u, err
			}
			if err := dst.write(name, tr, hdr.Size, ""); err != nil {
				return u, layerErr(err)
			}
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			u.skipped++
		default:
			return u, fmt.Errorf("%w: archive entry %q has unsupported type %q", ErrBadResponse, name, hdr.Typeflag)
		}
	}
	for _, h := range hides {
		removed, err := dst.whiteout(h.target, h.opaque, inLayer)
		if err != nil {
			return u, err
		}
		u.removed = append(u.removed, removed...)
	}
	slices.Sort(u.removed)
	return u, nil
}

// archiveBudget is how many decompressed bytes a layer archive may still give.
func archiveBudget(dst *dest) int64 {
	return dst.lim.MaxTotalBytes - dst.total + int64(dst.lim.MaxFiles)*tarEntryOverhead
}

// hidden is what one whiteout hides: the file or directory target, or with
// opaque the children of directory target ("" for the root).
type hidden struct {
	target string
	opaque bool
}

// whiteoutOf reads the whiteout entry name (already validated). A whiteout
// that names nothing, or "." or "..", is refused; another reserved .wh..wh.
// name hides nothing (ok is false).
func whiteoutOf(name string) (h hidden, ok bool, err error) {
	dir, base := path.Split(name)
	switch {
	case base == opaque:
		return hidden{target: strings.TrimSuffix(dir, "/"), opaque: true}, true, nil
	case strings.HasPrefix(base, whiteout+whiteout):
		return hidden{}, false, nil
	case base == whiteout:
		return hidden{}, false, fmt.Errorf("%w: whiteout %q names no file", ErrBadResponse, name)
	}
	target, err := safeRelPath(dir + base[len(whiteout):])
	return hidden{target: target}, err == nil, err
}

// layerErr marks an error reading a layer (a truncated or corrupt archive or
// compression) as ErrBadResponse. A limit, name or digest error keeps its own.
func layerErr(err error) error {
	if err == nil || errors.Is(err, ErrLimit) || errors.Is(err, ErrUnsafePath) || errors.Is(err, ErrDigestMismatch) || errors.Is(err, ErrBadResponse) {
		return err
	}
	return fmt.Errorf("%w: layer: %w", ErrBadResponse, err)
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
