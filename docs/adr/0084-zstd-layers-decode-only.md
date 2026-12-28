# ADR-0084: zstd OCI layers are decoded, with one package of klauspost/compress

- Status: Proposed (built 2026-12-28)
- Date: 2026-12-28
- Related: ADR-0001 (the maturity gate, amended here for one module),
  ADR-0037 (registry fetches), threat T264

## Context

KitOps, ModelPack and containerd can push zstd layers. Cigua refused them,
because the standard library has no zstd decoder and a compressed layer stored
as it is would pass a scan unread. So such a model could not be fetched,
scanned or verified from its registry. A Docker layer
(`application/vnd.docker.image.rootfs.diff.tar.zstd`) was not even refused: its
media type was not recognized, and the compressed bytes were stored as one
opaque file.

No foundation governs a zstd library for Go. `github.com/klauspost/compress` is
what containerd uses; it is permissively licensed (BSD-3-Clause, parts Apache-2.0
and MIT), led by one maintainer, and has a security policy.
The expansion plan excludes single-maintainer zstd libraries from the core and
leaves body encodings to Envoy; that stays, since no server links this one. Cigua already has it in `go.mod` as an indirect module, through NATS,
which links its `flate` package into the guard. ADR-0001 lets no such module be
a direct require.

## Decision

1. **One package, one importer, one binary.** Cigua requires
   `github.com/klauspost/compress` directly for its `zstd` package, imported by
   `adapters/outbound/registries` and linked into `cmd/cigua`. The guard, the
   operator, the worker and the broker do not link the decoder.
2. **Decode only.** No shipped code compresses with it. The tests do, to make
   their layers.
3. **The gate holds decision 1.** ADR-0001 gains the allowlist kind `direct`,
   tier T: one exact package path, and a note `ADR-NNNN: imported only by
   <package dir>, linked only into <cmd dir>`. `hack/maturity-gate` reads the
   import graph (`go list -deps ./...` on the guard's release platforms) and
   fails when a package other than the importer imports the listed one, when
   anything here imports another package of its module, when another binary
   links it, directly or through a dependency, or when the ADR has no file. A
   direct require passes only when it is the module the listed package comes
   from. Test files are not read. Another module of this tier is another ADR.
4. **The media type decides, and the bytes must agree.** `+zstd` on a tar or
   raw layer, and Docker's `.tar.zstd`, are decoded. Bytes that do not start with
   a zstd or a skippable frame are refused, as are zstd bytes under a gzip or
   an uncompressed tar media type.
5. **Bounds.** Everything that holds for a gzip layer holds here: the byte, file
   and entry limits, the cap on the decompressed stream, the name rules, no
   links or devices, and the size and sha256 of the stored bytes. In addition:
   - a frame that declares a window over 128 MiB is refused before the window
     is allocated, each frame of a layer on its own. 128 MiB is what `zstd -d`
     accepts by default and what the highest level uses;
   - so decoding holds one window and a few blocks in memory. It runs in the
     caller, with a concurrency of 1;
   - a frame that needs a dictionary is refused;
   - every frame is read to the layer's end, also after the archive's end, so a
     bad checksum, a cut frame or trailing bytes fail the fetch.

## Consequences

- zstd models can be fetched, scanned and verified with `cigua` like gzip ones.
- One decoder of hostile input is ours to keep current, in the CLI only.
  `make vuln` covers it, and `FuzzZstdLayer` runs in `make fuzz`.
- The content of skippable frames is not decoded, by Cigua or by any runtime, so
  it is not scanned. Tools keep an index there (`zstd:chunked`).
- A layer made with `zstd --long=28` or more is refused.
- The gate takes a few seconds more, for a second `go list`.

## Alternatives considered

- **Keep refusing.** Safe, but the model is then scanned by nobody, or
  repacked by hand.
- **Run the `zstd` program.** No new module, but a tool that must be installed,
  and a process to confine.
- **Write a decoder.** Several thousand lines of parsing hostile input, to be
  maintained here.
- **A `go` line for the module, as for a foundation's.** It would let every
  binary import every package of it, compressors included.
