#!/usr/bin/env bash
# Puts the Tika jar and the faster-whisper model that the extractor images pin
# into the cache phase15-multimodal.sh reads. The URLs and SHA-256 sums are
# read from the plugins' Dockerfiles (their ADD --checksum lines), so each
# file has one pin. A download goes to FILE.part and is renamed only when its
# sum matches, so the cache never holds another file under a pinned name.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
. "$ROOT/hack/lib/extractors.sh"

# pins DOCKERFILE: "SHA256 URL" for each ADD --checksum=sha256:HEX of it, with
# continued lines joined and ARG MODEL_URL filled in. A sum given as a
# variable (the FFmpeg source of the image build) is not a media file.
pins() {
  awk '
    { line = line $0 }
    /\\$/ { sub(/\\$/, " ", line); next }
    {
      n = split(line, f, " ")
      if (f[1] == "ARG" && f[2] ~ /^MODEL_URL=/) model = substr(f[2], 11)
      if (f[1] == "ADD" && f[2] ~ /^--checksum=sha256:[0-9a-f]+$/) {
        url = f[3]
        sub(/^\$\{MODEL_URL\}/, model, url)
        print substr(f[2], 19), url
      }
      line = ""
    }' "$1"
}

# fetch SHA256 URL FILE: FILE holds the bytes of URL with that sum.
fetch() {
  if [ -f "$3" ] && echo "$1  $3" | sha256sum --check --status; then return 0; fi
  mkdir -p "$(dirname "$3")"
  curl -fsSL --retry 3 -o "$3.part" "$2"
  echo "$1  $3.part" | sha256sum --check --status || { echo "checksum mismatch: $2" >&2; return 1; }
  mv "$3.part" "$3"
}

# fetch_pins DOCKERFILE CACHEDIR WANT: fetches the WANT files DOCKERFILE pins.
# Another number of pins fails: the parsing above must not skip one unseen.
fetch_pins() {
  local list sha url
  list=$(pins "$1")
  [ "$(grep -c . <<<"$list")" = "$3" ] || { echo "$1: want $3 pinned files, read: $list" >&2; return 1; }
  while read -r sha url; do
    fetch "$sha" "$url" "$(extractor_cache "$2/${url##*/}")"
  done <<<"$list"
}

fetch_pins plugins/doc-extractor/Dockerfile tika 1
fetch_pins plugins/asr-extractor/Dockerfile models/faster-whisper-small 4
echo "media files are in the extractor cache"
