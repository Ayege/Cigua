package skillsource

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"strconv"
	"time"
)

const (
	// unknownFile is the ID of a file whose identity the system did not
	// give. Every such file shares it, so they are held back together, and
	// no opened file is ever that file, so none of them is read: more is
	// held back, never less. manyNames is how many names such a file is
	// taken to have: more than any listing gives.
	unknownFile = "unknown"
	manyNames   = ^uint64(0)
	// unsettled is the Stamp of a file that kept changing while it was
	// listed. No opened file has it, so the file is not read.
	unsettled = "unsettled"
	// settle is longer than the step of the clock that a system stamps a
	// change with (up to 10 ms on Linux). A file that changed less than
	// that long before it was listed could change again and keep its
	// stamp, so the listing waits that long once and looks at it again.
	settle = 20 * time.Millisecond
	// sumLimit is the largest file whose bytes are summed when it is
	// listed: a larger one is never sent.
	sumLimit = 1 << 20
)

func fileID(volume, index uint64) string {
	return strconv.FormatUint(volume, 36) + ":" + strconv.FormatUint(index, 36)
}

// stampOf is what the system records of the file's last change, with its
// size: any write to the file gives it another.
func stampOf(fi fs.FileInfo) string {
	return strconv.FormatInt(changeTime(fi).UnixNano(), 36) + ":" + strconv.FormatInt(fi.Size(), 36)
}

// sumOf is the SHA-256 of a file's bytes.
func sumOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// fresh says whether the file changed less than settle before now, or is
// stamped later than now: its stamp may not tell the next change apart.
func fresh(fi fs.FileInfo, now time.Time) bool {
	return changeTime(fi).After(now.Add(-settle))
}

// settled looks again, after one wait of settle, at each of the files that
// were fresh when they were listed, and gives each its regular file as it
// then is, or nil for one that is gone, is no regular file any more or is
// fresh again. paths[i], infos[i] and seen[i] are a file, what was read of
// it and when; infos is changed in place.
func settled(paths []string, infos []fs.FileInfo, seen []time.Time) {
	var again []int
	for i, fi := range infos {
		if fresh(fi, seen[i]) {
			again = append(again, i)
		}
	}
	if len(again) == 0 {
		return
	}
	time.Sleep(settle)
	for _, i := range again {
		now := time.Now()
		fi, err := os.Lstat(paths[i])
		if err != nil || !fi.Mode().IsRegular() || fresh(fi, now) {
			infos[i] = nil
			continue
		}
		infos[i] = fi
	}
}
