//go:build !unix && !windows

package skillsource

import (
	"io/fs"
	"os"
	"strconv"
)

// maxSameSize bounds the files of one size that are told apart: each new
// file is compared with those of its size seen before it.
const maxSameSize = 256

// identifier names files by what they are on the disk, whatever their name.
// This system gives no number for a file here, so files are compared with
// os.SameFile, among those of one size (two names of one file have one
// size), and each new file gets the next number.
type identifier struct {
	bySize map[int64][]known
	next   int
}

type known struct {
	fi fs.FileInfo
	id string
}

func newIdentifier() *identifier { return &identifier{bySize: map[int64][]known{}} }

// of is a name for the file that every name of it in this walk shares. Past
// maxSameSize files of one size, the rest of that size share one name: they
// are then held back together, which holds back more and never less. How
// many names the file has is not known here (0).
func (i *identifier) of(_ string, fi fs.FileInfo) (id string, names uint64) {
	size := fi.Size()
	for _, k := range i.bySize[size] {
		if os.SameFile(k.fi, fi) {
			return k.id, 0
		}
	}
	if len(i.bySize[size]) >= maxSameSize {
		return "size:" + strconv.FormatInt(size, 10), 0
	}
	i.next++
	id = "file:" + strconv.Itoa(i.next)
	i.bySize[size] = append(i.bySize[size], known{fi, id})
	return id, 0
}

// listed says whether fi, the file as it is opened, is the file with id.
// The names of a walk mean nothing after it, so only the size is compared
// here (Read does that).
func listed(id string, _ *os.File, _ fs.FileInfo) bool { return id != unknownFile }
