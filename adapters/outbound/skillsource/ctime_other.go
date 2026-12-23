//go:build !(aix || dragonfly || linux || openbsd || solaris || darwin || freebsd || netbsd)

package skillsource

import (
	"io/fs"
	"time"
)

// changeTime is when the file was last written, as far as this system
// says: the time of the last write, which the file's owner can set. The
// sum of the file's bytes (SkillFile.Sum) is what such a system cannot be
// told otherwise about.
func changeTime(fi fs.FileInfo) time.Time { return fi.ModTime() }
