//go:build !darwin

package gatefile

import (
	"io/fs"
	"time"
)

func birth(st fs.FileInfo) time.Time { return st.ModTime() }
