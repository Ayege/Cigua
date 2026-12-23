//go:build windows

package pluginrt

import "io/fs"

// ownedByOther is false on Windows: the user's cache directory is private.
func ownedByOther(fs.FileInfo) bool { return false }
