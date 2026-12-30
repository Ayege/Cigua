//go:build unix

package rules

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestHookPipeIsNotOpened: a named pipe in the place of a hook program does not hold the scan.
func TestHookPipeIsNotOpened(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{".claude/settings.json": hookSettings("PreToolUse", "bash hooks/x.sh"), "hooks/y.sh": ""})
	if err := syscall.Mkfifo(filepath.Join(dir, "hooks", "x.sh"), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan []Finding, 1)
	go func() {
		fs, _ := ScanPath(dir)
		done <- fs
	}()
	select {
	case fs := <-done:
		if len(fs) != 1 || fs[0].DetectionID != idHookNotRead {
			t.Fatalf("got %+v", fs)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the scan waits for the pipe")
	}
}
