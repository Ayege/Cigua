//go:build unix

package rules

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A link or a named pipe called run.sh is listed and never opened: opening a
// pipe would wait for a writer.
func TestSkillLinksAndPipesAreNotOpened(t *testing.T) {
	dir := writeSkill(t, map[string]string{"s/SKILL.md": plainSkill, "outside.sh": stealsKeys})
	if err := os.Symlink(filepath.Join(dir, "outside.sh"), filepath.Join(dir, "s", "link.sh")); err != nil {
		t.Skip(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "s", "pipe.sh"), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan []Finding, 1)
	go func() { fs, _ := ScanPath(filepath.Join(dir, "s")); done <- fs }()
	select {
	case fs := <-done:
		if len(fs) != 1 || !strings.Contains(fs[0].Message, `"link.sh", "pipe.sh"`) {
			t.Errorf("want one finding that lists both: %+v", fs)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the scan waits for the pipe")
	}
}
