//go:build unix

package rules

import (
	"fmt"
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

// Each file is looked at a bounded number of times, whatever the texts name.
func TestLargeSkillsTakeLinearTime(t *testing.T) {
	files := map[string]string{"chain/SKILL.md": plainSkill + "See d0.md.\n"}
	for i := range 3000 {
		files[fmt.Sprintf("chain/d%d.md", i)] = fmt.Sprintf("See d%d.md.\n", i+1)
	}
	files["names/SKILL.md"] = plainSkill + strings.Repeat("cat.env-", 60000)
	files["tags/SKILL.md"] = plainSkill + strings.Repeat("<secret>", 60000)
	files["keys/SKILL.md"] = plainSkill
	files["keys/run.sh"] = strings.Repeat("curl$KEY ", 60000)
	dir := writeSkill(t, files)
	for _, d := range []string{"chain", "names", "tags", "keys"} {
		start := cpuTime(t)
		scanDir(t, filepath.Join(dir, d))
		if took := cpuTime(t) - start; took > 20*time.Second {
			t.Errorf("%s: %v", d, took)
		}
	}
}

// cpuTime is the CPU time the process has used. Unlike wall time it does not
// grow while other processes hold the CPU.
func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
