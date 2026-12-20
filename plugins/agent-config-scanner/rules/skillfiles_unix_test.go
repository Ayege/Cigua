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
// Four times the text may take about four times as long; sixteen times would
// be a search that starts over at each match.
func TestLargeSkillsTakeLinearTime(t *testing.T) {
	chain := func(n int) map[string]string {
		files := map[string]string{"s/SKILL.md": plainSkill + "See d0.md.\n"}
		for i := range n / 10 {
			files[fmt.Sprintf("s/d%d.md", i)] = fmt.Sprintf("See d%d.md.\n", i+1)
		}
		return files
	}
	repeated := func(s string) func(n int) map[string]string {
		return func(n int) map[string]string {
			return map[string]string{"s/SKILL.md": plainSkill + strings.Repeat(s, n)}
		}
	}
	for name, files := range map[string]func(n int) map[string]string{
		"chain": chain, "names": repeated("cat.env-"), "tags": repeated("<secret>"),
		"keys": func(n int) map[string]string {
			return map[string]string{"s/SKILL.md": plainSkill, "s/run.sh": strings.Repeat("curl$KEY ", n)}
		},
	} {
		took := func(n int) time.Duration {
			dir := writeSkill(t, files(n))
			start := cpuTime(t)
			scanDir(t, dir)
			return cpuTime(t) - start
		}
		if small, large := took(3000), took(12000); large > 9*small+300*time.Millisecond {
			t.Errorf("%s: %v, and %v for four times as much", name, small, large)
		} else {
			t.Logf("%s: %v, %v", name, small, large)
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
