package skillsource

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

func listOne(t *testing.T, dir string) domain.SkillRef {
	t.Helper()
	skills, err := Source{}.Skills(context.Background(), dir)
	if err != nil || len(skills) != 1 {
		t.Fatalf("skills = %+v, %v", skills, err)
	}
	return skills[0]
}

// A file that is rewritten in place after the listing, to the same size and
// with its time of last write set back, is refused: the listing keeps what
// the system records of a change (the inode's change time, which a write
// sets and no ordinary user sets back) and the sum of the file's bytes.
// Either alone refuses it. A file that is swapped for another of the same
// size is refused too, and a file that was edited before the listing, the
// moment before, is read as it then is.
func TestReadRefusesAFileThatChangedSinceTheListingToTheSameSize(t *testing.T) {
	root := t.TempDir()
	write(t, root, "s/SKILL.md", "# s")
	write(t, root, "s/run.sh", "echo one\n")
	write(t, root, "s/swap.sh", "echo one\n")
	write(t, root, "s/keep.sh", "echo one\n")
	write(t, root, "s/empty.txt", "")
	// An edit before the listing, to the same size, right before it.
	write(t, root, "s/keep.sh", "echo ONE\n")
	dir := filepath.Join(root, "s")
	s := listOne(t, dir)
	run, swapped, keep := fileOf(t, s, "run.sh"), fileOf(t, s, "swap.sh"), fileOf(t, s, "keep.sh")
	for _, f := range s.Files {
		if f.Stamp == "" || f.Stamp == unsettled || f.Sum == "" {
			t.Fatalf("%s is listed without what tells a change: %+v", f.Path, f)
		}
	}
	if b, err := (Source{}).Read(context.Background(), s, keep, 1<<20); err != nil || string(b) != "echo ONE\n" {
		t.Errorf("a file that was edited before the listing: %q, %v", b, err)
	}
	if b, err := (Source{}).Read(context.Background(), s, fileOf(t, s, "empty.txt"), 1<<20); err != nil || len(b) != 0 {
		t.Errorf("an empty file: %q, %v", b, err)
	}
	// The rewrite: the same file, the same size, other bytes, and the time
	// of the last write as it was.
	p := filepath.Join(dir, "run.sh")
	before := mustStat(t, p)
	time.Sleep(2 * settle)
	fh, err := os.OpenFile(p, os.O_WRONLY, 0) // #nosec G304 -- a file of the test
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.WriteString("echo two\n"); err != nil {
		t.Fatal(err)
	}
	fh.Close()
	if err := os.Chtimes(p, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	after := mustStat(t, p)
	if !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("the fixture: the same file, size and time of last write")
	}
	if _, err := (Source{}).Read(context.Background(), s, run, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
		t.Errorf("a file rewritten to the same size: %v", err)
	}
	// By the sum alone: the stamp is the file's own, as on a system whose
	// stamp the file's owner can set.
	forged := run
	forged.Stamp = stampOf(after)
	if _, err := (Source{}).Read(context.Background(), s, forged, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
		t.Errorf("a file with other bytes and the stamp it was listed with: %v", err)
	}
	// By the stamp alone, where the system keeps a change time of its own.
	if !changeTime(after).Equal(after.ModTime()) {
		noSum := run
		noSum.Sum = ""
		if _, err := (Source{}).Read(context.Background(), s, noSum, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
			t.Errorf("a file rewritten to the same size, by its change time alone: %v", err)
		}
	}
	// The swap: another file of the same size under the name.
	write(t, root, "new.sh", "echo new\n")
	if err := os.Rename(filepath.Join(root, "new.sh"), filepath.Join(dir, "swap.sh")); err != nil {
		t.Fatal(err)
	}
	if _, err := (Source{}).Read(context.Background(), s, swapped, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
		t.Errorf("another file of the same size under the name: %v", err)
	}
	onlySum := swapped
	onlySum.ID, onlySum.Stamp = "", ""
	if _, err := (Source{}).Read(context.Background(), s, onlySum, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
		t.Errorf("another file of the same size under the name, by its bytes alone: %v", err)
	}
	// The listing taken again reads each file as it now is.
	s = listOne(t, dir)
	if b, err := (Source{}).Read(context.Background(), s, fileOf(t, s, "run.sh"), 1<<20); err != nil || string(b) != "echo two\n" {
		t.Errorf("after a new listing: %q, %v", b, err)
	}
}

// A file that changed less than a step of the clock before it was listed
// could change again and keep its stamp. The listing waits once and looks
// again: a file that is quiet by then is stamped as it then is, and one that
// is gone, or still changing, gets a stamp that no file has, so it is not
// read.
func TestAFileThatChangedJustBeforeTheListingIsLookedAtAgain(t *testing.T) {
	root := t.TempDir()
	write(t, root, "s/SKILL.md", "# s")
	write(t, root, "s/gone.sh", "echo one\n")
	now := time.Now()
	quiet, gone := filepath.Join(root, "s/SKILL.md"), filepath.Join(root, "s/gone.sh")
	infos := []fs.FileInfo{mustStat(t, quiet), mustStat(t, gone)}
	if !fresh(infos[0], now) || fresh(infos[0], now.Add(2*settle)) || !fresh(infos[0], now.Add(-time.Hour)) {
		t.Fatalf("a file is fresh for the length of the wait, and when it is stamped later than now")
	}
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	settled([]string{quiet, gone}, infos, []time.Time{now, now})
	if time.Since(start) < settle {
		t.Errorf("the listing did not wait for a fresh file")
	}
	if infos[0] == nil || infos[1] != nil {
		t.Errorf("the quiet file is kept and the one that is gone is not: %v", infos)
	}
	// A file that is not fresh costs no wait.
	start = time.Now()
	old := []fs.FileInfo{infos[0]}
	settled([]string{quiet}, old, []time.Time{time.Now().Add(time.Hour)})
	if time.Since(start) >= settle || old[0] == nil {
		t.Errorf("a file that was quiet when it was listed is looked at again")
	}
	// A stamp that no file has is not read.
	s := listOne(t, filepath.Join(root, "s"))
	f := fileOf(t, s, "SKILL.md")
	f.Stamp = unsettled
	if _, err := (Source{}).Read(context.Background(), s, f, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
		t.Errorf("a file that kept changing while it was listed: %v", err)
	}
	// A file whose identity the system did not give is not read either, and
	// counts as having a name that no listing gives.
	f = fileOf(t, s, "SKILL.md")
	f.ID = unknownFile
	if _, err := (Source{}).Read(context.Background(), s, f, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
		t.Errorf("a file with no known identity: %v", err)
	}
}

// Every file that is small enough to be sent is listed with the sum of all
// its bytes, up to the largest that is sent, and a file that grew past that
// between the walk and the look at its bytes is summed as it was read: no
// read of a file that is small enough to be sent has that sum.
func TestEveryFileSmallEnoughToBeSentHasTheSumOfItsBytes(t *testing.T) {
	root := t.TempDir()
	write(t, root, "s/SKILL.md", "# s")
	mid := strings.Repeat("a", 512<<10)
	whole := strings.Repeat("b", sumLimit)
	write(t, root, "s/mid.md", mid)
	write(t, root, "s/whole.md", whole)
	s := listOne(t, filepath.Join(root, "s"))
	if got := fileOf(t, s, "mid.md").Sum; got != sumOf([]byte(mid)) {
		t.Errorf("a file of 512 KiB has the sum %q", got)
	}
	if got := fileOf(t, s, "whole.md").Sum; got != sumOf([]byte(whole)) {
		t.Errorf("a file at the largest size that is sent has the sum %q", got)
	}
	grown := filepath.Join(root, "grown.md")
	write(t, root, "grown.md", whole+"c")
	f := domain.SkillFile{Size: 10}
	(Source{}).inspect(&f, grown)
	if f.Sum == "" || f.Sum == sumOf([]byte(whole)) {
		t.Errorf("a file listed small that grew past the limit has the sum %q", f.Sum)
	}
}
