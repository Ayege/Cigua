//go:build unix

package skillsource

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/core/ports"
)

// Where a file has a device and an inode, Read checks them: another file of
// the same size under the listed name is refused, whether it was renamed
// over the name or is a hard link to a file outside the skill. The size
// alone would pass both.
func TestReadRefusesAnotherFileOfTheSameSizeUnderTheName(t *testing.T) {
	root := t.TempDir()
	write(t, root, "s/SKILL.md", "# s")
	write(t, root, "s/run.sh", "echo one\n")
	write(t, root, "s/keep.sh", "echo one\n")
	write(t, root, "new.sh", "echo two\n")
	write(t, root, "secret.txt", "TOKEN=xx\n")
	skills, err := Source{}.Skills(context.Background(), filepath.Join(root, "s"))
	if err != nil || len(skills) != 1 {
		t.Fatalf("skills = %+v, %v", skills, err)
	}
	s := skills[0]
	run, keep := fileOf(t, s, "run.sh"), fileOf(t, s, "keep.sh")
	if listed(run.ID, nil, mustStat(t, filepath.Join(root, "s/keep.sh"))) || !listed(keep.ID, nil, mustStat(t, filepath.Join(root, "s/keep.sh"))) {
		t.Fatalf("a file is the listed one by its own ID alone: %q, %q", run.ID, keep.ID)
	}
	if err := os.Rename(filepath.Join(root, "new.sh"), filepath.Join(root, "s/run.sh")); err != nil {
		t.Fatal(err)
	}
	if _, err := (Source{}).Read(context.Background(), s, run, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
		t.Errorf("another file of the same size renamed over the name: %v", err)
	}
	if err := os.Remove(filepath.Join(root, "s/keep.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "secret.txt"), filepath.Join(root, "s/keep.sh")); err != nil {
		t.Skip("no hard links here:", err)
	}
	if _, err := (Source{}).Read(context.Background(), s, keep, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
		t.Errorf("a hard link to a file of the same size outside the skill, put under the name: %v", err)
	}
}

// Where a file has an inode, the identifier says how many names it has: one
// at least, and two once a hard link gives it another. A count of 0 reads as
// not known, and a file's other names would then not be held back.
func TestTheIdentifierSaysHowManyNamesAFileHas(t *testing.T) {
	root := t.TempDir()
	write(t, root, "s/run.sh", "echo one\n")
	p := filepath.Join(root, "s/run.sh")
	if _, names := newIdentifier().of(p, mustStat(t, p)); names != 1 {
		t.Fatalf("a file with one name has %d", names)
	}
	if err := os.Link(p, filepath.Join(root, "other.sh")); err != nil {
		t.Skip("no hard links here:", err)
	}
	if _, names := newIdentifier().of(p, mustStat(t, p)); names != 2 {
		t.Errorf("a file with a second name has %d", names)
	}
}
