package skillsource

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

func fileOf(t *testing.T, s domain.SkillRef, name string) domain.SkillFile {
	t.Helper()
	for _, f := range s.Files {
		if f.Path == name {
			return f
		}
	}
	t.Fatalf("%s is not listed in %s", name, s.Rel)
	return domain.SkillFile{}
}

// Every name of one file has one ID, in one skill and across skills, and two
// files have two, also when their text is the same. A file with a name that
// no skill's listing gives (outside the skills, or in a folder that is not
// entered) says so.
func TestSkillsGiveEveryNameOfAFileOneID(t *testing.T) {
	root := t.TempDir()
	write(t, root, "s1/SKILL.md", "# one")
	write(t, root, "s1/deploy.sh", "TOKEN=x\n")
	write(t, root, "s1/same-text.sh", "TOKEN=x\n")
	write(t, root, "s1/node_modules/pkg/key.js", "k")
	write(t, root, "s2/SKILL.md", "# two")
	write(t, root, "outside.txt", "o")
	for _, l := range [][2]string{{"s1/deploy.sh", "s1/copy.sh"}, {"s1/deploy.sh", "s2/notes.md"}, {"outside.txt", "s2/out.txt"}, {"s1/node_modules/pkg/key.js", "s2/key.js"}} {
		if err := os.Link(filepath.Join(root, l[0]), filepath.Join(root, l[1])); err != nil {
			t.Skip("no hard links here:", err)
		}
	}
	skills, err := Source{}.Skills(context.Background(), root)
	if err != nil || len(skills) != 2 {
		t.Fatalf("skills = %+v, %v", skills, err)
	}
	deploy, linked, other := fileOf(t, skills[0], "deploy.sh"), fileOf(t, skills[0], "copy.sh"), fileOf(t, skills[1], "notes.md")
	if deploy.ID == "" || deploy.ID != linked.ID || deploy.ID != other.ID {
		t.Errorf("three names of one file: %q, %q, %q", deploy.ID, linked.ID, other.ID)
	}
	if same := fileOf(t, skills[0], "same-text.sh"); same.ID == deploy.ID || same.ID == "" {
		t.Errorf("another file with the same text has ID %q", same.ID)
	}
	seen := map[string]string{}
	for _, s := range skills {
		for _, f := range s.Files {
			if f.Folder || f.Link {
				continue
			}
			if f.ID == "" {
				t.Errorf("%s/%s has no ID", s.Rel, f.Path)
			}
			if was, ok := seen[f.ID]; ok && f.ID != deploy.ID {
				t.Errorf("%s and %s/%s share an ID", was, s.Rel, f.Path)
			}
			seen[f.ID] = s.Rel + "/" + f.Path
		}
	}
	if _, names := newIdentifier().of(mustStat(t, filepath.Join(root, "s1/deploy.sh"))); names == 0 {
		t.Skip("this system does not say how many names a file has")
	}
	if deploy.MoreNames || linked.MoreNames || other.MoreNames || fileOf(t, skills[0], "SKILL.md").MoreNames {
		t.Errorf("a file whose names are all listed has none outside the listing: %+v %+v %+v", deploy, linked, other)
	}
	if !fileOf(t, skills[1], "out.txt").MoreNames || !fileOf(t, skills[1], "key.js").MoreNames {
		t.Errorf("a name outside the skills, and one in a folder that is not entered, are names that no listing gives: %+v", skills[1].Files)
	}
}

// A scan of one SKILL.md file lists that file with its ID, so that a second
// name of it elsewhere is known for the same file.
func TestASkillFileScannedAloneHasItsID(t *testing.T) {
	root := t.TempDir()
	write(t, root, "s/SKILL.md", "# one")
	skills, err := Source{}.Skills(context.Background(), filepath.Join(root, "s", "SKILL.md"))
	if err != nil || len(skills) != 1 || len(skills[0].Files) != 1 {
		t.Fatalf("skills = %+v, %v", skills, err)
	}
	f := skills[0].Files[0]
	if f.ID == "" {
		t.Errorf("the file scanned alone has no ID: %+v", f)
	}
	if b, err := (Source{}).Read(context.Background(), skills[0], f, 1<<20); err != nil || string(b) != "# one" {
		t.Errorf("the file is read by that ID: %q, %v", b, err)
	}
}

func mustStat(t *testing.T, p string) os.FileInfo {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// Read refuses a file that is not the one that was listed: another file
// under its name (a rename over it, or a hard link put in its place), and
// the same file at another size. The file as listed is read.
func TestReadRefusesAFileThatIsNotTheOneThatWasListed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "s/SKILL.md", "# s")
	write(t, root, "s/run.sh", "echo one\n")
	write(t, root, "s/grow.sh", "echo one\n")
	write(t, root, "s/keep.sh", "echo one\n")
	write(t, root, "secret.txt", "TOKEN=x\n")
	skills, err := Source{}.Skills(context.Background(), filepath.Join(root, "s"))
	if err != nil || len(skills) != 1 {
		t.Fatalf("skills = %+v, %v", skills, err)
	}
	s := skills[0]
	// After the listing: run.sh becomes another file of the same size, by a
	// rename over it, and grow.sh is written to.
	write(t, root, "new.sh", "echo two\n")
	if err := os.Rename(filepath.Join(root, "new.sh"), filepath.Join(root, "s/run.sh")); err != nil {
		t.Fatal(err)
	}
	write(t, root, "s/grow.sh", "echo one\nTOKEN=x\n")
	if _, err := (Source{}).Read(context.Background(), s, fileOf(t, s, "grow.sh"), 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
		t.Errorf("a file at another size: %v", err)
	}
	if b, err := (Source{}).Read(context.Background(), s, fileOf(t, s, "keep.sh"), 1<<20); err != nil || string(b) != "echo one\n" {
		t.Errorf("the file as it was listed: %q, %v", b, err)
	}
	if !listed("not the id", mustStat(t, filepath.Join(root, "s/keep.sh"))) {
		// Where a file's ID can be read again, another file under the name is
		// refused, and so is a hard link to a file outside the skill.
		if _, err := (Source{}).Read(context.Background(), s, fileOf(t, s, "run.sh"), 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
			t.Errorf("another file of the same size under the name: %v", err)
		}
		keep := fileOf(t, s, "keep.sh")
		if err := os.Remove(filepath.Join(root, "s/keep.sh")); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(root, "secret.txt"), filepath.Join(root, "s/keep.sh")); err != nil {
			t.Skip("no hard links here:", err)
		}
		if _, err := (Source{}).Read(context.Background(), s, keep, 1<<20); !errors.Is(err, ports.ErrSkillFileChanged) {
			t.Errorf("a hard link to another file put under the name: %v", err)
		}
	}
	// A file that no listing gave an ID is read as before.
	if _, err := (Source{}).Read(context.Background(), s, domain.SkillFile{Path: "grow.sh"}, 1<<20); err != nil {
		t.Errorf("a file with no ID: %v", err)
	}
}
