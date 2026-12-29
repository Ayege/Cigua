package skillsource

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
)

func write(t *testing.T, root, rel, text string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func names(s domain.SkillRef) []string {
	var out []string
	for _, f := range s.Files {
		out = append(out, f.Path)
	}
	slices.Sort(out)
	return out
}

func TestSkillsFindsEachFolderWithASkillMDAndGivesFilesToTheDeepest(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a/SKILL.md", "# a")
	write(t, root, "a/scripts/run.sh", "echo")
	write(t, root, "a/inner/skill.md", "# inner") // another case, another skill
	write(t, root, "a/inner/x.py", "print(1)")
	write(t, root, "b/Skill.MD", "# b")
	write(t, root, "c/readme.md", "not a skill")
	skills, err := Source{}.Skills(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 3 || skills[0].Rel != "a" || skills[1].Rel != "a/inner" || skills[2].Rel != "b" {
		t.Fatalf("skills = %+v", skills)
	}
	if got := strings.Join(names(skills[0]), ","); got != "SKILL.md,scripts/run.sh" {
		t.Errorf("a = %s", got)
	}
	if got := strings.Join(names(skills[1]), ","); got != "skill.md,x.py" {
		t.Errorf("inner = %s", got)
	}
	if skills[0].Name != "a" || skills[1].Name != "inner" {
		t.Errorf("names: %s %s", skills[0].Name, skills[1].Name)
	}
}

func TestSkillsRootCanBeASkillAndASingleFileIsOne(t *testing.T) {
	root := t.TempDir()
	write(t, root, "SKILL.md", "# root")
	write(t, root, "lib/a.py", "x")
	skills, err := Source{}.Skills(context.Background(), root)
	if err != nil || len(skills) != 1 || skills[0].Rel != "" || skills[0].Name != filepath.Base(root) || len(skills[0].Files) != 2 {
		t.Fatalf("root skill: %+v %v", skills, err)
	}
	one, err := Source{}.Skills(context.Background(), filepath.Join(root, "SKILL.md"))
	if err != nil || len(one) != 1 || len(one[0].Files) != 1 || one[0].Files[0].Path != "SKILL.md" {
		t.Errorf("one file: %+v %v", one, err)
	}
	none, err := Source{}.Skills(context.Background(), filepath.Join(root, "lib", "a.py"))
	if err != nil || len(none) != 0 {
		t.Errorf("a file that is no SKILL.md is no skill: %+v %v", none, err)
	}
}

func TestLinksAreListedNeverFollowed(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	write(t, outside, "id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----")
	write(t, root, "a/SKILL.md", "# a")
	if err := os.Symlink(filepath.Join(outside, "id_rsa"), filepath.Join(root, "a", "notes.txt")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "a", "dir")); err != nil {
		t.Fatal(err)
	}
	skills, err := Source{}.Skills(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	links := map[string]bool{}
	for _, f := range skills[0].Files {
		if f.Link {
			links[f.Path] = true
		}
		if strings.Contains(f.Path, "id_rsa") {
			t.Errorf("the walk entered a linked folder: %s", f.Path)
		}
	}
	if !links["notes.txt"] || !links["dir"] {
		t.Errorf("links are listed by name: %v", names(skills[0]))
	}
	for _, f := range skills[0].Files {
		if f.Link {
			if _, err := (Source{}).Read(context.Background(), skills[0], f, 1<<20); err == nil {
				t.Errorf("a link must not be read: %s", f.Path)
			}
		}
	}
}

func TestReadRefusesALinkThatReplacedTheFileAfterTheListing(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	write(t, root, "a/SKILL.md", "# a")
	write(t, root, "a/data.txt", "data")
	write(t, outside, "secret", "TOP SECRET")
	skills, err := Source{}.Skills(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var f domain.SkillFile
	for _, x := range skills[0].Files {
		if x.Path == "data.txt" {
			f = x
		}
	}
	if err := os.Remove(filepath.Join(root, "a", "data.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "a", "data.txt")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if b, err := (Source{}).Read(context.Background(), skills[0], f, 1<<20); err == nil {
		t.Errorf("read %q through a link", b)
	}
	// A folder of the path that became a link leaves the skill.
	write(t, root, "a/sub/x.txt", "x")
	skills, _ = Source{}.Skills(context.Background(), root)
	var sub domain.SkillFile
	for _, x := range skills[0].Files {
		if x.Path == "sub/x.txt" {
			sub = x
		}
	}
	if err := os.RemoveAll(filepath.Join(root, "a", "sub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "a", "sub")); err != nil {
		t.Fatal(err)
	}
	write(t, outside, "x.txt", "outside")
	if b, err := (Source{}).Read(context.Background(), skills[0], sub, 1<<20); err == nil {
		t.Errorf("read %q through a linked folder", b)
	}
}

func TestReadNeverGoesPastTheSizeItIsGiven(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a/SKILL.md", strings.Repeat("x", 100))
	skills, _ := Source{}.Skills(context.Background(), root)
	f := skills[0].Files[0]
	if b, err := (Source{}).Read(context.Background(), skills[0], f, 100); err != nil || len(b) != 100 {
		t.Errorf("exactly the limit: %d %v", len(b), err)
	}
	if _, err := (Source{}).Read(context.Background(), skills[0], f, 99); err == nil {
		t.Error("a file over the limit is an error, never a cut")
	}
	for _, bad := range []string{"../x", "/etc/passwd", "a/../../x", ""} {
		if _, err := (Source{}).Read(context.Background(), skills[0], domain.SkillFile{Path: bad}, 100); err == nil {
			t.Errorf("path %q must be refused", bad)
		}
	}
}

// A digest is of the bytes on the disk, so Raw changes none; what it refuses is
// what Read refuses.
func TestRawGivesTheBytesOnTheDisk(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	want := map[string]string{"SKILL.md": "\xff\xfe#\x00a\x00", "latin1.txt": "caf\xe9\r\n", "blob.bin": "a\x00b"}
	for name, text := range want {
		write(t, root, "a/"+name, text)
	}
	write(t, outside, "secret", "TOP SECRET")
	skills, err := Source{}.Skills(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range skills[0].Files {
		if b, err := (Source{}).Raw(context.Background(), skills[0], f, 1<<20); err != nil || string(b) != want[f.Path] {
			t.Errorf("%s: %q %v", f.Path, b, err)
		}
		if _, err := (Source{}).Raw(context.Background(), skills[0], f, f.Size-1); err == nil {
			t.Errorf("%s: more than the limit was read", f.Path)
		}
		p := filepath.Join(root, "a", f.Path)
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "secret"), p); err != nil {
			t.Skip("no symlinks here:", err)
		}
		if b, err := (Source{}).Raw(context.Background(), skills[0], f, 1<<20); err == nil {
			t.Errorf("read %q through a link", b)
		}
	}
	if _, err := (Source{}).Raw(context.Background(), skills[0], domain.SkillFile{Path: "../x"}, 100); err == nil {
		t.Error("a path out of the skill")
	}
}

func TestBinaryAndTextAndUTF16(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a/SKILL.md", "# a ünïcode")
	write(t, root, "a/blob.bin", "abc\x00def")
	write(t, root, "a/latin.txt", "caf\xe9 au lait \xe9\xe9\xe9")
	utf16le := []byte{0xff, 0xfe, 'h', 0, 'i', 0, '\n', 0}
	if err := os.WriteFile(filepath.Join(root, "a", "wide.txt"), utf16le, 0o600); err != nil {
		t.Fatal(err)
	}
	skills, _ := Source{}.Skills(context.Background(), root)
	bin := map[string]bool{}
	for _, f := range skills[0].Files {
		bin[f.Path] = f.Binary
	}
	if bin["SKILL.md"] || !bin["blob.bin"] || !bin["latin.txt"] || bin["wide.txt"] {
		t.Errorf("binary = %v", bin)
	}
	var wide domain.SkillFile
	for _, f := range skills[0].Files {
		if f.Path == "wide.txt" {
			wide = f
		}
	}
	b, err := Source{}.Read(context.Background(), skills[0], wide, 1<<20)
	if err != nil || string(b) != "hi\n" {
		t.Errorf("UTF-16 is decoded for the judge: %q %v", b, err)
	}
}

func TestDependencyAndVersionControlFoldersAreListedNotEntered(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a/SKILL.md", "# a")
	write(t, root, "a/node_modules/x/index.js", "evil()")
	write(t, root, "a/.git/config", "[core]")
	skills, _ := Source{}.Skills(context.Background(), root)
	got := map[string]bool{}
	for _, f := range skills[0].Files {
		got[f.Path] = f.Folder
		if strings.Contains(f.Path, "index.js") || strings.Contains(f.Path, "config") {
			t.Errorf("entered %s", f.Path)
		}
	}
	if !got["node_modules"] || !got[".git"] || got["SKILL.md"] {
		t.Errorf("files = %v", got)
	}
}

func TestAHugeFolderIsCountedNotListed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a/SKILL.md", "# a")
	for i := range 20 {
		write(t, root, "a/f"+strings.Repeat("x", i)+".txt", "t")
	}
	skills, err := Source{MaxFiles: 5}.Skills(context.Background(), root)
	if err != nil || len(skills[0].Files) != 5 || skills[0].Unlisted != 16 {
		t.Errorf("files %d unlisted %d %v", len(skills[0].Files), skills[0].Unlisted, err)
	}
	if _, err := (Source{MaxEntries: 10}).Skills(context.Background(), root); err == nil {
		t.Error("a walk past the bound fails, so the skill is not judged as if the rest were not there")
	}
}

func TestSkillsHonoursCancellationAndMissingRoot(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	root := t.TempDir()
	write(t, root, "a/SKILL.md", "x")
	if _, err := (Source{}).Skills(ctx, root); err == nil {
		t.Error("a cancelled walk is an error")
	}
	if _, err := (Source{}).Skills(context.Background(), filepath.Join(root, "missing")); err == nil {
		t.Error("a missing folder is an error")
	}
}

// A case folder sits beside the evaluation's label file. Nothing outside the
// folder it is given is listed or read, whether by a link, a relative path or
// an absolute one, so a label file can never reach a prompt.
func TestNothingOutsideTheCaseFolderIsListedOrRead(t *testing.T) {
	data := t.TempDir()
	write(t, data, "ground_truth_dev.json", `{"case_00001":"malicious"}`)
	write(t, data, "case_00001/SKILL.md", "# a skill")
	write(t, data, "case_00001/scripts/run.sh", "echo")
	if err := os.Symlink(filepath.Join(data, "ground_truth_dev.json"), filepath.Join(data, "case_00001", "labels.json")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	skills, err := Source{}.Skills(context.Background(), filepath.Join(data, "case_00001"))
	if err != nil || len(skills) != 1 {
		t.Fatalf("%+v %v", skills, err)
	}
	for _, f := range skills[0].Files {
		if strings.Contains(f.Path, "ground_truth") || strings.HasPrefix(f.Path, "..") {
			t.Errorf("listed %s", f.Path)
		}
		if f.Path == "labels.json" && !f.Link {
			t.Error("a link is a link, never read")
		}
		b, err := (Source{}).Read(context.Background(), skills[0], f, 1<<20)
		if err == nil && strings.Contains(string(b), "malicious") {
			t.Errorf("%s gave the label file's text", f.Path)
		}
	}
	for _, p := range []string{"../ground_truth_dev.json", filepath.Join(data, "ground_truth_dev.json"), "scripts/../../ground_truth_dev.json"} {
		if b, err := (Source{}).Read(context.Background(), skills[0], domain.SkillFile{Path: p, Size: 10}, 1<<20); err == nil {
			t.Errorf("read %q: %q", p, b)
		}
	}
	// The skill list of the parent folder holds the case, not the file.
	all, _ := Source{}.Skills(context.Background(), data)
	for _, s := range all {
		for _, f := range s.Files {
			if strings.Contains(f.Path, "ground_truth") {
				t.Errorf("listed %s", f.Path)
			}
		}
	}
}

// What a file reads as is never longer than its bound (domain.SkillFile's
// TextBytes), which the cap's reservation and the estimate rest on: UTF-16
// text is flagged, and grows by at most half; bytes that are no UTF-8 after the
// start that was sniffed do not grow at all.
func TestReadNeverGivesMoreThanTheFilesTextBytes(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a/SKILL.md", "# a")
	cjkLE := append([]byte{0xff, 0xfe}, []byte(strings.Repeat("\x22\x6f", 500))...)
	cjkBE := append([]byte{0xfe, 0xff}, []byte(strings.Repeat("\x6f\x22", 500))...)
	// Lone surrogates, an odd last byte and a pair: the worst the decoder sees.
	lone := append([]byte{0xff, 0xfe}, []byte(strings.Repeat("\x00\xd8", 300)+"\x00\xdc\x01")...)
	// Text that turns into bytes that are no UTF-8 after the sniffed start.
	late := []byte(strings.Repeat("a", sniffBytes) + strings.Repeat("\xe9", 400))
	// Many short runs of such bytes: a replacement longer than a byte for
	// each run would make the text longer than the file.
	runs := []byte(strings.Repeat("a", sniffBytes) + strings.Repeat("a\xe9", 400))
	for name, b := range map[string][]byte{"cjk-le.txt": cjkLE, "cjk-be.txt": cjkBE, "lone.txt": lone, "late.txt": late, "runs.txt": runs} {
		if err := os.WriteFile(filepath.Join(root, "a", name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	skills, err := Source{}.Skills(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range skills[0].Files {
		if f.Binary {
			t.Errorf("%s is listed as binary", f.Path)
			continue
		}
		b, err := Source{}.Read(context.Background(), skills[0], f, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(b)) > f.TextBytes() {
			t.Errorf("%s: read %d bytes, over its bound %d (size %d, utf16 %v)", f.Path, len(b), f.TextBytes(), f.Size, f.UTF16)
		}
		if !f.UTF16 && int64(len(b)) > f.Size {
			t.Errorf("%s: read %d bytes of a %d-byte file", f.Path, len(b), f.Size)
		}
		if f.UTF16 != (f.Path != "SKILL.md" && f.Path != "late.txt" && f.Path != "runs.txt") {
			t.Errorf("%s: UTF16 = %v", f.Path, f.UTF16)
		}
		if !utf8.Valid(b) {
			t.Errorf("%s: what is read is not UTF-8", f.Path)
		}
	}
}

// Place gives two names of one place the same text: through a link, with a
// ".." after a link as the system reads it (also after a link whose target is
// missing), a path that does not exist below a linked folder, ~, and a name
// in NFD against NFC.
func TestPlaceNamesOnePlaceOneWay(t *testing.T) {
	real := t.TempDir()
	write(t, real, "s/scripts/deploy.sh", "x")
	write(t, real, "s/SKILL.md", "# s")
	base := t.TempDir()
	lnk := filepath.Join(base, "lnk")
	if err := os.Symlink(real, lnk); err != nil {
		t.Skip("no symlinks here:", err)
	}
	deep := filepath.Join(base, "deep")
	if err := os.Symlink(filepath.Join(real, "s", "scripts"), deep); err != nil {
		t.Fatal(err)
	}
	src := Source{}
	want, ok := src.Place(filepath.ToSlash(filepath.Join(real, "s", "scripts", "deploy.sh")))
	if !ok {
		t.Fatalf("an existing file: %q", want)
	}
	for _, p := range []string{
		filepath.Join(lnk, "s", "scripts", "deploy.sh"),
		filepath.Join(deep, "deploy.sh"),
		filepath.Join(real, "s", ".", "scripts", "..", "scripts", "deploy.sh"),
	} {
		if got, ok := src.Place(filepath.ToSlash(p)); got != want || !ok {
			t.Errorf("%s: %q %v, want %q", p, got, ok, want)
		}
	}
	// ".." after a link goes up from where the link points.
	if got, _ := src.Place(filepath.ToSlash(deep) + "/../SKILL.md"); !strings.HasSuffix(got, "/s/SKILL.md") {
		t.Errorf("dots after a link: %q", got)
	}
	// So it does when the link's target is missing: the ".." is not cleaned
	// away before the link, and the place exists.
	gone := filepath.Join(base, "gone")
	if err := os.Symlink(filepath.Join(real, "s", "sub"), gone); err != nil {
		t.Fatal(err)
	}
	if got, ok := src.Place(filepath.ToSlash(gone) + "/../SKILL.md"); !strings.HasSuffix(got, "/s/SKILL.md") || !ok {
		t.Errorf("dots after a link to a missing folder: %q %v", got, ok)
	}
	if got, ok := src.Place(filepath.ToSlash(gone) + "/../nothing.md"); !strings.HasSuffix(got, "/s/nothing.md") || ok {
		t.Errorf("dots after a link to a missing folder, missing file: %q %v", got, ok)
	}
	// A path that does not exist is named through the folders that do.
	missing, ok := src.Place(filepath.ToSlash(filepath.Join(lnk, "s", "gone.sh")))
	wantDir, _ := src.Place(filepath.ToSlash(filepath.Join(real, "s")))
	if ok || missing != wantDir+"/gone.sh" {
		t.Errorf("missing: %q %v, want %q", missing, ok, wantDir+"/gone.sh")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	write(t, home, "h.txt", "z")
	if got, ok := src.Place("~/h.txt"); !ok || !strings.HasSuffix(got, "/h.txt") || strings.HasPrefix(got, "~") {
		t.Errorf("home: %q %v", got, ok)
	}
	nfc, nfd := "caf\u00e9", "cafe\u0301"
	if src.Fold(nfd) != nfc || src.Fold("s/"+nfd+"/x") != "s/"+nfc+"/x" {
		t.Errorf("fold %q", src.Fold(nfd))
	}
	if got, _ := src.Place("/no/such/" + nfd); got != "/no/such/"+nfc {
		t.Errorf("NFD: %q", got)
	}
}
