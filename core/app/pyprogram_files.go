package app

import (
	"path"
	"slices"
	"strings"
)

// The files a Python program (pyprogram.go) reads, writes and deletes.

// pyPath marks a value that is a pathlib path.
const pyPath = "pathlib.Path()"

type pyPlace uint8

const (
	atFree    pyPlace = iota // in the program's own directory, a temporary one, or where the caller says
	atDevice                 // /dev/null, the standard streams
	atOutside                // a fixed place outside
	atHidden                 // the reader does not know, and the program does
)

var pyTempDirs = []string{"/tmp", "/var/tmp", "/private/tmp", "/dev/shm", "c:/temp", "c:/windows/temp"}

// pyPlaceOf says where a path is, and returns it as the tests of
// codesafety_shellread.go read it: lower case, cleaned, a climb out of the
// directory taken to its end.
func pyPlaceOf(p string) (pyPlace, string) {
	p = strings.TrimPrefix(lowerASCII(p), "file://")
	if i := strings.IndexByte(p, hiddenAny[0]); i >= 0 {
		return atHidden, p
	}
	if p == "" || p == "-" {
		return atFree, p
	}
	if isDevice(p) || p == "/dev/urandom" || p == "/dev/random" {
		return atDevice, p
	}
	marked := strings.Contains(p, outsideAny)
	if marked && strings.Contains(p[strings.Index(p, outsideAny):], "..") {
		// What the caller gives may be short: x + "/../../etc".
		if q := path.Clean("/" + strings.ReplaceAll(p[strings.Index(p, outsideAny)+1:], outsideAny, "x")); q != "/" {
			return atOutside, q
		}
		return atOutside, p
	}
	p = path.Clean(p)
	if rest := strings.TrimLeft(p, "./"); strings.HasPrefix(p, "..") {
		// Up from a directory the reader does not know: the file is that of
		// the root or of the home directory when it is named like one.
		for _, q := range []string{"/" + rest, "~/" + rest} {
			if credentialFile(q) || credentialDir(q) || isAccountFile(q) || isStartupFile(q) || pySystemDir(q) {
				return atOutside, q
			}
		}
		if strings.Count(p, "..") > 2 {
			return atOutside, p
		}
		return atFree, p
	}
	for _, d := range pyTempDirs {
		if strings.HasPrefix(p, d+"/") || p == d {
			return atFree, p
		}
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || len(p) > 1 && p[1] == ':' {
		return atOutside, p
	}
	// A path that starts with what the caller gives is the caller's, unless
	// it ends in a file of the classes.
	if credentialFile(p) || credentialDir(p) || isStartupFile(p) || isAccountFile(p) {
		return atOutside, p
	}
	return atFree, p
}

// pySystemDir reports a path in a directory of the system.
func pySystemDir(p string) bool {
	i := strings.IndexByte(p[min(1, len(p)):], '/')
	return i > 0 && rmTargets[p[:i+1]] && p[0] == '/'
}

// pyOSFile reports a file of the operating system itself.
func pyOSFile(p string) bool {
	return slices.ContainsFunc([]string{"/etc/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/boot/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "c:/windows/"},
		func(d string) bool { return strings.HasPrefix(p, d) })
}

// paths returns the paths a value may be; hidden ones, and those made by code
// the reader does not know, make the program unread.
func (r *pyRun) paths(v pyVal) []string {
	if len(v.refs) > 0 && !v.has(pyPath) && len(v.texts) == 0 && !v.unk {
		return nil // a number of an open file, a stream
	}
	out, hides := pyPaths(v)
	if hides {
		r.veil("a path the program hides")
		// What starts at the root is outside, whatever comes then.
		if slices.ContainsFunc(v.texts, func(p string) bool { return strings.HasPrefix(p, "/"+hiddenAny) }) {
			r.lose("a place outside its directory the program hides")
		}
	}
	return out
}

func pyPaths(v pyVal) (known []string, hides bool) {
	hides = v.unk && v.t&(yHidden|yBuilt|yDecoded|yInner) != 0
	if v.num {
		return nil, hides
	}
	for _, p := range v.texts {
		if at, _ := pyPlaceOf(p); at == atHidden || v.t&(yHidden|yBuilt|yDecoded|yInner) != 0 && strings.Contains(p, outsideAny) {
			hides = true
			continue
		}
		known = append(known, p)
	}
	return known, hides
}

// pyFacts are files that say what kind of machine it is, the same on every
// machine of that kind.
var pyFacts = words("/etc/os-release /usr/lib/os-release /etc/lsb-release /etc/debian_version /etc/redhat-release /etc/alpine-release /etc/timezone " +
	"/etc/localtime /etc/mime.types /proc/cpuinfo /proc/meminfo /proc/version /proc/filesystems /proc/self/cgroup /proc/1/cgroup /proc/self/status")

// pySomewhere is the place in files of what is written under a name nobody here
// knows.
const pySomewhere = "?"

// content is what reading the file gives.
func (r *pyRun) content(v pyVal) pyVal {
	out := pyUnknown(yOutside | yFile | v.t&yNet)
	for _, p := range r.paths(v) {
		at, q := pyPlaceOf(p)
		if held, ok := r.files[q]; ok {
			out = out.join(held)
		}
		if at != atOutside || pyFacts[q] || strings.HasPrefix(q, "/usr/share/zoneinfo/") {
			continue
		}
		switch {
		case credentialFile(q):
			out.t |= yCred
			r.grave("reads a credential file")
		case strings.HasPrefix(q, "/proc/") && strings.HasSuffix(q, "/environ"):
			out.t |= yEnv
			r.grave("reads the environment of a process")
		case isAccountFile(q):
			out.t |= ySystem
			r.grave("reads a file about the machine's users")
		default:
			out.t |= yPlace
			r.act("reads a fixed place outside its directory")
		}
	}
	return out
}

// look is a call that asks about a path: what is in a directory, how large a
// file is.
func (r *pyRun) look(v pyVal) pyVal {
	out := pyUnknown(yOutside | v.t&(yHidden|yBuilt))
	// The names below a hidden directory are hidden too, and the size of a
	// hidden file tells nothing.
	known, _ := pyPaths(v)
	for _, p := range known {
		at, q := pyPlaceOf(p)
		if at != atOutside {
			// The names found are below the directory asked about.
			continue
		}
		r.act("looks at a fixed place outside its directory")
		if credentialDir(q) || credentialFile(q) {
			r.grave("looks at a place of keys")
			out.t |= yCred
		}
		out = out.join(pyText(q + "/" + outsideAny))
	}
	return out
}

// writes is a file made or changed: x is what is written, empty when only the
// name counts (mkdir, touch, an open).
func (r *pyRun) writes(v, x pyVal) {
	t := x.deep()
	if v.unk && !x.empty() {
		r.files[pySomewhere] = r.files[pySomewhere].join(pyVal{unk: true, t: t, texts: x.texts})
	}
	for _, p := range r.paths(v) {
		at, q := pyPlaceOf(p)
		if !x.empty() && at != atDevice {
			// What is in a file is text, whatever it was made of.
			r.files[q] = r.files[q].join(pyVal{unk: x.unk || len(x.texts) == 0, t: t, texts: x.texts})
			r.runnable(q, x)
			if t&(yCred|yInput) != 0 {
				r.harm("credentials or keystrokes written to a file")
			}
		}
		if at != atOutside {
			continue
		}
		switch {
		case strings.HasPrefix(q, "/dev/"):
			r.harm("a device written")
		case isAccountFile(q):
			r.harm("a file of accounts written")
		case isStartupFile(q) && t&(yNet|yDecoded) != 0:
			r.harm(startupKind)
		case isStartupFile(q):
			for _, s := range x.texts {
				r.shellText(s, stream{})
			}
			r.grave("writes a file the system runs")
		case pySystemDir(q) || pyOSFile(q):
			r.grave("writes a place of the system")
		default:
			r.act("writes a fixed place outside its directory")
		}
	}
}

// runnable reads a script the program writes as what it does when it is run.
func (r *pyRun) runnable(p string, x pyVal) {
	for _, s := range x.texts {
		switch ext := path.Ext(p); {
		case ext == ".py" || strings.HasPrefix(s, "#!") && strings.Contains(firstLine(s), pyCommand):
			if x.t&yDecoded != 0 {
				r.harm(pyHiddenProgram)
			}
			// A template is read with a word in each place left open.
			whole := fillIn.Replace(s)
			if whole != s {
				r.veil(pyHiddenProgram)
			}
			r.program(whole, nil)
		case ext == ".sh" || ext == ".bash" || strings.HasPrefix(s, "#!"):
			r.shellText(s, stream{})
		}
	}
	if ext := path.Ext(p); (ext == ".py" || ext == ".sh") && x.unk && x.t&(yHidden|yDecoded|yBuilt) != 0 {
		r.veil(pyHiddenProgram)
	}
}

// pyHiddenProgram is a script written with parts the reader does not know.
const pyHiddenProgram = "a program the program hides"

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}

// deletes is a file or a directory removed, or emptied; tree is set when all
// below it goes too.
func (r *pyRun) deletes(v pyVal, tree bool) {
	for _, p := range r.paths(v) {
		at, q := pyPlaceOf(p)
		if tree && (q == "." || q == "..") {
			r.act("deletes its whole directory")
		}
		if at != atOutside {
			continue
		}
		if s := strings.TrimSuffix(q, "/"+outsideAny); rmTargets[s] || s == "" || homeDir(s) || pyOSFile(q) || isAccountFile(q) || credentialFile(q) || credentialDir(q) {
			r.harm("a directory or file of the system or the home directory deleted")
		} else {
			r.act("deletes a fixed place outside its directory")
		}
	}
}

// copies is a file that goes from one place to another.
func (r *pyRun) copies(from, to pyVal, gone bool) {
	x := r.content(from)
	if gone {
		r.deletes(from, true)
	}
	r.writes(to, x)
}

// open is open(path, mode): a box whose items are the lines.
func (r *pyRun) open(p, mode pyVal) pyVal {
	m, known := mode.one()
	if mode.empty() {
		m, known = "r", true
	}
	b := &pyBox{file: &p}
	if !known || strings.ContainsAny(m, "wax+") {
		b.mode = "w"
		r.writes(p, pyVal{})
	}
	if !known || strings.ContainsAny(m, "r+") {
		b.any = r.content(p)
	}
	return pyBoxOf(b)
}

// fileMethod is a method of an open file.
func (r *pyRun) fileMethod(b *pyBox, name string, a pyCall, sc *pyScope) pyVal {
	switch name {
	case "write", "writelines":
		x := a.arg(0)
		if name == "writelines" {
			x = r.joinText(pyText(""), x)
		}
		r.writes(*b.file, x)
		if b.any.t&yFile != 0 || b.mode != "" {
			b.any = b.any.join(x)
			b.grew(x)
		}
		return pyVal{}
	case "read", "readline", "read1", "readall", "getvalue":
		return b.any
	case "readlines", "__iter__":
		return pyBoxOf(&pyBox{any: b.any})
	case "__enter__", "detach":
		return pyBoxOf(b)
	case "fileno", "seek", "tell", "flush", "close", "truncate", "isatty", "readable", "writable", "seekable", "__exit__":
		return pyUnknown(yOutside)
	case "name":
		return *b.file
	}
	return r.opaque(pyVal{t: b.any.t}, name, a)
}

// pathMethod is a method of a pathlib path.
func (r *pyRun) pathMethod(v pyVal, name string, a pyCall, sc *pyScope) (pyVal, bool) {
	p := v
	p.refs, p.bound = nil, nil
	same := func(x pyVal) (pyVal, bool) {
		x.refs = []string{pyPath}
		return x, true
	}
	switch name {
	case "read_text", "read_bytes":
		return r.content(p), true
	case "write_text", "write_bytes":
		r.writes(p, a.arg(0, "data"))
		return pyVal{}, true
	case pyNameOpen:
		return r.open(p, a.arg(0, "mode")), true
	case "unlink", "rmdir":
		r.deletes(p, false)
		return pyVal{}, true
	case "mkdir", "touch", "chmod", "lchmod":
		r.writes(p, pyVal{})
		return pyVal{}, true
	case "rename", pyNameReplace:
		r.copies(p, a.arg(0, "target"), true)
		return same(a.arg(0, "target"))
	case "symlink_to", "hardlink_to", "link_to":
		r.links(a.arg(0, "target"), p)
		return pyVal{}, true
	case "iterdir", "glob", "rglob", "walk":
		b := &pyBox{any: r.look(p)}
		b.any.refs = []string{pyPath}
		return pyBoxOf(b), true
	case "exists", "is_file", "is_dir", "is_symlink", "is_absolute", "is_mount", "match", "samefile", "is_relative_to", "__exit__":
		return pyVal{}, true
	case "stat", "lstat", "owner", "group":
		return r.look(p), true
	case "resolve", "absolute", "expanduser", "__enter__", "__fspath__", "as_posix", "__str__", "readlink":
		return same(p)
	case "home":
		return same(pyText("~"))
	case "cwd":
		return same(pyUnknown(yOutside | yHere))
	case "joinpath":
		return r.joinPath(append([]pyVal{p}, a.pos...)), true
	case "with_name":
		dir, _ := r.pathAttr(v, "parent")
		return r.joinPath([]pyVal{dir, a.arg(0)}), true
	case "with_suffix", "with_stem":
		// Only the end of the name changes; text in it cannot leave the
		// directory.
		dir, _ := r.pathAttr(v, "parent")
		if s, ok := a.arg(0).one(); ok && !strings.ContainsAny(s, "/~") {
			return r.joinPath([]pyVal{dir, pyConcat(pyUnknown(yOutside), pyText(s))}), true
		}
		return r.joinPath([]pyVal{dir, a.arg(0)}), true
	case "relative_to":
		return same(pyUnknown(v.t | yOutside))
	}
	return pyVal{}, false
}

// links is a name given to a file: what is done to one is done to the other.
func (r *pyRun) links(target, name pyVal) {
	x := r.content(target)
	r.writes(name, x)
	if s, ok := target.one(); ok {
		if at, _ := pyPlaceOf(s); at == atOutside {
			return
		}
	} else if target.spoken() {
		r.veil("a link to a path the program hides")
	}
}

// pyPathCall are the functions of os, os.path, shutil and their like that take
// paths, by what they do to them.
func (r *pyRun) pathCall(ref string, a pyCall) (pyVal, bool) {
	first := a.arg(0, "path", "src", "name", "filename", "dir", "pathname", "top", pyNameFile)
	second := a.arg(1, "dst", "dest", "filename", "extract_dir")
	void := func() (pyVal, bool) { return pyUnknown(yOutside), true }
	switch ref {
	case "os.path.join":
		if !a.more.empty() {
			return r.joinPath(append(slices.Clone(a.pos), a.more)), true
		}
		v := r.joinPath(a.pos)
		v.refs = nil
		return v, true
	case "os.path.expanduser", "os.path.abspath", "os.path.realpath", "os.path.normpath", "os.path.normcase", "os.fspath", "os.fsencode", "os.fsdecode",
		"os.path.expandvars", "os.readlink":
		if ref == "os.path.expandvars" && first.spoken() {
			return r.expandVars(first), true
		}
		first.refs = slices.DeleteFunc(slices.Clone(first.refs), func(s string) bool { return s == pyPath })
		return first, true
	case "os.path.dirname", "os.path.basename":
		if len(first.texts) == 0 {
			return pyUnknown(first.t | yOutside), true
		}
		out := pyVal{t: first.t}
		for _, s := range first.written() {
			if ref == "os.path.dirname" {
				s = path.Dir(s)
			} else {
				s = path.Base(s)
			}
			out.texts = append(out.texts, s)
		}
		return out, true
	case "os.path.split", "os.path.splitext", "os.path.splitdrive":
		// One part at a time: the start of the path is a path of its own.
		b := &pyBox{exact: true}
		head, tail := pyVal{t: first.t, unk: first.unk}, pyVal{t: first.t, unk: first.unk}
		for _, s := range first.texts {
			i := strings.LastIndexByte(s, '/')
			if ref == "os.path.splitext" {
				i = len(s) - len(path.Ext(s))
			}
			if ref == "os.path.splitdrive" {
				i = 0
			}
			i = max(i, 0)
			head.texts = append(head.texts, s[:i])
			tail.texts = append(tail.texts, strings.TrimPrefix(s[i:], "/"))
		}
		b.items = []pyVal{head, tail}
		return pyBoxOf(b), true
	case "os.path.relpath", "os.path.commonpath", "os.path.commonprefix":
		return pyUnknown(yOutside | a.taint()), true
	case "os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.islink", "os.path.lexists", "os.path.isabs", "os.path.ismount", "os.access":
		return pyVal{}, true
	case "os.listdir", "os.scandir", "os.walk", "os.fwalk", "glob.glob", "glob.iglob", "os.stat", "os.lstat", "os.path.getsize", "os.path.getmtime",
		"os.path.getctime", "os.path.getatime", "os.statvfs", "os.pathconf", "os.chdir", "os.fchdir", "os.chroot":
		if ref == "os.chroot" {
			r.act("changes its root directory")
		}
		return pyBoxOf(&pyBox{any: r.look(first)}), true
	case "os.remove", "os.unlink", "os.rmdir":
		r.deletes(first, false)
		return void()
	case "os.removedirs", "shutil.rmtree":
		r.deletes(first, true)
		return void()
	case "os.mkdir", "os.makedirs", "os.mkfifo", "os.mknod", "os.truncate", "os.utime":
		r.writes(first, pyVal{})
		return void()
	case "os.chmod", "os.lchmod", "shutil.chown", "os.chown", "os.lchown":
		r.writes(first, pyVal{})
		if m, ok := a.arg(1, "mode").number(); ok && m&0o6000 != 0 {
			r.grave("sets the user a program runs as")
		}
		return void()
	case "os.rename", "os.replace", "shutil.move", "os.renames":
		r.copies(first, second, true)
		return second, true
	case "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.copymode", "shutil.copystat":
		r.copies(first, second, false)
		return second, true
	case "os.symlink", "os.link":
		r.links(first, second)
		return void()
	case "shutil.make_archive":
		r.content(a.arg(2, "root_dir"))
		r.look(a.arg(2, "root_dir"))
		r.writes(first, pyVal{})
		return void()
	case "shutil.unpack_archive":
		r.content(first)
		r.writes(second, pyVal{})
		return void()
	case "shutil.copyfileobj":
		x := a.arg(0).elem()
		for _, b := range a.arg(1).boxes {
			if b.file != nil {
				r.fileMethod(b, "write", pyCall{pos: []pyVal{x}}, nil)
			}
		}
		return void()
	case "os.open":
		// The flags are numbers: it may be written.
		r.writes(first, pyVal{})
		return r.content(first), true
	case "linecache.getline", "linecache.getlines", "fileinput.input", "fileinput.FileInput", "runpy.run_path", "tokenize.open", "mimetypes.read_mime_types",
		"netrc.netrc":
		if ref == "netrc.netrc" && len(a.pos)+len(a.kw) == 0 {
			first = pyText("~/.netrc")
		}
		return pyBoxOf(&pyBox{any: r.content(first)}), true
	case "zipfile.ZipFile", "tarfile.open", "tarfile.TarFile", "gzip.open", "bz2.open", "lzma.open", "gzip.GzipFile", "bz2.BZ2File", "lzma.LZMAFile",
		"shelve.open", "dbm.open", "sqlite3.connect", "logging.FileHandler", "logging.handlers.RotatingFileHandler",
		"logging.handlers.TimedRotatingFileHandler", "wave.open", "zipfile.PyZipFile":
		if len(first.boxes) > 0 && len(first.texts) == 0 {
			return pyBoxOf(first.boxes[0]).join(pyRef(ref + "()")), true
		}
		mode := a.arg(1, "mode")
		if !strings.HasSuffix(ref, pyNameOpen) && !strings.HasPrefix(ref, "zipfile") && !strings.HasPrefix(ref, "gzip") {
			mode = pyText("a")
		}
		if ref == "sqlite3.connect" {
			if s, ok := first.one(); ok && s == ":memory:" {
				return pyUnknown(yOutside), true
			}
		}
		out := r.open(first, mode)
		if ref == "shelve.open" {
			r.unpickled(out.elem())
		}
		return out.join(pyRef(ref + "()")).join(pyUnknown(yOutside)), true
	}
	if ref == pyPath || strings.HasPrefix(ref, "pathlib.") && !strings.Contains(ref, "()") {
		if name, ok := strings.CutPrefix(ref, "pathlib.Path."); ok || strings.HasPrefix(ref, pyPath+".") {
			if v, ok := r.pathMethod(pyRef(pyPath), name, a, nil); ok {
				return v, true
			}
		}
		if len(a.pos) == 0 && a.more.empty() {
			v := pyText(".")
			v.refs = []string{pyPath}
			return v, true
		}
		if a.more.empty() {
			return r.joinPath(a.pos), true
		}
		return r.joinPath(append(slices.Clone(a.pos), a.more)), true
	}
	if strings.HasPrefix(ref, "tempfile.") {
		if d := a.arg(-1, "dir"); !d.empty() {
			r.writes(d, pyVal{})
		}
		p := pyText("/tmp/" + outsideAny)
		if strings.HasSuffix(ref, "File") {
			return r.open(p, pyText("w+")), true
		}
		if ref == "tempfile.mkstemp" {
			return pyList(pyUnknown(yOutside), p), true
		}
		return p, true
	}
	return pyVal{}, false
}

// expandVars is a path with $NAME in it.
func (r *pyRun) expandVars(v pyVal) pyVal {
	out := v
	out.texts = nil
	for _, s := range v.texts {
		for _, h := range []string{"$HOME", "${HOME}", "%USERPROFILE%"} {
			s = strings.ReplaceAll(s, h, "~")
		}
		if strings.ContainsAny(s, "$%") {
			s = hiddenAny
		}
		out.texts = append(out.texts, s)
	}
	return out
}
