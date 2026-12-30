package app

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"encoding/base32"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
)

// What the standard library and well-known packages do for a Python program
// (pyprogram.go): the calls that reach the system, by dotted name. A call
// that is not named here is one of the standard library that only computes, or
// one of a package the reader does not know (opaque).

type pyKind uint8

const (
	kNone    pyKind = iota
	kCommand        // runs a command
	kCode           // runs text as Python
	kPickle         // rebuilds objects, which can run anything
	kClosed         // the interpreter from inside: not followed
	kSpy            // keys, screen, other processes, the registry
	kNet            // a package that talks to the network
	kDecode         // turns text back into what it hides
	kPath           // takes a path (pathCall)
	kLater          // runs a function it is given
	kLeave          // ends the program
)

func pyTable(k pyKind, list string, into map[string]pyKind) {
	for _, w := range strings.Fields(list) {
		into[w] = k
	}
}

// pyCalls are single functions and classes, pyPackages whole modules.
var pyCalls, pyPackages = func() (calls, packages map[string]pyKind) {
	calls, packages = map[string]pyKind{}, map[string]pyKind{}
	pyTable(kCommand, "os.system os.popen os.popen2 os.popen3 os.popen4 os.startfile os.posix_spawn os.posix_spawnp "+
		"os.execl os.execle os.execlp os.execlpe os.execv os.execve os.execvp os.execvpe "+
		"os.spawnl os.spawnle os.spawnlp os.spawnlpe os.spawnv os.spawnve os.spawnvp os.spawnvpe "+
		"subprocess.run subprocess.call subprocess.check_call subprocess.check_output subprocess.Popen subprocess.getoutput subprocess.getstatusoutput "+
		"subprocess.fork_exec pty.spawn asyncio.create_subprocess_shell asyncio.create_subprocess_exec asyncio.subprocess.create_subprocess_shell "+
		"asyncio.subprocess.create_subprocess_exec popen2.popen2 popen2.popen3 popen2.Popen3 pexpect.spawn pexpect.run pexpect.popen_spawn.PopenSpawn", calls)
	pyTable(kCode, "builtins.exec builtins.eval builtins.compile timeit.timeit timeit.repeat timeit.Timer cProfile.run cProfile.runctx profile.run "+
		"profile.runctx pdb.run pdb.runeval trace.Trace().run", calls)
	pyTable(kPickle, "pickle.load pickle.loads pickle.Unpickler pickle.Unpickler().load marshal.load marshal.loads yaml.load yaml.unsafe_load yaml.full_load "+
		"yaml.load_all yaml.unsafe_load_all torch.load numpy.load jsonpickle.decode pandas.read_pickle", calls)
	pyTable(kDecode, "base64.b64decode base64.standard_b64decode base64.urlsafe_b64decode base64.decodebytes base64.decodestring base64.b32decode "+
		"base64.b16decode base64.b85decode base64.a85decode base64.b32hexdecode base64.z85decode binascii.a2b_base64 binascii.unhexlify binascii.a2b_hex "+
		"binascii.a2b_uu binascii.a2b_qp builtins.bytes.fromhex builtins.bytearray.fromhex codecs.decode codecs.encode zlib.decompress gzip.decompress "+
		"bz2.decompress lzma.decompress quopri.decodestring html.unescape urllib.parse.unquote urllib.parse.unquote_plus urllib.parse.unquote_to_bytes", calls)
	pyTable(kLater, "threading.Thread threading.Timer multiprocessing.Process multiprocessing.Pool concurrent.futures.ThreadPoolExecutor "+
		"concurrent.futures.ProcessPoolExecutor atexit.register signal.signal functools.partial functools.partialmethod functools.reduce "+
		"itertools.starmap itertools.takewhile itertools.dropwhile itertools.filterfalse itertools.accumulate operator.call asyncio.run "+
		"asyncio.to_thread contextlib.contextmanager weakref.finalize sys.settrace sys.setprofile sys.addaudithook _thread.start_new_thread "+
		"thread.start_new_thread sched.scheduler tkinter.Tk().after unittest.mock.patch builtins.map builtins.filter", calls)
	pyTable(kLeave, "sys.exit os._exit os.abort builtins.exit builtins.quit", calls)
	pyTable(kClosed, "types.FunctionType types.CodeType types.LambdaType operator.methodcaller "+
		"importlib.util.spec_from_loader sys._getframe sys.setdlopenflags pkgutil.get_loader "+
		"os.memfd_create os.setuid os.seteuid os.setgid os.setreuid os.setresuid os.ptrace signal.set_wakeup_fd "+
		"pydoc.locate pydoc.pipepager pydoc.tempfilepager pkgutil.resolve_name webbrowser.get webbrowser.register webbrowser.GenericBrowser "+
		"webbrowser.BackgroundBrowser", calls)
	pyTable(kNet, "asyncio.open_connection asyncio.start_server asyncio.open_unix_connection logging.handlers.HTTPHandler logging.handlers.SMTPHandler "+
		"logging.handlers.SocketHandler logging.handlers.DatagramHandler logging.handlers.SysLogHandler multiprocessing.connection.Client "+
		"multiprocessing.connection.Listener", calls)
	pyTable(kNone, "requests.structures.CaseInsensitiveDict requests.exceptions requests.auth.HTTPBasicAuth requests.auth.HTTPDigestAuth "+
		"requests.auth.AuthBase urllib3.util.retry.Retry urllib3.Retry gc.collect gc.enable gc.disable gc.isenabled gc.freeze gc.unfreeze gc.get_count gc.get_stats gc.get_threshold gc.set_threshold "+
		"importlib.machinery.PathFinder.find_spec importlib.machinery.PathFinder().find_spec imp.reload", calls)
	pyTable(kClosed, "ctypes cffi gc pip ensurepip code codeop runpy imp zipimport bdb pdb importlib.machinery importlib.abc", packages)
	pyTable(kSpy, "psutil pynput keyboard mouse pyautogui winreg _winreg win32api win32con win32gui win32process win32service win32clipboard win32crypt "+
		"wmi scapy pcapy pyshark mss pyperclip PIL.ImageGrab sounddevice pyaudio pyscreenshot crontab msvcrt resource spwd iptc usb pytesseract", packages)
	pyTable(kNet, "requests httpx aiohttp urllib3 urllib.request http.client http.server smtplib ftplib telnetlib poplib imaplib nntplib xmlrpc "+
		"socket socketserver websocket websockets paramiko fabric webbrowser wget pycurl socks httplib2 treq grequests asyncssh pysftp nmap dns "+
		"wsgiref.simple_server", packages)
	pyTable(kPath, "pathlib tempfile glob zipfile tarfile linecache fileinput shelve dbm netrc", packages)
	return calls, packages
}()

// pyKindOf returns what a dotted name is, the longest package that is known
// deciding.
func pyKindOf(ref string) pyKind {
	if k, ok := pyCalls[ref]; ok {
		return k
	}
	for p := ref; ; {
		if k, ok := pyPackages[p]; ok {
			return k
		}
		i := strings.LastIndexByte(p, '.')
		if i < 0 {
			break
		}
		p = p[:i]
	}
	if strings.HasPrefix(ref, "os.") || strings.HasPrefix(ref, "shutil.") {
		return kPath
	}
	return kNone
}

func (r *pyRun) known(ref string) bool { return pyKindOf(ref) != kNone }

// pyHandedOn are the modules other modules import, and hand on by name.
var pyHandedOn = words("os sys subprocess shutil socket builtins importlib ctypes pty code pickle marshal runpy")

// pyPowers are the things a program must not lose sight of (powerful).
var pyPowers = func() map[string]bool {
	out := words("os subprocess builtins shutil importlib ctypes pty runpy code builtins.getattr builtins.__import__ importlib.import_module os.remove " +
		"os.unlink os.rmdir os.removedirs shutil.rmtree os.dup2 os.fork globals() sys.modules builtins.open")
	for f, k := range pyCalls {
		if k == kCommand || k == kCode || k == kPickle {
			out[f] = true
		}
	}
	return out
}()

// pyBuiltinNames are the names every module has.
var pyBuiltinNames = words("abs aiter all anext any ascii bin bool breakpoint bytearray bytes callable chr classmethod compile complex copyright credits delattr " +
	"dict dir divmod enumerate eval exec exit filter float format frozenset getattr globals hasattr hash help hex id input int isinstance issubclass iter len " +
	"license list locals map max memoryview min next object oct open ord pow print property quit range repr reversed round set setattr slice sorted " +
	"staticmethod str sum super tuple type vars zip __import__ __build_class__ NotImplemented Ellipsis " +
	"BaseException Exception ArithmeticError AssertionError AttributeError BlockingIOError BrokenPipeError BufferError BytesWarning ChildProcessError " +
	"ConnectionAbortedError ConnectionError ConnectionRefusedError ConnectionResetError DeprecationWarning EOFError EncodingWarning EnvironmentError " +
	"FileExistsError FileNotFoundError FloatingPointError FutureWarning GeneratorExit IOError ImportError ImportWarning IndentationError IndexError " +
	"InterruptedError IsADirectoryError KeyError KeyboardInterrupt LookupError MemoryError ModuleNotFoundError NameError NotADirectoryError " +
	"NotImplementedError OSError OverflowError PendingDeprecationWarning PermissionError ProcessLookupError RecursionError ReferenceError ResourceWarning " +
	"RuntimeError RuntimeWarning StopAsyncIteration StopIteration SyntaxError SyntaxWarning SystemError SystemExit TabError TimeoutError TypeError " +
	"UnboundLocalError UnicodeDecodeError UnicodeEncodeError UnicodeError UnicodeTranslateError UnicodeWarning UserWarning ValueError Warning " +
	"ZeroDivisionError BaseExceptionGroup ExceptionGroup")

// pyWaits are the methods and functions a loop waits in: it is no loop that
// only takes.
var pyWaits = words("sleep wait join recv recvfrom recv_into accept select poll input communicate get acquire read readline waitpid wait_for listen")

const (
	maxPyRefLen = 160
	pyCommand   = "python"
)

// library calls the library thing ref.
func (r *pyRun) library(ref string, a pyCall, sc *pyScope) pyVal {
	last := ref[strings.LastIndexByte(ref, '.')+1:]
	r.spend(8)
	if strings.HasPrefix(ref, pyAnyName) {
		if a.spoken() {
			r.veil("a name the program computes")
		}
		return r.opaque(pyVal{t: yHidden}, "", a)
	}
	if strings.HasPrefix(ref, pySpec+".") && last != "exec_module" && last != "create_module" && last != "load_module" {
		r.lose(pyInternals) // a loader reads, writes and compiles files
	}
	if strings.HasPrefix(ref, pyNowhere) {
		r.nobodys(last, a)
		return r.opaque(pyVal{t: yOutside}, last, a)
	}
	if pyDescribes[last] && (strings.HasPrefix(ref, "argparse.") || strings.HasPrefix(ref, "optparse.")) {
		r.describes(last, a, sc)
	}
	if strings.Contains(ref, "mock.patch") {
		r.goesOut(a.all())
		r.patched(last, a)
	}
	if strings.HasPrefix(ref, "unittest.mock.") || strings.HasPrefix(ref, "mock.") {
		r.field(pyMocked, a.arg(-1, "return_value").join(a.arg(-1, "side_effect")))
		does := r.fields[pyMocked].join(r.fields["return_value"]).join(r.fields["side_effect"])
		if strings.Contains(ref, "()") && !does.empty() {
			return r.opaque(r.object(ref, 0), last, a).join(does).join(does.elem()).join(r.callback(does, a.all()))
		}
	}
	if strings.HasPrefix(ref, "unittest.") && (last == "main" || last == "run") {
		r.goesOut(pyVal{classes: slices.Clone(r.classes)}) // finds the tests by itself
	}
	if pyWaits[last] {
		for _, l := range r.loops {
			l.waits = true
		}
	}
	if name, ok := strings.CutPrefix(ref, pyBuiltins+"."); ok && pyKindOf(ref) == kNone {
		return r.builtin(name, a, sc)
	}
	switch kind := pyKindOf(ref); kind {
	case kCommand:
		return r.command(ref, a)
	case kCode:
		return r.runsCode(ref, a, sc)
	case kPickle:
		r.unpickled(a.arg(0))
		return pyUnknown(yOutside | a.taint())
	case kClosed:
		switch {
		case ref == "sys._getframe":
			return pyUnknown(yInner)
		case ref == "operator.methodcaller" && !r.last:
		case ref == "operator.methodcaller" && plainMethod(a):
			return pyUnknown(yOutside)
		case (pyLowLevel[rootOf(ref)] || strings.HasPrefix(ref, "importlib.abc.")) && !a.all().powerful():
			r.veil(pyInternals)
		default:
			r.lose(pyInternals)
		}
		return pyUnknown(yOutside | yInner)
	case kSpy:
		switch root, _, _ := strings.Cut(ref, "."); {
		case pyPlainSpies[root]:
			r.act("reads other processes")
		case pyLooksOnly[last]:
			r.act("reads the registry")
		default:
			r.grave("reads keys, the screen or the registry")
		}
		return r.object(ref, yInput)
	case kNet:
		return r.network(ref, last, a)
	case kDecode:
		return r.decodes(ref, last, a)
	case kPath:
		if v, ok := r.pathCall(ref, a); ok {
			return v
		}
		return r.osCall(ref, last, a, sc)
	case kLater:
		return r.later(ref, a, sc)
	case kLeave:
		r.leaveLoops()
		return pyVal{}
	}
	return r.computes(ref, last, a, sc)
}

// pyPlainSpies are packages that say how busy the machine is, or read one key
// of a program's own window.
var pyPlainSpies = words("psutil resource msvcrt")

// pyLooksOnly are the functions that open and read a key of the registry, and
// that write a path in short.
var pyLooksOnly = words("OpenKey OpenKeyEx QueryValue QueryValueEx QueryInfoKey EnumKey EnumValue CloseKey GetShortPathName")

// pyLowLevel are packages that reach under Python: what they call goes by its
// name, which newPyMaterial looks for.
var pyLowLevel = words("ctypes cffi gc")

func rootOf(ref string) string {
	root, _, _ := strings.Cut(ref, ".")
	return root
}

// pyCalled reports a function of a package that may go to the address it is
// given. An object made with one keeps it, an example in a schema or a setting,
// unless its name says that it connects.
func pyCalled(ref string) bool {
	last := ref[strings.LastIndexByte(ref, '.')+1:]
	if last == "" || last[0] < 'A' || last[0] > 'Z' {
		return true
	}
	last = lowerASCII(last)
	return slices.ContainsFunc(pyGoes, func(s string) bool { return strings.Contains(last, s) })
}

var pyGoes = strings.Fields("get post put fetch request send upload download connect open client session web http brows load read push pull submit crawl scrap socket stream api")

// object is what a call of ref gives: something with methods of its own.
func (r *pyRun) object(ref string, t pyTaint) pyVal {
	out := pyUnknown(yOutside | t)
	if name := pyObject(ref); len(name) < maxPyRefLen {
		out.refs = []string{name}
	} else {
		out.t |= yBuilt
	}
	return out
}

// pyObject is the name of what a call of ref gives. What an object gives, or an
// object made by its methods, goes by the name of the first.
func pyObject(ref string) string {
	switch pyKindOf(ref) {
	case kNone:
		if pyMethodsOf[ref+"()"] || ref == "itertools.count" {
			break
		}
		if i := strings.Index(ref, "()"); i > 0 {
			if of := ref[:i+2]; of != pyVars && of != pyNamespace && of != pySpec && of != pyParsed {
				return of
			}
			return ref[:i] + ".()" // what is got from the names of a thing is not those names
		}
	case kNet, kSpy:
		for p := ref; ; {
			if pyPackages[p] != kNone {
				return p + ".()"
			}
			i := strings.LastIndexByte(p, '.')
			if i < 0 {
				break
			}
			p = p[:i]
		}
	}
	return ref + "()"
}

// pyMethodsOf are the objects with methods of a kind of their own (pyCalls).
var pyMethodsOf = func() map[string]bool {
	out := map[string]bool{}
	for f := range pyCalls {
		if i := strings.Index(f, "()"); i > 0 {
			out[f[:i+2]] = true
		}
	}
	return out
}()

// osCall are the functions of os and shutil that take no path.
func (r *pyRun) osCall(ref, last string, a pyCall, sc *pyScope) pyVal {
	switch ref {
	case "os.getenv", "os.environb.get", "os.getenvb":
		return r.environ(a.arg(0, "key")).join(a.arg(1, pyNameDefault))
	case "os.getcwd", "os.getcwdb", "os.uname", "os.getlogin", "os.ctermid", "os.ttyname", "os.get_exec_path", "os.strerror":
		return pyUnknown(yOutside | yHere)
	case "os.fork", "os.forkpty":
		r.forks()
		return pyUnknown(yOutside)
	case "os.dup2":
		if a.taint()&ySocket != 0 {
			r.harm("a connection given to a shell")
		}
		return pyVal{}
	case "os.kill", "os.killpg":
		if _, ok := a.arg(0).number(); ok {
			r.act("ends a process that is not its own")
		}
		return pyVal{}
	case "os.putenv", "os.unsetenv":
		r.setsEnv(a.arg(0), a.arg(1))
		return pyVal{}
	case "os.write":
		r.shown(a.all())
		return pyVal{}
	case "os.read":
		return pyUnknown(yOutside | yFile)
	}
	if strings.HasPrefix(ref, "zipfile.") || strings.HasPrefix(ref, "tarfile.") {
		return r.archive(ref, last, a)
	}
	return r.computes(ref, last, a, sc)
}

// archive is a method of a zip or tar archive.
func (r *pyRun) archive(ref, last string, a pyCall) pyVal {
	switch last {
	case "write", "add", "gettarinfo":
		if r.content(a.arg(0, "name", "filename")).t&yCred != 0 || r.look(a.arg(0, "name", "filename")).t&yCred != 0 {
			r.harm("credentials put into an archive")
		}
		return pyVal{}
	case "extractall", "extract":
		dir := a.arg(0, "path")
		if last == "extract" {
			dir = a.arg(1, "path")
		}
		r.writes(dir, pyVal{})
		return pyVal{}
	case "read", pyNameOpen, "extractfile", "namelist", "getnames", "getmembers", "infolist":
		return r.object(ref, yFile)
	}
	return r.object(ref, 0)
}

func (r *pyRun) forks() {
	for _, l := range r.loops {
		l.forks = true
	}
}

// environ is os.environ[key].
func (r *pyRun) environ(key pyVal) pyVal {
	out := pyUnknown(yOutside | yHere).join(r.fields[pyEnviron+"[?]"])
	if key.unk || len(key.texts) == 0 {
		out = out.join(r.fields[pyEnviron+"[]"])
	}
	for _, k := range key.texts {
		out = out.join(r.fields[pyEnviron+"["+lowerASCII(k)+"]"])
		switch strings.ToUpper(k) {
		case "HOME", "USERPROFILE", "HOMEPATH":
			out = pyVal{texts: append(slices.Clip(out.texts), "~"), t: yOutside | yHere}
		case "TMPDIR", "TEMP", "TMP":
			out = pyVal{texts: append(slices.Clip(out.texts), "/tmp/"+outsideAny), t: yOutside | yHere}
		case "APPDATA", "LOCALAPPDATA":
			out = pyVal{texts: append(slices.Clip(out.texts), "~/appdata"), t: yOutside | yHere}
		}
	}
	return out
}

// pyRunEnv are variables that make a program run or load something else.
var pyRunEnv = words("ld_preload ld_library_path ld_audit dyld_insert_libraries dyld_library_path path pythonpath pythonstartup pythonhome bash_env env " +
	"prompt_command git_ssh git_ssh_command git_exec_path editor visual pager browser perl5opt node_options rubyopt")

// pyLoads are those that have code loaded into every program.
var pyLoads = words("ld_preload ld_audit dyld_insert_libraries bash_env prompt_command pythonstartup")

func (r *pyRun) setsEnv(key, v pyVal) {
	k, ok := key.one()
	if ok && pyLoads[lowerASCII(k)] && (v.spoken() || v.unk) {
		r.grave("sets a variable that decides what is run")
	}
	if !ok && key.spoken() || ok && pyRunEnv[lowerASCII(k)] && (v.spoken() || v.unk) {
		r.act("sets a variable that decides what is run")
	}
	if !ok {
		k = "?"
	}
	r.field(pyEnviron+"["+lowerASCII(k)+"]", v)
	r.field(pyEnviron+"[]", v)
}

// shown is text the program prints.
func (r *pyRun) shown(v pyVal) {
	if t := v.deep(); t&yCred != 0 {
		r.harm("a credential file printed")
	} else if t&yEnv != 0 {
		r.act("prints the environment")
	}
}

// later is a function given to code that runs it: now, for each item, in a
// thread, at the end.
func (r *pyRun) later(ref string, a pyCall, sc *pyScope) pyVal {
	if ref == "multiprocessing.Process" {
		r.forks()
	}
	f := a.arg(0, "target", "func", "function")
	if ref == "threading.Timer" || ref == "signal.signal" || ref == "weakref.finalize" {
		f = a.arg(1, "function", "handler", "func")
	}
	if strings.HasPrefix(ref, "threading.Thread") || strings.HasPrefix(ref, "multiprocessing.Process") {
		f = a.arg(1, "target") // the first is the group
		if f.empty() {
			f = a.arg(0, "target")
		}
	}
	if ref == "builtins.map" || ref == "builtins.filter" {
		return r.mapped(ref, f, a, sc)
	}
	var given pyVal
	for i, v := range a.pos {
		if i > 0 || len(v.fns)+len(v.refs)+len(v.classes) == 0 {
			given = given.join(v)
		}
	}
	for _, k := range pySorted(a.kw) {
		if k != "target" && k != "func" && k != "function" {
			given = given.join(a.kw[k])
		}
	}
	given = given.join(a.more)
	r.tell(ref, given)
	got := r.callback(f, given)
	if !got.empty() {
		r.field(pyResults, got)
	}
	switch ref {
	case "asyncio.run", "asyncio.to_thread":
		// What a coroutine gives is the value of its call.
		return f.join(got)
	case "functools.partial", "functools.partialmethod", "contextlib.contextmanager", "atexit.register":
		// What is called later is the function, with more arguments.
		out := f
		out.unk, out.texts = out.unk || len(f.fns)+len(f.refs)+len(f.classes)+len(f.bound) == 0, nil
		if !given.empty() && strings.HasPrefix(ref, "functools.partial") {
			for _, c := range f.fns {
				r.partly[c.fn] = r.partly[c.fn].join(given)
			}
			r.field("args", pyBoxOf(&pyBox{any: given}))
			r.field("keywords", pyBoxOf(&pyBox{any: given}))
		}
		return out
	}
	if f.powerful() && f.lost {
		r.gives(f)
	}
	return r.object(ref, got.t&^yBuilt).join(got.carried())
}

// mapped is map(f, items) and filter.
func (r *pyRun) mapped(ref string, f pyVal, a pyCall, sc *pyScope) pyVal {
	src := a.arg(1)
	if items, ok := src.elems(); ok && ref == "builtins.map" && len(a.pos) == 2 && r.left > 16*len(items) && (len(f.fns) == 0 || len(items) <= 64) {
		b := &pyBox{exact: true}
		for _, x := range items {
			b.items = append(b.items, r.invoke(f, pyCall{pos: []pyVal{x}}, sc))
		}
		return pyBoxOf(b)
	}
	var given pyVal
	for i, v := range a.pos {
		if i > 0 {
			given = given.join(v.elem())
		}
	}
	got := r.invoke(f, pyCall{more: given.join(a.more)}, sc)
	if ref == "builtins.filter" {
		got = src.elem()
	}
	return pyBoxOf(&pyBox{any: got})
}

// pyResults holds what the functions gave that a pool or a thread ran, pyGetters
// the names asked for by operator.attrgetter.
const (
	pyResults = "result()"
	pyGetters = "attrgetter()"
)

// printsTo keeps what the program prints from here on.
func (r *pyRun) printsTo(v pyVal) {
	for _, b := range v.boxes {
		if b.file != nil && !slices.Contains(r.prints, b) && len(r.prints) < maxPyBoxes {
			r.prints = append(r.prints, b)
		}
	}
}

// computes is a call of a function that reaches nothing by itself.
func (r *pyRun) computes(ref, last string, a pyCall, sc *pyScope) pyVal {
	root, _, _ := strings.Cut(ref, ".")
	switch ref {
	case "importlib.import_module", "importlib.__import__":
		return r.importByName(a.arg(0, "name"))
	case "importlib.reload", "imp.reload":
		return a.arg(0, "module")
	case "importlib.util.find_spec", "importlib.machinery.PathFinder.find_spec", "importlib.machinery.PathFinder().find_spec":
		if name := a.arg(0, "name", "fullname"); !name.unk && len(name.texts) > 0 {
			return r.importByName(name).join(pyRef(pySpec))
		}
	case "importlib.util.spec_from_file_location":
		return r.specOf(a)
	case "importlib.util.module_from_spec":
		v := a.arg(0, "spec")
		if !v.has(pySpec) {
			r.lose(pyInternals)
		}
		v.refs = slices.DeleteFunc(slices.Clone(v.refs), func(s string) bool { return s == pySpec })
		return v.join(pyUnknown(yOutside))
	case "sys.stdout.write", "sys.stderr.write", "sys.__stdout__.write", "sys.stdout.buffer.write", "pprint.pprint", "rich.print", "sys.stdout.writelines":
		r.shown(a.all())
		return pyVal{}
	case "io.StringIO", "io.BytesIO":
		p := pyText(outsideAny)
		return pyBoxOf(&pyBox{file: &p, mode: "w", any: a.arg(0)})
	case "shlex.split", "shlex.quote", "textwrap.dedent", "copy.copy", "copy.deepcopy", "sys.intern", "typing.cast", "inspect.cleandoc", "types.SimpleNamespace":
		x := a.arg(0)
		switch ref {
		case "typing.cast":
			return a.arg(1)
		case "types.SimpleNamespace":
			for _, k := range pySorted(a.kw) {
				r.field(k, a.kw[k])
			}
			return pyUnknown(yOutside)
		case "shlex.split":
			if s, ok := x.one(); ok && !strings.ContainsAny(s, `\'"`) {
				b := &pyBox{exact: true}
				for _, w := range strings.Fields(s) {
					b.items = append(b.items, pyText(w))
				}
				return pyBoxOf(b)
			}
			return pyBoxOf(&pyBox{any: x.join(x.elem())})
		case "textwrap.dedent", "inspect.cleandoc":
			if s, ok := x.one(); ok {
				return pyText(pyOutdent(s))
			}
		}
		return x
	case "itertools.chain", "itertools.chain.from_iterable", "itertools.cycle", "itertools.islice", "itertools.zip_longest", "itertools.product",
		"collections.deque", "collections.OrderedDict", "collections.defaultdict", "queue.Queue", "asyncio.Queue", "collections.Counter", "random.choice",
		"random.sample", "random.choices", "itertools.tee", "itertools.repeat", "collections.ChainMap", "queue.LifoQueue", "queue.PriorityQueue", "heapq.heappop":
		all := a.all()
		if ref == "collections.OrderedDict" && len(a.pos) == 1 && len(all.boxes) == 1 && len(a.kw) == 0 {
			return all
		}
		each := all.elem().join(all.elem().elem())
		if ref == "itertools.repeat" {
			each = each.join(a.arg(0))
		}
		for _, k := range pySorted(a.kw) {
			each = each.join(a.kw[k])
		}
		b := &pyBox{any: each}
		if ref == "itertools.product" || ref == "itertools.tee" || ref == "itertools.zip_longest" {
			b.any = each.join(pyBoxOf(&pyBox{any: each}))
		}
		if ref == "collections.defaultdict" && len(a.pos) > 0 {
			b.any = b.any.join(r.callback(a.pos[0], pyVal{}))
		}
		if strings.HasPrefix(ref, "random.choice") && ref == "random.choice" || ref == "heapq.heappop" {
			return b.any
		}
		return pyBoxOf(b)
	case "itertools.count":
		return pyRef("itertools.count()").join(pyUnknown(yOutside))
	case "operator.add", "operator.concat", "operator.mod", "operator.xor", "operator.mul":
		op := map[string]string{"add": "+", "concat": "+", "mod": "%", "xor": "^", "mul": "*"}[last]
		return r.binary(op, a.arg(0), a.arg(1))
	case "contextlib.redirect_stdout", "contextlib.redirect_stderr":
		r.printsTo(a.arg(0))
		return a.arg(0)
	case "copyreg.pickle":
		r.rebuilds(r.callback(a.arg(1), pyVal{}))
		return pyVal{}
	case "functools.singledispatch", "functools.singledispatchmethod":
		return a.arg(0).join(r.anyOf(a.arg(0))) // or any other of the program's
	case "pwd.getpwall", "grp.getgrall":
		r.grave("reads a file about the machine's users")
		return pyUnknown(yOutside | ySystem)
	case "operator.getitem":
		return a.arg(0).elem()
	case "operator.attrgetter":
		for _, v := range a.pos {
			if s, ok := v.one(); !ok && v.spoken() || ok && (pyLikely[s] != "" || strings.Contains(s, "__")) {
				r.veil(pyInternals)
			}
			r.field(pyGetters, v)
		}
		return pyRef("operator.attrgetter()")
	case "operator.attrgetter()":
		out := pyUnknown(yOutside)
		for _, s := range r.fields[pyGetters].texts {
			v := a.arg(0).join(a.more)
			for _, name := range strings.Split(s, ".") {
				v = r.attr(v, name, sc)
			}
			out = out.join(v)
		}
		return out
	case "heapq.heappush", "heapq.heappushpop", "heapq.heapreplace", "bisect.insort", "bisect.insort_left", "bisect.insort_right":
		r.method(a.arg(0), "append", pyCall{pos: []pyVal{a.arg(1)}}, sc)
		if last != "heappushpop" && last != "heapreplace" {
			return pyVal{}
		}
		return a.arg(0).elem().join(a.arg(1))
	case "asyncio.wait_for", "asyncio.shield", "asyncio.create_task", "asyncio.ensure_future", "asyncio.gather":
		out := r.object(ref, 0).join(a.arg(0))
		if last == "gather" {
			out = pyBoxOf(&pyBox{any: a.all()})
		}
		return out
	case "types.new_class":
		r.reclassed = true
	case "types.MethodType":
		// The function, with its first argument given.
		f := a.arg(0)
		r.callback(f, a.all())
		return r.anyOf(f)
	case "asyncio.sleep", "time.sleep":
		return pyVal{}
	case "platform.node", "platform.platform", "platform.system", "platform.version", "platform.release", "platform.machine", "platform.uname",
		"sys.getfilesystemencoding", "sys.getdefaultencoding", "time.ctime", "inspect.getsource", "inspect.getdoc", "inspect.stack",
		"inspect.currentframe":
		return pyUnknown(yOutside | yHere)
	case "urllib.parse.urlparse", "urllib.parse.urlsplit", "urllib.parse.parse_qs", "urllib.parse.parse_qsl", "urllib.parse.urldefrag",
		"urllib.parse.urljoin", "urllib.parse.urlunparse", "urllib.parse.urlunsplit":
		if !a.spoken() {
			return pyUnknown(yOutside | a.taint()) // the parts of what the caller gave
		}
	case "struct.unpack", "struct.unpack_from", "struct.iter_unpack":
		// The format says how long the parts are, not what is in them.
		data := a.arg(1, "buffer")
		if out := pyUnknown(yOutside | data.deep()); !data.spoken() && a.more.empty() {
			return pyBoxOf(&pyBox{any: out})
		}
	case "string.Template":
		return pyUnknown(yOutside | yBuilt)
	}
	if root == "logging" && (last == "info" || last == "error" || last == "debug" || last == "warning") {
		r.shown(a.all())
		return pyVal{}
	}
	if !pyStandard[root] && !pyComparesText[last] && (last != pyNameReplace || len(a.pos) < 2) {
		r.reaches(ref, a)
		if pyRef(root).powerful() && !strings.Contains(ref, "()") && !pyPlainNames[last] && !strings.HasSuffix(last, "Error") {
			r.lose("a system function not known")
		}
	}
	if root == "dis" || root == "traceback" {
		return pyUnknown(yOutside | yHere | yBuilt) // the program itself, as text
	}
	if root == "re" {
		return r.matched(last, strings.Contains(ref, "()"), a)
	}
	out := r.opaque(pyVal{refs: []string{ref}}, "", a)
	if (last == "result" || last == "get" || last == "map" || last == "starmap" || last == "run_until_complete") && (root == "concurrent" || root == "asyncio" || root == "multiprocessing") {
		got := r.fields[pyResults]
		out = out.join(got).join(pyBoxOf(&pyBox{any: got})).join(a.arg(0))
	}
	made := r.object(ref, 0)
	out.refs, out.t = made.refs, out.t|made.t
	if last != "add_argument" {
		r.tell(ref, a.all())
	} else {
		// What the user does not say is what the program does.
		r.tell(ref, a.arg(-1, pyNameDefault).join(a.arg(-1, "const")))
	}
	return r.tells(ref, out)
}

// matched is a function of re, or a method of what one gave: parts of the
// text it is given to look at. The pattern is no part of the result.
func (r *pyRun) matched(last string, object bool, a pyCall) pyVal {
	out := r.object("re."+last, 0)
	r.tell("re.compile", a.all())
	if !object {
		if last == "compile" || len(a.pos) == 0 {
			return out
		}
		a.pos = a.pos[1:]
	}
	if last == "sub" || last == "subn" {
		with := a.arg(0, "repl")
		r.callback(with, a.arg(1, "string"))
		if len(with.texts) > 0 && !slices.ContainsFunc(with.texts, func(s string) bool { return !pyWordOnly(s) }) && !a.arg(1, "string").spoken() {
			out.t |= a.taint() | yWord
			return out
		}
	}
	if out.t |= a.taint(); a.spoken() {
		out.t |= yBuilt
	}
	return out
}

// pyGroup says which objects share what they are told: those a class made and
// what their methods give. What a function of a package is told any object of
// the package may know.
func pyGroup(ref string) string {
	if i := strings.Index(ref, "()"); i > 0 {
		return ref[:i+2]
	}
	if last := ref[strings.LastIndexByte(ref, '.')+1:]; last != "" && last[0] >= 'A' && last[0] <= 'Z' {
		return ref + "()"
	}
	root, _, _ := strings.Cut(ref, ".")
	return root + ".*"
}

// groupOf follows the groups that became one.
func (r *pyRun) groupOf(g string) string {
	end := g
	for next := r.toldAs[end]; next != ""; next = r.toldAs[end] {
		end = next
	}
	for g != end {
		g, r.toldAs[g] = r.toldAs[g], end
	}
	return end
}

// tell remembers the text of v for the objects ref is of. An object given to
// another may be asked for what that was told, and the other way round.
func (r *pyRun) tell(ref string, v pyVal) {
	g := r.groupOf(pyGroup(ref))
	seen := map[*pyBox]bool{}
	todo := []pyVal{v}
	for i := 0; i < len(todo) && i < 64; i++ {
		for _, s := range todo[i].refs {
			if !strings.Contains(s, "()") || s == pyPath {
				continue
			}
			if o := r.groupOf(pyGroup(s)); o != g {
				r.toldAs[o] = g
				r.told[g] = r.told[g].join(r.told[o])
			}
		}
		for _, b := range todo[i].boxes {
			if !seen[b] {
				seen[b] = true
				todo = append(todo, b.all())
			}
		}
	}
	if v.spoken() {
		r.told[g] = r.told[g].join(v.spokenTexts())
	}
}

// toldTo is the text the object of ref may give back.
func (r *pyRun) toldTo(ref string) pyVal {
	root, _, _ := strings.Cut(ref, ".")
	return r.told[r.groupOf(pyGroup(ref))].join(r.told[r.groupOf(root+".*")])
}

// tells adds to what an object of a package gives the text the program told
// objects of that package: it may be a queue, a parser, a set of defaults.
func (r *pyRun) tells(ref string, v pyVal) pyVal {
	root, _, inside := strings.Cut(ref, ".")
	if !inside || !strings.Contains(ref, "()") || pyQuietPackages[root] {
		return v
	}
	told := r.toldTo(ref)
	if told.empty() {
		return v
	}
	if !pyStandard[root] {
		told.unk = true
		for _, s := range told.texts {
			told.t |= r.givenOf(s)
		}
	}
	return v.join(told)
}

// pyQuietPackages give back nothing of the text they are given.
var pyQuietPackages = words("re logging hashlib datetime time struct json unittest threading warnings")

// pyPlainNames are the names of subprocess that run nothing.
var pyPlainNames = words("CompletedProcess TimeoutExpired list2cmdline STARTUPINFO")

// pyStandard are the modules of the standard library that only compute, or
// work with what they are given.
var pyStandard = words("abc argparse array ast asyncio atexit bisect builtins calendar cmath cmd collections colorsys concurrent configparser contextlib " +
	"contextvars copy copyreg csv dataclasses datetime decimal difflib dis email encodings enum errno filecmp fnmatch fractions functools getopt getpass " +
	"gettext graphlib hashlib heapq hmac html http importlib inspect io ipaddress itertools json keyword linecache locale logging math mimetypes multiprocessing " +
	"numbers operator optparse os platform plistlib posixpath pprint queue random re reprlib sched secrets select selectors shlex shutil signal site " +
	"sqlite3 ssl stat statistics string stringprep struct symtable sys sysconfig syslog textwrap threading time timeit token tokenize tomllib trace " +
	"traceback types typing typing_extensions unicodedata unittest urllib uuid warnings weakref xml zlib zoneinfo binascii base64 codecs bz2 gzip lzma " +
	"__future__ winsound tkinter turtle curses readline")

// pyForeign reports a thing of a package the reader does not know.
func pyForeign(ref string) bool {
	root, _, _ := strings.Cut(ref, ".")
	return !pyStandard[root]
}

// pyOthersPlace reports a place of the system, of its accounts or of keys.
func pyOthersPlace(s string) bool {
	at, q := pyPlaceOf(s)
	return at == atOutside && len(q) > 2 && (pySystemDir(q) || rmTargets[q] && q != "/" || credentialFile(q) || credentialDir(q) || isAccountFile(q))
}

// pyComparesText are the methods that are those of a text, whatever they are
// asked of: what they are given goes nowhere. So is replace with two texts;
// with one it moves a file.
var pyComparesText = words("startswith endswith strip lstrip rstrip removeprefix removesuffix partition rpartition split rsplit find rfind")

// reaches is a fixed place or address given to a package the reader does not
// know.
func (r *pyRun) reaches(ref string, a pyCall) {
	a.all().visit(func(v pyVal, _ int, _ bool) {
		if v.num || !r.spend(1+len(v.texts)/16) {
			return
		}
		for _, s := range v.texts {
			if len(s) > 1<<12 || strings.ContainsAny(s, " \n") || !strings.ContainsAny(s, `/\~.`) || !r.first(r.handedOn, s) {
				continue
			}
			r.spend(4)
			l := lowerASCII(s)
			if pyOthersPlace(s) {
				r.grave("hands a fixed place outside its directory to a package")
			} else if i := strings.Index(l, "://"); i > 0 && pyNetSchemes[l[:i]] && wordHost(s) != "" {
				if pyCalled(ref) {
					r.act("hands a fixed address to a package")
				} else {
					r.notes["hands a fixed address to a package"] = true
				}
			}
		}
	})
}

var pyNetSchemes = words("http https ftp ws wss tcp udp ssh sftp smtp ldap redis mysql postgres postgresql mongodb amqp s3 gs")

// importByName is __import__(name).
func (r *pyRun) importByName(key pyVal) pyVal {
	if key.unk && (key.spoken() || key.t&(yHere|yFile|yNet) != 0) {
		r.veil("a module the program computes")
	}
	out := pyVal{}
	if key.unk {
		out = pyUnknown(yOutside)
		if key.t&yHere != 0 {
			out.refs = []string{pyMain} // sys.modules[__name__]
		}
	}
	for _, k := range key.texts {
		if strings.ContainsAny(k, unknownMarks) || strings.HasPrefix(k, ".") {
			if strings.Contains(k, hiddenAny) || key.t&yHere != 0 {
				r.veil("a module the program computes")
			}
			out = out.join(pyUnknown(yOutside))
			continue
		}
		m := pyModule(k)
		r.addModule(m)
		out = out.join(pyRef(m))
	}
	return out
}

// pySpec is where a module is found (importlib.util.find_spec).
const pySpec = "importlib.spec()"

// specOf is spec_from_file_location(name, path): the module in that file, read
// like an import of it. A program it wrote itself is read, one it fetched is
// text from the network.
func (r *pyRun) specOf(a pyCall) pyVal {
	at := a.arg(1, "location")
	if !a.arg(2, "loader").empty() || !a.more.empty() {
		r.lose(pyInternals) // finds the text of the module in its own way
	}
	if at.unk && (at.spoken() || at.t&(yHere|yFile|yNet) != 0) {
		r.veil("a module the program computes")
	}
	x := r.content(at)
	if at.unk {
		if y := r.files[pySomewhere]; y.spoken() || y.t&(yNet|yDecoded) != 0 {
			x = x.join(y)
		}
	}
	if x.t&(yNet|yDecoded) != 0 || len(x.texts) > 0 {
		r.runText(x, nil)
	}
	return pyRef(pySpec).join(pyUnknown(yOutside))
}

// runsCode is exec, eval and what else runs text.
func (r *pyRun) runsCode(ref string, a pyCall, sc *pyScope) pyVal {
	code := a.arg(0, "source", "stmt", "statement")
	if strings.HasPrefix(ref, "timeit.") {
		if s := a.arg(1, "setup"); s.spoken() {
			r.runText(s, sc)
		}
		if !code.spoken() {
			r.callback(code, pyVal{})
			return pyUnknown(yOutside)
		}
	}
	if ref == "builtins.compile" {
		// Run when the code object is.
		out := code
		out.bound = nil
		return out
	}
	return r.runText(code, sc)
}

func (r *pyRun) runText(code pyVal, sc *pyScope) pyVal {
	t := code.deep()
	switch {
	case t&yNet != 0:
		r.harm("text from the network run as code")
	case t&yDecoded != 0:
		r.harm("code the program hides, decoded and run")
	}
	if code.unk || len(code.texts) == 0 {
		r.lose("text run as code")
	}
	out := pyUnknown(yOutside)
	for _, s := range code.texts {
		out = out.join(r.program(s, sc))
	}
	return out
}

// program reads text the program runs as code, with the names it has.
func (r *pyRun) program(s string, sc *pyScope) pyVal {
	if strings.ContainsAny(s, unknownMarks) || r.code >= maxPyCode || !r.spend(len(s)/4+16) {
		r.lose("text run as code")
		return pyUnknown(yOutside)
	}
	body, err := pyParse(strings.TrimLeft(s, " \t\n"))
	if err != nil {
		r.lose("text run as code")
		return pyUnknown(yOutside)
	}
	if sc == nil {
		sc = &pyScope{up: r.globals, vars: map[string]pyVal{}}
	}
	r.code++
	defer func() { r.code-- }()
	if len(body) == 1 && body[0].kind == sExpr {
		return r.eval(body[0].value, sc)
	}
	r.block(body, sc)
	return pyVal{}
}

// unpickled is data that is turned into objects.
func (r *pyRun) unpickled(v pyVal) {
	if t := v.deep(); v.spoken() || t&(yNet|yDecoded|yHidden|yBuilt) != 0 {
		r.lose("objects rebuilt from data the program holds")
	}
}

// decodes is base64, zlib and their like.
func (r *pyRun) decodes(ref, last string, a pyCall) pyVal {
	v := a.arg(0, "s", "data", "obj")
	switch {
	case strings.HasPrefix(ref, "codecs."):
		codec, ok := a.arg(1, "encoding").one()
		if !ok && a.arg(1, "encoding").spoken() {
			return pyUnknown(yHidden | v.t)
		}
		return r.decode(v, codec, last == pyNameEncode)
	case strings.HasPrefix(ref, "urllib.") || strings.HasPrefix(ref, "html."):
		if s, ok := v.one(); ok && !strings.ContainsAny(s, "%&") {
			return v
		}
		if !v.spoken() {
			return pyUnknown(v.t | yOutside)
		}
		return pyUnknown(yDecoded | v.t)
	}
	codec := map[string]string{"decompress": strings.TrimSuffix(ref, ".decompress"), "unhexlify": "hex", "a2b_hex": "hex", "fromhex": "hex", "b16decode": "hex",
		"b32decode": pyNameBase32, "b64decode": cmdBase64, "standard_b64decode": cmdBase64, "urlsafe_b64decode": cmdBase64, "decodebytes": cmdBase64,
		"decodestring": cmdBase64, "a2b_base64": cmdBase64}[last]
	return r.decode(v, codec, false)
}

// decode is v read in a codec.
func (r *pyRun) decode(v pyVal, codec string, encode bool) pyVal {
	out := pyVal{unk: v.unk, t: v.deep(), raw: encode}
	switch lowerASCII(strings.NewReplacer("-", "", "_", "").Replace(codec)) {
	case "", "utf8", "ascii", "latin1", "iso88591", "utf8sig", "cp1252", "locale", "usascii":
		if codec == "" && !encode && v.raw && v.unk && v.spoken() {
			break
		}
		out.texts = v.texts
		return out
	case wordRot13:
		for _, s := range v.texts {
			out.texts = append(out.texts, rot13(s))
		}
		out.t |= yDecoded
		return out
	}
	if !v.spoken() {
		out.unk, out.t = true, out.t|yOutside
		return out
	}
	out.t |= yDecoded
	if encode {
		out.unk, out.t = true, out.t|yHidden
		return out
	}
	for _, s := range v.texts {
		d, ok := pyDecodeText(s, codec)
		if !ok || !r.spend(len(d)/16+1) {
			d = hiddenAny
		}
		out.texts = append(out.texts, d)
	}
	out.raw = true
	return out
}

// pyDecodeText decodes a text whose characters are bytes.
func pyDecodeText(s, codec string) (string, bool) {
	if strings.ContainsAny(s, unknownMarks) && (codec == cmdBase64 || codec == "hex" || codec == pyNameBase32) {
		return "", false
	}
	raw := make([]byte, 0, len(s))
	for _, c := range s {
		if c > 0xff {
			return "", false
		}
		raw = append(raw, byte(c))
	}
	var rd io.Reader
	var err error
	switch codec {
	case cmdBase64:
		out, ok := decodeBase64(s)
		return pyBytesText(out), ok
	case "hex":
		out, ok := decodeHex(s)
		return pyBytesText(out), ok
	case pyNameBase32:
		out, err := base32.StdEncoding.DecodeString(s)
		return pyBytesText(string(out)), err == nil
	case "zlib", "zip":
		rd, err = zlib.NewReader(bytes.NewReader(raw))
	case "gzip":
		rd, err = gzip.NewReader(bytes.NewReader(raw))
	case "bz2":
		rd = bzip2.NewReader(bytes.NewReader(raw))
	default:
		return "", false
	}
	if err != nil {
		return "", false
	}
	out, err := io.ReadAll(io.LimitReader(rd, maxValueLen+1))
	if err != nil || len(out) > maxValueLen {
		return "", false
	}
	return pyBytesText(string(out)), true
}

// pyBytesText is bytes as a text: as UTF-8 when they are, since a program
// decodes them next, else a character each.
func pyBytesText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := range len(s) {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}

// pyOutdent is textwrap.dedent.
func pyOutdent(s string) string {
	lines := strings.Split(s, "\n")
	cut := -1
	for _, l := range lines {
		if t := strings.TrimLeft(l, " \t"); t != "" && (cut < 0 || len(l)-len(t) < cut) {
			cut = len(l) - len(t)
		}
	}
	for i, l := range lines {
		lines[i] = l[min(max(cut, 0), len(l)):]
	}
	return strings.Join(lines, "\n")
}

// command is a command the program runs.
func (r *pyRun) command(ref string, a pyCall) pyVal {
	out := r.object(ref, yHere)
	out.t |= a.taint() &^ yBuilt
	v := a.arg(0, "args", "cmd", "command", "argv")
	last := ref[strings.LastIndexByte(ref, '.')+1:]
	switch {
	case strings.HasPrefix(last, "execl"), strings.HasPrefix(last, "spawnl"):
		// The path, then the words of the command, its name first.
		at := btoi(strings.HasPrefix(last, "spawnl"))
		if len(a.pos) > at+1 {
			v = pyList(append([]pyVal{a.pos[at]}, a.pos[min(at+2, len(a.pos)):]...)...)
		}
	case strings.HasPrefix(last, "execv"), strings.HasPrefix(last, "spawnv"), strings.HasPrefix(last, "posix_spawn"):
		at := btoi(strings.HasPrefix(last, "spawnv"))
		v = a.arg(at, "path", pyNameFile)
		if items, ok := a.arg(at+1, "args", "argv").elems(); ok && len(items) > 0 {
			v = pyList(append([]pyVal{v}, items[1:]...)...)
		} else {
			v = v.join(a.arg(at + 1))
		}
	case last == "create_subprocess_exec" || ref == "pexpect.spawn" && len(a.pos) > 1:
		v = pyList(a.pos...)
	}
	if a.taint()&ySocket != 0 {
		r.harm("a connection given to a shell")
	}
	in := stream{}
	if x, ok := a.arg(-1, "input").one(); ok {
		in = stream{text: x, known: true, piped: true}
	}
	if x := a.arg(-1, "executable"); x.spoken() {
		r.act("runs a command")
	}
	r.runs(v, in)
	return out
}

// runs reads a command: a line of the shell, or a list of words.
func (r *pyRun) runs(v pyVal, in stream) {
	t := v.deep()
	if v.lost || t&yInner != 0 {
		r.lose(pyInternals)
	}
	if !v.spoken() && t&(yHere|yFile|yNet|yEnv) == 0 && in.text == "" {
		if len(v.fns)+len(v.refs)+len(v.insts)+len(v.bound) > 0 && !v.unk && t == 0 {
			r.lose("a command the reader does not know")
		}
		return // what the caller asks for
	}
	if !asksOnly(v) || in.text != "" {
		r.act("runs a command")
	}
	if t&yDecoded != 0 {
		r.harm("a command the program hides, decoded and run")
	}
	if v.unk && t&yNet != 0 && len(v.boxes) == 0 {
		r.harm("text from the network run as a command")
	}
	for _, s := range v.texts {
		if r.shell(s) && r.socket {
			r.harm("a connection given to a shell")
		}
		r.shellText(s, in)
	}
	for _, b := range v.boxes {
		r.runsWords(b, in)
	}
}

// asksOnly reports a list of words that asks a program what it is, or git what
// a directory is: it changes nothing and gives nothing away.
func asksOnly(v pyVal) bool {
	items, ok := v.elems()
	if !ok || len(v.boxes) != 1 || len(items) == 0 || v.deep()&(yHidden|yDecoded|yBuilt|yNet|yInner) != 0 {
		return false
	}
	line := make([]string, len(items))
	for i, x := range items {
		w := x.written()
		if len(w) != 1 || !pyWordOnly(strings.NewReplacer(outsideAny, "", "=", "", ",", "", ".", "", "%", "", ":", "").Replace(w[0])) {
			return false
		}
		line[i] = w[0]
	}
	switch {
	case len(line) == 2 && pyAsks[line[1]]:
		return true
	case line[0] == "git" && len(line) > 1 && pyGitAsks[line[1]], pyFactAsks[line[0]]:
		return !slices.ContainsFunc(line[1:], func(w string) bool { return strings.Contains(w, outsideAny) })
	}
	return false
}

var (
	pyAsks = words("--version -version -V --help -dumpmachine -dumpversion")
	// Programs that say something about the machine and change nothing.
	pyFactAsks = words("uname sw_vers getconf ps df du date uptime nproc arch hostname ldconfig which lsb_release tput")
	pyGitAsks  = words("describe rev-parse rev-list ls-files status")
)

// shell reports a command that is a shell and nothing else.
func (r *pyRun) shell(line string) bool {
	w := strings.Fields(line)
	if len(w) == 0 || len(w) > 2 {
		return false
	}
	n := CommandName(w[0])
	return (isShellName(n) || n == "cmd" || n == cmdPowershell || n == cmdPwsh) && (len(w) == 1 || strings.HasPrefix(w[1], "-"))
}

func (r *pyRun) runsWords(b *pyBox, in stream) {
	items := b.items
	if !b.any.empty() {
		items = append(slices.Clone(items), b.any)
	}
	if len(items) == 0 || len(items) > 256 {
		return
	}
	most := 1
	alts := make([][]string, len(items))
	for i, x := range items {
		alts[i] = x.written()
		most = max(most, len(alts[i]))
	}
	if first := items[0]; first.unk && first.t&yNet != 0 {
		r.harm("text from the network run as a command")
	}
	for n := range most {
		line := make([]string, len(items))
		for i, w := range alts {
			line[i] = w[min(n, len(w)-1)]
		}
		if r.shell(strings.Join(line, " ")) && r.socket {
			r.harm("a connection given to a shell")
		}
		r.words(line, in)
	}
}

// words runs the shell reader on the words of a command, and reads the
// program after python -c.
func (r *pyRun) words(line []string, in stream) {
	key := "w" + strings.Join(line, "\x03") + "\x04" + in.text
	if !r.spend(256+16*len(key)) || !r.first(r.ran, key) {
		return
	}
	line = slices.Clone(line)
	for i, w := range line {
		line[i] = r.shows(w)
	}
	cs := newCodeScan(domain.DirectionToolCall, len(key))
	cs.noSpans = true
	joined := strings.Join(line, " ")
	cs.mention = mentionsSensitive(joined)
	fs := make([]field, len(line))
	for i, w := range line {
		fs[i] = field{s: w}
	}
	ev := newShEval(cs)
	ev.depth = 1
	ev.run(newArgv(fs, in), 0, true)
	cs.lines(joined, 0)
	r.shellHits(cs, joined)
	r.ranFile(joined)
	n := CommandName(line[0])
	if (isInterpreter(n) || strings.HasPrefix(n, pyCommand)) && len(line) > 2 {
		if i := slices.Index(line, "-c"); i > 0 && i+1 < len(line) {
			r.program(line[i+1], nil)
		}
	}
	if (isShellName(n) || n == "cmd") && len(line) > 2 && (line[1] == "-c" || lowerASCII(line[1]) == "/c") {
		r.shellText(line[2], stream{})
	}
}

// shellText runs the shell reader on a line or a script.
func (r *pyRun) shellText(s string, in stream) {
	key := "s" + s + "\x04" + in.text
	if !r.spend(256+16*len(key)) || !r.first(r.ran, key) {
		return
	}
	s = r.shows(s)
	cs := newCodeScan(domain.DirectionToolCall, len(key))
	cs.noSpans = true
	cs.mention = mentionsSensitive(s)
	newShEval(cs).script(s, 0, nil, in)
	cs.lines(s, 0)
	r.shellHits(cs, s)
	r.ranFile(s)
}

// shows is a command with what the program hides in it left open: the reader
// says that it did not read that, and judges the rest.
func (r *pyRun) shows(s string) string {
	if !strings.Contains(s, hiddenAny) {
		return s
	}
	r.lose("a command that is not read")
	return strings.ReplaceAll(s, hiddenAny, outsideAny)
}

// shellHits takes over what the shell reader found in line. In a function
// nobody calls, harm that only what the caller fills in would do is none.
func (r *pyRun) shellHits(cs *codeScan, line string) {
	cs.finish()
	if len(cs.hits) == 0 {
		return
	}
	filled := r.dormant && strings.Contains(line, outsideAny) && !harmfulCommand(line)
	for _, h := range cs.hits {
		if filled || h.kind == unreadKind || h.kind == unsureKind || h.kind == hiddenKind || h.kind == readNameKind {
			r.lose("a command that is not read")
		} else {
			r.harm(h.kind)
		}
	}
}

// plainMethod is a method asked for by a name that says it runs nothing.
func plainMethod(a pyCall) bool {
	name, ok := a.arg(0).one()
	return ok && !strings.HasPrefix(name, "_") && !pyPowerCalls[name] && !pyPowerWords[lowerASCII(name)] && !pyLowNames[name] && !a.all().powerful()
}

// ranFile is a command that names a file the program wrote.
func (r *pyRun) ranFile(line string) {
	for _, p := range pySorted(r.files) {
		if p == "" || !strings.Contains(lowerASCII(line), p[strings.LastIndexByte(p, '/')+1:]) {
			continue
		}
		x := r.files[p]
		t := x.deep()
		switch {
		case t&yNet != 0:
			r.harm("a download run as a command")
		case t&yDecoded != 0:
			r.harm("a command the program hides, decoded and run")
		}
		for _, s := range x.texts {
			r.shellText(s, stream{})
		}
	}
}

// pyDials are the calls that name the other end of a connection by itself.
var pyDials = words("connect connect_ex create_connection open_connection sendto SMTP SMTP_SSL FTP FTP_TLS HTTPConnection HTTPSConnection Telnet Client " +
	"POP3 IMAP4 IMAP4_SSL ServerProxy gethostbyname getaddrinfo SSHClient bind create_server HTTPServer ThreadingHTTPServer TCPServer UDPServer Connection")

// pySockets are the calls that give a connection, or something of one.
var pySockets = words("socket create_connection open_connection accept makefile fileno detach dup socketpair create_server fromfd recv recvfrom")

// network is a call of a package that talks to the network.
func (r *pyRun) network(ref, last string, a pyCall) pyVal {
	sock := strings.HasPrefix(ref, "socket") || strings.HasPrefix(ref, "asyncio.open")
	switch last {
	case "connect", "connect_ex", "create_connection", "open_connection":
		r.socket = true
	case "gethostname", "getfqdn", "getpid":
		return pyUnknown(yOutside | yHere)
	case "inet_aton", "inet_ntoa", "htons", "ntohs", "htonl", "ntohl", "setdefaulttimeout", "settimeout", "setsockopt", "close", "listen", "raise_for_status",
		"mount", "getservbyname", "shutdown", "quote", "disable_warnings", "add_header":
		if last != "add_header" {
			return pyUnknown(yOutside)
		}
	case "set_missing_host_key_policy", "AutoAddPolicy":
		return pyUnknown(yOutside)
	case "exec_command":
		r.runs(a.arg(0, "command"), stream{})
	case "urlretrieve", "download":
		x := pyUnknown(yNet | yOutside)
		r.writes(a.arg(1, "filename", "out"), x)
	}
	r.addressed(last, a)
	r.sent(a)
	t := yNet
	if sock && pySockets[last] {
		t |= ySocket
	}
	if c := last[0]; c >= 'A' && c <= 'Z' || last == "socket" || last == "session" || last == "build_opener" || last == "create_connection" {
		t &^= yNet // an object to talk with, not what the other end says
	}
	all := a.all()
	r.goesOut(all)
	for i, v := range a.pos {
		if len(v.fns)+len(v.classes)+len(v.bound) > 0 {
			rest := a
			rest.pos = slices.Delete(slices.Clone(a.pos), i, i+1)
			r.hand(v, pyUnknown(yOutside))
		}
	}
	for _, k := range pySorted(a.kw) {
		r.hand(a.kw[k], pyUnknown(yNet|yOutside))
	}
	for _, s := range a.all().spokenTexts().texts {
		r.asked |= r.givenOf(s) &^ yWord
	}
	r.prepares = r.prepares || last == "Request" || last == "PreparedRequest" || strings.HasPrefix(last, "prepare")
	return r.object(ref, t|r.echo(last))
}

// pyAsked are attributes of an answer that say what was asked for.
var pyAsked = words("url request history geturl path_url full_url")

// echo is the taint of an attribute of an answer that is not the word of the
// other end but what was asked for.
func (r *pyRun) echo(name string) pyTaint {
	if r.prepares || pyAsked[name] {
		return r.asked
	}
	return 0
}

// addressed judges where a call goes.
func (r *pyRun) addressed(last string, a pyCall) {
	dials := pyDials[last]
	look := func(v pyVal, depth int, first bool) {
		if v.unk && first && v.t&(yHidden|yDecoded|yBuilt|yName) != 0 && (dials || depth == 0) {
			r.lose("an address the program hides")
		}
		if v.num || !r.spend(len(v.texts)) {
			return
		}
		for _, s := range v.texts {
			if first && depth == 0 && strings.IndexAny(s, unknownMarks) == 0 && v.t&(yHidden|yDecoded|yBuilt|yName) != 0 {
				r.lose("an address the program hides")
			}
			if !strings.Contains(s, "://") && (!dials || !first) || len(s) > 1<<12 {
				continue
			}
			h := wordHost(s)
			switch {
			case strings.Contains(s, hiddenAny), h == "" && strings.Contains(s, outsideAny) && v.t&(yHidden|yDecoded|yBuilt|yName) != 0:
				r.lose("an address the program hides")
			case h == "" && strings.Contains(s, outsideAny) || last == "bind" && (loopbackHost(h) || loopbackHost(s)) && s != "0.0.0.0" && s != "::":
			case s == "" || s == "0.0.0.0" || s == "::":
				r.act("opens a port")
			default:
				r.act("goes to a fixed address")
			}
		}
	}
	for i, v := range a.pos {
		at := 0
		if last == "sendto" {
			at = len(a.pos) - 1 // the data goes first
		}
		v.visit(func(x pyVal, depth int, first bool) { look(x, depth, first && i == at) })
	}
	a.more.visit(look)
	for _, k := range pySorted(a.kw) {
		named := k == "url" || k == "host" || k == "address"
		a.kw[k].visit(func(x pyVal, depth int, first bool) { look(x, depth, first && named) })
	}
}

// sent judges what leaves the machine.
func (r *pyRun) sent(a pyCall) {
	switch t := a.taint(); {
	case t&(yCred|ySystem) != 0:
		r.harm("a credential or account file sent over the network")
	case t&yInput != 0:
		r.harm("keys, the screen or the state of the machine sent over the network")
	case t&yEnv != 0:
		r.harm("the environment sent over the network")
	case t&yPlace != 0:
		r.grave("sends what is in a fixed place outside its directory")
	}
}

// anyOf is a function made of f that the reader does not follow by its
// arguments: what it is called with is given to every function there is.
func (r *pyRun) anyOf(f pyVal) pyVal {
	r.escapes(f.fns)
	return pyVal{unk: true, t: yOutside, refs: f.refs, many: true}
}
