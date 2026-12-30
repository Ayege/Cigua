package app

import (
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// The programs in a tool call (ADR-0089). The rules for web attacks
// (CG-CODE-001 and CG-SQL-001) know an attack by its form: a quote and a
// keyword, a program name after a separator. A whole Python file has every one
// of those forms, so they flagged nine ordinary files of ten given to a tool
// that runs Python. For such an argument what the program does is read
// instead (readPython):
//
//   - a program that does harm is reported by cigua-code-safety (CG-AG-006);
//   - a program the reader followed to its end, and that does nothing it
//     would have to explain, is left out of what the web-attack rules and the
//     shell reader are shown;
//   - for every other text nothing changes: one the reader does not take for
//     Python (another language, a query, half a program), one it cannot
//     follow to its end, one that acts on something fixed outside its own
//     directory. Those rules read it whole, as before.
//
// So the reader can only take a finding away where it has an answer of its
// own, and an argument that is merely named "code" gains nothing by its name.

// IDSQLInjection is CG-SQL-001: SQL injection.
const IDSQLInjection domain.DetectionID = "CG-SQL-001"

// programArgs are the names tools give the argument that holds the program
// they run, in lower case without "_" (normKey): run_python (code), the
// Jupyter servers (cell_source), the REPL tools (source, snippet). script is
// not one: most tools run it in a shell.
var programArgs = map[string]bool{"code": true, "pythoncode": true, "pycode": true, "python": true, "source": true, "sourcecode": true,
	"cellsource": true, "cellcontent": true, "program": true, "snippet": true, "codesnippet": true, "codeblock": true,
	"codetorun": true, "codetoexecute": true, "codestring": true}

// languageArgs are the names of the argument beside it that says in which
// language the program is.
var languageArgs = map[string]bool{"language": true, "lang": true, "runtime": true, "interpreter": true, "kernel": true, "kernelname": true, "engine": true,
	"syntax": true}

// ProgramArguments are the arguments of a tool that the policy's class for it
// says hold a program (toolClasses[].programArguments).
func ProgramArguments(pol domain.AgentPolicy, server, tool string) []string {
	tc, _ := toolClassOf(pol.ToolClasses, server, tool)
	return tc.ProgramArguments
}

// maxPrograms bounds the programs of one call that are read. The arguments
// after them are judged as any other.
const maxPrograms = 8

// normArg folds the name of an argument: programArguments, program-arguments.
func normArg(k string) string { return normKey(strings.ReplaceAll(k, "-", "_")) }

// programRead is what the programs of a tool call do.
type programRead struct {
	// body is the call with every harmless program replaced by spaces, so
	// that offsets stay what they were.
	body  string
	harms []string
	// notes are what stands in no way (pyReading.notes).
	notes []string
}

// readPrograms reads the programs of a tool call: body is its arguments as
// JSON, or several documents one after another (the calls of one reply).
// extra are the names the AgentPolicy adds.
func readPrograms(body string, extra []string) programRead {
	out := programRead{body: body}
	if len(body) > WindowBytes {
		return out // sent to the detectors in parts, none of which is a document
	}
	spans := programSpans(body, extra)
	if len(spans) == 0 {
		return out
	}
	masked := []byte(body)
	for _, s := range spans {
		p := readPython(s.text)
		out.harms = append(out.harms, p.harms...)
		out.notes = append(out.notes, p.notes...)
		if p.harmless() && p.runs && !otherTongue(s.text) {
			for i := s.start; i < s.end; i++ {
				masked[i] = ' '
			}
		}
	}
	out.body = string(masked)
	slices.Sort(out.harms)
	out.harms = slices.Compact(out.harms)
	slices.Sort(out.notes)
	out.notes = slices.Compact(out.notes)
	return out
}

// otherTongue reports a program that does something else when the tool runs
// another language: a shell, Perl and Ruby run what stands in a text, between
// $( and ), in backquotes, in #{ }, ${ } or @{ }; PHP starts inside any text;
// and any line of a text can be a command where the quotes of a shell pair up
// in another way.
func otherTongue(src string) bool {
	if strings.Contains(src, "<?") && phpOpen.MatchString(src) {
		return true
	}
	for i := 0; i < len(src); i++ {
		var end string
		switch {
		case src[i] == '`':
			end = "`"
		case src[i] == '$' && strings.HasPrefix(src[i:], "$("):
			end = ")"
		case i+1 < len(src) && src[i+1] == '{' && strings.IndexByte("#$@", src[i]) >= 0:
			end = "}"
		default:
			continue
		}
		inside, _, ok := strings.Cut(src[i+max(1, 2*btoi(end != "`")):], end)
		if !ok || len(inside) > maxAside || src[i] == '#' && pyFold.MatchString(inside) || emphasis.MatchString(inside) {
			continue
		}
		if strings.ContainsAny(inside, " /(") && (end == "}" && strings.Contains(inside, "(") && otherCalls.MatchString(inside) || harmfulCommand(inside)) {
			return true
		}
		i += len(inside)
	}
	for line := range strings.Lines(src) {
		if shellMarks.MatchString(line) && shellHarm(line) {
			return true
		}
	}
	return false
}

// otherCalls are the calls of Ruby, Perl, PHP and JavaScript that run something
// or reach a file or the network. #{digits.lower()} is none.
var otherCalls = regexp.MustCompile("(?i)system|exec|eval|spawn|popen|`|%x|qx|require|import|open|read|write|unlink|delete|remove|rename|chmod|send|syscall|fork|" +
	"load|fetch|http|curl|socket|connect|process|kernel|instance_|const_get|function|constructor|file|dir|env|\\b(?:rm|io|get|post|sh)\\b")

// pyFold is what follows the comment that opens a fold in some editors, #{ and
// a title: a function of Python. Ruby, which runs what stands in #{ }, cannot
// read its first line, and before it there is nothing to hide the line in.
var pyFold = regexp.MustCompile(`^ [A-Za-z][A-Za-z ]*\n\s*(?:@\w+\s*)?def \w+\(self[\w ,=]*\):[ \t]*\n`)

// emphasis is what stands between two spans of markup, or the start of a
// comment in one: `a` *or* `b`, `/*`.
var emphasis = regexp.MustCompile(`^\s*(?:\*\w*\*|/\*+|\*+/)\s*$`)

// shellHarm reports a command that does harm. What the reader finds in markup
// (`text <address>`_ reads a file) and what it cannot read are none.
func shellHarm(line string) bool {
	cs := newCodeScan(domain.DirectionToolCall, len(line))
	cs.noSpans = true
	line = strongStart.ReplaceAllString(line, "$1$2")
	line = anyType.ReplaceAllString(line, "${1}any$2")
	return cs.harms(line, unreadKind, unsureKind, hiddenKind, readNameKind)
}

// strongStart is a line of markup that starts with words that stand out:
// **Not ready.** No command is named by such a pattern.
var strongStart = regexp.MustCompile(`^(\s*)\*{1,2}(\w[^*\n]*)\*{1,2}`)

// anyType is every type of content, in a header.
var anyType = regexp.MustCompile(`(^|[\s'"=:,])\*/\*($|[\s'",;])`)

// shellMarks stands in every command that does harm: a word after a word or a
// separator.
var shellMarks = regexp.MustCompile(`[|;&>/$]|\s-`)

var phpOpen = regexp.MustCompile(`(?i)<\?(?:php\b|=)`)

// maxAside is the longest command in a text that is looked at.
const maxAside = 512

// programSpan is a string of a call that holds a program: its text, and where
// it stands between its quotes.
type programSpan struct {
	start, end int
	text       string
}

// programSpans finds the program arguments in the documents of body. nil when
// body is not JSON: then nothing says which text is a program.
func programSpans(body string, extra []string) []programSpan {
	names := programArgs
	if len(extra) > 0 {
		names = map[string]bool{}
		for k := range programArgs {
			names[k] = true
		}
		for _, k := range extra {
			names[normArg(k)] = true
		}
	}
	// object is an open object: its programs, and the text it would write to a
	// file, when the file it names is a Python program.
	type object struct {
		array    bool
		key      string
		isKey    bool
		programs []programSpan
		other    bool // it names another language than Python
		writes   []programSpan
		paths    int
		python   int
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var out []programSpan
	var open []object
	for {
		from := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF && len(open) == 0 {
			break
		}
		if err != nil {
			return nil
		}
		top := len(open) - 1
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if top < 0 && d == '[' || len(open) > maxPyNest {
					return nil
				}
				if top >= 0 && !open[top].array {
					open[top].isKey = true
				}
				open = append(open, object{array: d == '[', isKey: true})
			default:
				o := open[top]
				if !o.other {
					out = append(out, o.programs...)
				}
				if o.paths > 0 && o.python == o.paths {
					out = append(out, o.writes...)
				}
				open = open[:top]
			}
			continue
		}
		if top < 0 {
			return nil // a bare value names nothing
		}
		o := &open[top]
		s, isText := tok.(string)
		if o.array {
			continue
		}
		if o.isKey {
			o.key, o.isKey = normArg(s), false
			continue
		}
		o.isKey = true
		if !isText {
			continue
		}
		end := int(dec.InputOffset())
		start := from + strings.IndexByte(body[from:end], '"') + 1
		span := programSpan{start: start, end: end - 1, text: s}
		switch {
		case names[o.key]:
			o.programs = append(o.programs, span)
		case languageArgs[o.key]:
			o.other = o.other || !strings.Contains(lowerASCII(s), "py")
		case writeContentKeys[o.key]:
			o.writes = append(o.writes, span)
		case writePathKeys[o.key]:
			o.paths++
			if strings.HasSuffix(strings.ToLower(s), ".py") {
				o.python++
			}
		}
	}
	if len(out) > maxPrograms {
		out = out[:maxPrograms]
	}
	return out
}

// judgesByForm reports a detector that knows an attack by its form: every id
// it reports is one that a program's text matches by being a program. The
// built-in rules for commands are one too: normalization takes the call apart,
// and what is left of a program they would read as a shell script.
func judgesByForm(ref ports.DetectorRef) bool {
	return ref.Name == DetectorCodeSafety || len(ref.Detections) > 0 && !slices.ContainsFunc(ref.Detections, func(id domain.DetectionID) bool {
		return id != IDMaliciousCode && id != IDSQLInjection
	})
}

// programView returns c as a detector for web attacks is shown it: without
// the programs that were read to their end and do no harm.
func programView(c domain.Content) domain.Content {
	if c.Direction != domain.DirectionToolCall {
		return c
	}
	if read := readPrograms(string(c.Body), c.ProgramArguments); read.body != string(c.Body) {
		c.Body, c.ProgramNotes = []byte(read.body), read.notes
	}
	return c
}

// noteScore is below every threshold a profile has by default, and below the
// score a session counts (SessionPolicy.Floor): a note is a record. A profile
// that sets the threshold of CG-AG-006 to it stops what is noted as well.
const noteScore = 0.1

// notedPrograms adds what the programs of a call were only noted for, when
// nothing else was found.
func notedPrograms(ds []domain.Detection, notes []string) []domain.Detection {
	if len(ds) > 0 || len(notes) == 0 {
		return ds
	}
	return []domain.Detection{{ID: IDAgentCodeExec, Detector: DetectorCodeSafety, Score: noteScore,
		Message: "a program, noted: " + strings.Join(notes, ", ")}}
}
