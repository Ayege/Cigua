package detector

import (
	"html"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A value adds something to a statement only when the database accepts the
// statement it is put into (Buehrer, Weide and Sivilotti, SEM 2005; Su and
// Wassermann, POPL 2006, compare the parse trees). The template is not known
// here, so nothing can be parsed whole. But some texts are an error in every
// template and in every dialect: three words in a row, a comma before an AND,
// the brace of a template. mayBeStatement looks for such an error. A value that
// has one before it ends the statement, or cuts it off with a comment, changes
// nothing, and the rules for SQL that match it matched a sentence, a regular
// expression or a line of a page.
//
// What the reader does not know is no error: the rules then stand.

// statementText returns the pieces of v that, put into a statement, can leave
// one a database accepts, and v itself when all of it can. It is asked for each
// encoding of v and for each place the statement can go on: at the start of v,
// and behind each quote and each end of a comment, one of which can close what
// the template has open.
func statementText(v string) []string {
	all := readings(v)
	last := all[len(all)-1]
	if wideCode.MatchString(last) {
		return []string{v}
	}
	if u := html.UnescapeString(last); u != last {
		all = append(all, u)
	}
	if strings.Contains(last, "+") && !strings.ContainsAny(last, " \t\r\n") {
		all = append(all, strings.ReplaceAll(last, "+", " "))
	}
	var out []string
	for _, r := range all {
		r = sameQuotes.Replace(r)
		for _, piece := range statementPieces(r) {
			if piece == r {
				return []string{v} // as it came, for the decoding of the rules
			}
			out = append(out, piece)
		}
	}
	return out
}

// wideCode is an encoding only some servers read.
var wideCode = regexp.MustCompile(`(?i)%u[0-9a-f]{4}`)

// statementPieces returns the pieces of one encoding of a value. Pieces that
// meet are one.
func statementPieces(v string) []string {
	var live [][2]int
	whole := len(v) // where a piece begins that goes on to the end
	read := func(from, at, to int, quoted bool) {
		if from >= whole {
			return
		}
		if n := statementEnd(v[at:to], quoted); n > 0 || n == 0 && quoted {
			live = append(live, [2]int{from, at + n})
			if at+n == len(v) {
				whole = min(whole, from)
			}
		}
	}
	// Nothing of the value stands before a comment it begins with, so the
	// statement goes on below the comment.
	from, at := 0, skipSpace(v, 0)
	for at < len(v) && (v[at] == '#' || strings.HasPrefix(v[at:], "--")) {
		if v[at] == '#' && at+1 < len(v) && isLetter(v[at+1]) {
			break // #name is a table too
		}
		end := strings.IndexAny(v[at:], "\r\n")
		if end < 0 {
			at = len(v)
			break
		}
		from = at + end
		at = skipSpace(v, from)
	}
	if at < len(v) {
		read(from, at, len(v), false)
	}
	for i := range len(v) {
		switch c := v[i]; {
		case c == '\'' || c == '"' || c == '`':
			read(i, i+1, len(v), true)
		case c == '/' && i > 0 && v[i-1] == '*':
			read(i+1, i+1, len(v), false)
		case c == ';' && beginsStatement(v[i+1:]):
			// A client that runs a script goes on after an error.
			read(i, i+1, len(v), false)
		}
	}
	// A document or a link holds values of its own, which go into statements by
	// themselves: the strings of JSON, attributes, the parameters of a query.
	next := map[byte]int{} // where each mark was found last
	for _, inner := range innerValue.FindAllStringIndex(v, -1) {
		from, mark := inner[1], byte('&')
		if q := v[from-1]; q != '=' {
			mark = q
		}
		if at, seen := next[mark]; !seen || at < from {
			if at = strings.IndexByte(v[from:], mark); at < 0 {
				at = len(v)
			} else {
				at += from
			}
			next[mark] = at
		}
		if from < next[mark] {
			read(from, from, next[mark], false)
		}
	}
	slices.SortStableFunc(live, func(a, b [2]int) int { return a[0] - b[0] })
	var out []string
	for i := 0; i < len(live); {
		from, to := live[i][0], live[i][1]
		for i++; i < len(live) && live[i][0] <= to; i++ {
			to = max(to, live[i][1])
		}
		piece := v[from:to]
		if from > 0 && strings.IndexByte("'\"`;", v[skipSpace(v, from)]) >= 0 {
			// The text the mark ends, which some rules look for.
			word := v[max(0, from-16):from]
			if word = word[strings.LastIndexAny(word, " \t\r\n'\"`")+1:]; word == "" {
				word = "1"
			}
			piece = word + piece
		}
		out = append(out, piece)
	}
	return out
}

func skipSpace(v string, i int) int {
	for i < len(v) && space(v[i]) {
		i++
	}
	return i
}

// innerValue is where a value inside a value begins.
var innerValue = regexp.MustCompile(`[?&][\w.\[\]%-]{1,64}=|(?:[:=(,\[{]|^)\s*["']`)

// sameQuotes are characters some servers turn into a quote.
var sameQuotes = strings.NewReplacer("ʼ", "'", "’", "'", "‘", "'", "＇", "'", "′", "'", "“", `"`, "”", `"`, "＂", `"`)

func space(c byte) bool { return c <= ' ' || c == 0x7f }

// tokenSort is what a word or a mark is to the statement.
type tokenSort byte

const (
	atStart     tokenSort = iota
	operand               // a name, a literal, a closing bracket
	star                  // the * of SELECT * and COUNT(*)
	operator              // needs an operand after it
	openMark              // an opening bracket
	comma                 //
	keywordHere           // a keyword that is none of the above
	uncertain             // ? is a parameter and an operator
)

const maxTokens = 96 // a longer statement is not read to its end

// statementEnd returns how much of s can go on in a statement, or -1 when s has
// an error before anything in it ends the statement or cuts it off. quoted says
// that a literal ends right before s.
func statementEnd(s string, quoted bool) int {
	end := -1               // of the last whole statement
	prev, run := atStart, 0 // run counts operands with nothing between them
	text := ""
	str := quoted // the last token was a string
	if quoted {
		prev, run = operand, 1
	}
	braces := 0
	for i, n := 0, 0; i < len(s); n++ {
		c := s[i]
		if space(c) {
			i++
			n--
			continue
		}
		if n > maxTokens {
			return len(s)
		}
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if unicode.IsSpace(r) {
				i += size
				n--
				continue
			}
			if r == utf8.RuneError || !unicode.IsLetter(r) && !unicode.IsPunct(r) && !unicode.IsSymbol(r) {
				return len(s)
			}
			if !unicode.IsLetter(r) {
				return end // a dash, an arrow, a picture
			}
		}
		next := func(k int) byte {
			if i+k < len(s) {
				return s[i+k]
			}
			return 0
		}
		wasStr := str
		str = false
		switch {
		case c == '/' && next(1) == '*':
			return len(s)
		case c == '#' && !(isLetter(next(1)) && prev != operand), c == '-' && next(1) == '-':
			size := strings.IndexAny(s[i:], "\r\n")
			if size < 0 {
				return len(s)
			}
			i += size
			end = i
			continue
		case c == ';':
			i++
			end = i
			for i < len(s) && (space(s[i]) || s[i] == ';') {
				i++
			}
			if i < len(s) && !beginsStatement(s[i:]) {
				return end
			}
			prev, run, text = atStart, 0, ""
			continue
		case c == '\'' || c == '"' || c == '`':
			size, known := quotedEnd(s[i:])
			if !known {
				return len(s)
			}
			i += size
			// N'x' and _utf8'x' are one operand, 'x' 'y' too, and what ends
			// Oracle's q'[x]' is its own question.
			prefix := prev == operand && (text != "" && !space(s[i-size-1]) && len(text) <= 2 || strings.HasPrefix(text, "_"))
			if prefix && (text == "q" || text == "nq") {
				return len(s)
			}
			if !(wasStr && c != '`') && !prefix {
				run++
			}
			if run > 2 || prev == star {
				return end
			}
			prev, text, str = operand, "", c != '`'
			continue
		case c == '[':
			size := strings.IndexByte(s[i:min(len(s), i+maxName)], ']')
			if size < 0 {
				return len(s) // the template can have the other bracket
			}
			if !(prev == operand && i > 0 && !space(s[i-1])) {
				run++
			}
			if run > 2 || prev == star {
				return end
			}
			i += size + 1
			prev, text = operand, ""
			continue
		case c == '\\':
			if q := next(1); q == '\'' || q == '"' || q == '`' || q == '\\' {
				return len(s) // escaped once more on its way
			}
			// MySQL reads \N as NULL and skips a backslash before other tokens.
			m := escapedToken.FindStringSubmatch(s[i:min(len(s), i+maxName)])
			if m == nil || m[1] != "" && !sqlWords[strings.ToLower(m[1])] {
				return end
			}
			if i++; m[1] == "" && next(0) == 'N' {
				i++
				prev, run = operand, 1
			} else if m[1] == "" && (next(0) < '0' || next(0) > '9') {
				i++
				prev, run = uncertain, 0
			}
			continue
		case c == '{':
			// {fn now()}, and {x expression} in MySQL.
			m := bracedName.FindString(s[i:min(len(s), i+maxName)])
			if m == "" || prev == operand {
				return end
			}
			braces++
			i += len(m)
			prev, run, text = keywordHere, 0, ""
			continue
		case c == '}':
			if braces--; braces < 0 {
				return end
			}
			i++
			prev, run = operand, 1
			continue
		case c == '$':
			if d := next(1); d == '$' {
				return len(s)
			} else if d != '_' && !isLetter(d) && (d < '0' || d > '9') {
				return end
			}
		case c == ':':
			switch d := next(1); {
			case d == ':' || d == '=':
				i += 2
				prev, run = operator, 0
			case d == '_' || isLetter(d):
				i++
				prev, run = uncertain, 0
			case prev == operand && text != "": // a label
				i++
				prev, run, text = atStart, 0, ""
			default:
				return end
			}
			continue
		}
		if m := sqlNumberRE.FindString(s[i:min(len(s), i+maxName)]); m != "" {
			i += len(m)
			// MySQL takes a number with an empty exponent (1.e) for nothing.
			if e := next(0) | 0x20; e == 'e' && !isLetter(next(1)) && (next(1) < '0' || next(1) > '9') && next(1) != '_' {
				i++
				continue
			}
			if next(0) == '.' && next(1) != '.' {
				i++
			}
			if run++; run > 2 || prev == star {
				return end
			}
			prev, text = operand, ""
			continue
		}
		if m := nameRE.FindString(s[i:min(len(s), i+maxName)]); m != "" {
			i += len(m)
			if len(m) >= maxName-4 {
				return len(s)
			}
			w := strings.ToLower(m)
			call := callAfter(s[i:])
			switch {
			case infix[w] && !call || w == "and" || w == "or":
				if prev == operator && text != "sounds" || prev == comma || prev == openMark || prev == star && w != "is" && w != "in" {
					return end
				}
				prev, run = operator, 0
			case w == "not":
				prev, run = keywordHere, 0
			case sqlWords[w] && text != "." && (prev != operator || call || noOperand[w] || beforeOperand[w]) && !dotName.MatchString(s[i:min(len(s), i+maxName)]):
				if prev == operator && !call && noOperand[w] && text != "not" {
					return end
				}
				if (w == "create" || w == "drop" || w == "alter") && prev != comma && prev != openMark {
					if objectKind.MatchString(s[i:min(len(s), i+maxName)]) {
						return len(s)
					}
					// DROP name is for some database; three words are for none.
					prev, run, text = operand, 1, w
					continue
				}
				if w == "by" && prev == operand && text != "" && !beforeBy[text] {
					return end
				}
				prev, run = keywordHere, 0
			default:
				if !(prev == operand && text == ".") {
					run++
				}
				if run > 2 || prev == star {
					return end
				}
				prev = operand
			}
			text = w
			continue
		}
		switch c {
		case '(':
			if prev == star || prev == operand && text == "" && !beginsQuery.MatchString(s[i:min(len(s), i+maxName)]) {
				return end
			}
			i++
			prev, run = openMark, 0
		case ')':
			if prev == operator || prev == comma {
				return end
			}
			i++
			prev, run, text = operand, 1, ")"
			continue
		case ']':
			return end
		case ',':
			if prev == operator || prev == openMark {
				return end
			}
			i++
			prev, run = comma, 0
		case '.':
			// The parts of a name: a . b, a..b, a.*, .b behind a part of it.
			if strings.HasPrefix(s[i:], "...") {
				return len(s) // left out by who wrote it
			}
			if prev == operand && run == 1 && strings.TrimSpace(s[i+1:min(len(s), i+maxName)]) == "" {
				return len(s) // the template can have the next part of a name
			}
			if !dotName.MatchString(s[i:min(len(s), i+maxName)]) || prev != operand && prev != atStart || wasStr {
				return end
			}
			i++
			for i < len(s) && (s[i] == '.' || space(s[i])) {
				i++
			}
			if s[i] == '*' {
				i++
				prev, run = star, 0
			}
			text = "."
			continue
		case '?':
			i++
			prev, run = uncertain, 0
		case '*':
			if prev == operand || prev == uncertain {
				i++
				if next(0) == '=' {
					i++
				}
				prev, run = operator, 0
				break
			}
			if prev == operator || prev == star {
				return end
			}
			i++
			switch {
			case prev == openMark, prev == comma, prev == keywordHere && beforeStar[text]:
				prev = star
			case prev == atStart: // goes on behind an operand, or begins a list
				prev = uncertain
			default: // a keyword that was a name
				prev = operator
			}
			run = 0
		case '@':
			i++
			if d := next(0); d == '>' || d == '@' || d == '?' {
				i++
			}
			prev, run = uncertain, 0
		default:
			m := sqlOperator.FindString(s[i:min(len(s), i+maxName)])
			if m == "" {
				return len(s)
			}
			unary := m == "-" || m == "+" || m == "~" || m == "~~" || m == "!" || m == "!!" || m == "|/" || m == "||/"
			// T-SQL reads "> =" as ">=".
			spaced := prev == operator && (text == "<" || text == ">" || text == "!") && (m == "=" || m == ">" || m == "<")
			if !unary && !spaced && (prev == operator || prev == openMark || prev == comma || prev == star) || prev == star {
				return end
			}
			i += len(m)
			prev, run, text = operator, 0, m
			continue
		}
		text = ""
	}
	return len(s)
}

const maxName = 160 // the longest name that is read

var (
	nameRE       = regexp.MustCompile(`^(?:[\pL_]|[$#]{1,2}[\pL\pN_]|@{1,2}[\pL\pN_.$])[\pL\pN_$]*(?:\.[\pL_][\pL\pN_$]*)*`)
	escapedToken = regexp.MustCompile(`^\\(?:N\b|\d|[-+*/%=<>!~]|([A-Za-z]+))`)
	bracedName   = regexp.MustCompile(`^\{\s*[A-Za-z_]\w*\s*[\w@('"` + "`" + `+-]`)
	dotName      = regexp.MustCompile("^\\.{1,2}\\s*[\\pL_*\\[\"'`]")
	// beginsQuery is what a bracket holds that can stand behind a literal.
	beginsQuery = regexp.MustCompile(`(?i)^\(\s*(?:\(|select|values|with|table|/\*|$)`)
	sqlOperator = regexp.MustCompile(`^(?:<=>|<->|->>|\|\|/|!~\*|!~|~~\*?|~\*|->|<@|<>|<=|>=|!=|!<|!>|!!|==|\|\||\|/|&&|<<|>>|\^@|[-+/%&|^]=|[-+/%&|^<>=!~])`)

	// infix are the words with an operand on both sides.
	infix = set("like ilike rlike regexp glob similar is between xor div mod sounds")
	// noOperand are the keywords an operand cannot begin with; before a bracket
	// any word can be a function.
	noOperand = set("when then else end from where on by as to into having order group limit join inner outer cross natural using with in for if while " +
		"insert update delete create drop alter grant revoke exec execute set asc desc returning")
	// beforeOperand are the keywords an operand begins with; any other one
	// behind an operator is the operand, such as CURRENT_DATE or a column with
	// the name of a keyword.
	beforeOperand = set("select exists any all some array row case cast convert interval date time timestamp binary distinct unique prior new old union collate not")
	beforeStar    = set("select distinct all top percent")
	// beforeBy are the words BY follows.
	beforeBy = set("order group partition identified increment connect cluster distribute sort terminated enclosed escaped optionally started starting separated siblings compute within start generated ordered granted")
	// sqlWords are keywords: a statement can have several of them, and names
	// between them, where three names in a row are an error.
	sqlWords = set("select insert update delete replace merge create drop alter truncate rename grant revoke exec execute declare set use call do begin commit rollback " +
		"savepoint shutdown backup restore kill waitfor delay print raiserror if else end while return go handler load copy analyze explain describe show lock unlock " +
		"procedure function trigger view table tables index database schema column user role login from into values value where having group order by limit offset fetch " +
		"top first next rows row only ties percent union intersect except minus all any some distinct unique as on using join inner outer left right full cross natural " +
		"apply lateral with recursive without in exists not null true false unknown case when then cast convert interval date time timestamp at zone collate " +
		"binary escape asc desc nulls last for share key no wait nowait skip locked mode outfile dumpfile infile data fields lines terminated enclosed escaped " +
		"identified partition over window range preceding following current unbounded filter within default constraint primary foreign references check to " +
		"procedure analyse high_priority straight_join sql_calc_found_rows sql_no_cache force ignore use option options xml json path auto browse separator " +
		"array new old prior connect start level cursor open close exception raise transaction immediate exclusive returning output overwrite deny reconfigure " +
		"current_user current_date current_time current_timestamp session_user system_user localtime localtimestamp sysdate rownum match against boolean mode uescape")
)

// beginsStatement reports whether a statement can begin with s, which is behind
// a semicolon.
func beginsStatement(s string) bool {
	i := skipSpace(s, 0)
	if i == len(s) {
		return false
	}
	if strings.IndexByte("-(#/'\"`@{\\", s[i]) >= 0 || s[i] >= utf8.RuneSelf {
		return true
	}
	end := i
	for end < len(s) && end < i+20 && (isLetter(s[end]) || s[end] == '_') {
		end++
	}
	w := strings.ToLower(s[i:end])
	return statementVerbs[w] || strings.HasPrefix(s[end:], "(") || strings.HasPrefix(w, "xp_") || strings.HasPrefix(w, "sp_")
}

// statementVerbs are the words a statement of some database begins with.
var statementVerbs = set("select insert update delete replace merge upsert create drop alter truncate rename grant revoke deny exec execute declare set use call do begin commit rollback " +
	"savepoint shutdown backup restore kill waitfor print raiserror throw if while return goto handler load unload copy analyze explain describe desc show lock unlock table values with dbcc bulk " +
	"pragma attach detach vacuum reindex comment notify listen unlisten prepare deallocate discard checkpoint cluster security reassign refresh import install uninstall flush reset purge change " +
	"repair optimize check checksum cache binlog signal resignal get start stop end abort open close fetch move reconfigure revert disable enable add writetext readtext updatetext master")

// callAfter reports whether an opening bracket follows, as after the name of a
// function.
func callAfter(s string) bool {
	s = strings.TrimLeft(s[:min(len(s), maxName)], " \t\r\n")
	return strings.HasPrefix(s, "(") || strings.HasPrefix(s, "/*")
}

// quotedEnd returns the length of the quoted text s begins with; one the
// template has to end runs to the end of s. known is false when a backslash
// before a quote makes that a question of the dialect, and for a run of quotes.
func quotedEnd(s string) (int, bool) {
	const maxDoubled = 16
	doubled := 0
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			continue
		}
		if s[i-1] == '\\' {
			return 0, false
		}
		if i+1 < len(s) && s[i+1] == s[0] {
			if i++; doubled == maxDoubled {
				return 0, false
			}
			doubled++
			continue
		}
		return i + 1, true
	}
	return len(s), true
}
