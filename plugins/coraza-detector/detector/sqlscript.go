package detector

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A script is ordinary when an injection could not have made it. An injection
// is a value that ends the statement it was put in, so what gives it away is
// what comes after the value: another statement, a UNION, a condition that is
// always true, a comment that cuts the rest off. A single statement without
// any of those is ordinary. So is a script of several, when it creates the
// tables it changes and reads: nobody controls a value that stands before the
// CREATE TABLE of the program's own schema. One query may join other tables,
// as people paste half a schema, while no statement with a condition stands
// before it: after one, a query of other tables is what stacking adds.
//
// The reader knows a small part of SQL and refuses the rest: scriptRest is
// false for a text it cannot cut into statements without doubt (a backslash
// before a quote ends a string in one dialect and not in another), and the
// rule set's verdict then stands.

type sqlKind byte

const (
	sqlWord   sqlKind = iota // a keyword or a name, lower case, with its dots
	sqlName                  // a quoted name, or a string of MySQL: "..."
	sqlString                // '...'
	sqlNumber
	sqlMark // any other character, or a comparison
)

type sqlToken struct {
	kind sqlKind
	text string
}

func (t sqlToken) literal() bool { return t.kind == sqlString || t.kind == sqlNumber }

func (t sqlToken) is(words ...string) bool {
	return (t.kind == sqlWord || t.kind == sqlMark) && slices.Contains(words, t.text)
}

// scriptRest reads v as an ordinary script and returns what else v carries:
// the text of its string literals and of its comments and, in prose, words
// after its last statement, each to be read as a value of its own.
func scriptRest(v string, prose bool) ([]string, bool) {
	statements, rest, ok := sqlStatements(v, prose)
	if !ok || len(statements) == 0 || !ordinaryScript(statements) {
		return nil, false
	}
	return rest, true
}

var (
	sqlWordRE   = regexp.MustCompile("^[\\pL_@:][\\pL\\pN_$]*(?:\\.(?:[\\pL_][\\pL\\pN_$]*|\"[\\pL\\pN_ ]+\"|`[\\pL\\pN_ ]+`))*")
	sqlNumberRE = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)`)
	sqlCompareM = regexp.MustCompile(`^(?:<=>|<>|<=|>=|!=|==|\|\||&&|::|[=<>])`)
	// plainValue needs no second reading: one word, a date or a number.
	plainValue = regexp.MustCompile(`^[\pL\pN_.:/@+-]*$`)
)

// sqlStatements cuts v into statements at the semicolons outside quotes and
// brackets. rest holds the literals and comments with more than one word.
func sqlStatements(v string, prose bool) (statements [][]sqlToken, rest []string, ok bool) {
	var cur []sqlToken
	seen := map[string]bool{}
	keep := func(s string) {
		if !seen[s] && (!plainValue.MatchString(s) || strings.Contains(s, "--")) {
			seen[s] = true
			rest = append(rest, s)
		}
	}
	depth, lineStart, pending := 0, true, false
	for i := 0; i < len(v); {
		c := v[i]
		switch {
		case c == '\n' || c == '\r':
			lineStart = true
			i++
			continue
		case c == ' ' || c == '\t':
			i++
			continue
		case c == '-' && strings.HasPrefix(v[i:], "--"):
			// A comment is ordinary on a line of its own before a statement.
			// Anywhere else it can cut off the end of one.
			end := strings.IndexAny(v[i:], "\r\n")
			if !lineStart || len(cur) > 0 || end < 0 || end > 2 && v[i+2] != ' ' && v[i+2] != '\t' && v[i+2] != '-' {
				return nil, nil, false
			}
			keep(strings.Trim(v[i:i+end], "- \t"))
			pending = true
			i += end
			continue
		case c == '\'' || c == '"' || c == '`':
			text, n := sqlQuoted(v[i:])
			if n == 0 {
				return nil, nil, false
			}
			kind := sqlString
			if c != '\'' {
				kind = sqlName
			}
			// Two strings side by side are one in SQL, and what a quote put
			// into a value looks like.
			if len(cur) > 0 && kind == sqlString && cur[len(cur)-1].kind == sqlString {
				return nil, nil, false
			}
			// A quote that touches a word on either side ended somewhere else
			// than its author meant: 'admin' or 'x'='x'. N'...' is a string.
			prev, _ := utf8.DecodeLastRuneInString(v[:i])
			next, _ := utf8.DecodeRuneInString(v[i+n:])
			if sqlLetter(next) || next == '\'' || next == '"' || sqlLetter(prev) && !(len(cur) > 0 && cur[len(cur)-1].is("n")) {
				return nil, nil, false
			}
			keep(text)
			cur = append(cur, sqlToken{kind, strings.ToLower(text)})
			i += n
		case c == ';':
			if depth != 0 {
				return nil, nil, false
			}
			if len(cur) > 0 {
				statements, cur, pending = append(statements, cur), nil, false
			}
			i++
			// Words may follow the last statement. They keep the semicolon,
			// for the rule that reads what comes after one.
			if tail := v[i:]; prose && statements != nil && !sqlFollows.MatchString(tail) && wordsBelow.MatchString(tail) {
				return statements, append(rest, ";"+tail), true
			}
			continue
		case c == '#' || c == '\\' || c == '{' || c == '}' || c == '~' || c == '^' || c < ' ' ||
			strings.HasPrefix(v[i:], "/*") || strings.HasPrefix(v[i:], "$$") || strings.HasPrefix(v[i:], "@@"):
			return nil, nil, false
		default:
			var m string
			kind := sqlMark
			if m = sqlNumberRE.FindString(v[i:]); m != "" {
				kind = sqlNumber
			} else if m = sqlWordRE.FindString(v[i:]); m != "" {
				kind = sqlWord
			} else if m = sqlCompareM.FindString(v[i:]); m == "" {
				if c >= utf8.RuneSelf {
					return nil, nil, false // such as a space only some servers know
				}
				m = v[i : i+1]
			}
			if m == "(" {
				depth++
			} else if m == ")" {
				if depth--; depth < 0 {
					return nil, nil, false
				}
			}
			// A name that starts right after a number: `1or 1`.
			if kind == sqlWord && i > 0 && v[i-1] >= '0' && v[i-1] <= '9' {
				return nil, nil, false
			}
			cur = append(cur, sqlToken{kind, strings.ToLower(m)})
			i += len(m)
		}
		lineStart = false
	}
	if depth != 0 || pending && len(cur) == 0 {
		return nil, nil, false
	}
	if len(cur) > 0 {
		statements = append(statements, cur)
	}
	return statements, rest, true
}

var (
	sqlFollows = regexp.MustCompile(`(?i)^\s*(?:$|;|--|(?:create|insert|replace|drop|alter|truncate|delete|select|update|with|use|exec|execute|grant|revoke|declare|shutdown|merge)\b)`)
	wordsBelow = regexp.MustCompile("^\\s+[`\\pL]")
)

func sqlLetter(r rune) bool {
	return r == '_' || r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

// sqlQuoted returns the text of the quoted run s starts with, and its length:
// 0 when it does not end, or when dialects disagree on where it does. A
// doubled quote is a quote.
func sqlQuoted(s string) (string, int) {
	q := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] != q {
			continue
		}
		if i+1 < len(s) && s[i+1] == q {
			i++
			continue
		}
		text := s[1:i]
		if strings.Contains(text, `\`) {
			return "", 0
		}
		return strings.ReplaceAll(text, string([]byte{q, q}), string(q)), i + 1
	}
	return "", 0
}

// ordinaryScript reports whether the statements are one ordinary statement,
// rows for one table, or a schema and what is done with it.
func ordinaryScript(statements [][]sqlToken) bool {
	at := map[string]int{} // the statement that creates a table
	used := make([][]string, len(statements))
	inside := make([]bool, len(statements))
	for i, st := range statements {
		makes, uses, ok := sqlTables(st)
		bad, own := suspiciousSQL(st)
		if !ok || bad {
			return false
		}
		if _, again := at[makes]; makes != "" && !again {
			at[makes] = i
		}
		used[i], inside[i] = uses, own
	}
	if len(statements) == 1 {
		return !inside[0] && !statements[0][0].is("(")
	}
	oneTable := true
	for i, uses := range used {
		oneTable = oneTable && statements[i][0].is("insert") && len(uses) == 1 && uses[0] == used[0][0]
	}
	if oneTable {
		return true
	}
	conditions := false // a query, an UPDATE or a DELETE came before
	for i, uses := range used {
		// Oracle's one-row table counts beside a table of the script.
		others := slices.DeleteFunc(slices.Clone(uses), func(t string) bool { return t == "dual" })
		if len(others) > 0 && len(others) < len(uses) {
			uses = others
		}
		known := 0
		for _, t := range uses {
			made, own := at[t]
			// A script may start by dropping what it creates below.
			if own && (made < i || !conditions && statements[i][0].is("drop")) {
				known++
			}
		}
		if inside[i] && (known < len(uses) || known == 0) {
			return false
		}
		query := statements[i][0].is("select", "with", "(")
		view := statements[i][0].is("create") && len(uses) > 0
		if known < len(uses) && (conditions || !view && (!query || known == 0)) {
			return false
		}
		conditions = conditions || !view && !statements[i][0].is("create", "insert", "drop", "use")
	}
	return true
}

// sqlTables returns the table a statement creates and those it reads or
// changes, without their schema. ok is false for a statement of another kind.
func sqlTables(st []sqlToken) (makes string, uses []string, ok bool) {
	at := 0
	next := func(words ...string) bool {
		if at < len(st) && st[at].is(words...) {
			at++
			return true
		}
		return false
	}
	name := func() string {
		if at < len(st) && (st[at].kind == sqlWord || st[at].kind == sqlName) {
			at++
			return tableName(st[at-1].text)
		}
		return ""
	}
	switch {
	case next("create"):
		if next("or") && !next("replace") {
			return "", nil, false
		}
		for next("temp", "temporary", "materialized", "unique") {
		}
		switch {
		case next("schema", "database"):
			return "", nil, len(st) <= 8
		case next("index"):
			for at < len(st) && !st[at].is("on") {
				at++
			}
			next("on")
			table := name()
			return "", []string{table}, table != ""
		case next("table", "view"):
			if next("if") && (!next("not") || !next("exists")) {
				return "", nil, false
			}
			if makes = name(); makes == "" {
				return "", nil, false
			}
			uses, ok = sqlReads(st[at:])
			return makes, uses, ok && at < len(st) && st[at].is("(", "as")
		}
		return "", nil, false
	case next("use"):
		return "", nil, len(st) == 2
	case next("drop"):
		if !next("table", "view") || next("if") && !next("exists") {
			return "", nil, false
		}
		table := name()
		next("cascade", "restrict")
		return "", []string{table}, table != "" && at == len(st)
	case next("alter"), next("truncate"):
		if !next("table") || next("if") && !next("exists") {
			return "", nil, false
		}
	case next("insert"), next("replace"):
		if !next("into") {
			return "", nil, false
		}
	case next("delete"):
		if !next("from") {
			return "", nil, false
		}
	case next("update"):
	case next("select"), next("with"), next("("):
		for next("(") {
		}
		if st[0].is("(") && !next("select") {
			return "", nil, false
		}
		uses, ok = sqlReads(st)
		return "", uses, ok && len(uses) > 0
	default:
		return "", nil, false
	}
	table := name()
	reads, ok := sqlReads(st[at:])
	return "", append([]string{table}, reads...), ok && table != ""
}

func tableName(s string) string { return strings.Trim(s[strings.LastIndexByte(s, '.')+1:], "\"`") }

// sqlReads returns the tables named after FROM, JOIN and INTO at any depth,
// without the names a WITH defines. ok is false for a table that is not a
// plain name, such as a function that returns rows.
func sqlReads(st []sqlToken) ([]string, bool) {
	var out []string
	defined := map[string]bool{}
	list := []bool{false} // per bracket: a FROM list is being read
	call := []bool{false} // per bracket: opened by a function that has its own FROM
	for i := 0; i < len(st); i++ {
		t, top := st[i], len(list)-1
		expects := false
		switch {
		case t.is("("):
			list = append(list, false)
			call = append(call, i > 0 && st[i-1].is("extract", "trim", "substring", "position", "overlay"))
			continue
		case t.is(")"):
			if top > 0 {
				list, call = list[:top], call[:top]
			}
			continue
		case t.is("as") && i > 0 && i+1 < len(st) && st[i+1].is("(") && (st[i-1].kind == sqlWord || st[i-1].kind == sqlName || st[i-1].is(")")):
			// `WITH name AS (` and `, name (a, b) AS (`.
			j := i - 1
			for st[j].is(")") && j > 0 {
				for j > 0 && !st[j].is("(") {
					j--
				}
				j--
			}
			if j >= 0 {
				defined[tableName(st[j].text)] = true
			}
			continue
		case t.is("from"):
			expects = !call[top] && (i == 0 || !st[i-1].is("distinct"))
			list[top] = expects
		case t.is("join", "into"), t.is("update") && i > 0 && st[i-1].is("("):
			expects = true
			list[top] = t.is("join")
		case t.is(","):
			expects = list[top]
		case t.is("where", "group", "order", "having", "limit", "window", "select", "set", "values", "union", "intersect", "except"):
			list[top] = false
		}
		if !expects {
			continue
		}
		if i+1 == len(st) {
			return nil, false
		}
		n := st[i+1]
		if n.is("(") {
			continue // a subquery, read on its own
		}
		if n.is("lateral", "only", "table", "select") || n.kind != sqlWord && n.kind != sqlName ||
			i+2 < len(st) && st[i+2].is("(") && !t.is("into") {
			return nil, false
		}
		out = append(out, tableName(n.text))
	}
	return slices.DeleteFunc(out, func(t string) bool { return defined[t] }), true
}

// sqlProbes are what an injection uses and a query seldom does: catalog
// tables, waiting, files, commands, other servers. Seen anywhere.
var sqlProbes = regexp.MustCompile(`(?i)^(?:@@.*|(?:.*\.)?(?:information_schema|pg_\w+|sqlite_\w+|sys|sysobjects|syscolumns|sysusers|syslogins|mysql|performance_schema|all_tables|all_users|user_tables|dba_\w+|xp_\w+|sp_\w+|dbms_\w+|utl_\w+)(?:\..*)?|sleep|benchmark|waitfor|outfile|dumpfile|load_file|load_extension|exec|execute|declare|grant|revoke|shutdown|copy|handler|procedure|dblink\w*|openrowset|openquery|opendatasource|current_user|session_user|system_user)$`)

// sqlProbeCalls are functions an injection uses to read data a character at a
// time, through an error or about the server. As a name of a column they are
// ordinary.
var sqlProbeCalls = regexp.MustCompile(`^(?:ascii|ord|unicode|char|nchar|chr|hex|unhex|bin|conv|mid|make_set|elt|field|name_const|extractvalue|updatexml|exp|gtid_subset|json_keys|row_count|found_rows|last_insert_id|version|current_setting|database|schema|user|user_name|suser_name|suser_sname|db_name|host_name|connection_id|iif|if|rand|randomblob|zeroblob|to_base64|from_base64|md5|sha1?|query_to_xml|database_to_xml|table_to_xml|xmltype|ctxsys\..*|len|length|char_length)$`)

// sqlCutters take a piece out of a text. One character of a column compared
// with a constant is how a value is guessed.
var sqlCutters = []string{"substr", "substring", "left", "right"}

// ownSetOperation reports a UNION, INTERSECT or EXCEPT at i whose second query
// reads a table, and does not start by counting columns.
func ownSetOperation(st []sqlToken, i int) bool {
	i++
	for i < len(st) && st[i].is("all", "distinct", "(") {
		i++
	}
	if i+1 >= len(st) || !st[i].is("select") || st[i+1].is("null") || st[i+1].kind == sqlNumber {
		return false
	}
	depth := 0
	for _, t := range st[i:] {
		switch {
		case t.is("("):
			depth++
		case t.is(")"):
			if depth--; depth < 0 {
				return false
			}
		case depth == 0 && t.is("from"):
			return true
		case t.is(setOperations...):
			return false
		}
	}
	return false
}

var setOperations = []string{"union", "intersect", "except", "minus"}

// suspiciousSQL reports what an injection leaves in the statement it is put
// into. own reports what one uses to reach another table, and a script to put
// its own together: a set operation, a change in a WITH. It is ordinary where
// the script itself created every table the statement names.
func suspiciousSQL(st []sqlToken) (bad, own bool) {
	ddl := st[0].is("create", "alter")
	assigns := st[0].is("update") // up to WHERE, `price = price * 2` assigns
	between := 0
	var calls []string // the word before each open bracket
	called := ""       // the word before the bracket closed last
	for i, t := range st {
		var before, after, second sqlToken
		if i > 0 {
			before = st[i-1]
		}
		if i+1 < len(st) {
			after = st[i+1]
		}
		if i+2 < len(st) {
			second = st[i+2]
		}
		if t.is("(") {
			calls = append(calls, before.text)
		} else if t.is(")") && len(calls) > 0 {
			called, calls = calls[len(calls)-1], calls[:len(calls)-1]
		}
		switch {
		case t.kind == sqlName && t.text == "":
			return true, false
		case t.kind == sqlMark && before.kind == sqlString && after.kind == sqlString && t.is("-", "+", "*", "/", "%", "&", "|"):
			// ''-'' is zero, which equals every text.
			return true, false
		case t.kind == sqlWord && sqlProbes.MatchString(t.text), t.kind == sqlName && sqlProbes.MatchString(t.text):
			return true, false
		case t.is(setOperations...):
			if !ownSetOperation(st, i) {
				return true, false
			}
			own = true
		case t.kind == sqlWord && after.is("(") && !ddl && sqlProbeCalls.MatchString(t.text) && !before.is("into", "table", "exists", "update", "join", "from"):
			return true, false
		case t.is("("):
			// A query as the argument of a function: SUBSTRING((SELECT ...
			if after.is("(") && second.is("select") && before.kind == sqlWord &&
				!before.is("in", "exists", "any", "all", "some", "and", "or", "not", "where", "from", "join", "as", "coalesce", "ifnull", "round") {
				return true, false
			}
		case t.is("when"):
			if after.is("(") && second.is("select") || after.is("exists") {
				return true, false
			}
		case t.is("where"):
			assigns = false
		case t.is("between"):
			between++
		case t.is("and") && between > 0:
			between--
		case t.is("or", "and", "||", "&&", "xor"):
			// A condition that starts with a constant: OR 1=1, AND 'a'='a'.
			// `||` also joins strings, so there only a comparison counts.
			j := i + 1
			for j < len(st) && st[j].is("not", "(", "!", "-", "+") {
				j++
			}
			// OR (SELECT 1), OR EXISTS (...), and 1 || 1 where that means OR.
			if t.is("or") && j < len(st) && st[j].is("select", "exists") || t.is("||") && after.kind == sqlNumber {
				return true, false
			}
			if j < len(st) && (st[j].literal() || st[j].is("true", "false", "null")) &&
				(!t.is("||") || j+1 < len(st) && sqlComparison(st[j+1])) {
				return true, false
			}
			// = '' OR: a value ended at once.
			if t.is("or") && before.kind == sqlString && before.text == "" {
				return true, false
			}
		case i > 0 && t.is("insert", "update", "delete", "drop", "truncate", "alter") && !before.is("for", "on", "key") && !st[0].is("alter"):
			// A change inside another statement. In a WITH its rows are read on.
			if !st[0].is("with") || !t.is("insert", "update", "delete") || !before.is("(") || i < 2 || !st[i-2].is("as") {
				return true, false
			}
			own = true
		case t.is("select") && sqlComparison(before):
			return true, false // = SELECT, without a bracket
		case sqlComparison(t):
			// Nothing to compare with: what stood there ended the condition.
			if after.text == "" && after.kind == sqlWord || after.is("or", "and", "order", "group", "having", "limit") {
				return true, false
			}
			if !assigns && before.kind == after.kind && before.text == after.text && !second.is("(") ||
				t.is("like") && after.kind == sqlString && strings.Trim(after.text, "%") == "" ||
				before.is(")") && after.kind == sqlString && len(strings.Trim(after.text, "%")) <= 1 && slices.Contains(sqlCutters, called) {
				return true, false
			}
		}
	}
	return false, own
}

func sqlComparison(t sqlToken) bool {
	return t.is("=", "==", "<=>", "<", ">", "<=", ">=", "<>", "!=", "like", "ilike", "rlike", "regexp")
}
