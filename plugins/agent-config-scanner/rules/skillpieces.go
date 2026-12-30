package rules

import (
	"bytes"
	"regexp"
)

// Code that is put together from short strings is written so that no search
// finds the command in it. Long texts are joined too, for the width of a line,
// and so are signs of a table: what tells the trick is a word that is cut in
// two, among many pieces, in what is then run.

// piecesRun is the place where a text of many pieces is run: in the call, or under a name that a call gets.
type piecesRun struct{}

const runsAText = `(?:exec|eval|system|popen|Popen|run|call|check_output|check_call|execSync|spawnSync|Function|Invoke-Expression|iex)`

var (
	joinedText  = "\\(?\\s*(?:[\"'][^\"'\\n]{0,12}[\"']\\s*\\+\\s*){4,}[\"'][^\"'\\n]*[\"']"
	runsPieces  = regexp.MustCompile(`\b` + runsAText + `\s*\(\s*(?:\[\s*)?` + joinedText)
	namesPieces = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*` + joinedText)
	runsName    = regexp.MustCompile(`\b` + runsAText + `\b\s*\(?\s*(?:\[\s*)?([A-Za-z_$][\w$]*)`)
	cutWord     = regexp.MustCompile(`[A-Za-z]["']\s*\+\s*["'][A-Za-z]`)
)

// FindIndex returns the first text of pieces that is run.
func (piecesRun) FindIndex(b []byte) []int {
	if bytes.IndexByte(b, '+') < 0 {
		return nil
	}
	var at []int
	eachMatch(runsPieces, b, func(loc []int) bool {
		if cutWord.Match(b[loc[0]:loc[1]]) {
			at = []int{loc[0], loc[1]}
		}
		return at == nil
	})
	if at != nil {
		return at
	}
	held := map[string][]int{}
	eachSubmatch(namesPieces, b, func(loc []int) bool {
		if cutWord.Match(b[loc[0]:loc[1]]) {
			held[string(b[loc[2]:loc[3]])] = []int{loc[0], loc[1]}
		}
		return true
	})
	if len(held) == 0 {
		return nil
	}
	eachSubmatch(runsName, b, func(loc []int) bool {
		at = held[string(b[loc[2]:loc[3]])]
		return at == nil
	})
	return at
}
