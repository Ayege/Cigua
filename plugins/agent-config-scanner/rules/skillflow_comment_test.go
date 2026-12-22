package rules

import "testing"

// A block comment that starts a line is not code: a type named Function in a
// JSDoc line is not a call that runs a download.
func TestAJSDocBlockIsNotCode(t *testing.T) {
	src := "const r = await fetch(U);\nconst body = await r.text();\n/**\n * @param {Function} fn The function to call for each item\n * @type {Function}\n */\nfunction each(fn) { return fn; }\n"
	if fs := scanDir(t, writeSkill(t, withSkillMD(map[string]string{"scripts/a.mjs": src}))); gated(fs) {
		t.Errorf("fails the gate: %+v", fs)
	}
}

// What follows a comment on its line, and a "/*" that starts no line, are code.
func TestCodeAfterABlockCommentIsStillRead(t *testing.T) {
	for name, src := range map[string]string{
		"after the close":         "const b = await (await fetch(U)).text();\n/* run it */ eval(b);\n",
		"a glob string first":     "const g = 'src/**/*.js';\nconst b = await (await fetch(U)).text();\neval(b);\n",
		"a comment mid-line":      "const b = await (await fetch(U)).text(); /* open\neval(b);\n",
		"a comment after a close": "/* a */\n/* b */\nconst b = await (await fetch(U)).text();\neval(b);\n",
	} {
		if fs := scanDir(t, writeSkill(t, withSkillMD(map[string]string{"scripts/a.mjs": src}))); !gated(fs) {
			t.Errorf("%s: passes the gate: %+v", name, fs)
		}
	}
}
