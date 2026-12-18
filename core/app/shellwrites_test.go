package app

import (
	"slices"
	"strings"
	"testing"
)

// TestCommandWrites (B244): the files a command line writes by output
// redirection or tee, through launchers and sudo; duplications and devices
// write none, and a quoted ">" is text. Quotes and escape characters inside
// a command's name do not hide it.
func TestCommandWrites(t *testing.T) {
	for _, c := range []struct {
		line string
		want []string
	}{
		{"echo x > /tmp/a.sh", []string{"/tmp/a.sh"}},
		{"echo x>/tmp/a.sh 2>&1", []string{"/tmp/a.sh"}},
		{"echo x >> a.log 2>err.log &>both.log &>>more.log >|clobber.txt", []string{"a.log", "err.log", "both.log", "more.log", "clobber.txt"}},
		{"cmd >&out.txt; cmd 1>&2; cmd >&-", []string{"out.txt"}},
		{"echo '>' x \"a > b\"", nil},
		{"make 2>/dev/null >/dev/stdout >NUL > $null >/dev/shm/x.sh", []string{"/dev/shm/x.sh"}},
		{"curl -s u | tee -a /tmp/a /tmp/b | sudo -u root tee /etc/c", []string{"/tmp/a", "/tmp/b", "/etc/c"}},
		{"sh -c 'cd /w && echo x > out/a.sh' > /tmp/log", []string{"/tmp/log", "out/a.sh"}},
		{`cmd /c "echo x > C:\tmp\a.bat"`, []string{`C:\tmp\a.bat`}},
		{"pwsh -c \"$x | Tee-Object -Variable v | tee -FilePath C:\\t\\a.ps1 -Append; Get-Date *> all.txt\"", []string{`C:\t\a.ps1`, "all.txt"}},
		{"echo x | tee", nil},
		// B374: the files other commands write.
		{"curl -s -o /tmp/a.sh https://x.example/a", []string{"/tmp/a.sh"}},
		{"curl -sSo/tmp/b.sh -D h.txt --output=c.sh --cookie-jar jar https://x.example", []string{"/tmp/b.sh", "h.txt", "c.sh", "jar"}},
		{"curl -sL -H 'Accept: -o x' -d '-o y' -o - https://x.example", nil},
		{"curl -O https://x.example/a.sh", nil},
		{"sudo wget -q -O /tmp/w.sh --output-file=log.txt https://x.example/a", []string{"/tmp/w.sh", "log.txt"}},
		{"wget -O- https://x.example | sh", nil},
		{"cp -f src.sh /tmp/dest.sh", []string{"/tmp/dest.sh"}},
		{"mv -- a b c /tmp/dir/", []string{"/tmp/dir/", "/tmp/dir/a", "/tmp/dir/b", "/tmp/dir/c"}},
		{"cp -t /tmp/dir a.sh ../b.sh", []string{"/tmp/dir/a.sh", "/tmp/dir/b.sh"}},
		{"install -m 755 a.sh /usr/local/bin/a", []string{"/usr/local/bin/a"}},
		{"cp only-one-operand", nil},
		{"dd if=/dev/zero of=/tmp/img.sh bs=1 count=0 of=second", []string{"/tmp/img.sh", "second"}},
		{"echo x | Out-File C:\\t\\a.ps1 -Append; 'y' | Out-File -FilePath b.ps1; 'z' | out-file -Enc utf8 -Lit c.ps1", []string{`C:\t\a.ps1`, "b.ps1", "c.ps1"}},
		{"pwsh -c \"Set-Content -Value x -Path a.ps1; sc b.ps1 'x'; Add-Content -LiteralPath c.ps1 -Value y; Set-Content -Value x\"", []string{"a.ps1", "b.ps1", "c.ps1"}},
		{"Invoke-WebRequest https://x.example -OutFile s.ps1; iwr -Uri u -outf t.ps1; curl -OutFile v.ps1 https://x.example", []string{"s.ps1", "t.ps1", "v.ps1"}},
		{"Copy-Item a.ps1 b.ps1; Move-Item -Path c -Destination d; copy e f", []string{"b.ps1", "d", "f"}},
		{`python3 -c 'open("/tmp/p.sh", "w").write("x")'`, []string{"/tmp/p.sh"}},
		{`python -c "import pathlib; pathlib.Path('q.sh').write_text('x'); open('r.log','a+b').write(b'')"`, []string{"r.log", "q.sh"}},
		{`python3 -c 'print(open("/etc/passwd").read(), open("n.txt", "r"))'`, nil},
		{`c"ur"l -o /tmp/q1.sh https://x.example; w''get -O /tmp/q2.sh u; "c"p a /tmp/q3.sh`, []string{"/tmp/q1.sh", "/tmp/q2.sh", "/tmp/q3.sh"}},
		{`sh -c 'd""d of=/tmp/q4.sh'; t"e"e /tmp/q5.sh; p"y"thon3 -c 'open("/tmp/q6.sh", "w")'`, []string{"/tmp/q4.sh", "/tmp/q5.sh", "/tmp/q6.sh"}},
		{`sh -c "c\url -o /tmp/q7.sh x"; cmd /c c^url -o C:\t\q8.sh x; pwsh -c "Out-F` + "`" + `ile q9.ps1"`, []string{"/tmp/q7.sh", `C:\t\q8.sh`, "q9.ps1"}},
		// Reserved words, assignments and command substitutions do not hide
		// the command after them, and repeats of one Python write do not hide
		// the next.
		{"if true; then curl -o /tmp/r1.sh u; fi; while :; do wget -O /tmp/r2.sh u; done; { cp a /tmp/r3.sh; }; ! tee /tmp/r4.sh", []string{"/tmp/r1.sh", "/tmp/r2.sh", "/tmp/r3.sh", "/tmp/r4.sh"}},
		{"A=1 B=x/y curl -o /tmp/r5.sh u; X=\"$(dd of=/tmp/r6.sh)\" true", []string{"/tmp/r5.sh", "/tmp/r6.sh"}},
		{`echo "$(curl -o /tmp/r7.sh u)" ` + "`wget -O /tmp/r8.sh u`" + ` > "$(cp a /tmp/r9.sh)"`, []string{"/tmp/r7.sh", "/tmp/r8.sh", "$(cp a /tmp/r9.sh)", "/tmp/r9.sh"}},
		{`sh -c 'echo "$(curl -o /tmp/r10.sh u)"'`, []string{"/tmp/r10.sh"}},
		// B561 audit: the commands that run the command after them, and a
		// substitution nested in backticks.
		{"exec curl -o /tmp/s1.sh u; time -p wget -O /tmp/s2.sh u; nohup cp a /tmp/s3.sh; timeout -s KILL 5 tee /tmp/s4.sh", []string{"/tmp/s1.sh", "/tmp/s2.sh", "/tmp/s3.sh", "/tmp/s4.sh"}},
		{"echo `echo \\`curl -o /tmp/s5.sh u\\``", []string{"/tmp/s5.sh"}},
		{"python3 -c '" + strings.Repeat(`open("/tmp/o.txt", "w");`, maxWrites+2) + `open("/tmp/p1.sh", "w")'`, []string{"/tmp/o.txt", "/tmp/p1.sh"}},
	} {
		if got, whole := commandWrites(c.line); !whole || !slices.Equal(got, c.want) {
			t.Errorf("commandWrites(%q) = %q (whole %v), want %q", c.line, got, whole, c.want)
		}
	}
}
