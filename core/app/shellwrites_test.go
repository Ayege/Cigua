package app

import (
	"slices"
	"testing"
)

// TestCommandWrites (B244): the files a command line writes by output
// redirection or tee, through launchers and sudo; duplications and devices
// write none, and a quoted ">" is text.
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
	} {
		if got := commandWrites(c.line); !slices.Equal(got, c.want) {
			t.Errorf("commandWrites(%q) = %q, want %q", c.line, got, c.want)
		}
	}
}
