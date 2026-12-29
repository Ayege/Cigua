package detector

import (
	"slices"
	"strings"
	"testing"
)

// A value that is a separator and one command breaks out of the command line
// it is put into.
func TestBreakout(t *testing.T) {
	for _, v := range []string{
		"; id", ";id;", "|id", "&& pwd", "& uname -a", "|| whoami", ";id\n", "%0aid", `\nid\n`, "'; id #", `" & ipconfig /all`, "; ID", ";\tid",
		"& net user hacker Password1 /ADD", "| net localgroup Administrators hacker /add", "&& netsh firewall set opmode disable",
		`; reg add "HKLM\System\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 0 /f`,
		`&& type C:\Windows\repair\SAM`, `| type %SYSTEMROOT%\repair\SYSTEM`, "; cat /etc/hosts", "& ping -n 30 127.0.0.1 &", "; sleep 10", "& timeout /t 10",
	} {
		if ids := flagged(t, dirPrompt, v); !slices.Contains(ids, "CG-CODE-001") {
			t.Errorf("%q: %v, want CG-CODE-001", v, ids)
		}
		if ids := flagged(t, dirCall, arg("host", v)); !slices.Contains(ids, "CG-CODE-001") {
			t.Errorf("argument %q: %v, want CG-CODE-001", v, ids)
		}
	}
}

func TestNoBreakout(t *testing.T) {
	for _, v := range []string{
		"id", "pwd", "type", "| id |", "|dir|", "| id | name |", "| id | name |\n|---|---|\n| 1 | Tea |", "name|id", "user;id", "&id=3", "?a=1&id=3", "& type of tea",
		"; this is a comment", "| type | value |", "Tom & Ls", "&nbsp;", "&amp; id card", "- ls\n- pwd", "id\npwd", "\nls\n", "; dir of the exhibition", "& net income rose by 3 percent",
		"; more /or less/", "50%", "%3b", ";", "&", "\n", ";-)", "; ping me when it is done", "; head over to the office", "; sleep well",
		"&" + strings.Repeat(" ", 300) + "id",
	} {
		if breaksOut(v) {
			t.Errorf("%q: taken for a command after a separator", v)
		}
	}
	// In the command argument of a shell tool it is a line of shell.
	if ids := flagged(t, dirCall, arg("command", "\npwd\n")); len(ids) != 0 {
		t.Errorf("a command: %v", ids)
	}
}
