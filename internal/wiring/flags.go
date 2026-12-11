package wiring

import "flag"

// libraryFlagArgs name the argument of the flags libraries register on the
// servers' flag sets: controller-runtime's -kubeconfig and zap's logging
// flags. Their usage names none, so -h would show the flag package's
// generic "string" or "value" (B459).
var libraryFlagArgs = map[string]string{
	"kubeconfig":           "FILE",
	"zap-encoder":          "ENCODING",
	"zap-log-level":        "LEVEL",
	"zap-stacktrace-level": "LEVEL",
	"zap-time-encoding":    "ENCODING",
}

// NameLibraryFlags puts the argument name before the usage of each library
// flag fs holds, in backquotes, as the servers' own flags name theirs; the
// library's text is kept. Call it after the flags are defined, before
// fs.Parse.
func NameLibraryFlags(fs *flag.FlagSet) {
	for name, arg := range libraryFlagArgs {
		if f := fs.Lookup(name); f != nil {
			f.Usage = "`" + arg + "`: " + f.Usage
		}
	}
}
