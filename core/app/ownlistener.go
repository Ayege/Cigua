package app

import "strings"

// namesOwnListener reports whether an argument names a port of OwnPorts after
// a colon, as in a URL or a host:port address. The host is not read: every
// spelling of loopback and every name that resolves to it reaches the same
// listener. A command that builds the address at run time, or that writes the
// port apart from the host, is not seen; the approver key is what stops an
// agent there.
func (uc *DecideToolCall) namesOwnListener(args map[string]any) bool {
	if len(uc.OwnPorts) == 0 {
		return false
	}
	found := false
	walkLeaves(args, func(leaf any) {
		s, ok := leaf.(string)
		if !ok || found {
			return
		}
		for _, part := range strings.Split(normText(s), ":")[1:] {
			n := 0
			for n < len(part) && part[n] >= '0' && part[n] <= '9' {
				n++
			}
			port := strings.TrimLeft(part[:n], "0")
			for _, own := range uc.OwnPorts {
				found = found || port == own
			}
		}
	})
	return found
}
