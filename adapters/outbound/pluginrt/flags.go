package pluginrt

import (
	"flag"

	"github.com/ayege/cigua/adapters/outbound/credentials/mtls"
	"github.com/ayege/cigua/internal/commalist"
)

// TransportFlags registers the flags that say how a command reaches one
// plugin (ADR-0046 decision 1), each name after prefix: tls, tls-cert,
// tls-key, tls-bundle, identity (comma-separated) and plaintext. It
// returns a function that sets them on a spec; Dial checks the result.
func TransportFlags(fs *flag.FlagSet, prefix string) func(PluginSpec) PluginSpec {
	useTLS := fs.Bool(prefix+"tls", false, "mTLS to the plugin (needs --"+prefix+"identity and the --"+prefix+"tls-* files)")
	cert := fs.String(prefix+"tls-cert", "", "this client's certificate `FILE` for mTLS to the plugin (X.509-SVID or cert-manager tls.crt)")
	key := fs.String(prefix+"tls-key", "", "its private key `FILE`")
	bundle := fs.String(prefix+"tls-bundle", "", "trust bundle `FILE` that signs the plugin's certificate")
	identity := fs.String(prefix+"identity", "", "`IDS` the plugin must present over TLS: SPIFFE ids (trailing * allowed) or DNS names, comma-separated")
	plaintext := fs.Bool(prefix+"plaintext", false, "allow plaintext to a plugin that is not on loopback or a Unix socket (development only)")
	return func(sp PluginSpec) PluginSpec {
		sp.TLS, sp.Plaintext = *useTLS, *plaintext
		sp.ClientTLS = mtls.Files{Cert: *cert, Key: *key, Bundle: *bundle}
		sp.Identity = commalist.Split(*identity)
		return sp
	}
}
