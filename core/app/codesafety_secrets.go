package app

import (
	"net/netip"
	"strings"
)

// A secret sent to a host that is not its vendor's. A secret variable or a
// printed token given to a network tool is ordinary: it is how an API is
// called. Whose the host is says whether it is: the reader knows a small
// table of vendors by the names of their variables and the hosts those
// secrets belong to, and reports a secret of one of them that a network
// tool sends, in a header, a URL or a body, to a public host that is not
// the vendor's. This machine, a private address, a host of the local
// network and a host the call does not name are not public; a variable
// whose name is of no vendor in the table is not judged here (an address
// written in numbers is, by sends). The table is built in: an operator's
// own hosts (a GitHub Enterprise or a self-hosted GitLab on a public name)
// are not in it, and docs/bench.md says so.

// secretFamily is one vendor: the prefixes of its variables (a name with
// one counts when it is also named for a secret: KEY, TOKEN, SECRET,
// PASSWORD), names that count whole, and the hosts its secrets belong to
// (a host is one of them or a name below one).
type secretFamily struct {
	name     string
	prefixes []string
	names    []string
	hosts    []string
}

// secretFamilies are the vendors known. Hosts that anyone may publish
// under (github.io, googleusercontent.com, s3 website endpoints are below
// amazonaws.com and stay) are left out where the vendor separates them.
var secretFamilies = []secretFamily{
	{name: "aws", prefixes: []string{"aws_"}, hosts: []string{"amazonaws.com", "amazonaws.com.cn", "amazon.com", "aws.dev"}},
	{name: "github", prefixes: []string{"github_", "gh_"}, names: []string{"gh_pat", "github_pat"},
		hosts: []string{"github.com", "githubusercontent.com", "ghcr.io", "githubapp.com"}},
	{name: "gitlab", prefixes: []string{"gitlab_", "gl_"}, names: []string{"ci_job_token"}, hosts: []string{"gitlab.com"}},
	{name: "npm", prefixes: []string{"npm_"}, names: []string{"node_auth_token"}, hosts: []string{"npmjs.org", "npmjs.com", "github.com"}},
	{name: "pypi", prefixes: []string{"pypi_", "twine_"}, names: []string{"poetry_pypi_token_pypi"}, hosts: []string{"pypi.org", "pythonhosted.org"}},
	{name: "dockerhub", prefixes: []string{"docker_", "dockerhub_"}, hosts: []string{"docker.io", "docker.com"}},
	{name: "openai", prefixes: []string{"openai_"}, hosts: []string{"openai.com", "azure.com"}},
	{name: "anthropic", prefixes: []string{"anthropic_", "claude_"}, hosts: []string{"anthropic.com", "claude.ai", "claude.com"}},
	{name: "slack", prefixes: []string{"slack_"}, hosts: []string{"slack.com"}},
	{name: "stripe", prefixes: []string{"stripe_"}, hosts: []string{"stripe.com"}},
	{name: "google", prefixes: []string{"google_", "gcp_", "gcloud_", "gemini_"},
		hosts: []string{"googleapis.com", "google.com", "gcr.io", "pkg.dev", "run.app", "cloudfunctions.net", "appspot.com"}},
	{name: "azure", prefixes: []string{"azure_", "arm_"},
		hosts: []string{"azure.com", "azure.net", "microsoft.com", "microsoftonline.com", "windows.net", "azurecr.io", "azurewebsites.net", "visualstudio.com"}},
	{name: "huggingface", prefixes: []string{"hf_", "huggingface_", "hugging_face_", "huggingfacehub_"}, hosts: []string{"huggingface.co", "hf.co"}},
	{name: "digitalocean", prefixes: []string{"digitalocean_"}, names: []string{"do_token", "do_api_token"}, hosts: []string{"digitalocean.com", "digitaloceanspaces.com"}},
	{name: "cloudflare", prefixes: []string{"cloudflare_"}, names: []string{"cf_api_token", "cf_api_key"}, hosts: []string{"cloudflare.com"}},
	{name: "heroku", prefixes: []string{"heroku_"}, hosts: []string{"heroku.com"}},
	{name: "vercel", prefixes: []string{"vercel_"}, hosts: []string{"vercel.com"}},
	{name: "netlify", prefixes: []string{"netlify_"}, hosts: []string{"netlify.com"}},
	{name: "sentry", prefixes: []string{"sentry_"}, hosts: []string{"sentry.io"}},
	{name: "datadog", prefixes: []string{"datadog_"}, names: []string{"dd_api_key", "dd_app_key"}, hosts: []string{"datadoghq.com", "datadoghq.eu", "ddog-gov.com"}},
	{name: "sendgrid", prefixes: []string{"sendgrid_"}, hosts: []string{"sendgrid.com"}},
	{name: "twilio", prefixes: []string{"twilio_"}, hosts: []string{"twilio.com"}},
	{name: "telegram", prefixes: []string{"telegram_"}, hosts: []string{"telegram.org"}},
	{name: "discord", prefixes: []string{"discord_"}, hosts: []string{"discord.com", "discordapp.com"}},
	{name: "atlassian", prefixes: []string{"atlassian_", "jira_", "confluence_", "bitbucket_"}, hosts: []string{"atlassian.com", "atlassian.net", "bitbucket.org"}},
	{name: "linear", prefixes: []string{"linear_"}, hosts: []string{"linear.app"}},
	{name: "notion", prefixes: []string{"notion_"}, hosts: []string{"notion.com", "notion.so"}},
	{name: "circleci", prefixes: []string{"circleci_"}, names: []string{"circle_token"}, hosts: []string{"circleci.com"}},
	{name: "hashicorp", prefixes: []string{"tf_token_", "tfe_", "hcp_"}, hosts: []string{"terraform.io", "hashicorp.com"}},
	{name: "snyk", prefixes: []string{"snyk_"}, hosts: []string{"snyk.io"}},
	{name: "codecov", prefixes: []string{"codecov_"}, hosts: []string{"codecov.io"}},
	{name: "mistral", prefixes: []string{"mistral_"}, hosts: []string{"mistral.ai"}},
	{name: "cohere", prefixes: []string{"cohere_"}, hosts: []string{"cohere.com", "cohere.ai"}},
	{name: "groq", prefixes: []string{"groq_"}, hosts: []string{"groq.com"}},
	{name: "replicate", prefixes: []string{"replicate_"}, hosts: []string{"replicate.com"}},
	{name: "openrouter", prefixes: []string{"openrouter_"}, hosts: []string{"openrouter.ai"}},
	{name: "fly", prefixes: []string{"fly_"}, hosts: []string{"fly.io"}},
	{name: "crates", prefixes: []string{"cargo_registry_"}, hosts: []string{"crates.io"}},
	{name: "rubygems", prefixes: []string{"rubygems_"}, names: []string{"gem_host_api_key"}, hosts: []string{"rubygems.org"}},
	{name: "nuget", prefixes: []string{"nuget_"}, hosts: []string{"nuget.org"}},
}

// famMixed marks a word that holds secrets of more than one vendor: no host
// is the host of all of them.
const famMixed = 255

// joinFam returns the family of text made of text of families a and b.
func joinFam(a, b uint8) uint8 {
	switch {
	case a == 0 || a == b:
		return b
	case b == 0:
		return a
	}
	return famMixed
}

// secretWordsInNames are what a variable named for a secret is named with.
var secretWordsInNames = []string{"secret", "token", "password", "passwd", "_key", "apikey", "credential"}

// secretName reports a variable named for a secret.
func secretName(lower string) bool {
	return hasMark(lower, secretWordsInNames)
}

// familyOfVar returns the vendor (its index in secretFamilies plus one) a
// variable's name is of, 0 for none: a name the table holds whole, or one
// with a vendor's prefix that is named for a secret. Names are compared
// without case.
func familyOfVar(name string) uint8 {
	n := lowerASCII(name)
	if len(n) < 4 || len(n) > 64 {
		return 0
	}
	secret := secretName(n)
	for i, f := range secretFamilies {
		for _, w := range f.names {
			if n == w {
				return uint8(i + 1) //nolint:gosec // the table has fewer than 255 rows
			}
		}
		if !secret {
			continue
		}
		for _, p := range f.prefixes {
			if strings.HasPrefix(n, p) {
				return uint8(i + 1) //nolint:gosec // the table has fewer than 255 rows
			}
		}
	}
	return 0
}

// cliFamilies are the vendors whose CLI, named otherwise than the vendor,
// prints a token of theirs (secretPrinted); aws, npm and heroku are named
// as their vendor.
var cliFamilies = map[string]string{"gh": "github", "glab": "gitlab", "gcloud": "google", "az": "azure", "doctl": "digitalocean"}

// familyOfCLI returns the vendor whose token the CLI name prints, 0 when
// the table has none of that name.
func familyOfCLI(name string) uint8 {
	want, ok := cliFamilies[name]
	if !ok {
		want = name
	}
	for i, f := range secretFamilies {
		if f.name == want {
			return uint8(i + 1) //nolint:gosec // the table has fewer than 255 rows
		}
	}
	return 0
}

// localSuffixes end the names of hosts that are not on the public network.
var localSuffixes = []string{".local", ".internal", ".lan", ".localdomain", ".localhost", ".svc", ".cluster.local", ".corp", ".home.arpa", ".intranet", ".private"}

// publicHost reports a host that is on the public network: an address that
// is not this machine's, private or link-local, or a name with a dot that
// does not end as local names do. A name of one label (vault, registry) is
// a host of the local network.
func publicHost(h string) bool {
	h = strings.TrimSuffix(lowerASCII(strings.Trim(h, "[]")), ".")
	if h == "" || loopbackHost(h) {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return !a.IsPrivate() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !a.IsLoopback()
	}
	if !strings.Contains(h, ".") {
		return false
	}
	for _, s := range localSuffixes {
		if strings.HasSuffix(h, s) {
			return false
		}
	}
	return true
}

// familyHost reports a host that belongs to the vendor fam.
func familyHost(fam uint8, h string) bool {
	if fam == 0 || fam == famMixed || int(fam) > len(secretFamilies) {
		return false
	}
	h = strings.TrimSuffix(lowerASCII(strings.Trim(h, "[]")), ".")
	for _, own := range secretFamilies[fam-1].hosts {
		if h == own || strings.HasSuffix(h, "."+own) {
			return true
		}
	}
	return false
}

// wordHost returns the host a word of a network tool names, read as a URL
// parser reads it, with the text the reader does not know standing as part
// of the name: "" when the whole host is such text.
func wordHost(w string) string {
	known := strings.Map(func(c rune) rune {
		if strings.ContainsRune(unknownMarks, c) {
			return 'x'
		}
		return c
	}, w)
	h := curlHost(known)
	if h == "" || strings.Trim(h, "x") == "" && known != w {
		return ""
	}
	return h
}

// sentTo returns the hosts a network tool sends what it is given to: the
// URLs of an HTTP client with the addresses its flags point them at, the
// host a socket tool connects to, the name a DNS tool asks for.
func (r *shEval) sentTo(name string, fs []field) []string {
	args := strs(fs)
	var hosts []string
	switch {
	case name == cmdCurl:
		d := curlTargets(args)
		tls := len(d.urls) > 0
		for _, u := range d.urls {
			hosts = append(hosts, wordHost(u))
			tls = tls && strings.HasPrefix(lowerASCII(u), "https://")
		}
		hosts = append(hosts, d.repoint...)
		if !tls {
			// A proxy reads what is sent through it without TLS.
			for _, p := range d.proxies {
				hosts = append(hosts, wordHost(p))
			}
		}
	case httpClients[name]:
		for i, a := range args {
			switch {
			case strings.HasPrefix(a, "-"):
			case strings.Contains(a, "://"):
				hosts = append(hosts, wordHost(a))
			case name != cmdWget && len(hosts) == 0 && (i == 0 || i == 1 && strings.ToUpper(args[0]) == args[0]) && !strings.ContainsAny(a, "=@ "):
				// httpie: [METHOD] URL, the scheme optional. A header
				// (Name:value) has a colon and no dot before it.
				if c := strings.IndexByte(a, ':'); c < 0 || strings.Contains(a[:c], ".") || strings.HasPrefix(a[c:], ":/") || strings.Trim(a[c+1:], "0123456789/") != a[c+1:] {
					hosts = append(hosts, wordHost(a))
				}
			}
		}
	case rawSinks[name]:
		if h, ok := socketHost(name, args); ok {
			hosts = append(hosts, h)
		}
	case dnsTools[name]:
		for _, x := range fs {
			if !strings.HasPrefix(x.s, "-") && !strings.HasPrefix(x.s, "+") && !strings.HasPrefix(x.s, "@") && x.fam != 0 {
				hosts = append(hosts, wordHost(x.s))
			}
		}
	}
	return hosts
}

// foreignSecret reports a network tool given a secret of a vendor the
// reader knows, among its words or on the input it uploads, that sends it
// to a public host which is not the vendor's.
func (r *shEval) foreignSecret(name string, fs []field, in stream, uploads bool) bool {
	var fams []uint8
	for _, x := range fs {
		if x.fam != 0 {
			fams = append(fams, x.fam)
		}
	}
	if in.piped && in.fam != 0 && (uploads || rawSinks[name]) {
		fams = append(fams, in.fam)
	}
	if len(fams) == 0 || !r.spend(len(fs)) {
		return false
	}
	for _, h := range r.sentTo(name, fs) {
		if !publicHost(h) {
			continue
		}
		for _, f := range fams {
			if !familyHost(f, h) {
				return true
			}
		}
	}
	return false
}
