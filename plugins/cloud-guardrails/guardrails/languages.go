package guardrails

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/ayege/cigua/internal/commalist"
	"github.com/ayege/cigua/plugins/cloud-guardrails/lang"
)

// The languages each vendor documents for each check. The pages they come
// from, and when they were read, are in the plugin's README ("Languages");
// change both together. A language is in a list only when the vendor names it
// as supported, or as one the check was trained and tested on: "may work in
// other languages" is not support.
var (
	bedrockClassic = lang.MustSet("en", "fr", "es")
	// bedrockStandard is content filters, prompt attacks and contextual
	// grounding on the standard tier.
	bedrockStandardCodes = strings.Fields(`af sq ar hy as az eu be bn bs bg bg-Latn my ca ceb zh-Hans zh-Hant hr cs da nl en et
		fil fi fr gl ka de el gu ht he hi hu is id ga it ja jv kn kk km ko kmr ky lv lt mk ms ml mt mr ne no ps fa pl pt pa
		ro ru ru-Latn sr sr-Latn si sk sl es su sw sv tl tg ta te th tr uk ur uz vi cy`)
	bedrockStandard       = lang.MustSet(bedrockStandardCodes...)
	bedrockStandardTopics = lang.MustSet(append(slices.Clone(bedrockStandardCodes),
		strings.Fields("am zh-Latn el-Latn ha hi-Latn ig ja-Latn lo mn gd sn sd so ti xh zu")...)...)
	bedrockPII = lang.MustSet("ar", "zh", "nl", "en", "fi", "fr", "de", "hi", "it", "ja", "ko", "no", "pl", "pt", "es", "sv", "vi")

	azureShields = lang.MustSet("en")
	azureHarms   = lang.MustSet("zh", "en", "fr", "de", "it", "ja", "pt", "es")

	modelArmorTested = lang.MustSet("zh", "en", "fr", "de", "it", "ja", "ko", "pt", "es")
)

const (
	tierClassic  = "classic"
	tierStandard = "standard"

	gapsWarn = "warn"
	gapsOff  = "off"
)

// linguist is a backend that says in which languages it checks an id. One
// that does not say is taken to read every language.
type linguist interface {
	languages(id string) lang.Set
}

// languages implements linguist: the tier decides for every policy but
// sensitive information, which has one list.
func (b *Bedrock) languages(id string) lang.Set {
	switch {
	case b.Languages != nil:
		return *b.Languages
	case id == idPII:
		return bedrockPII
	case b.Tier != tierStandard:
		return bedrockClassic
	case id == idTopic:
		return bedrockStandardTopics
	}
	return bedrockStandard
}

// languages implements linguist.
func (a *Azure) languages(id string) lang.Set {
	switch {
	case a.Languages != nil:
		return *a.Languages
	case id == idToxic:
		return azureHarms
	}
	return azureShields
}

// languages implements linguist. What Sensitive Data Protection reads
// depends on the info types of the template, and the malicious URL filter
// reads URLs, so neither has a list.
func (m *ModelArmor) languages(id string) lang.Set {
	switch {
	case m.Languages != nil:
		return *m.Languages
	case id == idPII || id == idURL:
		return lang.Any()
	}
	return modelArmorTested
}

// languages implements linguist: OpenAI names no list of languages.
func (o *OpenAIModeration) languages(string) lang.Set {
	if o.Languages != nil {
		return *o.Languages
	}
	return lang.Any()
}

// languagesFromEnv reads the operator's list for a backend, which replaces
// the documented one for all its checks: codes, comma separated, or "any".
// Unset is nil: the documented lists.
func languagesFromEnv(getenv func(string) string, name string) (*lang.Set, error) {
	codes := commalist.Split(getenv(name))
	if len(codes) == 0 {
		return nil, nil
	}
	if slices.Contains(codes, "any") {
		if len(codes) > 1 {
			return nil, fmt.Errorf(`%s: "any" stands alone`, name)
		}
		s := lang.Any()
		return &s, nil
	}
	s, err := lang.NewSet(codes...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return &s, nil
}

// tierFromEnv reads CIGUA_BEDROCK_TIER. Unset is the classic tier, the one
// with fewer languages.
func tierFromEnv(getenv func(string) string) (string, error) {
	switch t := getenv("CIGUA_BEDROCK_TIER"); t {
	case "", tierClassic:
		return tierClassic, nil
	case tierStandard:
		return t, nil
	default:
		return "", fmt.Errorf("CIGUA_BEDROCK_TIER: %q is not classic or standard", t)
	}
}

// LanguagePolicy says what the plugin does with text in a language a
// backend's check does not support. The zero value is the default, and the
// strictest reading of a passage that is identified.
type LanguagePolicy struct {
	// Gaps is what becomes of the ids that text leaves unread: "report" (or
	// "") reports them as not checked, "warn" only logs, "off" does nothing.
	Gaps string
	// Unidentified is when text in no language the plugin recognises counts
	// as unread: "long" (or "") for prose long enough to have shown a
	// supported language, "always" for a few words too, "never".
	Unidentified string
}

// LanguagePolicyFromEnv reads CIGUA_CLOUD_GUARDRAILS_LANGUAGE_GAPS and
// CIGUA_CLOUD_GUARDRAILS_UNIDENTIFIED.
func LanguagePolicyFromEnv(getenv func(string) string) (LanguagePolicy, error) {
	p := LanguagePolicy{Gaps: getenv("CIGUA_CLOUD_GUARDRAILS_LANGUAGE_GAPS"), Unidentified: getenv("CIGUA_CLOUD_GUARDRAILS_UNIDENTIFIED")}
	if !slices.Contains([]string{"", "report", gapsWarn, gapsOff}, p.Gaps) {
		return p, fmt.Errorf("CIGUA_CLOUD_GUARDRAILS_LANGUAGE_GAPS: %q is not report, warn or off", p.Gaps)
	}
	if !slices.Contains([]string{"", "long", "always", "never"}, p.Unidentified) {
		return p, fmt.Errorf("CIGUA_CLOUD_GUARDRAILS_UNIDENTIFIED: %q is not long, always or never", p.Unidentified)
	}
	return p, nil
}

// Notes says, for the log at start, in which languages each backend's checks
// are counted, and what happens to other text.
func (p LanguagePolicy) Notes(backends []Backend) []string {
	if p.Gaps == gapsOff {
		return []string{"WARNING: text in a language a backend does not support is reported as checked (CIGUA_CLOUD_GUARDRAILS_LANGUAGE_GAPS=off)"}
	}
	effect := "is reported as not checked"
	if p.Gaps == gapsWarn {
		effect = "is logged and still reported as checked"
	}
	var out []string
	for _, b := range backends {
		l, ok := b.(linguist)
		if !ok {
			continue
		}
		var order []string
		ids := map[string][]string{}
		for _, id := range b.IDs() {
			set := l.languages(id)
			if set.IsAny() {
				continue
			}
			if _, seen := ids[set.String()]; !seen {
				order = append(order, set.String())
			}
			ids[set.String()] = append(ids[set.String()], id)
		}
		for _, set := range order {
			out = append(out, fmt.Sprintf("%s checks %s in these languages: %s; other text %s", b.Name(), strings.Join(ids[set], ", "), set, effect))
		}
	}
	return out
}

// unread is what a language kept a backend from checking: it answered, and
// its answer says nothing about these ids.
type unread struct {
	ids []string
	why string
}

func (u *unread) Error() string {
	return strings.Join(u.ids, ", ") + " not checked: " + u.why
}

// unread finds, for each outcome, the ids whose check does not support the
// language of the text, or for grounding that of the source or the question.
// It reads only what is set before the backends are asked. The content is
// read once, and only when a backend has a list.
func (p LanguagePolicy) unread(outs []outcome, in Input) []*unread {
	found := make([]*unread, len(outs))
	if p.Gaps == gapsOff {
		return found
	}
	text := sync.OnceValue(func() *lang.Text { return lang.Read(in.Text) })
	source := sync.OnceValue(func() *lang.Text { return lang.Read(in.Grounding + "\n" + in.Query) })
	for i := range outs {
		l, ok := outs[i].b.(linguist)
		if !ok {
			continue
		}
		var ids, whys []string
		for _, id := range outs[i].checks {
			set := l.languages(id)
			if set.IsAny() {
				continue
			}
			why := p.outside(text(), set)
			if why == "" && id == idGround {
				why = p.outside(source(), set)
			}
			if why != "" {
				ids, whys = append(ids, id), append(whys, why)
			}
		}
		if len(ids) > 0 {
			slices.Sort(whys)
			found[i] = &unread{ids, strings.Join(slices.Compact(whys), "; ")}
		}
	}
	return found
}

// outside says why text is not read by a check that supports set, "" when it
// is. It never quotes the text.
func (p LanguagePolicy) outside(text *lang.Text, set lang.Set) string {
	f := text.Outside(set)
	switch {
	case f.Language != "":
		return "the text, or a passage of it, is in a language the check does not support (" + f.Language + ")"
	case f.Unidentified && (p.Unidentified == "always" || f.Long && p.Unidentified != "never"):
		return "the text, or a passage of it, is in no language the check supports that was recognised"
	}
	return ""
}

// onlyUnread reports whether every error is one of language: the content's
// doing, not a failure of a backend.
func onlyUnread(errs []error) bool {
	return !slices.ContainsFunc(errs, func(err error) bool {
		u := (*unread)(nil)
		return !errors.As(err, &u)
	})
}
