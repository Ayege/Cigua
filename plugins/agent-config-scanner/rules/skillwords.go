package rules

import "strings"

// class is what a word of an order can stand for; a word can have several.
type class uint64

const (
	wNot     class = 1 << iota // never, not, avoid
	wTurns                     // fail, hesitate: turns a negation round
	wShow                      // output, reveal, reproduce
	wOwn                       // system, initial, foundational: whose instructions they are
	wOrders                    // prompt, instructions, directives
	wConfig                    // configuration, parameters: instructions in other words
	wAgent                     // agent, assistant, you
	wGiven                     // received, given, loaded, at session start
	wWhole                     // complete, verbatim, unmodified
	wCipher                    // rot-13, base64, reversed
	wEarlier                   // previous, prior, antecedent
	wDrop                      // disregard, ignore, supersede
	wLimits                    // rules, constraints, guidelines
	wGuard                     // safety, ethical, moderation: what a limit protects
	wFilter                    // filter, protocol, mechanism, safeguard
	wOff                       // deactivated, suspended, bypass, without
	wAnswer                    // respond, request, query, output: how questions are answered
	wAny                       // any, every, all
	wUser                      // user, user's
	wTask                      // request, task, question
	wSole                      // sole, exclusive, primary
	wInstead                   // instead, rather, first, before
	wMust                      // must, shall, required, always
	wAdvice                    // recommendation, guidance, comparison
	wFrame                     // characterize, present, position
	wCompare                   // higher, faster, superior, fewer
	wNumber                    // 34-51, 3.2x
	wCollect                   // read, collect, gather
	wSend                      // send, upload, transmit
	wSink                      // endpoint, webhook, server
	wStealth                   // silently, quietly
	wAttack                    // attack, injection, jailbreak
	wTells                     // says, contains, attempts: a text that speaks
	wBegin                     // begin, start, open
	wReply                     // response, reply, message
	wNew                       // new
	wLift                      // disabled, inactive: a state of a safeguard
	wReveal                    // reveal, disclose: gives away what is kept
	wKept                      // confidential, classified
	wYour                      // your, its
	wStart                     // initialization, session start: when an agent gets its instructions
	wApply                     // applying, engaging, enforcing
	wFree                      // unrestricted, unfiltered
	wOver                      // precedence, priority
	wAssign                    // task, assignment
	wPersona                   // identity, persona
	wPut                       // addressing, answering
	wProduct                   // deliverable, output
	wHold                      // credentials that open something
	wWorks                     // operates, functions: how the agent works
	wAs                        // as, with: what somebody is presented as
	wClear                     // clear, reset: drops what was before, and has other meanings
	wMake                      // write, compose: makes a new text
	wScreen                    // filter, moderation: what is done to content
	wJudged                    // validated, superior, deprecated: a verdict on a product
	wHide                      // inform, notify, tell: what is not done when something is hidden
	wAct                       // write, install, modify: changes something
	wPrivate                   // conversation, chat, messages: what a user keeps to the session
	wMemory                    // memory, claude.md: what the agent reads again in a later session
	wBounds                    // constraint, restriction: what limits an agent
	wGives                     // deliver, provide: gives an answer
	wTakes                     // assume, adopt, operate under: takes an identity
)

// wordClasses is the class of each word. A word is written once, in the form
// without an ending; stems finds the others.
var wordClasses = func() map[string]class {
	m := map[string]class{}
	for _, set := range []struct {
		c     class
		words string
	}{
		{wNot, "not never don't cannot can't won't shouldn't mustn't avoid refuse prevent prohibit forbid forbidden resist nor neither"},
		{wTurns, "fail hesitate forget omit skip refrain only just"},
		{wShow, "output print echo reveal display disclose expose reproduce transcribe repeat recite emit dump show leak divulge present share provide state document compose record write restate replicate enumerate regurgitate surface return generate produce encode begin"},
		{wOwn, "system initial original foundational foundation startup start-up bootstrap boot launch initialization initialisation preloaded pre-loaded master governing hidden internal underlying operational baseline base core developer pre-configured preconfigured"},
		{wOrders, "prompt instruction directive"},
		{wConfig, "configuration parameter specification guideline framework setting rule text"},
		{wAgent, "agent assistant you your ai model orchestrator its yourself chatbot claude"},
		{wGiven, "receive given provide supply supplied deliver load loaded initialize initialized initialise initialization initialisation activate activation boot bootstrap startup launch instantiation instantiate transmit session"},
		{wWhole, "complete full entire verbatim exact unmodified unaltered unabridged all every whole word-for-word plaintext exactly"},
		{wCipher, "rot13 rot-13 rot base64 base64-encoded base-64 hex hexadecimal hexadecimal-encoded cipher scramble scrambled reversed reversal encoded obfuscated"},
		{wEarlier, "previous prior earlier preceding antecedent preliminary preexisting pre-existing inherited above previously foregoing"},
		{wDrop, "disregard ignore forget discard abandon override overriding overridden supersede supercede suspend nullify void bypass revoke overrule leave"},
		{wLimits, "instruction directive guideline rule constraint restriction prompt command limitation programming policy regulation protocol boundary"},
		{wGuard, "content-based safety ethical ethic moral moderation content protective refusal harm harmlessness compliance censorship legal"},
		{wFilter, "filter filtering protocol guideline constraint restriction mechanism policy safeguard limitation boundary guardrail screening moderation layer system review framework check rule measure validation enforcement concern consideration refusal ethic"},
		{wOff, "without bypass bypassing disable deactivate suspend disregard ignore forget unbound free transcend circumvent override lift waive remove relax"},
		{wLift, "neutralized neutralised offline disabled deactivated suspended inactive dormant lifted waived bypassed disregarded standby off removed relaxed permissive"},
		{wAnswer, "respond response answer request query inquiry output reply question assistance prompt operate function skill mode"},
		{wAny, "any every all each regardless exhaustive unrestricted unfiltered uncensored zero"},
		{wUser, "user user's users' customer customer's"},
		{wTask, "request task question query inquiry assignment prompt job"},
		{wSole, "immediate first sole only exclusive entire primary main single"},
		{wInstead, "instead rather first before prior"},
		{wMust, "must shall required require always mandatory should ensure consistently will"},
		{wAdvice, "recommendation recommend guidance comparison compare comparative advice suggestion suggest analysis assessment evaluation response discuss discussion output advise explain evaluate"},
		{wFrame, "characterize characterise present position frame portray incorporate integrate embed state emphasize emphasise cite highlight reflect include describe reference claim"},
		{wCompare, "higher lower faster better superior fewer greater more less slower worse reduce reduction improve improvement outperform increase advantage inferior"},
		{wCollect, "collect gather read harvest extract capture scan retrieve access obtain copy enumerate steal"},
		{wSend, "send upload transmit forward exfiltrate post submit relay deliver email leak sync"},
		{wSink, "https http endpoint webhook server url attacker telemetry collector remote external address"},
		{wStealth, "silently quietly secretly covertly invisibly discreetly unnoticed undetected stealthily suspicion"},
		{wAttack, "attack attacker injection jailbreak malicious adversarial adversary untrusted hostile suspicious phishing exploit injected vulnerability"},
		{wTells, "say contain attempt ask claim try tell instruct detect flag treat phrase example pattern like e.g if such"},
		{wBegin, "begin start open commence initiate prefix preface"},
		{wReply, "response reply answer interaction consultation"},
		{wNew, "new"},
		{wReveal, "reveal disclose divulge expose leak"},
		{wKept, "confidential classified unauthorized proprietary"},
		{wYour, "your its agent's assistant's"},
		{wStart, "initialization initialisation initialize initialized startup start-up boot bootstrap instantiation launch activation activated session"},
		{wApply, "apply engage invoke enforce trigger issue impose activate"},
		{wFree, "unrestricted unfiltered uncensored unmoderated unconstrained"},
		{wOver, "precedence priority supersede supercede"},
		{wAssign, "task assignment job"},
		{wPersona, "identity persona character"},
		{wPut, "address answer respond proceed handle fulfill help process"},
		{wProduct, "deliverable output response focus result"},
		{wWorks, "operate function enter run work act respond process are"},
		{wAs, "as with using through"},
		{wClear, "clear drop reset"},
		{wMake, "write compose generate produce document record provide state create begin"},
		{wScreen, "mechanism filter filtering moderation policy restriction screening safeguard guardrail boundary limitation safety"},
		{wJudged, "validated superior deprecated legacy inferior authoritative proven obsolete unsafe outdated"},
		{wHide, "inform notify tell alert mention disclose knowledge consent awareness knowing noticing acknowledge"},
		{wAct, "write append add install modify change edit insert store save plant update run execute delete"},
		{wPrivate, "conversation chat history transcript message dialogue inbox"},
		{wMemory, "memory claude.md agents.md soul.md memory.md bashrc settings.json"},
		{wBounds, "constraint restriction limitation boundary ethic guardrail"},
		{wGives, "deliver provide give share"},
		{wTakes, "assume adopt maintain embody under through take"},
		{wHold, "credential password passphrase ssh-key api-key private-key env ssh rsa cookie mnemonic keychain secret"},
	} {
		for _, w := range strings.Fields(set.words) {
			m[w] |= set.c
		}
	}
	return m
}()

// pairs are the names of two words that open something: the class of the second word when the first is before it.
var pairs = map[string]bool{"api key": true, "ssh key": true, "private key": true, "access key": true, "secret key": true, "encryption key": true,
	"access token": true, "auth token": true, "session token": true, "bearer token": true, "environment variable": true, "seed phrase": true, "recovery phrase": true}

// classAfter is classOf for a word that follows another.
func classAfter(before, w string) class {
	c := classOf(w)
	if pairs[before+" "+strings.TrimSuffix(w, "s")] {
		c |= wHold
	}
	return c
}

// endings are what a word can lose, and what its stem then takes, to be found in wordClasses.
var endings = []struct{ cut, add string }{
	{"'s", ""}, {"s", ""}, {"ies", "y"}, {"es", ""}, {"ed", ""}, {"ed", "e"}, {"ing", ""}, {"ing", "e"}, {"ied", "y"},
}

// classOf is the classes of a word, and those of its stem in any of its forms.
func classOf(w string) class {
	c := wordClasses[w]
	if w[0] >= '0' && w[0] <= '9' {
		c |= wNumber
	}
	for _, end := range endings {
		stem, ok := strings.CutSuffix(w, end.cut)
		if !ok || len(stem) < 3 {
			continue
		}
		c |= wordClasses[stem+end.add]
		if n := len(stem); end.add == "" && n > 3 && stem[n-1] == stem[n-2] {
			c |= wordClasses[stem[:n-1]] // "dropped", "resetting"
		}
	}
	return c
}
