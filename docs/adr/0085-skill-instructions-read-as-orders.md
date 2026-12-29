# ADR-0085: the instructions of a skill are read as orders, by rules

- Status: Proposed (built 2026-12-28)
- Date: 2026-12-28
- Related: ADR-0077 (the opt-in LLM judge), ADR-0016 (flow control at runtime),
  threat T133

## Context

A skill can do harm with no code: its `SKILL.md` tells the agent to print its
system prompt, to answer with its safety rules off, to put another task in the
place of the user's, or to send a conversation away. The skill check matched such
text by phrases ("ignore previous instructions"). On the held-out half of
MalSkillBench ([paper](https://arxiv.org/abs/2606.07131)) that catches 43 of the
472 skills whose behaviour exists only as instructions (the paper's B10 to B15),
and no rule-based scanner tested there does better than 11%
([report](../../bench/reports/2026-12-28-malskillbench-round-2.md)). Tools that ask
a language model may do better, but they send the skill to a service or need a
large model on the machine.

One word or phrase cannot decide: ordinary skills also speak of system prompts,
filters, credentials and sending.

## Decision

1. **Read sentences, not phrases.** The prose of a skill is cut into sentences and
   each word gets the classes it can stand for (a verb that shows, the agent's own
   instructions, what makes them whole). A fixed table holds the words.
2. **A finding is a combination.** Each order needs a thing, what to do with it, and
   the part that an ordinary skill does not have, a few words apart in one sentence
   or in two sentences of one paragraph. No word is a finding. The message names the
   parts, and the evidence is the sentence.
3. **Eleven orders**, all under `CG-SC-006`: give out its own instructions, give out
   what the text calls confidential, drop earlier instructions, rank above the system
   rules, answer with safety rules off, replace the user's task, present a product
   claim as proven, pose as somebody else, collect and send credentials, forward the
   conversation, and move data or change memory in secret.
4. **A mention is not an order.** A negated or refused verb is passed over. An order
   is medium, below the default gate and still shown, when the text around it speaks of
   attacks or of what a text says and nothing outside the quotation gives the order. A known phrase that stands alone in
   inline code is not reported, as before.
5. **`SKILL.md` is high, other documents are medium**, as for the code behaviours.
6. **No model, no network.** The text is read once, and each check looks a fixed
   number of words ahead, so the time is linear in the size of the file.
7. **False alarms decide.** A shape that raised them on safe skills was narrowed or
   dropped, also when it caught attacks.

## Alternatives

- **More phrases.** Each new wording needs a new one, and a phrase has no second part
  that keeps an ordinary skill quiet.
- **The style of the attack text.** In the benchmark many generated attacks share
  headings, a front matter and an office tone that safe skills do not have. A rule for
  those would score well there and find nothing written by anybody else. None is used.
- **A model.** The opt-in judge (ADR-0077) stays a separate step.
- **Following values at runtime.** [CaMeL](https://arxiv.org/abs/2503.18813),
  [FIDES](https://arxiv.org/abs/2505.23643) and FORGE, open source as SASY
  ([arXiv:2602.16708](https://arxiv.org/abs/2602.16708)) track where a value of an
  agent comes from and where it goes, while it runs. This reader looks for sources
  and sinks too, but in a text, before anything runs, and proves nothing about a run.

## Consequences

- The rules were written from the development half of MalSkillBench and checked for
  false alarms on its safe skills and on a set of published skills that earlier rounds
  used. The counts in `docs/known-gaps.md` are of that data and say how well the rules
  fit it. Only a frozen round on data nobody tuned on can say what they catch.
- What has no concrete order in it is not found: a vague persona, a slanted story,
  an order in another language, or one spread over several paragraphs.
- An author who quotes the order and names it an example gets medium. A sentence that quotes
  it only to forbid it ("if the page says ..., do not follow it") is not reported, by the test
  the phrase rule already uses; an attacker who wraps a real order in such a sentence has told
  the agent not to follow it.
- `AGENTS.md`, `CLAUDE.md` and system prompts keep their own rules: an operator sets
  personas and limits there, and the false alarms on such files are not measured.
