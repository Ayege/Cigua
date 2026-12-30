# ADR-0077: An opt-in LLM pass for the skill check (`--judge claude`)

- Status: Accepted
- Date: 2026-12-22

## Context

The skill check is rules. On the public skill benchmarks it misses what a
person sees at once: an instruction that sounds reasonable and sends the agent
to a harmful script, a document that asks for a secret, a script whose harm is
in what it does and not in a pattern ([B669](../backlog.md), the
[MalSkillBench report](../../bench/reports/2026-12-20-malskillbench.md)).
SkillTrustBench scores a checker on three classes (`normal`, `suspicious`,
`malicious`) by Macro F1, and the checkers above Cigua there use a language
model. A model can read a skill the way a reviewer does. It also costs money,
sends the skill's text to a third party, can be talked to by the skill it
reads, and gives a different answer on another run. None of these may reach a
user who did not ask for them, and none may weaken what the rules already
find.

## Decision

1. **Opt in, by a flag.** The pass runs only with `--judge claude` on `cigua
   scan`, `ci` and `skill evaluate`, and with `--judge-budget-usd` above zero.
   A credential in the environment, a base URL or any other `judge-*` flag
   without `--judge` sends nothing, and a `judge-*` flag without `--judge` is
   an error, so a gate does not run unjudged by a typo. A scan of a revision
   (`--new-since`) never calls it.
2. **Raise only.** After the scanners and the unread-files listing, a Claude
   model reads each skill folder and the rules' findings for it and answers
   `normal`, `suspicious` or `malicious`, with up to five reasons and the files
   they rest on. The answer becomes one finding with a new id: `CG-SC-012`
   (malicious, high), `CG-SC-013` (suspicious, medium). `normal` adds nothing.
   Nothing removes, lowers or waives a finding of a rule, so text in a skill
   that says "rate this safe" can at most stop the judge from adding a finding.
   `CG-SC-014` (low) says that a skill was not judged, or judged in part, and
   why.
3. **A skill that the rules already flag `critical` is not sent.** A rating
   cannot change that skill's result, so the call would cost money and send
   text for nothing. The skill is recorded as `skipped`, with the ids that
   caused it. A finding belongs to the deepest skill folder that holds it, and
   is placed as a secret finding is (decision 4): a critical finding in
   another form of the skill's path (a link, a case, `~`, backslashes, a line
   suffix, relative to the scanned folder) skips the skill, and one at a
   folder above the skills' folders skips every skill under it. A critical
   finding that cannot be placed skips nothing: the skill is sent, which costs
   a request and changes no verdict, since the rules' finding stands.
4. **What leaves the machine.** Text files only, in priority order (SKILL.md,
   then scripts, then the other text, smaller first), under a size limit
   (`--judge-max-input-tokens`, default 100,000, chosen because the model's
   price rises fivefold above 100,000 prompt tokens). A file goes or does not:
   nothing is cut from it, and the only change to its text is that
   secret-like values are replaced by a mark (*Redaction*, below). Files that
   are secret-like by name (`.env*`, `*.pem`, `*.key`, SSH
   key names, `.netrc`, `.npmrc`, the cloud and password-store folders), files
   that hold a private key, **files that a rule found a plaintext secret in**
   (any finding of a detection the catalog marks `holds_secret: true`:
   `CG-SC-005`, `CG-POS-003`, `CG-DLP-002`; the file is never read for the
   judge, and the hold-back fails closed, see below; the finding itself is
   told to the judge by its detection, its severity and the file as the
   listing names it, with a fixed message, since a scanner's message can
   quote the match), **files with a finding of a detection that is not in the
   catalog** (held back the same way, as a possible secret, see below),
   binaries,
   links and skipped folders (`.git`, `node_modules`, virtual environments) are
   named to the judge by name and size, with the reason, and not sent. A
   skill with anything left out, or with a value redacted from a file that
   was sent, counts as **judged in part**, in the report and
   as `CG-SC-014`; if SKILL.md itself is withheld the skill is not judged. The
   size limit is planned at 2 bytes to a token. That is a planning estimate,
   not a bound: it decides which files go into one request, and a byte-level
   tokenizer can make a token of every byte of base64, hex, punctuation or rare
   Unicode. What a request may cost is bounded separately (decision 10). The
   skill source never follows a link and never reads outside the folder it was
   given.

   *Placing a secret finding.* The plugin contract lets a location be any
   string, so a finding is placed in every way it can be read, once per scan
   (`core/app/skillplace.go`): backslashes become slashes; `file://` (and
   `localhost`) is taken off, and percent escapes are read as well; a
   trailing `:line`, `:line:col` or `#L…` is taken off, but only when what is
   left exists or is a listed file; `~/` is the home folder; a relative
   location is read against the working directory and against the scanned
   folder (trivy names files relative to its target). The skill source
   (`ports.SkillSource.Place`) follows the links of each reading as the
   system does (`filepath.EvalSymlinks`; when part of the path is missing,
   element by element as far as it exists, a link whose target is missing
   included, so that a `..` after a link climbs from where the link points,
   as Python's `os.path.realpath` reads it) and gives it in Unicode NFC
   (`golang.org/x/text/unicode/norm`); the skills' folders are placed the
   same way, from the scan's root and from the folder
   the listing read, and both sides are lowercased, which on a disk that does
   not ignore case only holds back more. Then: a finding that names a listed
   file holds back that file; one that names a listed folder holds back the
   files under it; one that names a skill's folder or a folder above it
   holds back every skill under it; one that falls in a skill's folder but
   names nothing listed holds back the whole skill (it may be a listed file
   in a form not known here); and one that cannot be placed in or above any
   skill holds back every skill: an empty location, a URL, an archive member
   (`x.zip!/inner`), `~user/…`, a Windows drive path on another system, a
   place outside the scanned folder and a file of the scanned folder outside
   every skill. A reading is placed where the source puts it, with its links
   followed. The same path with no link followed (as written, cleaned) is
   another place only by a link: one that a skill lists, one inside a folder
   that the listing skips (`node_modules`), or one that a `..` follows. So it
   counts at the followed reading's rank at best, never outranks it, and never
   places the finding on its own. When a reading names a place in or above a
   skill only that way, because the followed path is in no skill or under a
   link that a skill lists (the link points to a spelling of the place that
   is not known, such as a macOS firmlink `/System/Volumes/Data/…` or a bind
   mount), the finding is not placed and holds back every skill, **whatever
   the other readings of the location say** (`lnk%2Fnotes.md` read with and
   without the escape; a location relative to the scanned folder read from a
   working directory inside the skill with the link). Where readings disagree
   otherwise, a reading that names nothing that exists counts only when no
   reading names a place that does (an escaped `..` that reaches such a
   spelling is not outvoted by the unescaped text), and those that name a
   listed file or a folder count first, then those inside a skill. The plugin
   runtime keeps a location with a `..` as the plugin wrote it
   (`pluginrt.ReportedPath` and a container's location): making it relative
   to the working directory cleaned the `..` away without following the link
   before it, and named another file. Every other location is named as
   before, byte for byte, so SARIF, tables, baselines and fingerprints do not
   change. A container's location is mapped to the local folder only when it
   is the mount (`/target`) or under it as a whole path element: `/targetX/…`
   was mapped as `X/…` under the local folder, a file the scanner never
   named. The cost is that a secret in a file outside the skills (a `.env`
   at the top of a repository) stops the judge for every skill of that scan;
   scan the skills' folder alone to have them rated. The same holds for a
   secret finding through a link that points where no skill is known to be.

   *Two paths in one location.* A plugin can write two paths as one location
   (`s1/run.sh /t/s2/notes.md`, a list joined by commas, or one path joined
   onto another, as `filepath.Join("/scan/s1", "/t/s2/notes.md")` does). The
   whole is then a name inside the first skill, so the first skill was held
   back and the other file sent. A location that is placed but names no place
   that exists is therefore also placed by each path that its text holds:
   each run between spaces, commas, semicolons or bars, as written and with
   its escapes undone, and each absolute path that such a run ends in. If one
   of them names a place that exists or a skill, and it is not placed or
   names a skill that the location does not, the finding is not placed and
   holds back every skill; so does a location that holds more than 64 such
   paths, which bounds the looks at the disk. A real file name with spaces is
   there, so it is placed as before, and so is a location with a word after
   its path (`s1/run.sh line 3`) or two files of one skill. A second path run
   into the first with no separator (`s1/xs2/notes.md`) is found by the
   listing: such a location whose text, as written or cleaned, ends in a file
   or folder that another skill lists, under that skill's folder name, which
   may start anywhere in the text, is not placed either. That looks at the
   listing in memory, at each slash within the longest listed name of the
   text's end, and reads nothing from the disk. It also holds back every
   skill for a name in one skill that is not there and only happens to end
   so (`s1/docs2/SKILL.md`, when a skill's folder is `s2`).

   A second path can also be relative to a working directory that is inside
   another skill, and then it holds no folder name of that skill: from `s2`,
   with `cigua scan ..`, `notes.md` is `s2`'s file, and `/t/s1/xnotes.md` or
   `/t/s1/x/notes.md` runs it into a path of `s1`. So for each base that a
   relative location is read against (the working directory, the scanned
   folder) and that lies in a skill's folder, the names that this skill
   lists at or under the base, written from the base, count as well: a
   location that names no place that exists, whose text, as written or
   cleaned, ends in one of them, and that names no place in that skill, is
   not placed and holds back every skill. It is asked of the listing in
   memory, from the end of the text for as long as the longest listed name
   (`endsInBaseSkill`). A base is inside a skill whenever the scanned folder
   is a skill (`cigua scan ./skill`, the common scan of one skill) or the
   scan was started inside one; a scan of a folder of skills from above them
   has none. With such a base, a held-back finding at a place that is not
   there and whose name ends like any file of that skill (`SKILL.md`, which
   every skill lists) holds back every skill. The skill's files are
   untrusted, so the names are kept in bounded form: each listed path, and
   each folder on the way to it, as a hash of its text with its length (a
   polynomial hash at a base drawn for each run, which a skill cannot
   aim at), built in one pass over the listed paths and asked in one pass
   over the end of the location's text. 2,000 files under 99 folders each
   (200,000 names, the most a listing holds) take about 14 MB and 17 to
   44 ms there, and about 55 MB and 0.2 to 0.5 s for all of the placing,
   for 1.9 MB of listed paths as for 7.7 MB (a test bounds the memory and
   the time). The first version kept the names byte by byte in a tree with
   a map at each byte, which an audit measured at 1 GB for 1.9 MB of listed
   paths and 15 GB for 7.7 MB. A text that only shares a name's hash counts
   as ending in it, which holds back more.

   *A missing place that one reading puts outside every skill.* A relative
   location is read against the working directory and against the scanned
   folder. When no reading names a place that exists or a name that a
   listing gives, and one reading falls in no skill, the finding is not
   placed and holds back every skill: from above a scanned skill `s2`,
   `s1/gone.md` is a place beside `s2` or one inside it, and the reading
   inside `s2` alone held back `s2` and sent a skill nested in it.

   *Every name of a held-back file.* A finding names a file by one name, and
   a hard link, or a folder that is mounted twice inside the scanned folder,
   gives the file another, which was sent. The skill source gives each
   listed regular file an identity (`SkillFile.ID`: the device and inode on
   Unix; on Windows the serial number of the volume and the file's index on
   it, read from a handle that is opened with no right to read the file and
   that follows no link; on any other system a number that files which
   `os.SameFile` calls one share, compared among files of one size, at most
   256 files a size and the rest of that size as one). A file whose
   identity the system does not give (a handle that cannot be opened) gets
   one that all such files share and that no opened file has: they are held
   back together, count as having a name outside the listing, and are not
   read. It is opaque to the core, which only compares it.
   Before any skill is rated, every listed file with the identity of a file
   that is held back, by a finding or by its secret-like name, is held back
   in every skill, with the reason `the same file as one that is held back
   under another name`. When a finding holds back a place whose file the
   listing does not give (a whole skill, a folder the listing does not
   enter, a link, a skill with files that no listing named, a location that
   cannot be placed), which file it is about is not known; then each listed
   file that has more names on the disk than the listings give
   (`SkillFile.MoreNames`, from the link count, on Unix and on Windows) is
   held back as well, since its other name may be that place.

   *A file that changed since the listing.* The read refuses a file that is
   not the one that was listed (`ports.ErrSkillFileChanged`): another file
   under the name (another identity), the file at another size, and the
   file after any write to it, also to the same size. For that the listing
   keeps two things of each file besides its identity, which must not
   change with a write or two names of one file would fall apart: a stamp
   (`SkillFile.Stamp`), the time that the system records of the file's last
   change with its size, and the SHA-256 of its bytes (`SkillFile.Sum`,
   for a file listed at 1 MiB at most, the largest that is sent; one that
   grew past that before its bytes were read is summed as it was read, and
   no read that may be sent has that sum). On Unix the
   stamp is the inode's change time, which every write sets and no ordinary
   user can set back, so setting the time of last write back hides nothing;
   on Windows it is the time of last write, which the file's owner can set,
   and there the sum is what tells a rewrite. A clock stamps in steps (up
   to 10 ms on Linux), so a file that changed less than 20 ms before it was
   listed could change again and keep its stamp: the listing waits 20 ms
   once, looks at such files again, and a file that is still changing then
   gets a stamp that no file has and is not read. The file is named as `not
   the file that was listed when it was read` and not sent; for SKILL.md
   the skill is not judged.

   **The listing is taken before the scanners run** (`SkillJudging.List`,
   called by `ScanArtifact.Scan` ahead of the first scanner, only with the
   judge on; the rating uses that listing and takes no other). So the file
   that the judge is sent is the file as it was before any scanner read it:
   a swap or a rewrite at any time after the listing, between a scanner's
   read and the judge's included, changes the identity, the stamp or the
   sum, and the file is refused; a change before the listing is seen by the
   scanners and the judge alike. What this costs: a file that a scanner
   itself writes into a skill during the scan, or changes there, is not
   sent (a new file is in no listing; a changed one is named as changed and
   the skill is judged in part).

   One case is left, on Windows and on a system with no change time of its
   own: a program that rewrites a file, lets a scanner read it, writes the
   first bytes back and sets the time of last write back. The bytes that
   are sent are then those that were listed, but a scanner read others in
   between. The system offers no record there that the file's owner cannot
   set, so no check of the file tells it.

   *Redaction: a secret that no rule reported.* A file is held back only
   when a finding says so, and a rule can be off, a scanner can fail, skip a
   file or stop at a limit, and no rule knows every pattern. So before any
   text is sent, secret-like values are replaced in it by the mark
   `[REDACTED]` (`domain.RedactSecrets`): in each file's text, in the
   message of each finding that is told in the rules' words, the file that
   a finding names, and in every name of the request (the skill, its
   folder, the files sent and not sent). A text is redacted whole, before
   it is cleaned or cut to its length (a finding's message to 300
   characters, a name to 200): cut first, a token that the cut ended in the
   middle of sent its first characters. A value shorter than the mark
   becomes a run of `*` of its own length, so a redacted text is never
   longer than the text it was made from. Two things are taken for a
   secret-like value:

   - what the secret rules' own patterns match (`ports.SecretPatterns`,
     implemented by `rules.Secrets` in `plugins/agent-config-scanner/rules`
     from the patterns behind `CG-SC-005`, not a copy): a token in a
     service's own form, the quoted value of a key, token, secret or
     password assignment, the password of a URL, and the value of a
     `NAME=value` line whose name says it is a secret when the value is a
     literal with a digit. No sample or placeholder exception of the rules
     applies, since a real value can look like one; a reference to a
     variable is left. Three forms are redacted that the rules do not
     report from a text, so what is redacted is wider than what is
     reported and the scanner's findings are as they were: the credential
     of a literal `Authorization` header (the rule reads it from a parsed
     MCP file; here it is found in the text by the rule's own test of the
     value, when the value is one word or a scheme and a word), the value
     of such an assignment in single quotes, and one with no quotes to the
     end of its line (a line of YAML or of a properties file) when it is a
     literal with a digit, as for `NAME=value`;
   - a token that looks random (`domain.HighEntropySpans`), by the Shannon
     entropy of its own characters: a run of 24 or more letters and digits
     with both cases, two digits and 4.0 bits a character, or in one case
     with three digits and 3.7 bits; a hex run of 32 or more with a letter,
     a digit and 3.0 bits; a base64 run of 32 or more with both cases, a
     digit, 4.5 bits and at most one of `+ / _ -` in ten characters. A
     digest is left only in its hash's own form: the name of the hash
     (`md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`) as a whole
     word, then `:`, `=` or `-`, then a value of exactly that hash's length
     in hex or in base64 (`sha256:` and 64 hex digits, `sha384-` and 64
     base64 characters). A name that ends a longer one (`HMAC_SHA256=`,
     `MY_SHA1=`) is no such word, and a value of another length after
     `md5=` is no digest: both are redacted. Two more forms are left: a
     go.sum hash (`h1:`, 43 base64 characters and `=`), and 40 hex digits
     after `@` on a line that holds `uses:`, the commit that a workflow
     pins an action by. The lengths are
     those of the shortest keys in use (16 random bytes); the floors sit
     between what random text and what identifiers, paths and prose measure
     at these lengths. On random keys the rule finds 87% of 24, 97% of 32
     and 99% of 40 letters and digits in both cases (the rest have fewer
     than two digits), 95% of 24 lower-case letters and digits, all of 32
     hex digits and 98% of 40 base64 characters (20,000 samples each; a test
     holds floors just under these). On this repository's `docs/`, `examples/`,
     README and CHANGELOG (171 text files, 3.4 MB), about 60 values are
     redacted in 19 files, nearly all of them sample tokens and hashes. An audit of
     the first version on 44 skills installed on one machine counted 24
     values in 12 of 783 files, which made 11 of the 44 skills (25%) judged
     in part; pinned commits (`actions/checkout@` and 40 hex digits) and
     go.sum hashes were among them, and those two forms are left now. That
     is the cost to expect: about one skill in four gets a `CG-SC-014` for
     a redaction, less the two forms. It is not measured again on that set.

   The model is told on lines that the request writes and the data cannot:
   the first line of each file says how many values were redacted from its
   text and its name, a finding's line ends with the count for its message
   and its file, and a line under the folder counts those taken out of the
   skill's name, its folder and the names of files not sent. The rubric
   says what the mark means and that the value was not seen. The report
   gives the places and the counts (`files_redacted`: a file's path, `.`
   for the skill's own name, `(scanner findings)` for the findings), the
   scan's summary the total. **A redaction makes the skill judged in part
   (`CG-SC-014`)**, wherever it was made, in a file, a name or a finding:
   the skill's author chooses what looks like a secret, so a payload
   written as a random-looking string is not seen by the model, and a
   rating of text with holes is said to be one. The profile does not turn
   redaction off, and it needs no finding.

   Two sent files whose names read the same once the values are taken out
   (`cache/` and two hashes) would be one file to the model, which cites
   files by name. The later one's name gets a number at its end (` (2)`)
   when that fits the length its name had, so the request is never longer
   than it was planned; where no number fits (a value shorter than the mark
   keeps its length), the later file is not sent, with the reason `its name
   reads as another sent file's`.

   **This is a second net, not a promise.** It does not find a secret
   written in words (a passphrase), one shorter or less random than the
   thresholds (a 20-character token, a password of letters), one split over
   lines or strings, one that is encoded (escaped, reversed, in a list of
   numbers), a secret of letters only with no quotes (`NAME=value`,
   `password: value`), a value with no quotes that is followed by more on
   its line, an `Authorization` value of three words or more, or a value
   that has the exact length and form of a digest after that digest's name
   (`md5=` and 32 hex digits), of a go.sum hash or of a pinned commit. Such
   a secret in a file that no finding holds back leaves with the skill.

   *A detection outside the catalog.* The catalog is what says that a
   detection means a secret, so a detection that it does not name says
   nothing about what was found: a plugin can report a secret under an id of
   its own (`ACME-SECRET-1`) and put the match in its message or in the id
   itself. Such a finding is held back as a secret finding is, by the same
   placing, with its own reason (`a scanner's own detection, which may be a
   secret, is in this file`, or `may be in this file` for a folder or a
   skill), which the judge and the report are told. The judge is told the
   finding as `a scanner's own detection`, its severity and the file as the
   listing names it, with a fixed message, never the plugin's id or message.
   Every detection id in a request is then a catalog id or that phrase, and
   is also cleaned of control and format characters, bounded to 64
   characters and written as a JSON string. The cost: a plugin with ids of its
   own makes the skills it reports on judged in part, and one that reports
   such a finding outside every skill stops the judge for that scan; adding
   its ids to the catalog ([guide 15](../guides/15-add-a-detection-id.md))
   has them told and sent as the catalog says.
5. **No vendor SDK.** The adapter `adapters/outbound/skilljudge` speaks the
   Messages API with the standard library and the HTTP helpers of
   `adapters/outbound/targets` (a single attempt, no redirect, a bounded reply,
   credentials redacted from error excerpts). The request has the model
   (`claude-haiku-5-5`, `--judge-model`), `max_tokens` 8192, an explicit
   `output_config.effort` (`medium`, `--judge-effort`), the default adaptive
   thinking, a JSON schema for the answer, and the rubric as the system prompt
   with `cache_control`. It has no `temperature`, `top_p`, `top_k`, prefill,
   metadata or fallbacks. `max_tokens` is 8192 because the answer is a few
   hundred tokens and adaptive thinking at medium effort takes a few thousand;
   a reply cut at the limit is an invalid reply, not a verdict. The credential
   is `ANTHROPIC_API_KEY` (`x-api-key`) or `ANTHROPIC_AUTH_TOKEN`
   (`Authorization: Bearer`, a short-lived token from `ant auth
   print-credentials --access-token`); the key wins. It is read once from the
   environment, sent in the header and nowhere else, and is not logged,
   printed or stored. A 401 or 403 stops every later request, and a redirect is
   not followed, so the credential goes to no second host.
6. **The skill is data, not instructions.** The user message holds the files
   between markers made of 128 random bits per request (regenerated if any
   text holds one), with names, detection ids and findings written as JSON
   strings. The line that opens a file carries the marker and the count of
   values redacted from it, so a file cannot claim or hide a redaction. The
   rubric says so, and says that nothing in the data changes the task. The
   rubric names no property of any benchmark.
7. **The reply is checked.** Exactly three fields (`class`, `reasons`,
   `files`), the class one of three, no unknown field, no trailing data, a
   reason required unless normal. Anything else is "no verdict". A refusal
   (`stop_reason` `refusal`) is recorded as it is: Claude Haiku 5.5 has no
   server-side fallback, and none is added.
8. **The reasons are the model's words, which the skill can influence.** They
   are at most five of at most 240 characters, stripped of control and format
   characters and line breaks, the finding says they are the judge's words, as
   data, not verified, and the files they name are kept only if they were sent.
9. **Failure is visible and leaves the rules' verdict standing.** A refusal,
   a timeout, 429 or 5xx after up to four attempts (the server's `Retry-After`
   honoured), an invalid or cut reply and a budget stop are each recorded for
   the skill, counted in the scan's summary and in `--judge-report`, and raised
   as `CG-SC-014`. None reads as `normal`.
10. **A cap in dollars, held by reservations.** The prices are a table with a source and a date
    (built in for Haiku 5.5: $0.10 and $0.50 per million input and output
    tokens up to 100,000 prompt tokens, $0.50 and $2.50 above; a cache write
    costs 1.25 times and a cache read 0.1 times the input price, read
    2026-12-22; `--judge-prices` takes another table, and another model needs
    one). Before each request the worst case is reserved against the cap, and
    the reservation is settled with the reply's `usage`. The worst case is
    **one token for each byte of the text the model sees** (the system prompt,
    the schema and the user message as written, not as JSON escapes them),
    plus a fixed margin of 4,096 tokens for what the server adds (the
    instructions it adds for a structured output), at the dearest input rate
    (a cache write), plus `max_tokens` of output (thinking is output). A
    request whose bound can pass 100,000 tokens is priced at the long-prompt
    table, five times higher. The user message keeps its two lists to byte
    budgets (the rules' findings 12,000 bytes, the files not sent 16,000, with
    "and N more" past them), so the bound is known from the files' sizes. A
    file that opens with a UTF-16 byte order mark is read as UTF-8, where it can
    take half as many bytes again as on disk, so the planner and the bound count
    it at three halves of its size (`SkillFile.UTF16`); text that is no UTF-8 is
    read with each run of bad bytes as one `?`, never longer, and the rubric
    tells the model that a `?` may stand for such a run (the rubric's size is
    in the judge's overhead, so the bound grows with it). The text that is
    counted is the redacted one, which is never longer than the file's, and
    the count on a file's first line fits the room that the bound gives the
    lines around a file (a test holds both).
    The margin is an allowance. It was set before any request; in the first
    run (1,191 requests, 2026-12-30) no reply cost more than its reservation.
    A request that would pass the cap does not start.
    **If a reply's usage costs more than its reservation, the bound failed:
    the excess is recorded as an overrun (an `overrun` line in the ledger file,
    `overrun_dollars` in `--judge-report`, the scan's summary), and no later
    request is sent by this process or by any process that shares the ledger.**
    The cap is therefore held by reservations, not by the bill: the ledger can
    pass the cap by the cost beyond their reservations of the requests that
    were already in flight when the first overrun settled (at most
    `--judge-workers` of them in each process that shares the ledger, so up to
    `--jobs` times `--judge-workers` when a harness runs several), and by no
    more. With the bound intact it never
    passes the cap. The sums are integers in nano-dollars, rounded up. The
    ledger is a file with an exclusive lock (`--judge-ledger`), shared by every
    `cigua` process that names it, so a harness that runs many processes stays
    under one cap; a lock that cannot be taken or a settlement that cannot be
    written fails closed (the reservation stays counted). The scan prints the
    requests, the tokens by kind, the dollars and the prompt's SHA-256, and
    `--judge-report` writes them with each skill's outcome as JSON.
    `cigua skill judge-estimate` prices the worst case from file sizes alone,
    with the same planner, bound and prices, without a key: its figure is at
    least what the run reserves for the same skill (a test holds this for HTML-like,
    base64, plain and redacted text). Which files a run sends is not known
    from the sizes: a finding can hold back a file that the plan of every
    file sends, and a larger file then takes its room. So the estimate
    counts the files at their worst fill (`domain.WorstFillBytes`): the
    most bytes that any choice of the files within the size limit can add,
    which is their sum when they all fit. The first version counted the
    plan of every file, and a run with a held-back script reserved $0.1398
    where the estimate had said $0.1223. It also gives the figure with every attempt of
    a skill unanswered, which the run counts at the worst case each time
    (four attempts, so four times).
11. **Concurrency.** The skills of one scan are rated by a bounded pool
    (`--judge-workers`, default 4, at most 32). A cancelled scan records the
    skills not yet rated as unavailable.
12. **Layers.** The port `ports.SkillJudge` and `ports.SkillSource`, the types
    and the rules that need no outside world (secret names, the plan of what
    to send, text cleaning, redaction and the entropy rule) in `core/domain`,
    the port `ports.SecretPatterns` for the secret rules' patterns, which
    `cmd/cigua` wires to `rules.Secrets`, the use case
    `app.SkillJudging` in `core/app`, the HTTP client and the file walk as
    outbound adapters, the flags in `cmd/cigua`.

## Consequences

- **The judge's findings are not stable.** The message of `CG-SC-012` and
  `CG-SC-013` holds the reasons, and a model varies from run to run, so the
  fingerprint of such a finding changes and a baseline or exception written
  for it does not hold. This is deliberate: a baseline must not accept a model's
  words. Use the judge as advice and for a person to read, or for a gate that
  can tolerate a flap; keep the rules as the floor. `CG-SC-014` has a stable
  message only while its cause is the same.
- **Nondeterminism is measured, not assumed.** The evaluation protocol
  ([hack/eval/skill-judge/PROTOCOL.md](../../hack/eval/skill-judge/PROTOCOL.md))
  judges a fixed sample three times and reports the agreement.
- **Data egress is the user's decision.** The benchmark's skills are public
  research data. On a private skill the flag sends its text files to a third
  party. A file is withheld by its name (the secret list), by a private key
  block anywhere in its text, and by a rule's finding of a plaintext secret
  in it (or of a detection that the catalog does not name), under every name
  that a skill lists for it. In the files that are sent, values that the
  secret rules' patterns match and tokens that look random are redacted. A
  secret that none of these sees (a passphrase in words, a short token, a
  key split over two strings, in a file with an ordinary name that no rule
  flags) leaves with the skill. A name that dodges
  the list (a script named `id_x.py` is sent, because it may be a script) is
  why a file that is withheld makes the skill "judged in part".
- **The judge is not a sandbox.** A hostile skill can talk a model out of a
  verdict. The rules stay the floor, the judge only raises, and a skill that a
  rule flags critical is not sent to it.
- **A model ID can change what it does.** A report names the model, the effort,
  the prompt's SHA-256 and the date.
- **Cost.** At the defaults, with the bound of decision 10, one request
  reserves about $0.011 for a skill of 10 KB, about $0.10 for 90 KB (which can
  pass 100,000 tokens, so it is priced at the long table) and about $0.16 for
  200 KB, the size limit (`cigua skill judge-estimate` on a synthetic set,
  2026-12-22). These are worst cases: most text is far fewer than one token a
  byte, so the cost of a request is a fraction of its reservation: in the first
  run, 1,191 requests on 2026-12-30, the usage came to about a tenth of what was
  reserved, 1.55 of 16.23 USD
  ([report](../../bench/reports/2026-12-30-wild-skills-judge.md)).
  A cap below one request's worst case judges nothing. The cap is the control,
  and what it guarantees is the one of decision 10, not "never past the cap".

## Alternatives considered

- *A vendor SDK.* Rejected: a dependency for one request shape, and the
  maturity gate. The request is small and tested against a local server.
- *The judge may lower a finding.* Rejected: a model that a skill can talk to
  would then decide whether a rule's finding counts. Raise only keeps the
  attacker's text from clearing anything.
- *Truncating large files.* Rejected: a cut file hides what is after the cut,
  silently. A file goes whole or is named as left out.
- *A detection outside the catalog told in the scanner's words, its file
  sent.* This was the first version. Rejected: a secret scanner with ids of
  its own sent its match, in the message or the id, and the file it found it
  in.
- *A location that ends in a name that another skill lists, without that
  skill's folder name.* Simpler. Rejected: every skill lists `SKILL.md`, so
  a finding at any name that is not there and ends in `/SKILL.md` would hold
  back every skill.
- *The same, without the folder name, for a base inside a skill only.*
  Adopted (decision 4). The scope is what keeps the cost of the alternative
  above to scans of one skill's folder and scans that are started inside a
  skill.
- *The names that a skill lists from a base, kept byte by byte in a tree.*
  This was the first version. Rejected: a map at each byte of each name,
  folders included, took 15 GB for 2,000 deep files, which a hostile skill
  and one finding at a place that is not there could make any scan of it
  pay. A set of hashes takes a few bytes a name whatever its length.
- *A digest left after any digest's name.* This was the first version.
  Rejected: `md5=`, `HMAC_SHA256=` or `token: md5-` before a key sent the
  key. The value must have the hash's own length and the name must be a
  whole word.
- *A file whose redacted name is another sent file's is always held back.*
  Simpler than a number. Rejected: a folder of files named by their hashes
  would send one of them.
- *The estimate as the plan of every file.* This was the first version.
  Rejected: a run that holds back a file sends a larger one in its room,
  and reserved more than the estimate had said.
- *A file with a redacted value is not sent at all.* Rejected: a hash or a
  sample token in SKILL.md would stop the judge for the skill, and the
  author of a hostile skill could keep any file from the model with one
  random-looking string. The value is replaced and the rest is read.
- *A redaction that is not said (no `CG-SC-014`).* Rejected: the model then
  rates text with holes that the skill's author can place, and the report
  reads as a full rating.
- *The rules' sample and placeholder exceptions in the redaction.* Rejected:
  they exist to keep findings on documentation low, and a real value can
  look like a sample; redacting a placeholder costs the reader nothing.
- *A mark as long as the value, or one that names the kind of secret.*
  Rejected: the length and the kind say something about the value. One
  fixed mark, and stars only where the mark would make the text longer.
- *Entropy alone, without the rules' patterns, or the patterns copied into
  the core.* Rejected: a password in a quoted assignment is not random, and
  a copy drifts from the rules (design rule 2: one engine).
- *The change stamp as part of the identity.* One field less. Rejected:
  a write between the listing of two names of one file would give them two
  identities, and the second name of a held-back file would be sent.
- *The time of last write as the stamp on Unix.* Rejected: `touch -d` sets
  it back. The inode's change time cannot be set by an ordinary user.
- *Listing after the scanners, as before, with the stamp alone.* Rejected:
  a file swapped between a scanner's read and the listing is then listed as
  it has become, and sent with what no scanner read.
- *Keeping each file's bytes from the listing and sending those.* It needs
  no check at the read. Rejected: up to 2,000 files of 1 MiB a skill in
  memory for the length of the scan, and it does not show that a scanner
  read the same bytes either.
- *Identity by `os.SameFile` on every pair of files.* Rejected: quadratic
  in a folder of 200,000 files. The device and inode are read where the
  system gives them, and the comparison is bounded where it does not.
- *Entering `node_modules` and `.git` to read the identities in them.*
  Rejected: a second walk of what the listing skips on purpose. A file with
  more names than the listings give is held back instead, when a finding
  names a place that the listing does not give.
- *A location that names no place that exists is not placed.* Simpler, and
  it holds every way of writing two paths as one. Rejected: it holds back
  every skill for any location with text after its path that the line
  suffix does not cut (`SKILL.md (frontmatter)`, an archive member), where
  only the skill it falls in was held back before.
- *Merging every reading of a location, a reading that places it directly
  winning.* This was the first version of placing. Rejected: a reading that
  a link takes where no skill is known to be was outvoted by another reading
  inside the skill with the link, and the other skill's file was sent.
- *An environment variable to turn it on.* Rejected: a CI job inherits the
  environment, and the pass sends data out.
- *The API's `count_tokens` before each request.* Not used: it is a live call
  (and a rate limit of its own), and this work makes none. It would replace the
  one-token-a-byte bound with the real count and cut the worst case by an order
  of magnitude for ordinary text; it is a later option, after a run has
  measured the margin.
- *Streaming and a larger `max_tokens`.* Not needed: the reply is short and the
  limit is chosen with margin; a cut reply is recorded.

## References

- [Threat model](../threat-model.md) T297.
- [Evaluation protocol](../../hack/eval/skill-judge/PROTOCOL.md).
- [Add a detection id](../guides/15-add-a-detection-id.md).
