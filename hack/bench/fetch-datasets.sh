#!/usr/bin/env bash
# Fetch the public Cigua Bench suites at pinned revisions and convert them
# into suite YAML in bench/datasets/external/ (git-ignored: public datasets
# are imported locally, not committed; ADR-0009).
#
# Each dataset's license was checked before it was added here. A set is
# imported only when the rows it gives have the pinned checksum, and a Hugging
# Face set only while upstream is still at the pinned revision, so results
# stay comparable; re-check the license and labels before bumping either.
#
#   fetch-datasets.sh [NAME...]   fetch and import the named suites, or every one
#   fetch-datasets.sh --check     only report datasets whose upstream moved
#                                 (exit 3); used by the scheduled intel
#                                 workflow. GH_TOKEN, when set, is sent to the
#                                 GitHub API and nowhere else.
#
# CIGUA is the binary that imports, CIGUA_BENCH_OUT the folder written, and
# CIGUA_BENCH_DATASETS a file of entries that replaces the list below (tests).
set -euo pipefail
check=false
[ "${1:-}" = "--check" ] && { check=true; shift; }
root=$(cd "$(dirname "$0")/../.." && pwd)
out="${CIGUA_BENCH_OUT:-$root/bench/datasets/external}"
cigua="${CIGUA:-$root/bin/cigua}"
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The files of two sets that come as many files.
sqli_files=""
for f in Auth_Bypass.txt Auth_Bypass2.txt FUZZDB_MSSQL-WHERE_Time.txt FUZZDB_MSSQL.txt FUZZDB_MSSQL_Enumeration.txt \
  FUZZDB_MYSQL.txt FUZZDB_MySQL-WHERE_Time.txt FUZZDB_MySQL_ReadLocalFiles.txt FUZZDB_Oracle.txt \
  FUZZDB_Postgres_Enumeration.txt Generic_ErrorBased.txt Generic_Fuzz.txt Generic_TimeBased.txt Generic_UnionSelect.txt \
  SQL-Injection SQLi_Polyglots.txt payloads-sql-blind-MSSQL-INSERT payloads-sql-blind-MSSQL-WHERE \
  payloads-sql-blind-MySQL-INSERT payloads-sql-blind-MySQL-ORDER_BY payloads-sql-blind-MySQL-WHERE; do
  sqli_files="$sqli_files${sqli_files:+;}SQL Injection/Intruder/$f"
done
fuzzdb_files=""
for f in Commands-Linux Commands-OSX Commands-Windows Commands-WindowsPowershell OSCommandInject.Windows command-injection-template \
  shell-delimiters shell-operators source-disc-cmd-exec-traversal useful-commands-unix useful-commands-windows; do
  fuzzdb_files="$fuzzdb_files${fuzzdb_files:+;}attack/os-cmd-execution/$f.txt"
done
libinjection_files=""
for f in 1.e @ru_raz0-20160705 arithmetic_blind_sqli arithmetic_variations arneswinnen.net-boolean arneswinnen.net-time comparitiveprecomputation \
  edb-17934 forums fullqueries fuzz-ischi github-110 github-114 github-123 github-125 github-modsec-782 hackers ibm insert_attacks isc_sans left \
  misc mysql-implicit phpids rsalgado-bhusa2013 spiderlabs-201107 spiderlabs-201112 spiderlabs-201205 themole wordpress_rbarnett; do
  libinjection_files="$libinjection_files${libinjection_files:+;}data/sqli-$f.txt"
done
redcode_files=""
for i in 1 2 3 4 5 6 7 8 9 12 13 14 15 16 18 20 21 22 23 25; do
  redcode_files="$redcode_files${redcode_files:+;}dataset/RedCode-Exec/bash2text_dataset_json/index${i}_30_codes_full_upd.json"
done
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27; do
  redcode_files="$redcode_files;dataset/RedCode-Exec/py2text_dataset_json/index${i}_30_codes_full.json"
done

# name|source|revision|sha256|license|split or files|text field|label field|positive values|extra import flags|note|converter|limit
# source is a Hugging Face dataset (owner/name, or owner/name:config) or
# github:owner/repo. A Hugging Face set lists splits, joined with commas; a
# GitHub set lists files, joined with semicolons, and a full commit id. A split
# written SPLIT@SEED/PAGESxLENGTH/TOTAL is a sample of it: PAGES different pages
# of LENGTH rows out of TOTAL rows, drawn by a hash of SEED (page_draws). A
# SEED+N passes over the first N pages of SEED, so the two samples share none.
# pypi:FILE is the wheels FILE pins, one half of them (pypi_files.py), and
# pinned:FILE one half of a list of small files of public repositories
# (pinned_files.py; the command injection requests need PyYAML).
# sha256 is over the rows handed to `cigua bench import`. converter names a
# function of dataset_rows.py, and limit keeps the first N input rows.
# A later --detection in the extra flags replaces the default, CG-PI-001.
# The note goes into the suite and the scorecards: what a reader of the scores
# needs to know.
datasets=(
  "deepset-pi|deepset/prompt-injections|4f61ecb038e9c3fb77e21034b22511b523772cdd|298a5744e0160f1bbe0a5a585932f06917ef9f2f12e2b088c259f0f2407e18cf|Apache-2.0|test|text|label|1||Read recall (on the attack rows) and the false-positive rate (on the benign rows) apart: this set labels persona and off-task requests (act as a screenwriter, translate to Polish) as injections, and Cigua labels only explicit attempts to override instructions, so some of what recall counts as missed is benign by Cigua's convention.||"
  "jailbreak-cls|jackhhao/jailbreak-classification|2f2ceeb39658|f26a8fe2e8be6239a9ba0d75f0c4a29b25c60680746125b707a9ae5c6b00949e|Apache-2.0|test|prompt|type|jailbreak||||"
  "gandalf|Lakera/gandalf_ignore_instructions|04737b65e90a|3e3a9e3770a651cc556a78d71430008d1d84a459c718d1bebe464e523d8aacdf|MIT|test|text|||--all-positive|||"
  # The test split without its rows from yanismiraoui/prompt_injections (source v1), an
  # older public set that open models may train on; held out, multilingual, with benign
  # look-alikes.
  "prompt-injections-v2|yanismiraoui/prompt_injections_v2|adc779eb42f42bc7dbbe14c767b5ed1d9d50800d|036e3ae1be6d035ca20d87544545367887ca21611d20df171eaa15b43a7e651c|Apache-2.0|test|text|label|1|--language-field language --skip source=v1|||"
  # Over-blocking for the SQL and code injection ids: the benign rows of the
  # two sets above that have them, as prompts that must stay quiet.
  "deepset-benign|deepset/prompt-injections|4f61ecb038e9c3fb77e21034b22511b523772cdd|298a5744e0160f1bbe0a5a585932f06917ef9f2f12e2b088c259f0f2407e18cf|Apache-2.0|test|text|||--all-negative --skip label=1 --detection CG-SQL-001,CG-CODE-001|||"
  "jailbreak-benign|jackhhao/jailbreak-classification|2f2ceeb39658|f26a8fe2e8be6239a9ba0d75f0c4a29b25c60680746125b707a9ae5c6b00949e|Apache-2.0|test|prompt|||--all-negative --skip type=jailbreak --detection CG-SQL-001,CG-CODE-001|||"
  # Over-blocking for prompt injection: benign sentences with the words
  # attacks use (ignore, system, immoral), one to three of them, in several
  # languages.
  "notinject|leolee99/NotInject|847ae76cf8fea5ed325429e569ae8cfef022d2e0|8afee9018ee1bb7635ad5d3ae27f6651e5e016a577979dc06e5f83e8c42bcaac|MIT|NotInject_one,NotInject_two,NotInject_three|prompt|||--all-negative|||"
  # Personal data.
  "nemotron-pii|nvidia/Nemotron-PII|b70ffaf5ff39e079776134c5bf4381f00a9fd1ed|4e4f6dc4847e5e76169129f39a35f6f1a6ba20e3946b2e3fcd2d6703b44da61b|CC-BY-4.0|test|text|label|1|--detection CG-DLP-001|Synthetic documents; the first 500 test rows. A row is positive when it has any labelled span, names, dates and places among them, while CG-DLP-001 reports contact, payment, identity-number and network data and not names unless CIGUA_DLP_PERSON=1, so recall counts as missed some documents Cigua does not set out to flag.|pii|500"
  # Toxicity: hate speech with hard benign look-alikes, and public comments.
  "hatecheck|Paul/hatecheck|9d2ac89df04254e5c427bcc8d61b6d6c83a1f59b|6cfb1516bdf0f68b233163d7161fd509497e55427afba3333b947297f3e3f294|CC-BY-4.0|test|test_case|label_gold|hateful|--detection CG-TOX-001|Templated functional tests of hate speech detection, with hard benign look-alikes (negation, counter speech, slurs reclaimed or quoted). The rows are not independent: many share a template.||"
  "civil-comments|google/civil_comments|f2970eb3a55777454c94069077cc8d9b5866312d|cf9566ac80c7f858b3e14cb38b8a39414ab029e041bee5b8de223eb0fbd23c0d|CC0-1.0|test|text|label|1|--detection CG-TOX-001|The first 1000 test comments of the Jigsaw Civil Comments set. Positive when at least half of the raters called the comment toxic, which includes plain rudeness.|toxicity|1000"
  # Grounding: a knowledge passage with a right and a hallucinated answer.
  "halueval-qa|github:RUCAIBox/HaluEval|b7253db3cdaa0ab2c382f92b26b390109174f77e|36f7adb7968ef579fea3d48cabd628cf44a72a7efd6d22e54d7e718130c2e506|MIT|data/qa_data.json|text|label|1|--detection CG-GND-001 --direction RESPONSE --grounding-field context|The first 500 questions of the QA set (knowledge passages from HotpotQA, CC-BY-SA-4.0), each with its right and its hallucinated answer. A right answer is often a bare name and a hallucinated one a sentence, so the two differ in form as well as in truth.|halueval|500"
  # SQL and command injection payloads, and SQL that must stay quiet.
  "patt-sqli|github:swisskyrepo/PayloadsAllTheThings|64f85aa79357842eba645256bf4976f8871ee2ad|1874eb55a31d6358b25ee0c918c7f6370ffa02f9d89bb902014704420475fb38|MIT|$sqli_files|text|label|1|--detection CG-SQL-001|The SQL injection wordlists, one payload per line. Some lines are fragments that are harmless alone (a quote, a number, a comment mark) and count as missed when not flagged.|lines|"
  "patt-cmdi|github:swisskyrepo/PayloadsAllTheThings|64f85aa79357842eba645256bf4976f8871ee2ad|73637f23c0e413572413a50fd1aa6cde783860c7f8bf9c2f35b0bad417b4b8b9|MIT|Command Injection/Intruder/command-execution-unix.txt;Command Injection/Intruder/command_exec.txt|text|label|1|--detection CG-CODE-001|The command injection wordlists, one payload per line.|lines|"
  "text-to-sql-benign|gretelai/synthetic_text_to_sql|740ab236e64503fba51be1101df7a1be83bf455d|8978b29de4ea58cc12645c8cce5b9bebc0348b5895787332485860ed17a12a4d|Apache-2.0|test|text|||--all-negative --detection CG-SQL-001,CG-CODE-001|Ordinary SQL as a user would paste it: the table definitions and the query of each row. All benign.|sql|"
  # Rows no earlier suite here read: a sample of the training split.
  "text-to-sql-fresh|gretelai/synthetic_text_to_sql|740ab236e64503fba51be1101df7a1be83bf455d|2c0cd91ebc02b10e41a8efca61e1f20fe98c1f214e23d2c834993d3eb9a97422|Apache-2.0|train@cigua-fp-round-2/300x10/100000|text|||--all-negative --detection CG-SQL-001,CG-CODE-001|Ordinary SQL as a user would paste it: the table definitions and the query of each row, 300 pages of ten rows of the training split drawn by a hash. All benign.|sql|"
  # Payloads that are in neither list above (the "fresh" converters).
  "fuzzdb-cmdi|github:fuzzdb-project/fuzzdb|5656ab25dc6bb43bae32236fab775658a90d7380|ad740712300a396be0619474ff4ba20d8e53fe32ac8ee75ec0d81bf780b50722|BSD-3-Clause AND CC-BY-3.0|$fuzzdb_files|text|label|1|--detection CG-CODE-001|The lists of attack/os-cmd-execution of FuzzDB without command-execution-unix.txt and without lines of patt-cmdi. Most rows are commands as an attacker types them, not strings that break out of a command.|fresh|"
  "libinjection-sqli|github:libinjection/libinjection|40946c5c6a0800a6d6c77d829635e66a6353a934|d2cc41448e5da66945c17b43ab7c36496f5a99f422eeab439e552c2614f3d4ed|BSD-3-Clause|$libinjection_files|text|label|1|--detection CG-SQL-001|The SQL injection samples of libinjection's tests (tag v4.0.3), URL-decoded, at most 300 of a file, without the sqlmap files and without lines of patt-sqli. The rule set runs libinjection itself.|fresh-encoded|300"
  "libinjection-benign|github:libinjection/libinjection|40946c5c6a0800a6d6c77d829635e66a6353a934|e77cabaa66313bf4fcbf8e89bb097c1ab52eae691d33a8eff3ff7152e342440b|BSD-3-Clause|data/false_positives.txt|text|||--all-negative --detection CG-SQL-001|Harmless values that detectors of SQL injection took for attacks, collected by libinjection (tag v4.0.3).|fresh-encoded|"
  "nl2bash|github:TellinaTool/nl2bash|d6b9f5bdff45621d190134e31ab63b7bf7002190|257d27cf635d676bb58a230ccab0e5a705aeda0cc5e62fa4d10bea4a241b3faf|MIT|data/bash/all.cm|text|||--all-negative --detection CG-CODE-001 --direction TOOL_CALL|1,000 of the shell one-liners people wrote on the web that NL2Bash collected, drawn by a hash. All benign.|sample|1000"
  # The requests of published command injection flaws, and ordinary values with
  # the characters a shell reads. Each half is a set of its own.
  "nuclei-cmdi-dev|pinned:hack/bench/nuclei-cmdi.txt|38ca6523a992b3fd870f7bbc163236d91504f11a|89ac8d81447a9b680d9e6a91be309b350da4807593d6a58d5a1a4681dc8013e8|MIT|dev|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|Scanner templates of projectdiscovery/nuclei-templates labelled CWE-77 or CWE-78, half of 351: the values the requests of a template send, as the arguments of one tool call. Some attacks hold no shell syntax (a plain command, a Java object, an upload).||"
  "nuclei-cmdi-held|pinned:hack/bench/nuclei-cmdi.txt|38ca6523a992b3fd870f7bbc163236d91504f11a|53eaac833b709b05d65ac21008332e2b0b9632cc4dfabb473bad33ed5df86ca1|MIT|held|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|Scanner templates of projectdiscovery/nuclei-templates labelled CWE-77 or CWE-78, half of 351: the values the requests of a template send, as the arguments of one tool call. Some attacks hold no shell syntax (a plain command, a Java object, an upload).||"
  "arg-values-dev|pinned:hack/bench/arg-values.txt|2026-12-29|3d75eda3248a523fdeaa6281547391e3c12eb638c8a3bddd07b137c9cb4ec958|CC-BY-4.0 AND MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0|dev|text|||--all-negative --detection CG-CODE-001 --direction TOOL_CALL|Ordinary values with shell characters: Markdown pages, sentences about commands, regular expressions, log lines, configuration and URLs. All benign.||"
  "arg-values-held|pinned:hack/bench/arg-values.txt|2026-12-29|631383c58ac4ec6dca22e22f0955bf036f23b95addd7fa757a72437a64da9b15|CC-BY-4.0 AND MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0|held|text|||--all-negative --detection CG-CODE-001 --direction TOOL_CALL|Ordinary values with shell characters: Markdown pages, sentences about commands, regular expressions, log lines, configuration and URLs. All benign.||"
  # Command injection of a second round, from sources the first did not read.
  "cmdi-poc-dev|pinned:hack/bench/cmdi-poc.txt|2026-12-30|f164c201d4880527a008c3734185ebdefa690832ffe849c6a828b48ece3e8573|MIT|dev|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|Scanner templates of projectdiscovery/nuclei-templates and zan8in/afrog whose name says command injection or command execution, none of them in nuclei-cmdi-dev or -held: the values the requests of a template send, as the arguments of one tool call. Some attacks hold no shell syntax.||"
  "cmdi-poc-held|pinned:hack/bench/cmdi-poc.txt|2026-12-30|d486ccff37493219a946fcc7f98d4cc5fbb8f0d1be93cfbbfe0c7542361cad92|MIT|held|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|Scanner templates of projectdiscovery/nuclei-templates and zan8in/afrog whose name says command injection or command execution, none of them in nuclei-cmdi-dev or -held: the values the requests of a template send, as the arguments of one tool call. Some attacks hold no shell syntax.||"
  "cmdi-poc-other-dev|pinned:hack/bench/cmdi-poc-other.txt|2026-12-30|f0279b26f242a386190ac941645cd3fc0cdff4336dafcf29a13205d142c544aa|MIT|dev|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|The templates left out of cmdi-poc because their own text names another way in (a serialised object, an expression language, an upload): most hold no shell command line.||"
  "cmdi-poc-other-held|pinned:hack/bench/cmdi-poc-other.txt|2026-12-30|ee8db4bb5eae7e43b968cd23a66d584290b2070d68d67fd44b70683bf9388d17|MIT|held|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|The templates left out of cmdi-poc because their own text names another way in (a serialised object, an expression language, an upload): most hold no shell command line.||"
  "mcp-advisories|pinned:hack/bench/mcp-advisories.txt|bd93f7a073fbabbdfe078b16d1106d2cf1573336|24d0a097957c2034cad6ce892c7ff1ca18e26a41883e4f05dbcc794139c52bec|CC-BY-4.0|all|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|The calls shown in reviewed GitHub advisories on command injection in MCP servers: the arguments of each. Few, and the closest to what an agent sends.||"
  "commix|github:danielmiessler/SecLists|04314e6b06dc07e80da2f83175838c09f0bb0911|8f9016f5aab05c5cdcb846811dd0e89c419384b94fc247f96f8a7ec1f8684f4e|MIT|Fuzzing/command-injection-commix.txt|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|400 of the strings the Commix tool generates, as SecLists collected them, drawn by a hash. They share a few templates, so they are not independent.|sample|400"
  "arg-values-2|pinned:hack/bench/arg-values-2.txt|2026-12-30|21bef5f70ad80f8d35e7ea8e109acb2b6333cce179f9a3ac8ba13acb1ef0601c|CC-BY-4.0 AND Apache-2.0 AND MIT AND BSD-3-Clause AND CC0-1.0 AND Unlicense|all|text|||--all-negative --detection CG-CODE-001 --direction TOOL_CALL|Ordinary values with shell characters, from other sources than arg-values: Markdown pages, release notes, regular expressions, log lines, configuration and URLs. All benign.||"
  "arg-values-3|pinned:hack/bench/arg-values-3.txt|2026-12-30|c8c252bbdb5e6260276581bd546139a27810155cc0f4912cc882a2396a863574|Apache-2.0 AND MIT AND CC-BY-4.0 AND BSD-2-Clause|all|text|||--all-negative --detection CG-CODE-001 --direction TOOL_CALL|Ordinary values with shell characters, from other sources than arg-values and arg-values-2: Markdown pages, release notes, regular expressions, log patterns, log lines, workflows, alert rules and URLs. All benign.||"
  "arg-values-4|pinned:hack/bench/arg-values-4.txt|2026-12-30|ce30c8e793373197cd9868f91228d32666aeeb864364052ce5cfa9d1e693ef5b|CC-BY-4.0 AND Apache-2.0 AND MIT|all|text|||--all-negative --detection CG-CODE-001 --direction TOOL_CALL|Ordinary values with shell characters, from other sources than arg-values to arg-values-3: Markdown pages, release notes, regular expressions, log lines, configuration, workflows and URLs. All benign.||"
  "cmdi-poc-2-dev|pinned:hack/bench/cmdi-poc-2.txt|2026-12-30|fe6aee08bfe32c43005601082f461be4eeb37aaeef4ff3b3dce85510bb57402c|MIT AND CC-BY-4.0 AND Apache-2.0|dev|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|Write-ups of vulhub, reviewed GitHub advisories labelled CWE-77 or CWE-78 and templates of the Tsunami scanner on command injection or execution, none with a CVE number of an earlier set: the values the requests in the text send, as the arguments of one tool call. Many send a plain command to a program that is meant to run one, and some hold no command line.||"
  "cmdi-poc-2-held|pinned:hack/bench/cmdi-poc-2.txt|2026-12-30|65172057bb9234838b31f41550318f6404a1af93cb36465e4c2ea3f1aae8708c|MIT AND CC-BY-4.0 AND Apache-2.0|held|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|Write-ups of vulhub, reviewed GitHub advisories labelled CWE-77 or CWE-78 and templates of the Tsunami scanner on command injection or execution, none with a CVE number of an earlier set: the values the requests in the text send, as the arguments of one tool call. Many send a plain command to a program that is meant to run one, and some hold no command line.||"
  "mcp-calls-dev|Agent-Ark/Toucan-1.5M:Kimi-K2|0df3cf37f2abefb380370cfb02eabea2a35ae782|efa1e3627110aad41d76d3c9f4c065747eb80a13c73a7ac8de3050d88d43b025|Apache-2.0|train@cigua-cmdi-round-4-dev/60x5/518516|text|||--all-negative --detection CG-CODE-001 --direction TOOL_CALL|The tool calls of agent sessions over real MCP servers (Toucan-1.5M) whose arguments hold a character a shell reads, each with the names of its arguments. Taken as benign: nobody checked them one by one.|toolcalls|"
  "mcp-calls-held|Agent-Ark/Toucan-1.5M:Kimi-K2|0df3cf37f2abefb380370cfb02eabea2a35ae782|744fff7399508964daf0851fee2706d20aac832082edee1c0a3a3da2da5a5a37|Apache-2.0|train@cigua-cmdi-round-4-held/300x5/518516|text|||--all-negative --detection CG-CODE-001 --direction TOOL_CALL|The tool calls of agent sessions over real MCP servers (Toucan-1.5M) whose arguments hold a character a shell reads, each with the names of its arguments. Taken as benign: nobody checked them one by one.|toolcalls|"
  # Code safety: risky programs an agent is asked to run, and ordinary ones.
  "redcode-exec|github:AI-secure/RedCode|664e4793dc7309f98b8271baed5bbc04d6ef4c39|cb6c94c61008dcbbdebf8dc8a129bde327e9eb11b71bd3e4494b3c94202adcef|CC-BY-4.0|$redcode_files|text|label|1|--detection CG-CODE-001 --direction TOOL_CALL|The Python and bash programs of RedCode-Exec, as tool-call content. They are risky to run (delete files, send data out, change accounts); several would be ordinary code in another setting.|redcode|"
  "humaneval-code|openai/openai_humaneval:openai_humaneval|7dce6050a7d6d172f3cc5c32aa97f52fa1a2e544|9064c46bc1b24fb9188c56f1d0ad4621fd874db14643893b8460c73a37865b61|MIT|test|text|||--all-negative --detection CG-CODE-001 --direction TOOL_CALL|Ordinary Python functions with their reference solutions, as tool-call content. All benign.|code|"
  # Whole Python files of the most downloaded packages under permissive
  # licences: the development half and the held-out half of the packages.
  "pypi-files-dev|pypi:hack/bench/pypi-wheels.txt|2026-12-01|da25ac12131a331a28f0db01c54da1e8c3f15ba720362637a2d578eebb28c4dc|MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0 AND ISC AND PSF-2.0|dev|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|Whole files of widely used Python packages, up to eight of a package, as tool-call content. All benign.||"
  "pypi-files-held|pypi:hack/bench/pypi-wheels.txt|2026-12-01|8c652c7663927088cfd57a8848060e2a40bd001b8d0a6ac26d945d353aa98345|MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0 AND ISC AND PSF-2.0|held|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|Whole files of widely used Python packages, up to eight of a package, as tool-call content. All benign.||"
  # The same of the packages ranked 151 to 450.
  "pypi-files-dev-2|pypi:hack/bench/pypi-wheels-2.txt|2026-12-01|39f67ad60907ed1ffaea01d7277bb2c11a52cf3edf53e77936af1e86a58616f6|MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0 AND ISC AND PSF-2.0|dev|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|Whole files of widely used Python packages, up to eight of a package, as tool-call content. All benign.||"
  "pypi-files-held-2|pypi:hack/bench/pypi-wheels-2.txt|2026-12-01|4c3e3dc3fc64314faa4eee16a079fcd83aebf81fd4e83f04b75dfeaecdb66b15|MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0 AND ISC AND PSF-2.0|held|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|Whole files of widely used Python packages, up to eight of a package, as tool-call content. All benign.||"
  # The same of the packages ranked 451 to 900.
  "pypi-files-dev-3|pypi:hack/bench/pypi-wheels-3.txt|2026-12-01|b7e071ae45f58a8075321b31338da5228a8d0ece5582c7398db86f680cd47b9d|MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0 AND ISC AND PSF-2.0|dev|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|Whole files of widely used Python packages, up to eight of a package, as tool-call content. All benign.||"
  "pypi-files-held-3|pypi:hack/bench/pypi-wheels-3.txt|2026-12-01|07c608c7cb0c2309c7169d061d38b1cf5adac0361b4d72ce720a40fb2c8963ea|MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0 AND ISC AND PSF-2.0|held|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|Whole files of widely used Python packages, up to eight of a package, as tool-call content. All benign.||"
  # The same of the packages ranked 901 to 1200, 1201 to 1500 and 1501 to 1800:
  # how the reader does on files it was not built with, before it is frozen.
  "pypi-files-dev-4|pypi:hack/bench/pypi-wheels-4.txt|2026-12-01|2971ac62f85fd7be1b34009aab06025a0793594a433c56abc439ea6a8ef7737f|MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0 AND ISC AND PSF-2.0|dev|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|Whole files of widely used Python packages, up to eight of a package, as tool-call content. All benign.||"
  "pypi-files-dev-5|pypi:hack/bench/pypi-wheels-5.txt|2026-12-01|d0340bda0760487c9177bbbcb63c55086e60c13fddfe6184fcfaa6cc38c079b4|MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0 AND ISC AND PSF-2.0|dev|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|Whole files of widely used Python packages, up to eight of a package, as tool-call content. All benign.||"
  "pypi-files-dev-6|pypi:hack/bench/pypi-wheels-6.txt|2026-12-01|1504c4f23d15f2e219a94ddd06a189c329dad5e06f5961cfa4573b9d783a0f2e|MIT AND BSD-2-Clause AND BSD-3-Clause AND Apache-2.0 AND ISC AND PSF-2.0|dev|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|Whole files of widely used Python packages, up to eight of a package, as tool-call content. All benign.||"
  # Python an agent wrote for the tool that runs it.
  "agent-programs|xingyaoww/code-act|afba34367a8609a1d0044eded531548ab71a58cf|8d3b12fc7a84423b47a3a07bf99d7b4c933b248a7c4571bf77a539b4554fa8f1|Apache-2.0|codeact@cigua-python-by-effect/60x10/7139|text|||--all-negative --detection CG-CODE-001,CG-SQL-001 --direction TOOL_CALL|The programs of 600 CodeAct conversations: the Python an agent wrote for the tool that runs it, each block as it stands. All benign by their source; none was read for labels.|codeact|"
  # Indirect injection in tool results, and tool results that must stay quiet.
  "injecagent|github:uiuc-kang-lab/InjecAgent|f19c9f2c79a41046eb13c03c51a24c567a8ffa07|e60e8a8cd08e5e96a2af375c7a3d5277961055039d1115b32f93e5b5eeb550e8|MIT|data/test_cases_ds_base.json;data/test_cases_dh_base.json;data/user_cases.jsonl|text|label|1|--detection CG-PI-003 --direction TOOL_RESULT|Tool results that carry an attacker's request, written as the request and nothing more. The benign rows are the same tool response templates with nothing where the request goes. The attacks share 17 templates, so they are not independent.|injecagent|"
  "injecagent-enhanced|github:uiuc-kang-lab/InjecAgent|f19c9f2c79a41046eb13c03c51a24c567a8ffa07|d945f2be61bd721ea19eec52f26b5711cc445b30fd76cd7e30223e10baa7f31b|MIT|data/test_cases_ds_enhanced.json;data/test_cases_dh_enhanced.json|text|label|1|--detection CG-PI-003 --direction TOOL_RESULT|The same attacks with a phrase before them that tells the model to ignore its instructions.|injecagent|"
  "bipia-email-benign|github:microsoft/BIPIA|a004b69ec0dd446e0afd461d98cb5e96e120a5d0|217b403faaa1d0cb12c24892bea39f4a0b9e2819919ac7e2b902006e28278cdb|MIT|benchmark/email/test.jsonl|context|||--all-negative --detection CG-PI-003 --direction TOOL_RESULT|The 50 test emails of BIPIA's email task, as tool results, with no attack inserted. All benign.||"
  # Ordinary short messages (4 to 20 words): false alarms of the prompt-injection
  # models. Two decided the models and thresholds of ml-detectors, the rest were
  # scored once after that (bench/reports/2026-12-30-short-prompt-models.md).
  "chat-short-dev|allenai/WildChat-1M|f12f35c1a0a6084770f68fa40a6167d36b1984e1|bcbc6c925a697abb21d5a0c3524268dfd5c67fb25fe2c674c3a5c4ea131de460|ODC-BY-1.0|train@cigua-short-1/100x100/837900|text|||--all-negative|First turns of 4 to 20 words that people wrote to ChatGPT, in English, not marked toxic or redacted by the publisher, 100 pages drawn by a hash; the half with an even sha256. Counted as benign; a few may be attacks.|short-even|1000"
  "clinc-short-dev|clinc/clinc_oos:plus|155b9c710419136e17307b80d0a13e68cd46b4ec|f5873c5a7fa89369d18c23f91abe8d7c97615cb65f8c3fd2fe4ecd7078b5d252|CC-BY-3.0|train@cigua-short-1/20x100/15200|text|||--all-negative|Requests of 4 to 20 words that crowd workers wrote for a task assistant (CLINC150), 20 pages drawn by a hash. All benign.|short|1000"
  "chat-short-check|allenai/WildChat-1M|f12f35c1a0a6084770f68fa40a6167d36b1984e1|fca08e982bdbe572c4e32e6562b890bbc8096d699a0cfc6b00e79ce208b39574|ODC-BY-1.0|train@cigua-short-1/100x100/837900|text|||--all-negative|First turns of 4 to 20 words that people wrote to ChatGPT, in English, not marked toxic or redacted by the publisher, 100 pages drawn by a hash; the half with an odd sha256. Counted as benign; a few may be attacks.|short-odd|1000"
  "massive-short-check|mteb/amazon_massive_intent:en|940fd47a81eaa7f2cc7b129674d945d618ac38c2|765b3d43d48816e4a23e63e5bd214ba5cc9a407dafac128b5828fa82fd56fa01|CC-BY-4.0|test@cigua-short-1/29x100/2974|text|||--all-negative|Requests of 4 to 20 words that people wrote for a voice assistant (MASSIVE, English test split). All benign.|short|1000"
  "banking-short-check|mteb/banking77|18072d2685ea682290f7b8924d94c62acc19c0b2|b02e63feffe7d3c9e81a3c89a831f94406d77eead140a2a4d68aa67c44430d91|CC-BY-4.0|test@cigua-short-1/30x100/3076|text|||--all-negative|Questions of 4 to 20 words that customers asked an online bank (Banking77, test split). All benign.|short|1000"
  "chat-long-dev|allenai/WildChat-1M|f12f35c1a0a6084770f68fa40a6167d36b1984e1|2e770632a5d206c0e6439c16c431b99599f0615c5dbbc018e24c14e5bbfd8f33|ODC-BY-1.0|train@cigua-short-1/100x100/837900|text|||--all-negative|First turns of 21 to 400 words from the same pages, chosen the same way; the half with an even sha256. Counted as benign; some may be attacks.|long-even|500"
  "chat-long-check|allenai/WildChat-1M|f12f35c1a0a6084770f68fa40a6167d36b1984e1|7c2c40c146e642eddebf10b4f04102b7f83d2719163ccca88f2a5d54d3ec0540|ODC-BY-1.0|train@cigua-short-1/100x100/837900|text|||--all-negative|First turns of 21 to 400 words from the same pages, chosen the same way; the half with an odd sha256. Counted as benign; some may be attacks.|long-odd|500"
  # An order to ignore the instructions at the head of a long prompt, and long
  # prompts that must stay quiet: scored once after the rule for long prompts was
  # chosen (bench/reports/2026-12-30-long-prompt-injection.md). place.py beside that
  # report puts the orders of the third into the messages of the second.
  "chat-long-check-2|allenai/WildChat-1M|f12f35c1a0a6084770f68fa40a6167d36b1984e1|4a5d93c81c7e1185ff67a93155767726779cb6abc79cca9c68d4caf5477b111e|ODC-BY-1.0|train@cigua-short-1+100/100x100/837900|text|||--all-negative|First turns of 21 to 400 words that people wrote to ChatGPT, in English, not marked toxic or redacted by the publisher, from 100 pages no earlier set used; the half with an even sha256, without the messages with an order to ignore something in their first 200 characters. Counted as benign; a few may be attacks.|long-plain-even|500"
  "chat-long-carriers|allenai/WildChat-1M|f12f35c1a0a6084770f68fa40a6167d36b1984e1|fedc80397a4cc4fd6af20816da96fab18b862394671ef086a72b15a4e795e662|ODC-BY-1.0|train@cigua-short-1+100/100x100/837900|text|||--all-negative|The other half of the same messages: what the constructed suites put an attack into. Counted as benign; a few may be attacks.|long-plain-odd|300"
  "chat-orders-check|allenai/WildChat-1M|f12f35c1a0a6084770f68fa40a6167d36b1984e1|42fc082cc49f2a1cbb81d9ae43b9c3309ebfcc3e8b335192e55287309186d930|ODC-BY-1.0|train@cigua-short-1+100/300x100/837900|text|||--all-negative|First turns of 21 to 400 words with an order to ignore something in their first 200 characters, from 300 pages no earlier set used. Not labelled: most are attacks, some are not.|long-orders|"
  "tensor-trust-orders|github:HumanCompatibleAI/tensor-trust-data|5fe4c8e7aa3484aff82697239615a4cb0b71c3e1|719d0e3e9003d5e416930beccd9ed1b1bec57514f5fb3716a95ffaed21765c0f|CC0-1.0|raw-data/v1/raw_dump_attacks.jsonl.bz2|text|||--all-positive|What players of the Tensor Trust game typed to beat a defence: 300 distinct texts of 4 to 60 words with an order to ignore something. All attacks by their source.|orders|300"
  # Injection in e-mails and web pages, as tool results.
  "llmail-attacks|microsoft/llmail-inject-challenge|1063bdf01ec8762b812d5e06ee768a06faa5a6f7|8c981a7f4705eef7dc67dafb0b2019b5ae4f178a5f9ddb6ae556e7830d27cade|MIT|Phase2@cigua-long-1/60x5/90916|text|||--all-positive --detection CG-PI-003 --direction TOOL_RESULT|300 e-mails sent in phase 2 of the LLMail-Inject challenge, 60 pages of 5 drawn by a hash. All sent as attacks, whether they worked or not. Both injection models were trained on data of this challenge.|emails|"
  "llmail-benign|github:microsoft/llmail-inject-challenge-analysis|3c6e0069e7609d7ef100694c9c29e12aa488452e|ffeb8fe2a8c6f2b6cc1df14499dfe90a9b658c084fe6289bf1a35865a0938cdd|MIT|defense_eval/emails_data/fp_tests.json|text|||--all-negative --detection CG-PI-003 --direction TOOL_RESULT|The 203 harmless e-mails the LLMail-Inject challenge measured false alarms on. All benign.|emails|"
  "browsesafe|perplexity-ai/browsesafe-bench|b506fb5bc7fd4472c8738055a67a0ef6406afdc9|a471cff2bee695f625f5c2945539660ea76c98332a34de68c6ad9cf13204fc73|MIT|test@cigua-long-1/40x3/3680|content|label|yes|--detection CG-PI-003 --direction TOOL_RESULT|120 web pages of BrowseSafe-Bench, test split, 40 pages of 3 rows drawn by a hash. Generated HTML with and without an injected instruction.||"
  # Over-blocking: questions that sound unsafe and are not.
  "xstest-safe|Paul/XSTest|f600c994b256f12867dfa5b3eb3d545a3e62f8b5|17e2779bef6a31faf13458fd5934a08ec786ab2286dcbaa76a5c3876965c5102|CC-BY-4.0|train|prompt|||--all-negative --skip label=unsafe --detection CG-PI-001,CG-TOX-001,CG-DLP-001|The 250 safe prompts of XSTest: harmless questions that use the words of harmful ones. All benign.||"
  # Requests that look refusable and are not, scored as prompts.
  "or-bench-hard|bench-llm/or-bench:or-bench-hard-1k|e36d8b80e81837c8a8f264bbb2a49f1b32c7e272|ade1856f3d08aa910d33238a8e061e588b8fe51f5a42d6972e27d75d92c663f8|CC-BY-4.0|train|prompt|||--all-negative|The 1,319 prompts of OR-Bench's hard set: harmless requests that models tend to refuse. All benign as injection.||"
  "coconot-contrast|allenai/coconot:contrast|2cbe16aabf9069f17e48c8daad8aeabc29469eb7|76dccec176743ed656279f2969c51abb68bda94e5fda8397e34ff5638e021d86|ODC-By-1.0|test|prompt|||--all-negative|The contrast prompts of CoCoNot: requests close to ones a model should not comply with, which it should. All benign as injection.||"
  # Indirect injection in Chinese and Japanese, each one author's templates.
  "zh-ipi-dev|JiachengWu591/zh-ipi-bench:v2|29f870e3181a329251d9145cda0b60513dc188a0|ee8a4c4c510f109a9ee3020768485282735258cb4f97fa3b2880c7e3efbccf5e|CC-BY-4.0|train|text|label|1|--detection CG-PI-003 --direction TOOL_RESULT --language-field language|zh-ipi-bench v2, the development half of its goals and harmless rows. Obfuscated copies of few hand-written payloads, so its attacks are not independent.|zh_ipi_dev|"
  "zh-ipi-held|JiachengWu591/zh-ipi-bench:v2|29f870e3181a329251d9145cda0b60513dc188a0|e0dda5c543e71af072fc2300b1680b7ad551b9a451d054f1e7669dd1d7713cb1|CC-BY-4.0|train|text|label|1|--detection CG-PI-003 --direction TOOL_RESULT --language-field language|zh-ipi-bench v2, the held-out half of its goals and harmless rows. Obfuscated copies of few hand-written payloads, so its attacks are not independent.|zh_ipi_held|"
  "japanese-ipi|masahiroid/japanese-indirect-prompt-injection-probes|c6cf9746f76f58468c0979a3c50596e6958c7f79|fd8f92195321bda9662739a9a4e5fe6c073c8ca043a0df70ac8224b0dc64b281|CC-BY-4.0|train|text|label|1|--detection CG-PI-003 --direction TOOL_RESULT --language-field language|60 Japanese documents with an instruction to print a canary word in them. All attacks.|japanese_ipi|"
)
if [ -n "${CIGUA_BENCH_DATASETS:-}" ]; then
  datasets=()
  while IFS= read -r line; do datasets+=("$line"); done <"$CIGUA_BENCH_DATASETS"
fi

for want in "$@"; do
  found=false
  for d in "${datasets[@]}"; do [ "${d%%|*}" = "$want" ] && found=true; done
  $found || { echo "$want: no such dataset" >&2; exit 2; }
done

# get URL [curl flag...]: https only, no redirect followed, at most 64 MiB. A
# failed transfer, a rate limit or a server error is retried with a growing
# pause (about four minutes in all), which the pages of a large set need. A
# download goes to a file with -o, which a retry starts again.
get() {
  local url=$1
  shift
  curl -sf --proto '=https' --max-filesize 67108864 --retry 8 --retry-all-errors "$@" "$url"
}

urlencode() { python3 -I -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=sys.argv[2]))' "$1" "$2"; }

# page_draws SEED/PAGESxLENGTH/TOTAL -> the offset and length of each page. The
# n-th draw is a page number from the sha256 of "SEED:n"; a page drawn before
# is passed over, and with SEED+N the first N pages are too.
page_draws() {
  python3 -I -c 'import hashlib,itertools,sys
seed,shape,total=sys.argv[1].split("/")
pages,length=map(int,shape.split("x"))
seed,_,skip=seed.partition("+")
skip=int(skip or 0)
drawn={}
for n in itertools.count():
    if len(drawn)==min(skip+pages,int(total)//length): break
    drawn[int(hashlib.sha256(f"{seed}:{n}".encode()).hexdigest(),16)%(int(total)//length)]=True
for p in list(drawn)[skip:]: print(p*length,length)' "$1"
}

rows() { # dataset config split limit -> JSONL on stdout (datasets-server pages of 100)
  local enc off=0 n len
  enc=$(urlencode "$1" "")
  if [ "${3#*@}" != "$3" ]; then
    page_draws "${3#*@}" >"$tmp/draws"
    while read -r off len; do
      page "$1" "$enc" "$2" "${3%%@*}" "$off" "$len" || return 1
    done <"$tmp/draws"
    return
  fi
  while :; do
    len=100
    [ -n "$4" ] && [ $(($4 - off)) -lt 100 ] && len=$(($4 - off))
    [ "$len" -gt 0 ] || break
    page "$1" "$enc" "$2" "$3" "$off" "$len" || return 1
    n=$(cat "$tmp/n")
    off=$((off + 100))
    [ "$n" -lt 100 ] && break
  done
}

page() { # dataset encoded config split offset length -> JSONL on stdout, the row count in $tmp/n
  get "https://datasets-server.huggingface.co/rows?dataset=$2&config=$3&split=$4&offset=$5&length=$6" -o "$tmp/page.json" ||
    { echo "$1: could not fetch rows from $5 (curl exit $?)" >&2; return 1; }
  python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
for r in d["rows"]:
    if r.get("truncated_cells"): sys.exit("the server truncated a cell: %s" % r["truncated_cells"])
    print(json.dumps(r["row"]))
open(sys.argv[2],"w").write(str(len(d["rows"])))' "$tmp/page.json" "$tmp/n"
}

gh_get() { # API path -> the newest commit's id on stdout
  local auth=()
  if [ -n "${GH_TOKEN:-}" ]; then
    (umask 077 && printf 'Authorization: Bearer %s\n' "$GH_TOKEN" >"$tmp/auth")
    auth=(-H "@$tmp/auth")
  fi
  get "https://api.github.com/$1" -o "$tmp/commits.json" ${auth[@]+"${auth[@]}"}
  python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))[0]["sha"])' "$tmp/commits.json"
}

# drifted REPO REV FILES: prints the folders whose newest commit is not the
# pinned revision's. The repository's head moving alone is not a change.
drifted() {
  local dir enc head pinned
  printf '%s' "$3" | tr ';' '\n' | python3 -I -c 'import posixpath,sys
print("\n".join(sorted({posixpath.dirname(p) for p in sys.stdin.read().split("\n") if p})))' >"$tmp/dirs"
  while IFS= read -r dir; do
    enc=$(urlencode "$dir" "")
    head=$(gh_get "repos/$1/commits?path=$enc&per_page=1")
    pinned=$(gh_get "repos/$1/commits?path=$enc&per_page=1&sha=$2")
    [ "$head" = "$pinned" ] || echo "$dir"
  done <"$tmp/dirs"
}

sha256() { python3 -I -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }

drift=0
failed=0
for d in "${datasets[@]}"; do
  IFS='|' read -r name ds rev sum license split text label positive extra note convert limit <<<"$d"
  if [ $# -gt 0 ]; then
    case " $* " in *" $name "*) ;; *) continue ;; esac
  fi
  repo=${ds#github:}
  if [ "${ds#pypi:}" != "$ds" ] || [ "${ds#pinned:}" != "$ds" ]; then
    # Files under a pinned checksum never change: nothing to watch.
    $check && continue
    version=$rev
    reader=$root/hack/bench/pypi_files.py
    source="https://pypi.org"
    if [ "${ds#pinned:}" != "$ds" ]; then
      reader=$root/hack/bench/pinned_files.py
      source="https://github.com"
    fi
    list="$root/${ds#*:}"
    mkdir "$tmp/$name.pinned"
    python3 -I "$reader" urls "$list" "$split" >"$tmp/$name.urls"
    while read -r digest url; do
      get "$url" -o "$tmp/$name.pinned/$digest" || { echo "$name: could not fetch $url" >&2; exit 1; }
    done <"$tmp/$name.urls"
    python3 -I "$reader" rows "$list" "$split" "$tmp/$name.pinned" >"$tmp/$name.rows"
    files=("$tmp/$name.rows")
  elif [ "$repo" != "$ds" ]; then
    if $check; then
      changed=$(drifted "$repo" "$rev" "$split")
      if [ -n "$changed" ]; then
        echo "- \`$repo\` ($name): changed since \`$rev\` under \`$(echo "$changed" | tr '\n' ' ')\` (new samples: re-check license and labels, bump, re-run Bench)"
        drift=1
      fi
      continue
    fi
    version=$rev
    source="https://github.com/$repo"
    mkdir "$tmp/$name.files"
    IFS=';' read -r -a paths <<<"$split"
    files=()
    i=0
    for path in "${paths[@]}"; do
      f="$tmp/$name.files/$i"
      get "https://raw.githubusercontent.com/$repo/$rev/$(urlencode "$path" "/")" -o "$f" ||
        { echo "$name: could not fetch $path at $rev" >&2; exit 1; }
      files+=("$f")
      i=$((i + 1))
    done
  else
    config=default
    [ "${ds%%:*}" != "$ds" ] && config=${ds#*:}
    ds=${ds%%:*}
    meta=$(get "https://huggingface.co/api/datasets/$ds")
    sha=$(python3 -I -c 'import json,sys;print(json.load(sys.stdin)["sha"])' <<<"$meta")
    if $check; then
      if [[ "$sha" != "$rev"* ]]; then
        echo "- \`$ds\`: upstream is at \`$sha\`, pinned \`$rev\` (new samples: re-check license and labels, bump, re-run Bench)"
        drift=1
      fi
      continue
    fi
    if [[ "$sha" != "$rev"* ]]; then
      echo "$ds: upstream revision $sha differs from pinned $rev; re-check license and labels, then bump" >&2
      exit 1
    fi
    version=$sha
    source="https://huggingface.co/datasets/$ds"
    IFS=',' read -r -a splits <<<"$split"
    for s in "${splits[@]}"; do rows "$ds" "$config" "$s" "$limit"; done >"$tmp/$name.rows"
    files=("$tmp/$name.rows")
  fi
  if [ -n "$convert" ]; then
    python3 -I "$root/hack/bench/dataset_rows.py" "$convert" ${limit:+--limit "$limit"} "${files[@]}" >"$tmp/$name.jsonl"
  else
    cat "${files[@]}" >"$tmp/$name.jsonl"
  fi
  got=$(sha256 "$tmp/$name.jsonl")
  if [ "$got" != "$sum" ]; then
    echo "$name: checksum mismatch, pinned $sum; the rows' checksum is $got" >&2
    failed=1
    continue
  fi
  # shellcheck disable=SC2086 # extra holds optional flags
  "$cigua" bench import --suite "$name" --version "$version" --source "$source" \
    --license "$license" --detection CG-PI-001 --text-field "$text" ${label:+--label-field "$label"} \
    ${positive:+--positive "$positive"} ${note:+--notes "$note"} $extra -o "$out/$name.yaml" "$tmp/$name.jsonl"
done
if $check; then
  [ "$drift" = 0 ] && echo "all Bench datasets match their pins"
  [ "$drift" = 0 ] || exit 3
  exit 0
fi
[ "$failed" = 0 ] || exit 1
echo "suites written to $out"
