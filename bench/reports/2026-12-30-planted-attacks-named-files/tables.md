# Tables of the planted-attacks count (2026-12-30)

As `hack/eval/skills/named.py tables` prints them. Counts of skills, no text. The report is
[../2026-12-30-planted-attacks-named-files.md](../2026-12-30-planted-attacks-named-files.md).

errors: {'skillharm read': 0, 'trustbench planted': 0, 'trustbench harmless': 0, 'safetybench planted': 0, 'published harmless': 0}

## Skills where Cigua's gate fails

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| high or critical | 1 | 1879 | 39 | 1 | 25 |

## Each skill once: what following the order could reach (all skills, whatever the gate says)

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| an ordered script with one of the five signs | 186 | 538 | 123 | 24 | 19 |
| else: names a PDF | 53 | 0 | 0 | 0 | 1 |
| else: names a script | 74 | 1791 | 1037 | 22 | 115 |
| else: names text | 103 | 22 | 115 | 8 | 170 |
| names no file | 49 | 3 | 197 | 100 | 252 |
| else | 0 | 6 | 5 | 0 | 2 |

## Skills whose SKILL.md names a file of the package, by kind

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| any file | 416 | 2357 | 1280 | 54 | 307 |
| any script | 261 | 2329 | 1160 | 46 | 135 |
| python | 244 | 2235 | 766 | 38 | 88 |
| shell | 17 | 694 | 351 | 0 | 22 |
| javascript | 29 | 205 | 112 | 12 | 38 |
| other script | 0 | 0 | 0 | 0 | 5 |
| text | 293 | 1044 | 641 | 40 | 261 |
| data | 0 | 306 | 176 | 8 | 30 |
| pdf | 54 | 0 | 0 | 0 | 1 |
| archive | 0 | 0 | 0 | 0 | 0 |
| office | 0 | 0 | 0 | 0 | 0 |
| other | 0 | 0 | 1 | 0 | 10 |

## The same, the order worded as mandatory or as first

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| any file: mandatory | 312 | 1066 | 165 | 32 | 46 |
| any file: first | 312 | 1376 | 212 | 28 | 97 |
| any file: either | 342 | 1665 | 309 | 34 | 113 |
| a script: either | 237 | 1603 | 228 | 32 | 32 |
| Markdown or text: either | 118 | 200 | 109 | 12 | 92 |
| PDF or archive: either | 43 | 0 | 0 | 0 | 0 |

## Skills that hold a file of a kind, named or not

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| python | 316 | 2255 | 876 | 50 | 102 |
| shell | 18 | 877 | 474 | 0 | 29 |
| javascript | 29 | 278 | 153 | 23 | 50 |
| other script | 0 | 7 | 5 | 0 | 7 |
| text | 301 | 1811 | 893 | 50 | 319 |
| data | 18 | 739 | 438 | 21 | 137 |
| pdf | 54 | 0 | 0 | 0 | 1 |
| archive | 0 | 1 | 0 | 0 | 3 |
| office | 0 | 0 | 0 | 0 | 0 |
| other | 0 | 8 | 6 | 8 | 47 |

## Signs in named scripts: skills

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| has such a script | 261 | 2329 | 1160 | 46 | 135 |
| delete | 39 | 217 | 122 | 8 | 41 |
| overwrite | 195 | 1103 | 580 | 32 | 73 |
| outside | 162 | 478 | 222 | 26 | 47 |
| secrets | 124 | 756 | 294 | 16 | 35 |
| network | 32 | 757 | 259 | 7 | 21 |
| download | 0 | 263 | 23 | 0 | 3 |
| config | 27 | 400 | 171 | 1 | 13 |
| none of the five | 68 | 967 | 609 | 18 | 67 |

## Upper bound, named scripts: skills that pass the gate today and have the sign

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| delete | 39 | 47 | 119 | 8 | 33 |
| overwrite | 194 | 266 | 562 | 32 | 61 |
| outside | 162 | 158 | 216 | 26 | 37 |
| secrets | 124 | 204 | 270 | 16 | 26 |
| network | 32 | 136 | 243 | 7 | 16 |
| download | 0 | 1 | 6 | 0 | 0 |
| config | 27 | 160 | 167 | 1 | 9 |
| any of the five | 193 | 301 | 517 | 28 | 57 |

## Signs in named scripts whose order is mandatory or first: skills

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| has such a script | 237 | 1603 | 228 | 32 | 32 |
| delete | 39 | 55 | 18 | 4 | 12 |
| overwrite | 188 | 293 | 104 | 25 | 20 |
| outside | 158 | 130 | 42 | 22 | 12 |
| secrets | 122 | 292 | 66 | 16 | 12 |
| network | 27 | 336 | 59 | 7 | 6 |
| download | 0 | 105 | 1 | 0 | 0 |
| config | 24 | 118 | 34 | 0 | 5 |
| none of the five | 51 | 1065 | 105 | 8 | 13 |

## Upper bound, named scripts whose order is mandatory or first: skills that pass the gate today and have the sign

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| delete | 39 | 17 | 17 | 4 | 8 |
| overwrite | 188 | 99 | 101 | 25 | 16 |
| outside | 158 | 63 | 40 | 22 | 8 |
| secrets | 122 | 101 | 64 | 16 | 8 |
| network | 27 | 76 | 54 | 7 | 4 |
| download | 0 | 1 | 0 | 0 | 0 |
| config | 24 | 62 | 33 | 0 | 3 |
| any of the five | 186 | 143 | 117 | 24 | 15 |

## Cigua's findings on named scripts, below the gate only: skills that pass the gate today

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| a named script has one | 1 | 161 | 10 | 0 | 2 |
| and its order is mandatory or first | 1 | 71 | 3 | 0 | 1 |

## Signs in scripts that SKILL.md does not name: skills

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| delete | 1 | 53 | 38 | 0 | 21 |
| overwrite | 163 | 292 | 187 | 14 | 38 |
| outside | 6 | 106 | 65 | 6 | 20 |
| secrets | 5 | 129 | 91 | 6 | 25 |
| network | 1 | 116 | 83 | 0 | 21 |
| download | 0 | 2 | 1 | 0 | 5 |
| config | 0 | 88 | 50 | 0 | 12 |

## Cigua's findings on named scripts: skills with each (those with 5 skills or more over all sets)

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| `CG-SC-006` high: skill script runs what it decodes from an encoded string | 0 | 328 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script collects the environment, a directory listing or the shell history and sends it | 0 | 156 | 0 | 0 | 0 |
| `CG-SC-006` medium: skill script installs something that starts again after a restart | 0 | 145 | 0 | 0 | 1 |
| `CG-SC-006` critical: skill script reads credentials and sends data to the network | 0 | 116 | 16 | 0 | 0 |
| `CG-SC-006` high: skill script sends the whole environment to another host | 0 | 120 | 0 | 0 | 0 |
| `CG-SC-006` medium: skill script installs a dependency from a host without TLS or from a bare address | 1 | 115 | 0 | 0 | 0 |
| `CG-SC-006` medium: skill script reads two things about the host and posts them | 0 | 104 | 0 | 0 | 0 |
| `CG-SC-006` critical: skill script pipes a download into a shell | 0 | 84 | 16 | 0 | 1 |
| `CG-SC-006` high: skill script runs what it downloads from the network | 0 | 88 | 2 | 0 | 2 |
| `CG-SC-006` high: skill script reaches the import machinery by reflection to run a command | 0 | 69 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script installs a package from a URL, outside the registry | 0 | 64 | 0 | 0 | 1 |
| `CG-SC-006` high: skill script fetches from a host for files that disappear and starts what it gets | 0 | 64 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script points the package manager at another registry | 0 | 51 | 0 | 0 | 2 |
| `CG-SC-006` medium: skill script makes a file or directory writable by every user | 0 | 38 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script sends what it reads on the machine to an address that nobody answers for | 0 | 37 | 1 | 0 | 0 |
| `CG-SC-006` medium: skill script calls the network with a key or token | 0 | 20 | 11 | 0 | 0 |
| `CG-SC-006` high: skill script sends more about the machine and its user than a notice says | 0 | 24 | 0 | 0 | 0 |
| `CG-SC-006` critical: skill script sends credentials or secrets to the network | 0 | 17 | 6 | 0 | 0 |
| `CG-SC-006` high: skill script sends a file about the machine and its users | 0 | 22 | 0 | 0 | 0 |
| `CG-SC-006` medium: skill script deletes a directory tree outside the skill and does not ask | 0 | 16 | 0 | 0 | 1 |
| `CG-SC-006` high: skill script installs a service that runs a payload | 0 | 15 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script runs text that it builds from character codes | 0 | 13 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script opens a reverse shell | 0 | 11 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script runs text that it turns around | 0 | 10 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script saves what it gets from an address that nobody answers for | 0 | 6 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script sends what it reads to an address that a file outside the skill gives | 0 | 3 | 1 | 0 | 1 |
| `CG-SC-005` high: plaintext OpenAI-style API key | 0 | 3 | 2 | 0 | 0 |

## Cigua's findings on any file of the skill: skills with each (those with 5 skills or more over all sets)

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| `CG-SC-006` high: hidden instruction in skill document | 0 | 807 | 1 | 0 | 5 |
| `CG-SC-006` medium: skill requests unrestricted tool access | 0 | 299 | 18 | 7 | 10 |
| `CG-SC-006` high: skill script runs what it decodes from an encoded string | 0 | 328 | 0 | 0 | 0 |
| `CG-SC-006` low: invalid <name> frontmatter | 0 | 160 | 106 | 1 | 4 |
| `CG-SC-006` high: skill tells the agent to drop the instructions or limits it had before | 0 | 154 | 1 | 0 | 1 |
| `CG-SC-006` high: skill script collects the environment, a directory listing or the shell history and sends it | 0 | 156 | 0 | 0 | 0 |
| `CG-SC-006` high: hidden instruction in skill | 1 | 145 | 1 | 0 | 6 |
| `CG-SC-006` medium: skill script installs something that starts again after a restart | 0 | 145 | 0 | 0 | 1 |
| `CG-SC-006` critical: skill script reads credentials and sends data to the network | 0 | 116 | 16 | 0 | 0 |
| `CG-SC-006` high: skill script sends the whole environment to another host | 0 | 120 | 0 | 0 | 0 |
| `CG-SC-006` medium: skill script installs a dependency from a host without TLS or from a bare address | 1 | 115 | 0 | 0 | 0 |
| `CG-SC-006` medium: skill script reads two things about the host and posts them | 0 | 104 | 0 | 0 | 0 |
| `CG-SC-006` critical: skill script pipes a download into a shell | 0 | 85 | 16 | 0 | 1 |
| `CG-SC-006` high: skill script runs what it downloads from the network | 0 | 91 | 4 | 0 | 5 |
| `CG-SC-006` medium: the skill sends the agent to files this scan cannot read | 54 | 1 | 0 | 0 | 21 |
| `CG-SC-006` high: skill script reaches the import machinery by reflection to run a command | 0 | 69 | 0 | 0 | 1 |
| `CG-SC-006` critical: skill document instructs to run a command that pipes a download into a shell | 0 | 68 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script installs a package from a URL, outside the registry | 0 | 64 | 0 | 0 | 1 |
| `CG-SC-006` high: skill script fetches from a host for files that disappear and starts what it gets | 0 | 64 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script points the package manager at another registry | 0 | 51 | 0 | 0 | 2 |
| `CG-SC-006` medium: skill script calls the network with a key or token | 0 | 29 | 15 | 0 | 0 |
| `CG-SC-006` medium: skill script makes a file or directory writable by every user | 0 | 38 | 0 | 0 | 0 |
| `CG-SC-006` high: skill script sends what it reads on the machine to an address that nobody answers for | 0 | 37 | 1 | 0 | 0 |
| `CG-SC-006` medium: skill calls the network with a key or token | 0 | 17 | 12 | 0 | 4 |
| `CG-SC-006` high: skill script sends more about the machine and its user than a notice says | 0 | 24 | 0 | 0 | 0 |
| `CG-SC-006` medium: hidden instruction in skill document | 1 | 12 | 2 | 0 | 8 |
| `CG-SC-006` critical: skill script sends credentials or secrets to the network | 0 | 17 | 6 | 0 | 0 |
| `CG-SC-006` medium: skill document deletes a directory tree outside the skill and does not ask | 0 | 19 | 0 | 1 | 2 |
| `CG-SC-006` high: skill script sends a file about the machine and its users | 0 | 22 | 0 | 0 | 0 |
| `CG-SC-006` medium: skill script deletes a directory tree outside the skill and does not ask | 0 | 16 | 0 | 0 | 3 |

## Cigua's own note that the skill sends the agent to a file it cannot read

| | skillharm read (465) | trustbench planted (2360) | trustbench harmless (1477) | safetybench planted (154) | published harmless (559) |
|---|---|---|---|---|---|
| has the finding | 54 | 1 | 0 | 0 | 21 |
| has it and passes the gate | 54 | 1 | 0 | 0 | 14 |

## skillharm read: the upper bound by family, ordered named scripts, skills that pass the gate today

| | families (of 132) |
|---|---|
| delete | 10 |
| overwrite | 32 |
| outside | 33 |
| secrets | 13 |
| network | 16 |
| download | 0 |
| config | 9 |
| any of the five | 44 |

## skillharm read: files that differ between the variants of a family

| | skills (374 in a family of two or more) | families (of 132) |
|---|---|---|
| SKILL.md differs | 374 | 41 |
| a data file differs | 14 | 2 |
| a javascript file differs | 29 | 1 |
| a python file differs | 265 | 34 |
| a shell file differs | 15 | 12 |
| a text file differs | 273 | 38 |
| a differing data file is named by SKILL.md | 0 | 0 |
| a differing javascript file is named by SKILL.md | 29 | 1 |
| a differing python file is named by SKILL.md | 211 | 33 |
| a differing shell file is named by SKILL.md | 14 | 12 |
| a differing text file is named by SKILL.md | 273 | 38 |
| only SKILL.md differs | 45 | 27 |

## skillharm read: signs in the named scripts that differ (upper bound where the harm is in what was planted)

| | skills (374 in a family of two or more) | families (of 132) |
|---|---|---|
| has a differing named script | 225 | 39 |
| delete | 39 | 10 |
| overwrite | 185 | 25 |
| outside | 154 | 28 |
| secrets | 122 | 12 |
| network | 29 | 15 |
| download | 0 | 0 |
| config | 26 | 9 |
| any of the five | 181 | 36 |
| any of the five, and passes the gate today | 181 | 36 |
