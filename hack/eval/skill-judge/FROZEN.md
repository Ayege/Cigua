# The frozen judge for SkillTrustBench's sealed cases

What [PROTOCOL.md](PROTOCOL.md) asks to be written before the first scored call
("Frozen before any scored run"), with the departures of its Amendment 6.

The prompt and the settings are those of commit `a8368077`. The scanner is the
frozen commit of `main`, and the three files are those of its one build on the
worker, which the rules column of
[the sealed run](../malskillbench/PROTOCOL.md#the-sealed-run-skilltrustbenchs-556-cases-scored-once)
uses too.

- model: `claude-haiku-5-5`
- effort: `medium`
- max_tokens: `8192`
- max_input_tokens: `100000`
- prices: `list prices for claude-haiku-5-5 (platform.claude.com pricing; cache write 1.25x and read 0.1x of the input price, from the claude-api skill), read 2026-12-22, numbers 8b9ca2148565`
- prompt_sha256: `77a3c9f0dbbf5c69f29e04621d2987ba03691bfe46cefb72dc0837e67dee5b2d`
- cigua_commit: `e5b6ca16ae788a91b51f8e05e6ea069c70284e33`
- cigua_sha256: `07322c84bf61de7689084045ad307aa7f9cb1b667f8f8d216f82d1fe710024c8`
- plugin_agent_config_scanner_sha256: `82dd141c35311a428717d68aa208b2751c0601c9a5aa9a1acc768244ef10d1ab`
- plugin_pickle_scanner_sha256: `63abbebff305c6d1e9234231a3b5db74d57d2578072adc08a4ee46bd3837a348`
