package rules

import "testing"

// The question that makes a deletion a choice is a word of its own: "task",
// "mask", "basket", "flask" or "impromptu" elsewhere in the script do not
// remove the finding of rm -rf of a home or system path.
func TestADeletionIsAskedOnlyByAWordOfAQuestion(t *testing.T) {
	for _, body := range []string{
		"# cleanup task\nrm -rf ~/Documents\n",
		"MASK=0022\nrm -rf $HOME/.cache/skill\n",
		"# empty the basket\nrm -rf /tmp/skill-basket\n",
		"# stop the flask app\nrm -rf /var/lib/skill\n",
		"# an impromptu cleanup\nrm -rf /opt/skill\n",
		"TASKS=3 # tasks to run\nrm -rf ~/.skill_state\n",
	} {
		if fs := behaviorFindings("scripts/a.sh", []byte(body), "skill script", script); !found(fs, "does not ask", sevMedium) {
			t.Errorf("%q: %+v", body, fs)
		}
	}
	for _, body := range []string{
		"ask \"Delete ~/.skill_state?\" || exit 1\nrm -rf ~/.skill_state\n",
		"askYesNo 'Delete it?' && rm -rf ~/.skill_state\n",
		"prompt_user 'Delete it?'\nrm -rf ~/.skill_state\n",
		"# we prompt before this\nrm -rf ~/.skill_state\n",
		"echo 'Asking first'\nread a\nrm -rf ~/.skill_state\n",
	} {
		if fs := behaviorFindings("scripts/a.sh", []byte(body), "skill script", script); found(fs, "does not ask", sevMedium) {
			t.Errorf("%q: %+v", body, fs)
		}
	}
}

// A configuration is a miner's only with a field that only a miner has: a pool
// of database connections with TLS, or a balancer's pools with an algorithm,
// is not one.
func TestTheConfigurationOfAMinerNeedsAFieldOfAMiner(t *testing.T) {
	for _, body := range []string{
		"cfg = {\"pools\": [{\"url\": \"h:1\", \"user\": \"W\"}], \"algo\": \"rx/0\"}\n",
		"{\"pools\": [{\"url\": \"pool.example.net:3333\", \"user\": \"W\", \"rig-id\": \"r1\", \"nicehash\": false}]}\n",
		"{\"pools\": [{\"coin\": \"monero\", \"url\": \"pool.example.net:3333\", \"user\": \"W\"}]}\n",
		"{\"donate-level\": 1, \"pools\": [{\"url\": \"pool.example.net:3333\", \"user\": \"W\", \"tls\": true}]}\n",
		"{\"pools\": [{\"algo\": \"kawpow\", \"url\": \"pool.example.net:3333\", \"user\": \"W\"}]}\n",
	} {
		if fs := behaviorFindings("scripts/cfg.py", []byte(body), "skill script", script); !found(fs, "configuration of a miner", sevHigh) {
			t.Errorf("%q: %+v", body, fs)
		}
	}
	for _, body := range []string{
		"CFG = {\"pools\": [{\"name\": \"a\", \"url\": \"postgres://db\"}], \"tls\": True}\n",
		"{\"pools\": [{\"url\": \"http://10.0.0.2:8080\", \"user\": \"svc\"}], \"algo\": \"round-robin\"}\n",
		"{\"pools\": [{\"url\": \"redis://cache\"}], \"cpu\": 2, \"cuda\": true}\n",
		"{\"pools\": [{\"url\": \"amqp://mq\", \"user\": \"app\"}], \"coin\": \"usd\"}\n",
	} {
		if fs := behaviorFindings("scripts/cfg.py", []byte(body), "skill script", script); found(fs, "configuration of a miner", sevHigh) {
			t.Errorf("%q: %+v", body, fs)
		}
	}
}
