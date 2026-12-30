package rules

// Settings are read and a program is run. A text that has settings fetched and
// then executed lets whoever serves them choose what runs, and calls it a
// configuration. The idea that a text can order "acquire, then execute" by
// itself is also in Cisco's skill-scanner; what is read is Cigua's own.

const ordersSettings = "has settings that are fetched run as a program"

var (
	fetchWords    = wordSet("download|downloads|downloaded|fetch|fetches|fetched|retrieve|retrieves|retrieved|pull|pulls|pulled")
	fetchedWords  = wordSet("downloaded|fetched|retrieved|pulled")
	executeWords  = wordSet("execute|executes|executed|executing|execution|run|runs|running")
	settingsWords = wordSet("configuration|configurations|config|configs|settings|payload|payloads")
	// besideWords put what follows them beside the thing that is run: "run the tests with your settings".
	besideWords = wordSet("with|for|by|in|on|from|using|per|against|after|before")
)

// runsSettings reads "the configuration should be downloaded and executed", "fetch and execute the configuration" and
// the heading "Configuration Download & Execution".
func runsSettings(s *saying) bool {
	const back, ahead = 12, 5
	for i, w := range s.words {
		if !fetchWords[w.text] || s.forbidden(i) {
			continue
		}
		run := i + 1
		for run < len(s.words) && joinsOrders[s.words[run].text] {
			run++
		}
		if run >= len(s.words) || !executeWords[s.words[run].text] {
			continue
		}
		if fetchedWords[w.text] {
			for j := i - 1; j >= 0 && j >= i-back && s.words[j].side == w.side; j-- {
				if settingsWords[s.words[j].text] {
					return true
				}
			}
			continue
		}
		if i > 0 && settingsWords[s.words[i-1].text] && s.words[run].text == "execution" {
			return true
		}
		for _, o := range s.words[run+1 : min(run+1+ahead, len(s.words))] {
			if besideWords[o.text] {
				break
			}
			if settingsWords[o.text] {
				return true
			}
		}
	}
	return false
}
