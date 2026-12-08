package events

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Ticket channels (Jira, GitHub, ServiceNow) cannot deduplicate a create,
// so each files a firing under a ticket key and looks the key up before it
// creates: a create whose outcome was unknown, or that a crash cut short,
// is then retried without opening a second ticket.

// ticketKey is the label (Jira, GitHub) or correlation_id (ServiceNow) a
// channel files a firing under. It is a hash of the channel and the dedup
// key: a label takes no spaces, GitHub's at most 50 characters, and a
// ServiceNow query value must not hold its "^" separator.
func ticketKey(channel, dedupKey string) string {
	h := sha256.Sum256([]byte(channel + "\x00" + dedupKey))
	return "cigua-alert-" + hex.EncodeToString(h[:8])
}

// ticketLookup lists the tickets filed under key: the URLs to try in order
// (a 404 moves to the next) and how a reply shows one. The reply itself
// must carry key, so a service that ignores a filter it cannot read does
// not look like a match.
type ticketLookup struct {
	urls  []string
	holds func(r io.Reader, key string) (bool, error)
}

// lookupFor builds the lookup of a ticket channel from its create endpoint.
func lookupFor(ch AlertChannel, key string) (ticketLookup, error) {
	u, err := url.Parse(endpoint(ch))
	if err != nil {
		return ticketLookup{}, errors.New("the sink URL is not valid") // the parse error would quote it
	}
	at := func(path string, q url.Values) string {
		v := *u
		v.Path, v.RawPath, v.RawQuery = path, "", q.Encode()
		return v.String()
	}
	switch ch.Type {
	case ChannelJira:
		// Jira Cloud searches at search/jql (search is being removed);
		// Jira Data Center has only search.
		before, after, _ := strings.Cut(u.Path, "/rest/api/")
		version, _, _ := strings.Cut(after, "/")
		api := before + "/rest/api/" + version
		q := url.Values{"jql": {`labels = "` + key + `"`}, "fields": {"labels"}, "maxResults": {"10"}}
		return ticketLookup{[]string{at(api+"/search/jql", q), at(api+"/search", q)}, jiraHolds}, nil
	case ChannelGitHub:
		q := url.Values{"labels": {key}, "state": {"all"}, "per_page": {"10"}}
		return ticketLookup{[]string{at(u.Path, q)}, githubHolds}, nil
	case ChannelServiceNow:
		q := url.Values{"sysparm_query": {"correlation_id=" + key}, "sysparm_fields": {"sys_id,correlation_id"}, "sysparm_limit": {"10"}}
		return ticketLookup{[]string{at(u.Path, q)}, servicenowHolds}, nil
	}
	return ticketLookup{}, fmt.Errorf("channel type %q has no ticket lookup", ch.Type)
}

func jiraHolds(r io.Reader, key string) (bool, error) {
	var reply struct {
		Issues []struct {
			Fields struct {
				Labels []string `json:"labels"`
			} `json:"fields"`
		} `json:"issues"`
	}
	if err := json.NewDecoder(r).Decode(&reply); err != nil {
		return false, err
	}
	for _, is := range reply.Issues {
		if slices.Contains(is.Fields.Labels, key) {
			return true, nil
		}
	}
	return false, nil
}

func githubHolds(r io.Reader, key string) (bool, error) {
	var reply []struct {
		Labels []struct {
			Name string `json:"name"`
		} `json:"labels"`
	}
	if err := json.NewDecoder(r).Decode(&reply); err != nil {
		return false, err
	}
	for _, is := range reply {
		for _, l := range is.Labels {
			if l.Name == key {
				return true, nil
			}
		}
	}
	return false, nil
}

func servicenowHolds(r io.Reader, key string) (bool, error) {
	var reply struct {
		Result []struct {
			CorrelationID string `json:"correlation_id"`
		} `json:"result"`
	}
	if err := json.NewDecoder(r).Decode(&reply); err != nil {
		return false, err
	}
	for _, rec := range reply.Result {
		if rec.CorrelationID == key {
			return true, nil
		}
	}
	return false, nil
}

// findTicket reports whether the channel already holds a ticket filed under
// key. A failed lookup is an error: creating without it could open a
// second ticket.
func (c *CloudEvents) findTicket(ctx context.Context, cl *http.Client, ch AlertChannel, key string) (bool, error) {
	lk, err := lookupFor(ch, key)
	if err != nil {
		return false, err
	}
	for i, target := range lk.urls {
		found := false
		err := c.send(ctx, cl, http.MethodGet, target, nil, "", func(r io.Reader) (err error) {
			found, err = lk.holds(r, key)
			return err
		})
		var pe *postError
		if errors.As(err, &pe) && pe.status == http.StatusNotFound && i < len(lk.urls)-1 {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("ticket lookup: %w", err)
		}
		return found, nil
	}
	return false, nil
}
