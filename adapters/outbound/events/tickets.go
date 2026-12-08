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

// labels is the field of Jira and GitHub issues that holds the ticket key.
const labels = "labels"

// ticketKey is the label (Jira, GitHub) or correlation_id (ServiceNow) a
// channel files a firing under. It is a hash of the channel and the dedup
// key: a label takes no spaces, GitHub's at most 50 characters, and a
// ServiceNow query value must not hold its "^" separator.
func ticketKey(channel, dedupKey string) string {
	h := sha256.Sum256([]byte(channel + "\x00" + dedupKey))
	return "cigua-alert-" + hex.EncodeToString(h[:8])
}

// ticketLookup lists the tickets filed under a key: the URLs to try in
// order (a 404 moves to the next) and the ticket keys a reply holds.
type ticketLookup struct {
	urls []string
	keys func(io.Reader) ([]string, error)
}

// lookupFor builds the lookup of a ticket channel from its create endpoint.
func lookupFor(channelType, endpoint, key string) (ticketLookup, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return ticketLookup{}, errors.New("the sink URL is not valid") // the parse error would quote it
	}
	at := func(path string, q url.Values) string {
		v := *u
		v.Path, v.RawPath, v.RawQuery = path, "", q.Encode()
		return v.String()
	}
	switch channelType {
	case ChannelJira:
		// Jira Cloud searches at search/jql (search is being removed);
		// Jira Data Center has only search.
		before, after, _ := strings.Cut(u.Path, "/rest/api/")
		version, _, _ := strings.Cut(after, "/")
		api := before + "/rest/api/" + version
		q := url.Values{"jql": {`labels = "` + key + `"`}, "fields": {labels}, "maxResults": {"10"}}
		return ticketLookup{[]string{at(api+"/search/jql", q), at(api+"/search", q)}, jiraKeys}, nil
	case ChannelGitHub:
		q := url.Values{labels: {key}, "state": {"all"}, "per_page": {"10"}}
		return ticketLookup{[]string{at(u.Path, q)}, githubKeys}, nil
	case ChannelServiceNow:
		q := url.Values{"sysparm_query": {"correlation_id=" + key}, "sysparm_fields": {"sys_id,correlation_id"}, "sysparm_limit": {"10"}}
		return ticketLookup{[]string{at(u.Path, q)}, servicenowKeys}, nil
	}
	return ticketLookup{}, fmt.Errorf("channel type %q has no ticket lookup", channelType)
}

// jiraKeys are the labels of the issues in a Jira search reply.
func jiraKeys(r io.Reader) ([]string, error) {
	var reply struct {
		Issues []struct {
			Fields struct {
				Labels []string `json:"labels"`
			} `json:"fields"`
		} `json:"issues"`
	}
	err := json.NewDecoder(r).Decode(&reply)
	var keys []string
	for _, is := range reply.Issues {
		keys = append(keys, is.Fields.Labels...)
	}
	return keys, err
}

// githubKeys are the label names of the issues in a GitHub issue list.
func githubKeys(r io.Reader) ([]string, error) {
	var reply []struct {
		Labels []struct {
			Name string `json:"name"`
		} `json:"labels"`
	}
	err := json.NewDecoder(r).Decode(&reply)
	var keys []string
	for _, is := range reply {
		for _, l := range is.Labels {
			keys = append(keys, l.Name)
		}
	}
	return keys, err
}

// servicenowKeys are the correlation ids in a ServiceNow Table API reply.
func servicenowKeys(r io.Reader) ([]string, error) {
	var reply struct {
		Result []struct {
			CorrelationID string `json:"correlation_id"`
		} `json:"result"`
	}
	err := json.NewDecoder(r).Decode(&reply)
	var keys []string
	for _, rec := range reply.Result {
		keys = append(keys, rec.CorrelationID)
	}
	return keys, err
}

// findTicket reports whether the sink already holds a ticket filed under
// key. A ticket counts only if the reply shows it carrying key, so a service
// that ignores a filter it cannot read does not look like a match. A failed
// lookup is an error: creating without it could open a second ticket.
func (c *CloudEvents) findTicket(ctx context.Context, cl *http.Client, channelType, key string) (bool, error) {
	lk, err := lookupFor(channelType, c.Sink, key)
	if err != nil {
		return false, err
	}
	for i, target := range lk.urls {
		var keys []string
		err := c.send(ctx, cl, http.MethodGet, target, nil, "", func(r io.Reader) (err error) {
			keys, err = lk.keys(r)
			return err
		})
		var pe *postError
		if errors.As(err, &pe) && pe.status == http.StatusNotFound && i < len(lk.urls)-1 {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("ticket lookup: %w", err)
		}
		return slices.Contains(keys, key), nil
	}
	return false, nil
}
