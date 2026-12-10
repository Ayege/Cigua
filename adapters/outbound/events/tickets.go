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
	"regexp"
	"slices"
	"strings"
	"time"
)

// Ticket channels (Jira, GitHub, ServiceNow) cannot deduplicate a create,
// so each files a firing under a ticket key and looks the key up before it
// creates: a create whose outcome was unknown, or that a crash cut short,
// is then retried without opening a second ticket. Jira keeps the key as a
// label, GitHub in the issue body, ServiceNow as correlation_id.

// labels is the field of Jira and GitHub issues that holds labels: the
// ticket key on Jira.
const labels = "labels"

// ciguaLabel marks every issue (and Opsgenie alert) Cigua files: the GitHub
// lookup lists the issues that carry it.
const ciguaLabel = "cigua"

// githubMarker finds the ticket key in a GitHub issue body, where it is an
// HTML comment (GitHub does not render it): a label per ticket would pile
// up in the repository (B323).
var githubMarker = regexp.MustCompile(`<!-- (cigua-alert-[0-9a-f]{16}) -->`)

// GitHub lookup bounds. Every attempt of one firing carries the firing's
// time, so ticketLookback before it covers clock skew and a firing that is
// repeated because a crash cut its first create short (unless the store
// stayed down longer). A page of 50 issues stays well within maxReply.
const (
	ticketLookback = 6 * time.Hour
	githubPageSize = "50"
	maxTicketPages = 20
)

// ticketKey is the key a channel files a firing under. It is a hash of the
// channel and the dedup key: a label takes no spaces, and a ServiceNow
// query value must not hold its "^" separator.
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
// GitHub lists the issues labelled cigua updated since since, and reads the
// key from their bodies.
func lookupFor(channelType, endpoint, key string, since time.Time) (ticketLookup, error) {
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
		q := url.Values{labels: {ciguaLabel}, "state": {"all"}, "since": {since.UTC().Format(time.RFC3339)}, "per_page": {githubPageSize}}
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

// githubKeys are the ticket keys of the issues in a GitHub issue list: the
// one in each body, and the labels, where an issue filed before B323 holds
// its key.
func githubKeys(r io.Reader) ([]string, error) {
	var reply []struct {
		Body   string `json:"body"`
		Labels []struct {
			Name string `json:"name"`
		} `json:"labels"`
	}
	err := json.NewDecoder(r).Decode(&reply)
	var keys []string
	for _, is := range reply {
		for _, m := range githubMarker.FindAllStringSubmatch(is.Body, -1) {
			keys = append(keys, m[1])
		}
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
// key (see lookupFor). A ticket counts only if the reply shows it carrying
// key, so a service that ignores a filter it cannot read does not look like
// a match. A failed lookup is an error: creating without it could open a
// second ticket.
func (c *CloudEvents) findTicket(ctx context.Context, cl *http.Client, channelType, key string, since time.Time) (bool, error) {
	lk, err := lookupFor(channelType, c.Sink, key, since)
	if err != nil {
		return false, err
	}
	for i, target := range lk.urls {
		found, err := c.readTickets(ctx, cl, lk, target, key)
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

// readTickets reads the lookup at target page by page (a Link rel="next")
// until a ticket carries key. Every page is on target's host: the requests
// carry the channel's credentials.
func (c *CloudEvents) readTickets(ctx context.Context, cl *http.Client, lk ticketLookup, target, key string) (bool, error) {
	for page := 1; ; page++ {
		var keys []string
		var next string
		err := c.send(ctx, cl, http.MethodGet, target, nil, "", func(r io.Reader, h http.Header) (err error) {
			next = nextPage(h)
			keys, err = lk.keys(r)
			return err
		})
		switch {
		case err != nil:
			return false, err
		case slices.Contains(keys, key):
			return true, nil
		case next == "":
			return false, nil
		case page == maxTicketPages:
			return false, fmt.Errorf("more than %d pages of tickets to read", maxTicketPages)
		}
		if !sameHost(target, next) {
			return false, errors.New("the next page of tickets is on another host")
		}
		target = next
	}
}

// nextPage is the rel="next" URL of a Link header ("" if none).
func nextPage(h http.Header) string {
	for _, link := range strings.Split(h.Get("Link"), ",") {
		target, params, _ := strings.Cut(link, ";")
		if slices.Contains(strings.Fields(strings.ReplaceAll(params, ";", " ")), `rel="next"`) {
			return strings.Trim(strings.TrimSpace(target), "<>")
		}
	}
	return ""
}

// sameHost reports whether next has the scheme and host of current (a host
// is case-insensitive; url.Parse lowercases the scheme).
func sameHost(current, next string) bool {
	cu, err := url.Parse(current)
	nu, nerr := url.Parse(next)
	return err == nil && nerr == nil && nu.Scheme == cu.Scheme && strings.EqualFold(nu.Host, cu.Host)
}
