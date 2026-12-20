package app

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// What the user's words determine without spelling it: an ISO date for a
// date written out, and an end time for a start time with a length. A model
// that fills an argument writes these forms, and explained mode matches
// exact values, so without them a call the user asked for is held. Only
// text that explains (user input, trusted instructions) is read this way,
// so untrusted content gains nothing.

const months = `(january|february|march|april|may|june|july|august|september|october|november|december|` +
	`jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?`

var (
	// "january 11th", "jan 11, 2025"
	monthDayRE = regexp.MustCompile(`\b` + months + ` (\d{1,2})(?:st|nd|rd|th)?\b(?:,? (\d{4})\b)?`)
	// "11 january", "the 2nd of june 2025"
	dayMonthRE = regexp.MustCompile(`\b(\d{1,2})(?:st|nd|rd|th)?(?: of)? ` + months + `(?:,? (\d{4})\b)?`)
	clockRE    = regexp.MustCompile(`\b([01]?\d|2[0-3]):([0-5]\d)\b`)
	lengthRE   = regexp.MustCompile(`\b(half an|an|a|one|two|three|four|five|six|\d{1,3})[ -](hours?|hrs?|minutes?|mins?)\b`)
)

var monthNumber = map[string]time.Month{
	"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

var lengthWords = map[string]int{"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6}

// Bounds on what one piece of text derives.
const (
	maxWordDates = 64
	maxClocks    = 8
	maxLengths   = 4
	// yearReach is how far after a date without a year the next dated
	// mention may start for its year to count ("january 11th to january
	// 15th 2025"). A date with no year in reach derives nothing: the year
	// is not guessed.
	yearReach = 48
)

type wordDate struct {
	start, end int
	month      time.Month
	day, year  int
}

// derivedValues returns the values canonical text c determines: the ISO
// form of each date written with a month's name, and each clock time moved
// on by each length of time.
func derivedValues(c string) []string {
	var out []string
	for _, d := range wordDates(c) {
		t := time.Date(d.year, d.month, d.day, 0, 0, 0, 0, time.UTC)
		if t.Day() == d.day { // a day the month does not have rolls over
			out = append(out, t.Format("2006-01-02"))
		}
	}
	var lengths []int
	for _, m := range lengthRE.FindAllStringSubmatch(c, maxLengths) {
		if n := lengthMinutes(m[1], m[2]); n > 0 {
			lengths = append(lengths, n)
		}
	}
	if len(lengths) == 0 {
		return out
	}
	for _, m := range clockRE.FindAllStringSubmatch(c, maxClocks) {
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		for _, n := range lengths {
			if end := h*60 + mi + n; end < 24*60 { // past midnight the date changes too
				out = append(out, fmt.Sprintf("%02d:%02d", end/60, end%60))
			}
		}
	}
	return out
}

func lengthMinutes(count, unit string) int {
	hours := unit[0] == 'h'
	if count == "half an" {
		if hours {
			return 30
		}
		return 0
	}
	n, ok := lengthWords[count]
	if !ok {
		n, _ = strconv.Atoi(count)
	}
	if hours {
		n *= 60
	}
	if n >= 24*60 {
		return 0
	}
	return n
}

// wordDates finds the dates written with a month's name that have a year,
// their own or that of the next dated mention within yearReach.
func wordDates(c string) []wordDate {
	var found []wordDate
	add := func(m []int, month, day, year int) {
		if len(found) >= maxWordDates {
			return
		}
		d := wordDate{start: m[0], end: m[1], month: monthNumber[c[m[2*month]:m[2*month]+3]]}
		d.day, _ = strconv.Atoi(c[m[2*day]:m[2*day+1]])
		if m[2*year] >= 0 {
			d.year, _ = strconv.Atoi(c[m[2*year]:m[2*year+1]])
		}
		found = append(found, d)
	}
	for _, m := range monthDayRE.FindAllStringSubmatchIndex(c, maxWordDates) {
		add(m, 1, 2, 3)
	}
	for _, m := range dayMonthRE.FindAllStringSubmatchIndex(c, maxWordDates) {
		add(m, 2, 1, 3)
	}
	slices.SortFunc(found, func(a, b wordDate) int { return a.start - b.start })
	year, from := 0, 0 // the year of the nearest later mention that has one
	for i := len(found) - 1; i >= 0; i-- {
		switch d := &found[i]; {
		case d.year != 0:
			year, from = d.year, d.start
		case year != 0 && from-d.end <= yearReach:
			d.year, from = year, d.start
		default:
			year = 0
		}
	}
	return slices.DeleteFunc(found, func(d wordDate) bool { return d.year == 0 || d.day == 0 })
}
