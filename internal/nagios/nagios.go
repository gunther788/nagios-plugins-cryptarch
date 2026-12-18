// Package nagios holds the small pieces of the Nagios plugin API that
// check_cryptarch needs: service states, threshold ranges as defined in the
// Monitoring Plugins development guidelines, and performance data.
//
// Reference: https://www.monitoring-plugins.org/doc/guidelines.html
package nagios

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// State is a plugin return code.
type State int

const (
	OK       State = 0
	Warning  State = 1
	Critical State = 2
	Unknown  State = 3
)

func (s State) String() string {
	switch s {
	case OK:
		return "OK"
	case Warning:
		return "WARNING"
	case Critical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

// ParseState reads a state name (ok, warning, critical, unknown) or its
// numeric code.
func ParseState(s string) (State, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ok", "0":
		return OK, nil
	case "warning", "warn", "1":
		return Warning, nil
	case "critical", "crit", "2":
		return Critical, nil
	case "unknown", "3":
		return Unknown, nil
	}
	return Unknown, fmt.Errorf("invalid state %q (want ok, warning, critical or unknown)", s)
}

// Worse returns the more severe of two states. Critical beats Warning beats
// Unknown beats OK, the usual ordering for aggregating several results.
func Worse(a, b State) State {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func rank(s State) int {
	switch s {
	case Critical:
		return 3
	case Warning:
		return 2
	case Unknown:
		return 1
	default:
		return 0
	}
}

// Range is a threshold range: [@]start:end, where start defaults to 0, "~"
// means negative infinity and an empty end means positive infinity. A value
// alerts when it lies outside the range, or inside it when prefixed with @.
type Range struct {
	Start, End float64
	Inside     bool
	raw        string
}

// ParseRange parses a threshold in the standard plugin syntax: "10", "10:",
// "~:10", "10:20", "@10:20".
func ParseRange(s string) (Range, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return Range{}, fmt.Errorf("empty threshold")
	}
	r := Range{Start: 0, End: math.Inf(1), raw: raw}
	body := raw
	if strings.HasPrefix(body, "@") {
		r.Inside = true
		body = body[1:]
		if body == "" {
			return Range{}, fmt.Errorf("invalid threshold %q", raw)
		}
	}
	startStr, endStr := "", body
	if i := strings.Index(body, ":"); i >= 0 {
		startStr, endStr = body[:i], body[i+1:]
		switch startStr {
		case "~":
			r.Start = math.Inf(-1)
		case "":
			// ":10" is not in the guidelines; read it as "0:10".
		default:
			v, err := strconv.ParseFloat(startStr, 64)
			if err != nil {
				return Range{}, fmt.Errorf("invalid threshold %q: %v", raw, err)
			}
			r.Start = v
		}
	}
	if endStr != "" {
		v, err := strconv.ParseFloat(endStr, 64)
		if err != nil {
			return Range{}, fmt.Errorf("invalid threshold %q: %v", raw, err)
		}
		r.End = v
	}
	if r.Start > r.End {
		return Range{}, fmt.Errorf("invalid threshold %q: start is greater than end", raw)
	}
	return r, nil
}

// Alert reports whether v breaches the threshold.
func (r Range) Alert(v float64) bool {
	in := v >= r.Start && v <= r.End
	if r.Inside {
		return in
	}
	return !in
}

// String returns the threshold as given, for the perfdata warn/crit fields.
func (r Range) String() string { return r.raw }

// Perf is one performance data item.
type Perf struct {
	Label    string
	Value    float64
	UOM      string
	Warn     string
	Crit     string
	Min, Max *float64
}

// String renders a perfdata item as 'label'=value[UOM];[warn];[crit];[min];[max].
func (p Perf) String() string {
	label := p.Label
	if strings.ContainsAny(label, " '=") {
		label = "'" + strings.ReplaceAll(label, "'", "''") + "'"
	}
	f := func(v *float64) string {
		if v == nil {
			return ""
		}
		return strconv.FormatFloat(*v, 'f', -1, 64)
	}
	s := fmt.Sprintf("%s=%s%s;%s;%s;%s;%s", label,
		strconv.FormatFloat(p.Value, 'f', -1, 64), p.UOM, p.Warn, p.Crit, f(p.Min), f(p.Max))
	return strings.TrimRight(s, ";")
}

// Float is a convenience for Perf.Min / Perf.Max.
func Float(v float64) *float64 { return &v }
