package nagios

import "testing"

func TestParseRangeAlert(t *testing.T) {
	cases := []struct {
		rng    string
		value  float64
		alerts bool
	}{
		{"10", 10, false},
		{"10", 11, true},
		{"10", -1, true},
		{"10:", 9, true},
		{"10:", 10, false},
		{"10:", 1e9, false},
		{"~:10", -1e9, false},
		{"~:10", 11, true},
		{"10:20", 15, false},
		{"10:20", 21, true},
		{"10:20", 9, true},
		{"@10:20", 15, true},
		{"@10:20", 21, false},
		{"69", 70, true},
		{"69", 69, false},
	}
	for _, c := range cases {
		r, err := ParseRange(c.rng)
		if err != nil {
			t.Fatalf("ParseRange(%q): %v", c.rng, err)
		}
		if got := r.Alert(c.value); got != c.alerts {
			t.Errorf("%q.Alert(%v) = %v, want %v", c.rng, c.value, got, c.alerts)
		}
		if r.String() != c.rng {
			t.Errorf("String() = %q, want %q", r.String(), c.rng)
		}
	}
}

func TestParseRangeErrors(t *testing.T) {
	for _, s := range []string{"", "abc", "20:10", "1:x", "@"} {
		if _, err := ParseRange(s); err == nil {
			t.Errorf("ParseRange(%q): want error", s)
		}
	}
}

func TestWorse(t *testing.T) {
	cases := []struct{ a, b, want State }{
		{OK, Warning, Warning},
		{Warning, Critical, Critical},
		{Critical, Unknown, Critical},
		{OK, Unknown, Unknown},
		{Unknown, Warning, Warning},
	}
	for _, c := range cases {
		if got := Worse(c.a, c.b); got != c.want {
			t.Errorf("Worse(%v,%v) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestParseState(t *testing.T) {
	for in, want := range map[string]State{"ok": OK, "WARNING": Warning, "crit": Critical, "3": Unknown} {
		got, err := ParseState(in)
		if err != nil || got != want {
			t.Errorf("ParseState(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := ParseState("bogus"); err == nil {
		t.Error("ParseState(bogus): want error")
	}
}

func TestPerfString(t *testing.T) {
	p := Perf{Label: "score", Value: 95, Warn: "69", Crit: "89", Min: Float(0), Max: Float(100)}
	if got, want := p.String(), "score=95;69;89;0;100"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	p = Perf{Label: "non cnsa", Value: 3}
	if got, want := p.String(), "'non cnsa'=3"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	p = Perf{Label: "broken", Value: 2, Min: Float(0)}
	if got, want := p.String(), "broken=2;;;0"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
