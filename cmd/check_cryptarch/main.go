// Command check_cryptarch is a Nagios / Icinga 2 compatible check plugin built
// on cryptarch. It scans one TLS endpoint, one SSH service or a certificate
// file/directory, scores the cryptography it finds against cryptarch's
// harvest-now-decrypt-later quantum risk model, and maps the result to a
// plugin state, a one-line status, multi-line long output and perfdata.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jhammant/cryptarch/internal/model"
	"github.com/jhammant/cryptarch/internal/nagios"
	"github.com/jhammant/cryptarch/internal/report"
	"github.com/jhammant/cryptarch/internal/risk"
	"github.com/jhammant/cryptarch/internal/scan"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "0.2.0"

const prefix = "CRYPTARCH"

// maxListedAssets bounds the long output for certificate stores; --verbose
// lists everything.
const maxListedAssets = 20

// noCertsError is what the scanner reports for a file with no certificate in
// it. Inside a directory that is normal (keys, CRLs, trust-format bundles), so
// such files are skipped rather than counted as scan failures.
const noCertsError = "no certificates found in file"

// scanner abstracts the network and filesystem so tests can run offline.
type scanner struct {
	tls   func(target string, timeout time.Duration) model.Asset
	ssh   func(target string, timeout time.Duration) model.Asset
	certs func(path string) []model.Asset
}

var liveScanner = scanner{
	tls: scan.TLS,
	ssh: scan.SSH,
	certs: func(path string) []model.Asset {
		info, err := os.Stat(path)
		if err != nil {
			return []model.Asset{{
				Type: model.AssetCertificate, Target: path,
				Exposure: model.ExposureUnknown, Errors: []string{err.Error()},
			}}
		}
		if info.IsDir() {
			return scan.CertDir(path)
		}
		return scan.CertFile(path)
	},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, liveScanner))
}

// severityThresholds maps a severity name to the score range that must not be
// reached: "high" alerts once the score is 70 or more, i.e. outside 0..69.
var severityThresholds = map[string]string{
	"low":      "0",
	"medium":   "39",
	"high":     "69",
	"critical": "89",
}

// parseThreshold accepts a severity name or a plugin range on the 0-100 score.
func parseThreshold(s string) (nagios.Range, error) {
	if r, ok := severityThresholds[strings.ToLower(strings.TrimSpace(s))]; ok {
		s = r
	}
	return nagios.ParseRange(s)
}

type config struct {
	host, port, certs string
	ssh, verbose      bool
	timeout           time.Duration
	timeoutState      nagios.State
	warn, crit        nagios.Range
	dataLifetime      int
	exposure          model.Exposure
	requireCNSA       model.CNSALevel
	cnsaState         nagios.State
	errorState        nagios.State
}

func parseArgs(args []string, out io.Writer) (*config, int, bool) {
	fs := flag.NewFlagSet("check_cryptarch", flag.ContinueOnError)
	fs.SetOutput(out)

	var (
		host, port, certs, timeoutS                string
		warnS, critS, exposureS, cnsaS, cnsaStateS string
		errorStateS                                string
		ssh, verbose, showVersion, showHelp        bool
		dataLifetime                               int
	)
	str := func(p *string, short, long, def, usage string) {
		fs.StringVar(p, long, def, usage)
		if short != "" {
			fs.StringVar(p, short, def, "alias for --"+long)
		}
	}
	boolean := func(p *bool, short, long, usage string) {
		fs.BoolVar(p, long, false, usage)
		if short != "" {
			fs.BoolVar(p, short, false, "alias for --"+long)
		}
	}
	str(&host, "H", "hostname", "", "host name or address to scan (also used as TLS SNI)")
	str(&port, "p", "port", "", "port (default 443 for TLS, 22 for SSH)")
	boolean(&ssh, "S", "ssh", "scan an SSH service instead of TLS")
	str(&certs, "C", "certs", "", "scan a certificate file or directory instead of a network service")
	str(&warnS, "w", "warning", "high", "warning threshold: severity (low|medium|high|critical) or range on the 0-100 risk score")
	str(&critS, "c", "critical", "critical", "critical threshold: severity (low|medium|high|critical) or range on the 0-100 risk score")
	str(&timeoutS, "t", "timeout", "30", "overall timeout in seconds, optionally with the state to return: SECONDS[:STATE]")
	fs.IntVar(&dataLifetime, "data-lifetime", 10, "years scanned data must stay confidential (harvest-now-decrypt-later weighting)")
	str(&exposureS, "", "exposure", "auto", "override exposure weighting: auto|internet|internal")
	str(&cnsaS, "", "require-cnsa", "", "also alert if any finding falls short of this CNSA suite (1.0|2.0)")
	str(&cnsaStateS, "", "cnsa-state", "warning", "state returned when --require-cnsa is not met")
	str(&errorStateS, "", "error-state", "unknown", "state returned when the target cannot be scanned")
	boolean(&verbose, "v", "verbose", "list every finding and the scan metadata in the long output")
	boolean(&showVersion, "V", "version", "print the plugin version and exit")
	boolean(&showHelp, "h", "help", "print this help and exit")

	fs.Usage = func() { usage(out, fs) }
	if err := fs.Parse(args); err != nil {
		return nil, int(nagios.Unknown), true
	}
	if showHelp {
		usage(out, fs)
		return nil, int(nagios.Unknown), true
	}
	if showVersion {
		fmt.Fprintf(out, "check_cryptarch %s\n", version)
		return nil, int(nagios.Unknown), true
	}
	if fs.NArg() > 0 {
		return nil, unknownf(out, "unexpected argument %q", fs.Arg(0)), true
	}

	c := &config{host: host, port: port, certs: certs, ssh: ssh, verbose: verbose, dataLifetime: dataLifetime}
	var err error

	switch {
	case host == "" && certs == "":
		return nil, unknownf(out, "either -H/--hostname or -C/--certs is required (see --help)"), true
	case host != "" && certs != "":
		return nil, unknownf(out, "-H/--hostname and -C/--certs are mutually exclusive"), true
	case certs != "" && ssh:
		return nil, unknownf(out, "-S/--ssh cannot be combined with -C/--certs"), true
	}
	if port != "" {
		if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 {
			return nil, unknownf(out, "invalid port %q", port), true
		}
	}
	if c.warn, err = parseThreshold(warnS); err != nil {
		return nil, unknownf(out, "warning: %v", err), true
	}
	if c.crit, err = parseThreshold(critS); err != nil {
		return nil, unknownf(out, "critical: %v", err), true
	}

	secs, stateS, hasState := strings.Cut(timeoutS, ":")
	n, perr := strconv.Atoi(secs)
	if perr != nil || n < 1 {
		return nil, unknownf(out, "invalid timeout %q", timeoutS), true
	}
	c.timeout = time.Duration(n) * time.Second
	c.timeoutState = nagios.Unknown
	if hasState {
		if c.timeoutState, err = nagios.ParseState(stateS); err != nil {
			return nil, unknownf(out, "timeout: %v", err), true
		}
	}

	switch strings.ToLower(exposureS) {
	case "", "auto":
	case "internet":
		c.exposure = model.ExposureInternet
	case "internal":
		c.exposure = model.ExposureInternal
	default:
		return nil, unknownf(out, "invalid exposure %q (want auto, internet or internal)", exposureS), true
	}

	switch strings.TrimPrefix(strings.ToLower(cnsaS), "cnsa") {
	case "":
	case "1", "1.0":
		c.requireCNSA = model.CNSA1
	case "2", "2.0":
		c.requireCNSA = model.CNSA2
	default:
		return nil, unknownf(out, "--require-cnsa: want 1.0 or 2.0, got %q", cnsaS), true
	}
	if c.cnsaState, err = nagios.ParseState(cnsaStateS); err != nil {
		return nil, unknownf(out, "--cnsa-state: %v", err), true
	}
	if c.errorState, err = nagios.ParseState(errorStateS); err != nil {
		return nil, unknownf(out, "--error-state: %v", err), true
	}
	return c, 0, false
}

func run(args []string, out io.Writer, sc scanner) int {
	c, code, done := parseArgs(args, out)
	if done {
		return code
	}

	start := time.Now()
	ch := make(chan []model.Asset, 1)
	go func() { ch <- doScan(c, sc) }()

	var assets []model.Asset
	select {
	case assets = <-ch:
	case <-time.After(c.timeout):
		st := c.timeoutState
		fmt.Fprintf(out, "%s %s - %s: scan timed out after %s\n", prefix, st, describeTarget(c), c.timeout)
		return int(st)
	}
	elapsed := time.Since(start)

	skipped := 0
	if c.certs != "" {
		if info, err := os.Stat(c.certs); err == nil && info.IsDir() {
			kept := assets[:0]
			for _, a := range assets {
				if len(a.Findings) == 0 && len(a.Errors) == 1 && a.Errors[0] == noCertsError {
					skipped++
					continue
				}
				kept = append(kept, a)
			}
			assets = kept
		}
	}
	if c.exposure != "" {
		for i := range assets {
			assets[i].Exposure = c.exposure
		}
	}
	result := model.Result{
		Tool: "cryptarch", Version: version, Generated: time.Now(),
		Assets: assets, DataLifetimeYears: c.dataLifetime,
	}
	risk.ScoreResult(&result)

	st, text := evaluate(c, result, elapsed, skipped)
	fmt.Fprint(out, text)
	return int(st)
}

func doScan(c *config, sc scanner) []model.Asset {
	if c.certs != "" {
		return sc.certs(c.certs)
	}
	target := c.host
	if c.port != "" {
		target = joinHostPort(c.host, c.port)
	}
	// A TLS scan makes several probe connections; bound each one so the
	// whole scan normally finishes inside the plugin timeout.
	perConn := min(scan.DefaultTimeout, c.timeout)
	if c.ssh {
		return []model.Asset{sc.ssh(target, perConn)}
	}
	return []model.Asset{sc.tls(target, perConn)}
}

func joinHostPort(host, port string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

func describeTarget(c *config) string {
	if c.certs != "" {
		return c.certs
	}
	port := c.port
	if port == "" {
		port = "443"
		if c.ssh {
			port = "22"
		}
	}
	return joinHostPort(c.host, port)
}

type tally struct {
	quantum map[model.QuantumStatus]int
	cnsa    map[model.CNSALevel]int
	short   int
}

// evaluate turns a scored result into a plugin state and full plugin output.
func evaluate(c *config, r model.Result, elapsed time.Duration, skipped int) (nagios.State, string) {
	t := tally{quantum: map[model.QuantumStatus]int{}, cnsa: map[model.CNSALevel]int{}}
	var scanned, failed []model.Asset
	worst := 0
	for _, a := range r.Assets {
		if a.Severity == risk.SeverityError {
			failed = append(failed, a)
			continue
		}
		scanned = append(scanned, a)
		if a.Score > worst {
			worst = a.Score
		}
		for _, f := range a.Findings {
			t.quantum[f.Quantum]++
			t.cnsa[f.CNSA]++
			if c.requireCNSA != "" && !f.CNSA.Meets(c.requireCNSA) {
				t.short++
			}
		}
	}

	state := nagios.OK
	var reasons []string
	switch {
	case len(r.Assets) == 0:
		state = nagios.Unknown
		reasons = append(reasons, fmt.Sprintf("no certificates found in %s", c.certs))
	case len(scanned) > 0 && c.crit.Alert(float64(worst)):
		state = nagios.Critical
	case len(scanned) > 0 && c.warn.Alert(float64(worst)):
		state = nagios.Warning
	}
	if len(failed) > 0 {
		state = nagios.Worse(state, c.errorState)
		if len(scanned) == 0 && len(failed) == 1 {
			reasons = append(reasons, "scan failed: "+firstError(failed[0]))
		} else {
			reasons = append(reasons, fmt.Sprintf("%d target(s) could not be scanned, first: %s",
				len(failed), firstError(failed[0])))
		}
	}
	if t.short > 0 {
		state = nagios.Worse(state, c.cnsaState)
		reasons = append(reasons, fmt.Sprintf("%d finding(s) short of CNSA %s", t.short, c.requireCNSA))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s - ", prefix, state)
	if len(scanned) > 0 {
		reasons = append([]string{summary(c, scanned, worst, t)}, reasons...)
	}
	b.WriteString(strings.Join(reasons, "; "))
	// Without a single scanned asset there is nothing to graph; a zero score
	// would read as "safe".
	if len(scanned) > 0 {
		b.WriteString(" | " + perfdata(c, worst, len(scanned), len(failed), t, elapsed))
	}
	b.WriteString("\n")
	for i, a := range r.Assets {
		if !c.verbose && i == maxListedAssets {
			fmt.Fprintf(&b, "(%d more asset(s) not shown, use --verbose)\n", len(r.Assets)-i)
			break
		}
		writeAsset(&b, a, c.verbose)
	}
	if skipped > 0 {
		fmt.Fprintf(&b, "(%d file(s) without certificates skipped)\n", skipped)
	}
	return state, b.String()
}

func summary(c *config, scanned []model.Asset, worst int, t tally) string {
	counts := fmt.Sprintf("%d broken, %d weakened, %d safe",
		t.quantum[model.QuantumBroken], t.quantum[model.QuantumWeakened], t.quantum[model.QuantumSafe])
	if n := t.quantum[model.QuantumUnknown]; n > 0 {
		counts += fmt.Sprintf(", %d unknown", n)
	}
	cnsa := fmt.Sprintf("CNSA: %d non-CNSA, %d 1.0, %d 2.0",
		t.cnsa[model.CNSANone], t.cnsa[model.CNSA1], t.cnsa[model.CNSA2])
	if n := t.cnsa[model.CNSAUnknown]; n > 0 {
		cnsa += fmt.Sprintf(", %d unknown", n)
	}
	if len(scanned) == 1 {
		a := scanned[0]
		return sanitize(fmt.Sprintf("%s quantum risk %s (score %d): %s; %s",
			a.Target, a.Severity, a.Score, counts, cnsa))
	}
	return sanitize(fmt.Sprintf("%s: %d assets, worst quantum risk %s (score %d) on %s; %s; %s",
		describeTarget(c), len(scanned), risk.SeverityFor(worst), worst, scanned[0].Target, counts, cnsa))
}

func perfdata(c *config, worst, scanned, failed int, t tally, elapsed time.Duration) string {
	zero := nagios.Float(0)
	items := []nagios.Perf{
		{Label: "score", Value: float64(worst), Warn: c.warn.String(), Crit: c.crit.String(), Min: zero, Max: nagios.Float(100)},
		{Label: "broken", Value: float64(t.quantum[model.QuantumBroken]), Min: zero},
		{Label: "weakened", Value: float64(t.quantum[model.QuantumWeakened]), Min: zero},
		{Label: "safe", Value: float64(t.quantum[model.QuantumSafe]), Min: zero},
		{Label: "cnsa_none", Value: float64(t.cnsa[model.CNSANone]), Min: zero},
		{Label: "cnsa_1", Value: float64(t.cnsa[model.CNSA1]), Min: zero},
		{Label: "cnsa_2", Value: float64(t.cnsa[model.CNSA2]), Min: zero},
	}
	if c.certs != "" {
		items = append(items,
			nagios.Perf{Label: "assets", Value: float64(scanned), Min: zero},
			nagios.Perf{Label: "errors", Value: float64(failed), Min: zero})
	}
	items = append(items, nagios.Perf{Label: "time", Value: roundTo(elapsed.Seconds(), 3), UOM: "s", Min: zero})
	parts := make([]string, len(items))
	for i, p := range items {
		parts[i] = p.String()
	}
	return strings.Join(parts, " ")
}

func roundTo(v float64, places int) float64 {
	f, _ := strconv.ParseFloat(strconv.FormatFloat(v, 'f', places, 64), 64)
	return f
}

// writeAsset adds one asset to the long output. Without verbose, only findings
// that are not quantum-safe are listed, so the alert says what to fix.
func writeAsset(b *strings.Builder, a model.Asset, verbose bool) {
	name := a.Target
	if cn := a.Meta["cert_subject"]; cn != "" {
		name += " [CN=" + cn + "]"
	}
	b.WriteString(sanitize(fmt.Sprintf("[%s] %s (%s, %s, score %d)", a.Severity, name, a.Type, a.Exposure, a.Score)) + "\n")
	if verbose {
		keys := make([]string, 0, len(a.Meta))
		for k := range a.Meta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(sanitize(fmt.Sprintf("  - %s: %s", k, a.Meta[k])) + "\n")
		}
	}
	for _, e := range a.Errors {
		b.WriteString(sanitize("  ! "+e) + "\n")
	}
	hidden := 0
	for _, f := range sortedFindings(a.Findings) {
		if !verbose && f.Quantum == model.QuantumSafe {
			hidden++
			continue
		}
		line := fmt.Sprintf("  %-8s %s (%s, %s)", strings.ToUpper(string(f.Quantum)), f.Name(), f.Role, report.CNSATag(f.CNSA))
		if f.Detail != "" {
			line += ": " + f.Detail
		}
		b.WriteString(sanitize(line) + "\n")
	}
	if hidden > 0 {
		fmt.Fprintf(b, "  (%d quantum-safe finding(s) not shown, use --verbose)\n", hidden)
	}
}

func sortedFindings(in []model.Finding) []model.Finding {
	out := append([]model.Finding(nil), in...)
	rank := map[model.QuantumStatus]int{
		model.QuantumBroken: 0, model.QuantumUnknown: 1,
		model.QuantumWeakened: 2, model.QuantumSafe: 3,
	}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Quantum] < rank[out[j].Quantum] })
	return out
}

// sanitize keeps the plugin output parseable: a "|" starts perfdata, so it
// must not appear in status text, and newlines would split the status line.
func sanitize(s string) string {
	return strings.NewReplacer("|", "/", "\n", " ", "\r", " ").Replace(s)
}

func firstError(a model.Asset) string {
	if len(a.Errors) == 0 {
		return a.Target
	}
	return sanitize(a.Target + ": " + a.Errors[0])
}

func unknownf(out io.Writer, format string, args ...any) int {
	fmt.Fprintf(out, "%s %s - %s\n", prefix, nagios.Unknown, fmt.Sprintf(format, args...))
	return int(nagios.Unknown)
}

func usage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, `check_cryptarch %s - quantum-readiness check for Nagios / Icinga 2

Scans one TLS endpoint, SSH service or certificate store with cryptarch and
alerts on the worst quantum risk score found (0-100). Severity buckets:
LOW >= 1, MEDIUM >= 40, HIGH >= 70, CRITICAL >= 90.

usage:
  check_cryptarch -H host [-p port] [-S] [-w high] [-c critical] [options]
  check_cryptarch -C /path/to/certs [-w high] [-c critical] [options]

examples:
  check_cryptarch -H www.example.com
  check_cryptarch -H git.example.com -S
  check_cryptarch -H lb.example.com -p 8443 -w medium -c high
  check_cryptarch -H vpn.example.com --require-cnsa 1.0 --cnsa-state critical
  check_cryptarch -C /etc/pki/tls/certs -w 74 -c 89

Thresholds take a severity name or a standard plugin range on the score:
-w 69 alerts at 70 and above. Exit codes: 0 OK, 1 WARNING, 2 CRITICAL,
3 UNKNOWN.

options:
`, version)
	fs.VisitAll(func(f *flag.Flag) {
		if strings.HasPrefix(f.Usage, "alias for --") {
			return
		}
		name := "--" + f.Name
		fs.VisitAll(func(a *flag.Flag) {
			if a.Usage == "alias for --"+f.Name {
				name = "-" + a.Name + ", " + name
			}
		})
		def := ""
		if f.DefValue != "" && f.DefValue != "false" {
			def = fmt.Sprintf(" (default %q)", f.DefValue)
		}
		fmt.Fprintf(w, "  %-22s %s%s\n", name, f.Usage, def)
	})
}
