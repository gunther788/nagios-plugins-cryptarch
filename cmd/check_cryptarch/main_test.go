package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jhammant/cryptarch/internal/classify"
	"github.com/jhammant/cryptarch/internal/model"
)

// fake returns a scanner that hands back fixed assets without touching the
// network, and records the target it was asked for.
func fake(asset model.Asset, gotTarget *string) scanner {
	f := func(target string, _ time.Duration) model.Asset {
		if gotTarget != nil {
			*gotTarget = target
		}
		a := asset
		a.Target = target
		return a
	}
	return scanner{tls: f, ssh: f, certs: func(string) []model.Asset { return []model.Asset{asset} }}
}

func internetTLS(findings ...model.Finding) model.Asset {
	return model.Asset{Type: model.AssetTLSEndpoint, Exposure: model.ExposureInternet, Findings: findings}
}

var (
	brokenKEX = classify.Identify("X25519")         // broken key exchange -> CRITICAL on internet
	brokenSig = classify.Identify("ECDSA-P-384")    // broken signature -> MEDIUM/HIGH
	safeKEX   = classify.Identify("X25519MLKEM768") // quantum-safe
	aes256    = classify.Identify("AES-256")
)

func runCheck(t *testing.T, sc scanner, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := run(args, &out, sc)
	return code, out.String()
}

func TestStatesFromScore(t *testing.T) {
	cases := []struct {
		name  string
		asset model.Asset
		args  []string
		want  int
	}{
		{"critical kex", internetTLS(brokenKEX, safeKEX), nil, 2},
		{"internet signature is HIGH, not CRITICAL", internetTLS(brokenSig, safeKEX, aes256), nil, 1},
		{"signature below warning", internetTLS(brokenSig, safeKEX, aes256), []string{"-w", "critical"}, 0},
		{"all safe", internetTLS(safeKEX, aes256), []string{"-w", "low", "-c", "low"}, 0},
		{"numeric range", internetTLS(brokenKEX), []string{"-w", "50", "-c", "100"}, 1},
	}
	for _, c := range cases {
		code, out := runCheck(t, fake(c.asset, nil), append([]string{"-H", "example.com"}, c.args...)...)
		if code != c.want {
			t.Errorf("%s: exit %d, want %d\n%s", c.name, code, c.want, out)
		}
	}
}

func TestOutputFormat(t *testing.T) {
	code, out := runCheck(t, fake(internetTLS(brokenKEX, safeKEX), nil), "-H", "example.com")
	if code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	first := lines[0]
	if !strings.HasPrefix(first, "CRYPTARCH CRITICAL - example.com quantum risk CRITICAL") {
		t.Errorf("status line: %q", first)
	}
	status, perf, ok := strings.Cut(first, " | ")
	if !ok {
		t.Fatalf("no perfdata in %q", first)
	}
	if strings.Contains(status, "|") || strings.Contains(perf, "|") {
		t.Errorf("stray pipe in %q", first)
	}
	for _, want := range []string{"score=", ";69;89;0;100", "broken=1;;;0", "safe=1;;;0", "cnsa_none=", "time="} {
		if !strings.Contains(perf, want) {
			t.Errorf("perfdata %q missing %q", perf, want)
		}
	}
	long := strings.Join(lines[1:], "\n")
	if !strings.Contains(long, "BROKEN   ECDH-X25519") {
		t.Errorf("long output should list the broken finding:\n%s", long)
	}
	if strings.Contains(long, "SAFE") || !strings.Contains(long, "1 quantum-safe finding(s) not shown") {
		t.Errorf("safe findings should be hidden without --verbose:\n%s", long)
	}

	_, out = runCheck(t, fake(internetTLS(brokenKEX, safeKEX), nil), "-H", "example.com", "-v")
	if !strings.Contains(out, "SAFE     ML-KEM") {
		t.Errorf("--verbose should list safe findings:\n%s", out)
	}
}

func TestTargetAndPort(t *testing.T) {
	var got string
	sc := fake(internetTLS(aes256), &got)
	runCheck(t, sc, "-H", "example.com", "-p", "8443")
	if got != "example.com:8443" {
		t.Errorf("target %q", got)
	}
	runCheck(t, sc, "-H", "2001:db8::1", "-p", "443")
	if got != "[2001:db8::1]:443" {
		t.Errorf("ipv6 target %q", got)
	}
	runCheck(t, sc, "-H", "git.example.com", "-S")
	if got != "git.example.com" {
		t.Errorf("ssh target %q", got)
	}
}

func TestCNSAGate(t *testing.T) {
	sc := fake(internetTLS(safeKEX, aes256), nil)
	code, out := runCheck(t, sc, "-H", "example.com", "--require-cnsa", "2.0")
	if code != 1 || !strings.Contains(out, "short of CNSA 2.0") {
		t.Errorf("exit %d, want 1\n%s", code, out)
	}
	code, _ = runCheck(t, sc, "-H", "example.com", "--require-cnsa", "2.0", "--cnsa-state", "critical")
	if code != 2 {
		t.Errorf("--cnsa-state critical: exit %d", code)
	}
	code, _ = runCheck(t, fake(internetTLS(aes256), nil), "-H", "example.com", "--require-cnsa", "2.0")
	if code != 0 {
		t.Errorf("AES-256 meets CNSA 2.0: exit %d", code)
	}
}

func TestScanErrors(t *testing.T) {
	failed := model.Asset{Type: model.AssetTLSEndpoint, Exposure: model.ExposureInternet,
		Errors: []string{"dial tcp: connection refused | weird"}}
	code, out := runCheck(t, fake(failed, nil), "-H", "example.com")
	if code != 3 {
		t.Errorf("exit %d, want 3", code)
	}
	if !strings.HasPrefix(out, "CRYPTARCH UNKNOWN - scan failed: example.com: dial tcp: connection refused / weird\n") {
		t.Errorf("output %q", out)
	}
	code, _ = runCheck(t, fake(failed, nil), "-H", "example.com", "--error-state", "critical")
	if code != 2 {
		t.Errorf("--error-state critical: exit %d", code)
	}
}

func TestTimeout(t *testing.T) {
	slow := scanner{tls: func(string, time.Duration) model.Asset {
		time.Sleep(3 * time.Second)
		return model.Asset{}
	}}
	code, out := runCheck(t, slow, "-H", "example.com", "-t", "1:critical")
	if code != 2 || !strings.Contains(out, "timed out after 1s") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestBadArguments(t *testing.T) {
	sc := fake(internetTLS(aes256), nil)
	for _, args := range [][]string{
		{},
		{"-H", "a", "-C", "/tmp"},
		{"-C", "/tmp", "-S"},
		{"-H", "a", "-p", "99999"},
		{"-H", "a", "-w", "bogus"},
		{"-H", "a", "-t", "0"},
		{"-H", "a", "-t", "5:maybe"},
		{"-H", "a", "--exposure", "dmz"},
		{"-H", "a", "--require-cnsa", "3"},
		{"-H", "a", "extra"},
		{"--nope"},
	} {
		code, out := runCheck(t, sc, args...)
		if code != 3 {
			t.Errorf("%v: exit %d, want 3\n%s", args, code, out)
		}
	}
	if code, out := runCheck(t, sc, "-V"); code != 3 || !strings.HasPrefix(out, "check_cryptarch ") {
		t.Errorf("-V: %d %q", code, out)
	}
}

// TestLiveTLS runs the real scanner against a local TLS listener.
func TestLiveTLS(t *testing.T) {
	cert := ecdsaCert(t, "localhost", time.Now().Add(24*time.Hour))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	code, out := runCheck(t, liveScanner, "-H", "127.0.0.1", "-p", port, "-t", "20")
	// Go's server accepts classical ECDHE, so a recordable key exchange is
	// found: HIGH on an internal address with default thresholds.
	if code != 1 {
		t.Errorf("exit %d, want 1\n%s", code, out)
	}
	if !strings.Contains(out, "tls-endpoint, internal") || !strings.Contains(out, "ECDH") {
		t.Errorf("unexpected output:\n%s", out)
	}

	code, out = runCheck(t, liveScanner, "-H", "127.0.0.1", "-p", port, "--exposure", "internet")
	if code != 2 {
		t.Errorf("--exposure internet: exit %d, want 2\n%s", code, out)
	}
}

func TestLiveCerts(t *testing.T) {
	dir := t.TempDir()
	_, pemBytes := ecdsaCertPEM(t, "ca", time.Now().Add(24*time.Hour))
	if err := os.WriteFile(filepath.Join(dir, "a.pem"), pemBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := runCheck(t, liveScanner, "-C", dir, "-w", "medium")
	if code != 1 || !strings.Contains(out, "assets=1;;;0") {
		t.Errorf("exit %d\n%s", code, out)
	}

	// A file without certificates in a directory is skipped, not an error.
	if err := os.WriteFile(filepath.Join(dir, "trust.crt"), []byte("not a cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out = runCheck(t, liveScanner, "-C", dir, "-w", "medium")
	if code != 1 || !strings.Contains(out, "1 file(s) without certificates skipped") || !strings.Contains(out, "[CN=ca]") {
		t.Errorf("dir with junk: exit %d\n%s", code, out)
	}
	// ...but naming that file directly is.
	code, out = runCheck(t, liveScanner, "-C", filepath.Join(dir, "trust.crt"))
	if code != 3 {
		t.Errorf("junk file: exit %d\n%s", code, out)
	}

	code, out = runCheck(t, liveScanner, "-C", t.TempDir())
	if code != 3 || !strings.Contains(out, "no certificates found in") {
		t.Errorf("empty dir: exit %d\n%s", code, out)
	}
}

func TestLongOutputCap(t *testing.T) {
	var many []model.Asset
	for i := 0; i < maxListedAssets+5; i++ {
		many = append(many, model.Asset{Type: model.AssetCertificate, Target: "c.pem",
			Exposure: model.ExposureUnknown, Findings: []model.Finding{brokenSig}})
	}
	sc := scanner{certs: func(string) []model.Asset { return many }}
	_, out := runCheck(t, sc, "-C", "/nonexistent")
	if !strings.Contains(out, "(5 more asset(s) not shown, use --verbose)") {
		t.Errorf("missing cap notice:\n%s", out)
	}
	_, out = runCheck(t, sc, "-C", "/nonexistent", "-v")
	if strings.Contains(out, "not shown") {
		t.Errorf("--verbose should list everything")
	}
}

func ecdsaCertPEM(t *testing.T, cn string, notAfter time.Time) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		DNSNames: []string{cn}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func ecdsaCert(t *testing.T, cn string, notAfter time.Time) tls.Certificate {
	key, certPEM := ecdsaCertPEM(t, cn, notAfter)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return c
}
