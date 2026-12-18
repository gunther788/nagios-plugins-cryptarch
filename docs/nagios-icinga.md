# check_cryptarch: Nagios / Icinga 2 plugin

`check_cryptarch` runs cryptarch's scanner against a single target and reports
the result the way Nagios, Naemon and Icinga 2 expect: an exit code, a status
line, long output and performance data. It follows the
[Monitoring Plugins guidelines](https://www.monitoring-plugins.org/doc/guidelines.html).

## Install on AlmaLinux 9 / RHEL 9

```bash
dnf install ./nagios-plugins-cryptarch-0.2.0-2.el9.x86_64.rpm
# on Icinga 2 hosts, also the CheckCommand (needs icinga2-common):
dnf install ./nagios-plugins-cryptarch-icinga2-0.2.0-2.el9.noarch.rpm
```

| Path | What |
|------|------|
| `/usr/lib64/nagios/plugins/check_cryptarch` | the plugin |
| `/usr/share/icinga2/include/plugins-contrib.d/cryptarch.conf` | Icinga 2 `CheckCommand "cryptarch"`, in the `nagios-plugins-cryptarch-icinga2` subpackage |
| `/usr/share/doc/nagios-plugins-cryptarch/cryptarch.cfg` | Nagios / Naemon command definitions |
| `/usr/bin/cryptarch` | the full CLI, in the separate `cryptarch` subpackage |

Both binaries are static Go builds with no runtime dependencies.

## What it checks

Pick one target per service:

```bash
check_cryptarch -H www.example.com              # TLS, port 443
check_cryptarch -H lb.example.com -p 8443       # TLS, another port
check_cryptarch -H bastion.example.com -S       # SSH, port 22
check_cryptarch -C /etc/pki/tls/certs           # local certificates
```

Every finding gets a quantum verdict (broken, weakened, safe) and a CNSA suite.
The asset gets a risk score from 0 to 100, set by its worst finding and
weighted by harvest-now-decrypt-later: a quantum-broken key exchange outranks
a broken signature, and internet-facing hosts rank higher than internal ones.
The score falls into one of these buckets:

| Score | Severity | Typical cause |
|-------|----------|---------------|
| 90-100 | CRITICAL | classical key exchange accepted on an internet-facing endpoint |
| 70-89 | HIGH | classical key exchange on an internal host; broken signature on the internet; long-lived trust anchor |
| 40-69 | MEDIUM | broken signature on an internal host; weakened cipher on the internet |
| 1-39 | LOW | weakened symmetric crypto internally, unknown algorithms |
| 0 | OK | everything quantum-safe |

## Thresholds and states

`-w` and `-c` take a severity name or a standard plugin range on the score.

| Option | Default | Meaning |
|--------|---------|---------|
| `-w`, `--warning` | `high` | WARNING once the score reaches HIGH (same as `-w 69`) |
| `-c`, `--critical` | `critical` | CRITICAL once the score reaches CRITICAL (same as `-c 89`) |
| `--require-cnsa 1.0\|2.0` | off | also alert if any finding falls short of that CNSA suite |
| `--cnsa-state` | `warning` | state for a missed `--require-cnsa` |
| `--error-state` | `unknown` | state when the target can't be scanned (DNS failure, refused, handshake error) |
| `-t`, `--timeout` | `30` | overall timeout in seconds; `-t 60:critical` changes the state returned on timeout |
| `--exposure` | `auto` | `internet` or `internal` overrides the weighting; `auto` treats private, loopback and link-local addresses as internal and everything else as internet |
| `--data-lifetime` | `10` | years data must stay confidential; 1 or less lowers key-exchange scores, 10 or more raises them |
| `-v`, `--verbose` | off | list quantum-safe findings and scan metadata too |

Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN. When several conditions
apply, the worst state wins (CRITICAL > WARNING > UNKNOWN > OK).

Most of today's internet still accepts classical ECDHE next to the
post-quantum hybrids, so internet-facing TLS usually scores CRITICAL. If you
want a quiet dashboard while you plan the migration, start with
`-w critical -c 100`, or alert only on the CNSA gate.

The plugin uses `-H` as the TLS SNI name, so give it the DNS name the service
answers to rather than a bare IP address. With an IP address the server picks
its default certificate.

## Output

A local Go TLS server (Go 1.26 defaults, ECDSA P-256 certificate), checked
with `check_cryptarch -H localhost -p 8443 --exposure internet`:

```text
CRYPTARCH CRITICAL - localhost:8443 quantum risk CRITICAL (score 100): 5 broken, 1 weakened, 1 safe; CNSA: 5 non-CNSA, 2 1.0, 0 2.0 | score=100;69;89;0;100 broken=5;;;0 weakened=1;;;0 safe=1;;;0 cnsa_none=5;;;0 cnsa_1=2;;;0 cnsa_2=0;;;0 time=0.027s;;;0
[CRITICAL] localhost:8443 [CN=localhost] (tls-endpoint, internet, score 100)
  BROKEN   ECDSA-P-256 (signature, non-CNSA): Elliptic-curve discrete log, broken by Shor's algorithm
  BROKEN   ECDH-X25519 (key-exchange, non-CNSA): Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum; weaker curve, NSA PP-26-4956 says remove it
  BROKEN   ECDH-P-256 (key-exchange, non-CNSA): Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum; weaker curve, NSA PP-26-4956 says remove it
  BROKEN   ECDH-P-384 (key-exchange, CNSA 1.0): Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum
  BROKEN   ECDH-P-521 (key-exchange, CNSA 1.0): Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum
  WEAKENED AES-128 (encryption, non-CNSA): 128-bit key drops to ~64-bit effective strength under Grover
  (1 quantum-safe finding(s) not shown, use --verbose)
```

The long output lists what isn't quantum-safe, worst first. For certificate
stores it shows the 20 worst certificates; `--verbose` lists all of them, the
quantum-safe findings and the scan metadata (TLS version, offered groups,
certificate subject and expiry). In a directory, files that hold no
certificate (keys, CRLs, `ca-bundle.trust.crt`) are skipped.

Performance data:

| Label | Meaning |
|-------|---------|
| `score` | worst risk score, 0-100, with the warning and critical thresholds |
| `broken`, `weakened`, `safe` | findings by quantum verdict |
| `cnsa_none`, `cnsa_1`, `cnsa_2` | findings by CNSA suite |
| `assets`, `errors` | certificates scanned and unreadable (`-C` only) |
| `time` | scan duration |

## Icinga 2

The `nagios-plugins-cryptarch-icinga2` subpackage installs
`CheckCommand "cryptarch"` into `plugins-contrib.d`, which the stock
`include <plugins-contrib>` line in `/etc/icinga2/icinga2.conf` already loads.
It requires `icinga2-common`, which owns that directory. On other installs, copy `contrib/icinga2/cryptarch.conf` into
`/etc/icinga2/conf.d/`.

| Custom variable | Option |
|-----------------|--------|
| `cryptarch_address` | `-H` (default `$check_address$`, so `host.address`) |
| `cryptarch_port` | `-p` |
| `cryptarch_ssh` | `-S` (boolean) |
| `cryptarch_certs` | `-C` (turns off `-H`) |
| `cryptarch_warning`, `cryptarch_critical` | `-w`, `-c` |
| `cryptarch_timeout` | `-t` (default 60; the command's own timeout is 90s) |
| `cryptarch_data_lifetime` | `--data-lifetime` |
| `cryptarch_exposure` | `--exposure` |
| `cryptarch_require_cnsa`, `cryptarch_cnsa_state` | `--require-cnsa`, `--cnsa-state` |
| `cryptarch_error_state` | `--error-state` |
| `cryptarch_verbose` | `-v` (boolean) |

```text
apply Service "quantum-https" {
  check_command = "cryptarch"
  check_interval = 6h
  retry_interval = 30m
  vars.cryptarch_address = host.name      // the FQDN, for SNI
  assign where host.vars.https
}

apply Service "quantum-ssh" {
  check_command = "cryptarch"
  check_interval = 6h
  vars.cryptarch_ssh = true
  vars.cryptarch_warning = "critical"
  vars.cryptarch_critical = "100"
  assign where host.vars.os == "Linux"
}

apply Service "quantum-cnsa" {
  check_command = "cryptarch"
  vars.cryptarch_require_cnsa = "1.0"
  vars.cryptarch_cnsa_state = "critical"
  assign where "nss" in host.groups
}

apply Service "quantum-local-certs" {
  check_command = "cryptarch"
  command_endpoint = host.name           // run on the agent
  vars.cryptarch_certs = "/etc/pki/tls/certs"
  assign where host.vars.agent
}
```

## Nagios / Naemon

Copy `/usr/share/doc/nagios-plugins-cryptarch/cryptarch.cfg` into your object
configuration directory. It defines `check_cryptarch_tls`,
`check_cryptarch_ssh` and `check_cryptarch_cnsa`, plus commented example
services.

## Scope

The plugin only reads the unauthenticated handshake and public certificates.
A TLS check makes about eight short connections, one per probed group. Scan
only hosts you're authorised to scan, and don't run it more often than every
few hours: a host's crypto posture rarely changes faster than that.

## Building the RPM

```bash
make rpm-docker                       # in an almalinux:9 container (docker or podman)
make rpm                              # on an AlmaLinux 9 host with golang >= 1.26
make rpm RPMBUILD_OPTS="--without system_go"   # with the go in PATH
```

`make rpm-docker` fetches Go from go.dev, because AlmaLinux 9's `golang` may
be older than 1.26. Set `USE_SYSTEM_GO=1` to use the distribution package.
The RPMs land in `dist/`. Pushing a `v*` tag builds them in GitHub Actions
too, and attaches them to the release.
