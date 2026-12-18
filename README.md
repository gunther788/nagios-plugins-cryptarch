# cryptarch

Map the cryptography running across your estate before the quantum clock runs out.

`cryptarch` connects to your live TLS endpoints, SSH services and certificate
stores, works out which algorithms they actually negotiate, and tells you what to
fix first. It writes a standards-compliant [CycloneDX](https://cyclonedx.org/capabilities/cbom/)
Cryptography Bill of Materials (CBOM) and a SARIF report on the way out.

It is a single static Go binary with **no third-party dependencies**.

Every finding gets two verdicts: what a quantum computer does to it, and
whether NSA's CNSA suites approve it (see
[NSA's 2 December 2026 advisory](#nsas-2-december-2026-advisory-and-what-v02-does-about-it)).

![cryptarch scanning two live endpoints](docs/scan.png)

Real output, 3 December 2026:

```text
CNSA lens (NSA PP-26-4956): 10 finding(s) in neither suite  ·  2 CNSA 1.0 only  ·  0 CNSA 2.0  ·  0 unknown
CNSA 2.0 key exchange (SecP384r1MLKEM1024) offered by 0 of 2 TLS endpoint(s)

[CRITICAL] cloudflare.com:443  (tls-endpoint, internet)
    · cipher_suite: TLS_AES_128_GCM_SHA256
    · classical_groups: X25519,P-256,P-384,P-521
    · cnsa2_kex: no
    · pq_groups: X25519MLKEM768
    · pq_hybrid: available-but-classical-still-accepted
    · tls_version: TLS 1.3
    ✗ ECDSA-P-256            (signature)    non-CNSA  Elliptic-curve discrete log, broken by Shor's algorithm
    ✗ ECDH-X25519            (key-exchange) non-CNSA  Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum; weaker curve, NSA PP-26-4956 says remove it
    ✗ ECDH-P-256             (key-exchange) non-CNSA  Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum; weaker curve, NSA PP-26-4956 says remove it
    ✗ ECDH-P-384             (key-exchange) CNSA 1.0  Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum
    ✗ ECDH-P-521             (key-exchange) CNSA 1.0  Classical ECDHE key exchange accepted — recordable now, decryptable post-quantum
    ~ AES-128                (encryption)   non-CNSA  128-bit key drops to ~64-bit effective strength under Grover
    ✓ ML-KEM (hybrid)-X25519MLKEM768 (key-exchange) non-CNSA  Post-quantum hybrid (ML-KEM-768 + X25519); quantum-safe, but CNSA 2.0 requires ML-KEM-1024
```

## NSA's 2 December 2026 advisory, and what v0.2 does about it

On 2 December 2026 NSA told owners, operators and vendors of National Security
Systems to "immediately accelerate the transition to post-quantum cryptography",
and published Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push
Toward Post-Quantum*. The press release adds a new reason alongside
harvest-now-decrypt-later: "Frontier SI companies have engaged with the U.S.
government to responsibly disclose recent discoveries that impact the security
of some cryptographic systems currently in use." It doesn't say which systems.

The advisory doesn't change the CNSA 2.0 algorithms or dates. It changes the
urgency, and it sets out the order of work:

1. **Inventory** every use of crypto (TLS, IPsec, SSH, PKI, code signing) and
   flag anything in neither CNSA 2.0 nor CNSA 1.0: DSA, curves other than P-384
   or P-521, EdDSA, deprecated DH groups.
2. **Move TLS to 1.3** with PQC; if you need a hybrid, use RFC 10024. Remove
   weaker curves and DH groups.
3. **Stand up PQC CAs and roots of trust**, with RSA-3072 or P-384 as the base
   for roots in the meantime.
4. **Reissue certificates and re-sign firmware**.
5. **Update software and firmware** to turn PQC on.
6. **Isolate what can't be upgraded** and run live detection for the weak crypto
   that's left.

Steps 1 and 6 are what cryptarch is for. v0.2 lines it up with the rest:

- **A CNSA verdict on every finding** (`CNSA 2.0`, `CNSA 1.0`, `non-CNSA`,
  `CNSA ?`), from the advisory's appendix tables. Quantum-safe and CNSA are
  separate questions: X25519MLKEM768 is quantum-safe but uses ML-KEM-768, so it
  isn't CNSA 2.0, and ECDH P-384 is CNSA 1.0 but Shor's algorithm still breaks it.
- **All three RFC 10024 hybrids probed separately**: X25519MLKEM768,
  SecP256r1MLKEM768 and SecP384r1MLKEM1024. Only SecP384r1MLKEM1024
  (ML-KEM-1024 with P-384) is built from CNSA 2.0 parameters.
- **Each classical curve probed on its own**, so step 2's "remove weaker
  curves" becomes a list: X25519 and P-256 are flagged for removal, P-384 and
  P-521 are the CNSA 1.0 fallback.
- **Long-lived trust anchors rank higher.** NSA singles out firmware signatures
  and hardware roots of trust because they can't be updated once fielded. A
  quantum-broken key or signature on a certificate that's still valid after
  31 December 2031 (the CNSA 2.0 mandate date) now ranks HIGH instead of
  MEDIUM. A harvestable key exchange still ranks first.
- **CA keys below the RSA-3072 / P-384 root baseline** from step 3 are called out.
- **Parameter sets and hash-based signatures**: ML-KEM-1024, ML-DSA-87, LMS and
  XMSS are CNSA 2.0. ML-KEM-768, ML-DSA-44/65, SLH-DSA, HSS and XMSS^MT are
  quantum-safe but not CNSA.
- **`--require-cnsa 1.0|2.0`** fails a pipeline when anything falls short.
- **The CNSA level goes into the CBOM** (`cryptarch:cnsa`) **and SARIF**
  (`properties.cnsa`).

Pointed at the internet on 3 December 2026: cloudflare.com and google.com both
offer X25519MLKEM768, neither accepts SecP384r1MLKEM1024, and both still accept
X25519 and P-256. Of the 122 root certificates in the macOS system bundle
(`/etc/ssl/cert.pem`), 74 have a quantum-broken key and stay valid past 2031.

The CNSA timeline, from CNSS Policy 15 as given in NSA's CNSA 2.0 FAQ (October
2026): CNSA 2.0 in all new NSS acquisitions from **1 January 2027**; equipment
that can't support CNSA 2.0 phased out by **31 December 2030**; CNSA 2.0
mandated by **31 December 2031**.

CNSA is the rule for National Security Systems. Everyone else can treat it as
the strictest published bar and use the gate, or ignore it: X25519MLKEM768 is a
perfectly good quantum-safe key exchange for most of the internet. And cryptarch
can't tell you whether the undisclosed "recent discoveries" affect you. Nobody
outside can. What it can tell you is where your crypto is, which is what you
need to swap it quickly.

Sources:

- NSA press release, 2 Dec 2026: [NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- NSA Cybersecurity Advisory PP-26-4956: [Immediate Actions to Push Toward Post-Quantum (PDF)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- NSA CNSA 2.0 FAQ PP-26-3194, October 2026: [CNSA Suite 2.0 and Quantum Computing FAQ (PDF)](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF)
- IETF [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024): Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3

## Why another crypto scanner

NIST finalised the post-quantum standards (ML-KEM, ML-DSA, SLH-DSA) in 2024, and
the migration deadlines are on the calendar: CNSA 2.0 in new National Security
System acquisitions from 1 January 2027, and mandated by the end of 2031. The blocker every team hits
first is the boring one: **nobody knows where they actually use crypto.** Source
scanners like [CBOMkit](https://github.com/cbomkit/cbomkit) read your code, which
is necessary but not sufficient — they can't tell you what your load balancer
*negotiates* on the wire, what your SSH bastions offer, or what's sitting in a
certificate that nobody owns.

cryptarch fills two gaps those tools leave open:

1. **Live discovery, not just source.** It talks to running services and reads
   real certificates, so the inventory reflects what's deployed, not what's in a
   repo.
2. **A risk model that reflects the actual threat.** Most tools hand you a flat
   list. cryptarch ranks it, and the ranking encodes the one nuance that matters
   most:

   > Harvest-now-decrypt-later only applies to **confidentiality**. A broken key
   > exchange leaks data an attacker can record *today* and decrypt once a
   > quantum computer exists. A broken signature only enables forgery *after*
   > that computer arrives — serious, but not retroactive.

   So a quantum-broken key exchange on an internet-facing host outranks a
   quantum-broken signature on the same host. Long data-confidentiality horizons
   push key-exchange findings up; they leave signatures untouched.

   One exception, which NSA's December 2026 advisory makes explicit: a
   signature that anchors trust (a root CA, a firmware signing key) and stays
   valid past the CNSA 2.0 deadline can't simply be rotated when the time
   comes. Those rank above ordinary signatures, still below key exchange.

It emits the standard CBOM format rather than a bespoke one, so its output merges
cleanly with whatever your source scanners already produce.

## Install

Needs Go 1.26 or later (for the RFC 10024 hybrid groups in `crypto/tls`).

```bash
go install github.com/jhammant/cryptarch/cmd/cryptarch@latest
```

Or build from source:

```bash
git clone https://github.com/jhammant/cryptarch
cd cryptarch
go build -o cryptarch ./cmd/cryptarch
go build -o check_cryptarch ./cmd/check_cryptarch   # the Nagios / Icinga 2 plugin
```

## Usage

```bash
# A single endpoint
cryptarch scan example.com

# A list of endpoints, write a CBOM and a SARIF report
cryptarch scan --cbom estate.cbom.json --sarif estate.sarif.json \
  app.example.com lb.example.com:8443 10.0.4.12:443

# SSH services
cryptarch scan --ssh bastion.example.com git.example.com

# Every certificate in a directory
cryptarch scan --certs /etc/ssl/certs

# Read targets from a file, fail CI if anything is HIGH or worse
cryptarch scan @targets.txt --fail-on high

# Fail CI if anything is outside CNSA 1.0 (the advisory's "find these first")
cryptarch scan @targets.txt --require-cnsa 1.0

# Ask why: quantum verdict and CNSA suite for one algorithm
cryptarch explain SecP384r1MLKEM1024
```

### Flags

| Flag | Default | Purpose |
|------|---------|---------|
| `--ssh` | off | Scan targets as SSH endpoints (default port 22) instead of TLS |
| `--certs PATH` | — | Scan a certificate file or a directory of them |
| `--data-lifetime N` | 10 | Years scanned data must stay confidential (drives HNDL weighting) |
| `--timeout DUR` | 8s | Per-target connection timeout |
| `--concurrency N` | 8 | Targets scanned in parallel |
| `--cbom FILE` | — | Write a CycloneDX 1.6 CBOM |
| `--sarif FILE` | — | Write a SARIF 2.1.0 report (for the GitHub Security tab) |
| `--json` | off | Print the raw result as JSON |
| `--fail-on SEV` | — | Exit non-zero if any asset reaches `low`/`medium`/`high`/`critical` |
| `--require-cnsa LEVEL` | — | Exit non-zero if any finding falls short of CNSA `1.0` or `2.0` (unknown counts as short) |

## Nagios / Icinga 2 plugin

`check_cryptarch` wraps the same scanner as a standard monitoring plugin. It
checks one TLS endpoint, SSH service or certificate store per service and
returns OK/WARNING/CRITICAL/UNKNOWN from the risk score, with long output and
perfdata. An Icinga 2 `CheckCommand` and Nagios command definitions are in
[`contrib/`](contrib/). RPMs for AlmaLinux 9 / RHEL 9 are built from
[`packaging/rpm/`](packaging/rpm/) (`make rpm-docker`).

```bash
check_cryptarch -H www.example.com                    # WARNING at HIGH, CRITICAL at CRITICAL
check_cryptarch -H bastion.example.com -S -w medium   # SSH
check_cryptarch -H vpn.example.com --require-cnsa 1.0 --cnsa-state critical
check_cryptarch -C /etc/pki/tls/certs -w critical -c 100
```

See [docs/nagios-icinga.md](docs/nagios-icinga.md) for every option, the
Icinga 2 variables and example services.



- **TLS** — negotiated version and cipher suite; leaf-certificate public key and
  signature algorithm; which of the three RFC 10024 post-quantum hybrids
  (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) the endpoint
  accepts; which classical ECDHE curves (X25519, P-256, P-384, P-521) it still
  accepts, each probed on its own.
- **SSH** — offered key-exchange, host-key and cipher algorithms, parsed straight
  from the server's `KEXINIT` (including OpenSSH PQ hybrids like
  `mlkem768x25519` and `sntrup761x25519`).
- **X.509** — public key and issuer signature algorithm from PEM or DER files,
  whether it's a CA, and whether it outlives the CNSA 2.0 mandate.

Classical public-key crypto (RSA, DH, ECDH, ECDSA, EdDSA, DSA) is flagged as
**broken**; thin-margin symmetric/hash primitives (AES-128, SHA-1, 3DES) as
**weakened**; NIST PQC and 256-bit-class symmetric as **safe**. Separately, each
finding is mapped to **CNSA 2.0**, **CNSA 1.0** (interim, still quantum-broken),
**non-CNSA**, or **unknown** when the scan can't see enough (for example the
issuer's key size behind an RSA signature).

## How it decides what's vulnerable

The reasoning is built into the tool, not buried in docs. `cryptarch explain`
prints the full methodology, and `cryptarch explain <algorithm>` gives the
verdict for a single name and *why*:

![cryptarch explain showing the reasoning per algorithm](docs/explain.png)

In short: **Shor's algorithm** breaks all classical public-key crypto (RSA, DH,
ECDH, ECDSA, EdDSA, DSA) outright, so those are *broken*. **Grover's algorithm**
only halves symmetric strength, so AES-256/ChaCha20/SHA-384+ stay *safe* while
AES-128/SHA-1/3DES are *weakened*. NIST PQC (ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS)
and their hybrids are *safe*. The CNSA column then asks the narrower question
NSA asks of National Security Systems: is it ML-KEM-1024, ML-DSA-87, AES-256,
SHA-384+, LMS/XMSS (CNSA 2.0), or the interim P-384 / RSA-3072 set (CNSA 1.0)?
Every finding in a scan carries its own one-line reasoning, so you never have
to take the verdict on faith.

## Output formats

- **Text** — a prioritised migration backlog, worst first.
- **CBOM** — CycloneDX 1.6 with one `cryptographic-asset` component per finding,
  carrying `cryptarch:quantumStatus`, `cryptarch:cnsa` and, where it applies,
  `cryptarch:longLivedTrust`.
- **SARIF** — 2.1.0, so findings surface in GitHub code scanning, with the CNSA
  level in each result's `properties`.

## Status & roadmap

v0.2 adds the CNSA lens from NSA's December 2026 advisory. See
[CHANGELOG.md](CHANGELOG.md). Planned next:

- A store that keeps CBOMs over time, with a migration burndown view.
- `cryptarch check --policy policy.yaml` as a fuller CI gate than
  `--require-cnsa` ("no new RSA < 3072", "internet-facing TLS must offer
  SecP384r1MLKEM1024 by 2027").
- Per-finding remediation recipes (→ ML-KEM-1024 / ML-DSA-87, hybrid TLS rollout).

Issues and PRs welcome.

## A note on scope

cryptarch reads the unauthenticated handshake/negotiation and public
certificates only. It does not log in, send credentials, or attempt exploits —
it's the crypto-inventory equivalent of `sslscan`, not a pentest tool. Scan
hosts you are authorised to scan.

## License

Apache 2.0 — see [LICENSE](LICENSE).
