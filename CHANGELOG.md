# Changelog

All notable changes to cryptarch are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.2.0] nagios-plugins-cryptarch - 2026-12-18

First release of this repository: cryptarch 0.2.0 packaged as a Nagios /
Icinga 2 plugin, as RPM `0.2.0-2` for AlmaLinux 9 / RHEL 9.

### Added

- `check_cryptarch`, a Nagios / Icinga 2 check plugin built on the cryptarch
  scanner. It checks one TLS endpoint (`-H`, `-p`), SSH service (`-S`) or
  certificate file or directory (`-C`), and maps the 0-100 risk score to plugin
  states with `-w`/`-c`, which take a severity name or a standard plugin range.
  Output is a status line, long output listing what isn't quantum-safe, and
  perfdata (`score`, findings by quantum verdict and by CNSA suite, `time`).
  Optional `--require-cnsa 1.0|2.0` gate with a configurable state, plus
  `--error-state`, `-t SECONDS[:STATE]`, `--exposure` and `--data-lifetime`.
- Icinga 2 `CheckCommand "cryptarch"` (`contrib/icinga2/cryptarch.conf`) and
  Nagios / Naemon command definitions (`contrib/nagios/cryptarch.cfg`).
- RPM packaging for AlmaLinux 9 / RHEL 9 (`packaging/rpm/`): the
  `nagios-plugins-cryptarch` package installs the plugin to
  `/usr/lib64/nagios/plugins`; `nagios-plugins-cryptarch-icinga2` (requires
  `icinga2-common`) adds the CheckCommand to Icinga's `plugins-contrib.d`
  without owning Icinga's directories; the `cryptarch` subpackage installs
  the CLI.
  `make rpm`, `make rpm-docker`, and a GitHub Actions workflow that builds the
  RPMs and attaches them to `v*` tag releases.

### Changed

- `cryptarch version` can be set at link time (`-X main.version=...`).

## [0.2.0] - 2026-12-03

On 2 December 2026 NSA told National Security System owners, operators and
vendors to "immediately accelerate the transition to post-quantum cryptography"
and published Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push
Toward Post-Quantum*. The advisory keeps the CNSA 2.0 algorithms and dates as
they were. It asks for an inventory first, flagging anything outside CNSA 2.0
and CNSA 1.0, then TLS 1.3 with PQC (RFC 10024 for hybrids), removal of weaker
curves, PQC roots of trust, re-signed firmware, and live detection of the weak
crypto that's left. This release brings cryptarch in line with it.

Sources:

- NSA press release, 2 Dec 2026: <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>
- NSA Cybersecurity Advisory PP-26-4956: <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
- NSA CNSA 2.0 FAQ PP-26-3194 (October 2026): <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF>
- IETF RFC 10024: <https://www.rfc-editor.org/rfc/rfc10024>

### Added

- A CNSA verdict on every finding (`2.0`, `1.0`, `none`, `unknown`), from the
  advisory's Appendix Tables I and II. It sits next to the quantum verdict:
  X25519MLKEM768 is quantum-safe but not CNSA 2.0 (ML-KEM-768); ECDH P-384 is
  CNSA 1.0 but quantum-broken. Shown in the text report, `explain`, JSON
  (`cnsa`), CBOM (`cryptarch:cnsa`) and SARIF (`properties.cnsa`).
- A CNSA summary in the text report: findings in neither suite, CNSA 1.0 only
  and CNSA 2.0, plus how many TLS endpoints offer the CNSA 2.0 key exchange.
- TLS probes for all three RFC 10024 hybrids (X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024), each on its own, reported in
  `pq_groups`. `cnsa2_kex` says whether SecP384r1MLKEM1024 (ML-KEM-1024 with
  P-384) is accepted.
- TLS probes for each classical curve on its own (X25519, P-256, P-384, P-521),
  reported in `classical_groups`, one finding per accepted curve. X25519 and
  P-256 are flagged for removal, as advisory step 2 asks.
- Long-lived trust anchors: a quantum-broken key or signature on a certificate
  still valid after 31 December 2031 (the CNSA 2.0 mandate in CNSS Policy 15)
  is marked `longLivedTrust` and scores 75 (HIGH) instead of 60 (MEDIUM). NSA's
  press release singles out firmware signatures and hardware roots of trust
  because they can't be updated once fielded. A broken key exchange still
  ranks higher.
- CA certificates whose key is below the advisory's RSA-3072 / P-384 root
  baseline (step 3) say so.
- Parameter-set awareness: ML-KEM-1024 and ML-DSA-87 are CNSA 2.0; ML-KEM-512/768
  and ML-DSA-44/65 are quantum-safe but not CNSA. SSH `mlkem1024nistp384-sha384`
  is recognised as CNSA 2.0.
- LMS and XMSS (NIST SP 800-208) are recognised as CNSA 2.0 for firmware and
  software signing. HSS and XMSS^MT are quantum-safe but not allowed in CNSA
  2.0, per the CNSA 2.0 FAQ. SLH-DSA is quantum-safe but not CNSA.
- SHA3-384/512 are recognised (CNSA 2.0 for internal hardware integrity only).
- `--require-cnsa 1.0|2.0` exits 3 if any finding falls short of the given
  suite. Unknown counts as short: a compliance gate must not pass on a guess.
- `cryptarch explain` prints the CNSA suite, and the methodology covers the
  CNSA tables and dates (1 Jan 2027, 31 Dec 2030, 31 Dec 2031).

### Changed

- Requires Go 1.26. Go 1.26 is the first release whose `crypto/tls` speaks
  SecP256r1MLKEM768 and SecP384r1MLKEM1024. The module's `go` line also sets
  the GODEBUG defaults, and under `go 1.24` those groups stay switched off
  even when asked for explicitly.
- The single classical `ECDH` finding on TLS endpoints is now one finding per
  accepted curve (`ECDH-X25519`, `ECDH-P-384`...).
- Hybrid key-exchange details now name the ML-KEM parameter set and classical
  half, e.g. "Post-quantum hybrid (ML-KEM-768 + X25519); quantum-safe, but
  CNSA 2.0 requires ML-KEM-1024".
- SSH ECDSA host keys and ECDH key exchanges carry their curve, read from
  names like `ecdsa-sha2-nistp384`.

### Fixed

- `sntrup761x25519` was labelled `ML-KEM (hybrid)`. It is Streamlined NTRU
  Prime, now reported as `sntrup761 (hybrid)`: post-quantum, but neither a
  NIST standard nor a CNSA algorithm.
- `cryptarch explain ECDSA-SHA384` was classified as the SHA-384 hash.
  Signature names that carry a hash now go to the signature classifier, and the
  trailing `384` is no longer mistaken for a P-384 key.

## [0.1.0] - 2026-06-30

### Added

- Live discovery of TLS endpoints, SSH services (`KEXINIT`) and X.509
  certificates.
- Quantum classification (broken / weakened / safe) and a
  harvest-now-decrypt-later-aware risk score that ranks key exchange above
  signatures.
- CycloneDX 1.6 CBOM and SARIF 2.1.0 output, `--fail-on` CI gate.
- `cryptarch explain` to show the reasoning behind each verdict.

[0.2.0]: https://github.com/jhammant/cryptarch/releases/tag/v0.2.0
[0.1.0]: https://github.com/jhammant/cryptarch/tree/4af83e9
