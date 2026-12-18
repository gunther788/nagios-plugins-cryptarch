# Build with the system Go toolchain (needs golang >= 1.26). Pass
# --without system_go to use whatever "go" is first in PATH instead, e.g. a
# toolchain from go.dev on releases whose golang package is older.
%bcond_without system_go

# Go binaries carry no useful debuginfo for the stock find-debuginfo, and the
# static, stripped build makes the debug subpackage empty.
%global debug_package %{nil}

%global plugindir %{_libdir}/nagios/plugins

Name:           nagios-plugins-cryptarch
Version:        0.2.0
Release:        1%{?dist}
Summary:        Nagios/Icinga plugin that checks TLS, SSH and certificates for quantum risk

License:        Apache-2.0
URL:            https://github.com/gunther788/nagios-plugins-cryptarch
Source0:        %{name}-%{version}.tar.gz

ExclusiveArch:  x86_64 aarch64
%if %{with system_go}
BuildRequires:  golang >= 1.26
%endif

%description
check_cryptarch connects to a live TLS endpoint or SSH service, or reads a
certificate file or directory, works out which algorithms are actually in use,
and scores them against cryptarch's harvest-now-decrypt-later quantum risk
model. It reports a Nagios plugin state, long output listing what to fix and
performance data, and can optionally alert when findings fall short of NSA's
CNSA 1.0 or 2.0 suites.

The package also ships an Icinga 2 CheckCommand ("cryptarch") that is loaded
through the standard plugins-contrib include.

%package -n cryptarch
Summary:        Live cryptographic discovery with quantum risk scoring and CBOM output

%description -n cryptarch
cryptarch scans TLS endpoints, SSH services and certificate stores, classifies
the cryptography it finds against a quantum threat model and NSA's CNSA
suites, and writes a prioritised migration backlog, a CycloneDX Cryptography
Bill of Materials and a SARIF report.

%prep
%autosetup -n %{name}-%{version}

%build
export CGO_ENABLED=0
export GOFLAGS="-trimpath -mod=readonly"
export GOTOOLCHAIN=local
export GOPROXY=off
# A GNU build-id note, as Fedora/EL go-rpm-macros add: EL9's rpmbuild stops
# on binaries without one (%%_missing_build_ids_terminate_build).
buildid() { head -c20 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
LDFLAGS="-s -w -X main.version=%{version}"
go build -ldflags "$LDFLAGS -B 0x$(buildid)" -o check_cryptarch ./cmd/check_cryptarch
go build -ldflags "$LDFLAGS -B 0x$(buildid)" -o cryptarch ./cmd/cryptarch

%check
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
# Like the stock monitoring plugins, --version exits 3 (UNKNOWN).
./check_cryptarch --version | grep -qx 'check_cryptarch %{version}'
./cryptarch version
# Unit tests only touch loopback and temp files; set CRYPTARCH_SKIP_TESTS=1 to
# skip them in builders that forbid even that.
if [ -z "${CRYPTARCH_SKIP_TESTS:-}" ]; then
    go test ./...
fi

%install
install -D -m 0755 check_cryptarch %{buildroot}%{plugindir}/check_cryptarch
install -D -m 0755 cryptarch %{buildroot}%{_bindir}/cryptarch
install -D -m 0644 contrib/icinga2/cryptarch.conf \
    %{buildroot}%{_datadir}/icinga2/include/plugins-contrib.d/cryptarch.conf

%files
%license LICENSE
%doc README.md CHANGELOG.md docs/nagios-icinga.md contrib/nagios/cryptarch.cfg
%dir %{_libdir}/nagios
%dir %{plugindir}
%{plugindir}/check_cryptarch
%dir %{_datadir}/icinga2
%dir %{_datadir}/icinga2/include
%dir %{_datadir}/icinga2/include/plugins-contrib.d
%{_datadir}/icinga2/include/plugins-contrib.d/cryptarch.conf

%files -n cryptarch
%license LICENSE
%{_bindir}/cryptarch

%changelog
* Fri Dec 18 2026 nagios-plugins-cryptarch maintainers - 0.2.0-1
- Add check_cryptarch, a Nagios / Icinga 2 plugin built on cryptarch 0.2.0
- Ship an Icinga 2 CheckCommand and Nagios command definitions
