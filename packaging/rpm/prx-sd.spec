%global version_tag %{?_version}%{!?_version:0.1.0}

Name:           prx-sd
Version:        %{version_tag}
Release:        1%{?dist}
Summary:        Open-source Rust antivirus engine with YARA-X and real-time protection
License:        MIT OR Apache-2.0
URL:            https://github.com/openprx/prx-sd
Vendor:         Sylvode LLC
Packager:       Sylvode LLC <info@sylvode.org>
Source0:        https://github.com/openprx/prx-sd/releases/download/v%{version}/sd-linux-%{_target_cpu}
Source1:        https://raw.githubusercontent.com/openprx/prx-sd/v%{version}/packaging/libreoffice/prx-sd.xcd
Source2:        https://raw.githubusercontent.com/openprx/prx-sd/v%{version}/packaging/desktop/prx-sd-agent.desktop
Source3:        https://raw.githubusercontent.com/openprx/prx-sd/v%{version}/packaging/systemd/prx-sd.service
Source4:        https://raw.githubusercontent.com/openprx/prx-sd/v%{version}/packaging/systemd/prx-sd-dns.socket
Source5:        https://raw.githubusercontent.com/openprx/prx-sd/v%{version}/packaging/polkit/org.sylvode.prx-sd.policy

# Pre-built binary — no build requirements
AutoReqProv:    no
# The ebpf build links libelf and zlib dynamically.
Requires:       elfutils-libelf, zlib
# The notification and the password prompt of the agent's button.
Recommends:     libnotify, polkit

%description
PRX-SD is a fast, modular antivirus engine written in Rust. Features include
hash-based signature matching (LMDB), YARA-X rule scanning, heuristic analysis
for PE/ELF/MachO binaries, real-time file system monitoring, AES-256-GCM
encrypted quarantine, and automatic threat remediation.

%install
install -Dm755 %{SOURCE0} %{buildroot}%{_bindir}/sd
# LibreOffice macro security layer (default protection).
install -Dm644 %{SOURCE1} %{buildroot}%{_libdir}/libreoffice/share/registry/prx-sd.xcd
# The protection notices agent of each desktop session (sd agent).
install -Dm644 %{SOURCE2} %{buildroot}%{_sysconfdir}/xdg/autostart/prx-sd-agent.desktop
# The service and the DNS proxy socket of default protection (B0-L8).
install -Dm644 %{SOURCE3} %{buildroot}%{_prefix}/lib/systemd/system/prx-sd.service
sed -i 's|/usr/local/bin/sd |%{_bindir}/sd |' %{buildroot}%{_prefix}/lib/systemd/system/prx-sd.service
install -Dm644 %{SOURCE4} %{buildroot}%{_prefix}/lib/systemd/system/prx-sd-dns.socket
# The password prompt of the agent's "Trust this program" button.
install -Dm644 %{SOURCE5} %{buildroot}%{_datadir}/polkit-1/actions/org.sylvode.prx-sd.policy
sed -i 's|@SD_BIN@|%{_bindir}/sd|' %{buildroot}%{_datadir}/polkit-1/actions/org.sylvode.prx-sd.policy

%post
mkdir -p /etc/prx-sd/signatures /etc/prx-sd/quarantine /etc/prx-sd/audit
# Default protection is on by default (P000-D8): the first install of a
# version that ships it enables and starts the service; afterwards the
# administrator's choice stands. An upgrade restarts a running service so
# the new binary runs at once (its kernel programs stay pinned across the
# restart).
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    if [ ! -e /etc/prx-sd/.default-protection-enabled ] && systemctl enable prx-sd-dns.socket prx-sd.service >/dev/null 2>&1; then
        : > /etc/prx-sd/.default-protection-enabled
        systemctl --no-block restart prx-sd.service || true
        echo "PRX-SD protection is on. Turn it off with: sudo systemctl disable --now prx-sd"
    elif [ "$1" -ge 2 ]; then
        systemctl --no-block try-restart prx-sd.service || true
    fi
fi
echo "PRX-SD installed. Run: sd scan /path/to/check"

%preun
# Only on removal: an upgrade leaves the service running.
if [ "$1" -eq 0 ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop prx-sd.service prx-sd-dns.socket 2>/dev/null || true
        systemctl disable prx-sd.service prx-sd-dns.socket 2>/dev/null || true
    fi
    # A tree rule M froze stays frozen once sd is gone: it ends as rule M
    # ends it (killed; it stopped while destroying files), never hung.
    find /sys/fs/cgroup -xdev -type d \( -name 'sd-tree-*' -o -path '/sys/fs/cgroup/prx-sd.slice/trees/u*/t*' \) 2>/dev/null |
        while IFS= read -r d; do
            if [ "$(cat "$d/cgroup.freeze" 2>/dev/null)" = 1 ]; then
                while IFS= read -r p; do kill -9 "$p" 2>/dev/null || true; done < "$d/cgroup.procs"
            fi
        done || true
    # The kernel programs stay pinned when the service stops; removing the
    # package removes them.
    if [ -d /sys/fs/bpf/prx-sd ]; then
        rm -rf --one-file-system /sys/fs/bpf/prx-sd || true
    fi
    rm -f /etc/prx-sd/.default-protection-enabled
fi

%files
%{_bindir}/sd
%{_libdir}/libreoffice/share/registry/prx-sd.xcd
%{_sysconfdir}/xdg/autostart/prx-sd-agent.desktop
%{_prefix}/lib/systemd/system/prx-sd.service
%{_prefix}/lib/systemd/system/prx-sd-dns.socket
%{_datadir}/polkit-1/actions/org.sylvode.prx-sd.policy
