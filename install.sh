#!/usr/bin/env bash
# Sylvode SD Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/sylvode/sd/main/install.sh | sudo bash
#        or: ./install.sh [--prefix /usr/local] [--no-protection] [--uninstall]
#
# A system install (as root, or with sudo) on Linux turns default protection
# on, as the deb and rpm packages do: the service runs as root on its own
# data directory /etc/prx-sd, and each desktop session gets the notices
# agent. A user install (~/.local, no root) installs the scanner only.
#
# Environment variables:
#   PRX_SD_PREFIX        - Installation prefix (default: /usr/local or ~/.local)
#   PRX_SD_DATA_DIR      - Your own data directory for sd (default: ~/.prx-sd)
#   PRX_SD_VERSION       - Version to install (default: latest)
#   PRX_SD_NO_PROTECTION - 1: install the service but do not turn it on

set -euo pipefail

# --- Color helpers -----------------------------------------------------------

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

info()    { printf "${CYAN}>>>${RESET} %s\n" "$*"; }
success() { printf "${GREEN}OK${RESET}  %s\n" "$*"; }
warn()    { printf "${YELLOW}!!${RESET}  %s\n" "$*"; }
error()   { printf "${RED}ERR${RESET} %s\n" "$*" >&2; }
die()     { error "$*"; exit 1; }

# --- Argument parsing --------------------------------------------------------

PREFIX=""
INSTALL_MODE="auto"
UNINSTALL=0
DATA_DIR="${PRX_SD_DATA_DIR:-}"
VERSION="${PRX_SD_VERSION:-latest}"
NO_PROTECTION="${PRX_SD_NO_PROTECTION:-0}"
# The protection service's own data directory (root's default, as packaged).
SERVICE_DATA_DIR="/etc/prx-sd"
PROTECTION_STATE="not installed"

while [ $# -gt 0 ]; do
    case "$1" in
        --user)
            INSTALL_MODE="user"; shift ;;
        --system)
            INSTALL_MODE="system"; shift ;;
        --prefix)
            PREFIX="$2"; shift 2 ;;
        --prefix=*)
            PREFIX="${1#*=}"; shift ;;
        --data-dir)
            DATA_DIR="$2"; shift 2 ;;
        --data-dir=*)
            DATA_DIR="${1#*=}"; shift ;;
        --version)
            VERSION="$2"; shift 2 ;;
        --version=*)
            VERSION="${1#*=}"; shift ;;
        --no-protection)
            NO_PROTECTION=1; shift ;;
        --uninstall)
            UNINSTALL=1; shift ;;
        -h|--help)
            cat <<'USAGE'
Sylvode SD Installer

Usage:
  install.sh [OPTIONS]

Options:
  --user             Install strictly for the current user (no system services or root writes)
  --system           Install system-wide (default when running as root)
  --prefix DIR       Installation prefix (default: /usr/local or ~/.local)
  --data-dir DIR     Your own data directory for sd (default: ~/.prx-sd)
  --version VER      Version to install (default: latest)
  --no-protection    Install the protection service but do not turn it on
  --uninstall        Remove Sylvode SD and associated files within the selected scope
  -h, --help         Show this help
USAGE
            exit 0 ;;
        *)
            die "Unknown option: $1" ;;
    esac
done

# --- Platform detection ------------------------------------------------------

detect_platform() {
    local os arch

    case "$(uname -s)" in
        Linux*)  os="linux" ;;
        Darwin*) os="macos" ;;
        *)       die "Unsupported OS: $(uname -s). Sylvode SD supports Linux and macOS." ;;
    esac

    case "$(uname -m)" in
        x86_64|amd64)    arch="x86_64" ;;
        aarch64|arm64)   arch="aarch64" ;;
        *)               die "Unsupported architecture: $(uname -m). Sylvode SD supports x86_64 and aarch64." ;;
    esac

    echo "${os}" "${arch}"
}

read -r OS ARCH <<< "$(detect_platform)"

# --- Resolve paths -----------------------------------------------------------

HAS_SUDO=0
if [ "$INSTALL_MODE" != "user" ] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    HAS_SUDO=1
fi

if [ "$INSTALL_MODE" = "system" ] && [ "$(id -u)" != "0" ] && [ "$HAS_SUDO" != "1" ]; then
    die "--system install requires root or passwordless sudo; refusing to write system units without privilege."
fi

if [ -z "$PREFIX" ]; then
    if [ "${PRX_SD_PREFIX:-}" != "" ]; then
        PREFIX="$PRX_SD_PREFIX"
    elif [ "$INSTALL_MODE" = "user" ]; then
        PREFIX="${HOME}/.local"
    elif [ "$(id -u)" = "0" ] || [ "$HAS_SUDO" = "1" ]; then
        PREFIX="/usr/local"
    else
        PREFIX="${HOME}/.local"
        warn "No sudo access detected. Installing to ${PREFIX}"
    fi
fi

BIN_DIR="${PREFIX}/bin"
# As root in system/auto mode, sd's own default is the service's directory.
if [ -z "$DATA_DIR" ] && [ "$INSTALL_MODE" != "user" ] && [ "$(id -u)" = "0" ] && [ "$(uname -s)" = "Linux" ]; then
    DATA_DIR="$SERVICE_DATA_DIR"
fi
DATA_DIR="${DATA_DIR:-${HOME}/.prx-sd}"

MAYBE_SUDO=""
if [ "$INSTALL_MODE" != "user" ] && [ "$(id -u)" != "0" ] && [ "$HAS_SUDO" = "1" ]; then
    # Only use sudo for system directories
    case "$PREFIX" in
        /usr/*|/opt/*)
            MAYBE_SUDO="sudo" ;;
    esac
fi

# --- Uninstall ---------------------------------------------------------------

do_uninstall() {
    info "Uninstalling Sylvode SD..."

    # Remove binary
    if [ -f "${BIN_DIR}/sd" ]; then
        $MAYBE_SUDO rm -f "${BIN_DIR}/sd"
        success "Removed ${BIN_DIR}/sd"
    fi

    # Remove systemd service (Linux, system scope only)
    if [ "$OS" = "linux" ] && [ "$INSTALL_MODE" != "user" ]; then
        local service_file="/etc/systemd/system/prx-sd.service"
        if [ -f "$service_file" ]; then
            $MAYBE_SUDO systemctl stop prx-sd 2>/dev/null || true
            $MAYBE_SUDO systemctl disable prx-sd 2>/dev/null || true
            $MAYBE_SUDO systemctl stop prx-sd-dns.socket 2>/dev/null || true
            $MAYBE_SUDO systemctl disable prx-sd-dns.socket 2>/dev/null || true
            $MAYBE_SUDO rm -f "$service_file" /etc/systemd/system/prx-sd-dns.socket \
                /usr/share/polkit-1/actions/org.sylvode.prx-sd.policy \
                /etc/xdg/autostart/prx-sd-agent.desktop \
                /usr/lib/libreoffice/share/registry/prx-sd.xcd \
                /usr/lib64/libreoffice/share/registry/prx-sd.xcd \
                "${SERVICE_DATA_DIR}/.default-protection-enabled"
            $MAYBE_SUDO systemctl daemon-reload 2>/dev/null || true
            # A tree rule M froze stays frozen once sd is gone: it ends as
            # rule M ends it (killed), never hung.
            $MAYBE_SUDO sh -c 'find /sys/fs/cgroup -xdev -type d \( -name "sd-tree-*" -o -path "/sys/fs/cgroup/prx-sd.slice/trees/u*/t*" \) 2>/dev/null |
                while IFS= read -r d; do
                    if [ "$(cat "$d/cgroup.freeze" 2>/dev/null)" = 1 ]; then
                        while IFS= read -r p; do kill -9 "$p" 2>/dev/null || true; done < "$d/cgroup.procs"
                    fi
                done' || true
            # The kernel programs of default protection stay pinned when the
            # service stops; uninstalling removes them.
            if [ -d /sys/fs/bpf/prx-sd ]; then
                $MAYBE_SUDO rm -rf --one-file-system /sys/fs/bpf/prx-sd 2>/dev/null || true
            fi
            success "Removed systemd service"
            if [ -d "$SERVICE_DATA_DIR" ]; then
                info "Kept ${SERVICE_DATA_DIR} (the service's quarantine and version records); remove it by hand if you want it gone"
            fi
        fi
    fi

    # Remove launchd plist (macOS, respecting user vs system scope)
    if [ "$OS" = "macos" ]; then
        if [ "$INSTALL_MODE" = "user" ]; then
            local user_plist="${HOME}/Library/LaunchAgents/com.prxsd.daemon.plist"
            if [ -f "$user_plist" ]; then
                launchctl bootout "gui/$(id -u)" "$user_plist" 2>/dev/null || true
                rm -f "$user_plist"
                success "Removed user launchd agent"
            fi
        else
            local plist_file="/Library/LaunchDaemons/com.prxsd.daemon.plist"
            if [ -f "$plist_file" ]; then
                $MAYBE_SUDO launchctl bootout system "$plist_file" 2>/dev/null || true
                $MAYBE_SUDO rm -f "$plist_file"
                success "Removed launchd daemon"
            fi
        fi
    fi

    # Remove shell completions within the selected scope
    if [ "$INSTALL_MODE" = "user" ]; then
        for f in \
            "${HOME}/.local/share/bash-completion/completions/sd" \
            "${HOME}/.zsh/completions/_sd" \
            "${HOME}/.config/fish/completions/sd.fish"; do
            if [ -f "$f" ]; then
                rm -f "$f" 2>/dev/null || true
                success "Removed $f"
            fi
        done
    else
        for f in \
            "/etc/bash_completion.d/sd" \
            "${HOME}/.local/share/bash-completion/completions/sd" \
            "/usr/local/share/zsh/site-functions/_sd" \
            "${HOME}/.zsh/completions/_sd" \
            "/usr/share/fish/vendor_completions.d/sd.fish" \
            "${HOME}/.config/fish/completions/sd.fish"; do
            if [ -f "$f" ]; then
                rm -f "$f" 2>/dev/null || $MAYBE_SUDO rm -f "$f" 2>/dev/null || true
                success "Removed $f"
            fi
        done
    fi

    # Remove desktop entry (system scope only)
    if [ "$INSTALL_MODE" != "user" ]; then
        local desktop_file="/usr/share/applications/prx-sd.desktop"
        if [ -f "$desktop_file" ]; then
            $MAYBE_SUDO rm -f "$desktop_file"
            success "Removed desktop entry"
        fi
    fi

    # Remove data directory
    if [ -d "$DATA_DIR" ]; then
        printf "  Remove data directory %s? [y/N] " "$DATA_DIR"
        read -r reply
        if [ "$reply" = "y" ] || [ "$reply" = "Y" ]; then
            rm -rf "$DATA_DIR"
            success "Removed $DATA_DIR"
        else
            info "Kept $DATA_DIR"
        fi
    fi

    success "Sylvode SD has been uninstalled."
    exit 0
}

if [ "$UNINSTALL" = "1" ]; then
    do_uninstall
fi

# --- Download / locate binary ------------------------------------------------

GITHUB_REPO="sylvode/sd"
DOWNLOAD_BASE="https://github.com/${GITHUB_REPO}/releases"

resolve_artifact_name() {
    local os_part arch_part
    case "$OS" in
        linux) os_part="linux" ;;
        macos) os_part="macos" ;;
    esac
    arch_part="$ARCH"
    echo "sd-${os_part}-${arch_part}"
}

ARTIFACT_NAME="$(resolve_artifact_name)"

# Download `$1` to `$2`; `$3` is "progress" for a progress bar.
fetch() {
    if command -v curl >/dev/null 2>&1; then
        if [ "${3:-}" = "progress" ]; then
            curl -fSL --progress-bar -o "$2" "$1"
        else
            curl -fsSL -o "$2" "$1"
        fi
    elif command -v wget >/dev/null 2>&1; then
        if [ "${3:-}" = "progress" ]; then
            wget -q --show-progress -O "$2" "$1"
        else
            wget -q -O "$2" "$1"
        fi
    else
        die "Neither curl nor wget found. Please install one and retry."
    fi
}

# SHA-256 of file `$1`, lowercase hex.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "Neither sha256sum nor shasum found; cannot check the download."
    fi
}

# Download the binary and its published checksum into TEMP_DIR, and refuse
# a binary whose SHA-256 differs from the published one. This proves the
# download is the file the release published, not who built it.
download_binary() {
    local url expected actual

    if [ "$VERSION" = "latest" ]; then
        url="${DOWNLOAD_BASE}/latest/download/${ARTIFACT_NAME}"
    else
        url="${DOWNLOAD_BASE}/download/${VERSION}/${ARTIFACT_NAME}"
    fi

    info "Downloading Sylvode SD (${VERSION}) for ${OS}/${ARCH}..."
    info "  URL: ${url}"
    fetch "$url" "$BINARY_PATH" progress \
        || die "Download failed. Check that the version and platform are correct."
    fetch "${url}.sha256" "${BINARY_PATH}.sha256" \
        || die "Could not download ${ARTIFACT_NAME}.sha256; the binary was not installed."

    expected="$(awk 'NR == 1 {print tolower($1)}' "${BINARY_PATH}.sha256")"
    case "$expected" in
        *[!0-9a-f]* | "") die "${ARTIFACT_NAME}.sha256 holds no SHA-256; the binary was not installed." ;;
    esac
    [ "${#expected}" -eq 64 ] || die "${ARTIFACT_NAME}.sha256 holds no SHA-256; the binary was not installed."
    actual="$(sha256_of "$BINARY_PATH")"
    if [ "$actual" != "$expected" ]; then
        die "SHA-256 mismatch for ${ARTIFACT_NAME} (expected ${expected}, got ${actual}); the binary was not installed."
    fi
    success "SHA-256 matches ${ARTIFACT_NAME}.sha256"
    chmod +x "$BINARY_PATH"
}

TEMP_DIR="$(mktemp -d)"
BINARY_PATH="${TEMP_DIR}/sd"

# Ensure cleanup on exit
cleanup() {
    rm -rf "$TEMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT

download_binary

# --- Install binary ----------------------------------------------------------

info "Installing sd to ${BIN_DIR}/sd..."
$MAYBE_SUDO mkdir -p "$BIN_DIR"
$MAYBE_SUDO install -m 755 "$BINARY_PATH" "${BIN_DIR}/sd"
success "Installed ${BIN_DIR}/sd"

# Verify installation
if ! "${BIN_DIR}/sd" --version >/dev/null 2>&1; then
    warn "Binary installed but could not execute. Check your PATH."
fi

# --- Create data directory and run first-time setup --------------------------

info "Creating data directory at ${DATA_DIR}..."
mkdir -p "${DATA_DIR}/signatures" "${DATA_DIR}/yara" "${DATA_DIR}/quarantine"
success "Data directory ready"

# Attempt first-time signature download (non-fatal)
info "Running first-time setup..."
if "${BIN_DIR}/sd" update --data-dir "$DATA_DIR" 2>/dev/null; then
    success "Signature database downloaded"
else
    warn "Could not download signatures (offline?). Run 'sd update' later."
fi

# --- Install systemd service (Linux) ----------------------------------------

install_systemd_service() {
    if ! command -v systemctl >/dev/null 2>&1; then
        warn "systemctl not found; skipping systemd service installation."
        return
    fi
    # The service runs as root: never write system units or host-wide policies
    # during an explicit `--user` install even when invoked as root (R2-10).
    if [ "$INSTALL_MODE" = "user" ]; then
        info "User install selected (--user); skipping system service and host-wide policy writes."
        PROTECTION_STATE="not installed (--user)"
        return
    fi
    if [ "$(id -u)" != "0" ] && [ "$MAYBE_SUDO" != "sudo" ]; then
        warn "Default protection needs a system install (root). Installed the scanner only."
        echo "  To turn protection on, re-run as root:"
        echo "    curl -fsSL https://raw.githubusercontent.com/sylvode/sd/main/install.sh | sudo bash"
        PROTECTION_STATE="not installed (user install)"
        return
    fi

    # The service's own data directory, root's and not writable by others
    # (sd run as root uses it by default, so `sudo sd trust allow` and
    # `sudo sd recover` act on what the service keeps).
    $MAYBE_SUDO install -d -m 0755 -o root -g root "$SERVICE_DATA_DIR"
    if [ "$DATA_DIR" = "$SERVICE_DATA_DIR" ]; then
        : # fetched above
    elif info "Fetching signatures for the protection service..." \
        && $MAYBE_SUDO "${BIN_DIR}/sd" --data-dir "$SERVICE_DATA_DIR" update >/dev/null 2>&1; then
        success "Signatures ready in ${SERVICE_DATA_DIR}"
    else
        warn "Could not download signatures for the service (offline?); it starts with the built-in set."
    fi

    local service_file="/etc/systemd/system/prx-sd.service"
    info "Installing systemd service..."

    $MAYBE_SUDO tee "$service_file" > /dev/null <<EOF
[Unit]
Description=Sylvode SD real-time and default protection
Documentation=https://github.com/sylvode/sd
After=local-fs.target
# Restart on any exit without a start limit: a failed monitoring source must
# not leave the host unprotected.
StartLimitIntervalSec=0

[Service]
# Ready once default protection is attached and the monitor's marks are in
# place; the watchdog hears from the service only while its own watchdog
# finds the sources and the loop fresh (B0-L8, P010 L0 5.1).
Type=notify
NotifyAccess=main
WatchdogSec=60
# Ready only after the scan engine compiled the full rule set, which takes
# minutes on a slow host; the service bounds its own other start steps.
TimeoutStartSec=15min
# The fanotify back end with blocking (P010 L0-D4): a host where fanotify
# fails does not silently become detect-only. Default protection starts with
# it (P000-D8: governed from the end of the first-run baseline).
ExecStart=${BIN_DIR}/sd monitor --backend fanotify --block /home /tmp /var/tmp --data-dir ${SERVICE_DATA_DIR}
# The DNS proxy socket of governed programs, held by systemd across restarts.
Sockets=prx-sd-dns.socket
Restart=always
RestartSec=1
# A start that keeps failing backs off to 30 s (systemd 254 and later).
RestartSteps=5
RestartMaxDelaySec=30
User=root
# The protection must not be the process the kernel kills under memory
# pressure.
OOMScoreAdjust=-1000
LimitNOFILE=65536
LimitMEMLOCK=infinity

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier=prx-sd

# Status socket and protection notices (/run/prx-sd), kept across restarts.
RuntimeDirectory=prx-sd
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=restart
# No ProtectSystem, ProtectHome, ProtectKernelTunables, ProtectControlGroups
# or private mounts (P010 L0-D2, B0-L8): the service restores versions and
# quarantines in the homes and everywhere threats land, pins its programs in
# /sys/fs/bpf and places governed process trees in their own cgroups.
NoNewPrivileges=false
LockPersonality=true

[Install]
WantedBy=multi-user.target
Also=prx-sd-dns.socket
EOF
    # The DNS proxy socket of default protection (B0 design 4.4).
    $MAYBE_SUDO tee /etc/systemd/system/prx-sd-dns.socket > /dev/null <<'EOF'
[Unit]
Description=Sylvode SD DNS proxy socket for governed programs
Documentation=https://github.com/prx-sd/prx-sd
# B0 design 4.4 and 4.5: the kernel rewrites the DNS traffic of governed
# (untrusted) programs to this address, which is distinct from the
# systemd-resolved stubs 127.0.0.53 and 127.0.0.54. systemd holds the
# privileged port across service restarts, so no governed program can bind it
# while prx-sd restarts. Trusted programs never use it.
Before=prx-sd.service

[Socket]
ListenDatagram=127.0.83.68:53
ListenStream=127.0.83.68:53
# 127.0.0.0/8 is local on lo; FreeBind keeps the bind independent of the
# order in which interfaces come up.
FreeBind=true
Service=prx-sd.service

[Install]
WantedBy=sockets.target
EOF

    # The password prompt of the "Trust this program" button of sd agent
    # (pkexec matches the installed path of sd).
    if [ -d /usr/share/polkit-1/actions ]; then
        $MAYBE_SUDO tee /usr/share/polkit-1/actions/org.sylvode.prx-sd.policy >/dev/null <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>Sylvode SD</vendor>
  <vendor_url>https://sylvode.org</vendor_url>
  <icon_name>security-high</icon_name>
  <action id="org.sylvode.prx-sd.trust">
    <description>Change what Sylvode SD default protection allows</description>
    <message>An administrator's password is required to let a program past Sylvode SD default protection.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">${BIN_DIR}/sd</annotate>
  </action>
</policyconfig>
EOF
    fi

    # Desktop notice autostart and LibreOffice macro policy are only written
    # when default protection is not disabled via `--no-protection` (R2-10).
    if [ "$NO_PROTECTION" != "1" ]; then
        # The protection notices of each desktop session (sd agent): what was
        # refused, stopped or put back, and the "Trust this program" button.
        $MAYBE_SUDO install -d -m 0755 /etc/xdg/autostart
        $MAYBE_SUDO tee /etc/xdg/autostart/prx-sd-agent.desktop >/dev/null <<EOF
[Desktop Entry]
Type=Application
Name=Sylvode SD protection notices
Comment=Tells you what default protection blocked, stopped or put back
Exec=${BIN_DIR}/sd agent
Icon=security-high
Terminal=false
NoDisplay=true
X-GNOME-Autostart-enabled=true
EOF

        # LibreOffice macro security (as packaged): macros in a downloaded
        # document never run, and no profile or program can lower that.
        local lo
        for lo in /usr/lib/libreoffice /usr/lib64/libreoffice; do
            if [ -d "$lo/share/registry" ]; then
                $MAYBE_SUDO tee "$lo/share/registry/prx-sd.xcd" >/dev/null <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!-- Sylvode SD default protection: LibreOffice macro security (very high, no trusted locations, finalized). -->
<oor:data xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:oor="http://openoffice.org/2001/registry">
  <dependency file="main"/>
  <oor:component-data oor:name="Common" oor:package="org.openoffice.Office">
    <node oor:name="Security">
      <node oor:name="Scripting">
        <prop oor:name="MacroSecurityLevel" oor:op="fuse" oor:finalized="true">
          <value>3</value>
        </prop>
        <prop oor:name="SecureURL" oor:op="fuse" oor:finalized="true">
          <value/>
        </prop>
      </node>
    </node>
  </oor:component-data>
</oor:data>
EOF
                $MAYBE_SUDO chmod 644 "$lo/share/registry/prx-sd.xcd"
            fi
        done
    else
        info "Skipping desktop autostart and LibreOffice policy writes (--no-protection)."
    fi

    $MAYBE_SUDO systemctl daemon-reload
    success "Systemd service installed at ${service_file}"

    # Default protection is on by default, as with the packages: the first
    # install turns it on (the service then learns the programs already
    # installed); afterwards the administrator's choice stands, and a
    # re-install restarts a running service so the new binary runs at once.
    local marker="${SERVICE_DATA_DIR}/.default-protection-enabled"
    if [ ! -d /run/systemd/system ]; then
        warn "systemd is not running; protection is installed but not started."
        PROTECTION_STATE="installed, not started (no systemd)"
    elif [ "$NO_PROTECTION" = "1" ]; then
        if systemctl is-active --quiet prx-sd.service 2>/dev/null; then
            PROTECTION_STATE="installed, not requested to start (existing service still active)"
        else
            PROTECTION_STATE="installed, not requested to start (--no-protection)"
        fi
        info "  Turn it on with: sudo systemctl enable --now prx-sd"
    elif [ ! -e "$marker" ]; then
        if $MAYBE_SUDO systemctl enable prx-sd-dns.socket prx-sd.service >/dev/null 2>&1; then
            $MAYBE_SUDO touch "$marker"
            $MAYBE_SUDO systemctl --no-block restart prx-sd.service || true
            PROTECTION_STATE="on (starting; sd status shows when it is ready)"
            success "Default protection is on."
            info "  Turn it off with: sudo systemctl disable --now prx-sd"
        else
            warn "The protection service could not be enabled; see: systemctl status prx-sd"
            PROTECTION_STATE="installed, could not be enabled"
        fi
    else
        $MAYBE_SUDO systemctl --no-block try-restart prx-sd.service || true
        if systemctl is-enabled prx-sd.service >/dev/null 2>&1; then
            PROTECTION_STATE="on"
        else
            PROTECTION_STATE="off (turned off earlier; sudo systemctl enable --now prx-sd turns it on)"
        fi
    fi
}

# --- Install launchd plist (macOS) -------------------------------------------

install_launchd_plist() {
    if [ "$INSTALL_MODE" = "user" ]; then
        if [ "$NO_PROTECTION" = "1" ]; then
            PROTECTION_STATE="user install, background agent not requested (--no-protection)"
            return 0
        fi
        local plist_dir="${HOME}/Library/LaunchAgents"
        local plist_file="${plist_dir}/com.prxsd.daemon.plist"
        mkdir -p "$plist_dir"
        info "Installing user launchd agent at ${plist_file}..."
        cat > "$plist_file" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.prxsd.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>${BIN_DIR}/sd</string>
        <string>monitor</string>
        <string>${HOME}</string>
        <string>--data-dir</string>
        <string>${DATA_DIR}</string>
    </array>
    <key>RunAtLoad</key>
    <false/>
</dict>
</plist>
EOF
        chmod 644 "$plist_file"
        PROTECTION_STATE="user launchd agent installed, not started"
        success "User launchd plist installed at ${plist_file}"
        info "  Load with: launchctl bootstrap gui/$(id -u) ${plist_file}"
        return 0
    fi

    local plist_file="/Library/LaunchDaemons/com.prxsd.daemon.plist"
    info "Installing launchd daemon..."

    $MAYBE_SUDO tee "$plist_file" > /dev/null <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.prxsd.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>${BIN_DIR}/sd</string>
        <string>monitor</string>
        <string>/Users</string>
        <string>/tmp</string>
        <string>--data-dir</string>
        <string>${DATA_DIR}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>/var/log/prx-sd.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/prx-sd.err</string>
</dict>
</plist>
EOF

    $MAYBE_SUDO chmod 644 "$plist_file"
    $MAYBE_SUDO chown root:wheel "$plist_file"
    success "Launchd plist installed at ${plist_file}"
    info "  Load with: sudo launchctl bootstrap system ${plist_file}"
}

if [ "$OS" = "linux" ]; then
    install_systemd_service
elif [ "$OS" = "macos" ]; then
    install_launchd_plist
fi

# --- Install shell completions -----------------------------------------------

install_completions() {
    info "Installing shell completions..."

    # Bash completions (strictly scoped to user vs system)
    local bash_comp_dir=""
    if [ "$INSTALL_MODE" != "user" ] && [ -d "/etc/bash_completion.d" ]; then
        bash_comp_dir="/etc/bash_completion.d"
    else
        bash_comp_dir="${HOME}/.local/share/bash-completion/completions"
        mkdir -p "$bash_comp_dir"
    fi

    local bash_src=""
    # Try to find shipped completions next to the installer
    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
    if [ -f "${script_dir}/packaging/completions/sd.bash" ]; then
        bash_src="${script_dir}/packaging/completions/sd.bash"
    fi

    if [ -n "$bash_src" ]; then
        if [ "$bash_comp_dir" = "/etc/bash_completion.d" ]; then
            $MAYBE_SUDO cp "$bash_src" "${bash_comp_dir}/sd"
        else
            cp "$bash_src" "${bash_comp_dir}/sd"
        fi
        success "Bash completions installed"
    fi

    # Zsh completions
    local zsh_src=""
    if [ -f "${script_dir}/packaging/completions/sd.zsh" ]; then
        zsh_src="${script_dir}/packaging/completions/sd.zsh"
    fi

    if [ -n "$zsh_src" ]; then
        local zsh_comp_dir="${HOME}/.zsh/completions"
        if [ "$INSTALL_MODE" != "user" ] && [ -d "/usr/local/share/zsh/site-functions" ] && [ -w "/usr/local/share/zsh/site-functions" ]; then
            zsh_comp_dir="/usr/local/share/zsh/site-functions"
        else
            mkdir -p "$zsh_comp_dir"
        fi
        if [ "$zsh_comp_dir" = "/usr/local/share/zsh/site-functions" ]; then
            $MAYBE_SUDO cp "$zsh_src" "${zsh_comp_dir}/_sd"
        else
            cp "$zsh_src" "${zsh_comp_dir}/_sd"
        fi
        success "Zsh completions installed"
    fi

    # Fish completions
    local fish_src=""
    if [ -f "${script_dir}/packaging/completions/sd.fish" ]; then
        fish_src="${script_dir}/packaging/completions/sd.fish"
    fi

    if [ -n "$fish_src" ]; then
        local fish_comp_dir="${HOME}/.config/fish/completions"
        mkdir -p "$fish_comp_dir"
        cp "$fish_src" "${fish_comp_dir}/sd.fish"
        success "Fish completions installed"
    fi
}

install_completions

# --- Summary -----------------------------------------------------------------

echo ""
printf "${GREEN}${BOLD}Sylvode SD installed successfully!${RESET}\n"
echo ""
echo "  Binary:    ${BIN_DIR}/sd"
echo "  Data dir:  ${DATA_DIR}"
if [ "$OS" = "linux" ]; then
    echo "  Default protection: ${PROTECTION_STATE}"
fi
echo ""
echo "Quick start:"
echo "  sd scan /path/to/check       # Scan files for threats"
echo "  sd status                     # Is default protection on?"
echo "  sd update                     # Update signature database"
echo "  sd info                       # Show engine status"
echo ""

# Check if binary is on PATH
if ! command -v sd >/dev/null 2>&1; then
    warn "The directory ${BIN_DIR} is not in your PATH."
    echo "  Add it with:  export PATH=\"${BIN_DIR}:\$PATH\""
    echo ""
fi
