#!/usr/bin/env bash
# pi-security installer.
#
#   1. installs pi (https://pi.dev) when it is missing
#   2. installs the pi packages pi-security works with
#   3. runs npm install and npm run build in this directory
#   4. registers pi-security as a global pi package
#
# Safe to run again: every step skips or refreshes what is already there.
#
# Environment:
#   NO_COLOR=1                  disable colored output
#   PI_SECURITY_SKIP_BROWSER=1  passed to npm install (no browser download)
#   PI_SECURITY_SKIP_SUDO=1     passed to npm install (print root steps instead of running them)
#   PI_SECURITY_AUTO_SUDO=1     passed to npm install (run root steps without asking)
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PI_INSTALLER_URL="https://pi.dev/install.sh"
MIN_NODE="22.19.0"

PACKAGES=(
	"npm:pi-web-access"
	"npm:pi-subagents"
	"npm:@gotgenes/pi-anthropic-auth"
	"npm:@juicesharp/rpiv-ask-user-question"
	"git:github.com/juhyun167/pi-claude-usage"
	"git:github.com/juhyun167/pi-claude-web-search"
)

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
	BOLD=$'\033[1m' DIM=$'\033[2m' RED=$'\033[31m' GREEN=$'\033[32m' YELLOW=$'\033[33m' BLUE=$'\033[34m' RESET=$'\033[0m'
else
	BOLD="" DIM="" RED="" GREEN="" YELLOW="" BLUE="" RESET=""
fi

STEP=0
TOTAL=4
step() { STEP=$((STEP + 1)); printf '\n%s[%d/%d] %s%s\n' "$BLUE$BOLD" "$STEP" "$TOTAL" "$1" "$RESET"; }
info() { printf '%s\n' "$1"; }
ok() { printf '%sOK%s    %s\n' "$GREEN" "$RESET" "$1"; }
warn() { printf '%sWARN%s  %s\n' "$YELLOW" "$RESET" "$1" >&2; }
die() { printf '%sERROR%s %s\n' "$RED$BOLD" "$RESET" "$1" >&2; exit 1; }
run() {
	printf '%s$ %s%s\n' "$DIM" "$*" "$RESET"
	"$@"
}

trap 'die "installation failed (line $LINENO); fix the problem above and run ./install.sh again"' ERR

version_ge() { # version_ge <have> <need>
	[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

printf '%spi-security installer%s\n' "$BOLD" "$RESET"
info "directory: $ROOT"

case "$(uname -s)" in
	Darwin | Linux) ;;
	*) die "unsupported operating system: $(uname -s) (macOS and Linux only)" ;;
esac
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v git >/dev/null 2>&1 || die "git is required (some pi packages are installed from git)"
[ -f "$ROOT/package.json" ] || die "package.json not found next to install.sh"

# ---- 1. pi ------------------------------------------------------------------------------------

step "Install pi"
# The pi installer puts the binary in ~/.pi/agent/bin; make it visible to this script.
export PATH="$HOME/.pi/agent/bin:$PATH"
if command -v pi >/dev/null 2>&1; then
	ok "pi is already installed ($(pi --version 2>&1 | head -n1))"
else
	info "downloading the installer from $PI_INSTALLER_URL"
	curl -fsSL "$PI_INSTALLER_URL" | sh
	hash -r
	command -v pi >/dev/null 2>&1 || die "pi was installed but is not on PATH; open a new shell and run ./install.sh again"
	ok "pi installed ($(pi --version 2>&1 | head -n1))"
fi

# ---- 2. pi packages ---------------------------------------------------------------------------

step "Install pi packages"
for pkg in "${PACKAGES[@]}"; do
	run pi install "$pkg"
done
ok "${#PACKAGES[@]} packages installed"

# ---- 3. npm install and build -----------------------------------------------------------------

step "Install dependencies and build"
command -v node >/dev/null 2>&1 || die "Node.js $MIN_NODE or later is required (https://nodejs.org)"
command -v npm >/dev/null 2>&1 || die "npm is required"
NODE_VERSION=$(node -p 'process.versions.node')
version_ge "$NODE_VERSION" "$MIN_NODE" || die "Node.js $MIN_NODE or later is required (found $NODE_VERSION)"
info "Node.js $NODE_VERSION"
cd "$ROOT"
# npm install also runs scripts/postinstall.mjs: sandbox runtime patch, browser download, and (Linux)
# the root steps, which ask for confirmation on the terminal before using sudo.
run npm install
run npm run build
ok "build finished: dist/"

# ---- 4. register ------------------------------------------------------------------------------

step "Register pi-security with pi"
run pi install "$ROOT"
ok "pi-security registered globally"

printf '\n%sDone.%s Start pi and run %s/security-review%s to begin.\n' "$GREEN$BOLD" "$RESET" "$BOLD" "$RESET"
info "Run /login in pi first if no model provider is connected yet."
