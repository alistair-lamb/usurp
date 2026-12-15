#!/usr/bin/env bash
#
# install-deps.sh - install usurp prerequisites (Linux + macOS)
#
# Required:  arpspoof  (from the dsniff package)
# Optional:  nmap      (host discovery + vendor lookups)
#            tcpdump   (--verify mode; preinstalled on macOS)
#
# Auto-detects the platform and package manager. Safe to re-run: only the
# tools that are actually missing get installed.
#
set -uo pipefail

PROG="${0##*/}"
ASSUME_YES=0

# ---------------------------------------------------------------- output ----
if [ -t 1 ]; then
  R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; B=$'\e[1m'; N=$'\e[0m'
else
  R=""; G=""; Y=""; C=""; B=""; N=""
fi
say()  { printf '%s[*]%s %s\n' "$C" "$N" "$*"; }
ok()   { printf '%s[+]%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s[!]%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

confirm() {
  [ "$ASSUME_YES" -eq 1 ] && return 0
  printf '%s%s%s [y/N] ' "$B" "$1" "$N"
  read -r r; case "$r" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes)  ASSUME_YES=1; shift ;;
    -h|--help) printf 'Usage: %s [-y]\n  -y, --yes   install without prompting\n' "$PROG"; exit 0 ;;
    *)         die "unknown option '$1' (try -h)" ;;
  esac
done

# ---- what binaries do we still need? (binary name, not package name) ----
missing=()
have arpspoof || missing+=(arpspoof)
have nmap     || missing+=(nmap)
have tcpdump  || missing+=(tcpdump)

if [ "${#missing[@]}" -eq 0 ]; then
  ok "all prerequisites already present (arpspoof, nmap, tcpdump)"
  exit 0
fi
say "missing: ${missing[*]}"

# ------------------------------------------------------------- installers ----
install_linux() {
  local pkgs=() m p su="" mgr=""

  for m in "${missing[@]}"; do
    case "$m" in
      arpspoof) pkgs+=(dsniff) ;;     # arpspoof ships inside dsniff
      *)        pkgs+=("$m") ;;
    esac
  done

  if   have apt-get; then mgr=apt-get
  elif have dnf;     then mgr=dnf
  elif have yum;     then mgr=yum
  elif have pacman;  then mgr=pacman
  elif have zypper;  then mgr=zypper
  else die "no supported package manager found (apt/dnf/yum/pacman/zypper)"
  fi
  say "package manager: $mgr"

  if [ "$(id -u)" -ne 0 ]; then
    have sudo || die "need root or sudo to install packages"
    su=sudo
  fi

  confirm "install [ ${pkgs[*]} ] via $mgr?" || die "aborted"

  case "$mgr" in
    apt-get)
      $su apt-get update
      $su apt-get install -y "${pkgs[@]}"
      ;;
    dnf)
      $su dnf install -y "${pkgs[@]}"
      ;;
    yum)
      if printf '%s\n' "${pkgs[@]}" | grep -qx dsniff; then
        warn "dsniff lives in EPEL on RHEL/CentOS; enabling it: $su yum install -y epel-release"
        $su yum install -y epel-release || warn "could not enable EPEL automatically"
      fi
      $su yum install -y "${pkgs[@]}"
      ;;
    pacman)
      # dsniff is AUR-only on Arch; install whatever is in the official repos.
      local official=() aur=()
      for p in "${pkgs[@]}"; do
        if [ "$p" = dsniff ]; then aur+=("$p"); else official+=("$p"); fi
      done
      [ "${#official[@]}" -gt 0 ] && $su pacman -S --needed --noconfirm "${official[@]}"
      [ "${#aur[@]}" -gt 0 ] &&
        warn "dsniff is not in the official Arch repos - install from the AUR (e.g. 'yay -S dsniff')"
      ;;
    zypper)
      $su zypper install -y "${pkgs[@]}"
      ;;
  esac
}

install_macos() {
  [ "$(id -u)" -eq 0 ] &&
    die "do not run this as root on macOS - Homebrew refuses root. Re-run without sudo."
  have brew || die "Homebrew not found. Install it from https://brew.sh then re-run $PROG"

  local pkgs=() m
  for m in "${missing[@]}"; do
    case "$m" in
      arpspoof) pkgs+=(dsniff) ;;
      tcpdump)  warn "tcpdump ships with macOS (/usr/sbin/tcpdump) - skipping" ;;
      *)        pkgs+=("$m") ;;
    esac
  done

  if [ "${#pkgs[@]}" -eq 0 ]; then
    say "nothing to install via brew"
  else
    confirm "brew install ${pkgs[*]}?" || die "aborted"
    brew install "${pkgs[@]}"
  fi

  warn "note: dsniff on Apple Silicon can exit immediately due to an old libpcap API."
  warn "if arpspoof dies at launch, build dsniff against a patched libpcap (see README)."
}

case "$(uname -s)" in
  Linux)  install_linux ;;
  Darwin) install_macos ;;
  *)      die "unsupported platform '$(uname -s)' - Linux and macOS only" ;;
esac

# ------------------------------------------------------------- verify ----
echo
say "verifying ..."
fail=0
for b in arpspoof nmap tcpdump; do
  if have "$b"; then
    ok "$b -> $(command -v "$b")"
  else
    warn "$b: still missing"
    [ "$b" = arpspoof ] && fail=1
  fi
done
echo

if [ "$fail" -eq 1 ]; then
  die "arpspoof is still missing - arpsweep cannot run without it"
fi
ok "prerequisites ready - try: sudo ./usurp.sh -h"
