#!/usr/bin/env bash
set -euo pipefail

# wp-perms.sh — Diagnose and (optionally) apply WordPress permissions for SFTP + Apache/PHP-FPM
#
# Usage:
#   bash wp-perms.sh                         # checks only (dry-run)
#   sudo bash wp-perms.sh --apply            # apply perms (recommended)
#   sudo bash wp-perms.sh --apply --acl      # apply perms + default ACLs on uploads
#
# Optional env overrides:
#   WP_ROOT=/var/www/html SFTP_USER=ec2-user WEB_USER=apache WEB_GROUP=apache bash wp-perms.sh

### Defaults (override via env or flags)
WP_ROOT="${WP_ROOT:-/var/www/html}"
SFTP_USER="${SFTP_USER:-ec2-user}"
WEB_USER="${WEB_USER:-apache}"
WEB_GROUP="${WEB_GROUP:-apache}"

APPLY=0
USE_ACL=0

log() { printf '%s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

need_cmd() { command -v "$1" >/dev/null 2>&1 || die "Missing required command: $1"; }

run() {
  # prints and runs commands; respects APPLY flag
  if [[ "$APPLY" -eq 1 ]]; then
    log "+ $*"
    eval "$@"
  else
    log "~ $*"
  fi
}

usage() {
  cat <<EOF
wp-perms.sh — WordPress permission check + apply

Flags:
  --apply         Apply permission fixes (otherwise dry-run checks only)
  --acl           Also set default ACLs on uploads (requires 'acl' pkg and setfacl)
  --wp-root PATH  Set WP root (default: ${WP_ROOT})
  --sftp-user U   Set SFTP user (default: ${SFTP_USER})
  --web-user U    Set web user (default: ${WEB_USER})
  --web-group G   Set web group (default: ${WEB_GROUP})
  -h, --help      Show help

Examples:
  bash wp-perms.sh
  sudo bash wp-perms.sh --apply
  sudo bash wp-perms.sh --apply --acl --wp-root /srv/www/site
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --acl) USE_ACL=1; shift ;;
    --wp-root) WP_ROOT="$2"; shift 2 ;;
    --sftp-user) SFTP_USER="$2"; shift 2 ;;
    --web-user) WEB_USER="$2"; shift 2 ;;
    --web-group) WEB_GROUP="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown arg: $1 (use --help)";;
  esac
done

need_cmd stat
need_cmd find
need_cmd id
need_cmd ps
need_cmd grep
need_cmd awk
need_cmd sed
need_cmd namei || true

UPLOADS="${WP_ROOT%/}/wp-content/uploads"
WPCONTENT="${WP_ROOT%/}/wp-content"
WPCONFIG="${WP_ROOT%/}/wp-config.php"

log "== Settings =="
log "WP_ROOT   = $WP_ROOT"
log "UPLOADS   = $UPLOADS"
log "SFTP_USER = $SFTP_USER"
log "WEB_USER  = $WEB_USER"
log "WEB_GROUP = $WEB_GROUP"
log "MODE      = $([[ "$APPLY" -eq 1 ]] && echo APPLY || echo CHECK-ONLY)"
log ""

# Basic sanity
[[ -d "$WP_ROOT" ]] || die "WP_ROOT not found: $WP_ROOT"
[[ -d "$WPCONTENT" ]] || warn "wp-content not found at: $WPCONTENT (is WP_ROOT correct?)"
[[ -d "$UPLOADS" ]] || warn "uploads dir not found at: $UPLOADS (WordPress will create it; perms matter)"
[[ -f "$WPCONFIG" ]] || warn "wp-config.php not found at: $WPCONFIG (is WP_ROOT correct?)"

if [[ "$APPLY" -eq 1 ]]; then
  [[ $EUID -eq 0 ]] || die "Apply mode requires root. Run: sudo bash $0 --apply [options]"
fi

log "== 1) Who runs Apache/PHP-FPM? =="
if [[ -f /etc/httpd/conf/httpd.conf ]]; then
  grep -R "^\s*User\|^\s*Group" /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf 2>/dev/null || true
else
  warn "/etc/httpd/conf/httpd.conf not found (is Apache installed?)"
fi
ps -eo user,group,comm | egrep 'httpd|apache|php-fpm' | head -n 50 || true
if compgen -G "/etc/php-fpm.d/*.conf" > /dev/null; then
  grep -R "^\s*user\s*=\|^\s*group\s*=\|^\s*listen\.owner\s*=\|^\s*listen\.group\s*=" /etc/php-fpm.d/*.conf 2>/dev/null || true
fi
log ""

log "== 2) Path permission chain (uploads) =="
if command -v namei >/dev/null 2>&1; then
  namei -l "$UPLOADS" 2>/dev/null || true
else
  warn "namei not available; install 'util-linux' for path chain checks"
fi
log ""

log "== 3) Current ownership/perms of key paths =="
for p in "$WP_ROOT" "$WPCONTENT" "$UPLOADS" "$WPCONFIG"; do
  [[ -e "$p" ]] || continue
  stat -c "%n  owner=%U  group=%G  perms=%A (%a)" "$p" || true
done
log ""

log "== 4) World-writable checks (should be empty) =="
find "$WP_ROOT" -xdev -type d -perm -0002 -print 2>/dev/null || true
find "$WP_ROOT" -xdev -type f -perm -0002 -print 2>/dev/null | head -n 50 || true
log ""

log "== 5) SFTP user group membership (must include WEB_GROUP for shared-group model) =="
id "$SFTP_USER" || warn "User not found: $SFTP_USER"
log ""

log "== 6) SELinux (if enabled) =="
if command -v getenforce >/dev/null 2>&1; then
  getenforce || true
  command -v sestatus >/dev/null 2>&1 && sestatus || true
  # lightweight hint only; deeper AVC inspection is noisier
else
  log "SELinux tools not installed (skipping)"
fi
log ""

if [[ "$APPLY" -eq 0 ]]; then
  log "Checks complete. Re-run with: sudo bash $0 --apply"
  exit 0
fi

log "== APPLY: Enforcing recommended permissions model =="
log "Model: shared group; only uploads (and optional cache) are writable by SFTP_USER + WEB_GROUP"
log ""

# 1) Ensure group exists and web user exists
getent group "$WEB_GROUP" >/dev/null || die "Group not found: $WEB_GROUP"
id "$WEB_USER" >/dev/null 2>&1 || die "Web user not found: $WEB_USER"
id "$SFTP_USER" >/dev/null 2>&1 || die "SFTP user not found: $SFTP_USER"

# 2) Add SFTP user to web group (idempotent)
if id -nG "$SFTP_USER" | tr ' ' '\n' | grep -qx "$WEB_GROUP"; then
  log "SFTP user already in group '$WEB_GROUP'"
else
  run "usermod -aG '$WEB_GROUP' '$SFTP_USER'"
  warn "Group membership updated. IMPORTANT: ec2-user must log out/in (or restart SFTP session) to pick up new group."
fi
log ""

# 3) Create uploads dir if missing
if [[ ! -d "$UPLOADS" ]]; then
  run "mkdir -p '$UPLOADS'"
fi

# 4) Lock down baseline perms (non-world-writable)
#    Directories: 755, Files: 644 (conservative)
#    (We will then open up uploads with 2775/664)
log "Setting baseline perms (no world-writable) under WP_ROOT..."
run "find '$WP_ROOT' -xdev -type d -exec chmod 0755 {} \;"
run "find '$WP_ROOT' -xdev -type f -exec chmod 0644 {} \;"

# wp-config.php tighter if present
if [[ -f "$WPCONFIG" ]]; then
  # 640 is a reasonable default (readable by owner+group only)
  run "chmod 0640 '$WPCONFIG' || true"
fi
log ""

# 5) Make uploads writable via shared group + setgid
log "Configuring uploads for shared group write (setgid dirs)..."
run "chown -R '$WEB_USER:$WEB_GROUP' '$UPLOADS'"
run "find '$UPLOADS' -type d -exec chmod 2775 {} \;"
run "find '$UPLOADS' -type f -exec chmod 0664 {} \;"

# Optional: wp-content/cache if present
if [[ -d "${WPCONTENT}/cache" ]]; then
  log "Configuring wp-content/cache similarly..."
  run "chown -R '$WEB_USER:$WEB_GROUP' '${WPCONTENT}/cache'"
  run "find '${WPCONTENT}/cache' -type d -exec chmod 2775 {} \;"
  run "find '${WPCONTENT}/cache' -type f -exec chmod 0664 {} \;"
fi
log ""

# 6) Optional: Default ACLs for uploads
if [[ "$USE_ACL" -eq 1 ]]; then
  if ! command -v setfacl >/dev/null 2>&1; then
    log "Installing ACL tools..."
    run "dnf -y install acl"
  fi
  log "Setting ACLs on uploads (default + recursive): ec2-user and group '$WEB_GROUP' rwx"
  run "setfacl -R -m 'u:${SFTP_USER}:rwx,g:${WEB_GROUP}:rwx' '$UPLOADS'"
  run "setfacl -R -d -m 'u:${SFTP_USER}:rwx,g:${WEB_GROUP}:rwx' '$UPLOADS'"
  log ""
fi

# 7) Report final state
log "== Final state =="
stat -c "%n  owner=%U  group=%G  perms=%A (%a)" "$WP_ROOT" "$WPCONTENT" "$UPLOADS" 2>/dev/null || true
[[ -f "$WPCONFIG" ]] && stat -c "%n  owner=%U  group=%G  perms=%A (%a)" "$WPCONFIG" || true
log ""

log "Done."
log "If SFTP still fails after this:"
log "  1) restart your SFTP session (group membership refresh)"
log "  2) re-check: namei -l '$UPLOADS'"
log "  3) if SELinux is Enforcing, you may need correct contexts on uploads"
