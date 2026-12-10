#!/usr/bin/env bash
#
# setup-client-linux.sh — Valhuntir LLM Client Setup for Linux
#
# Configures an LLM client to connect to Valhuntir. Two modes:
#   Local (on SIFT): delegates to vhir setup client
#   Remote:          pure bash — curl join, config generation, asset deployment
#
# All remote deployments target ~/vhir/ as a fixed workspace directory.
# Forensic controls (hooks, permissions, sandbox) only apply when Claude Code
# is launched from within ~/vhir/ or a subdirectory.
#
# Usage:
#   ./setup-client-linux.sh                                   # Auto-detect mode
#   ./setup-client-linux.sh --client=claude-code -y           # Local, non-interactive
#   ./setup-client-linux.sh --sift=https://IP:4508 --code=XX  # Remote mode
#   ./setup-client-linux.sh --uninstall                       # Remove Valhuntir workspace
#   ./setup-client-linux.sh -h                                # Help
#
set -euo pipefail

# =============================================================================
# Parse Arguments
# =============================================================================

AUTO_YES=false
CLIENT=""
EXAMINER_NAME=""
SIFT_URL=""
JOIN_CODE=""
CA_CERT=""
UNINSTALL=false

for arg in "$@"; do
    case "$arg" in
        -y|--yes)          AUTO_YES=true ;;
        --client=*)        CLIENT="${arg#*=}" ;;
        --examiner=*)      EXAMINER_NAME="${arg#*=}" ;;
        --sift=*)          SIFT_URL="${arg#*=}" ;;
        --code=*)          JOIN_CODE="${arg#*=}" ;;
        --ca-cert=*)       CA_CERT="${arg#*=}" ;;
        --uninstall)       UNINSTALL=true ;;
        -h|--help)
            echo "Usage: setup-client-linux.sh [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --client=CLIENT    LLM client (claude-code, codex, librechat)"
            echo "  --examiner=NAME    Examiner identity"
            echo "  --sift=URL         Gateway URL (forces remote mode)"
            echo "  --code=CODE        Join code (remote mode)"
            echo "  --ca-cert=PATH     CA certificate for TLS verification"
            echo "  --uninstall        Remove Valhuntir workspace and forensic controls"
            echo "  -y, --yes          Accept all defaults (non-interactive)"
            echo "  -h, --help         Show this help"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg (use -h for help)"
            exit 1
            ;;
    esac
done

# =============================================================================
# Colors and Helpers
# =============================================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

# The text is printed as is: a "\" in it (a URL's, say) is never read as an escape
# shellcheck disable=SC2059  # each format is the colours' own text
info()   { printf "${BLUE}[INFO]${NC} %s\n" "$*"; }
# shellcheck disable=SC2059
ok()     { printf "${GREEN}[OK]${NC} %s\n" "$*"; }
# shellcheck disable=SC2059
warn()   { printf "${YELLOW}[WARN]${NC} %s\n" "$*"; }

# VHIR_SHOWN is $1 for the terminal: each control character (C0, DEL, C1), each
# byte that isn't part of a UTF-8 character, U+FFFE and U+FFFF, and U+2028 and
# U+2029 escaped as \t, \n, \r or \xNN (a byte each).
# VHIR_CONTROL is yes when $1 held one, else no.
vhir_shown() {
    local k n c lo hi o ch three
    local -a v
    # shellcheck disable=SC2207  # od's words are the bytes' numbers
    v=($(printf '%s' "$1" | od -An -v -tu1))
    VHIR_SHOWN="" VHIR_CONTROL=no
    k=0
    while (( k < ${#v[@]} )); do
        n=0 lo=128 hi=191
        if (( v[k] >= 194 && v[k] <= 223 )); then n=1
        elif (( v[k] >= 224 && v[k] <= 239 )); then n=2
        elif (( v[k] >= 240 && v[k] <= 244 )); then n=3
        fi
        case ${v[k]} in  # no overlong form, no surrogate, nothing past U+10FFFF
            224) lo=160 ;;
            237) hi=159 ;;
            240) lo=144 ;;
            244) hi=143 ;;
        esac
        for (( c = 1; c <= n; c++ )); do
            if (( k + c >= ${#v[@]} || v[k + c] < lo || v[k + c] > hi )); then
                n=0
            fi
            lo=128 hi=191
        done
        three=no
        if (( n == 2 && v[k] == 239 && v[k + 1] == 191 && v[k + 2] >= 190 )); then
            three=yes  # U+FFFE and U+FFFF, which aren't characters: no YAML parser takes them
        elif (( n == 2 && v[k] == 226 && v[k + 1] == 128 && v[k + 2] >= 168 && v[k + 2] <= 169 )); then
            three=yes  # U+2028 and U+2029, which a YAML quoted string folds
        fi
        if (( n == 1 && v[k] == 194 && v[k + 1] < 160 )); then  # C1, as UTF-8
            printf -v ch '\\x%02x' "${v[k + 1]}"
            VHIR_CONTROL=yes
        elif [[ $three == yes ]]; then
            printf -v ch '\\x%02x\\x%02x\\x%02x' "${v[k]}" "${v[k + 1]}" "${v[k + 2]}"
            VHIR_CONTROL=yes
        elif (( n == 0 && (v[k] < 32 || v[k] >= 127) )); then
            case ${v[k]} in
                9) ch='\t' ;;
                10) ch='\n' ;;
                13) ch='\r' ;;
                *) printf -v ch '\\x%02x' "${v[k]}" ;;
            esac
            VHIR_CONTROL=yes
        else
            ch=""
            for (( c = 0; c <= n; c++ )); do
                printf -v o '%03o' "${v[k + c]}"
                # shellcheck disable=SC2059  # the format is the byte's escape
                printf -v ch "%s\\$o" "$ch"
            done
        fi
        VHIR_SHOWN+=$ch
        k=$(( k + n + 1 ))
    done
}
# No client's file can hold a gateway address with a control character (or bytes
# that aren't UTF-8): it is refused before any is written
refuse_control_url() {
    vhir_shown "$1"
    if [[ "$VHIR_CONTROL" == yes ]]; then
        err "The gateway address $VHIR_SHOWN can't be used: it contains a control character."
        exit 1
    fi
}

# A user's file is backed up (mode kept) before it's changed or removed, with
# the command that puts it back. backup_file FILE owner-only: FILE holds the
# gateway token, so the backup is made 0600 (empty, under umask 077) before its
# bytes go in, whatever FILE's mode.
backup_file() {
    local f="$1" base bak n=1
    base="$f.vhir-backup-$(date -u +%Y%m%dT%H%M%SZ)"
    bak="$base"
    while [[ -e "$bak" ]]; do n=$((n + 1)); bak="$base-$n"; done
    if [[ "${2:-}" == owner-only ]]; then
        (umask 077 && : > "$bak") || return 1
        cat "$f" > "$bak" || return 1
    else
        cp -p "$f" "$bak"
    fi
    warn "Backed up $f -> $bak"
    printf '    To undo: cp -p %q %q\n' "$bak" "$f"
}
# A file that holds the gateway token is only its owner's (0600) before the token
# goes in: each one named that is already there is made 0600 first. A new one is
# made under umask 077. Fails at the first file it can't make 0600.
owner_only() {
    local f
    for f in "$@"; do
        if [[ -e "$f" ]]; then chmod 600 "$f" || return 1; fi
    done
}
# Move a new version ($1) over a file ($2), backing the file up if that changes
# it; a 3rd argument (owner-only) goes to backup_file.
replace_file() {
    if [[ -f "$2" ]] && ! cmp -s "$1" "$2"; then backup_file "$2" ${3:+"$3"}; fi
    cat "$1" > "$2"
    rm -f "$1"
}
# vhir_block NAME VALUE sets NAME to VALUE ("" removes it) in Valhuntir's block,
# first in ~/.bashrc if bash is installed and ~/.zshenv if zsh is; false if neither.
# Claude Code's CA line from an older install (marked "# vhir-gateway-ca") is
# carried into the block as it was; none is added where vhir wrote none. That
# line is always the block's last, as vhir setup client writes it.
vhir_block() {
    local l="" sh rc="" tmp o
    [[ -n "$2" ]] && l="export $1='$(printf %s "$2" | sed "s/'/'\\\\''/g")'"
    o=$(sed -n 's/^\(export NODE_EXTRA_CA_CERTS=.*\)  # vhir-gateway-ca$/\1/p' \
        "$HOME/.bashrc" "$HOME/.zshenv" "$HOME/.zshrc" 2> /dev/null | head -n 1 || true)
    for sh in bash:.bashrc zsh:.zshenv; do
        command -v "${sh%:*}" > /dev/null || continue
        rc="$HOME/${sh#*:}" tmp=$(mktemp)
        [[ -e "$rc" ]] || : > "$rc"
        VB_P="export $1=" VB_L="$l" VB_O="$o" awk 'NR == 1 { b = $0 } NR == 2 { e = $0 } NR < 3 { next }
            $0 == b && !s { s = 1; next }
            s == 1 && $0 == e { s = 2; next }
            s == 1 { if (index($0, ENVIRON["VB_P"]) == 1) { $0 = ENVIRON["VB_L"]; d = 1 }
                     if (index($0, "export NODE_EXTRA_CA_CERTS=") == 1) { nd = 1; n = n $0 "\n"; next }
                     if ($0 != "") k = k $0 "\n"; next }
            !/  # vhir-gateway-ca$|^export (VHIR|Valhuntir)_EXAMINER=[^$]*$/ { r = r $0 "\n" }
            END { if (!nd && ENVIRON["VB_O"] != "" && ENVIRON["VB_P"] != "export NODE_EXTRA_CA_CERTS=")
                      n = ENVIRON["VB_O"] "\n"
                  if (!d && ENVIRON["VB_L"] != "") k = k ENVIRON["VB_L"] "\n"
                  printf "%s\n%s%s%s\n%s", b, k, n, e, r }' - "$rc" > "$tmp" << 'EOF'
# BEGIN Valhuntir managed block (vhir setup client)
# END Valhuntir managed block
EOF
        cmp -s "$tmp" "$rc" || cat "$tmp" > "$rc"
        rm -f "$tmp"
    done
    local z="$HOME/.zshrc"  # an older install wrote here: its old lines go, it gets no block
    if [[ -f "$z" && ! "$z" -ef "$HOME/.zshenv" && ! "$z" -ef "$HOME/.bashrc" ]]; then
        tmp=$(mktemp)
        grep -Ev '  # vhir-gateway-ca$|^export (VHIR|Valhuntir)_EXAMINER=[^$]*$' "$z" > "$tmp" || true
        cmp -s "$tmp" "$z" || cat "$tmp" > "$z"
        rm -f "$tmp"
    fi
    [[ -n "$rc" ]]
}
# Codex and Claude Code trust the gateway's self-signed CA only through their
# environment. set_gateway_ca VAR WHO START [FALLBACK...] sets VAR to the CA in
# the shell profile when the gateway uses https; WHO names the client, START its
# start command, FALLBACK a variable the client reads when VAR is unset.
set_gateway_ca() {
    local var="$1" who="$2" start="$3" ca ours user="" v val
    shift 3
    [[ "$GATEWAY_URL" == https://* ]] || { vhir_block "$var" "" || true; return 0; }
    ca="${CA_CERT:-}"
    [[ -z "$ca" && -f "$HOME/.vhir/tls/ca-cert.pem" ]] && ca="$HOME/.vhir/tls/ca-cert.pem"
    [[ -n "$ca" && "$ca" != /* ]] && ca="$PWD/$ca"
    ours=$(sed -n '/^# BEGIN Valhuntir managed/,/^# END Valhuntir managed/p;/  # vhir-gateway-ca$/p' \
        "$HOME/.bashrc" "$HOME/.zshenv" "$HOME/.zshrc" 2> /dev/null || true)  # vhir's own lines
    for v in "$var" "$@"; do
        val="${!v:-}"
        [[ -z "$val" ]] && continue
        if [[ "$val" != "$ca" && "$ours" != *"$val"* ]]; then
            user="$v=$val"
        fi
        break  # a fallback counts only when VAR is unset
    done
    if [[ -z "$ca" ]]; then
        warn "The gateway uses https. If $who can't connect to it, copy the SIFT's ~/.vhir/tls/ca-cert.pem here and re-run with --ca-cert=PATH."
        vhir_block "$var" "" || true
    elif [[ -n "$user" ]]; then
        warn "${user%%=*} is set to ${user#*=}, which $who uses instead of the gateway's CA. Add $ca to that bundle, or $who can't connect to the gateway."
    elif ! vhir_block "$var" "$ca"; then
        warn "No bash or zsh to set $who's CA in. Start $who with: $var=$(printf %q "$ca") $start"
    else
        ok "Valhuntir's shell block sets $var to $ca, so $who trusts the gateway"
        info "In a terminal opened before now, run: export $var=$(printf %q "$ca")"
    fi
}
# shellcheck disable=SC2059  # each format is the colours' own text
err()    { printf "${RED}[ERROR]${NC} %s\n" "$*"; }
# shellcheck disable=SC2059
header() { printf "\n${BOLD}=== %s ===${NC}\n\n" "$*"; }

# Fetch every skill file skills/MANIFEST lists into $1. Each file is fetched and
# replaced: an edit to a vhir skill is lost on re-run. Counts failures in ERRORS.
fetch_skills() {
    local dest="$1" manifest rel fetched=0
    info "Fetching skills..."
    if ! manifest=$(curl -fsSL "$GITHUB_RAW/sift-mcp/main/skills/MANIFEST" 2>/dev/null); then
        warn "Could not fetch the skills list"
        ERRORS=$((ERRORS + 1))
        return 0
    fi
    while IFS= read -r rel; do
        case "$rel" in
            "" | \#*) continue ;;
            /* | *..* | *[!A-Za-z0-9._/-]*)
                warn "Skipped an unexpected skills path: $rel"
                ERRORS=$((ERRORS + 1))
                continue
                ;;
        esac
        mkdir -p "$(dirname "$dest/$rel")"
        if curl -fsSL "$GITHUB_RAW/sift-mcp/main/skills/$rel" -o "$dest/$rel" 2>/dev/null; then
            fetched=$((fetched + 1))
        else
            warn "Could not fetch skills/$rel"
            ERRORS=$((ERRORS + 1))
        fi
    done <<< "$manifest"
    ok "$fetched skill files"
}


# Under `curl ... | bash` the script itself is stdin: ask on the terminal, or take the default when there is none.
ASK_FD=0
if [[ -z "${BASH_SOURCE[0]-}" ]]; then
    if { : </dev/tty; } 2>/dev/null; then exec 9</dev/tty; ASK_FD=9; else ASK_FD=""; fi
fi
no_tty() { [[ -z "$ASK_FD" ]] && warn "No terminal to ask \"$1\": answering ${2:-nothing}." >&2; }

prompt() {
    local msg="$1" default="${2:-}"
    if $AUTO_YES && [[ -n "$default" ]]; then
        echo "$default"
        return
    fi
    if no_tty "$msg" "$default"; then echo "$default"; return; fi
    if [[ -n "$default" ]]; then
        read -u "$ASK_FD" -rp "$(echo -e "${BOLD}$msg${NC} [$default]: ")" answer
        echo "${answer:-$default}"
    else
        read -u "$ASK_FD" -rp "$(echo -e "${BOLD}$msg${NC}: ")" answer
        echo "$answer"
    fi
}

prompt_yn() {
    local msg="$1" default="${2:-y}"
    if $AUTO_YES; then
        [[ "$default" == "y" ]]
        return
    fi
    local suffix
    if [[ "$default" == "y" ]]; then suffix="[Y/n]"; else suffix="[y/N]"; fi
    read -rp "$(echo -e "${BOLD}$msg${NC} $suffix: ")" answer
    answer="${answer:-$default}"
    [[ "$(echo "$answer" | tr '[:upper:]' '[:lower:]')" == "y" ]]
}

prompt_yn_strict() {
    local msg="$1"
    if no_tty "$msg" n; then return 1; fi
    while true; do
        if ! read -u "$ASK_FD" -rp "$(echo -e "${BOLD}$msg${NC} [y/n]: ")" answer; then
            echo ""
            return 1
        fi
        case "$(echo "$answer" | tr '[:upper:]' '[:lower:]')" in
            y) return 0 ;;
            n) return 1 ;;
            *) echo "    Please enter y or n." ;;
        esac
    done
}

# =============================================================================
# Banner
# =============================================================================

echo ""
echo -e "${BOLD}============================================================${NC}"
echo -e "${BOLD}  Valhuntir — LLM Client Setup (Linux)${NC}"
echo -e "${BOLD}  AI-Assisted Forensic Investigation${NC}"
echo -e "${BOLD}============================================================${NC}"
echo ""

# =============================================================================
# Uninstall
# =============================================================================

if $UNINSTALL; then
    DEPLOY_DIR="$HOME/vhir"
    header "Valhuntir Forensic Controls — Uninstall"

    # Codex: Valhuntir's profile, skills and agent (never ~/.codex/config.toml)
    CODEX_FILES=()
    for f in "$HOME/.codex/valhuntir.config.toml" "$HOME/.codex/agents/finding-skeptic.toml"; do
        [[ -f "$f" ]] && CODEX_FILES+=("$f")
    done
    for d in "$HOME/.agents/skills"/vhir-* "$HOME/.agents/skills/finding-skeptic"; do
        [[ -d "$d" ]] && CODEX_FILES+=("$d")
    done
    if (( ${#CODEX_FILES[@]} > 0 )); then
        echo "  Codex files:"
        printf '    %s\n' "${CODEX_FILES[@]}"
        if prompt_yn_strict "  Remove Valhuntir's Codex profile, skills and agent?"; then
            rm -rf "${CODEX_FILES[@]}"
            ok "Removed Valhuntir's Codex files"
        fi
        echo ""
    fi
    # Valhuntir's shell block and an older install's lines, from every shell file
    for rc in "$HOME/.bashrc" "$HOME/.zshenv" "$HOME/.zshrc"; do
        [[ -f "$rc" ]] || continue
        # a BEGIN with no END would take every line after it: leave that file
        n=$(awk '/^# BEGIN Valhuntir managed block/ && !s { s = 1; n = NR }
            s && /^# END Valhuntir managed block/ { s = 0 }
            END { if (s) print n }' "$rc")
        if [[ -n "$n" ]]; then
            warn "$rc line $n: '# BEGIN Valhuntir managed block' has no END line: this file is left unchanged; remove the block by hand"
            continue
        fi
        tmp=$(mktemp)
        awk '/^# BEGIN Valhuntir managed block/ { s = 1 }
            !s && !/  # vhir-gateway-ca$|^export (VHIR|Valhuntir)_EXAMINER=[^$]*$|# Valhuntir Platform|# vhir-path$|register-python-argcomplete vhir/
            /^# END Valhuntir managed block/ { s = 0 }' "$rc" > "$tmp"
        cmp -s "$tmp" "$rc" || { cat "$tmp" > "$rc"; ok "Removed Valhuntir's lines from $rc"; }
        rm -f "$tmp"
    done


    if [[ ! -d "$DEPLOY_DIR" ]]; then
        info "No Valhuntir workspace found at $DEPLOY_DIR."
        exit 0
    fi

    echo "  Valhuntir workspace: $DEPLOY_DIR"
    if [[ -d "$DEPLOY_DIR/cases" ]]; then
        echo ""
        echo -e "  ${YELLOW}WARNING: $DEPLOY_DIR/cases/ contains case data.${NC}"
        echo "  Back up case data before removing the workspace."
    fi
    echo ""

    if prompt_yn_strict "  Remove entire Valhuntir workspace ($DEPLOY_DIR)?"; then
        rm -rf "$DEPLOY_DIR"
        rm -f "$HOME/.vhir/config.yaml"
        ok "Removed $DEPLOY_DIR"
    else
        echo ""
        echo "  Removing config files only (preserving cases/)..."
        rm -rf "$DEPLOY_DIR/.claude" "$DEPLOY_DIR/.mcp.json"
        for f in CLAUDE.md AGENTS.md FORENSIC_DISCIPLINE.md TOOL_REFERENCE.md; do
            rm -f "$DEPLOY_DIR/$f"
        done
        rm -f "$HOME/.vhir/config.yaml"
        ok "Config files removed. $DEPLOY_DIR/cases/ preserved."
    fi

    # Remove empty ~/.vhir/ directory
    rmdir "$HOME/.vhir" 2>/dev/null || true

    # Claude Desktop config (safety net — old installer wrote this on Linux,
    # even though there's no official Linux build)
    CLAUDE_DESKTOP_CFG="$HOME/.config/claude/claude_desktop_config.json"
    if [[ -f "$CLAUDE_DESKTOP_CFG" ]]; then
        echo ""
        echo "  Claude Desktop config: $CLAUDE_DESKTOP_CFG"
        if prompt_yn_strict "  Remove Claude Desktop config?"; then
            backup_file "$CLAUDE_DESKTOP_CFG" owner-only  # it can hold the token
            rm -f "$CLAUDE_DESKTOP_CFG"
            ok "Removed $CLAUDE_DESKTOP_CFG"
        fi
    fi

    echo ""
    echo "Uninstall complete."
    exit 0
fi

# =============================================================================
# Mode Detection
# =============================================================================

if [[ -n "$SIFT_URL" ]]; then
    # Explicit remote mode
    LOCAL_MODE=false
elif [[ -f "$HOME/.vhir/gateway.yaml" ]] && grep -q "api_keys:" "$HOME/.vhir/gateway.yaml" 2>/dev/null; then
    LOCAL_MODE=true
else
    LOCAL_MODE=false
fi

# =============================================================================
# LOCAL MODE — delegate to vhir setup client
# =============================================================================

if $LOCAL_MODE; then
    info "SIFT platform detected (gateway.yaml found). Using local mode."

    Valhuntir_CMD="$HOME/.vhir/venv/bin/vhir"
    if [[ ! -x "$Valhuntir_CMD" ]]; then
        # Try PATH
        Valhuntir_CMD=$(command -v vhir 2>/dev/null || true)
    fi
    if [[ -z "$Valhuntir_CMD" ]]; then
        err "vhir CLI not found. Run setup-sift.sh first."
        exit 1
    fi

    ARGS=()
    [[ -n "$CLIENT" ]] && ARGS+=(--client="$CLIENT")
    $AUTO_YES && ARGS+=(-y)

    exec "$Valhuntir_CMD" setup client "${ARGS[@]}"
    # exec replaces process — nothing below runs in local mode
fi

# =============================================================================
# REMOTE MODE — pure bash, no Python, no git, no venv
# =============================================================================

info "Remote mode — configuring LLM client to connect to SIFT gateway."

case "$CLIENT" in  # a preset --client skips the menu: refuse a dropped one before the join
    ""|claude-code|codex|librechat) ;;
    open-webui) err "Open WebUI is no longer supported as of 0.6.6.2. Supported clients: Claude Code, Codex and LibreChat."; exit 1 ;;
    *) err "Other / manual client setup is no longer supported as of 0.6.6.2. Supported clients: Claude Code, Codex and LibreChat."; exit 1 ;;
esac

# ---- Phase 1: Prerequisites ----

if ! command -v curl &>/dev/null; then
    err "curl is required"
    exit 1
fi

# ---- Phase 2: Join ----

header "Join Gateway"

if [[ -z "$SIFT_URL" ]]; then
    SIFT_URL=$(prompt "SIFT gateway URL (e.g., https://192.168.1.100:4508)" "")
fi
if [[ -z "$SIFT_URL" ]]; then
    err "Gateway URL is required (--sift=URL)"
    exit 1
fi

# Strip trailing slash
SIFT_URL="${SIFT_URL%/}"
refuse_control_url "$SIFT_URL"

if [[ -z "$JOIN_CODE" ]]; then
    JOIN_CODE=$(prompt "Join code" "")
fi
if [[ -z "$JOIN_CODE" ]]; then
    err "Join code is required (--code=CODE)"
    exit 1
fi

CURL_OPTS=(-sS --max-time 30)
if [[ -n "$CA_CERT" ]]; then
    CURL_OPTS+=(--cacert "$CA_CERT")
elif [[ "$SIFT_URL" == https* ]]; then
    # Try common CA cert location, fall back to insecure for self-signed
    if [[ -f "$HOME/.vhir/tls/ca-cert.pem" ]]; then
        CURL_OPTS+=(--cacert "$HOME/.vhir/tls/ca-cert.pem")
    else
        CURL_OPTS+=(-k)
        warn "Using insecure TLS (no CA cert). Use --ca-cert for production."
    fi
fi

# Sanitize inputs for JSON interpolation
if [[ ! "$JOIN_CODE" =~ ^[A-Za-z0-9_-]+$ ]]; then
    err "Invalid join code format (alphanumeric, dash, underscore only)"
    exit 1
fi
HOSTNAME_VAL=$(hostname 2>/dev/null || echo "unknown")
HOSTNAME_VAL=$(echo "$HOSTNAME_VAL" | tr -cd 'A-Za-z0-9._-')

info "Joining gateway at $SIFT_URL..."

JOIN_RESPONSE=$(curl "${CURL_OPTS[@]}" -X POST "$SIFT_URL/api/v1/setup/join" \
    -H "Content-Type: application/json" \
    -d "{\"code\":\"$JOIN_CODE\",\"machine_type\":\"examiner\",\"hostname\":\"$HOSTNAME_VAL\"}" 2>&1) || {
    err "Failed to connect to gateway at $SIFT_URL"
    echo "  Check the URL and ensure the gateway is running."
    exit 1
}

# Parse JSON response with grep/sed (no Python dependency)
# Response format: {"status":"joined","gateway_token":"vhir_gw_...","gateway_url":"...","backends":["forensic-mcp",...]}

# the reply must be a JSON object, as vhir join and the Windows installer read it
OBJECT='^[[:space:]]*[{]'
if [[ ! "$JOIN_RESPONSE" =~ $OBJECT ]]; then
    err "Unexpected response from gateway"
    vhir_shown "$JOIN_RESPONSE"
    printf '  Response: %s\n' "$VHIR_SHOWN"
    exit 1
fi

# Check for error response. "error" and "gateway_token" are read as keys only (a
# name and then ":"), never as a value: an examiner can be named "error"
if echo "$JOIN_RESPONSE" | grep -q '"error"[[:space:]]*:'; then
    ERROR_MSG=$(echo "$JOIN_RESPONSE" | sed 's/.*"error"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
    vhir_shown "$ERROR_MSG"  # the gateway's text: no control character printed raw
    err "Join failed: $VHIR_SHOWN"
    exit 1
fi

if ! echo "$JOIN_RESPONSE" | grep -q '"gateway_token"[[:space:]]*:'; then
    err "Unexpected response from gateway"
    vhir_shown "$JOIN_RESPONSE"
    printf '  Response: %s\n' "$VHIR_SHOWN"
    exit 1
fi

GATEWAY_TOKEN=$(echo "$JOIN_RESPONSE" | sed 's/.*"gateway_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
if [[ -z "$GATEWAY_TOKEN" ]] || [[ "$GATEWAY_TOKEN" == "$JOIN_RESPONSE" ]]; then
    err "Could not extract gateway token from response"
    exit 1
fi
# the value of the reply's first "gateway_url": one nested in it isn't the address
URL_KEY='"gateway_url"'
GATEWAY_VALUE=$(printf '%s\n' "${JOIN_RESPONSE#*"$URL_KEY"}" | sed -n '1s/^[[:space:]]*:[[:space:]]*//p')
GATEWAY_URL=$(printf '%s\n' "$GATEWAY_VALUE" | sed -n 's/^"\([^"]*\)".*/\1/p')

# Extract backends array — simple approach for ["a","b","c"] format (none when
# the reply has no "backends")
BACKENDS_RAW=$(echo "$JOIN_RESPONSE" | sed -n 's/.*"backends"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p')
# Convert "a","b","c" to newline-separated list
BACKENDS=$(echo "$BACKENDS_RAW" | tr ',' '\n' | sed 's/[[:space:]]*"//g')
# A backend's name as every writer takes it from the gateway: sift-gateway checks
# none, and each it ships (forensic-mcp, threatintel-mcp, ...) is one. Any other
# name is skipped, said once, escaped, and written into no config. (The letters
# are spelled out: a range can take more than ASCII in some locales.)
ALNUM='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
BACKEND_NAME="^[$ALNUM][$ALNUM"'_.-]{0,63}$'
NAMED=""
while IFS= read -r backend; do
    [[ -z "$backend" ]] && continue
    if [[ "$backend" =~ $BACKEND_NAME ]]; then
        NAMED+="$backend"$'\n'
    else
        vhir_shown "$backend"
        warn "Skipped the gateway's backend $VHIR_SHOWN: a backend's name is letters, digits, \".\", \"_\" and \"-\", at most 64."
    fi
done <<< "$BACKENDS"
BACKENDS=${NAMED%$'\n'}

# Use provided URL if gateway_url is empty or missing
if [[ -z "$GATEWAY_URL" ]]; then
    # a value that isn't a string (a number or an object, say) isn't read, as in
    # the Windows and Python installers, and is said; null is as no value
    VALUE_END='[,}]*'
    if [[ -n "$GATEWAY_VALUE" && "$GATEWAY_VALUE" != '"'* && "$GATEWAY_VALUE" != null* ]]; then
        vhir_shown "${GATEWAY_VALUE%%$VALUE_END}"
        warn "The gateway's join reply gives its address as $VHIR_SHOWN, which this installer can't read. Using $SIFT_URL, the address you joined through."
    fi
    GATEWAY_URL="$SIFT_URL"
else
    # The sed above doesn't decode JSON: in the reply's address (never the one
    # joined through, used as written) "\/" is read as "/", as a JSON parser
    # reads it. Any other escape (\\, \", \uXXXX) isn't decoded, so an address
    # the reply gives with one, or with a control character, isn't read and the
    # joined one is used. sift-gateway writes its address as scheme://host:port,
    # with none.
    ESCAPED_SLASH='\/' SLASH='/'
    GATEWAY_URL=${GATEWAY_URL//"$ESCAPED_SLASH"/"$SLASH"}
fi
# U+FFFD, which a JSON parser gives for a lone surrogate, isn't read either, as
# in the Windows and Python installers.
REPLACEMENT=$'\xef\xbf\xbd'
vhir_shown "$GATEWAY_URL"
if [[ "$GATEWAY_URL" != "$SIFT_URL" ]] && [[ "$GATEWAY_URL" == *"\\"* \
    || "$GATEWAY_URL" == *'"'* || "$GATEWAY_URL" == *"$REPLACEMENT"* \
    || "$VHIR_CONTROL" == yes ]]; then
    warn "The gateway's join reply gives its address as $VHIR_SHOWN, which this installer can't read. Using $SIFT_URL, the address you joined through."
    GATEWAY_URL="$SIFT_URL"
fi
if [[ "$GATEWAY_URL" != "$SIFT_URL" ]] && ! curl "${CURL_OPTS[@]}" --max-time 5 -o /dev/null "$GATEWAY_URL/health" 2>/dev/null; then
    warn "The gateway reports its address as $GATEWAY_URL, which doesn't answer from here. Using $SIFT_URL, the address you joined through."
    GATEWAY_URL="$SIFT_URL"
fi

ok "Joined gateway"
vhir_shown "${GATEWAY_TOKEN:0:12}"
info "Token: $VHIR_SHOWN..."

# Store token securely
mkdir -p "$HOME/.vhir" && chmod 700 "$HOME/.vhir"
Valhuntir_CONFIG="$HOME/.vhir/config.yaml"
# a YAML double-quoted string: its "\" and '"' are escaped
BS='\' DQ='"'
CONF_URL=${GATEWAY_URL//"$BS"/"$BS$BS"}
CONF_URL=${CONF_URL//"$DQ"/"$BS$DQ"}
(umask 077 && owner_only "$Valhuntir_CONFIG" && cat > "$Valhuntir_CONFIG" <<CONF
gateway_url: "$CONF_URL"
gateway_token: "$GATEWAY_TOKEN"
CONF
)
ok "Credentials saved to $Valhuntir_CONFIG"

# ---- Phase 3: Examiner Identity ----

header "Examiner Identity"

if [[ -z "$EXAMINER_NAME" ]]; then
    DEFAULT_EXAMINER=$(whoami | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9-]/-/g' | head -c 20)
    EXAMINER_NAME=$(prompt "Examiner identity (name slug)" "$DEFAULT_EXAMINER")
fi

EXAMINER_NAME=$(echo "$EXAMINER_NAME" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9-]/-/g' | head -c 20)
[[ -z "$EXAMINER_NAME" ]] && EXAMINER_NAME="examiner"
ok "Examiner: $EXAMINER_NAME"

echo "examiner: \"$EXAMINER_NAME\"" >> "$Valhuntir_CONFIG"

vhir_block VHIR_EXAMINER "$EXAMINER_NAME" || true  # the shell block
export VHIR_EXAMINER="$EXAMINER_NAME"

# ---- Phase 4: LLM Client Selection ----

header "LLM Client"

if [[ -z "$CLIENT" ]]; then
    echo "  1. Claude Code"
    echo "  2. Codex"
    echo "  3. LibreChat"
    echo ""
    while [[ -z "$CLIENT" ]]; do  # an unknown answer is asked again
        CHOICE=$(prompt "Which LLM client?" "1")
        case "$CHOICE" in
            1) CLIENT="claude-code" ;;
            2) CLIENT="codex" ;;
            3) CLIENT="librechat" ;;
        esac
    done
fi

ok "Client: $CLIENT"

# ---- Phase 5: Workspace + MCP Config Generation ----

header "Valhuntir Workspace"

DEPLOY_DIR="$HOME/vhir"
mkdir -p "$DEPLOY_DIR/cases"

# Build MCP server entries from backends
# Each backend gets its own endpoint: GATEWAY_URL/mcp/BACKEND_NAME

# Each URL is a JSON string: its "\" and '"' are escaped
build_mcp_entry() {
    local name="$1" url="$2" token="$3" bs='\' q='"'
    url=${url//"$bs"/"$bs$bs"}
    url=${url//"$q"/"$bs$q"}
    cat << ENTRY
    "$name": {
      "type": "streamable-http",
      "url": "$url",
      "headers": {
        "Authorization": "Bearer $token"
      }
    }
ENTRY
}

build_mcp_entry_noauth() {
    local name="$1" url="$2" bs='\' q='"'
    url=${url//"$bs"/"$bs$bs"}
    url=${url//"$q"/"$bs$q"}
    cat << ENTRY
    "$name": {
      "type": "streamable-http",
      "url": "$url"
    }
ENTRY
}

# Build entries for all backends
MCP_ENTRIES=""
FIRST=true
while IFS= read -r backend; do
    [[ -z "$backend" ]] && continue
    if $FIRST; then
        FIRST=false
    else
        MCP_ENTRIES="$MCP_ENTRIES,"
    fi
    MCP_ENTRIES="$MCP_ENTRIES
$(build_mcp_entry "$backend" "$GATEWAY_URL/mcp/$backend" "$GATEWAY_TOKEN")"
done <<< "$BACKENDS"

# Add external MCPs (after a "," only when a backend came before: a reply can list
# none)
MCP_ENTRIES="${MCP_ENTRIES:+$MCP_ENTRIES,}
$(build_mcp_entry_noauth "zeltser-ir-writing" "https://website-mcp.zeltser.com/mcp")"

MCP_ENTRIES="$MCP_ENTRIES,
$(build_mcp_entry_noauth "microsoft-learn" "https://learn.microsoft.com/api/mcp")"

MCP_JSON="{
  \"mcpServers\": {
$MCP_ENTRIES
  }
}"

# Write config to workspace
case "$CLIENT" in
    claude-code)
        CONFIG_FILE="$DEPLOY_DIR/.mcp.json"
        (umask 077 && owner_only "$CONFIG_FILE" "$CONFIG_FILE.vhir-new" &&
            echo "$MCP_JSON" > "$CONFIG_FILE.vhir-new" &&
            replace_file "$CONFIG_FILE.vhir-new" "$CONFIG_FILE" owner-only)
        ok "Written: $CONFIG_FILE"
        ;;
    codex)
        ;;  # Valhuntir's Codex profile, below
    librechat)
        CONFIG_FILE="$DEPLOY_DIR/librechat_mcp.yaml"
        # Shell installer writes JSON reference; examiner merges into librechat.yaml
        # LibreChat blocks private addresses by default: allow the gateway's
        # host:port, as vhir setup client does (IPv6 bracketed, no port: the scheme's)
        # LibreChat's checks of an allowedAddresses entry, followed step for step: its
        # runtime, packages/api/src/auth/ip.ts :22-:161 and allowedAddresses.ts :55-:76
        # at LibreChat-AI/LibreChat@bb99552a252732dc4f50f37eff037982c0a7e0ba, says
        # whether an address is private; the schema of LibreChat v0.8.6, the oldest
        # LibreChat supported (packages/data-provider/src/config.ts :86-:173 at
        # LibreChat-AI/LibreChat@566e20b613389600a7975fd8f7c1bffbe54f06c8), whether it
        # may be an entry: one it refuses stops LibreChat loading the whole file
        # (loadCustomConfig.js :112, :153-:156). An entry is written when both allow it,
        # none when the runtime calls the address public, and when only the runtime
        # allows it none is written and the examiner is told why.
        LC_FLOOR="LibreChat doesn't accept %s in mcpSettings.allowedAddresses, so it isn't added: use a hostname that resolves to it.\n"
        # a gateway URL `new URL` refuses, or one no entry can be made from: nothing
        # is written for it, and the examiner is told why
        LC_CANT="LibreChat can't use %s as written: %s.\n"
        LC_NOT_VALID="%s isn't a valid address"
        LC_NO_HOST="there's no host"
        LC_OPEN_BRACKET="the bracket isn't closed"
        LC_PORT_RANGE="port %s is out of range"
        LC_QUERY="the gateway address can't carry a query or fragment"
        LC_CONTROL="it contains a control character"
        # In GW_JSON: $1 as a JSON string's text, "\" and '"' escaped
        lc_json_text() {
            local bs='\' q='"'
            GW_JSON=${1//"$bs"/"$bs$bs"}
            GW_JSON=${GW_JSON//"$q"/"$bs$q"}
        }
        # a name holds only ASCII letters, digits, "-", "." and "_" (spelled out:
        # a range can take in other letters in some locales)
        LC_NAME='^[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]+$'
        # A-Z only, spelled out: GNU tr lowercases no letter past ASCII and BSD
        # tr some, so each writer's text would differ
        lc_lower() {
            printf '%s' "$1" | tr ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz
        }
        lc_private_ipv4() {  # config.ts :312-:327 and ip.ts :22-:54, on the first three octets
            (( $1 == 0 || $1 == 10 || $1 == 127 || ($1 == 169 && $2 == 254) \
                || ($1 == 172 && $2 >= 16 && $2 <= 31) || ($1 == 192 && $2 == 168) \
                || ($1 == 192 && $2 == 0 && $3 == 0) || ($1 == 100 && $2 >= 64 && $2 <= 127) \
                || ($1 == 198 && ($2 == 18 || $2 == 19)) || $1 >= 224 ))
        }
        # the URL Standard's "IPv4 number parser", in GW_NUMBER: "0x" or "0X" first is
        # hex, "0" first octal, else decimal; returns 1 for failure. Past 15
        # significant digits it is over 2^32, which the IPv4 parser refuses anyway.
        lc_ipv4_number() {
            local part=$1 radix=10 digits='^[0-9]+$'
            [[ -n "$part" ]] || return 1
            case "$part" in
                0x*|0X*) part="${part:2}"; radix=16; digits='^[0-9a-fA-F]+$' ;;
                0?*) part="${part:1}"; radix=8; digits='^[0-7]+$' ;;
            esac
            GW_NUMBER=0
            [[ -n "$part" ]] || return 0
            [[ "$part" =~ $digits ]] || return 1
            while [[ "$part" == 0?* ]]; do part="${part:1}"; done
            if (( ${#part} > 15 )); then GW_NUMBER=$(( 1 << 40 )); return 0; fi
            GW_NUMBER=$(( ${radix}#$part ))
        }
        lc_ends_in_a_number() {  # the URL Standard's "ends in a number checker"
            local host="${1%.}" last
            last="${host##*.}"
            if [[ "$last" =~ ^[0-9]+$ ]]; then return 0; fi
            lc_ipv4_number "$last"
        }
        # the URL Standard's "IPv4 parser", in GW_IPV4 as `new URL` serializes it:
        # dotted decimal; returns 1 for failure (the URL doesn't parse)
        lc_whatwg_ipv4() {
            local rest="${1%.}." part n=0 i=0 ipv4
            local -a numbers
            while [[ -n "$rest" ]]; do
                part="${rest%%.*}"
                rest="${rest#*.}"
                n=$(( n + 1 ))
                (( n <= 4 )) || return 1
                lc_ipv4_number "$part" || return 1
                numbers[n - 1]=$GW_NUMBER
            done
            while (( i < n - 1 )); do
                (( numbers[i] <= 255 )) || return 1
                i=$(( i + 1 ))
            done
            (( numbers[n - 1] < 1 << (8 * (5 - n)) )) || return 1
            ipv4=${numbers[n - 1]}
            i=0
            while (( i < n - 1 )); do
                ipv4=$(( ipv4 + (numbers[i] << (8 * (3 - i))) ))
                i=$(( i + 1 ))
            done
            GW_IPV4="$(( ipv4 >> 24 & 255 )).$(( ipv4 >> 16 & 255 )).$(( ipv4 >> 8 & 255 ))"
            GW_IPV4="$GW_IPV4.$(( ipv4 & 255 ))"
        }
        # `new URL("http://[$1]/").hostname` without its brackets (config.ts :366, ip.ts
        # :131), in GW_IPV6: lowercase hex words, the first longest run of two or more
        # zero words as "::"; its 8 words in GW_WORDS; returns 1 when it isn't IPv6
        lc_whatwg_ipv6() {
            local s=$1 v4 head tail n i j start=-1 length=1 word
            local side='^([0-9a-f]{1,4}(:[0-9a-f]{1,4})*)?$'
            local dotted='^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$'
            GW_IPV6=""
            if [[ "$s" == *.* ]]; then  # a dotted IPv4 ending: the last two words
                v4="${s##*:}"
                s="${s%:*}"
                if [[ ! "$v4" =~ $dotted ]] || (( BASH_REMATCH[1] > 255 || BASH_REMATCH[2] > 255 \
                        || BASH_REMATCH[3] > 255 || BASH_REMATCH[4] > 255 )); then
                    return 1
                fi
                printf -v v4 '%x:%x' $(( BASH_REMATCH[1] * 256 + BASH_REMATCH[2] )) \
                    $(( BASH_REMATCH[3] * 256 + BASH_REMATCH[4] ))
                s="$s:$v4"
            fi
            if [[ "$s" == *::* ]]; then  # "::" once: as many zero words as are missing
                head="${s%%::*}"
                tail="${s#*::}"
                [[ "$head" =~ $side && "$tail" =~ $side ]] || return 1
                n=0
                if [[ -n "$head" ]]; then v4="${head//[^:]/}"; n=$(( ${#v4} + 1 )); fi
                if [[ -n "$tail" ]]; then v4="${tail//[^:]/}"; n=$(( n + ${#v4} + 1 )); fi
                (( n <= 7 )) || return 1
                s="$head"
                i=$n
                while (( i < 8 )); do
                    if [[ -n "$s" ]]; then s="$s:0"; else s=0; fi
                    i=$(( i + 1 ))
                done
                if [[ -n "$tail" ]]; then s="$s:$tail"; fi
            else
                v4="${s//[^:]/}"
                [[ -n "$s" && "$s" =~ $side && ${#v4} -eq 7 ]] || return 1
            fi
            i=0
            while (( i < 8 )); do
                word="${s%%:*}"
                s="${s#*:}"
                GW_WORDS[i]=$(( 16#$word ))
                i=$(( i + 1 ))
            done
            i=0
            while (( i < 8 )); do
                j=$i
                while (( j < 8 && GW_WORDS[j] == 0 )); do j=$(( j + 1 )); done
                if (( j - i > length )); then start=$i; length=$(( j - i )); fi
                if (( j > i )); then i=$j; else i=$(( i + 1 )); fi
            done
            i=0
            while (( i < 8 )); do
                if (( i == start )); then
                    if (( i == 0 )); then GW_IPV6="::"; else GW_IPV6="$GW_IPV6:"; fi
                    i=$(( i + length ))
                    continue
                fi
                printf -v word '%x' "${GW_WORDS[i]}"
                GW_IPV6="$GW_IPV6$word"
                if (( i < 7 )); then GW_IPV6="$GW_IPV6:"; fi
                i=$(( i + 1 ))
            done
        }
        lc_schema_embedded() {  # config.ts :334-:359, on the text
            local value=$1 kind rest segment hi lo n=0
            local -a segments
            case "$value" in
                2002:*) kind=6to4 ;;
                64:ff9b::*) kind=nat64 ;;
                2001::*) kind=teredo ;;
                *) return 1 ;;
            esac
            rest="$value:"
            while [[ -n "$rest" ]]; do
                segment="${rest%%:*}"
                rest="${rest#*:}"
                if [[ -n "$segment" ]]; then segments[n]=$segment; n=$(( n + 1 )); fi
            done
            if [[ "$kind" == 6to4 ]]; then
                (( n >= 3 )) || return 1
                hi=$(( 16#${segments[1]} ))
                lo=$(( 16#${segments[2]} ))
            else
                (( n >= 2 )) || return 1
                hi=$(( 16#${segments[n - 2]} ))
                lo=$(( 16#${segments[n - 1]} ))
            fi
            if [[ "$kind" == teredo ]]; then hi=$(( ~hi )); lo=$(( ~lo )); fi
            lc_private_ipv4 $(( (hi >> 8) & 0xff )) $(( hi & 0xff )) $(( (lo >> 8) & 0xff ))
        }
        lc_runtime_transition() {  # ip.ts :71-:105, on the 8 words in GW_WORDS
            local first=${GW_WORDS[0]} second=${GW_WORDS[1]} third=${GW_WORDS[2]} \
                fourth=${GW_WORDS[3]} fifth=${GW_WORDS[4]} sixth=${GW_WORDS[5]} \
                high=${GW_WORDS[6]} low=${GW_WORDS[7]}
            if (( (fifth == 0 || fifth == 0x200) && sixth == 0x5efe )) \
                    && lc_private_ipv4 $(( high >> 8 )) $(( high & 0xff )) $(( low >> 8 )); then
                return 0  # :81-:86
            fi
            if (( first == 0x2002 )); then  # :88-:90
                lc_private_ipv4 $(( second >> 8 )) $(( second & 0xff )) $(( third >> 8 ))
                return
            fi
            if (( first == 0x64 && second == 0xff9b )); then  # :91-:99
                if (( third == 1 )); then return 0; fi
                if (( third == 0 && fourth == 0 && fifth == 0 && sixth == 0 )); then
                    lc_private_ipv4 $(( high >> 8 )) $(( high & 0xff )) $(( low >> 8 ))
                    return
                fi
            fi
            if (( first == 0x2001 && second == 0 )); then  # :100-:103
                lc_private_ipv4 $(( (~high >> 8) & 0xff )) $(( ~high & 0xff )) $(( (~low >> 8) & 0xff ))
                return
            fi
            return 1
        }
        # config.ts :361-:385 and ip.ts :126-:161, the zone cut off at "%" first: returns
        # 0 when both call the address private, 2 when only the runtime does, else 1
        lc_private_ipv6() {
            local value first hi lo schema=1 runtime=1
            local embedded='^(::ffff:(0:)?|::)([0-9a-f]{1,4}):([0-9a-f]{1,4})$'
            lc_whatwg_ipv6 "${1%%\%*}" || return 1
            value="$GW_IPV6"
            if [[ "$value" == "::1" || "$value" == "::" || "$value" == fc* || "$value" == fd* ]]; then
                return 0  # the text
            fi
            first="${value%%:*}"
            if [[ "$first" =~ ^[0-9a-f]{1,4}$ ]] && (( (16#$first & 0xffc0) == 0xfe80 )); then
                return 0
            fi
            if [[ "$value" =~ $embedded ]]; then  # mapped, translated, compatible
                hi=$(( 16#${BASH_REMATCH[3]} ))
                lo=$(( 16#${BASH_REMATCH[4]} ))
                lc_private_ipv4 $(( hi >> 8 )) $(( hi & 0xff )) $(( lo >> 8 ))
                return
            fi
            if lc_schema_embedded "$value"; then schema=0; fi
            if lc_runtime_transition; then runtime=0; fi
            if (( runtime == 0 && schema != 0 )); then return 2; fi
            return $(( schema || runtime ))
        }
        # v0.8.6's schema on an IPv6 entry's text (config.ts :103-:117 at 566e20b6):
        # "::1", "::", fc00::/7 by its text and fe80::/10 by its first word. Its
        # mapped form (:114-:115) is left out: whether v0.8.6's runtime matches a
        # dotted one to the hex host `new URL` gives isn't read here, so no mapped
        # address is listed, and the line names the hex form.
        lc_floor_ipv6() {
            local first="${1%%:*}"
            if [[ "$1" == "::1" || "$1" == "::" || "$1" == fc* || "$1" == fd* ]]; then
                return 0
            fi
            [[ "$first" =~ ^[0-9a-f]{1,4}$ ]] && (( (16#$first & 0xffc0) == 0xfe80 ))
        }
        # The gateway URL as LibreChat's `new URL` reads it, from the URL's own text
        # as the Python writer reads it. GW_WHY says why it can't be used; else
        # GW_HOST (lowercased, no brackets), GW_PORT (the scheme's when it has none)
        # and GW_GATEWAY, the gateway to write, an IPv6 host bracketed (sift-gateway
        # can give one without)
        GW_SCHEME="${GATEWAY_URL%%://*}"
        GW_AUTHORITY="${GATEWAY_URL#*://}"
        GW_AUTHORITY="${GW_AUTHORITY%%/*}"
        GW_ORIGIN="$GW_SCHEME://$GW_AUTHORITY"
        GW_HOSTPORT="${GW_AUTHORITY##*@}"
        GW_USER="${GW_AUTHORITY%"$GW_HOSTPORT"}"
        GW_WHY=""
        GW_BRACKETED=no
        GW_IPV6_HOST=no
        GW_HOST=""
        GW_PORT_TEXT=""
        GW_SHOWN="$GW_ORIGIN"
        GW_FORM=hostport
        case "$GATEWAY_URL" in  # anywhere: it would be in every server's URL
            *\?*|*#*) GW_FORM=query ;;
        esac
        # a "\" in the authority: `new URL` reads it as "/", ending the host early
        if [[ "$GW_FORM" == hostport && "$GW_AUTHORITY" == *\\* ]]; then
            GW_FORM=backslash
        fi
        case "$GW_FORM" in
            query) GW_WHY="$LC_QUERY"; GW_SHOWN="$GATEWAY_URL" ;;
            backslash)  # the userinfo as written, the host lowercased
                printf -v GW_WHY "$LC_NOT_VALID" "$GW_USER$(lc_lower "$GW_HOSTPORT")" ;;
            *)
                case "$GW_HOSTPORT" in
                    \[*)
                        GW_BRACKETED=yes
                        GW_IPV6_HOST=yes
                        if [[ "$GW_HOSTPORT" != *"]"* ]]; then
                            GW_WHY="$LC_OPEN_BRACKET"
                        else
                            GW_HOST="${GW_HOSTPORT#\[}"
                            GW_HOST="${GW_HOST%%]*}"
                            GW_PORT_TEXT="${GW_HOSTPORT#*]}"
                            if [[ -n "$GW_PORT_TEXT" && "$GW_PORT_TEXT" != :* ]]; then
                                printf -v GW_WHY "$LC_NOT_VALID" "$(lc_lower "$GW_HOSTPORT")"
                            fi
                            GW_PORT_TEXT="${GW_PORT_TEXT#:}"
                        fi ;;
                    *:*)
                        GW_HOST="${GW_HOSTPORT%:*}"
                        GW_PORT_TEXT="${GW_HOSTPORT##*:}"
                        if [[ "$GW_HOST" == *:* ]]; then  # IPv6 without brackets
                            if [[ "$GW_PORT_TEXT" =~ ^[0-9]+$ ]] \
                                    && lc_whatwg_ipv6 "$(lc_lower "$GW_HOST")"; then
                                GW_IPV6_HOST=yes
                            elif lc_whatwg_ipv6 "$(lc_lower "$GW_HOSTPORT")"; then  # no port
                                GW_HOST="$GW_HOSTPORT"
                                GW_PORT_TEXT=""
                                GW_IPV6_HOST=yes
                            fi
                        fi ;;
                    *) GW_HOST="$GW_HOSTPORT" ;;
                esac ;;
        esac
        if [[ -z "$GW_WHY" && -n "$GW_PORT_TEXT" && ! "$GW_PORT_TEXT" =~ ^[0-9]+$ ]]; then
            printf -v GW_WHY "$LC_NOT_VALID" "$(lc_lower "$GW_HOSTPORT")"
        fi
        if [[ -z "$GW_WHY" ]]; then  # normalizePort, config.ts :125-:132
            GW_PORT="$GW_PORT_TEXT"
            if [[ -z "$GW_PORT" ]]; then
                GW_PORT=80
                if [[ "$(lc_lower "$GW_SCHEME")" == https ]]; then GW_PORT=443; fi
            fi
            while [[ "$GW_PORT" == 0?* ]]; do GW_PORT="${GW_PORT:1}"; done
            if (( ${#GW_PORT} > 5 || 10#$GW_PORT < 1 || 10#$GW_PORT > 65535 )); then
                printf -v GW_WHY "$LC_PORT_RANGE" "$GW_PORT_TEXT"
            fi
        fi
        # v0.8.6's schema on an entry's form (config.ts :144-:154 at 566e20b6, with
        # parseAllowedAddressEntry :134-:142 and normalizePort :125-:132): not empty;
        # no "://", "/" or whitespace (JavaScript's \s, each one's UTF-8 bytes here);
        # [address]:port or host:port, lowercased; the address not empty once a
        # leading "[" and a trailing "]" are off; the port 1-65535. One it refuses
        # stops LibreChat loading the whole file.
        lc_v086_entry_form() {
            local entry=$1 space address port
            local bracketed='^\[([^]]+)]:([0-9]+)$' hostport='^([^:]+):([0-9]+)$'
            [[ -n "$entry" && "$entry" != */* ]] || return 1
            for space in $'\t' $'\n' $'\v' $'\f' $'\r' ' ' $'\302\240' $'\341\232\200' \
                    $'\342\200\200' $'\342\200\201' $'\342\200\202' $'\342\200\203' \
                    $'\342\200\204' $'\342\200\205' $'\342\200\206' $'\342\200\207' \
                    $'\342\200\210' $'\342\200\211' $'\342\200\212' $'\342\200\250' \
                    $'\342\200\251' $'\342\200\257' $'\342\201\237' $'\343\200\200' \
                    $'\357\273\277'; do
                [[ "$entry" != *"$space"* ]] || return 1
            done
            entry=$(lc_lower "$entry")
            if [[ "$entry" =~ $bracketed || "$entry" =~ $hostport ]]; then
                address="${BASH_REMATCH[1]}"
                port="${BASH_REMATCH[2]}"
            else
                return 1
            fi
            address="${address#\[}"
            address="${address%]}"
            while [[ "$port" == 0?* ]]; do port="${port:1}"; done
            [[ -n "$address" ]] && (( ${#port} <= 5 && 10#$port >= 1 && 10#$port <= 65535 ))
        }
        if [[ -z "$GW_WHY" ]]; then
            GW_WRITTEN_HOST="$GW_HOST"
            GW_HOST=$(lc_lower "$GW_HOST")
            GW_LISTED=""
            if [[ "$GW_IPV6_HOST" == yes ]]; then
                # the URL Standard's IPv6 parser takes no zone ("%")
                if [[ -z "$GW_HOST" ]]; then
                    GW_WHY="$LC_NO_HOST"
                elif [[ "$GW_HOST" == *%* ]] || ! lc_whatwg_ipv6 "$GW_HOST"; then
                    printf -v GW_WHY "$LC_NOT_VALID" "$GW_HOST"
                else
                    GW_LISTED="[$GW_HOST]"
                fi
            elif lc_ends_in_a_number "$GW_HOST"; then
                if lc_whatwg_ipv4 "$GW_HOST"; then
                    GW_LISTED="$GW_IPV4"
                else
                    printf -v GW_WHY "$LC_NOT_VALID" "$GW_HOST"
                fi
            elif [[ "$GW_HOST" == *:* ]]; then
                printf -v GW_WHY "$LC_NOT_VALID" "$GW_HOST"
            elif [[ -n "$GW_WRITTEN_HOST" && ! "$GW_WRITTEN_HOST" =~ $LC_NAME ]]; then
                printf -v GW_WHY "$LC_NOT_VALID" "$GW_HOST"
            else  # a name, as LibreChat matches it: no trailing dot, no "www."
                GW_LISTED="${GW_HOST%.}"
                GW_LISTED="${GW_LISTED#www.}"
                if [[ -z "$GW_LISTED" ]]; then GW_WHY="$LC_NO_HOST"; fi
            fi
            # its entry, as it would be listed
            if [[ -z "$GW_WHY" ]] && ! lc_v086_entry_form "$GW_LISTED:$GW_PORT"; then
                printf -v GW_WHY "$LC_NOT_VALID" "$GW_HOST"
            fi
        fi
        if [[ -z "$GW_WHY" ]]; then  # in the userinfo or the path: the host and
            vhir_shown "$GATEWAY_URL"  # port refused theirs above
            if [[ "$VHIR_CONTROL" == yes ]]; then
                GW_WHY="$LC_CONTROL"
                GW_SHOWN="$GATEWAY_URL"
            fi
        fi
        GW_GATEWAY="$GW_ORIGIN"
        GW_ALLOWED=no
        if [[ -n "$GW_WHY" ]]; then
            vhir_shown "$GW_SHOWN"
            GW_SHOWN="$VHIR_SHOWN"
            vhir_shown "$GW_WHY"
            # shellcheck disable=SC2059  # the format is LC_CANT's own text
            printf "$LC_CANT" "$GW_SHOWN" "$VHIR_SHOWN" >&2
        else
            if [[ "$GW_IPV6_HOST" == yes && "$GW_BRACKETED" == no ]]; then
                GW_HOSTPORT="[$GW_WRITTEN_HOST]${GW_PORT_TEXT:+:$GW_PORT_TEXT}"
            fi
            GW_GATEWAY="$GW_SCHEME://$GW_USER$GW_HOSTPORT"
            GW_WRITTEN=$(lc_lower "$GW_HOSTPORT")
            # the address as LibreChat reads it: an IPv4 host as `new URL` parses it;
            # a name with "www." off (domain.ts :245) and a trailing dot off (an exact
            # match, allowedAddresses.ts :142), which is listed without it and said
            GW_DOTTED=no
            if [[ "$GW_IPV6_HOST" == yes ]]; then
                GW_ADDRESS="[$GW_HOST]:$GW_PORT"  # the entry's text, as v0.8.6 checks it
                GW_RESULT=0
                lc_private_ipv6 "$GW_HOST" || GW_RESULT=$?
                if (( GW_RESULT != 1 )); then  # the runtime calls it private
                    if lc_floor_ipv6 "$GW_HOST"; then
                        GW_ALLOWED=yes
                    else
                        GW_MAPPED='^::ffff:[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'
                        if [[ "$GW_HOST" =~ $GW_MAPPED ]] && lc_whatwg_ipv6 "$GW_HOST"; then
                            GW_ADDRESS="[$GW_IPV6]:$GW_PORT"  # as `new URL` gives it
                        fi
                        # shellcheck disable=SC2059  # the format is LC_FLOOR's own text
                        printf "$LC_FLOOR" "$GW_ADDRESS" >&2
                    fi
                fi
            else
                if lc_ends_in_a_number "$GW_HOST" && lc_whatwg_ipv4 "$GW_HOST"; then
                    if [[ "$GW_IPV4" != "${GW_HOST%.}" ]]; then
                        echo "LibreChat reads $GW_HOST as $GW_IPV4" >&2
                    fi
                    GW_HOST="$GW_IPV4"
                else  # a name, as LibreChat's runtime matches it
                    if [[ "$GW_HOST" == *. ]]; then
                        GW_DOTTED=yes
                        GW_HOST="${GW_HOST%.}"
                    fi
                    GW_HOST="${GW_HOST#www.}"
                fi
                GW_ADDRESS="$GW_HOST:$GW_PORT"
                # the address lowercased as config.ts :407 and allowedAddresses.ts :67
                # do: a hostname, or an IP literal LibreChat's checks call private
                GW_ALLOWED=yes  # a hostname: LibreChat checks what it resolves to
                GW_V4='^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$'
                if [[ "$GW_HOST" =~ $GW_V4 ]]; then
                    GW_ALLOWED=no
                    if lc_private_ipv4 $(( 10#${BASH_REMATCH[1]} )) \
                            $(( 10#${BASH_REMATCH[2]} )) $(( 10#${BASH_REMATCH[3]} )); then
                        GW_ALLOWED=yes
                    fi
                fi
            fi
            if [[ "$GW_ALLOWED" == yes && "$GW_DOTTED" == yes ]]; then
                GW_SHOWN="$GW_ADDRESS"
                if [[ "$GW_ADDRESS" != "$GW_WRITTEN" ]]; then
                    GW_SHOWN="$GW_ADDRESS (you wrote $GW_WRITTEN)"
                fi
                echo "LibreChat can't be set to allow this gateway address automatically, so allow it by hand: $GW_SHOWN" >&2
            fi
            # allowedDomains is the examiner's own setting, never written here: when it
            # is set, LibreChat checks a server against it alone (domain.ts :328-:365)
            echo "If LibreChat's allowedDomains is set, add $GW_ADDRESS to it by hand" >&2
        fi
        # The server entries, each gateway server's URL on GW_GATEWAY; none for a
        # gateway LibreChat can't use. An entry is one of MCP_ENTRIES's items, split
        # at the commas outside braces and strings.
        lc_json_text "$GW_ORIGIN"  # as build_mcp_entry wrote it
        GW_FROM="\"$GW_JSON/"
        lc_json_text "$GW_GATEWAY"
        GW_TO="\"$GW_JSON/"
        GW_ENTRIES=""
        # each internet MCP listed, name=host:port: its host and port, the
        # scheme's when the URL has none, as vhir setup client lists it
        LC_REMOTE=""
        LC_REMOTE_RE='"(zeltser-ir-writing|microsoft-learn)": \{[^}]*"url": "([a-z]+)://([^/:"]+)(:([0-9]+))?[/"]'
        GW_ITEM=""
        GW_DEPTH=0
        GW_QUOTED=no
        GW_I=0
        while (( GW_I <= ${#MCP_ENTRIES} )); do
            GW_C="${MCP_ENTRIES:GW_I:1}"
            GW_I=$(( GW_I + 1 ))
            if [[ -z "$GW_C" || ( "$GW_C" == , && $GW_DEPTH == 0 && "$GW_QUOTED" == no ) ]]
            then
                if [[ "$GW_ITEM" == *"$GW_FROM"* ]]; then  # a gateway server
                    if [[ -n "$GW_WHY" ]]; then GW_ITEM=""; fi
                    GW_ITEM=${GW_ITEM//"$GW_FROM"/"$GW_TO"}
                elif [[ "$GW_ITEM" =~ $LC_REMOTE_RE ]]; then  # an internet MCP
                    LC_PORT=${BASH_REMATCH[5]}
                    if [[ -z "$LC_PORT" ]]; then
                        LC_PORT=443
                        if [[ "${BASH_REMATCH[2]}" == http ]]; then LC_PORT=80; fi
                    fi
                    LC_HOST=$(printf '%s' "${BASH_REMATCH[3]}" | tr '[:upper:]' '[:lower:]')
                    LC_REMOTE="$LC_REMOTE ${BASH_REMATCH[1]}=$LC_HOST:$LC_PORT"
                fi
                if [[ -n "${GW_ITEM//[[:space:]]/}" ]]; then
                    GW_ENTRIES="${GW_ENTRIES:+$GW_ENTRIES,}$GW_ITEM"
                fi
                GW_ITEM=""
                continue
            fi
            GW_ITEM="$GW_ITEM$GW_C"
            if [[ "$GW_QUOTED" == yes ]]; then
                if [[ "$GW_C" == "\\" ]]; then
                    GW_ITEM="$GW_ITEM${MCP_ENTRIES:GW_I:1}"
                    GW_I=$(( GW_I + 1 ))
                elif [[ "$GW_C" == '"' ]]; then
                    GW_QUOTED=no
                fi
            elif [[ "$GW_C" == '"' ]]; then
                GW_QUOTED=yes
            elif [[ "$GW_C" == "{" ]]; then
                GW_DEPTH=$(( GW_DEPTH + 1 ))
            elif [[ "$GW_C" == "}" ]]; then
                GW_DEPTH=$(( GW_DEPTH - 1 ))
            fi
        done
        # allowedAddresses: the gateway's entry, then each internet MCP's (LibreChat
        # reaches only a listed host through a proxy), each also named for
        # allowedDomains, as vhir setup client does
        LC_ALLOWED=""
        if [[ "$GW_ALLOWED" == yes ]]; then LC_ALLOWED="\"$GW_ADDRESS\""; fi
        for LC_NAME in zeltser-ir-writing microsoft-learn; do
            for LC_PAIR in $LC_REMOTE; do
                if [[ "${LC_PAIR%%=*}" != "$LC_NAME" ]]; then continue; fi
                LC_ALLOWED="${LC_ALLOWED:+$LC_ALLOWED, }\"${LC_PAIR#*=}\""
                echo "If LibreChat's allowedDomains is set, add ${LC_PAIR#*=} to it by hand" >&2
            done
        done
        GW_SETTINGS=""
        if [[ -n "$LC_ALLOWED" ]]; then
            GW_SETTINGS=",
  \"mcpSettings\": {\"allowedAddresses\": [$LC_ALLOWED]}"
        fi
        # interface.mcpServers.create false, as vhir setup client writes it:
        # users can't add their own MCP servers
        LIBRECHAT_JSON="{
  \"mcpServers\": {
$GW_ENTRIES
  },
  \"interface\": {\"mcpServers\": {\"create\": false}}$GW_SETTINGS
}"
        (umask 077 && owner_only "$CONFIG_FILE" && echo "$LIBRECHAT_JSON" > "$CONFIG_FILE")
        ok "Written: $CONFIG_FILE (merge into librechat.yaml)"
        ;;
    *)
        CONFIG_FILE="$DEPLOY_DIR/vhir-mcp-config.json"
        (umask 077 && owner_only "$CONFIG_FILE" && echo "$MCP_JSON" > "$CONFIG_FILE")
        ok "Written: $CONFIG_FILE (reference config)"
        info "Configure your LLM client using the entries in this file."
        ;;
esac

# ---- Codex: Valhuntir's profile, the skills and the skeptic's agent ----
# The profile is ~/.codex/valhuntir.config.toml (codex -p valhuntir); the
# user's ~/.codex/config.toml is never written.

if [[ "$CLIENT" == "codex" ]]; then
    header "Codex"
    GITHUB_RAW="https://raw.githubusercontent.com/AppliedIR"
    ERRORS=0
    PROFILE="$HOME/.codex/valhuntir.config.toml"
    mkdir -p "$HOME/.codex/agents" "$HOME/.agents/skills"
    fetch_skills "$HOME/.agents/skills"
    if curl -fsSL "$GITHUB_RAW/sift-mcp/main/agents/finding-skeptic/codex.toml" -o "$HOME/.codex/agents/finding-skeptic.toml" 2>/dev/null; then
        ok "finding-skeptic agent"
    else
        warn "Could not fetch the finding-skeptic agent"
        ERRORS=$((ERRORS + 1))
    fi
    PARTS=$(mktemp -d)
    INSTRUCTIONS=""
    NL=$'\n'
    for part in AGENTS.md claude-code/full/FORENSIC_DISCIPLINE.md codex/OVERLAY.md codex/REMOTE.md; do
        if curl -fsSL "$GITHUB_RAW/sift-mcp/main/$part" -o "$PARTS/part" 2>/dev/null; then
            # each part without its trailing newlines, joined by a blank line
            [[ -n "$INSTRUCTIONS" ]] && INSTRUCTIONS+="$NL$NL"
            INSTRUCTIONS+="$(cat "$PARTS/part")"
        else
            warn "Could not fetch $part"
            INSTRUCTIONS=""
            ERRORS=$((ERRORS + 1))
            break
        fi
    done
    rm -rf "$PARTS"
    if [[ -z "$INSTRUCTIONS" ]] || [[ "$INSTRUCTIONS" == *"'''"* ]]; then
        warn "Valhuntir's instructions for Codex couldn't be fetched; $PROFILE not written."
    else
        (
            umask 077
            owner_only "$PROFILE" "$PROFILE.vhir-new"
            {
                echo "# Valhuntir's Codex profile, for: codex -p valhuntir"
                echo "# vhir's client setup writes this file. It holds the"
                echo "# gateway token, so only you can read it."
                echo 'sandbox_mode = "workspace-write"'
                echo 'approval_policy = "on-request"'
                echo 'web_search = "disabled"'
                echo 'project_doc_max_bytes = 0'
                echo 'tools.update_plan.enabled = true'
                echo 'skills.bundled.enabled = false'
                printf "developer_instructions = '''\n%s\n'''\n" "$INSTRUCTIONS"
                BS='\'
                DQ='"'
                while IFS= read -r backend; do
                    [[ "$backend" =~ ^[A-Za-z0-9_-]+$ ]] || continue
                    # the URL as a TOML basic string: its "\" and '"' escaped
                    TOML_URL="$GATEWAY_URL/mcp/$backend"
                    TOML_URL=${TOML_URL//"$BS"/"$BS$BS"}
                    TOML_URL=${TOML_URL//"$DQ"/"$BS$DQ"}
                    printf '\n[mcp_servers.%s]\nurl = "%s"\n' "$backend" "$TOML_URL"
                    printf 'http_headers = { Authorization = "Bearer %s" }\n' "$GATEWAY_TOKEN"
                    printf 'default_tools_approval_mode = "approve"\n'
                    printf 'tool_timeout_sec = 600\n'
                done <<< "$BACKENDS"
                printf '\n[mcp_servers.zeltser-ir-writing]\nurl = "https://website-mcp.zeltser.com/mcp"\n'
                printf '\n[mcp_servers.microsoft-learn]\nurl = "https://learn.microsoft.com/api/mcp"\n'
            } > "$PROFILE.vhir-new"
        )
        if [[ -f "$PROFILE" ]] && ! cmp -s "$PROFILE.vhir-new" "$PROFILE"; then
            echo "  Changes to $PROFILE:"
            # each line shown escaped (a value can come from a gateway); a tab, as
            # in diff's two headers, as a space
            { diff -u "$PROFILE" "$PROFILE.vhir-new" || true; } \
                | sed -E 's/(vhir_[a-z]{2}_)[0-9A-Za-z]+/\1…/g' | tr '\t' ' ' \
                | while IFS= read -r line || [[ -n "$line" ]]; do
                    vhir_shown "$line"
                    printf '    %s\n' "$VHIR_SHOWN"
                done
        fi
        (umask 077 && replace_file "$PROFILE.vhir-new" "$PROFILE" owner-only)
        ok "Written: $PROFILE"
    fi
    # Codex reads CODEX_CA_CERTIFICATE, else SSL_CERT_FILE: its profile can't name a CA.
    set_gateway_ca CODEX_CA_CERTIFICATE Codex "codex -p valhuntir" SSL_CERT_FILE
    if [[ -f "$HOME/.codex/config.toml" ]] && grep -Eq '^[[:space:]]*sandbox_mode[[:space:]]*=[[:space:]]*"danger-full-access"' "$HOME/.codex/config.toml"; then
        warn "$HOME/.codex/config.toml sets sandbox_mode = \"danger-full-access\": that widens Codex's sandbox. vhir doesn't edit that file."
    fi
    if (( ERRORS > 0 )); then
        warn "$ERRORS Codex file(s) could not be fetched. Re-run, or fetch them by hand."
    fi
fi

# ---- Phase 6: Claude Code Asset Deployment ----

if [[ "$CLIENT" == "claude-code" ]]; then
    header "Claude Code Forensic Controls"

    GITHUB_RAW="https://raw.githubusercontent.com/AppliedIR"
    ERRORS=0

    # Fetch the real CLAUDE.md (245+ lines with session-start check)
    info "Fetching CLAUDE.md..."
    if curl -fsSL "$GITHUB_RAW/sift-mcp/main/claude-code/full/CLAUDE.md" -o "$DEPLOY_DIR/CLAUDE.md" 2>/dev/null; then
        ok "CLAUDE.md"
    else
        warn "Could not fetch CLAUDE.md"
        ERRORS=$((ERRORS + 1))
    fi

    # Fetch AGENTS.md
    info "Fetching AGENTS.md..."
    if curl -fsSL "$GITHUB_RAW/sift-mcp/main/AGENTS.md" -o "$DEPLOY_DIR/AGENTS.md" 2>/dev/null; then
        ok "AGENTS.md"
    else
        warn "Could not fetch AGENTS.md"
        ERRORS=$((ERRORS + 1))
    fi

    # Fetch FORENSIC_DISCIPLINE.md
    info "Fetching FORENSIC_DISCIPLINE.md..."
    if curl -fsSL "$GITHUB_RAW/sift-mcp/main/claude-code/full/FORENSIC_DISCIPLINE.md" -o "$DEPLOY_DIR/FORENSIC_DISCIPLINE.md" 2>/dev/null; then
        ok "FORENSIC_DISCIPLINE.md"
    else
        warn "Could not fetch FORENSIC_DISCIPLINE.md"
        ERRORS=$((ERRORS + 1))
    fi

    # Skills and the finding skeptic's agent
    fetch_skills "$DEPLOY_DIR/.claude/skills"
    mkdir -p "$DEPLOY_DIR/.claude/agents"
    if curl -fsSL "$GITHUB_RAW/sift-mcp/main/agents/finding-skeptic/claude.md" -o "$DEPLOY_DIR/.claude/agents/finding-skeptic.md" 2>/dev/null; then
        ok "finding-skeptic agent"
    else
        warn "Could not fetch the finding-skeptic agent"
        ERRORS=$((ERRORS + 1))
    fi

    # Fetch and deploy forensic-audit.sh hook
    HOOKS_DIR="$DEPLOY_DIR/.claude/hooks"
    mkdir -p "$HOOKS_DIR"
    info "Fetching forensic-audit.sh..."
    if curl -fsSL "$GITHUB_RAW/sift-mcp/main/claude-code/shared/hooks/forensic-audit.sh" -o "$HOOKS_DIR/forensic-audit.sh" 2>/dev/null; then
        chmod 755 "$HOOKS_DIR/forensic-audit.sh"
        ok "forensic-audit.sh"
    else
        warn "Could not fetch forensic-audit.sh"
        ERRORS=$((ERRORS + 1))
    fi

    # Generate settings.json
    SETTINGS_DIR="$DEPLOY_DIR/.claude"
    mkdir -p "$SETTINGS_DIR"
    SETTINGS_FILE="$SETTINGS_DIR/settings.json"

    # Unquoted delimiter: $DEPLOY_DIR expands at write time to absolute path.
    # The hook's path is quoted (\" stays as written here): Claude Code runs a
    # hook's command with sh -c, and a home can have a space in it.
    # WARNING: If you add $ variables to the rules text below, they will be
    # expanded by bash. The cat << 'EOF' inside the JSON string is literal text
    # and does not cause issues because it has no $ variables.
    SETTINGS_CONTENT=$(cat << SETTINGS
{
  "hooks": {
    "UserPromptSubmit": [
      {
        "matcher": "",
        "hooks": [
          {
            "type": "command",
            "command": "cat << 'EOF'\n<forensic-rules>\nPLAN before 3+ steps | EVIDENCE for claims | APPROVAL before conclusions\nRECORD actions via forensic-mcp | NO DELETE without approval\n</forensic-rules>\nEOF"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "\"$DEPLOY_DIR/.claude/hooks/forensic-audit.sh\" --remote"
          }
        ]
      }
    ],
    "PostToolUseFailure": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "\"$DEPLOY_DIR/.claude/hooks/forensic-audit.sh\" --remote"
          }
        ]
      }
    ],
    "PermissionDenied": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "\"$DEPLOY_DIR/.claude/hooks/forensic-audit.sh\" --remote"
          }
        ]
      }
    ],
    "PermissionRequest": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "\"$DEPLOY_DIR/.claude/hooks/forensic-audit.sh\" --remote"
          }
        ]
      }
    ]
  },
  "permissions": {
    "allow": [
      "mcp__forensic-mcp__*",
      "mcp__case-mcp__*",
      "mcp__sift-mcp__*",
      "mcp__report-mcp__*",
      "mcp__forensic-rag-mcp__*",
      "mcp__windows-triage-mcp__*",
      "mcp__opencti-mcp__*",
      "mcp__threatintel-mcp__*",
      "mcp__opensearch-mcp__*",
      "mcp__wintools-mcp__*",
      "mcp__remnux-mcp__*",
      "mcp__vhir__*",
      "mcp__zeltser-ir-writing__*",
      "mcp__microsoft-learn__*"
    ],
    "deny": [
      "Edit(**/findings.json)",
      "Edit(**/timeline.json)",
      "Edit(**/approvals.jsonl)",
      "Edit(**/todos.json)",
      "Edit(**/CASE.yaml)",
      "Edit(**/actions.jsonl)",
      "Edit(**/audit/*.jsonl)",
      "Edit(**/evidence.json)",
      "Edit(**/evidence-verified.json)",
      "Edit(**/evidence.json.lock)",
      "Read(//var/lib/vhir/**)",
      "Edit(//var/lib/vhir/**)",
      "Bash(vhir approve*)",
      "Bash(*vhir approve*)",
      "Bash(vhir reject*)",
      "Bash(*vhir reject*)",
      "Edit(**/.claude/settings.json)",
      "Edit(**/.claude/CLAUDE.md)",
      "Edit(**/.claude/rules/**)",
      "Edit(**/.vhir/hooks/**)",
      "Edit(**/.vhir/active_case)",
      "Edit(**/.vhir/gateway.yaml)",
      "Edit(**/.vhir/config.yaml)",
      "Edit(**/.vhir/.password_lockout)",
      "Edit(**/pending-reviews.json)",
      "Edit(**/.claude/skills/**)",
      "Edit(**/.claude/agents/**)",
      "Edit(**/host-observations.jsonl)",
      "Edit(**/host-decisions.jsonl)",
      "Edit(**/host-ops.json)",
      "Edit(**/host-dictionary.yaml)",
      "Edit(**/.vhir/case-paths.json)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "allowUnsandboxedCommands": false,
    "filesystem": {
      "denyWrite": [
        "~/.vhir/gateway.yaml",
        "~/.vhir/config.yaml",
        "~/.vhir/active_case",
        "~/.vhir/hooks",
        "~/.vhir/.password_lockout",
        "~/.vhir/.pin_lockout",
        "~/.claude/settings.json",
        "~/.claude/CLAUDE.md",
        "~/.claude/rules"
      ]
    }
  }
}
SETTINGS
)

    if [[ -f "$SETTINGS_FILE" ]] && command -v python3 &>/dev/null; then
        info "Existing settings.json found. Merging..."
        # Use Python for JSON merge (available on most Linux systems)
        MERGE_RC=0
        rm -f "$SETTINGS_FILE.vhir-new"  # only this run's merge is ever installed
        SETTINGS_FILE="$SETTINGS_FILE" SETTINGS_CONTENT="$SETTINGS_CONTENT" python3 << 'PYMERGE' || MERGE_RC=$?
import json, sys, os

target_path = os.environ.get("SETTINGS_FILE", "")
incoming_str = os.environ.get("SETTINGS_CONTENT", "{}")

if not target_path:
    sys.exit(1)
unparseable = False

try:
    with open(target_path) as f:
        existing = json.load(f)
except FileNotFoundError:
    existing = {}
except json.JSONDecodeError:  # replaced, with a backup; never reported as merged
    existing = {}
    unparseable = True

try:
    incoming = json.loads(incoming_str)
except json.JSONDecodeError:
    sys.exit(1)

# Merge hooks
if "hooks" in incoming:
    existing_hooks = existing.setdefault("hooks", {})
    for hook_type, entries in incoming["hooks"].items():
        if hook_type not in existing_hooks:
            existing_hooks[hook_type] = entries
        else:
            # an earlier install's unquoted hook path is the quoted one now
            quoted = {}
            for entry in entries:
                for h in entry.get("hooks", []):
                    c = h.get("command", "")
                    if len(c) > 1 and c[0] == c[-1] == '"':
                        quoted[c[1:-1]] = c
            for entry in existing_hooks[hook_type]:
                for h in entry.get("hooks", []):
                    if h.get("command") in quoted:
                        h["command"] = quoted[h["command"]]
            # by matcher and command: one hook can serve two matchers (Bash, Skill)
            existing_keys = set()
            for entry in existing_hooks[hook_type]:
                for h in entry.get("hooks", []):
                    existing_keys.add((entry.get("matcher", ""), h.get("command", "")))
            for entry in entries:
                new_keys = [(entry.get("matcher", ""), h.get("command", "")) for h in entry.get("hooks", [])]
                if not any(k in existing_keys for k in new_keys):
                    existing_hooks[hook_type].append(entry)
    # the audit hook under a matcher or command it no longer has (an earlier
    # install's Bash and Skill entries, without --remote) would run twice for
    # one call: it goes; the user's own hooks stay
    def _script(c):  # the path a command runs, quoted or not (a home can have a space)
        c = c.strip()
        if c.endswith(" --remote"):
            c = c[: -len(" --remote")].rstrip()
        return c.strip('"')

    for hook_type, entries in incoming["hooks"].items():
        new = {(e.get("matcher", ""), h.get("command", "")) for e in entries for h in e.get("hooks", [])}
        ours = {_script(c) for _, c in new if _script(c).endswith("/forensic-audit.sh")}
        kept = []
        for entry in existing_hooks.get(hook_type, []):
            had = entry.get("hooks", [])
            m = entry.get("matcher", "")
            if had:
                entry["hooks"] = [h for h in had if (m, h.get("command", "")) in new
                                  or _script(h.get("command", "")) not in ours]
            if entry.get("hooks") or not had:
                kept.append(entry)
        existing_hooks[hook_type] = kept

# Merge permissions
if "permissions" in incoming:
    existing_perms = existing.setdefault("permissions", {})
    if "allow" in incoming["permissions"]:
        existing_allow = set(existing_perms.get("allow", []))
        for rule in incoming["permissions"]["allow"]:
            existing_allow.add(rule)
        existing_perms["allow"] = sorted(existing_allow)
    if "deny" in incoming["permissions"]:
        existing_deny = set(existing_perms.get("deny", []))
        # Remove old forensic rules on re-deploy
        existing_deny -= {"Bash(rm -rf *)", "Bash(mkfs*)", "Bash(dd *)"}
        for rule in incoming["permissions"]["deny"]:
            existing_deny.add(rule)
        existing_perms["deny"] = sorted(existing_deny)

# Merge sandbox: every list is a union with the user's own (a scalar takes
# vhir's value; the change is shown before it's written)
def _union(cur, new):
    for k, v in new.items():
        if isinstance(v, dict) and isinstance(cur.get(k), dict):
            _union(cur[k], v)
        elif isinstance(v, list) and isinstance(cur.get(k), list):
            cur[k] = cur[k] + [x for x in v if x not in cur[k]]
        else:
            cur[k] = v


if "sandbox" in incoming:
    _union(existing.setdefault("sandbox", {}), incoming["sandbox"])

with open(target_path + ".vhir-new", "w") as f:
    json.dump(existing, f, indent=2)
    f.write("\n")
sys.exit(2 if unparseable else 0)
PYMERGE
        if [[ $MERGE_RC -eq 0 && -f "$SETTINGS_FILE.vhir-new" ]]; then
            replace_file "$SETTINGS_FILE.vhir-new" "$SETTINGS_FILE"
            ok "settings.json (merged)"
        elif [[ $MERGE_RC -eq 2 && -f "$SETTINGS_FILE.vhir-new" ]]; then
            replace_file "$SETTINGS_FILE.vhir-new" "$SETTINGS_FILE"
            warn "settings.json wasn't valid JSON: replaced (backed up above)."
        else
            rm -f "$SETTINGS_FILE.vhir-new"
            warn "settings.json merge failed (exit $MERGE_RC): NOT changed."
        fi
    elif [[ -f "$SETTINGS_FILE" ]]; then
        warn "python3 not found. Replacing the existing settings.json."
        echo "$SETTINGS_CONTENT" > "$SETTINGS_FILE.vhir-new"
        replace_file "$SETTINGS_FILE.vhir-new" "$SETTINGS_FILE"
        ok "settings.json (replaced)"
    else
        echo "$SETTINGS_CONTENT" > "$SETTINGS_FILE"
        ok "settings.json (hooks + permissions + sandbox)"
    fi

    echo ""
    if (( ERRORS > 0 )); then
        warn "$ERRORS asset(s) could not be fetched. Re-run or download manually."
    else
        ok "Claude Code forensic controls deployed"
    fi
fi

# ---- Claude Code: the gateway's CA ----

if [[ "$CLIENT" == "claude-code" ]]; then
    set_gateway_ca NODE_EXTRA_CA_CERTS "Claude Code" claude
fi

# ---- Phase 7: Summary ----

header "Setup Complete"

printf 'Gateway:     %s\n' "$GATEWAY_URL"
echo "Examiner:    $EXAMINER_NAME"
echo "Client:      $CLIENT"
echo "Workspace:   $DEPLOY_DIR"
if [[ -n "${CONFIG_FILE:-}" ]]; then
    echo "MCP config:  $CONFIG_FILE"
fi

echo ""
echo -e "${BOLD}SSH Access${NC}"
echo "  Approvals and rejections are signed in the Examiner Portal, or at the"
echo "  SIFT terminal over SSH (vhir approve, vhir reject). Evidence unlocking"
echo "  (vhir evidence unlock) and command execution (vhir execute) need SSH."
echo "  These operations need the examiner's passphrase or terminal confirmation"
echo "  and are not available through MCP. All other operations are available"
echo "  through MCP tools."

if [[ "$CLIENT" == "claude-code" ]]; then
    echo ""
    echo -e "${YELLOW}${BOLD}SSH Security Advisory${NC}"
    echo "  Claude Code has terminal access and can use your SSH credentials"
    echo "  to run commands directly on SIFT, bypassing MCP audit controls."
    echo "  To mitigate this, ensure your SSH authentication to SIFT requires"
    echo "  human interaction per use:"
    echo "    - Password-only auth (no agent-forwarded keys)"
    echo "    - ssh-add -c (agent confirmation per use)"
    echo "    - Hardware security keys (FIDO2/U2F)"
    echo ""
    echo "  Alternatively, use an MCP-only client (LibreChat, or any client"
    echo "  without terminal access) which can only interact with SIFT through"
    echo "  audited MCP tools."

    echo ""
    echo -e "${BOLD}Valhuntir workspace created at ~/vhir/${NC}"
    echo ""
    echo -e "${YELLOW}${BOLD}IMPORTANT:${NC} Always launch Claude Code from ~/vhir/ or a subdirectory."
    echo "Valhuntir's settings (guardrails, MCP tools) only apply when Claude Code"
    echo "is started from within this directory. Shell commands on this machine"
    echo "aren't in the case audit, and these settings are user-switchable."
    echo ""
    echo "  cd ~/vhir && claude"
    echo ""
    echo "To organize case work while maintaining controls:"
    echo ""
    echo "  mkdir ~/vhir/cases/INC-2026-001"
    echo "  cd ~/vhir/cases/INC-2026-001 && claude"
fi

echo ""
if [[ "$CLIENT" == "codex" ]]; then
    echo ""
    echo "Start Codex from ~/vhir with Valhuntir's profile:"
    echo ""
    echo "  cd ~/vhir && codex -p valhuntir"
    echo ""
    echo "Not from your home folder: from there its shell could change ~/.vhir."
    echo "Limits on this machine: Codex's shell commands here aren't in the case"
    echo "audit (only the MCP tool calls, run on the SIFT box, are), and these"
    echo "settings are user-switchable: there are no managed Codex settings here."
fi

echo -e "${BOLD}Documentation:${NC} https://appliedir.github.io/Valhuntir/"
echo ""
