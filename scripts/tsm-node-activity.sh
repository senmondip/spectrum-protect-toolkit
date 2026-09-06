#!/usr/bin/env bash
#
# tsm-node-activity — IBM Spectrum Protect (TSM) node activity and failure digest
#
# WHAT IT DOES
#   Queries the TSM/Spectrum Protect server activity log via `dsmadmc` for ANR
#   messages over a time window, classifies each message by severity using the
#   message-number suffix letter (E/W/I/S/D), and prints a per-node digest:
#   totals by severity, the nodes with the most errors, and the distinct message
#   IDs driving them. Optionally emits the same report as JSON.
#
#   Severity is taken from the trailing letter of the ANRnnnnX message ID, which
#   is the documented IBM convention:
#       E = error, W = warning, I = information, S = severe, D = diagnostic
#   Anything else is bucketed as "other" rather than silently dropped.
#
# WHAT IT ASSUMES
#   * `dsmadmc` is installed and on PATH (or pointed at by --dsmadmc / DSMADMC_BIN),
#     and the client options file it reads (dsm.opt / dsm.sys) already defines the
#     server stanza you name with --server / TSM_SERVER.
#   * Credentials come from the environment or flags, never from this file. Either:
#       - TSM_ID + TSM_PASSWORD (a read-only admin ID is sufficient; the script
#         only issues QUERY ACTLOG), or
#       - a dsmadmc session that authenticates without a password, e.g. an admin
#         ID configured with PASSWORDACCESS GENERATE or a local-root implicit
#         admin. Use --no-password for that case.
#   * The admin ID has authority to run QUERY ACTLOG. A storage-operator or
#     analyst ID normally does; a node-only ID does not.
#   * The server's activity log retention (SET ACTLOGRETENTION) is at least as
#     long as the window you ask for. Asking for 30 days against a 3-day
#     retention is not an error — you just get less data. The script reports the
#     configured retention when it can read it, so the gap is visible.
#   * Timestamps in the digest are server-local, as returned by the server. No
#     timezone conversion is attempted.
#
# HOW TO RUN
#   export TSM_SERVER=SPSERVER1
#   export TSM_ID=svc_report
#   export TSM_PASSWORD='...'            # or use --password-file / --no-password
#
#   tsm-node-activity                     # last 24h, human-readable digest
#   tsm-node-activity --hours 4           # last 4 hours
#   tsm-node-activity --days 7 --top 25   # last 7 days, 25 worst nodes
#   tsm-node-activity --severity E,S      # errors and severe only
#   tsm-node-activity --node 'PRD*'       # restrict to nodes matching a pattern
#   tsm-node-activity --json > digest.json
#   tsm-node-activity --raw-out /tmp/actlog.csv --json | jq '.nodes[0]'
#
#   Exit codes:
#     0  report produced (with or without findings)
#     1  usage error
#     2  missing tool, missing credentials, or dsmadmc failure
#     3  report produced and errors/severe messages were found (--strict only)
#
# NOTES ON SAFETY
#   Every command issued is a read-only QUERY. The script never issues an UPDATE,
#   DELETE, CANCEL or any administrative mutation, and it does not write to the
#   server. The only writes are to stdout and to --raw-out if you ask for it.
#
set -o errexit
set -o nounset
set -o pipefail

readonly PROGNAME="${0##*/}"
readonly VERSION="1.2.0"

# ---------------------------------------------------------------------------
# Defaults. Every one of these is overridable by flag or environment; nothing
# site-specific is baked in.
# ---------------------------------------------------------------------------
DSMADMC_BIN="${DSMADMC_BIN:-dsmadmc}"
TSM_SERVER="${TSM_SERVER:-}"
TSM_ID="${TSM_ID:-}"
TSM_PASSWORD="${TSM_PASSWORD:-}"
TSM_OPTFILE="${TSM_OPTFILE:-}"          # optional explicit dsm.opt (-optfile=)
PASSWORD_FILE=""
USE_PASSWORD=1                          # --no-password flips this off
WINDOW_HOURS=24
NODE_PATTERN=""                         # empty = all nodes
SEVERITY_FILTER=""                      # empty = all severities
TOP_N=15
MSG_TOP_N=10
JSON_OUT=0
RAW_OUT=""
STRICT=0
QUIET=0
INCLUDE_UNATTRIBUTED=0                  # include ANR lines with no node name
DSMADMC_TIMEOUT="${DSMADMC_TIMEOUT:-300}"

# ---------------------------------------------------------------------------
# Small helpers. All diagnostics go to stderr so --json stdout stays parseable.
# ---------------------------------------------------------------------------
log()  { [[ "$QUIET" -eq 1 ]] || printf '%s\n' "$*" >&2; }
warn() { printf '%s: warning: %s\n' "$PROGNAME" "$*" >&2; }
die()  { local rc="$1"; shift; printf '%s: error: %s\n' "$PROGNAME" "$*" >&2; exit "$rc"; }

usage() {
    cat <<EOF
$PROGNAME $VERSION — IBM Spectrum Protect (TSM) node activity and failure digest

Summarises ANR activity-log messages by severity, per node, over a time window.

USAGE
  $PROGNAME [options]

CONNECTION
  -s, --server NAME      Server stanza name for dsmadmc (env: TSM_SERVER)
  -u, --id ADMINID       Administrative ID (env: TSM_ID)
      --password-file F  Read the password from file F (first line, mode 0600
                         recommended). Preferred over TSM_PASSWORD: an env var
                         is visible in /proc and in some audit trails.
      --no-password      Do not pass -password=; rely on PASSWORDACCESS GENERATE
                         or an implicit admin session.
      --optfile PATH     Explicit client options file (env: TSM_OPTFILE)
      --dsmadmc PATH     Path to the dsmadmc binary (env: DSMADMC_BIN)
      --timeout SECONDS  Per-query timeout, default $DSMADMC_TIMEOUT (env: DSMADMC_TIMEOUT)
                         Ignored if coreutils 'timeout' is unavailable.

WINDOW AND SCOPE
  -H, --hours N          Look back N hours (default $WINDOW_HOURS)
  -d, --days N           Look back N days (converted to hours)
  -n, --node PATTERN     Only nodes matching PATTERN. TSM wildcards (*) are
                         passed through to the server; matching is also applied
                         locally so it works on messages the server filter
                         cannot narrow.
  -S, --severity LIST    Comma-separated severity letters to keep, e.g. E,S,W.
                         Default: all.
      --include-unattributed
                         Also count ANR messages that name no node, under the
                         pseudo-node "(server)". Off by default because server
                         housekeeping messages otherwise swamp the digest.

OUTPUT
  -t, --top N            Show the N busiest nodes (default $TOP_N)
      --msg-top N        Show the N most frequent message IDs (default $MSG_TOP_N)
  -j, --json             Emit the report as JSON on stdout
      --raw-out FILE     Also write the raw delimited actlog rows to FILE
      --strict           Exit 3 if any E or S messages were found
  -q, --quiet            Suppress progress chatter on stderr
  -h, --help             This text
  -V, --version          Print version and exit

ENVIRONMENT
  TSM_SERVER, TSM_ID, TSM_PASSWORD, TSM_OPTFILE, DSMADMC_BIN, DSMADMC_TIMEOUT

EXAMPLES
  $PROGNAME --days 1 --severity E,S --top 20
  $PROGNAME --node 'SQL*' --hours 12 --json | jq '.nodes[] | select(.error > 0)'
EOF
}

# ---------------------------------------------------------------------------
# Argument parsing. Long and short forms, explicit unknown-flag rejection, and
# no positional arguments accepted — guessing at bare words is how these scripts
# end up querying the wrong server.
# ---------------------------------------------------------------------------
need_value() {
    # $1 = flag name, $2 = count of remaining args after the flag
    [[ "$2" -ge 1 ]] || die 1 "option '$1' requires a value (see --help)"
}

is_positive_int() { [[ "$1" =~ ^[0-9]+$ ]] && [[ "$1" -gt 0 ]]; }

parse_args() {
    local days_given=0 hours_given=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -s|--server)        need_value "$1" $(($# - 1)); TSM_SERVER="$2"; shift 2 ;;
            -u|--id|--admin)    need_value "$1" $(($# - 1)); TSM_ID="$2"; shift 2 ;;
            --password-file)    need_value "$1" $(($# - 1)); PASSWORD_FILE="$2"; shift 2 ;;
            --no-password)      USE_PASSWORD=0; shift ;;
            --optfile)          need_value "$1" $(($# - 1)); TSM_OPTFILE="$2"; shift 2 ;;
            --dsmadmc)          need_value "$1" $(($# - 1)); DSMADMC_BIN="$2"; shift 2 ;;
            --timeout)          need_value "$1" $(($# - 1)); DSMADMC_TIMEOUT="$2"; shift 2 ;;
            -H|--hours)         need_value "$1" $(($# - 1)); WINDOW_HOURS="$2"; hours_given=1; shift 2 ;;
            -d|--days)          need_value "$1" $(($# - 1)); WINDOW_HOURS=$(( ${2:-0} * 24 )) 2>/dev/null || die 1 "--days needs an integer"; days_given=1; shift 2 ;;
            -n|--node)          need_value "$1" $(($# - 1)); NODE_PATTERN="$2"; shift 2 ;;
            -S|--severity)      need_value "$1" $(($# - 1)); SEVERITY_FILTER="$2"; shift 2 ;;
            --include-unattributed) INCLUDE_UNATTRIBUTED=1; shift ;;
            -t|--top)           need_value "$1" $(($# - 1)); TOP_N="$2"; shift 2 ;;
            --msg-top)          need_value "$1" $(($# - 1)); MSG_TOP_N="$2"; shift 2 ;;
            -j|--json)          JSON_OUT=1; shift ;;
            --raw-out)          need_value "$1" $(($# - 1)); RAW_OUT="$2"; shift 2 ;;
            --strict)           STRICT=1; shift ;;
            -q|--quiet)         QUIET=1; shift ;;
            -h|--help)          usage; exit 0 ;;
            -V|--version)       printf '%s %s\n' "$PROGNAME" "$VERSION"; exit 0 ;;
            --)                 shift; break ;;
            -*)                 die 1 "unknown option '$1' (see --help)" ;;
            *)                  die 1 "unexpected argument '$1' — this script takes options only (see --help)" ;;
        esac
    done
    [[ $# -eq 0 ]] || die 1 "unexpected argument '$1' — this script takes options only (see --help)"

    if [[ "$days_given" -eq 1 && "$hours_given" -eq 1 ]]; then
        die 1 "--days and --hours are mutually exclusive"
    fi
}

# ---------------------------------------------------------------------------
# Validation of inputs and environment. Everything that can be checked before
# we touch the server is checked before we touch the server, so a typo costs a
# second rather than a five-minute query.
# ---------------------------------------------------------------------------
validate() {
    is_positive_int "$WINDOW_HOURS" || die 1 "window must be a positive integer number of hours (got '$WINDOW_HOURS')"
    is_positive_int "$TOP_N"        || die 1 "--top must be a positive integer (got '$TOP_N')"
    is_positive_int "$MSG_TOP_N"    || die 1 "--msg-top must be a positive integer (got '$MSG_TOP_N')"
    is_positive_int "$DSMADMC_TIMEOUT" || die 1 "--timeout must be a positive integer (got '$DSMADMC_TIMEOUT')"

    # QUERY ACTLOG BEGINTIME accepts a relative hour offset of -1 to -23 hours or
    # an absolute date/time. Beyond a day we must supply BEGINDATE, so the two
    # cases are built differently later; here we just cap absurd windows.
    if [[ "$WINDOW_HOURS" -gt 8760 ]]; then
        die 1 "window of ${WINDOW_HOURS}h exceeds one year; activity log retention is never that long"
    fi

    if [[ -n "$SEVERITY_FILTER" ]]; then
        # Normalise to upper case and validate each letter against the documented set.
        SEVERITY_FILTER="$(printf '%s' "$SEVERITY_FILTER" | tr '[:lower:]' '[:upper:]' | tr -d '[:space:]')"
        local IFS=','
        local letter
        for letter in $SEVERITY_FILTER; do
            case "$letter" in
                E|W|I|S|D) ;;
                "") die 1 "--severity contains an empty entry" ;;
                *)  die 1 "--severity: '$letter' is not a valid ANR severity letter (E, W, I, S, D)" ;;
            esac
        done
    fi

    command -v awk >/dev/null 2>&1 || die 2 "awk not found on PATH; this script cannot run without it"

    if ! command -v "$DSMADMC_BIN" >/dev/null 2>&1 && [[ ! -x "$DSMADMC_BIN" ]]; then
        die 2 "dsmadmc not found (looked for '$DSMADMC_BIN').
Install the Spectrum Protect administrative client, or point at it with
--dsmadmc /path/to/dsmadmc or DSMADMC_BIN=/path/to/dsmadmc."
    fi

    [[ -n "$TSM_SERVER" ]] || die 2 "no server specified. Set TSM_SERVER or pass --server NAME.
The name must match a SERVERNAME stanza in your dsm.sys / dsm.opt."

    if [[ "$USE_PASSWORD" -eq 1 ]]; then
        [[ -n "$TSM_ID" ]] || die 2 "no administrative ID specified. Set TSM_ID or pass --id ADMINID
(or use --no-password if this host authenticates without one)."

        if [[ -n "$PASSWORD_FILE" ]]; then
            [[ -r "$PASSWORD_FILE" ]] || die 2 "password file '$PASSWORD_FILE' is not readable"
            # Take the first line only; trailing newline and stray whitespace are
            # the single most common cause of "ANS8023E unable to authenticate".
            TSM_PASSWORD="$(head -n 1 -- "$PASSWORD_FILE" | tr -d '\r\n')"
            [[ -n "$TSM_PASSWORD" ]] || die 2 "password file '$PASSWORD_FILE' is empty"

            # Advisory only: a world-readable credential file is worth saying out
            # loud, but it is not our place to refuse the user's own filesystem.
            local mode=""
            mode="$(stat -c '%a' -- "$PASSWORD_FILE" 2>/dev/null || true)"
            if [[ -n "$mode" && "$mode" != "600" && "$mode" != "400" ]]; then
                warn "password file '$PASSWORD_FILE' has mode $mode; 600 is recommended"
            fi
        fi

        [[ -n "$TSM_PASSWORD" ]] || die 2 "no password available. Provide one of:
  TSM_PASSWORD=...            (environment)
  --password-file /path       (preferred; keeps it out of the process environment)
  --no-password               (if PASSWORDACCESS GENERATE or an implicit admin applies)"
    fi

    if [[ -n "$TSM_OPTFILE" && ! -r "$TSM_OPTFILE" ]]; then
        die 2 "options file '$TSM_OPTFILE' is not readable"
    fi

    if [[ -n "$RAW_OUT" ]]; then
        local raw_dir; raw_dir="$(dirname -- "$RAW_OUT")"
        [[ -d "$raw_dir" && -w "$raw_dir" ]] || die 1 "--raw-out directory '$raw_dir' is not a writable directory"
    fi
}

# ---------------------------------------------------------------------------
# dsmadmc invocation.
#
# Flags used, and why:
#   -id= / -password=   credentials for this session
#   -servername=        selects the stanza; avoids depending on a default
#   -dataonly=yes       suppresses the banner, column headers and the
#                       "ANS8002I Highest return code" trailer, so the output is
#                       purely rows. This is what makes parsing tractable.
#   -comma / -tab       delimited output. We use -tab because activity log
#                       message text is full of commas but never contains tabs.
#   -noconfirm          no interactive prompts; the script must never block.
#   -outfile is deliberately NOT used — we read stdout directly.
#
# The password is passed on the command line because dsmadmc offers no fd-based
# alternative. That makes it briefly visible in `ps` on this host. Mitigations:
# prefer --no-password with PASSWORDACCESS GENERATE, or a dedicated read-only
# admin ID whose exposure is bounded. This is a limitation of the product, not
# a choice made here, and it is called out rather than hidden.
# ---------------------------------------------------------------------------
build_dsmadmc_cmd() {
    DSMADMC_ARGS=( "-servername=${TSM_SERVER}" "-dataonly=yes" "-tab" "-noconfirm" )
    [[ -n "$TSM_OPTFILE" ]] && DSMADMC_ARGS+=( "-optfile=${TSM_OPTFILE}" )
    if [[ "$USE_PASSWORD" -eq 1 ]]; then
        DSMADMC_ARGS+=( "-id=${TSM_ID}" "-password=${TSM_PASSWORD}" )
    fi
}

# Run one administrative command. Prints stdout; returns dsmadmc's return code.
#
# dsmadmc return codes that matter:
#    0  success
#    4  success with warnings (e.g. ANR2034E "no match found" for a query)
#    8  warning
#   11+ failure / unable to connect
# A query that legitimately matches nothing exits non-zero, so callers must
# distinguish "empty result" from "broken session" rather than treating any
# non-zero as fatal.
run_admin_cmd() {
    local cmd="$1"
    local rc=0
    if command -v timeout >/dev/null 2>&1; then
        timeout --signal=TERM --kill-after=15 "$DSMADMC_TIMEOUT" \
            "$DSMADMC_BIN" "${DSMADMC_ARGS[@]}" "$cmd" 2>"$STDERR_TMP" || rc=$?
        if [[ "$rc" -eq 124 ]]; then
            die 2 "dsmadmc timed out after ${DSMADMC_TIMEOUT}s running: $cmd
Raise it with --timeout, or narrow the window with --hours."
        fi
    else
        "$DSMADMC_BIN" "${DSMADMC_ARGS[@]}" "$cmd" 2>"$STDERR_TMP" || rc=$?
    fi
    return "$rc"
}

# Turn a dsmadmc failure into a message an operator can act on, using the ANS
# message IDs the client actually emits.
explain_dsmadmc_failure() {
    local rc="$1" stderr_text="$2"
    local hint=""
    case "$stderr_text" in
        *ANS1217E*) hint="The server stanza '$TSM_SERVER' was not found in the options file. Check dsm.sys / dsm.opt, or pass --optfile." ;;
        *ANS8023E*|*ANS1025E*) hint="Authentication was rejected. Check the admin ID and password; the ID may also be locked." ;;
        *ANR2032E*|*ANS8001I*) hint="The server refused the command. The admin ID likely lacks authority for QUERY ACTLOG." ;;
        *ANS1017E*|*ANS8010E*|*ANS4039E*) hint="Could not reach the server. Check TCPSERVERADDRESS/TCPPORT in dsm.sys and network reachability." ;;
        *) hint="See the dsmadmc output above." ;;
    esac
    printf '%s\n' "$stderr_text" >&2
    die 2 "dsmadmc failed (exit $rc). $hint"
}

# ---------------------------------------------------------------------------
# Build the QUERY ACTLOG command.
#
# Current syntax (Spectrum Protect 8.1.x / IBM Storage Protect 8.1.2x):
#   QUERY ACTLOG [BEGINDate=date] [BEGINTime=time] [ENDDate=date] [ENDTime=time]
#                [MSGno=number] [SEARCH=string] [NODEname=nodename]
#                [ORIGinator=ANY|SERVER|CLIENT] [SESSnum=number]
#
# Two shapes:
#   * <= 23 hours: BEGINTIME=-NN is the documented relative form and avoids any
#     date arithmetic or locale-dependent date formats entirely.
#   * > 23 hours: we must compute an absolute BEGINDATE. The server accepts the
#     relative form BEGINDATE=-NN (N days ago), which is again locale-safe and
#     far more robust than formatting a date string that has to match the
#     server's DATEFORMAT. We round up to whole days and note the over-fetch;
#     the local filter is not date-aware, so the digest may cover slightly more
#     than requested. That is stated in the output rather than silently applied.
#
# NODENAME is passed to the server when a pattern is given, which cuts transfer
# volume substantially on busy servers. We still filter locally, because
# NODENAME only matches messages the server has attributed to a node.
# ---------------------------------------------------------------------------
build_actlog_query() {
    local q="QUERY ACTLOG"
    if [[ "$WINDOW_HOURS" -le 23 ]]; then
        q+=" BEGINTIME=-${WINDOW_HOURS}"
        WINDOW_DESC="last ${WINDOW_HOURS} hour(s)"
        WINDOW_EXACT=1
    else
        local days=$(( (WINDOW_HOURS + 23) / 24 ))   # round up to whole days
        q+=" BEGINDATE=-${days} BEGINTIME=00:00:00"
        WINDOW_DESC="last ${days} day(s) from 00:00 server time (requested ${WINDOW_HOURS}h; widened to whole days)"
        WINDOW_EXACT=0
    fi
    # ORIGINATOR=ANY is the default but stating it makes the intent explicit and
    # survives a server whose default has been changed.
    q+=" ORIGINATOR=ANY"
    [[ -n "$NODE_PATTERN" ]] && q+=" NODENAME=${NODE_PATTERN}"
    printf '%s' "$q"
}

# ---------------------------------------------------------------------------
# Best-effort context: activity log retention. Purely informational — a failure
# here must not stop the digest, because the digest is the point.
# ---------------------------------------------------------------------------
fetch_actlog_retention() {
    local out="" rc=0
    out="$(run_admin_cmd "QUERY STATUS" 2>/dev/null)" || rc=$?
    if [[ "$rc" -ne 0 || -z "$out" ]]; then
        printf ''
        return 0
    fi
    # QUERY STATUS in -dataonly=yes -tab mode yields "Label<TAB>Value" rows.
    printf '%s' "$out" | awk -F'\t' '
        tolower($0) ~ /activity log retention/ {
            v = $2
            gsub(/^[ \t]+|[ \t]+$/, "", v)
            if (v != "") { print v; exit }
        }'
}

# ---------------------------------------------------------------------------
# Temp files and cleanup. Set up before the first server call so the trap covers
# everything, and use mktemp so two concurrent runs cannot collide.
# ---------------------------------------------------------------------------
setup_tmp() {
    TMPDIR_RUN="$(mktemp -d "${TMPDIR:-/tmp}/${PROGNAME}.XXXXXX")" \
        || die 2 "could not create a temporary directory"
    RAW_TMP="$TMPDIR_RUN/actlog.tsv"
    STDERR_TMP="$TMPDIR_RUN/dsmadmc.err"
    : >"$STDERR_TMP"
    trap cleanup EXIT INT TERM
}

cleanup() {
    [[ -n "${TMPDIR_RUN:-}" && -d "${TMPDIR_RUN:-}" ]] && rm -rf -- "$TMPDIR_RUN"
    return 0
}

# ---------------------------------------------------------------------------
# The parser and report generator.
#
# Input is tab-delimited actlog rows. The canonical shape is:
#     <date time>  <message text>
# but a server configured differently, or a message containing an embedded
# newline, can produce rows with more or fewer fields. So rather than trusting
# field positions, we:
#   * join all fields back into one line,
#   * find the ANRnnnnX token anywhere in it,
#   * take the leading timestamp only if it looks like one.
# Lines with no ANR token are counted as "skipped" and reported, so a parsing
# regression shows up as a number instead of as quietly missing data.
#
# Node extraction is the genuinely hard part. Spectrum Protect has no single
# machine-readable node field in the actlog text, so we match the several
# documented phrasings in priority order:
#   ANR0406I Session 123 started for node NODENAME (...)
#   ANR2579E Schedule X in domain Y for node NODENAME failed ...
#   ANE4007E (Session: 1, Node: NODENAME) ...      <- client events
#   ... for node NODENAME ...  /  ... node NODENAME ...
# A message that names no node is either attributed to "(server)" or dropped,
# per --include-unattributed. This heuristic is the main thing to revisit if
# your server runs a language other than American English: the message text is
# localised, the message IDs are not.
# ---------------------------------------------------------------------------
generate_report() {
    awk -v top_n="$TOP_N" \
        -v msg_top_n="$MSG_TOP_N" \
        -v sev_filter="$SEVERITY_FILTER" \
        -v node_pattern="$NODE_PATTERN" \
        -v json_out="$JSON_OUT" \
        -v include_unattrib="$INCLUDE_UNATTRIBUTED" \
        -v window_desc="$WINDOW_DESC" \
        -v server_name="$TSM_SERVER" \
        -v retention="$ACTLOG_RETENTION" \
        -v generated="$(date '+%Y-%m-%d %H:%M:%S %Z')" \
    '
    function trim(s) { gsub(/^[ \t\r]+|[ \t\r]+$/, "", s); return s }

    # JSON string escaping. Activity log text routinely contains quotes,
    # backslashes (Windows paths) and control characters, any one of which
    # produces invalid JSON if passed through raw.
    function jesc(s,    i, c, out) {
        out = ""
        for (i = 1; i <= length(s); i++) {
            c = substr(s, i, 1)
            if      (c == "\"") out = out "\\\""
            else if (c == "\\") out = out "\\\\"
            else if (c == "\n") out = out "\\n"
            else if (c == "\r") out = out "\\r"
            else if (c == "\t") out = out "\\t"
            else if (c < " ")   out = out sprintf("\\u%04x", index(" ", c) ? 32 : 0)
            else                out = out c
        }
        return out
    }

    # Translate a TSM wildcard pattern (* only, case-insensitive) into an ERE.
    function pat_to_re(p,    r, i, c) {
        r = ""
        for (i = 1; i <= length(p); i++) {
            c = substr(p, i, 1)
            if (c == "*")                       r = r ".*"
            else if (c ~ /[][().^$+?{}|\\]/)    r = r "\\" c
            else                                r = r c
        }
        return "^" r "$"
    }

    BEGIN {
        FS = "\t"
        SEV_NAME["E"] = "error";   SEV_NAME["W"] = "warning"
        SEV_NAME["I"] = "info";    SEV_NAME["S"] = "severe"
        SEV_NAME["D"] = "diag";    SEV_NAME["?"] = "other"
        n_order = split("S,E,W,I,D,?", SEV_ORDER, ",")

        if (sev_filter != "") {
            k = split(sev_filter, sf, ",")
            for (i = 1; i <= k; i++) if (sf[i] != "") want[sf[i]] = 1
        }
        if (node_pattern != "") node_re = pat_to_re(toupper(node_pattern))

        total_lines = 0; skipped = 0; kept = 0; filtered_sev = 0; filtered_node = 0
    }

    {
        total_lines++

        # Rejoin every field: field boundaries are not trustworthy, the text is.
        line = $0
        gsub(/\t/, " ", line)
        line = trim(line)
        if (line == "") { next }   # blank separator rows are noise, not failures

        # Leading timestamp, if the row starts with one. Accept the common
        # server formats rather than insisting on one DATEFORMAT.
        ts = ""
        if (match(line, /^[0-9]{2}\/[0-9]{2}\/[0-9]{2,4}[ ]+[0-9]{2}:[0-9]{2}:[0-9]{2}/) ||
            match(line, /^[0-9]{4}-[0-9]{2}-[0-9]{2}[ ]+[0-9]{2}:[0-9]{2}:[0-9]{2}/)) {
            ts = substr(line, RSTART, RLENGTH)
        }

        # The message ID. ANR is the server prefix; ANE is the client-event
        # prefix that shows up in the actlog for scheduled client operations and
        # carries the per-node backup failures operators most want to see.
        if (!match(line, /AN[RE][0-9]{4}[A-Z]/)) { skipped++; next }
        msgid = substr(line, RSTART, RLENGTH)
        sev   = substr(msgid, length(msgid), 1)
        if (!(sev in SEV_NAME)) sev = "?"

        if (length(want) > 0 && !(sev in want)) { filtered_sev++; next }

        # --- node attribution, most specific phrasing first ---------------
        node = ""
        if (match(line, /[Nn]ode:[ ]*[A-Za-z0-9_.:$#@-]+/)) {
            node = substr(line, RSTART, RLENGTH)
            sub(/^[Nn]ode:[ ]*/, "", node)
        } else if (match(line, /for node [A-Za-z0-9_.:$#@-]+/)) {
            node = substr(line, RSTART, RLENGTH); sub(/^for node /, "", node)
        } else if (match(line, /[Nn]ode [A-Za-z0-9_.:$#@-]+/)) {
            node = substr(line, RSTART, RLENGTH); sub(/^[Nn]ode /, "", node)
        }
        # Trailing punctuation from the surrounding sentence.
        gsub(/[.,;:()]+$/, "", node)
        node = toupper(trim(node))

        # Guard against the parser latching onto a sentence word rather than a
        # real node name ("... node is not registered").
        if (node ~ /^(IS|WAS|NAME|NAMES|OR|AND|THE|A|AN|NOT|FOR)$/) node = ""

        if (node == "") {
            if (!include_unattrib) { next }
            node = "(server)"
        }

        if (node_re != "" && node !~ node_re) { filtered_node++; next }

        # --- accumulate ---------------------------------------------------
        kept++
        if (!(node in seen_node)) { seen_node[node] = 1; nodes[++n_nodes] = node }
        count[node, sev]++
        node_total[node]++
        sev_total[sev]++
        msg_count[msgid]++
        msg_sev[msgid] = sev
        if (!(msgid in msg_example)) {
            ex = line
            if (length(ex) > 240) ex = substr(ex, 1, 237) "..."
            msg_example[msgid] = ex
        }
        # Most recent occurrence per node, for the "when did this last happen"
        # question that always follows the digest. Rows arrive oldest-first, so
        # last write wins.
        if (ts != "") node_last[node] = ts
        if (sev == "E" || sev == "S") {
            node_bad[node]++
            if (ts != "") node_last_bad[node] = ts
            if (!(node in node_first_bad_msg)) node_first_bad_msg[node] = msgid
        }
    }

    # Rank nodes by (errors+severe) first, then by total volume. A node with 3
    # failed backups matters more than one with 3000 informational messages.
    function cmp_nodes(a, b) {
        ba = node_bad[a] + 0; bb = node_bad[b] + 0
        if (ba != bb) return (bb - ba)
        return (node_total[b] - node_total[a])
    }

    function sort_nodes(    i, j, tmp) {
        for (i = 2; i <= n_nodes; i++) {
            tmp = nodes[i]; j = i - 1
            while (j >= 1 && cmp_nodes(nodes[j], tmp) > 0) { nodes[j+1] = nodes[j]; j-- }
            nodes[j+1] = tmp
        }
    }

    function sort_msgs(    i, j, k, tmp) {
        k = 0
        for (m in msg_count) msgs[++k] = m
        n_msgs = k
        for (i = 2; i <= n_msgs; i++) {
            tmp = msgs[i]; j = i - 1
            while (j >= 1 && msg_count[msgs[j]] < msg_count[tmp]) { msgs[j+1] = msgs[j]; j-- }
            msgs[j+1] = tmp
        }
    }

    function bar(n, max,    w, s, i) {
        if (max <= 0) return ""
        w = int((n * 24) / max); if (w < 1 && n > 0) w = 1
        s = ""
        for (i = 0; i < w; i++) s = s "#"
        return s
    }

    END {
        sort_nodes()
        sort_msgs()

        shown_nodes = (n_nodes < top_n) ? n_nodes : top_n
        shown_msgs  = (n_msgs  < msg_top_n) ? n_msgs : msg_top_n
        bad_total   = sev_total["E"] + sev_total["S"]

        # Widest node name among the rows we will actually print, so the table
        # does not get stretched by one pathological name further down the list.
        w = 9
        for (i = 1; i <= shown_nodes; i++) if (length(nodes[i]) > w) w = length(nodes[i])
        if (w > 40) w = 40

        if (json_out) {
            printf("{\n")
            printf("  \"generated\": \"%s\",\n", jesc(generated))
            printf("  \"server\": \"%s\",\n", jesc(server_name))
            printf("  \"window\": \"%s\",\n", jesc(window_desc))
            printf("  \"actlog_retention\": \"%s\",\n", jesc(retention))
            printf("  \"totals\": {\n")
            printf("    \"rows_read\": %d,\n", total_lines)
            printf("    \"messages_counted\": %d,\n", kept)
            printf("    \"unparsed_rows\": %d,\n", skipped)
            printf("    \"nodes\": %d,\n", n_nodes)
            printf("    \"errors_and_severe\": %d\n", bad_total)
            printf("  },\n")

            printf("  \"by_severity\": {")
            first = 1
            for (i = 1; i <= n_order; i++) {
                s = SEV_ORDER[i]
                if (!(s in sev_total)) continue
                printf("%s\n    \"%s\": %d", (first ? "" : ","), SEV_NAME[s], sev_total[s])
                first = 0
            }
            printf("%s},\n", (first ? "" : "\n  "))

            printf("  \"nodes\": [")
            for (i = 1; i <= shown_nodes; i++) {
                nd = nodes[i]
                printf("%s\n    {\n", (i > 1 ? "," : ""))
                printf("      \"node\": \"%s\",\n", jesc(nd))
                printf("      \"total\": %d,\n", node_total[nd])
                for (j = 1; j <= n_order; j++) {
                    s = SEV_ORDER[j]
                    printf("      \"%s\": %d,\n", SEV_NAME[s], count[nd, s] + 0)
                }
                printf("      \"errors_and_severe\": %d,\n", node_bad[nd] + 0)
                printf("      \"last_seen\": \"%s\",\n", jesc(node_last[nd]))
                printf("      \"last_failure\": \"%s\",\n", jesc(node_last_bad[nd]))
                printf("      \"first_failure_msgid\": \"%s\"\n", jesc(node_first_bad_msg[nd]))
                printf("    }")
            }
            printf("%s],\n", (shown_nodes > 0 ? "\n  " : ""))

            printf("  \"top_messages\": [")
            for (i = 1; i <= shown_msgs; i++) {
                m = msgs[i]
                printf("%s\n    {\n", (i > 1 ? "," : ""))
                printf("      \"msgid\": \"%s\",\n", jesc(m))
                printf("      \"severity\": \"%s\",\n", jesc(SEV_NAME[msg_sev[m]]))
                printf("      \"count\": %d,\n", msg_count[m])
                printf("      \"example\": \"%s\"\n", jesc(msg_example[m]))
                printf("    }")
            }
            printf("%s]\n", (shown_msgs > 0 ? "\n  " : ""))
            printf("}\n")
        } else {
            printf("\n")
            printf("IBM Spectrum Protect — node activity digest\n")
            printf("Server:    %s\n", server_name)
            printf("Window:    %s\n", window_desc)
            if (retention != "") printf("Retention: activity log kept for %s day(s)\n", retention)
            printf("Generated: %s\n", generated)
            printf("\n")

            if (kept == 0) {
                printf("No matching ANR/ANE messages were found in this window.\n")
                if (total_lines == 0) {
                    printf("The server returned no activity log rows at all. Either the window is\n")
                    printf("outside the log retention period, or the query matched nothing.\n")
                } else {
                    printf("Read %d row(s); %d had no recognisable message ID", total_lines, skipped)
                    if (filtered_sev)  printf(", %d filtered out by --severity", filtered_sev)
                    if (filtered_node) printf(", %d filtered out by --node", filtered_node)
                    printf(".\n")
                    if (!include_unattrib)
                        printf("Messages naming no node were excluded; add --include-unattributed to see them.\n")
                }
                exit 0
            }

            printf("Counted %d message(s) across %d node(s).\n", kept, n_nodes)
            printf("\n")

            # --- severity summary ---
            printf("SEVERITY BREAKDOWN\n")
            maxsev = 0
            for (i = 1; i <= n_order; i++) if (sev_total[SEV_ORDER[i]] > maxsev) maxsev = sev_total[SEV_ORDER[i]]
            for (i = 1; i <= n_order; i++) {
                s = SEV_ORDER[i]
                if (!(s in sev_total)) continue
                printf("  %-8s %7d  %s\n", SEV_NAME[s], sev_total[s], bar(sev_total[s], maxsev))
            }
            printf("\n")

            # --- per-node table ---
            printf("NODES BY FAILURE COUNT (top %d of %d)\n", shown_nodes, n_nodes)
            printf("  %-*s %8s %8s %8s %8s %8s  %s\n", w, "NODE", "SEVERE", "ERROR", "WARN", "INFO", "TOTAL", "LAST FAILURE")
            printf("  %-*s %8s %8s %8s %8s %8s  %s\n", w, "---------", "------", "-----", "----", "----", "-----", "------------")
            for (i = 1; i <= shown_nodes; i++) {
                nd = nodes[i]
                disp = (length(nd) > w) ? substr(nd, 1, w - 1) "~" : nd
                printf("  %-*s %8d %8d %8d %8d %8d  %s\n", w, disp,
                       count[nd,"S"] + 0, count[nd,"E"] + 0, count[nd,"W"] + 0,
                       count[nd,"I"] + 0, node_total[nd],
                       (node_last_bad[nd] != "" ? node_last_bad[nd] : "-"))
            }
            if (n_nodes > shown_nodes)
                printf("  ... %d more node(s) not shown; raise --top to see them.\n", n_nodes - shown_nodes)
            printf("\n")

            # --- message frequency ---
            printf("MOST FREQUENT MESSAGES (top %d of %d)\n", shown_msgs, n_msgs)
            for (i = 1; i <= shown_msgs; i++) {
                m = msgs[i]
                printf("  %-10s %-8s %6d   %s\n", m, SEV_NAME[msg_sev[m]], msg_count[m], msg_example[m])
            }
            printf("\n")

            # --- the actionable part -----------------------------------
            printf("WHAT TO LOOK AT\n")
            if (bad_total == 0) {
                printf("  No error or severe messages in this window. Nothing to chase.\n")
            } else {
                printf("  %d error/severe message(s). Nodes to investigate first:\n", bad_total)
                shown = 0
                for (i = 1; i <= n_nodes && shown < 5; i++) {
                    nd = nodes[i]
                    if (node_bad[nd] + 0 == 0) break   # sorted, so the rest are clean too
                    printf("    %-*s  %d failure(s), first msg %s, last at %s\n", w, nd,
                           node_bad[nd], node_first_bad_msg[nd],
                           (node_last_bad[nd] != "" ? node_last_bad[nd] : "unknown"))
                    shown++
                }
                printf("\n  Next step for a given node:\n")
                printf("    QUERY ACTLOG NODENAME=<node> BEGINTIME=-24\n")
                printf("    QUERY EVENT * * NODE=<node> BEGINDATE=-1 EXCEPTIONSONLY=YES\n")
            }

            # Parse health belongs in the report, not hidden in a log file: if
            # this number is large the digest above is not trustworthy.
            if (skipped > 0 || filtered_sev > 0 || filtered_node > 0) {
                printf("\nPARSE NOTES\n")
                if (skipped > 0)
                    printf("  %d of %d row(s) had no recognisable AN[RE]nnnnX message ID and were ignored.\n", skipped, total_lines)
                if (filtered_sev > 0)
                    printf("  %d row(s) excluded by --severity.\n", filtered_sev)
                if (filtered_node > 0)
                    printf("  %d row(s) excluded by --node.\n", filtered_node)
            }
            printf("\n")
        }
    }
    ' "$RAW_TMP"
}

# ---------------------------------------------------------------------------
main() {
    parse_args "$@"
    validate
    setup_tmp
    build_dsmadmc_cmd

    local query rc=0
    query="$(build_actlog_query)"

    log "==> Server:  $TSM_SERVER"
    log "==> Query:   $query"
    log "==> Running (timeout ${DSMADMC_TIMEOUT}s)..."

    # Capture to a file rather than a variable: a week of activity log on a busy
    # server is tens of megabytes, and command substitution would hold all of it
    # in memory and strip trailing structure.
    run_admin_cmd "$query" >"$RAW_TMP" || rc=$?

    local stderr_text=""
    [[ -s "$STDERR_TMP" ]] && stderr_text="$(cat "$STDERR_TMP")"

    # rc 0 = fine. rc 4/8 = warnings, which includes the very common "no match
    # found" for an empty window — a legitimate result, not a failure. Anything
    # else, or any non-zero rc with no data at all, is a real problem.
    if [[ "$rc" -ne 0 ]]; then
        if [[ "$rc" -eq 4 || "$rc" -eq 8 ]] && [[ -s "$RAW_TMP" ]]; then
            warn "dsmadmc returned $rc (warnings); continuing with the rows it did return."
        elif [[ "$rc" -eq 4 || "$rc" -eq 8 ]]; then
            warn "dsmadmc returned $rc and no rows. Most likely the window matched no activity."
        else
            explain_dsmadmc_failure "$rc" "$stderr_text"
        fi
    fi

    if [[ -n "$RAW_OUT" ]]; then
        cp -- "$RAW_TMP" "$RAW_OUT" || die 2 "could not write raw output to '$RAW_OUT'"
        log "==> Raw rows written to $RAW_OUT"
    fi

    ACTLOG_RETENTION="$(fetch_actlog_retention || true)"

    generate_report

    if [[ "$STRICT" -eq 1 ]]; then
        # Recount cheaply rather than threading a value out of awk: correctness
        # over micro-optimisation, and the file is already local.
        local bad
        bad="$(grep -cE 'AN[RE][0-9]{4}[ES]' "$RAW_TMP" 2>/dev/null || true)"
        [[ -z "$bad" ]] && bad=0
        if [[ "$bad" -gt 0 ]]; then
            warn "--strict: $bad error/severe message(s) found"
            exit 3
        fi
    fi

    exit 0
}

main "$@"
