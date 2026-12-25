#!/usr/bin/env bash
#
# tsm-schedule-audit - Spectrum Protect schedule/association audit
#
# DESCRIPTION:
#   Queries an IBM Spectrum Protect (formerly Tivoli Storage Manager / TSM)
#   server via dsmadmc to identify registered client nodes that have no
#   client schedule association in their policy domain. Produces either a
#   human-readable report with actionable DEFINE ASSOCIATION suggestions or a
#   machine-readable JSON report (--json).
#
# OPERATIONAL ASSUMPTIONS:
#   - Uses Spectrum Protect SQL queries against NODES, ASSOCIATIONS, and
#     CLIENT_SCHEDULES instead of formatted QUERY output so column parsing is
#     unaffected by client DATEFORMAT/TIMEFORMAT or terminal width settings.
#   - Assumes the core SQL columns exist on the target server:
#       NODES:            NODE_NAME, DOMAIN_NAME, LOCKED, PLATFORM_NAME, LASTACC_TIME
#       ASSOCIATIONS:     DOMAIN_NAME, NODE_NAME, SCHEDULE_NAME
#       CLIENT_SCHEDULES: DOMAIN_NAME, SCHEDULE_NAME, ACTION, STARTTIME, EXPIRATION
#   - Assumes all active nodes in the audited domain(s) are expected to have
#     at least one client schedule association. Non-client or externally
#     scheduled entries (e.g., server-to-server, NAS/NDMP, or cron/API-driven
#     TDP nodes) appear in NODES and will be flagged unless locked and filtered
#     with --exclude-locked; review findings against node roles.
#   - Assumes dsmadmc is installed and the server connection is configured via
#     dsm.sys/dsm.opt (or supplied with --server / --optfile).
#   - Assumes the Spectrum Protect admin ID has sufficient privilege (e.g.,
#     Analyst, Operator, or System) to execute SQL SELECT queries.
#   - Schedule expiration comparison assumes the local host clock and the
#     Spectrum Protect server share the same timezone for EXPIRATION timestamps.
#
# USAGE:
#   tsm-schedule-audit --id ADMIN_ID [OPTIONS]
#
# ENVIRONMENT VARIABLES:
#   TSM_ID              Administrator ID (overridden by --id)
#   TSM_PASSWORD        Administrator password (if --password-file is not set)
#   TSM_PASSWORD_FILE   Path to file containing password on line 1
#   TSM_SERVER          Server stanza name for dsmadmc -se= (overridden by --server)
#   DSM_CONFIG          Path to dsm.opt for dsmadmc -optfile= (overridden by --optfile)
#   TSM_DSMADMC         Path to dsmadmc binary (overridden by --dsmadmc)
#
# EXIT CODES:
#   0   Audit succeeded (and no findings if --strict is set)
#   1   Findings detected while --strict is enabled
#   2   Usage error, missing tool, or missing/invalid credentials
#   3   dsmadmc query or connection/authentication failure

set -euo pipefail
umask 077

PROG_NAME="$(basename "$0")"

TSM_SERVER="${TSM_SERVER:-}"
TSM_OPTFILE="${DSM_CONFIG:-}"
TSM_ID="${TSM_ID:-}"
TSM_PASS="${TSM_PASSWORD:-}"
TSM_PASSWORD_FILE="${TSM_PASSWORD_FILE:-}"
DSMADMC_BIN="${TSM_DSMADMC:-}"
DOMAIN_FILTER=""
EXCLUDE_LOCKED=0
OUTPUT_JSON=0
STRICT_MODE=0
WORK_DIR=""

usage() {
  cat <<EOF
Usage: $PROG_NAME --id <admin_id> [OPTIONS]

Audit IBM Spectrum Protect (TSM) nodes missing client schedule associations.

Required:
  -u, --id <admin_id>          Spectrum Protect admin ID (env: TSM_ID)

Connection & Auth Options:
  -s, --server <stanza>        Server stanza for dsmadmc -se= (env: TSM_SERVER)
  -o, --optfile <path>         Client options file for -optfile= (env: DSM_CONFIG)
  -f, --password-file <path>   Read password from line 1 of file (env: TSM_PASSWORD_FILE)
      --dsmadmc <path>         Path to dsmadmc executable (env: TSM_DSMADMC)

Audit & Output Options:
  -d, --domain <name>          Audit only the specified policy domain
      --exclude-locked         Exclude nodes with LOCKED=YES from findings
      --json                   Output report as JSON
      --strict                 Exit with status 1 if any unassociated nodes exist
  -h, --help                   Show this help message and exit

Password Resolution Order:
  1. --password-file / TSM_PASSWORD_FILE (recommended for automation; chmod 600)
  2. TSM_PASSWORD environment variable
  3. Interactive hidden prompt when stdin is a TTY

Examples:
  TSM_PASSWORD_FILE=/path/to/tsm.pass $PROG_NAME --server TSM01 --id monitor
  $PROG_NAME -s TSM01 -u monitor -d STANDARD --exclude-locked --json
  $PROG_NAME -s TSM01 -u monitor --strict
EOF
}

die_with() {
  local code="$1"
  shift
  printf '%s: error: %s\n' "$PROG_NAME" "$*" >&2
  exit "$code"
}

cleanup() {
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT INT TERM

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help)
        usage
        exit 0
        ;;
      -s|--server)
        [[ $# -ge 2 ]] || die_with 2 "Option $1 requires an argument."
        TSM_SERVER="$2"
        shift 2
        ;;
      --server=*)
        TSM_SERVER="${1#*=}"
        shift
        ;;
      -o|--optfile)
        [[ $# -ge 2 ]] || die_with 2 "Option $1 requires an argument."
        TSM_OPTFILE="$2"
        shift 2
        ;;
      --optfile=*)
        TSM_OPTFILE="${1#*=}"
        shift
        ;;
      -u|--id)
        [[ $# -ge 2 ]] || die_with 2 "Option $1 requires an argument."
        TSM_ID="$2"
        shift 2
        ;;
      --id=*)
        TSM_ID="${1#*=}"
        shift
        ;;
      -f|--password-file)
        [[ $# -ge 2 ]] || die_with 2 "Option $1 requires an argument."
        TSM_PASSWORD_FILE="$2"
        shift 2
        ;;
      --password-file=*)
        TSM_PASSWORD_FILE="${1#*=}"
        shift
        ;;
      --dsmadmc)
        [[ $# -ge 2 ]] || die_with 2 "Option $1 requires an argument."
        DSMADMC_BIN="$2"
        shift 2
        ;;
      --dsmadmc=*)
        DSMADMC_BIN="${1#*=}"
        shift
        ;;
      -d|--domain)
        [[ $# -ge 2 ]] || die_with 2 "Option $1 requires an argument."
        DOMAIN_FILTER="$2"
        shift 2
        ;;
      --domain=*)
        DOMAIN_FILTER="${1#*=}"
        shift
        ;;
      --exclude-locked)
        EXCLUDE_LOCKED=1
        shift
        ;;
      --json)
        OUTPUT_JSON=1
        shift
        ;;
      --strict)
        STRICT_MODE=1
        shift
        ;;
      -*)
        die_with 2 "Unknown option: $1. Use --help for usage."
        ;;
      *)
        die_with 2 "Unexpected positional argument: $1. Use --help for usage."
        ;;
    esac
  done
}

validate_prereqs_and_inputs() {
  local tool
  for tool in awk sort grep date mktemp; do
    command -v "$tool" >/dev/null 2>&1 || die_with 2 "Required system tool not found in PATH: $tool"
  done

  if [[ -n "$DSMADMC_BIN" ]]; then
    [[ -x "$DSMADMC_BIN" ]] || die_with 2 "Specified dsmadmc binary is not executable: $DSMADMC_BIN"
  else
    DSMADMC_BIN="$(command -v dsmadmc || true)"
    [[ -n "$DSMADMC_BIN" ]] || die_with 2 "dsmadmc not found in PATH. Install the Spectrum Protect client or pass --dsmadmc / TSM_DSMADMC."
  fi

  if [[ -n "$TSM_OPTFILE" && ! -r "$TSM_OPTFILE" ]]; then
    die_with 2 "Specified optfile is not readable: $TSM_OPTFILE"
  fi

  [[ -n "$TSM_ID" ]] || die_with 2 "Missing Spectrum Protect admin ID. Provide --id or set TSM_ID."

  # Restrict domain characters before interpolating into SQL SELECT predicates.
  if [[ -n "$DOMAIN_FILTER" ]]; then
    if [[ ! "$DOMAIN_FILTER" =~ ^[A-Za-z0-9_.$@#-]+$ ]]; then
      die_with 2 "Invalid domain name '$DOMAIN_FILTER'. Allowed characters: A-Z 0-9 _ . - \$ @ #"
    fi
    DOMAIN_FILTER="$(printf '%s' "$DOMAIN_FILTER" | tr '[:lower:]' '[:upper:]')"
  fi

  # Resolve password without exposing a --password CLI flag in shell history.
  # Note: dsmadmc still requires -password= on argv for non-interactive runs
  # because it reads interactive prompts from the TTY rather than piped stdin.
  if [[ -n "$TSM_PASSWORD_FILE" ]]; then
    [[ -r "$TSM_PASSWORD_FILE" ]] || die_with 2 "Password file is not readable: $TSM_PASSWORD_FILE"
    IFS= read -r TSM_PASS <"$TSM_PASSWORD_FILE" || true
    TSM_PASS="${TSM_PASS%$'\r'}"
    [[ -n "$TSM_PASS" ]] || die_with 2 "Password file is empty: $TSM_PASSWORD_FILE"
  elif [[ -z "$TSM_PASS" ]]; then
    if [[ -t 0 ]]; then
      printf 'Enter Spectrum Protect password for "%s": ' "$TSM_ID" >&2
      if ! IFS= read -r -s TSM_PASS; then
        printf '\n' >&2
        die_with 2 "Failed to read password from terminal."
      fi
      printf '\n' >&2
      [[ -n "$TSM_PASS" ]] || die_with 2 "Password cannot be empty."
    else
      die_with 2 "Missing credentials. Provide --password-file, TSM_PASSWORD, or run interactively."
    fi
  fi
}

run_dsmadmc_query() {
  local sql="$1"
  local raw_out="$2"
  local clean_out="$3"
  local err_file="$WORK_DIR/dsmadmc.err"
  local rc=0

  local cmd=("$DSMADMC_BIN")
  if [[ -n "$TSM_SERVER" ]]; then
    cmd+=("-se=$TSM_SERVER")
  fi
  if [[ -n "$TSM_OPTFILE" ]]; then
    cmd+=("-optfile=$TSM_OPTFILE")
  fi
  cmd+=(
    "-id=$TSM_ID"
    "-password=$TSM_PASS"
    "-dataonly=yes"
    "-tabdelimited"
    "$sql"
  )

  "${cmd[@]}" >"$raw_out" 2>"$err_file" || rc=$?

  # Spectrum Protect returns exit code 11 (ANR2034E: No match found) for empty
  # query results. Treat RC 11 as zero rows unless an ANS client/auth/network
  # error (ending in E or S) was also reported.
  if [[ "$rc" -eq 11 ]]; then
    if grep -Eq 'ANS[0-9]{4}[ES]' "$raw_out" "$err_file"; then
      cat "$raw_out" "$err_file" >&2
      die_with 3 "dsmadmc failed with client/connection error (rc=$rc)."
    fi
    : >"$clean_out"
    return 0
  fi

  if [[ "$rc" -ne 0 ]]; then
    cat "$raw_out" "$err_file" >&2
    die_with 3 "dsmadmc query failed (rc=$rc)."
  fi

  # Strip CRs and any residual ANR/ANS message lines, keeping only tab-delimited rows.
  awk '
    {
      gsub(/\r$/, "")
      if ($0 == "") next
      if ($0 ~ /^(ANR|ANS)[0-9]{4}[IEWSC][[:space:]]/) next
      if (index($0, "\t") == 0) next
      print
    }
  ' "$raw_out" >"$clean_out"
}

main() {
  parse_args "$@"
  validate_prereqs_and_inputs

  WORK_DIR="$(mktemp -d)"

  local where_clause=""
  if [[ -n "$DOMAIN_FILTER" ]]; then
    where_clause=" WHERE DOMAIN_NAME='${DOMAIN_FILTER}'"
  fi

  local nodes_raw="$WORK_DIR/nodes.raw"
  local nodes_clean="$WORK_DIR/nodes.clean"
  local nodes_sorted="$WORK_DIR/nodes.sorted"
  local assoc_raw="$WORK_DIR/assoc.raw"
  local assoc_clean="$WORK_DIR/assoc.clean"
  local sched_raw="$WORK_DIR/sched.raw"
  local sched_clean="$WORK_DIR/sched.clean"

  run_dsmadmc_query \
    "SELECT NODE_NAME, DOMAIN_NAME, LOCKED, PLATFORM_NAME, LASTACC_TIME FROM NODES${where_clause}" \
    "$nodes_raw" \
    "$nodes_clean"

  run_dsmadmc_query \
    "SELECT DOMAIN_NAME, NODE_NAME, SCHEDULE_NAME FROM ASSOCIATIONS${where_clause}" \
    "$assoc_raw" \
    "$assoc_clean"

  run_dsmadmc_query \
    "SELECT DOMAIN_NAME, SCHEDULE_NAME, ACTION, STARTTIME, EXPIRATION FROM CLIENT_SCHEDULES${where_clause}" \
    "$sched_raw" \
    "$sched_clean"

  # Sort deterministically by domain then node name outside awk for POSIX portability.
  LC_ALL=C sort -t $'\t' -k2,2 -k1,1 "$nodes_clean" >"$nodes_sorted"

  local now_local generated_utc audit_rc=0
  now_local="$(date '+%Y-%m-%d %H:%M:%S')"
  generated_utc="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  # Use POSIX awk (-F '\t' preserves empty fields between consecutive tabs,
  # unlike bash IFS=$'\t' read which collapses adjacent whitespace delimiters).
  awk -F'\t' \
    -v assoc_file="$assoc_clean" \
    -v sched_file="$sched_clean" \
    -v nodes_file="$nodes_sorted" \
    -v server_name="$TSM_SERVER" \
    -v domain_filter="$DOMAIN_FILTER" \
    -v exclude_locked="$EXCLUDE_LOCKED" \
    -v output_json="$OUTPUT_JSON" \
    -v strict_mode="$STRICT_MODE" \
    -v now_ts="$now_local" \
    -v generated_utc="$generated_utc" \
    '
    function json_escape(s) {
      gsub(/\\/, "\\\\", s)
      gsub(/"/, "\\\"", s)
      gsub(/\t/, "\\t", s)
      gsub(/\r/, "\\r", s)
      gsub(/\n/, "\\n", s)
      return s
    }

    function json_str_or_null(s) {
      if (s == "") return "null"
      return "\"" json_escape(s) "\""
    }

    function suggested_action(dom, node, is_locked,    n, scheds) {
      if (is_locked) {
        return "Verify if node is retired (LOCKED=YES); REMOVE NODE " node " or associate a schedule if still active."
      }
      if (dom in sched_list) {
        n = split(sched_list[dom], scheds, "\n")
        if (n >= 1 && scheds[1] != "") {
          return "DEFINE ASSOCIATION " dom " " scheds[1] " " node
        }
      }
      return "No active client schedules in domain " dom "; create one with DEFINE SCHEDULE " dom " ..."
    }

    function join_schedules(dom,    n, scheds, i, out) {
      if (!(dom in sched_list)) return "(none active)"
      n = split(sched_list[dom], scheds, "\n")
      out = ""
      for (i = 1; i <= n; i++) {
        if (scheds[i] != "") {
          out = (out == "" ? scheds[i] : out ", " scheds[i])
        }
      }
      return (out == "" ? "(none active)" : out)
    }

    FILENAME == assoc_file {
      dom = $1
      node = $2
      if (dom != "" && node != "") {
        has_assoc[dom SUBSEP node] = 1
      }
      next
    }

    FILENAME == sched_file {
      dom = $1
      sched = $2
      exp_ts = $5
      if (dom != "" && sched != "") {
        if (exp_ts != "" && substr(exp_ts, 1, 19) < now_ts) {
          next
        }
        key = dom SUBSEP sched
        if (!(key in seen_sched)) {
          seen_sched[key] = 1
          if (dom in sched_list) {
            sched_list[dom] = sched_list[dom] "\n" sched
          } else {
            sched_list[dom] = sched
          }
        }
      }
      next
    }

    FILENAME == nodes_file {
      node = $1
      dom = $2
      locked = $3
      platform = $4
      lastacc = $5
      if (node == "" || dom == "") next

      total_nodes++
      is_locked = (toupper(locked) == "YES" ? 1 : 0)

      if (exclude_locked && is_locked) {
        excluded_locked++
        next
      }

      if ((dom SUBSEP node) in has_assoc) {
        associated_nodes++
        next
      }

      missing_count++
      sub(/\.[0-9]+$/, "", lastacc)

      m_node[missing_count] = node
      m_dom[missing_count] = dom
      m_locked[missing_count] = is_locked
      m_platform[missing_count] = platform
      m_lastacc[missing_count] = lastacc
    }

    END {
      if (output_json) {
        printf "{\n"
        printf "  \"report\": \"tsm-schedule-audit\",\n"
        printf "  \"generated_at_utc\": %s,\n", json_str_or_null(generated_utc)
        printf "  \"server\": %s,\n", json_str_or_null(server_name)
        printf "  \"domain_filter\": %s,\n", json_str_or_null(domain_filter)
        printf "  \"exclude_locked\": %s,\n", (exclude_locked ? "true" : "false")
        printf "  \"summary\": {\n"
        printf "    \"total_nodes\": %d,\n", total_nodes + 0
        printf "    \"excluded_locked_nodes\": %d,\n", excluded_locked + 0
        printf "    \"associated_nodes\": %d,\n", associated_nodes + 0
        printf "    \"missing_association_count\": %d\n", missing_count + 0
        printf "  },\n"
        printf "  \"missing_associations\": ["

        if (missing_count > 0) {
          printf "\n"
          for (i = 1; i <= missing_count; i++) {
            dom = m_dom[i]
            node = m_node[i]
            is_locked = m_locked[i]
            printf "    {\n"
            printf "      \"node_name\": %s,\n", json_str_or_null(node)
            printf "      \"domain_name\": %s,\n", json_str_or_null(dom)
            printf "      \"locked\": %s,\n", (is_locked ? "true" : "false")
            printf "      \"platform\": %s,\n", json_str_or_null(m_platform[i])
            printf "      \"last_access\": %s,\n", json_str_or_null(m_lastacc[i])
            printf "      \"available_schedules\": ["
            if (dom in sched_list) {
              n_sched = split(sched_list[dom], scheds, "\n")
              for (j = 1; j <= n_sched; j++) {
                printf "%s%s", (j > 1 ? ", " : ""), json_str_or_null(scheds[j])
              }
            }
            printf "],\n"
            printf "      \"suggested_action\": %s\n", json_str_or_null(suggested_action(dom, node, is_locked))
            printf "    }%s\n", (i < missing_count ? "," : "")
          }
          printf "  ]\n"
        } else {
          printf "]\n"
        }
        printf "}\n"
      } else {
        disp_server = (server_name != "" ? server_name : "(default)")
        disp_domain = (domain_filter != "" ? domain_filter : "ALL")

        printf "IBM Spectrum Protect Schedule Association Audit\n"
        printf "  Server:          %s\n", disp_server
        printf "  Domain Filter:   %s\n", disp_domain
        printf "  Exclude Locked:  %s\n", (exclude_locked ? "yes" : "no")
        printf "  Generated (UTC): %s\n\n", generated_utc

        printf "Summary:\n"
        printf "  Total nodes inspected:      %d\n", total_nodes + 0
        if (exclude_locked) {
          printf "  Excluded (LOCKED=YES):      %d\n", excluded_locked + 0
        }
        printf "  Nodes with associations:    %d\n", associated_nodes + 0
        printf "  Nodes missing associations: %d\n\n", missing_count + 0

        if (missing_count == 0) {
          printf "OK: All inspected nodes have at least one client schedule association.\n"
        } else {
          w_dom = length("DOMAIN")
          w_node = length("NODE_NAME")
          w_lock = length("LOCKED")
          w_plat = length("PLATFORM")
          w_last = length("LAST_ACCESS")
          w_sched = length("AVAILABLE_DOMAIN_SCHEDULES")

          for (i = 1; i <= missing_count; i++) {
            p_val = (m_platform[i] != "" ? m_platform[i] : "-")
            l_val = (m_lastacc[i] != "" ? m_lastacc[i] : "-")
            s_val = join_schedules(m_dom[i])
            if (length(m_dom[i]) > w_dom) w_dom = length(m_dom[i])
            if (length(m_node[i]) > w_node) w_node = length(m_node[i])
            if (length(p_val) > w_plat) w_plat = length(p_val)
            if (length(l_val) > w_last) w_last = length(l_val)
            if (length(s_val) > w_sched) w_sched = length(s_val)
          }

          fmt = "%-" w_dom "s  %-" w_node "s  %-" w_lock "s  %-" w_plat "s  %-" w_last "s  %s\n"
          printf fmt, "DOMAIN", "NODE_NAME", "LOCKED", "PLATFORM", "LAST_ACCESS", "AVAILABLE_DOMAIN_SCHEDULES"
          printf fmt, "------", "---------", "------", "--------", "-----------", "--------------------------"

          for (i = 1; i <= missing_count; i++) {
            p_val = (m_platform[i] != "" ? m_platform[i] : "-")
            l_val = (m_lastacc[i] != "" ? m_lastacc[i] : "-")
            s_val = join_schedules(m_dom[i])
            printf fmt, m_dom[i], m_node[i], (m_locked[i] ? "YES" : "NO"), p_val, l_val, s_val
          }

          printf "\nSuggested Actions (review before running):\n"
          for (i = 1; i <= missing_count; i++) {
            printf "  - [%s / %s] %s\n", m_dom[i], m_node[i], suggested_action(m_dom[i], m_node[i], m_locked[i])
          }
        }
      }

      if (strict_mode && missing_count > 0) {
        exit 10
      }
    }
    ' "$assoc_clean" "$sched_clean" "$nodes_sorted" || audit_rc=$?

  if [[ "$audit_rc" -eq 10 ]]; then
    exit 1
  elif [[ "$audit_rc" -ne 0 ]]; then
    die_with 3 "Failed while formatting audit output (rc=$audit_rc)."
  fi
}

main "$@"
