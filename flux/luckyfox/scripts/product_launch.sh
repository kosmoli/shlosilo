#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    printf 'usage: %s rkaiq|self\n' "$0" >&2
    exit 2
fi
mode=$1
case "$mode" in
    rkaiq|self) ;;
    *)
        printf 'usage: %s rkaiq|self\n' "$0" >&2
        exit 2
        ;;
esac

LUCKFOX_ROOT=${LUCKFOX_ROOT:-/}
case "$LUCKFOX_ROOT" in
    /) ;;
    */) LUCKFOX_ROOT=${LUCKFOX_ROOT%/} ;;
esac
LUCKFOX_PROC_ROOT=${LUCKFOX_PROC_ROOT:-/proc}
LUCKFOX_BIN=${LUCKFOX_BIN:-$LUCKFOX_ROOT/root/shlosilo-flux-luckyfox}
LUCKFOX_NETWORK=${LUCKFOX_NETWORK:-monero-mainnet}
LUCKFOX_LD_LIBRARY_PATH=${LUCKFOX_LD_LIBRARY_PATH:-$LUCKFOX_ROOT/oem/usr/lib:$LUCKFOX_ROOT/oem/lib:$LUCKFOX_ROOT/usr/lib:$LUCKFOX_ROOT/lib}
LUCKFOX_RKAIQ_EXE=${LUCKFOX_RKAIQ_EXE:-$LUCKFOX_ROOT/oem/usr/bin/rkaiq_3A_server}
LUCKFOX_RKAIQ_PIDFILE=${LUCKFOX_RKAIQ_PIDFILE:-$LUCKFOX_ROOT/root/rkaiq_3A_server.pid}
LUCKFOX_RKAIQ_LOG=${LUCKFOX_RKAIQ_LOG:-$LUCKFOX_ROOT/root/rkaiq_3A_server.log}
LUCKFOX_PRODUCT_PIDFILE=${LUCKFOX_PRODUCT_PIDFILE:-$LUCKFOX_ROOT/root/luckyfox-product.pid}
LUCKFOX_PRODUCT_LOG=${LUCKFOX_PRODUCT_LOG:-$LUCKFOX_ROOT/root/luckyfox-product.log}
LUCKFOX_PRODUCT_EXE_FILE=$LUCKFOX_PRODUCT_PIDFILE.exe
LUCKFOX_LOCKFILE=${LUCKFOX_LOCKFILE:-$LUCKFOX_ROOT/root/luckyfox-product.lock}
LUCKFOX_START_STOP_DAEMON=${LUCKFOX_START_STOP_DAEMON:-start-stop-daemon}

DAEMON_REUSED=0
DAEMON_STARTED=0
DAEMON_PID=0
DAEMON_START_TIME=
DAEMON_OWNED=0
PRODUCT_PID=0
PRODUCT_START_TIME=
PRODUCT_EXE_RESOLVED=
PRODUCT_OWNED=0
CLEANED_PRODUCT=0
CLEANED_DAEMON=0
CLEANUP_FAILED=0
STOP_IDENTITY_LOST=0
CRITICAL=0
PENDING_SIGNAL=
FOUND_PIDS=
FOUND_COUNT=0
PIDFILE_PID=
PIDFILE_START_TIME=
PROC_STATE=
PROC_START_TIME=

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

defer_signal() {
    pending_status=$1
    if [ "$CRITICAL" -eq 1 ]; then
        PENDING_SIGNAL=$pending_status
        return 0
    fi
    exit "$pending_status"
}

finish_critical() {
    CRITICAL=0
    if [ -n "$PENDING_SIGNAL" ]; then
        exit "$PENDING_SIGNAL"
    fi
}

read_pidfile() {
    pidfile_value=$(cat "$1" 2>/dev/null) || return 1
    case "$pidfile_value" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$pidfile_value" -gt 0 ] || return 1
    printf '%s\n' "$pidfile_value"
}

read_process_stat() {
    stat_pid=$1
    stat_line=$(cat "$LUCKFOX_PROC_ROOT/$stat_pid/stat" 2>/dev/null) || return 1
    case "$stat_line" in
        *") "*) ;;
        *) return 1 ;;
    esac
    stat_rest=${stat_line##*") "}
    set -- $stat_rest
    [ "$#" -ge 20 ] || return 1
    PROC_STATE=$1
    PROC_START_TIME=${20}
    case "$PROC_START_TIME" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

process_start_time() {
    read_process_stat "$1" || return 1
    printf '%s\n' "$PROC_START_TIME"
}

process_running_bound() {
    running_pid=$1
    running_start=$2
    kill -0 "$running_pid" 2>/dev/null || return 1
    read_process_stat "$running_pid" || return 1
    [ "$PROC_START_TIME" = "$running_start" ] || return 1
    [ "$PROC_STATE" != Z ] && [ "$PROC_STATE" != X ]
}

process_finished_original() {
    finished_pid=$1
    finished_start=$2
    if ! kill -0 "$finished_pid" 2>/dev/null; then
        return 0
    fi
    read_process_stat "$finished_pid" || return 1
    if [ "$PROC_START_TIME" != "$finished_start" ]; then
        return 0
    fi
    [ "$PROC_STATE" = Z ] || [ "$PROC_STATE" = X ]
}

real_process_dead_or_zombie() {
    real_pid=$1
    if ! kill -0 "$real_pid" 2>/dev/null; then
        return 0
    fi
    real_stat_line=$(cat "/proc/$real_pid/stat" 2>/dev/null) || return 1
    case "$real_stat_line" in
        *") "*) ;;
        *) return 1 ;;
    esac
    real_stat_rest=${real_stat_line##*") "}
    set -- $real_stat_rest
    [ "$#" -ge 1 ] || return 1
    [ "$1" = Z ] || [ "$1" = X ]
}

pid_matches() {
    matched_pid=$1
    matched_expected=$2
    matched_start=${3:-}
    case "$matched_pid" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$matched_pid" -gt 0 ] || return 1
    matched_exe=$LUCKFOX_PROC_ROOT/$matched_pid/exe
    [ -e "$matched_exe" ] || return 1
    kill -0 "$matched_pid" 2>/dev/null || return 1
    matched_actual=$(readlink -f "$matched_exe" 2>/dev/null) || return 1
    matched_raw=$(readlink "$matched_exe" 2>/dev/null) || return 1
    matched_expected_path=$(readlink -f "$matched_expected" 2>/dev/null) || return 1
    if [ "$matched_actual" != "$matched_expected_path" ] &&
        [ "$matched_actual" != "$matched_expected_path (deleted)" ] &&
        [ "$matched_raw" != "$matched_expected_path" ] &&
        [ "$matched_raw" != "$matched_expected_path (deleted)" ]; then
        return 1
    fi
    if [ -n "$matched_start" ]; then
        matched_current_start=$(process_start_time "$matched_pid") || return 1
        [ "$matched_current_start" = "$matched_start" ] || return 1
    fi
    return 0
}

wait_for_start_time() {
    wait_start_pid=$1
    wait_start_count=0
    while [ "$wait_start_count" -lt 50 ]; do
        if wait_start_value=$(process_start_time "$wait_start_pid"); then
            printf '%s\n' "$wait_start_value"
            return 0
        fi
        wait_start_count=$((wait_start_count + 1))
        sleep 0.1
    done
    return 1
}

wait_for_pid() {
    wait_pid=$1
    wait_expected=$2
    wait_start=$3
    wait_count=0
    while [ "$wait_count" -lt 50 ]; do
        if pid_matches "$wait_pid" "$wait_expected" "$wait_start"; then
            return 0
        fi
        wait_count=$((wait_count + 1))
        sleep 0.1
    done
    return 1
}

finish_stopped_identity() {
    if ! kill -0 "$stopped_pid" 2>/dev/null; then
        return 0
    fi
    read_process_stat "$stopped_pid" || return 1
    if [ "$PROC_START_TIME" != "$stopped_start" ]; then
        STOP_IDENTITY_LOST=1
        return 1
    fi
    [ "$PROC_STATE" = Z ] || [ "$PROC_STATE" = X ] || return 1
    wait "$stopped_pid" 2>/dev/null || :
    return 0
}

stop_child_pid() {
    child_pid=$1
    child_expected=$2
    case "$child_pid" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$child_pid" -gt 0 ] || return 1
    STOP_IDENTITY_LOST=0
    if ! kill -0 "$child_pid" 2>/dev/null; then
        return 0
    fi
    if real_process_dead_or_zombie "$child_pid"; then
        wait "$child_pid" 2>/dev/null || :
        return 0
    fi
    child_tmp=$(mktemp "${TMPDIR:-/tmp}/luckyfox-stop.XXXXXX") || return 1
    if ! printf '%s\n' "$child_pid" > "$child_tmp"; then
        rm -f "$child_tmp" 2>/dev/null || :
        return 1
    fi
    child_stopped=0
    if "$LUCKFOX_START_STOP_DAEMON" --stop --pidfile "$child_tmp" --exec "$child_expected" --oknodo; then
        child_count=0
        while ! real_process_dead_or_zombie "$child_pid" && [ "$child_count" -lt 50 ]; do
            child_count=$((child_count + 1))
            sleep 0.1
        done
        if ! real_process_dead_or_zombie "$child_pid"; then
            if "$LUCKFOX_START_STOP_DAEMON" --stop --pidfile "$child_tmp" --exec "$child_expected" --oknodo -s KILL; then
                child_count=0
                while ! real_process_dead_or_zombie "$child_pid" && [ "$child_count" -lt 50 ]; do
                    child_count=$((child_count + 1))
                    sleep 0.1
                done
            fi
        fi
        if real_process_dead_or_zombie "$child_pid"; then
            child_stopped=1
        fi
    fi
    if [ "$child_stopped" -eq 1 ]; then
        wait "$child_pid" 2>/dev/null || :
    fi
    if ! rm -f "$child_tmp"; then
        printf 'ERROR: could not remove temporary stop pidfile: %s\n' "$child_tmp" >&2
        child_stopped=0
    fi
    [ "$child_stopped" -eq 1 ]
}

stop_pid() {
    stopped_pid=$1
    stopped_expected=$2
    stopped_start=$3
    STOP_IDENTITY_LOST=0
    case "$stopped_pid" in
        ''|*[!0-9]*) return 1 ;;
    esac
    case "$stopped_start" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$stopped_pid" -gt 0 ] || return 1
    if ! kill -0 "$stopped_pid" 2>/dev/null; then
        return 0
    fi
    if process_finished_original "$stopped_pid" "$stopped_start"; then
        if finish_stopped_identity; then
            return 0
        fi
        return 1
    fi
    pid_matches "$stopped_pid" "$stopped_expected" "$stopped_start" || return 1

    if ! kill -TERM "$stopped_pid" 2>/dev/null; then
        if kill -0 "$stopped_pid" 2>/dev/null; then
            return 1
        fi
        return 0
    fi
    stop_count=0
    while process_running_bound "$stopped_pid" "$stopped_start" && [ "$stop_count" -lt 50 ]; do
        stop_count=$((stop_count + 1))
        sleep 0.1
    done
    if process_running_bound "$stopped_pid" "$stopped_start"; then
        pid_matches "$stopped_pid" "$stopped_expected" "$stopped_start" || return 1
        kill -KILL "$stopped_pid" 2>/dev/null || return 1
        stop_count=0
        while process_running_bound "$stopped_pid" "$stopped_start" && [ "$stop_count" -lt 50 ]; do
            stop_count=$((stop_count + 1))
            sleep 0.1
        done
    fi
    if ! process_finished_original "$stopped_pid" "$stopped_start"; then
        return 1
    fi
    if finish_stopped_identity; then
        return 0
    fi
    return 1
}

stop_process() {
    process_pid=$(read_pidfile "$1") || return 0
    process_start=$(process_start_time "$process_pid") || return 1
    stop_pid "$process_pid" "$2" "$process_start"
}

remove_owned_pidfile() {
    remove_pidfile=$1
    remove_pid=$2
    if [ ! -f "$remove_pidfile" ]; then
        return 0
    fi
    remove_current=$(read_pidfile "$remove_pidfile") || return 0
    [ "$remove_current" = "$remove_pid" ] || return 0
    if rm -f "$remove_pidfile"; then
        return 0
    fi
    printf 'ERROR: could not remove owned pidfile: %s\n' "$remove_pidfile" >&2
    return 1
}

remove_owned_product_sidecar() {
    if [ ! -f "$LUCKFOX_PRODUCT_EXE_FILE" ]; then
        return 0
    fi
    sidecar_current=$(cat "$LUCKFOX_PRODUCT_EXE_FILE" 2>/dev/null) || return 0
    [ "$sidecar_current" = "$PRODUCT_EXE_RESOLVED" ] || return 0
    if rm -f "$LUCKFOX_PRODUCT_EXE_FILE"; then
        return 0
    fi
    printf 'ERROR: could not remove owned product executable sidecar: %s\n' "$LUCKFOX_PRODUCT_EXE_FILE" >&2
    return 1
}

add_found_pid() {
    for found_item in $FOUND_PIDS; do
        if [ "${found_item%%:*}" = "$1" ]; then
            return 0
        fi
    done
    if [ -z "$FOUND_PIDS" ]; then
        FOUND_PIDS=$1:$2
    else
        FOUND_PIDS="$FOUND_PIDS $1:$2"
    fi
    FOUND_COUNT=$((FOUND_COUNT + 1))
    return 0
}

discover_processes() {
    discover_expected=$1
    FOUND_PIDS=
    FOUND_COUNT=0
    for discover_exe in "$LUCKFOX_PROC_ROOT"/[0-9]*/exe; do
        [ -e "$discover_exe" ] || continue
        discover_pid=${discover_exe%/exe}
        discover_pid=${discover_pid##*/}
        if discover_start=$(process_start_time "$discover_pid") &&
            pid_matches "$discover_pid" "$discover_expected" "$discover_start"; then
            add_found_pid "$discover_pid" "$discover_start"
        fi
    done
    return 0
}

read_pidfile_identity() {
    identity_file=$1
    identity_expected=$2
    PIDFILE_PID=
    PIDFILE_START_TIME=
    identity_candidate=$(read_pidfile "$identity_file") || return 1
    identity_start=$(process_start_time "$identity_candidate") || return 1
    pid_matches "$identity_candidate" "$identity_expected" "$identity_start" || return 1
    PIDFILE_PID=$identity_candidate
    PIDFILE_START_TIME=$identity_start
    return 0
}

cleanup() {
    cleanup_status=$?
    trap - EXIT
    trap '' HUP INT TERM
    if [ "$PRODUCT_OWNED" -eq 1 ]; then
        product_stopped=0
        if [ -z "$PRODUCT_START_TIME" ]; then
            if stop_child_pid "$PRODUCT_PID" "$PRODUCT_EXE_RESOLVED"; then
                product_stopped=1
            fi
        else
            if stop_pid "$PRODUCT_PID" "$PRODUCT_EXE_RESOLVED" "$PRODUCT_START_TIME"; then
                product_stopped=1
            fi
        fi
        if [ "$product_stopped" -eq 1 ]; then
            CLEANED_PRODUCT=1
            if [ "$STOP_IDENTITY_LOST" -eq 0 ]; then
                if ! remove_owned_pidfile "$LUCKFOX_PRODUCT_PIDFILE" "$PRODUCT_PID"; then
                    CLEANUP_FAILED=1
                fi
                if ! remove_owned_product_sidecar; then
                    CLEANUP_FAILED=1
                fi
            else
                printf 'ERROR: product PID %s was recycled; pidfile retained\n' "$PRODUCT_PID" >&2
                CLEANUP_FAILED=1
            fi
        else
            printf 'ERROR: cleanup could not confirm product termination for PID %s\n' "$PRODUCT_PID" >&2
            CLEANUP_FAILED=1
        fi
    fi
    if [ "$DAEMON_OWNED" -eq 1 ]; then
        daemon_stopped=0
        if [ -z "$DAEMON_START_TIME" ]; then
            if stop_child_pid "$DAEMON_PID" "$LUCKFOX_RKAIQ_EXE"; then
                daemon_stopped=1
            fi
        else
            if stop_pid "$DAEMON_PID" "$LUCKFOX_RKAIQ_EXE" "$DAEMON_START_TIME"; then
                daemon_stopped=1
            fi
        fi
        if [ "$daemon_stopped" -eq 1 ]; then
            CLEANED_DAEMON=1
            if [ "$STOP_IDENTITY_LOST" -eq 0 ]; then
                if ! remove_owned_pidfile "$LUCKFOX_RKAIQ_PIDFILE" "$DAEMON_PID"; then
                    CLEANUP_FAILED=1
                fi
            else
                printf 'ERROR: daemon PID %s was recycled; pidfile retained\n' "$DAEMON_PID" >&2
                CLEANUP_FAILED=1
            fi
        else
            printf 'ERROR: cleanup could not confirm daemon termination for PID %s\n' "$DAEMON_PID" >&2
            CLEANUP_FAILED=1
        fi
    fi
    printf 'CLEANED_PRODUCT=%s\n' "$CLEANED_PRODUCT" || :
    printf 'CLEANED_DAEMON=%s\n' "$CLEANED_DAEMON" || :
    if [ "$CLEANUP_FAILED" -ne 0 ] && [ "$cleanup_status" -eq 0 ]; then
        cleanup_status=1
    fi
    exit "$cleanup_status"
}
trap cleanup EXIT
trap 'defer_signal 129' HUP
trap 'defer_signal 130' INT
trap 'defer_signal 143' TERM

exec 9>"$LUCKFOX_LOCKFILE" || fail "could not open product launcher lock: $LUCKFOX_LOCKFILE"
if ! flock -n 9; then
    fail "product launcher lock is held: $LUCKFOX_LOCKFILE"
fi

[ -x "$LUCKFOX_BIN" ] || fail "carrier is not executable: $LUCKFOX_BIN"
CURRENT_PRODUCT_EXE=$(readlink -f "$LUCKFOX_BIN") || fail "could not resolve carrier executable"

if [ "$mode" = rkaiq ]; then
    [ -x "$LUCKFOX_RKAIQ_EXE" ] || fail "rkaiq daemon is not executable: $LUCKFOX_RKAIQ_EXE"
    discover_processes "$LUCKFOX_RKAIQ_EXE"
    if read_pidfile_identity "$LUCKFOX_RKAIQ_PIDFILE" "$LUCKFOX_RKAIQ_EXE"; then
        add_found_pid "$PIDFILE_PID" "$PIDFILE_START_TIME"
    fi
    if [ "$FOUND_COUNT" -gt 1 ]; then
        fail "multiple rkaiq daemons discovered"
    fi
    if [ "$FOUND_COUNT" -eq 1 ]; then
        first_daemon=${FOUND_PIDS%% *}
        DAEMON_PID=${first_daemon%%:*}
        DAEMON_START_TIME=${first_daemon#*:}
        DAEMON_REUSED=1
        printf '%s\n' "$DAEMON_PID" > "$LUCKFOX_RKAIQ_PIDFILE" || fail "could not write daemon pidfile"
    else
        CRITICAL=1
        LD_LIBRARY_PATH="$LUCKFOX_LD_LIBRARY_PATH" nohup "$LUCKFOX_RKAIQ_EXE" --silent >> "$LUCKFOX_RKAIQ_LOG" 2>&1 < /dev/null 9>&- &
        DAEMON_PID=$!
        DAEMON_OWNED=1
        DAEMON_START_TIME=$(wait_for_start_time "$DAEMON_PID") || fail "could not capture daemon start time"
        printf '%s\n' "$DAEMON_PID" > "$LUCKFOX_RKAIQ_PIDFILE" || fail "could not write daemon pidfile"
        finish_critical
        if ! wait_for_pid "$DAEMON_PID" "$LUCKFOX_RKAIQ_EXE" "$DAEMON_START_TIME"; then
            fail "rkaiq daemon identity could not be verified"
        fi
        DAEMON_STARTED=1
    fi
else
    discover_processes "$LUCKFOX_RKAIQ_EXE"
    if read_pidfile_identity "$LUCKFOX_RKAIQ_PIDFILE" "$LUCKFOX_RKAIQ_EXE"; then
        add_found_pid "$PIDFILE_PID" "$PIDFILE_START_TIME"
    fi
    for found_item in $FOUND_PIDS; do
        found_pid=${found_item%%:*}
        found_start=${found_item#*:}
        if ! stop_pid "$found_pid" "$LUCKFOX_RKAIQ_EXE" "$found_start"; then
            fail "rkaiq daemon could not be stopped"
        fi
    done
    if [ -n "$FOUND_PIDS" ]; then
        first_daemon=${FOUND_PIDS%% *}
        DAEMON_PID=${first_daemon%%:*}
        DAEMON_START_TIME=${first_daemon#*:}
    fi
fi

EXISTING_PRODUCT_EXE=$CURRENT_PRODUCT_EXE
if [ -r "$LUCKFOX_PRODUCT_EXE_FILE" ]; then
    sidecar_expected=$(cat "$LUCKFOX_PRODUCT_EXE_FILE" 2>/dev/null) || sidecar_expected=
    if [ -n "$sidecar_expected" ]; then
        EXISTING_PRODUCT_EXE=$sidecar_expected
    fi
fi
discover_processes "$EXISTING_PRODUCT_EXE"
if read_pidfile_identity "$LUCKFOX_PRODUCT_PIDFILE" "$EXISTING_PRODUCT_EXE"; then
    add_found_pid "$PIDFILE_PID" "$PIDFILE_START_TIME"
fi
for found_item in $FOUND_PIDS; do
    found_pid=${found_item%%:*}
    found_start=${found_item#*:}
    if ! stop_pid "$found_pid" "$EXISTING_PRODUCT_EXE" "$found_start"; then
        fail "existing product could not be stopped"
    fi
done

set -- --product --network "$LUCKFOX_NETWORK"
if [ "$mode" = self ]; then
    set -- "$@" --ae self
fi
PRODUCT_ARGS=$*

CRITICAL=1
PRODUCT_EXE_RESOLVED=$(readlink -f "$LUCKFOX_BIN") || fail "could not resolve carrier executable before launch"
LD_LIBRARY_PATH="$LUCKFOX_LD_LIBRARY_PATH" nohup "$PRODUCT_EXE_RESOLVED" "$@" >> "$LUCKFOX_PRODUCT_LOG" 2>&1 < /dev/null 9>&- &
PRODUCT_PID=$!
PRODUCT_OWNED=1
PRODUCT_START_TIME=$(wait_for_start_time "$PRODUCT_PID") || fail "could not capture product start time"
printf '%s\n' "$PRODUCT_PID" > "$LUCKFOX_PRODUCT_PIDFILE" || fail "could not write product pidfile"
printf '%s\n' "$PRODUCT_EXE_RESOLVED" > "$LUCKFOX_PRODUCT_EXE_FILE" || fail "could not write product executable sidecar"
finish_critical
if ! wait_for_pid "$PRODUCT_PID" "$PRODUCT_EXE_RESOLVED" "$PRODUCT_START_TIME"; then
    fail "product identity could not be verified"
fi
PRODUCT_EXE=$PRODUCT_EXE_RESOLVED
PRODUCT_SHA=$(sha256sum "$LUCKFOX_PROC_ROOT/$PRODUCT_PID/exe") || fail "product SHA-256 is unavailable"
PRODUCT_SHA=${PRODUCT_SHA%% *}

printf 'DAEMON_REUSED=%s\n' "$DAEMON_REUSED"
printf 'DAEMON_STARTED=%s\n' "$DAEMON_STARTED"
printf 'DAEMON_PID=%s\n' "$DAEMON_PID"
printf 'PRODUCT_PID=%s\n' "$PRODUCT_PID"
printf 'PRODUCT_EXE=%s\n' "$PRODUCT_EXE"
printf 'PRODUCT_SHA=%s\n' "$PRODUCT_SHA"
printf 'PRODUCT_ARGS=%s\n' "$PRODUCT_ARGS"

carrier_status=0
wait "$PRODUCT_PID" || carrier_status=$?
if ! remove_owned_pidfile "$LUCKFOX_PRODUCT_PIDFILE" "$PRODUCT_PID"; then
    CLEANUP_FAILED=1
fi
if ! remove_owned_product_sidecar; then
    CLEANUP_FAILED=1
fi
PRODUCT_OWNED=0
CLEANED_PRODUCT=1
if [ "$CLEANUP_FAILED" -ne 0 ] && [ "$carrier_status" -eq 0 ]; then
    carrier_status=1
fi
exit "$carrier_status"
