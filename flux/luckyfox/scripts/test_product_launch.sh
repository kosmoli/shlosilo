#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
for script in product_launch.sh start_product.sh rollback_self.sh; do
    if [ ! -f "$SCRIPT_DIR/$script" ]; then
        printf 'FAIL: missing launch script: %s\n' "$SCRIPT_DIR/$script" >&2
        exit 1
    fi
done

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/luckyfox-product-launch.XXXXXX")
FAKE_ROOT=$TMP_ROOT/rootfs
FAKE_PROC=$TMP_ROOT/proc
DEFAULT_PROC_ROOT=$FAKE_PROC
unset LUCKFOX_BIN
LUCKFOX_BIN=$FAKE_ROOT/root/shlosilo-flux-luckyfox
LUCKFOX_RKAIQ_EXE=$FAKE_ROOT/oem/usr/bin/rkaiq_3A_server
LUCKFOX_RKAIQ_PIDFILE=$FAKE_ROOT/root/rkaiq_3A_server.pid
LUCKFOX_RKAIQ_LOG=$FAKE_ROOT/root/rkaiq_3A_server.log
LUCKFOX_PRODUCT_PIDFILE=$FAKE_ROOT/root/luckyfox-product.pid
LUCKFOX_PRODUCT_LOG=$FAKE_ROOT/root/luckyfox-product.log
PRODUCT_EXE_SIDECAR=$LUCKFOX_PRODUCT_PIDFILE.exe
LOCKFILE=$FAKE_ROOT/root/luckyfox-product.lock
export LUCKFOX_ROOT=$FAKE_ROOT
export LUCKFOX_PROC_ROOT=$FAKE_PROC
export LUCKFOX_RKAIQ_EXE LUCKFOX_RKAIQ_PIDFILE LUCKFOX_RKAIQ_LOG
export LUCKFOX_PRODUCT_PIDFILE LUCKFOX_PRODUCT_LOG
export LUCKFOX_NETWORK=monero-mainnet
export LUCKFOX_LD_LIBRARY_PATH=$FAKE_ROOT/oem/usr/lib:$FAKE_ROOT/oem/lib:$FAKE_ROOT/usr/lib:$FAKE_ROOT/lib
if [ -z "${LUCKFOX_START_STOP_DAEMON:-}" ]; then
    LUCKFOX_START_STOP_DAEMON=$(command -v start-stop-daemon) || {
        printf 'FAIL: start-stop-daemon is required for lifecycle tests\n' >&2
        exit 1
    }
fi
export LUCKFOX_START_STOP_DAEMON

wrapper_pid=
wrapper2_pid=
product_pid=
daemon_pid=
daemon2_pid=
old_product_pid=
sentinel_pid=
log=
expected_product_sha=

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

process_dead() {
    pd_pid=$1
    if ! kill -0 "$pd_pid" 2>/dev/null; then
        return 0
    fi
    if [ ! -r "/proc/$pd_pid/stat" ]; then
        return 0
    fi
    pd_state=$(awk '{print $3}' "/proc/$pd_pid/stat" 2>/dev/null) || return 0
    [ "$pd_state" = Z ] || [ "$pd_state" = X ]
}

terminate_pid() {
    tp_pid=$1
    if process_dead "$tp_pid"; then
        return 0
    fi
    kill -TERM "$tp_pid" 2>/dev/null || return 1
    tp_count=0
    while ! process_dead "$tp_pid" && [ "$tp_count" -lt 50 ]; do
        tp_count=$((tp_count + 1))
        sleep 0.1
    done
    if process_dead "$tp_pid"; then
        return 0
    fi
    kill -KILL "$tp_pid" 2>/dev/null || return 1
    tp_count=0
    while ! process_dead "$tp_pid" && [ "$tp_count" -lt 50 ]; do
        tp_count=$((tp_count + 1))
        sleep 0.1
    done
    process_dead "$tp_pid"
}

cleanup() {
    cleanup_status=$?
    trap - EXIT
    trap '' HUP INT TERM
    for cleanup_pid in "$wrapper_pid" "$wrapper2_pid" "$product_pid" "$daemon_pid" "$daemon2_pid" "$old_product_pid" "$sentinel_pid"; do
        [ -n "$cleanup_pid" ] || continue
        terminate_pid "$cleanup_pid" || :
    done
    for cleanup_pid in "$wrapper_pid" "$wrapper2_pid" "$product_pid" "$daemon_pid" "$daemon2_pid" "$old_product_pid" "$sentinel_pid"; do
        [ -n "$cleanup_pid" ] || continue
        if process_dead "$cleanup_pid"; then
            wait "$cleanup_pid" 2>/dev/null || :
        fi
    done
    rm -rf "$TMP_ROOT" || :
    exit "$cleanup_status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

wait_until() {
    wait_description=$1
    shift
    wait_count=0
    while [ "$wait_count" -lt 50 ]; do
        if "$@"; then
            return 0
        fi
        wait_count=$((wait_count + 1))
        sleep 0.1
    done
    fail "timeout waiting for $wait_description"
}

read_pidfile() {
    read_pid_value=$(cat "$1" 2>/dev/null) || return 1
    case "$read_pid_value" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$read_pid_value" -gt 0 ] || return 1
    printf '%s\n' "$read_pid_value"
}

identity_matches() {
    identity_pid=$(read_pidfile "$1") || return 1
    identity_exe=$LUCKFOX_PROC_ROOT/$identity_pid/exe
    [ -e "$identity_exe" ] || return 1
    identity_actual=$(readlink -f "$identity_exe" 2>/dev/null) || return 1
    identity_expected=$(readlink -f "$2" 2>/dev/null) || return 1
    [ "$identity_actual" = "$identity_expected" ] || [ "$identity_actual" = "$identity_expected (deleted)" ]
}

assert_alive() {
    kill -0 "$1" 2>/dev/null || fail "process $1 is not alive"
}

assert_dead() {
    wait_until "process $1 to exit" process_dead "$1"
}

assert_marker() {
    grep -F -x "$1=$2" "$log" >/dev/null 2>&1 || fail "missing marker $1=$2 in $log"
}

marker_count() {
    awk -v key="$1" 'index($0, key "=") == 1 { count++ } END { print count + 0 }' "$log"
}

assert_marker_count() {
    marker_actual=$(marker_count "$1")
    [ "$marker_actual" -eq "$2" ] || fail "marker $1 count is $marker_actual, expected $2"
}

assert_marker_counts() {
    assert_marker_count DAEMON_REUSED 1
    assert_marker_count DAEMON_STARTED 1
    assert_marker_count DAEMON_PID 1
    assert_marker_count PRODUCT_PID 1
    assert_marker_count PRODUCT_EXE 1
    assert_marker_count PRODUCT_SHA 1
    assert_marker_count PRODUCT_ARGS 1
    assert_marker_count CLEANED_PRODUCT 1
    assert_marker_count CLEANED_DAEMON 1
}

assert_logs_appended() {
    [ "$(sed -n '1p' "$LUCKFOX_PRODUCT_LOG")" = PRODUCT_LOG_SENTINEL ] || fail "product log sentinel was not preserved"
    [ "$(sed -n '1p' "$LUCKFOX_RKAIQ_LOG")" = DAEMON_LOG_SENTINEL ] || fail "daemon log sentinel was not preserved"
    grep -q '^product fixture started$' "$LUCKFOX_PRODUCT_LOG" || fail "product log was not appended"
    if grep -q '^DAEMON_STARTED=1$' "$log"; then
        grep -q '^rkaiq fixture started$' "$LUCKFOX_RKAIQ_LOG" || fail "daemon log was not appended"
    fi
}

assert_common_markers() {
    assert_marker_counts
    expected_exe=$(readlink -f "$LUCKFOX_BIN")
    assert_marker PRODUCT_EXE "$expected_exe"
    assert_marker PRODUCT_SHA "$expected_product_sha"
    assert_logs_appended
}

assert_args() {
    args_file=$1
    shift
    printf '%s\n' "$@" > "$TMP_ROOT/expected.args"
    if ! cmp -s "$TMP_ROOT/expected.args" "$args_file"; then
        diff -u "$TMP_ROOT/expected.args" "$args_file" >&2 || :
        fail "unexpected arguments in $args_file"
    fi
}

assert_pidfile_absent() {
    [ ! -e "$1" ] || fail "pidfile still exists: $1"
}

count_exe_targets() {
    count_expected=$1
    count_value=0
    for count_link in "$LUCKFOX_PROC_ROOT"/[0-9]*/exe; do
        [ -e "$count_link" ] || continue
        count_actual=$(readlink -f "$count_link" 2>/dev/null) || continue
        if [ "$count_actual" = "$count_expected" ] || [ "$count_actual" = "$count_expected (deleted)" ]; then
            count_value=$((count_value + 1))
        fi
    done
    printf '%s\n' "$count_value"
}

reset_fake_board() {
    wrapper_pid=
    wrapper2_pid=
    product_pid=
    daemon_pid=
    daemon2_pid=
    old_product_pid=
    sentinel_pid=
    log=
    expected_product_sha=
    unset LUCKFOX_FIXTURE_PRODUCT_EXIT_STATUS
    unset LUCKFOX_FIXTURE_RKAIQ_STAT_DELAY_SECONDS
    unset LUCKFOX_FIXTURE_PRODUCT_STAT_DELAY_SECONDS
    LUCKFOX_PROC_ROOT=$DEFAULT_PROC_ROOT
    export LUCKFOX_PROC_ROOT
    rm -rf "$FAKE_ROOT" "$FAKE_PROC"
    mkdir -p "$FAKE_ROOT/root" "$FAKE_ROOT/oem/usr/bin" "$FAKE_PROC"
    cp "$TMP_ROOT/fixture" "$LUCKFOX_BIN"
    cp "$TMP_ROOT/fixture" "$LUCKFOX_RKAIQ_EXE"
    printf '%s\n' PRODUCT_LOG_SENTINEL > "$LUCKFOX_PRODUCT_LOG"
    printf '%s\n' DAEMON_LOG_SENTINEL > "$LUCKFOX_RKAIQ_LOG"
}

start_manual_daemon() {
    "$LUCKFOX_RKAIQ_EXE" --silent > "$TMP_ROOT/manual-daemon.log" 2>&1 &
    daemon_pid=$!
    printf '%s\n' "$daemon_pid" > "$LUCKFOX_RKAIQ_PIDFILE"
    wait_until "manual daemon identity" identity_matches "$LUCKFOX_RKAIQ_PIDFILE" "$LUCKFOX_RKAIQ_EXE"
    assert_alive "$daemon_pid"
    assert_args "$FAKE_ROOT/root/rkaiq.args" "$LUCKFOX_RKAIQ_EXE" --silent
}

start_manual_product() {
    LUCKFOX_FIXTURE_TERM_DELAY_SECONDS=1 "$LUCKFOX_BIN" --product --network monero-mainnet > "$TMP_ROOT/manual-product.log" 2>&1 &
    old_product_pid=$!
    printf '%s\n' "$old_product_pid" > "$LUCKFOX_PRODUCT_PIDFILE"
    wait_until "manual product identity" identity_matches "$LUCKFOX_PRODUCT_PIDFILE" "$LUCKFOX_BIN"
    assert_alive "$old_product_pid"
    assert_args "$FAKE_ROOT/root/product.args" "$LUCKFOX_BIN" --product --network monero-mainnet
}

launch_wrapper() {
    wrapper_entry=$1
    log=$TMP_ROOT/$wrapper_entry.log
    "$TMP_ROOT/signal-launcher" sh "$SCRIPT_DIR/$wrapper_entry" > "$log" 2>&1 &
    wrapper_pid=$!
    wait_until "$wrapper_entry product startup" grep -q '^PRODUCT_ARGS=' "$log"
    product_pid=$(awk -F= '$1 == "PRODUCT_PID" { print $2 }' "$log")
    case "$product_pid" in
        ''|*[!0-9]*) fail "invalid PRODUCT_PID in $log" ;;
    esac
    expected_product_sha=$(sha256sum "$LUCKFOX_PROC_ROOT/$product_pid/exe") || fail "cannot hash running carrier"
    expected_product_sha=${expected_product_sha%% *}
}

start_wrapper() {
    launch_wrapper "$1"
    wait_until "carrier identity" identity_matches "$LUCKFOX_PRODUCT_PIDFILE" "$LUCKFOX_BIN"
    assert_alive "$product_pid"
}

wait_wrapper_exit() {
    expected_status=$1
    wrapper_wait_count=0
    while ! process_dead "$wrapper_pid" && [ "$wrapper_wait_count" -lt 50 ]; do
        wrapper_wait_count=$((wrapper_wait_count + 1))
        sleep 0.1
    done
    if ! process_dead "$wrapper_pid"; then
        cat "$log" >&2 || :
        fail "timeout waiting for $wrapper_entry wrapper exit"
    fi
    wrapper_status=0
    wait "$wrapper_pid" || wrapper_status=$?
    [ "$wrapper_status" -eq "$expected_status" ] || fail "$wrapper_entry returned $wrapper_status, expected $expected_status"
    wrapper_pid=
}

stop_carrier_and_wait() {
    kill -TERM "$product_pid"
    wait_wrapper_exit 143
    product_pid=
}

signal_wrapper_and_wait() {
    signal_name=$1
    expected_status=$2
    kill -"$signal_name" "$wrapper_pid"
    wait_wrapper_exit "$expected_status"
}

terminate_manual_and_wait() {
    manual_pid=$1
    kill -TERM "$manual_pid"
    assert_dead "$manual_pid"
    manual_status=0
    wait "$manual_pid" || manual_status=$?
    [ "$manual_status" -eq 143 ] || fail "manual process $manual_pid returned $manual_status, expected 143"
}

cat > "$TMP_ROOT/fixture.c" <<'EOF'
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char proc_dir[4096];
static char proc_exe[4096 + 5];
static char proc_stat[4096 + 5];
static int fake_proc;

static void fixture_cleanup(void)
{
    /* Fake proc entries are removed with the test's temporary root. */
}

int main(int argc, char **argv)
{
    const char *proc_root = getenv("LUCKFOX_PROC_ROOT");
    const char *root = getenv("LUCKFOX_ROOT");
    const char *base;
    const char *role;
    const char *exit_status;
    const char *stat_delay;
    char real_exe[4096];
    char args_path[4096];
    char pid_path[4096];
    char exec_path[4096];
    char execd_path[4096];
    char stat_buffer[4096];
    ssize_t real_len;
    FILE *args;
    FILE *pid_file;
    FILE *exec_file;
    FILE *execd_file;
    FILE *real_stat;
    FILE *fake_stat;
    char *exec_argv[3];
    sigset_t signals;
    int signo;
    int i;

    if (proc_root == NULL || root == NULL) {
        return 111;
    }
    sigemptyset(&signals);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGHUP);
    sigprocmask(SIG_BLOCK, &signals, NULL);

    snprintf(proc_dir, sizeof(proc_dir), "%s/%ld", proc_root, (long)getpid());
    snprintf(proc_exe, sizeof(proc_exe), "%s/exe", proc_dir);
    snprintf(proc_stat, sizeof(proc_stat), "%s/stat", proc_dir);
    fake_proc = strcmp(proc_root, "/proc") != 0;
    if (fake_proc && mkdir(proc_dir, 0700) != 0) {
        return 111;
    }

    real_len = readlink("/proc/self/exe", real_exe, sizeof(real_exe) - 1);
    if (real_len < 0) {
        return 111;
    }
    real_exe[real_len] = '\0';

    base = strrchr(argv[0], '/');
    base = base == NULL ? argv[0] : base + 1;
    if (strcmp(base, "shlosilo-flux-luckyfox") == 0) {
        role = "product";
    } else if (strcmp(base, "rkaiq_3A_server") == 0) {
        role = "rkaiq";
    } else {
        role = "sentinel";
    }
    snprintf(args_path, sizeof(args_path), "%s/root/%s.args", root, role);
    args = fopen(args_path, "w");
    if (args == NULL) {
        return 111;
    }
    for (i = 0; i < argc; ++i) {
        fprintf(args, "%s\n", argv[i]);
    }
    if (fclose(args) != 0) {
        return 111;
    }
    snprintf(pid_path, sizeof(pid_path), "%s/root/%s.pid", root, role);
    pid_file = fopen(pid_path, "w");
    if (pid_file == NULL) {
        return 111;
    }
    fprintf(pid_file, "%ld\n", (long)getpid());
    if (fclose(pid_file) != 0) {
        return 111;
    }
    snprintf(exec_path, sizeof(exec_path), "%s/root/%s.exec", root, role);
    exec_file = fopen(exec_path, "r");
    if (exec_file != NULL) {
        if (fgets(exec_path, sizeof(exec_path), exec_file) == NULL) {
            fclose(exec_file);
            return 111;
        }
        fclose(exec_file);
        exec_path[strcspn(exec_path, "\r\n")] = '\0';
        snprintf(execd_path, sizeof(execd_path), "%s/root/%s.execd", root, role);
        execd_file = fopen(execd_path, "w");
        if (execd_file == NULL) {
            return 111;
        }
        fprintf(execd_file, "%ld\n", (long)getpid());
        if (fclose(execd_file) != 0) {
            return 111;
        }
        sigprocmask(SIG_UNBLOCK, &signals, NULL);
        exec_argv[0] = exec_path;
        exec_argv[1] = "60";
        exec_argv[2] = NULL;
        execv(exec_path, exec_argv);
        _exit(111);
    }
    if (strcmp(role, "rkaiq") == 0) {
        stat_delay = getenv("LUCKFOX_FIXTURE_RKAIQ_STAT_DELAY_SECONDS");
    } else if (strcmp(role, "product") == 0) {
        stat_delay = getenv("LUCKFOX_FIXTURE_PRODUCT_STAT_DELAY_SECONDS");
    } else {
        stat_delay = NULL;
    }
    if (fake_proc && stat_delay != NULL) {
        sleep(atoi(stat_delay));
    }

    if (fake_proc) {
        if (symlink(real_exe, proc_exe) != 0) {
            return 111;
        }
        real_stat = fopen("/proc/self/stat", "r");
        fake_stat = fopen(proc_stat, "w");
        if (real_stat == NULL || fake_stat == NULL) {
            return 111;
        }
        while (fgets(stat_buffer, sizeof(stat_buffer), real_stat) != NULL) {
            fputs(stat_buffer, fake_stat);
        }
        fclose(real_stat);
        if (fclose(fake_stat) != 0) {
            return 111;
        }
    }

    printf("%s fixture started\n", role);
    fflush(stdout);
    exit_status = getenv("LUCKFOX_FIXTURE_PRODUCT_EXIT_STATUS");
    if (strcmp(role, "product") == 0 && exit_status != NULL) {
        sleep(1);
        fixture_cleanup();
        _exit(atoi(exit_status));
    }

    sigwait(&signals, &signo);
    if (getenv("LUCKFOX_FIXTURE_TERM_DELAY_SECONDS") != NULL) {
        sleep(1);
    }
    fixture_cleanup();
    _exit(128 + signo);
}
EOF
cc -std=c99 -O2 -Wall -Wextra -o "$TMP_ROOT/fixture" "$TMP_ROOT/fixture.c"
cat > "$TMP_ROOT/signal-launcher.c" <<'EOF'
#include <signal.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc < 2) {
        return 2;
    }
    signal(SIGHUP, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    execvp(argv[1], argv + 1);
    return 111;
}
EOF
cc -std=c99 -O2 -Wall -Wextra -o "$TMP_ROOT/signal-launcher" "$TMP_ROOT/signal-launcher.c"

reset_fake_board
start_wrapper start_product.sh
assert_marker DAEMON_REUSED 0
assert_marker DAEMON_STARTED 1
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
assert_alive "$daemon_pid"
assert_marker DAEMON_PID "$daemon_pid"
assert_marker PRODUCT_ARGS "--product --network monero-mainnet"
assert_args "$FAKE_ROOT/root/rkaiq.args" "$LUCKFOX_RKAIQ_EXE" --silent
assert_args "$FAKE_ROOT/root/product.args" "$LUCKFOX_BIN" --product --network monero-mainnet
rm -f "$LUCKFOX_PRODUCT_PIDFILE" "$LUCKFOX_RKAIQ_PIDFILE"
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$daemon_pid"
assert_pidfile_absent "$LUCKFOX_PRODUCT_PIDFILE"
assert_pidfile_absent "$LUCKFOX_RKAIQ_PIDFILE"
daemon_pid=
printf 'PASS: fresh rkaiq cleanup survives pidfile loss\n'

reset_fake_board
start_manual_daemon
original_daemon_pid=$daemon_pid
start_wrapper start_product.sh
assert_marker DAEMON_REUSED 1
assert_marker DAEMON_STARTED 0
assert_marker DAEMON_PID "$original_daemon_pid"
assert_marker PRODUCT_ARGS "--product --network monero-mainnet"
assert_args "$FAKE_ROOT/root/product.args" "$LUCKFOX_BIN" --product --network monero-mainnet
rm -f "$LUCKFOX_RKAIQ_PIDFILE"
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 0
assert_alive "$daemon_pid"
assert_pidfile_absent "$LUCKFOX_RKAIQ_PIDFILE"
terminate_manual_and_wait "$daemon_pid"
daemon_pid=
printf 'PASS: reused daemon survives pidfile loss\n'

reset_fake_board
start_manual_daemon
original_daemon_pid=$daemon_pid
start_wrapper rollback_self.sh
assert_marker DAEMON_REUSED 0
assert_marker DAEMON_STARTED 0
assert_marker DAEMON_PID "$original_daemon_pid"
assert_marker PRODUCT_ARGS "--product --network monero-mainnet --ae self"
assert_dead "$daemon_pid"
daemon_status=0
wait "$daemon_pid" || daemon_status=$?
[ "$daemon_status" -eq 143 ] || fail "rollback daemon returned $daemon_status, expected 143"
daemon_pid=
assert_args "$FAKE_ROOT/root/product.args" "$LUCKFOX_BIN" --product --network monero-mainnet --ae self
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 0
assert_pidfile_absent "$LUCKFOX_PRODUCT_PIDFILE"
printf 'PASS: self rollback stops rkaiq\n'

reset_fake_board
start_wrapper start_product.sh
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
assert_marker DAEMON_STARTED 1
assert_marker DAEMON_PID "$daemon_pid"
assert_marker PRODUCT_PID "$product_pid"
cp "$TMP_ROOT/fixture" "$TMP_ROOT/sentinel"
"$TMP_ROOT/sentinel" > "$TMP_ROOT/sentinel.log" 2>&1 &
sentinel_pid=$!
wait_until "sentinel identity" test -e "$FAKE_PROC/$sentinel_pid/exe"
assert_alive "$sentinel_pid"
printf '%s\n' "$sentinel_pid" > "$LUCKFOX_PRODUCT_PIDFILE"
printf '%s\n' "$sentinel_pid" > "$LUCKFOX_RKAIQ_PIDFILE"
signal_wrapper_and_wait TERM 143
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$product_pid"
assert_dead "$daemon_pid"
assert_alive "$sentinel_pid"
[ "$(cat "$LUCKFOX_PRODUCT_PIDFILE")" = "$sentinel_pid" ] || fail "replacement product pidfile was removed"
[ "$(cat "$LUCKFOX_RKAIQ_PIDFILE")" = "$sentinel_pid" ] || fail "replacement daemon pidfile was removed"
terminate_manual_and_wait "$sentinel_pid"
sentinel_pid=
product_pid=
daemon_pid=
printf 'PASS: wrapper TERM cleans owned PIDs despite pidfile replacement\n'

reset_fake_board
start_manual_product
manual_product_pid=$old_product_pid
rm -f "$LUCKFOX_PRODUCT_PIDFILE"
start_wrapper start_product.sh
process_dead "$manual_product_pid" || fail "old product was still alive when the replacement carrier started"
[ "$product_pid" != "$manual_product_pid" ] || fail "replacement carrier reused the old product PID"
old_product_status=0
wait "$manual_product_pid" || old_product_status=$?
[ "$old_product_status" -eq 143 ] || fail "old product returned $old_product_status, expected 143"
old_product_pid=
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
assert_marker DAEMON_REUSED 0
assert_marker DAEMON_STARTED 1
assert_marker DAEMON_PID "$daemon_pid"
assert_args "$FAKE_ROOT/root/product.args" "$LUCKFOX_BIN" --product --network monero-mainnet
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$daemon_pid"
daemon_pid=
printf 'PASS: existing product stops before replacement carrier\n'

reset_fake_board
export LUCKFOX_FIXTURE_PRODUCT_EXIT_STATUS=0
launch_wrapper start_product.sh
unset LUCKFOX_FIXTURE_PRODUCT_EXIT_STATUS
wait_wrapper_exit 0
daemon_pid=$(awk -F= '$1 == "DAEMON_PID" { print $2 }' "$log")
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$product_pid"
assert_dead "$daemon_pid"
product_pid=
daemon_pid=
printf 'PASS: carrier exit 0 propagates after cleanup\n'

reset_fake_board
export LUCKFOX_FIXTURE_PRODUCT_EXIT_STATUS=7
launch_wrapper start_product.sh
unset LUCKFOX_FIXTURE_PRODUCT_EXIT_STATUS
wait_wrapper_exit 7
daemon_pid=$(awk -F= '$1 == "DAEMON_PID" { print $2 }' "$log")
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$product_pid"
assert_dead "$daemon_pid"
product_pid=
daemon_pid=
printf 'PASS: carrier exit 7 propagates after cleanup\n'

reset_fake_board
start_wrapper start_product.sh
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
signal_wrapper_and_wait HUP 129
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$product_pid"
assert_dead "$daemon_pid"
product_pid=
daemon_pid=
printf 'PASS: wrapper HUP cleans owned processes\n'

reset_fake_board
log1=$TMP_ROOT/concurrent-1.log
log2=$TMP_ROOT/concurrent-2.log
"$TMP_ROOT/signal-launcher" sh "$SCRIPT_DIR/start_product.sh" > "$log1" 2>&1 &
wrapper_pid=$!
"$TMP_ROOT/signal-launcher" sh "$SCRIPT_DIR/start_product.sh" > "$log2" 2>&1 &
wrapper2_pid=$!
concurrent_winner=
concurrent_ready() {
    if grep -q '^PRODUCT_ARGS=' "$log1" && ! grep -q '^PRODUCT_ARGS=' "$log2"; then
        concurrent_winner=1
        return 0
    fi
    if grep -q '^PRODUCT_ARGS=' "$log2" && ! grep -q '^PRODUCT_ARGS=' "$log1"; then
        concurrent_winner=2
        return 0
    fi
    return 1
}
concurrent_count=0
while [ "$concurrent_count" -lt 50 ]; do
    if concurrent_ready; then
        break
    fi
    concurrent_count=$((concurrent_count + 1))
    sleep 0.1
done
if [ -z "$concurrent_winner" ]; then
    cat "$log1" "$log2" >&2 || :
    fail "timeout waiting for one concurrent launcher to win"
fi
if [ "$concurrent_winner" -eq 1 ]; then
    loser_pid=$wrapper2_pid
    loser_log=$log2
    log=$log1
    wrapper2_pid=
else
    loser_pid=$wrapper_pid
    loser_log=$log1
    wrapper_pid=$wrapper2_pid
    wrapper2_pid=
    log=$log2
fi
wait_until "losing launcher exit" process_dead "$loser_pid"
loser_status=0
wait "$loser_pid" || loser_status=$?
[ "$loser_status" -ne 0 ] || fail "losing concurrent launcher returned zero"
if ! grep -q 'product launcher lock is held' "$loser_log"; then
    cat "$loser_log" >&2 || :
    fail "losing launcher did not report the held lock"
fi
wrapper_entry=start_product.sh
product_pid=$(awk -F= '$1 == "PRODUCT_PID" { print $2 }' "$log")
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
expected_product_sha=$(sha256sum "$LUCKFOX_PROC_ROOT/$product_pid/exe")
expected_product_sha=${expected_product_sha%% *}
[ "$(count_exe_targets "$LUCKFOX_BIN")" -eq 1 ] || fail "concurrent launchers did not leave exactly one carrier"
[ "$(count_exe_targets "$LUCKFOX_RKAIQ_EXE")" -eq 1 ] || fail "concurrent launchers did not leave exactly one daemon"
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$daemon_pid"
[ -f "$LOCKFILE" ] || fail "flock lockfile was removed"
daemon_pid=
printf 'PASS: concurrent launcher exclusion\n'

reset_fake_board
start_manual_daemon
original_daemon_pid=$daemon_pid
rm -f "$LUCKFOX_RKAIQ_PIDFILE"
start_wrapper start_product.sh
assert_marker DAEMON_REUSED 1
assert_marker DAEMON_STARTED 0
assert_marker DAEMON_PID "$original_daemon_pid"
[ "$(cat "$LUCKFOX_RKAIQ_PIDFILE")" = "$original_daemon_pid" ] || fail "discovered daemon pidfile was not restored"
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_DAEMON 0
assert_alive "$daemon_pid"
terminate_manual_and_wait "$daemon_pid"
daemon_pid=
printf 'PASS: rkaiq reuse discovers daemon without pidfile\n'

reset_fake_board
start_manual_daemon
original_daemon_pid=$daemon_pid
rm -f "$LUCKFOX_RKAIQ_PIDFILE"
start_wrapper rollback_self.sh
assert_marker DAEMON_PID "$original_daemon_pid"
assert_marker PRODUCT_ARGS "--product --network monero-mainnet --ae self"
assert_dead "$daemon_pid"
daemon_status=0
wait "$daemon_pid" || daemon_status=$?
[ "$daemon_status" -eq 143 ] || fail "discovered rollback daemon returned $daemon_status, expected 143"
daemon_pid=
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_DAEMON 0
printf 'PASS: self rollback discovers daemon without pidfile\n'

reset_fake_board
LUCKFOX_PROC_ROOT=/proc
export LUCKFOX_PROC_ROOT
start_wrapper start_product.sh
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
old_product_sha=$expected_product_sha
cp /bin/true "$TMP_ROOT/replacement-carrier"
mv "$TMP_ROOT/replacement-carrier" "$LUCKFOX_BIN"
deleted_target=$(readlink "$LUCKFOX_PROC_ROOT/$product_pid/exe")
case "$deleted_target" in
    *" (deleted)") ;;
    *) fail "running carrier exe does not have the deleted suffix: $deleted_target" ;;
esac
new_product_sha=$(sha256sum "$LUCKFOX_BIN")
new_product_sha=${new_product_sha%% *}
[ "$new_product_sha" != "$old_product_sha" ] || fail "replacement carrier did not change the pathname hash"
assert_marker PRODUCT_SHA "$old_product_sha"
signal_wrapper_and_wait TERM 143
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$product_pid"
assert_dead "$daemon_pid"
product_pid=
daemon_pid=
printf 'PASS: deleted executable cleanup uses real proc identity\n'

reset_fake_board
start_wrapper start_product.sh
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
cp "$TMP_ROOT/fixture" "$TMP_ROOT/sentinel"
"$TMP_ROOT/sentinel" > "$TMP_ROOT/sentinel.log" 2>&1 &
sentinel_pid=$!
wait_until "sentinel identity" test -e "$FAKE_PROC/$sentinel_pid/exe"
awk '{$22 = $22 + 1; print}' "$FAKE_PROC/$product_pid/stat" > "$TMP_ROOT/changed-stat"
mv "$TMP_ROOT/changed-stat" "$FAKE_PROC/$product_pid/stat"
kill -TERM "$wrapper_pid"
wait_until "cleanup-failure wrapper exit" process_dead "$wrapper_pid"
cleanup_status=0
wait "$wrapper_pid" || cleanup_status=$?
[ "$cleanup_status" -ne 0 ] || fail "cleanup failure returned zero"
wrapper_pid=
assert_marker_counts
assert_marker CLEANED_PRODUCT 0
assert_marker CLEANED_DAEMON 1
grep -q 'ERROR:.*product' "$log" || fail "cleanup failure did not report the product error"
assert_alive "$product_pid"
assert_dead "$daemon_pid"
assert_alive "$sentinel_pid"
[ "$(cat "$LUCKFOX_PRODUCT_PIDFILE")" = "$product_pid" ] || fail "failed cleanup removed the owned product pidfile"
assert_pidfile_absent "$LUCKFOX_RKAIQ_PIDFILE"
[ -f "$LOCKFILE" ] || fail "flock lockfile was removed"
terminate_pid "$product_pid" || fail "could not clean up mismatched carrier"
assert_dead "$product_pid"
product_pid=
terminate_manual_and_wait "$sentinel_pid"
sentinel_pid=
daemon_pid=
printf 'PASS: cleanup failure retains pidfile and spares unrelated process\n'

reset_fake_board
start_manual_daemon
first_daemon_pid=$daemon_pid
"$LUCKFOX_RKAIQ_EXE" --silent > "$TMP_ROOT/manual-daemon-2.log" 2>&1 &
daemon2_pid=$!
wait_until "second daemon identity" test -e "$FAKE_PROC/$daemon2_pid/exe"
log=$TMP_ROOT/multiple-daemons.log
"$TMP_ROOT/signal-launcher" sh "$SCRIPT_DIR/start_product.sh" > "$log" 2>&1 &
wrapper_pid=$!
wait_until "multiple-daemon launcher exit" process_dead "$wrapper_pid"
multiple_status=0
wait "$wrapper_pid" || multiple_status=$?
[ "$multiple_status" -ne 0 ] || fail "multiple-daemon launcher returned zero"
wrapper_pid=
! grep -q '^PRODUCT_ARGS=' "$log" || fail "multiple-daemon launcher started a carrier"
grep -q 'multiple rkaiq daemons' "$log" || fail "multiple-daemon launcher did not fail closed"
assert_alive "$first_daemon_pid"
assert_alive "$daemon2_pid"
terminate_manual_and_wait "$first_daemon_pid"
terminate_manual_and_wait "$daemon2_pid"
daemon_pid=
daemon2_pid=
printf 'PASS: multiple daemons fail closed\n'

reset_fake_board
start_wrapper start_product.sh
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$daemon_pid"
[ -f "$LOCKFILE" ] || fail "flock lockfile was removed after normal exit"
daemon_pid=
start_wrapper start_product.sh
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$daemon_pid"
[ -f "$LOCKFILE" ] || fail "persistent flock lockfile was removed"
daemon_pid=
printf 'PASS: flock lockfile persists and reacquires\n'

reset_fake_board
start_wrapper start_product.sh
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
signal_wrapper_and_wait INT 130
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$product_pid"
assert_dead "$daemon_pid"
product_pid=
daemon_pid=
printf 'PASS: wrapper INT cleans owned processes\n'

reset_fake_board
export LUCKFOX_FIXTURE_RKAIQ_STAT_DELAY_SECONDS=1
log=$TMP_ROOT/startup-daemon-window.log
wrapper_entry=start_product.sh
"$TMP_ROOT/signal-launcher" sh "$SCRIPT_DIR/start_product.sh" > "$log" 2>&1 &
wrapper_pid=$!
wait_until "delayed daemon spawn" test -f "$FAKE_ROOT/root/rkaiq.pid"
daemon_pid=$(cat "$FAKE_ROOT/root/rkaiq.pid")
kill -TERM "$wrapper_pid"
wait_wrapper_exit 143
unset LUCKFOX_FIXTURE_RKAIQ_STAT_DELAY_SECONDS
assert_marker_count CLEANED_PRODUCT 1
assert_marker_count CLEANED_DAEMON 1
assert_marker CLEANED_PRODUCT 0
assert_marker CLEANED_DAEMON 1
! grep -q '^PRODUCT_ARGS=' "$log" || fail "daemon-window signal allowed carrier startup"
assert_dead "$daemon_pid"
assert_pidfile_absent "$LUCKFOX_PRODUCT_PIDFILE"
assert_pidfile_absent "$LUCKFOX_RKAIQ_PIDFILE"
[ -f "$LOCKFILE" ] || fail "flock lockfile was removed after daemon-window signal"
daemon_pid=
printf 'PASS: daemon startup-window signal defers and cleans\n'

reset_fake_board
export LUCKFOX_FIXTURE_PRODUCT_STAT_DELAY_SECONDS=1
log=$TMP_ROOT/startup-carrier-window.log
wrapper_entry=start_product.sh
"$TMP_ROOT/signal-launcher" sh "$SCRIPT_DIR/start_product.sh" > "$log" 2>&1 &
wrapper_pid=$!
wait_until "delayed carrier spawn" test -f "$FAKE_ROOT/root/product.pid"
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
product_pid=$(cat "$FAKE_ROOT/root/product.pid")
signal_wrapper_and_wait HUP 129
unset LUCKFOX_FIXTURE_PRODUCT_STAT_DELAY_SECONDS
assert_marker_count CLEANED_PRODUCT 1
assert_marker_count CLEANED_DAEMON 1
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
! grep -q '^PRODUCT_ARGS=' "$log" || fail "carrier-window signal published launch markers"
assert_dead "$product_pid"
assert_dead "$daemon_pid"
assert_pidfile_absent "$LUCKFOX_PRODUCT_PIDFILE"
assert_pidfile_absent "$LUCKFOX_RKAIQ_PIDFILE"
[ -f "$LOCKFILE" ] || fail "flock lockfile was removed after carrier-window signal"
product_pid=
daemon_pid=
printf 'PASS: carrier startup-window signal defers and cleans\n'

reset_fake_board
export LUCKFOX_FIXTURE_RKAIQ_STAT_DELAY_SECONDS=6
log=$TMP_ROOT/start-time-capture-failure.log
wrapper_entry=start_product.sh
"$TMP_ROOT/signal-launcher" sh "$SCRIPT_DIR/start_product.sh" > "$log" 2>&1 &
wrapper_pid=$!
wait_until "delayed daemon before capture timeout" test -f "$FAKE_ROOT/root/rkaiq.pid"
daemon_pid=$(cat "$FAKE_ROOT/root/rkaiq.pid")
capture_wait_count=0
while ! process_dead "$wrapper_pid" && [ "$capture_wait_count" -lt 100 ]; do
    capture_wait_count=$((capture_wait_count + 1))
    sleep 0.1
done
if ! process_dead "$wrapper_pid"; then
    cat "$log" >&2 || :
    fail "timeout waiting for start-time capture failure cleanup"
fi
capture_status=0
wait "$wrapper_pid" || capture_status=$?
[ "$capture_status" -ne 0 ] || fail "start-time capture failure returned zero"
wrapper_pid=
unset LUCKFOX_FIXTURE_RKAIQ_STAT_DELAY_SECONDS
grep -q 'could not capture daemon start time' "$log" || fail "start-time capture failure was not reported"
assert_marker_count CLEANED_PRODUCT 1
assert_marker_count CLEANED_DAEMON 1
assert_marker CLEANED_PRODUCT 0
assert_marker CLEANED_DAEMON 1
assert_dead "$daemon_pid"
assert_pidfile_absent "$LUCKFOX_PRODUCT_PIDFILE"
assert_pidfile_absent "$LUCKFOX_RKAIQ_PIDFILE"
[ -f "$LOCKFILE" ] || fail "flock lockfile was removed after capture failure"
daemon_pid=
printf 'PASS: start-time capture failure terminates owned child\n'

reset_fake_board
export LUCKFOX_FIXTURE_PRODUCT_EXIT_STATUS=0
log=$TMP_ROOT/post-wait-signal.log
wrapper_entry=start_product.sh
"$TMP_ROOT/signal-launcher" sh "$SCRIPT_DIR/start_product.sh" > "$log" 2>&1 &
wrapper_pid=$!
wait_until "normal-exit carrier spawn" test -f "$FAKE_ROOT/root/product.pid"
product_pid=$(cat "$FAKE_ROOT/root/product.pid")
expected_product_sha=$(sha256sum "$LUCKFOX_PROC_ROOT/$product_pid/exe")
expected_product_sha=${expected_product_sha%% *}
assert_dead "$product_pid"
if kill -0 "$wrapper_pid" 2>/dev/null; then
    kill -HUP "$wrapper_pid"
fi
post_wait_count=0
while ! process_dead "$wrapper_pid" && [ "$post_wait_count" -lt 100 ]; do
    post_wait_count=$((post_wait_count + 1))
    sleep 0.1
done
if ! process_dead "$wrapper_pid"; then
    cat "$log" >&2 || :
    fail "timeout waiting for post-wait signal wrapper"
fi
post_wait_status=0
wait "$wrapper_pid" || post_wait_status=$?
[ "$post_wait_status" -eq 0 ] || [ "$post_wait_status" -eq 129 ] || fail "post-wait signal returned $post_wait_status, expected 0 or 129"
wrapper_pid=
unset LUCKFOX_FIXTURE_PRODUCT_EXIT_STATUS
daemon_pid=$(awk -F= '$1 == "DAEMON_PID" { print $2 }' "$log")
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$product_pid"
assert_dead "$daemon_pid"
assert_pidfile_absent "$LUCKFOX_PRODUCT_PIDFILE"
assert_pidfile_absent "$LUCKFOX_RKAIQ_PIDFILE"
product_pid=
daemon_pid=
printf 'PASS: post-wait signal preserves cleanup and pidfile removal\n'

reset_fake_board
printf '%s\n' /bin/sleep > "$FAKE_ROOT/root/rkaiq.exec"
log=$TMP_ROOT/child-identity-mismatch.log
wrapper_entry=start_product.sh
"$TMP_ROOT/signal-launcher" sh "$SCRIPT_DIR/start_product.sh" > "$log" 2>&1 &
wrapper_pid=$!
wait_until "owned child exec sentinel" test -f "$FAKE_ROOT/root/rkaiq.execd"
daemon_pid=$(cat "$FAKE_ROOT/root/rkaiq.pid")
printf '%s\n' "$daemon_pid" > "$LUCKFOX_RKAIQ_PIDFILE"
identity_wait_count=0
while ! process_dead "$wrapper_pid" && [ "$identity_wait_count" -lt 200 ]; do
    identity_wait_count=$((identity_wait_count + 1))
    sleep 0.1
done
if ! process_dead "$wrapper_pid"; then
    cat "$log" >&2 || :
    fail "timeout waiting for child identity mismatch cleanup"
fi
identity_status=0
wait "$wrapper_pid" || identity_status=$?
[ "$identity_status" -ne 0 ] || fail "child identity mismatch returned zero"
wrapper_pid=
assert_marker_count CLEANED_PRODUCT 1
assert_marker_count CLEANED_DAEMON 1
assert_marker CLEANED_PRODUCT 0
assert_marker CLEANED_DAEMON 0
grep -q 'ERROR:.*daemon' "$log" || fail "child identity mismatch did not report cleanup failure"
assert_alive "$daemon_pid"
[ "$(cat "$LUCKFOX_RKAIQ_PIDFILE")" = "$daemon_pid" ] || fail "child identity mismatch removed recovery pidfile"
terminate_pid "$daemon_pid" || fail "could not clean up exec sentinel"
assert_dead "$daemon_pid"
daemon_pid=
printf 'PASS: child identity mismatch spares sentinel and retains state\n'

reset_fake_board
start_wrapper start_product.sh
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
cp "$TMP_ROOT/fixture" "$TMP_ROOT/sentinel"
"$TMP_ROOT/sentinel" > "$TMP_ROOT/sentinel.log" 2>&1 &
sentinel_pid=$!
wait_until "sentinel identity" test -e "$FAKE_PROC/$sentinel_pid/exe"
awk '{$3 = "Z"; $22 = $22 + 1; print}' "$FAKE_PROC/$product_pid/stat" > "$TMP_ROOT/zombie-mismatch-stat"
mv "$TMP_ROOT/zombie-mismatch-stat" "$FAKE_PROC/$product_pid/stat"
kill -TERM "$wrapper_pid"
wait_until "zombie mismatch wrapper exit" process_dead "$wrapper_pid"
zombie_status=0
wait "$wrapper_pid" || zombie_status=$?
[ "$zombie_status" -ne 0 ] || fail "zombie start-time mismatch returned zero"
wrapper_pid=
assert_marker_counts
assert_marker CLEANED_PRODUCT 0
assert_marker CLEANED_DAEMON 1
assert_alive "$product_pid"
assert_dead "$daemon_pid"
assert_alive "$sentinel_pid"
[ "$(cat "$LUCKFOX_PRODUCT_PIDFILE")" = "$product_pid" ] || fail "zombie mismatch removed replacement pidfile"
terminate_pid "$product_pid" || fail "could not clean up zombie-mismatch carrier"
assert_dead "$product_pid"
product_pid=
terminate_manual_and_wait "$sentinel_pid"
sentinel_pid=
daemon_pid=
printf 'PASS: zombie start-time mismatch retains identity recovery state\n'

reset_fake_board
LUCKFOX_PROC_ROOT=/proc
export LUCKFOX_PROC_ROOT
V1=$FAKE_ROOT/versions/v1/shlosilo-flux-luckyfox
V2=$FAKE_ROOT/versions/v2/shlosilo-flux-luckyfox
mkdir -p "$FAKE_ROOT/versions/v1" "$FAKE_ROOT/versions/v2"
cp "$TMP_ROOT/fixture" "$V1"
cp "$TMP_ROOT/fixture" "$V2"
rm -f "$LUCKFOX_BIN"
ln -s "$V1" "$LUCKFOX_BIN"
start_wrapper start_product.sh
old_product_pid=$product_pid
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
old_product_sha=$expected_product_sha
[ "$(cat "$PRODUCT_EXE_SIDECAR")" = "$V1" ] || fail "v1 sidecar did not record the resolved executable"
[ "$(readlink -f "/proc/$old_product_pid/exe")" = "$V1" ] || fail "carrier did not launch from v1"
ln -s "$V2" "$FAKE_ROOT/root/luckyfox-product.next"
mv -f "$FAKE_ROOT/root/luckyfox-product.next" "$LUCKFOX_BIN"
[ "$(readlink -f "$LUCKFOX_BIN")" = "$V2" ] || fail "stable symlink was not retargeted to v2"
[ "$(readlink -f "/proc/$old_product_pid/exe")" = "$V1" ] || fail "running v1 carrier identity changed after retarget"
signal_wrapper_and_wait TERM 143
assert_marker_counts
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_marker PRODUCT_EXE "$V1"
assert_marker PRODUCT_SHA "$old_product_sha"
assert_logs_appended
assert_dead "$old_product_pid"
assert_dead "$daemon_pid"
assert_pidfile_absent "$LUCKFOX_PRODUCT_PIDFILE"
assert_pidfile_absent "$LUCKFOX_RKAIQ_PIDFILE"
assert_pidfile_absent "$PRODUCT_EXE_SIDECAR"
daemon_pid=
start_wrapper start_product.sh
new_product_pid=$product_pid
[ "$new_product_pid" != "$old_product_pid" ] || fail "replacement carrier reused the old PID"
old_product_pid=
[ "$(readlink -f "/proc/$new_product_pid/exe")" = "$V2" ] || fail "replacement carrier did not launch from v2"
[ "$(count_exe_targets "$V1")" -eq 0 ] || fail "a v1 carrier remained after retarget cleanup"
[ "$(cat "$PRODUCT_EXE_SIDECAR")" = "$V2" ] || fail "v2 sidecar did not record the resolved executable"
daemon_pid=$(read_pidfile "$LUCKFOX_RKAIQ_PIDFILE")
stop_carrier_and_wait
assert_common_markers
assert_marker CLEANED_PRODUCT 1
assert_marker CLEANED_DAEMON 1
assert_dead "$daemon_pid"
assert_pidfile_absent "$LUCKFOX_PRODUCT_PIDFILE"
assert_pidfile_absent "$PRODUCT_EXE_SIDECAR"
product_pid=
daemon_pid=
printf 'PASS: stable symlink retarget preserves launched identity\n'

printf 'PRODUCT_LAUNCH_TESTS_PASSED=23\n'
