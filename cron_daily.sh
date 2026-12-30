#!/usr/bin/env bash
# hunt-agent job wrapper, started by the systemd user timers in deploy/
# (huntagent-daily: Mon-Fri 09:52; huntagent-rollup: Fri 10:20; server TZ is
# America/New_York). Daily run: collection ~2s + Claude ~3 min + planted test
# rows ~2 min + VirusTotal <=2.75 min at the free 4/min rate, so the brief lands
# by ~10:02 ET.
# HUNT_SCRIPT picks the job (default run_daily.py); extra args (e.g. --no-email)
# pass through to it.
set -u
cd "$(dirname "$(readlink -f "$0")")"
mkdir -p state
LOG=state/cron.log

# keep cron.log from growing forever: over ~1 MB, keep the newest 2000 lines
if [ -f "$LOG" ] && [ "$(wc -c < "$LOG")" -gt 1048576 ]; then
    tail -n 2000 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
fi

# A run missed while the server was off fires as soon as it boots (Persistent=true
# on the timers), which can be before the network is up: wait for DNS, up to 5 min.
for _ in $(seq 60); do
    getent hosts smtp.gmail.com > /dev/null 2>&1 && break
    sleep 5
done

# hard ceiling: two 15-min Claude attempts + a 5-min query repair + 5 min of
# planted test rows (skipped once a run is 30 min in) + VirusTotal + collection;
# a hung socket must not hold run.lock forever and silently skip later runs
SCRIPT="${HUNT_SCRIPT:-run_daily.py}"
timeout --kill-after=60 45m /usr/bin/python3 "$SCRIPT" "$@" >> "$LOG" 2>&1
rc=$?
if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    echo "$(date '+%F %T') cron_daily: $SCRIPT killed after 45 min (exit $rc) — see state/agent.log" >> "$LOG"
fi
exit "$rc"
