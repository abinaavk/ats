#!/bin/bash
# Turn on SMART disk-health monitoring on this server (Local or Global), so ATS can warn before a disk dies.
#
#   sudo bash tools/smart-setup.sh            # install, configure smartd, start a first short self-test
#   sudo bash tools/smart-setup.sh --check    # only show each disk's health; changes nothing
# On a server with only USB sticks, SD cards or virtual disks (a Raspberry Pi on a pendrive) it stops: nothing to watch.
#
# 1. Installs smartmontools (on Debian/Ubuntu without the mail server it would pull in: ATS sends the alerts).
# 2. Configures smartd to watch every disk without waking a sleeping one. It runs a short self-test every night at 04:00 and
#    a full surface scan every Sunday at 05:00 (a few hours on a large disk; the server keeps working meanwhile).
# 3. Starts a short self-test on every disk, so there is a first result to compare against.
# ATS needs no restart: it reads every disk's health at most every ten minutes and picks smartctl up on its own.
# The result shows in `server doctor`, Monitor (Overview, Diagnostics → Storage, Fleet overview) and the fleet alerts.
# Safe to re-run. A virtual machine's disks usually have no SMART data: the script says so and changes nothing else.
set -euo pipefail
CHECK=0
case "${1:-}" in
    --check) CHECK=1 ;;
    '') ;;
    *) echo "Usage: sudo bash $0 [--check]"; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "Run with sudo: sudo bash $0 $*"; exit 1; }

say()  { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
ok()   { printf '   \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '   \033[33m!\033[0m %s\n' "$*"; }

# Disks SMART can watch (the same rule as ATS's ats_status.smart_disks): not USB sticks, SD/eMMC cards, virtual disks,
# loop, RAM, optical, device-mapper or RAID devices. A Raspberry Pi running from a pendrive or an SD card has none.
watchable=()
for dev in /sys/block/*; do
    name=${dev##*/}
    [[ $name =~ ^(loop|ram|zram|sr|fd|dm-|md|nbd|mmcblk|mtdblock|vd|xvd) ]] && continue
    real=$(readlink -f "$dev")
    [[ $real == */usb* || $real == */virtual/* ]] && continue
    watchable+=("$name")
done
if [ "${#watchable[@]}" = 0 ] && [ "$CHECK" = 0 ] && [ "${FORCE:-0}" != 1 ]; then
    say "Nothing to watch here"
    echo "   This server's storage is only USB sticks, SD cards or virtual disks, and those have no SMART data."
    echo "   ATS knows this and does not ask for smartmontools here. Nothing was installed or changed."
    echo "   (A USB hard disk in an enclosure that passes SMART through can still be watched: run with FORCE=1.)"
    exit 0
fi

if [ "$CHECK" = 0 ]; then
    say "Installing smartmontools"
    if command -v smartctl >/dev/null; then
        ok "already installed"
    elif command -v apt-get >/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends smartmontools >/dev/null
    elif command -v dnf >/dev/null; then
        dnf install -y -q smartmontools >/dev/null
    elif command -v yum >/dev/null; then
        yum install -y -q smartmontools >/dev/null
    else
        echo "   No apt-get, dnf or yum here: install smartmontools with this system's package manager, then re-run."; exit 1
    fi
    ok "$(smartctl --version | head -1)"

    say "Configuring smartd"
    CONF=/etc/smartd.conf
    [ -f "$CONF" ] || CONF=/etc/smartmontools/smartd.conf
    [ -f "$CONF" ] || { CONF=/etc/smartd.conf; : > "$CONF"; }
    LINE='DEVICESCAN -a -o on -S on -n standby,q -s (S/../.././04|L/../../7/05) -W 4,50,55'
    if ! grep -qxF "$LINE" "$CONF"; then
        cp -a "$CONF" "$CONF.bak-$(date +%Y%m%d-%H%M%S)"
        sed -i 's/^DEVICESCAN/# &/' "$CONF"              # the stock line mails root, and there is usually no mail server
        printf '\n# Every disk: all checks, never wake a sleeping disk, short self-test daily 04:00, long one Sundays 05:00,\n# log temperature changes of 4 °C and warn from 50 °C. ATS reads the results and sends the alerts.\n%s\n' "$LINE" >> "$CONF"
    fi
    ok "$CONF: $LINE"
    # The real unit is smartmontools.service (Debian/Ubuntu) or smartd.service (elsewhere); never enable an alias.
    SERVICE=$(systemctl list-unit-files --no-legend 'smartmontools.service' 'smartd.service' | awk '$2 != "alias" {print $1; exit}')
    if [ -z "$SERVICE" ]; then
        warn "smartd's service was not found; ATS still reads disk health, but no scheduled self-tests run"
    elif systemctl enable -q --now "$SERVICE" && systemctl restart "$SERVICE"; then
        ok "$SERVICE is $(systemctl is-active "$SERVICE")"
    else
        # smartd exits when it finds no disk with SMART (typical for a virtual machine): not an error for this server.
        warn "$SERVICE did not stay running; usually no disk here has SMART (a virtual machine). See: journalctl -u $SERVICE -n 20"
    fi
fi

say "Disks"
command -v smartctl >/dev/null || { warn "smartmontools is not installed: run sudo bash $0"; exit 1; }
found=0
while read -r dev _ type _; do
    [ "${dev:0:5}" = /dev/ ] || continue
    found=1
    info=$(smartctl -d "$type" -i "$dev" 2>/dev/null || true)
    model=$(awk -F': *' '/Device Model|Model Number|Product/ {print $2; exit}' <<<"$info")
    if grep -q 'SMART support is: Unavailable\|Device does not support SMART' <<<"$info"; then
        echo "   $dev  ${model:-unknown}  no SMART data (virtual or USB disk): nothing to watch"
        continue
    fi
    health=$(smartctl -d "$type" -H "$dev" 2>/dev/null | awk -F': ' '/overall-health|SMART Health Status/ {print $2}' || true)
    bad=$(smartctl -d "$type" -A "$dev" 2>/dev/null | awk '$1 == 5 || $1 == 187 || $1 == 197 || $1 == 198 {printf "%s=%s ", $2, $10}' || true)
    echo "   $dev  ${model:-unknown}  health: ${health:-unknown}  ${bad}"
    if [ "$CHECK" = 0 ] && smartctl -d "$type" -t short "$dev" >/dev/null 2>&1; then
        echo "      short self-test started (about 2 minutes)"
    fi
done < <(smartctl --scan-open 2>/dev/null || true)
[ "$found" = 1 ] || warn "smartctl found no disks (a container or a virtual machine without disk passthrough): nothing to watch"

say "Done"
echo "Within ten minutes, ATS shows each disk's health in 'server doctor' and Monitor (Overview, Diagnostics → Storage, Fleet overview)."
echo "Make sure an alert channel (ntfy, Telegram or webhook) is on in Monitor → Settings → Alerts, so a failing disk reaches your phone."
