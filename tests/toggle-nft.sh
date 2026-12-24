#!/usr/bin/env bash
#
# toggle-nft.sh — настройку включили, потом выключили: ре-ран не принимает собственные правила за ручные.
#
# protect сличает действующие правила с новыми и останавливается с кодом 4, если что-то вписано руками. В v4.4
# за ручные сходили и правила выключенной настройки: FW_MODE=open → strict, UDP_PORTS=none, UDP_AMP_DROP=0 —
# закрыть порты было нельзя (#51). Заглушка nft этого не покажет: живая таблица печатается не так, как файл, и у
# каждой версии nft по-своему. Новой настройке — строка в CASES: «название|как включить|как выключить».
#
# CI: smoke-матрица (контейнер --privileged). Запуск: sudo bash tests/toggle-nft.sh — на ноде с
# установленным protect НЕ запускать: таблица na_filter та же (скрипт сам откажется).
set -uo pipefail   # без -e: проверки — «команда; check»

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ "$(uname -s)" == Linux ]] || { echo "SKIP: нужен Linux (nftables)"; exit 0; }
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "[x] нужен root (sudo bash $0)"; exit 1; }
command -v nft >/dev/null || { echo "[x] нет nft"; exit 1; }
if nft list table inet na_filter >/dev/null 2>&1; then echo "[x] таблица na_filter уже есть — это рабочая нода, не трогаю"; exit 1; fi

T="$(mktemp -d)"
trap 'nft delete table inet na_filter 2>/dev/null; rm -rf "${T:?}"' EXIT
mkdir -p "$T/bin"; cp -r "$REPO_ROOT/scripts" "$T/scripts"
P="$T/scripts/protect.sh"
sed -e "s#/etc/systemd/system/#$T/n/sys/#g" -e "s#/usr/local/sbin/#$T/n/sbin/#g" -e "s#/etc/modules-load.d/#$T/n/modload/#g" \
    -e "s#/etc/sysctl.d/#$T/n/sysctl.d/#g" -e "s#/var/lib/node-accelerator#$T/n/state#g" \
    -e "s#/run/systemd/system/#$T/n/run/systemd/system/#g" -e "s#/run/na-fw-safety#$T/n/run/na-fw-safety#g" "$P" > "$P.tmp" && mv "$P.tmp" "$P"
for c in systemctl systemd-run sysctl conntrack modprobe sleep; do printf '#!/bin/sh\nexit 0\n' > "$T/bin/$c"; done
for c in curl docker ss; do printf '#!/bin/sh\nexit 1\n' > "$T/bin/$c"; done
chmod +x "$T/bin"/*; export PATH="$T/bin:$PATH"
unset SSH_CONNECTION SSH_CLIENT SSH_TTY
cat >> "$T/scripts/lib/common.sh" <<STUB
default_iface(){ echo eth0; }
detect_ssh_port(){ echo 22; }
ssh_client_ip(){ echo 203.0.113.9; }
apt_install(){ :; }
backup_dir(){ echo "$T/n/backup"; }
CONF_DIR="$T/n/conf"
STATE_DIR="$T/n/state"
STUB

PASS=0; FAIL=0
ok_()   { PASS=$((PASS+1)); echo "  ok   $*"; }
fail_() { FAIL=$((FAIL+1)); echo "  FAIL $*"; }
fresh() { nft delete table inet na_filter 2>/dev/null; rm -rf "${T:?}/n"; mkdir -p "$T/n"/{sys,sbin,modload,conf,state,backup,sysctl.d,run}; }
run() {   # run <лог> <VAR=знач…> — неинтерактивный прогон на настоящем nft; код — в rc
    local log="$T/$1"; shift
    env TERM=dumb NA_NO_LOCK=1 REMNAWAVE_NONINTERACTIVE=1 ENABLE_CROWDSEC=0 "$@" bash "$P" > "$log" 2>&1; rc=$?
}
echo "== $(nft --version 2>/dev/null | head -n 1), ядро $(uname -r)"

BASE=("TCP_PORTS=443,8443" "UDP_PORTS=443" "NODE_PORT=3000")
FLEET="FLEET_SYNC=1 REMNAWAVE_URL=https://panel.example.com REMNAWAVE_TOKEN=ci-token"
MGMT="MGMT_BLOCKLIST_URLS=https://lists.example.com/ips.txt"
CASES=(
    "FW_MODE open → strict|FW_MODE=open|FW_MODE=strict"
    "FW_MODE strict → open|FW_MODE=strict|FW_MODE=open"
    "open без своих портов → strict|FW_MODE=open UDP_PORTS=none NODE_PORT=none|FW_MODE=strict"
    "UDP_PORTS → none|UDP_PORTS=443,8443|UDP_PORTS=none"
    "UDP_AMP_DROP 1 → 0|UDP_AMP_DROP=1|UDP_AMP_DROP=0"
    "UDP_BULK_PORTS → none|UDP_BULK_PORTS=443|UDP_BULK_PORTS=none"
    "TCP_PORTS: портов меньше|TCP_PORTS=443,8443,2053|TCP_PORTS=443"
    "SSH_PORT: два → один|SSH_PORT=22,2222|SSH_PORT=22"
    "NODE_PORT → none|NODE_PORT=3000|NODE_PORT=none"
    "NODE_PORT_WHITELIST_ONLY 1 → 0|NODE_PORT_WHITELIST_ONLY=1 WHITELIST=198.51.100.7|NODE_PORT_WHITELIST_ONLY=0"
    "WHITELIST → none|WHITELIST=198.51.100.7,2001:db8::7|WHITELIST=none"
    "ENABLE_BLOCKLISTS 1 → 0|ENABLE_BLOCKLISTS=1 BLOCK_TOR=1|ENABLE_BLOCKLISTS=0"
    "MGMT_BLOCKLIST_URLS → none|$MGMT|MGMT_BLOCKLIST_URLS=none"
    "MGMT_BLOCKLIST_URLS + SYNPROXY, SSH и в TCP_PORTS|$MGMT ENABLE_SYNPROXY=1 TCP_PORTS=22,443|MGMT_BLOCKLIST_URLS=none ENABLE_SYNPROXY=0 TCP_PORTS=443"
    "ENABLE_SYNPROXY 1 → 0|ENABLE_SYNPROXY=1|ENABLE_SYNPROXY=0"
    "FLEET_SYNC 1 → 0|$FLEET|FLEET_SYNC=0"
    "ENABLE_BANONCE 1 → 0|ENABLE_BANONCE=1|ENABLE_BANONCE=0"
    "ENABLE_PORTSCAN_BAN 1 → 0|ENABLE_PORTSCAN_BAN=1|ENABLE_PORTSCAN_BAN=0"
    "PORTSCAN_LOG_RATE → 0|PORTSCAN_LOG_RATE=60|PORTSCAN_LOG_RATE=0"
    "DNAT_GUARD 1 → 0|DNAT_GUARD=1|DNAT_GUARD=0"
    "ENABLE_CTGUARD 1 → 0|ENABLE_CTGUARD=1|ENABLE_CTGUARD=0"
)
for c in "${CASES[@]}"; do
    IFS='|' read -r name on off <<<"$c"
    fresh
    # shellcheck disable=SC2086  # пары VAR=знач — отдельными словами
    run on.log "${BASE[@]}" $on
    [[ "$rc" -eq 0 ]] || { fail_ "$name: первый прогон упал (код $rc): $(tail -n 1 "$T/on.log")"; continue; }
    # shellcheck disable=SC2086
    run off.log "${BASE[@]}" $off
    if [[ "$rc" -eq 0 ]]; then ok_ "$name"
    else fail_ "$name: код $rc — $(sed -n '/есть своё/{n;p;}' "$T/off.log" | sed 's/^ *//') $(tail -n 1 "$T/off.log" | cut -c 1-120)"; fi
done

echo "== контроль: настоящее ручное правило по-прежнему останавливает =="
for h in "udp dport 53 accept" "meta l4proto udp accept" "udp sport { 53, 5353 } udp dport 443 ct state new counter name c_udp_amp drop"; do
    fresh; run on.log "${BASE[@]}" FW_MODE=open
    # shellcheck disable=SC2086
    nft insert rule inet na_filter input $h || { fail_ "nft не принял «$h»"; continue; }
    run off.log "${BASE[@]}" FW_MODE=strict UDP_PORTS=none
    n="$(sed -n '/есть своё/,/остановлено до изменений/p' "$T/off.log" | grep -c '^      ')"
    if [[ "$rc" -eq 4 && "$n" -eq 1 ]]; then ok_ "«$h» замечено, и только оно"; else fail_ "«$h»: код $rc, названо правил: $n"; fi
done

echo
echo "  прогон: $PASS ok, $FAIL fail"
[[ "$FAIL" -eq 0 ]] || { echo "TOGGLE-NFT: FAIL"; exit 1; }
echo "TOGGLE-NFT: OK (выключенная настройка уходит без остановки, ручное правило замечено)"
