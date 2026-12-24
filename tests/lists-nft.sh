#!/usr/bin/env bash
#
# lists-nft.sh — na-fw, блок-листы и fleet-sync на НАСТОЯЩЕМ nft этой ОС (root или CAP_NET_ADMIN).
#
# Юнит-тесты держат nft-заглушку, а различия версий — ровно в том, что она не показывает: как
# auto-merge склеивает соседние адреса, удаляется ли середина интервала поэлементно (nft 0.9.3 на
# Ubuntu 20.04, 0.9.8 на Debian 11, 1.0.x, 1.1.x — все по-разному), принимается ли список, где адрес
# одного фида лежит внутри сети другого. Здесь те же хелперы, что protect.sh кладёт на ноду,
# работают с живой таблицей na_filter в своём сетевом пространстве контейнера.
#
# CI: smoke-матрица (контейнер --privileged). Запуск: sudo bash tests/lists-nft.sh — на ноде с
# установленным protect НЕ запускать: таблица na_filter та же (скрипт сам откажется).
set -uo pipefail   # без -e: проверки — «команда; check»

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib.sh
. "$REPO_ROOT/tests/lib.sh"
[[ "$(uname -s)" == Linux ]] || { echo "SKIP: нужен Linux (nftables)"; exit 0; }
[[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "[x] нужен root (sudo bash $0)"; exit 1; }
for c in nft jq; do command -v "$c" >/dev/null || { echo "[x] нет $c"; exit 1; }; done
if nft list table inet na_filter >/dev/null 2>&1; then echo "[x] таблица na_filter уже есть — это рабочая нода, не трогаю"; exit 1; fi

T="$(mktemp -d)"
cleanup() { nft delete table inet na_filter 2>/dev/null; nft delete table ip na_t_cs 2>/dev/null; rm -rf "${T:?}"; }
trap cleanup EXIT
mkdir -p "$T/bin" "$T/conf" "$T/state" "$T/feed" "$T/cs/parsers/s02-enrich"
export FEED="$T/feed" LOGF="$T/log"
PASS=0; FAIL=0
check() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1: ожидалось [$2], получено [$3]"; fi; }
echo "== $(nft --version 2>/dev/null | head -n 1), ядро $(uname -r)"

for g in write_na_fw write_blocklist_update write_fleet_sync; do gen_helper "$REPO_ROOT" "$g" "$T/gen" || exit 1; done
for f in na-fw na-blocklist-update na-fleet-sync; do
    sed -e "s#/etc/node-accelerator#$T/conf#g" -e "s#/var/lib/node-accelerator#$T/state#g" \
        -e "s#/etc/crowdsec/parsers#$T/cs/parsers#g" "$T/gen/$f" > "$T/$f"
done
printf '#!/bin/sh\nexit 3\n' > "$T/bin/systemctl"
printf '#!/bin/sh\nshift 2; printf "%%s\\n" "$*" >> "$LOGF"\n' > "$T/bin/logger"
cat > "$T/bin/curl" <<'CURL'
#!/bin/sh
OUT=""; URL=""; CFG=""
while [ $# -gt 0 ]; do case "$1" in -o) OUT="$2"; shift;; -K) CFG="$2"; shift;; -w) shift;; *) URL="$1";; esac; shift; done
[ -n "$CFG" ] && URL="$(sed -n 's/^url = "\(.*\)"$/\1/p' "$CFG")"
[ -f "$FEED/${URL##*/}" ] || exit 28
cp "$FEED/${URL##*/}" "$OUT"; printf 200
CURL
chmod +x "$T/bin"/*; export PATH="$T/bin:$PATH"

# та же форма таблицы, что пишет protect: строки наборов whitelist правит na-fw
cat > "$T/conf/na_filter.nft" <<'NF'
table inet na_filter {}
delete table inet na_filter
table inet na_filter {
    set whitelist_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 203.0.113.7 } }
    set whitelist_v6 { type ipv6_addr; flags interval; auto-merge;  }
    set autoban_v4 { type ipv4_addr; flags timeout; size 65536; }
    set autoban_v6 { type ipv6_addr; flags timeout; size 65536; }
    set suspect_v4 { type ipv4_addr; flags timeout; size 65536; }
    set blocklist_v4 { type ipv4_addr; flags interval; auto-merge; }
    set blocklist_v6 { type ipv6_addr; flags interval; auto-merge; }
    set mgmt_blocklist_v4 { type ipv4_addr; flags interval; auto-merge; }
    set mgmt_blocklist_v6 { type ipv6_addr; flags interval; auto-merge; }
    set na_fleet_v4 { type ipv4_addr; flags interval; auto-merge; }
    set na_fleet_v6 { type ipv6_addr; flags interval; auto-merge; }
}
NF
cat > "$T/conf/na-crowdsec-scope.nft" <<'NF'
table ip na_t_cs {
    set na_wl4 { type ipv4_addr; flags interval; auto-merge; elements = { 203.0.113.7 } } # na-wl4
}
NF
nft -f "$T/conf/na_filter.nft" && nft -f "$T/conf/na-crowdsec-scope.nft" || { echo "[x] этот nft не принял таблицу"; exit 1; }
printf ': "${WHITELIST:=203.0.113.7}"\n' > "$T/conf/protect.conf"
fw() { bash "$T/na-fw" "$@" 2>&1; }
in4() { nft get element inet na_filter "$1" "{ $2 }" >/dev/null 2>&1 && echo да || echo нет; }
wl() { local r="" a; for a in "$@"; do r+="$(in4 whitelist_v4 "$a")/"; done; echo "${r%/}"; }

echo "== na-fw: соседние адреса, середина интервала, адрес внутри сети =="
rc=0; OUT="$(fw allow add 198.51.100.4 198.51.100.5 198.51.100.6)" || rc=$?
check "три соседних адреса добавлены" "0|да/да/да" "$rc|$(wl 198.51.100.4 198.51.100.5 198.51.100.6)"
rc=0; OUT="$(fw allow del 198.51.100.5)" || rc=$?
check "средний удалён, соседи остались (auto-merge склеил их в интервал)" "0|да/нет/да" "$rc|$(wl 198.51.100.4 198.51.100.5 198.51.100.6)"
[[ "$rc" == 0 ]] || printf '%s\n' "$OUT"
check "…и в наборе правила CrowdSec тоже" "нет" "$(nft get element ip na_t_cs na_wl4 '{ 198.51.100.5 }' >/dev/null 2>&1 && echo да || echo нет)"
rc=0; fw allow add 198.51.100.0/24 >/dev/null || rc=$?
check "сеть поверх уже добавленных адресов" "0|да" "$rc|$(wl 198.51.100.200)"
rc=0; fw allow add 198.51.100.9 >/dev/null || rc=$?
check "адрес внутри своей же сети" "0|да" "$rc|$(wl 198.51.100.9)"
rc=0; OUT="$(fw allow del 198.51.100.4)" || rc=$?
check "del адреса, покрытого сетью: сказано, что он всё ещё проходит" "0|1" "$rc|$(grep -c 'по-прежнему проходит' <<<"$OUT")"
rc=0; OUT="$(fw allow del 198.51.100.0/24)" || rc=$?
check "сеть удалена, отдельные адреса живы" "0|нет/да/да/да" "$rc|$(wl 198.51.100.200 198.51.100.6 198.51.100.9 203.0.113.7)"
[[ "$rc" == 0 ]] || printf '%s\n' "$OUT"
rc=0; fw allow add 2001:db8::4 2001:0db8:0:0:0:0:0:5 2001:db8::6 >/dev/null || rc=$?
fw allow del 2001:db8::5 >/dev/null || rc=$?
v6="$(for a in 4 5 6; do nft get element inet na_filter whitelist_v6 "{ 2001:db8::$a }" >/dev/null 2>&1 && printf да/ || printf нет/; done)"
check "IPv6: середина интервала удалена в другой записи" "0|да/нет/да/" "$rc|$v6"
rc=0; nft -f "$T/conf/na_filter.nft" || rc=$?
check "файл автозагрузки после правок грузится, whitelist тот же" "0|да/нет/да" "$rc|$(wl 198.51.100.6 198.51.100.5 203.0.113.7)"
nft add element inet na_filter autoban_v4 '{ 192.0.2.66 timeout 1h }'
OUT="$(fw unban 192.0.2.66)"
check "unban: адрес снят из autoban" "нет|1" "$(in4 autoban_v4 192.0.2.66)|$(grep -c 'снят из autoban' <<<"$OUT")"

echo "== блок-листы: вложенные и соседние сети разных фидов =="
printf '{"cidr":"198.51.96.0/20"}\n{"cidr":"192.0.2.0/25"}\n' > "$FEED/drop_v4.json"
printf '{"cidr":"2a00:1000::/32"}\n{"cidr":"2a00:1000:5::/48"}\n{"cidr":"2a00:1001::/32"}\n' > "$FEED/drop_v6.json"
printf '224.0.0.0/3\n10.0.0.0/8\n198.51.100.0/24\n192.0.2.128/25\n198.51.99.7\n203.0.113.200\n203.0.113.201\n' > "$FEED/firehol_level1.netset"
bash "$T/na-blocklist-update" 0
check "список принят этим nft" "да/да/да/да" "$(in4 blocklist_v4 198.51.100.77)/$(in4 blocklist_v4 192.0.2.200)/$(in4 blocklist_v4 203.0.113.201)/$(in4 blocklist_v4 198.51.99.7)"
check "лишнего не заблокировано" "нет/нет" "$(in4 blocklist_v4 10.1.2.3)/$(in4 blocklist_v4 8.8.8.8)"
check "v6 принят" да "$(nft get element inet na_filter blocklist_v6 '{ 2a00:1001::1 }' >/dev/null 2>&1 && echo да || echo нет)"
[[ "$(in4 blocklist_v4 198.51.100.77)" == да ]] || cat "$LOGF"
# второй прогон с почти тем же списком: nft 0.9.3 отвергал его целиком, и набор застывал навсегда
sed -i 's/^198\.51\.99\.7$/203.0.113.77/' "$FEED/firehol_level1.netset"; printf '{"cidr":"198.51.96.0/21"}\n{"cidr":"192.0.2.0/25"}\n' > "$FEED/drop_v4.json"
bash "$T/na-blocklist-update" 0
check "следующее обновление принято: новое появилось, убранное ушло, общее на месте" "да/нет/да/да" \
      "$(in4 blocklist_v4 203.0.113.77)/$(in4 blocklist_v4 198.51.104.1)/$(in4 blocklist_v4 192.0.2.200)/$(in4 blocklist_v4 198.51.97.1)"

echo "== списки оператора для портов управления =="
{ for i in $(seq 1 250); do for j in $(seq 1 2 240); do echo "198.18.$i.$j"; done; done; echo 203.0.113.60; echo 203.0.113.61; echo 2a00:2000::5; } > "$FEED/ops.txt"
printf 'https://lists.example.com/ops.txt\n' > "$T/conf/mgmt-blocklist.urls"
bash "$T/na-blocklist-update" mgmt
check "30 тысяч одиночных адресов приняты этим nft" "да/да/да/нет" "$(in4 mgmt_blocklist_v4 198.18.250.239)/$(in4 mgmt_blocklist_v4 203.0.113.61)/$(nft get element inet na_filter mgmt_blocklist_v6 '{ 2a00:2000::5 }' >/dev/null 2>&1 && echo да || echo нет)/$(in4 mgmt_blocklist_v4 198.18.250.238)"
check "общий блок-лист от него не изменился" "нет/да" "$(in4 blocklist_v4 203.0.113.61)/$(in4 blocklist_v4 192.0.2.200)"
printf '203.0.113.61\n203.0.113.62\n' > "$FEED/ops.txt"; bash "$T/na-blocklist-update" mgmt
check "следующее обновление: убранное ушло (и v6 тоже), новое появилось" "нет/да/да/нет" "$(in4 mgmt_blocklist_v4 203.0.113.60)/$(in4 mgmt_blocklist_v4 203.0.113.61)/$(in4 mgmt_blocklist_v4 203.0.113.62)/$(nft get element inet na_filter mgmt_blocklist_v6 '{ 2a00:2000::5 }' >/dev/null 2>&1 && echo да || echo нет)"

echo "== fleet-sync и загрузка копий на буте =="
printf '203.0.113.31\n203.0.113.32\n203.0.113.33\n2001:db8::31\n2001:0db8::31\n' > "$FEED/nodes.txt"
printf 'REMNAWAVE_NODES_URL=https://panel.example.com/nodes.txt\n' > "$T/conf/fleet.env"
bash "$T/na-fleet-sync"
check "список нод принят" "да/да" "$(in4 na_fleet_v4 203.0.113.32)/$(nft get element inet na_filter na_fleet_v6 '{ 2001:db8::31 }' >/dev/null 2>&1 && echo да || echo нет)"
nft -f "$T/conf/na_filter.nft"
check "перезагрузка таблицы опустошила наборы (контроль)" "нет/нет" "$(in4 na_fleet_v4 203.0.113.32)/$(in4 blocklist_v4 198.51.100.77)"
rc=0; nft -f "$T/state/fleet.nft" || rc=$?; nft -f "$T/state/blocklist.nft" || rc=$?; nft -f "$T/state/mgmt_blocklist.nft" || rc=$?
check "копии с диска грузятся (это делает na-firewall.service)" "0|да/да/да" "$rc|$(in4 na_fleet_v4 203.0.113.32)/$(in4 blocklist_v4 198.51.100.77)/$(in4 mgmt_blocklist_v4 203.0.113.62)"
printf '203.0.113.32\n203.0.113.33\n203.0.113.34\n' > "$FEED/nodes.txt"; bash "$T/na-fleet-sync"
check "следующий синк: добавленная нода есть, убранной нет" "да/да/нет" "$(in4 na_fleet_v4 203.0.113.34)/$(in4 na_fleet_v4 203.0.113.32)/$(in4 na_fleet_v4 203.0.113.31)"
rm -f "$FEED/nodes.txt"; nft -f "$T/conf/na_filter.nft"
bash "$T/na-fleet-sync"
check "панель лежит, наборы пусты → подняты из копии" да "$(in4 na_fleet_v4 203.0.113.33)"

echo
echo "  прогон: $PASS ok, $FAIL fail"
[[ "$FAIL" -eq 0 ]] || { echo "LISTS-NFT: FAIL"; exit 1; }
echo "LISTS-NFT: OK (правка whitelist, блок-листы и копии списков работают на этом nft)"
