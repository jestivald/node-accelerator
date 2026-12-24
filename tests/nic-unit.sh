#!/usr/bin/env bash
#
# nic-unit.sh — ИСПОЛНЯЕТ сгенерированный /usr/local/sbin/na-nic-setup и секцию 6 optimize.sh
# (юнит, снимок, qdisc) в песочнице против стабов ethtool/ip/tc с состоянием.
#
# Что стережём (v4.4):
#   1. TSO/SG не включаются силой: на Realtek r8169 драйвер держит их выключенными (с ними
#      карта зависает — «NETDEV WATCHDOG», боевой дедик терял сеть), и включённое прошлыми
#      версиями снимается; на остальных картах решение драйвера не трогаем; NA_TSO — явный выбор;
#   2. кольца — до min(4096, максимум карты), одной командой, никогда не вниз и не повторно
#      (`-G rx 4096 tx 4096` карта с меньшим максимумом отвергала целиком);
#   3. настроенная карта на ре-ране не трогается вовсе (смена колец роняет линк);
#   4. переименованный интерфейс → автодетект; нет интерфейса → exit 1, а не «зелёный» юнит;
#   5. юнит перезапускается на каждом прогоне, снимок исходных значений — только на первом;
#   6. qdisc на живом интерфейсе меняется на ходу, но заданный руками (handle ≠ 0:) — нет.
#
# Не требует root/сети/systemd. Запуск: bash tests/nic-unit.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap '[ -n "${KEEP:-}" ] || rm -rf "${T:?}"' EXIT
export NA_T="$T"
SYS="$T/sys/class/net"
mkdir -p "$T/bin" "$SYS" "$T/state" "$T/units" "$T/sbin"

pick_bash() {
    local c
    for c in bash /opt/homebrew/bin/bash /usr/local/bin/bash; do
        command -v "$c" >/dev/null 2>&1 || continue
        if "$c" -c 'set -u; a=(); : "${a[@]}"' 2>/dev/null; then command -v "$c"; return 0; fi
    done
    return 1
}
WBASH="$(pick_bash)" || { echo "[x] не нашёл bash ≥ 4.4"; exit 1; }

PASS=0; FAIL=0
check() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1: ожидалось [$2], получено [$3]"; fi; }
has()   { if grep -qF -- "$2" "$3" 2>/dev/null; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1: нет [$2] в $3"; fi; }
hasnt() { if grep -qF -- "$2" "$3" 2>/dev/null; then FAIL=$((FAIL+1)); echo "  FAIL $1: есть [$2]"; else PASS=$((PASS+1)); echo "  ok   $1"; fi; }

# ── Стабы ───────────────────────────────────────────────────────────────────────
# ethtool с состоянием: $T/nic/<if>/{ring,feat}. ring: «rxcur rxmax txcur txmax»; feat:
# «имя<TAB>on|off[ [fixed]]». -G выше максимума отвергается целиком, как настоящим драйвером;
# sg off гасит и tso, как ядро.
cat > "$T/bin/ethtool" <<'ET'
#!/usr/bin/env bash
op="$1"; n="$2"; shift 2; d="$NA_T/nic/$n"
[ -d "$d" ] || { echo "netlink error: No such device" >&2; exit 1; }
case "$op" in
  -g) [ -s "$d/ring" ] || { echo "netlink error: Operation not supported" >&2; exit 95; }
      read -r rc rm tc tm < "$d/ring"
      printf 'Ring parameters for %s:\nPre-set maximums:\nRX:\t\t\t%s\nRX Mini:\t\tn/a\nRX Jumbo:\t\tn/a\nTX:\t\t\t%s\nCurrent hardware settings:\nRX:\t\t\t%s\nRX Mini:\t\tn/a\nRX Jumbo:\t\tn/a\nTX:\t\t\t%s\n' "$n" "$rm" "$tm" "$rc" "$tc" ;;
  -G) echo "-G $n $*" >> "$NA_T/calls"; read -r rc rm tc tm < "$d/ring"
      while [ $# -ge 2 ]; do
          if [ "$1" = rx ]; then [ "$2" -le "$rm" ] || exit 1; rc="$2"; else [ "$2" -le "$tm" ] || exit 1; tc="$2"; fi; shift 2
      done; echo "$rc $rm $tc $tm" > "$d/ring" ;;
  -k) echo "Features for $n:"; awk -F'\t' '{print $1 ": " $2}' "$d/feat" ;;
  -K) echo "-K $n $*" >> "$NA_T/calls"
      while [ $# -ge 2 ]; do
          case "$1" in tso) f=tcp-segmentation-offload ;; sg) f=scatter-gather ;; gro) f=generic-receive-offload ;; lro) f=large-receive-offload ;; gso) f=generic-segmentation-offload ;; *) exit 1 ;; esac
          grep -q "^$f	.*fixed" "$d/feat" && exit 1
          # как ядро: TSO без SG остаётся выключенным, а команда при этом «успешна»
          if [ "$1 $2" = "tso on" ] && grep -q '^scatter-gather	off' "$d/feat"; then shift 2; continue; fi
          awk -F'\t' -v OFS='\t' -v f="$f" -v v="$2" '$1 == f { $2 = v } f == "scatter-gather" && v == "off" && ($1 == "tcp-segmentation-offload" || $1 == "generic-segmentation-offload") { $2 = "off" } { print }' "$d/feat" > "$d/feat.n" && mv "$d/feat.n" "$d/feat"
          shift 2
      done ;;
  *) exit 1 ;;
esac
ET
cat > "$T/bin/ip" <<'IP'
#!/usr/bin/env bash
case "$*" in
  *"-4 route show default"*) [ -z "${ROUTE4:-}" ] || echo "default via 10.0.0.1 dev $ROUTE4 proto static" ;;
  *"-6 route show default"*) [ -z "${ROUTE6:-}" ] || echo "default via fe80::1 dev $ROUTE6 proto ra" ;;
  "link set dev "*) echo "ip $*" >> "$NA_T/calls"; echo "$6" > "$NA_T/sys/class/net/$4/tx_queue_len" ;;
esac
IP
printf '#!/bin/sh\nexit 0\n' > "$T/bin/sleep"
cat > "$T/bin/systemctl" <<'SC'
#!/usr/bin/env bash
echo "systemctl $*" >> "$NA_T/calls"
# «перезапуск» юнита исполняет ExecStart, как systemd
if [ "$1 $2" = "restart na-nic-tune.service" ]; then
    e="$(sed -n 's/^Environment=//p' "$NA_T/units/na-nic-tune.service")"; x="$(sed -n 's/^ExecStart=//p' "$NA_T/units/na-nic-tune.service")"
    env "$e" $x > /dev/null 2>&1
fi
SC
# tc с состоянием: $T/qdisc — вывод `tc qdisc show`; replace/del переписывают его так, как ядро
cat > "$T/bin/tc" <<'TC'
#!/usr/bin/env bash
q="$NA_T/qdisc"; def="$(cat "$NA_T/default_qdisc" 2>/dev/null || echo fq)"
case "$1 $2" in
  "qdisc show") cat "$q" ;;
  "qdisc replace") echo "tc $*" >> "$NA_T/calls"; [ -z "${NA_TEST_TC_FAIL:-}" ] || exit 2
      if [ "${!#}" = mq ]; then printf 'qdisc mq 1: root\nqdisc %s 0: parent 1:2\nqdisc %s 0: parent 1:1\n' "$def" "$def" > "$q"; else echo "qdisc ${!#} 1: root refcnt 2" > "$q"; fi ;;
  "qdisc del") echo "tc $*" >> "$NA_T/calls"
      if grep -q '^qdisc mq' "$q"; then printf 'qdisc mq 0: root\nqdisc %s 0: parent :2\nqdisc %s 0: parent :1\n' "$def" "$def" > "$q"; else echo "qdisc $def 0: root refcnt 2" > "$q"; fi ;;
esac
TC
chmod +x "$T/bin"/*
export PATH="$T/bin:$PATH"

HELPER="$T/sbin/na-nic-setup"
awk "/^cat > \/usr\/local\/sbin\/na-nic-setup <<'NICS'\$/{f=1;next} /^NICS\$/{f=0} f" "$REPO_ROOT/scripts/optimize.sh" \
    | sed -e "s#/sys/class/net#$SYS#g" > "$HELPER"
[ -s "$HELPER" ] || { echo "[x] не смог извлечь na-nic-setup из optimize.sh"; exit 1; }
chmod +x "$HELPER"

# drop <if> — убрать карту из песочницы; mk <if> <драйвер> <rxcur rxmax txcur txmax | -> <tso> <sg> [gro] [lro]
drop() { rm -rf "${SYS:?}/${1:?}" "${T:?}/nic/${1:?}"; }
mk() {
    drop "$1"; mkdir -p "$SYS/$1/device" "$T/nic/$1"
    ln -s "../../bus/pci/drivers/$2" "$SYS/$1/device/driver"
    echo 1000 > "$SYS/$1/tx_queue_len"
    if [ "$3" = - ]; then : > "$T/nic/$1/ring"; else echo "$3" > "$T/nic/$1/ring"; fi
    printf 'scatter-gather\t%s\ntcp-segmentation-offload\t%s\ngeneric-segmentation-offload\ton\ngeneric-receive-offload\t%s\nlarge-receive-offload\t%s\n' \
        "$5" "$4" "${6:-on}" "${7:-off [fixed]}" > "$T/nic/$1/feat"
    : > "$T/calls"
}
run() { rc=0; "$WBASH" "$HELPER" "$@" > "$T/out" 2> "$T/err" || rc=$?; }
ring() { cat "$T/nic/$1/ring"; }
ft()   { awk -F'\t' -v f="$2" '$1 == f {print $2}' "$T/nic/$1/feat"; }

echo "== 1. Realtek r8169: TSO/SG остаются выключенными, включённое прежними версиями — снимается =="
mk eth0 r8169 - off off; run eth0
check "драйвер держит TSO выключенным — не включаем" off "$(ft eth0 tcp-segmentation-offload)"
check "ни одного ethtool -K … on" 0 "$(grep -c -- '-K.* on' "$T/calls" || true)"
mk eth0 r8169 - on on; run eth0
check "TSO, включённый до v4.4, выключен" off "$(ft eth0 tcp-segmentation-offload)"
check "SG тоже (дефолт драйвера)" off "$(ft eth0 scatter-gather)"
check "rc=0" 0 "$rc"
has "маркер с фактами: драйвер и tso=off" "driver=r8169 ring=н/д gro=on tso=off" "$T/out"
# default route на мосту: карта Realtek под ним — не «основной интерфейс», но зависает так же
mk eth0 r8169 - on on; mkdir -p "$SYS/br0" "$T/nic/br0"; echo 1000 > "$SYS/br0/tx_queue_len"; : > "$T/nic/br0/ring"
printf 'tcp-segmentation-offload\ton\ngeneric-receive-offload\ton\n' > "$T/nic/br0/feat"
run br0
check "r8169 под мостом: TSO и SG выключены на самой карте" "off off" "$(ft eth0 tcp-segmentation-offload) $(ft eth0 scatter-gather)"
has "…и карта названа" "na-nic: r8169 eth0 tso=off sg=off" "$T/out"
drop br0

echo "== 2. прочие карты: решение драйвера не трогаем =="
mk eth0 ixgbe "512 4096 512 4096" on on; run eth0
check "TSO остался как был" on "$(ft eth0 tcp-segmentation-offload)"
hasnt "ethtool -K tso не звали" "tso" "$T/calls"
mk eth0 e1000e "256 4096 256 4096" on on; NA_TSO=off run eth0
check "NA_TSO=off — выключен явно" off "$(ft eth0 tcp-segmentation-offload)"
mk eth0 r8169 - off off; NA_TSO=on run eth0
check "NA_TSO=on — выбор оператора сильнее (и на r8169), SG включается вместе с ним" "on on" "$(ft eth0 tcp-segmentation-offload) $(ft eth0 scatter-gather)"
mk eth0 ixgbe "4096 4096 4096 4096" on on off on; run eth0
check "GRO включается" on "$(ft eth0 generic-receive-offload)"
check "LRO выключается" off "$(ft eth0 large-receive-offload)"
mk eth0 virtio_net "1024 1024 1024 1024" on on on "off [fixed]"; run eth0
hasnt "[fixed] не дёргаем" "lro" "$T/calls"

echo "== 3. кольца: до min(4096, максимум), одной командой, не вниз и не повторно =="
mk eth0 ena "1024 8192 512 1024" on on; run eth0
check "ena: rx → 4096, tx → максимум 1024" "4096 8192 1024 1024" "$(ring eth0)"
check "одна команда -G" 1 "$(grep -c -- '^-G' "$T/calls")"
mk eth0 tg3 "200 2047 511 511" on on; run eth0
check "tg3: rx → 2047, tx уже на максимуме" "2047 2047 511 511" "$(ring eth0)"
mk eth0 mlx5_core "8192 8192 8192 8192" on on; run eth0
check "больше 4096 — не опускаем" "8192 8192 8192 8192" "$(ring eth0)"
hasnt "-G не звали" "-G" "$T/calls"
mk eth0 hv_netvsc "9709 18811 170 2560" on on; run eth0
hasnt "hv_netvsc: буферы гипервизора не трогаем" "-G" "$T/calls"
mk eth0 ixgbe "512 4096 512 4096" on on; run eth0; : > "$T/calls"; run eth0
check "повторный прогон карту не трогает" "" "$(cat "$T/calls")"
check "txqueuelen выставлен" 10000 "$(cat "$SYS/eth0/tx_queue_len")"

echo "== 4. переименование и отсутствие интерфейса =="
drop eth0; mk ens18 virtio_net "256 256 256 256" on on; ROUTE4=ens18 run eth0
check "eth0 пропал → автодетект ens18" 0 "$rc"
has "настроен ens18" "NIC=ens18" "$T/out"
ROUTE4="" ROUTE6=ens18 run ""
has "нода без IPv4: интерфейс по v6-маршруту" "NIC=ens18" "$T/out"
ROUTE4="" ROUTE6="" run eth0
check "интерфейса нет → exit 1 (юнит failed, а не зелёный)" 1 "$rc"

echo "== 5. секция optimize: юнит, снимок, qdisc =="
awk '/^# ─── 6\. NIC tuning/{f=1} /^# ─── 6b\./{f=0} f' "$REPO_ROOT/scripts/optimize.sh" \
    | sed -e "s#/etc/systemd/system/#$T/units/#g" -e "s#/usr/local/sbin/#$T/sbin/#g" -e "s#/sys/class/net#$SYS#g" -e "s#/etc/udev/rules.d/#$T/udev/#g" > "$T/sec.sh"
RULE="$T/udev/95-na-r8169.rules"
[ -s "$T/sec.sh" ] || { echo "[x] не смог извлечь секцию 6"; exit 1; }
cat > "$T/wrap.sh" <<WRAP
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
STATE_DIR="$T/state"; NIC="\${NIC-eth0}"; QDISC="\${QDISC:-fq}"
nic_driver() { basename "\$(readlink "$SYS/\$1/device/driver")"; }
. "$T/sec.sh"
WRAP
sec() { rc=0; "$WBASH" "$T/wrap.sh" > "$T/out" 2>&1 || rc=$?; }
drop ens18; mk eth0 r8169 - off off
echo "qdisc fq_codel 0: root refcnt 2 limit 10240p" > "$T/qdisc"
sec
check "секция отработала" 0 "$rc"
has "юнит зовёт хелпер с именем карты" "ExecStart=$T/sbin/na-nic-setup eth0" "$T/units/na-nic-tune.service"
hasnt "в юните нет безусловного ethtool" "ethtool" "$T/units/na-nic-tune.service"
has "юнит перезапускается при каждом прогоне" "systemctl restart na-nic-tune.service" "$T/calls"
has "снимок: исходный txqueuelen" "txqueuelen	1000" "$T/state/nic-orig.tsv"
has "снимок: исходный TSO" "tcp-segmentation-offload	off" "$T/state/nic-orig.tsv"
hasnt "снимок: [fixed] не пишем" "large-receive-offload" "$T/state/nic-orig.tsv"
has "про r8169 сказано вслух" "Realtek r8169 (eth0): TSO/SG выключены" "$T/out"
# ядро 6.13+ включает TSO само при каждом появлении карты: юнит срабатывает позже, а после отката его нет
has "r8169: закреплено правилом udev" 'DRIVERS=="r8169", RUN+="/usr/sbin/ethtool -K $name tso off sg off"' "$RULE"
NA_TSO=on sec; check "NA_TSO=on — правило снято" no "$([ -e "$RULE" ] && echo yes || echo no)"
sec; check "снова auto — правило вернулось" yes "$([ -e "$RULE" ] && echo yes || echo no)"
echo "qdisc fq 0: root refcnt 2" > "$T/qdisc"
drop eth0; mk eth0 ixgbe "4096 4096 4096 4096" on on; sec
check "карты Realtek нет — правило не нужно" no "$([ -e "$RULE" ] && echo yes || echo no)"
drop eth0; mk eth0 e1000e "4096 4096 4096 4096" on on
printf '[Service]\nExecStart=/bin/sh -c "ethtool -K eth0 gro on gso on tso on"\n' > "$T/units/na-nic-tune.service"; sec
has "e1000e после прежней версии: TSO мог включить наш же юнит — сказано" "eth0 (e1000e): TSO мог включить na-nic-tune прежней версии" "$T/out"
sec; hasnt "…один раз, а не на каждом прогоне" "прежней версии" "$T/out"
rm -f "$T/state/nic-orig.tsv" "$T/units/na-nic-tune.service"; drop eth0; mk eth0 r8169 - off off
echo "qdisc fq_codel 0: root refcnt 2 limit 10240p" > "$T/qdisc"; sec
has "qdisc сменён на ходу" "qdisc на eth0: fq — применён на ходу" "$T/out"
check "остался дефолтный handle 0: (как после ребута)" "qdisc fq 0: root refcnt 2" "$(cat "$T/qdisc")"
cp "$T/state/nic-orig.tsv" "$T/snap1"; : > "$T/calls"; sec
check "ре-ран снимок не переписывает" "$(cat "$T/snap1")" "$(cat "$T/state/nic-orig.tsv")"
hasnt "ре-ран qdisc не трогает" "tc qdisc replace" "$T/calls"
printf 'qdisc mq 0: root\nqdisc fq_codel 0: parent :2\nqdisc fq_codel 0: parent :1\n' > "$T/qdisc"; sec
has "mq: дочерние стали fq" "qdisc на eth0: mq (fq) — применён на ходу" "$T/out"
# clsact/ingress — точки для фильтров: igb с ними давал «fq,clsact» — корень менялся на каждом прогоне
printf 'qdisc mq 0: root\nqdisc fq 0: parent :2\nqdisc fq 0: parent :1\nqdisc clsact ffff: parent ffff:fff1\n' > "$T/qdisc"; : > "$T/calls"; sec
has "clsact рядом с mq не мешает" "qdisc на eth0: mq (fq)" "$T/out"
hasnt "…и корень не трогаем" "tc qdisc replace" "$T/calls"
echo "qdisc cake 8001: root refcnt 2 bandwidth 500Mbit" > "$T/qdisc"; : > "$T/calls"; sec
has "ручной шейпер назван" "qdisc на eth0: cake (8001:) задан вручную — не трогаю" "$T/out"
check "и не тронут" "qdisc cake 8001: root refcnt 2 bandwidth 500Mbit" "$(cat "$T/qdisc")"
echo "qdisc pfifo_fast 0: root refcnt 2 bands 3" > "$T/qdisc"; NA_TEST_TC_FAIL=1 sec
check "tc отказал — прогон жив" 0 "$rc"
has "tc отказал — честный warn" "встанет после ребута" "$T/out"
rm -f "$T/state/nic-orig.tsv"; sec
check "апгрейд (юнит уже был): снимок «исходных» с наших значений не делаем" no "$([ -e "$T/state/nic-orig.tsv" ] && echo yes || echo no)"
NA_TSO=maybe sec; has "кривой NA_TSO — предупреждение" "ожидается on|off|auto" "$T/out"
NA_TSO=auto sec; check "NA_TSO=auto — снова решает драйвер" 1 "$(grep -cx 'Environment=NA_TSO=' "$T/units/na-nic-tune.service")"
NA_TSO=off sec; has "NA_TSO доезжает в юнит" "Environment=NA_TSO=off" "$T/units/na-nic-tune.service"

echo
echo "итого: ok=$PASS fail=$FAIL"
if [[ "$FAIL" -eq 0 ]]; then echo "NIC-UNIT: OK"; else echo "NIC-UNIT: FAIL"; exit 1; fi
