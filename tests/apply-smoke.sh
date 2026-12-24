#!/usr/bin/env bash
#
# apply-smoke.sh — гоняет ПОЛНЫЙ apply-path protect.sh (DRY_RUN=0) под `set -u`
# со стабами вместо реальных nft/systemctl/apt/curl и с перенаправлением системных
# путей в /tmp. Ловит класс багов, который НЕ виден ни в `bash -n`, ни в shellcheck,
# ни в DRY_RUN-смоуке: unbound-переменные (set -u) в ветках, исполняемых только при
# реальном применении (установка модулей fleet/blocklists/ctguard, маркер, save_conf).
# Пример пойманного: $LIVE_FLOOR вместо $NA_CTG_LIVE_FLOOR в ctguard-сообщении.
#
# Не требует root/nft/systemd — переносим (CI и локально). Запуск: bash tests/apply-smoke.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/sys" "$T/sbin" "$T/modload" "$T/conf" "$T/state" "$T/backup" "$T/sysctl.d" "$T/run"
cp -r "$REPO_ROOT/scripts" "$T/scripts"

# Перенаправляем хардкод-системные пути на писабельные /tmp (portable sed: без -i). nft — тоже:
# сгенерированный откат зовёт его полным путём, и набор, запущенный от root на живой ноде, снял бы
# с неё настоящую таблицу.
P="$T/scripts/protect.sh"
sed -e "s#/etc/systemd/system/#$T/sys/#g" \
    -e "s#/usr/local/sbin/#$T/sbin/#g" \
    -e "s#/etc/modules-load.d/#$T/modload/#g" \
    -e "s#/etc/sysctl.d/#$T/sysctl.d/#g" \
    -e "s#/var/lib/node-accelerator#$T/state#g" \
    -e "s#/run/systemd/system/#$T/run/systemd/system/#g" -e "s#/run/na-fw-safety#$T/run/na-fw-safety#g" \
    -e "s#/usr/sbin/nft#$T/bin/nft#g" \
    "$P" > "$P.tmp" && mv "$P.tmp" "$P"

# Стаб-бинари (no-op) в PATH.
for c in systemctl nft sysctl conntrack sleep; do
    printf '#!/bin/sh\nexit 0\n' > "$T/bin/$c"; chmod +x "$T/bin/$c"
done
# …но запасной таймер сейфти (sleep SAFETY_DELAY) срабатывать мгновенно не должен
printf '#!/bin/sh\n[ "$1" = 300 ] && exec /bin/sleep 5\nexit 0\n' > "$T/bin/sleep"
# systemd-run и modprobe пишут, с чем их звали
for c in systemd-run modprobe; do
    printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s/%s.log"\nexit 0\n' "$T" "$c" > "$T/bin/$c"; chmod +x "$T/bin/$c"
done
# Стаб systemctl пишет журнал вызовов: protect включает СВОЙ na-firewall.service и не
# трогает дистрибутивный nftables.service (его stop/restart/reload = flush ruleset).
export NA_TEST_SYSTEMCTL_LOG="$T/systemctl.log"
cat > "$T/bin/systemctl" <<'SYSTEMCTL'
#!/bin/sh
printf '%s\n' "$*" >> "$NA_TEST_SYSTEMCTL_LOG"
# таймер сейфти — с памятью: взведён с restart до stop; NA_TEST_SAFETY_REFUSE=1 — systemd его не взял
case "$*" in
    "show -p ActiveEnterTimestampMonotonic --value na-fw-safety.timer") echo "${NA_TEST_T0:-}" ;;
    "show -p UserspaceTimestampMonotonic --value") echo "${NA_TEST_U0:-}" ;;
    "restart na-fw-safety.timer") [ "${NA_TEST_SAFETY_REFUSE:-0}" = 1 ] && exit 1
        [ -e "${NA_TEST_DL:-/nonexistent}" ] && echo 'СТАРЫЙ СРОК НА МЕСТЕ' >> "$NA_TEST_SYSTEMCTL_LOG"
        : > "$NA_TEST_SYSTEMCTL_LOG.armed" ;;
    "stop na-fw-safety.timer") rm -f "$NA_TEST_SYSTEMCTL_LOG.armed" ;;
    "is-active --quiet na-fw-safety.timer") [ "${NA_TEST_SAFETY_ACTIVE:-0}" = 1 ] || [ -e "$NA_TEST_SYSTEMCTL_LOG.armed" ] && exit 0; exit 3 ;;
    # идёт откат: «активен» NA_TEST_REVERT_TICKS опросов подряд
    "is-active --quiet na-fw-safety.service")
        n="$(cat "$NA_TEST_SYSTEMCTL_LOG.ticks" 2>/dev/null || echo 0)"; [ "$n" -lt "${NA_TEST_REVERT_TICKS:-0}" ] || exit 3
        echo $((n+1)) > "$NA_TEST_SYSTEMCTL_LOG.ticks" ;;
    "is-enabled na-firewall.service") [ "${NA_TEST_FW_ENABLED:-0}" = 1 ] && echo enabled || { echo disabled; exit 1; } ;;
    "list-jobs --no-legend") [ -z "${NA_TEST_JOBS:-}" ] || echo "$NA_TEST_JOBS" ;;
    "is-system-running") echo "${NA_TEST_SYS_STATE:-running}" ;;
esac
exit 0
SYSTEMCTL
# curl падает → сетевые fetch (crowdsec/blocklist/fleet) деградируют мягко, не висят.
printf '#!/bin/sh\nexit 1\n' > "$T/bin/curl"; chmod +x "$T/bin/curl"
# docker падает → детект node-порта детерминированно идёт по .env/ss-веткам
# (на CI-раннере/маке живой docker дал бы недетерминизм).
printf '#!/bin/sh\nexit 1\n' > "$T/bin/docker"; chmod +x "$T/bin/docker"
# ss: harvest established-пиров node-порта видит «панель» 198.51.100.7 (TEST-NET-2),
# остальные вызовы (детект listening и т.п.) — пусто.
cat > "$T/bin/ss" <<'SS'
#!/bin/sh
case "$*" in
    *established*) echo 'ESTAB 0 0 10.0.0.5:3000 198.51.100.7:41234';;
esac
exit 0
SS
chmod +x "$T/bin/ss"
# cscli намеренно НЕ стабим → CrowdSec-тело пропускается (его хардкод-пути не трогаем).

# Сессия того, кто гоняет тесты, не должна попадать в правила: по SSH-терминалу протекали
# SSH_CONNECTION/SSH_CLIENT (в т.ч. из environ предков), и порт 22 вставал рядом с заданным.
unset SSH_CONNECTION SSH_CLIENT SSH_TTY
# Глушим root/os/iface-детекты и переносим CONF_DIR/STATE_DIR.
cat >> "$T/scripts/lib/common.sh" <<STUB
require_root(){ :; }
detect_os(){ OS_ID=debian; OS_VER=12; OS_CODENAME=bookworm; }
default_iface(){ echo eth0; }
detect_ssh_port(){ echo 22; }
ssh_client_ip(){ echo "203.0.113.9"; }
ssh_conn_env(){ [ -n "\${SSH_CONNECTION:-}" ] && printf '%s' "\$SSH_CONNECTION"; }
apt_install(){ echo "\$*" >> "$T/apt.log"; }
backup_dir(){ echo "$T/backup"; }
CONF_DIR="$T/conf"
STATE_DIR="$T/state"
STUB

export PATH="$T/bin:$PATH"
LOG="$T/apply.log"

# Полный apply со ВСЕМИ v3.0-модулями включёнными (CrowdSec off — его пути хардкод).
set +e
ENABLE_BLOCKLISTS=1 BLOCK_TOR=1 ENABLE_BANONCE=1 ENABLE_CTGUARD=1 NA_CTG_ENFORCE=0 \
  FLEET_SYNC=1 REMNAWAVE_URL=https://panel.example.com REMNAWAVE_TOKEN=tok \
  WHITELIST="1.2.3.4,2001:db8::1" NODE_PORT_WHITELIST_ONLY=1 ENABLE_CROWDSEC=0 \
  ENABLE_SYNPROXY=1 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
  bash "$T/scripts/protect.sh" >"$LOG" 2>&1
rc=$?
set -e

fail=0
grep -qx 'enable na-firewall.service' "$NA_TEST_SYSTEMCTL_LOG" \
    || { echo "[x] protect не включил свой na-firewall.service"; fail=1; }
if grep -Eq '^(enable|start|restart|reload|stop|disable|mask)( [^ ]+)* nftables(\.service)?( |$)' "$NA_TEST_SYSTEMCTL_LOG"; then
    echo "[x] protect тронул чужой nftables.service (риск flush ruleset)"
    fail=1
fi
if [ "$rc" -ne 0 ]; then echo "[x] apply упал (exit $rc)"; fail=1; fi
if grep -qiE 'unbound variable|bad substitution' "$LOG"; then echo "[x] найдена unbound-переменная:"; grep -iE 'unbound variable|bad substitution' "$LOG"; fail=1; fi
# ключевые блоки должны были отработать
for marker in 'fleet-sync включён' 'блоклисты включены' 'ctguard в OBSERVE' 'Готово'; do
    grep -qF "$marker" "$LOG" || { echo "[x] не достигнут блок: '$marker'"; fail=1; }
done
# артефакты на месте
for f in conf/protect.conf conf/ctguard.conf conf/fleet.env sbin/na-fleet-sync sbin/na-blocklist-update sbin/na-ctguard; do
    [ -e "$T/$f" ] || { echo "[x] не создан артефакт: $f"; fail=1; }
done
# strict (дефолт): policy drop, анти-скан и node-port правила на месте, fw_mode в маркере
NFTF="$T/conf/na_filter.nft"
grep -q 'hook input priority filter; policy drop;' "$NFTF" || { echo "[x] strict: нет policy drop на input"; fail=1; }
grep -q 'ANTI-SCAN' "$NFTF" || { echo "[x] strict: нет анти-скан правил"; fail=1; }
# NODE_PORT не задан, детект пуст (docker/ss стабы) → фолбэк на ОБА известных дефолта
grep -q 'tcp dport { 2222, 3000 } ct state new counter name c_nodeport drop' "$NFTF" || { echo "[x] strict: нет node-port правил на фолбэк 2222,3000"; fail=1; }
grep -q 'set na_nodeport_wl_v4' "$NFTF" || { echo "[x] strict: нет сета na_nodeport_wl_v4 (пожарный допуск панели)"; fail=1; }
grep -q '^node_port=2222,3000$' "$T/state/protect.installed" || { echo "[x] strict: node_port=2222,3000 не в маркере"; fail=1; }
# wl-only задан ЯВНО → авто-допуск пиров выключен: warn с их списком, элементов в сете нет
grep -q '198.51.100.7' "$NFTF" && { echo "[x] strict: пир НЕ должен попадать в сет при явном NODE_PORT_WHITELIST_ONLY=1"; fail=1; }
grep -qF 'node-port сейчас держат коннект: 198.51.100.7' "$LOG" || { echo "[x] strict: нет warn со списком established-пиров node-порта"; fail=1; }
grep -q '^fw_mode=strict$' "$T/state/protect.installed" || { echo "[x] strict: fw_mode=strict не в маркере"; fail=1; }
grep -qE '(@osyn|meter occ|@oudp)' "$NFTF" && { echo "[x] strict: generic open-лимитеры не должны ставиться (ruleset должен быть идентичен прежнему)"; fail=1; }
# v4.1.3: per-IP лимитеры — объявленные наборы С timeout, правило «превысил → drop»
grep -q 'set syn4_443 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 60s; }' "$NFTF" \
    || { echo "[x] strict: набор syn4_443 без timeout (записи копятся до ребута → полный набор режет новых клиентов)"; fail=1; }
grep -q 'set ssh4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 600s; }' "$NFTF" \
    || { echo "[x] strict: набор ssh4 без timeout 600s (пол 10m)"; fail=1; }
# SSH на полном ssh4 НЕ открывается: известный адрес — accept, прочим — общий потолок
grep -q 'tcp dport { 22 } ct state new ip  saddr @ssh4 accept' "$NFTF" \
    || { echo "[x] strict: нет accept для адресов из ssh4"; fail=1; }
grep -q 'tcp dport { 22 } ct state new limit rate 30/minute burst 30 packets accept' "$NFTF" \
    || { echo "[x] strict: нет общего потолка SSH на полном наборе"; fail=1; }
# медленный rate → timeout растёт вместе с временем восстановления корзины
grep -q 'set ps4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 600s; }' "$NFTF" \
    || { echo "[x] strict: набор ps4 — ожидался timeout 600s (пол 10m)"; fail=1; }
grep -q 'update @syn4_443 { ip saddr limit rate over 200/second burst 400 packets } jump synflood_drop' "$NFTF" \
    || { echo "[x] strict: SYN-лимит не по схеме «превысил → drop»"; fail=1; }
if grep -qE 'meter [A-Za-z0-9_]+ \{ ip6? saddr limit' "$NFTF"; then
    echo "[x] strict: остался meter с limit без timeout:"; grep -nE 'meter [A-Za-z0-9_]+ \{ ip6? saddr limit' "$NFTF"; fail=1
fi
for st in ps4 psc4 icmp4 udp4_443; do
    grep -q "set $st { type ipv4_addr; size 65535; flags dynamic,timeout;" "$NFTF" || { echo "[x] strict: нет набора $st с timeout"; fail=1; }
done
grep -q 'chain ssh_flood {' "$NFTF" || { echo "[x] strict: нет цепочки ssh_flood"; fail=1; }
# ── v4.2 ──
for c in c_synflood c_udpflood c_udp_amp c_portscan c_autoban c_blocklist c_mgmt_list c_bogon c_badflags c_nodeport c_catchall c_dnat_guard c_sshflood; do
    grep -q "counter $c { packets 0 bytes 0 }" "$NFTF" || { echo "[x] v4.2: не объявлен счётчик $c"; fail=1; }
done
grep -q 'ct status dnat ct state new jump dnat_guard' "$NFTF" || { echo "[x] v4.2: forward не ведёт новые DNAT-соединения в dnat_guard"; fail=1; }
grep -q 'chain dnat_guard {' "$NFTF" || { echo "[x] v4.2: нет цепочки dnat_guard"; fail=1; }
grep -q 'udp sport { 17, 19, 53, 123, 389, 1900, 11211 } udp dport' "$NFTF" || { echo "[x] v4.2: нет анти-амплификации UDP"; fail=1; }
grep -q 'ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept' "$NFTF" || { echo "[x] v4.2: DHCPv6-ответы не пропускаются"; fail=1; }
grep -q '::1/128, ::ffff:0:0/96' "$NFTF" || { echo "[x] v4.2: :: (DAD) всё ещё в bogon_v6"; fail=1; }
grep -q 'update @sshs4 {' "$NFTF" || { echo "[x] v4.2: SSH ban-once без порога эскалации sshs4"; fail=1; }
# SYNPROXY — ДО invalid-drop (иначе третий ACK рукопожатия съедается раньше synproxy)
_sp=$(grep -n 'synproxy mss' "$NFTF" | head -1 | cut -d: -f1); _inv=$(grep -n 'ct state invalid drop' "$NFTF" | head -1 | cut -d: -f1)
[ -n "$_sp" ] && [ -n "$_inv" ] && [ "$_sp" -lt "$_inv" ] || { echo "[x] v4.2: synproxy стоит не до ct state invalid drop ($_sp vs $_inv)"; fail=1; }
grep -q 'net.netfilter.nf_conntrack_tcp_loose = 0' "$T/sysctl.d/99-na-synproxy.conf" 2>/dev/null || { echo "[x] v4.2: SYNPROXY без nf_conntrack_tcp_loose=0"; fail=1; }
grep -qE '^nft_sha256=[0-9a-f]{64}$' "$T/state/protect.installed" || { echo "[x] v4.2: нет nft_sha256 в маркере"; fail=1; }
[ "$(grep -E '^nft_sha256=' "$T/state/protect.installed" | cut -d= -f2)" = "$(sha256sum "$NFTF" 2>/dev/null | awk '{print $1}' || shasum -a 256 "$NFTF" | awk '{print $1}')" ] \
    || { echo "[x] v4.2: nft_sha256 не совпадает с файлом"; fail=1; }
grep -q '^dnat_guard=1$' "$T/state/protect.installed" || { echo "[x] v4.2: dnat_guard=1 не в маркере"; fail=1; }
[ -x "$T/sbin/na-fw" ] || { echo "[x] v4.2: не создан na-fw"; fail=1; }
# SSH_PORT из автодетекта (стаб: 22) в conf НЕ пишется — следующий прогон детектит заново
grep -q 'SSH_PORT' "$T/conf/protect.conf" && { echo "[x] v4.2: автодетект SSH_PORT персистится"; fail=1; }

# Сброс окружения между прогонами режимов
reset_t() {
    rm -rf "$T/sys" "$T/sbin" "$T/modload" "$T/conf" "$T/state"
    rm -f "$NA_TEST_SYSTEMCTL_LOG.armed"
    mkdir -p "$T/sys" "$T/sbin" "$T/modload" "$T/conf" "$T/state"
}

# ── FW_MODE=open: policy accept, без анти-скана/node-port, остальная защита на месте ──
reset_t
LOG2="$T/apply-open.log"
set +e
FW_MODE=open ENABLE_BANONCE=1 ENABLE_CROWDSEC=0 \
  REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
  bash "$T/scripts/protect.sh" >"$LOG2" 2>&1
rc=$?
set -e
if [ "$rc" -ne 0 ]; then echo "[x] FW_MODE=open: apply упал (exit $rc)"; tail -25 "$LOG2"; fail=1; fi
grep -qiE 'unbound variable|bad substitution' "$LOG2" && { echo "[x] open: unbound-переменная:"; grep -iE 'unbound variable|bad substitution' "$LOG2"; fail=1; }
grep -q 'hook input priority filter; policy accept;' "$NFTF" || { echo "[x] open: нет policy accept на input"; fail=1; }
grep -q 'counter accept' "$NFTF" || { echo "[x] open: нет catch-all accept"; fail=1; }
grep -q 'update @osyn4 { ip saddr limit rate over' "$NFTF" || { echo "[x] open: нет generic per-IP SYN-rate для неперечисленных портов"; fail=1; }
grep -q 'meter occ4'  "$NFTF" || { echo "[x] open: нет generic per-IP conn-limit для неперечисленных портов"; fail=1; }
grep -q 'update @oudp4 { ip saddr limit rate over' "$NFTF" || { echo "[x] open: нет generic per-IP UDP-rate для неперечисленных портов"; fail=1; }
grep -q 'set osyn4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 60s; }' "$NFTF" || { echo "[x] open: набор osyn4 без timeout"; fail=1; }
grep -q 'ANTI-SCAN' "$NFTF" && { echo "[x] open: анти-скан автобан не должен ставиться"; fail=1; }
grep -qE 'tcp dport \{ 2222|na_nodeport_wl' "$NFTF" && { echo "[x] open: node-port правила/сеты не должны ставиться"; fail=1; }
grep -q 'ssh-flood' "$NFTF" || { echo "[x] open: SSH-защита должна оставаться"; fail=1; }
grep -q 'bogon_v4' "$NFTF" || { echo "[x] open: анти-спуф должен оставаться"; fail=1; }
grep -q '^fw_mode=open$' "$T/state/protect.installed" || { echo "[x] open: fw_mode=open не в маркере"; fail=1; }

# ── FW_MODE=skip: файрвол не генерится, fleet/blocklists пропущены, ctguard работает ──
reset_t
LOG3="$T/apply-skip.log"
set +e
FW_MODE=skip ENABLE_BLOCKLISTS=1 ENABLE_CTGUARD=1 NA_CTG_ENFORCE=0 \
  FLEET_SYNC=1 REMNAWAVE_URL=https://panel.example.com REMNAWAVE_TOKEN=tok \
  ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
  bash "$T/scripts/protect.sh" >"$LOG3" 2>&1
rc=$?
set -e
if [ "$rc" -ne 0 ]; then echo "[x] FW_MODE=skip: прогон упал (exit $rc)"; tail -25 "$LOG3"; fail=1; fi
grep -qiE 'unbound variable|bad substitution' "$LOG3" && { echo "[x] skip: unbound-переменная:"; grep -iE 'unbound variable|bad substitution' "$LOG3"; fail=1; }
[ ! -e "$NFTF" ] || { echo "[x] skip: na_filter.nft не должен создаваться"; fail=1; }
[ ! -e "$T/sys/na-firewall.service" ] || { echo "[x] skip: na-firewall.service не должен создаваться"; fail=1; }
[ ! -e "$T/sbin/na-fleet-sync" ] || { echo "[x] skip: fleet-sync должен быть пропущен"; fail=1; }
[ ! -e "$T/sbin/na-blocklist-update" ] || { echo "[x] skip: блоклисты должны быть пропущены"; fail=1; }
[ -e "$T/sbin/na-ctguard" ] || { echo "[x] skip: ctguard независим от na_filter — должен ставиться"; fail=1; }
grep -qF 'Как закрыть порты самому' "$LOG3" || { echo "[x] skip: не напечатана инструкция по ручной блокировке"; fail=1; }
grep -qF 'Готово' "$LOG3" || { echo "[x] skip: прогон не дошёл до конца"; fail=1; }
grep -q '^fw_mode=skip$' "$T/state/protect.installed" || { echo "[x] skip: fw_mode=skip не в маркере"; fail=1; }

# ── NODE_PORT=auto: детект из .env node-агента + авто-допуск пиров панели ──────
# WHITELIST задан, wl-only НЕ задан явно → авто-вывод → NODE_PORT_AUTOWL=auto включается.
reset_t
printf 'NODE_PORT=3000\n' > "$T/remnanode.env"
LOG4="$T/apply-autodetect.log"
set +e
NA_REMNANODE_ENV="$T/remnanode.env" WHITELIST="1.2.3.4" ENABLE_CROWDSEC=0 \
  REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
  bash "$T/scripts/protect.sh" >"$LOG4" 2>&1
rc=$?
set -e
if [ "$rc" -ne 0 ]; then echo "[x] autodetect: apply упал (exit $rc)"; tail -25 "$LOG4"; fail=1; fi
grep -qiE 'unbound variable|bad substitution' "$LOG4" && { echo "[x] autodetect: unbound-переменная:"; grep -iE 'unbound variable|bad substitution' "$LOG4"; fail=1; }
grep -qF 'автодетект порта → 3000' "$LOG4" || { echo "[x] autodetect: нет лога про автодетект 3000"; fail=1; }
grep -q 'tcp dport { 3000 } ct state new counter name c_nodeport drop' "$NFTF" || { echo "[x] autodetect: нет wl-only правил на детект-порт 3000"; fail=1; }
grep -q 'dport { 2222' "$NFTF" && { echo "[x] autodetect: фолбэк 2222 не должен ставиться при удачном детекте"; fail=1; }
grep -q '198.51.100.7' "$NFTF" || { echo "[x] autodetect: established-пир панели не попал в na_nodeport_wl (авто-допуск)"; fail=1; }
grep -q '^node_port=3000$' "$T/state/protect.installed" || { echo "[x] autodetect: node_port=3000 не в маркере"; fail=1; }
grep -q 'NODE_PORT:=auto' "$T/conf/protect.conf" || { echo "[x] autodetect: intent NODE_PORT=auto не персистится"; fail=1; }
grep -q 'NODE_PORT_LAST:=3000' "$T/conf/protect.conf" || { echo "[x] autodetect: кэш NODE_PORT_LAST=3000 не персистится"; fail=1; }
grep -q 'NODE_PORT_PEERS:=198.51.100.7' "$T/conf/protect.conf" || { echo "[x] autodetect: пиры панели не персистятся"; fail=1; }

# ── Явный NODE_PORT=2222, а агент фактически на :3000 → правила на ОБА + warn ──
reset_t
LOG5="$T/apply-mismatch.log"
set +e
NA_REMNANODE_ENV="$T/remnanode.env" NODE_PORT=2222 ENABLE_CROWDSEC=0 \
  REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
  bash "$T/scripts/protect.sh" >"$LOG5" 2>&1
rc=$?
set -e
if [ "$rc" -ne 0 ]; then echo "[x] mismatch: apply упал (exit $rc)"; tail -25 "$LOG5"; fail=1; fi
grep -qF 'node-agent фактически слушает :3000' "$LOG5" || { echo "[x] mismatch: нет warn про расхождение явного порта с детектом"; fail=1; }
grep -q 'tcp dport { 2222, 3000 }' "$NFTF" || { echo "[x] mismatch: правила должны крыть ОБА порта (явный + детект)"; fail=1; }
grep -q '^node_port=2222,3000$' "$T/state/protect.installed" || { echo "[x] mismatch: node_port=2222,3000 не в маркере"; fail=1; }
grep -q 'NODE_PORT:=2222}' "$T/conf/protect.conf" || { echo "[x] mismatch: явный intent NODE_PORT=2222 не персистится"; fail=1; }

# ── CADDY_AUTH_API_TOKEN → fleet.env + X-Api-Key в na-fleet-sync ─────────────
reset_t
LOG6="$T/apply-caddy.log"
set +e
FLEET_SYNC=1 REMNAWAVE_URL=https://panel.example.com REMNAWAVE_TOKEN=tok \
  CADDY_AUTH_API_TOKEN=caddy-secret ENABLE_CROWDSEC=0 \
  REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
  bash "$T/scripts/protect.sh" >"$LOG6" 2>&1
rc=$?
set -e
if [ "$rc" -ne 0 ]; then echo "[x] caddy: apply упал (exit $rc)"; tail -25 "$LOG6"; fail=1; fi
grep -qF 'CADDY_AUTH_API_TOKEN=caddy-secret' "$T/conf/fleet.env" \
  || { echo "[x] caddy: токен не сохранён в fleet.env"; fail=1; }
grep -qF 'X-Api-Key: %s' "$T/sbin/na-fleet-sync" \
  || { echo "[x] caddy: na-fleet-sync не шлёт X-Api-Key"; fail=1; }
# секрет должен уходить файлом заголовков, а не в argv (виден в /proc/<pid>/cmdline)
grep -qF -- '-H @"$HDRF"' "$T/sbin/na-fleet-sync" \
  || { echo "[x] caddy: заголовки с секретом не передаются через файл (-H @…)"; fail=1; }
grep -qF 'redact_url "$SRC"' "$T/sbin/na-fleet-sync" \
  || { echo "[x] caddy: URL уходит в лог без зачистки userinfo"; fail=1; }
# поведенческая проверка того же хелпера — отдельным тестом
bash "$REPO_ROOT/tests/fleet-sync-unit.sh" >/dev/null 2>&1 \
  || { echo "[x] fleet-sync-unit.sh не прошёл (детали: bash tests/fleet-sync-unit.sh)"; fail=1; }

# ── Сейфти-откат снимает И автозагрузку правил (иначе локаут вернулся бы ребутом) ──
grep -qF 'systemctl disable na-firewall.service' "$T/sbin/na-fw-safety-revert" \
  || { echo "[x] safety: аварийный откат не выключает na-firewall.service"; fail=1; }
grep -qF 'nft delete table inet na_filter' "$T/sbin/na-fw-safety-revert" \
  || { echo "[x] safety: аварийный откат не удаляет na_filter"; fail=1; }

# ── Порт текущей SSH-сессии не должен потеряться (ground truth из SSH_CONNECTION) ──
reset_t
LOG7="$T/apply-sshport.log"
set +e
SSH_CONNECTION='203.0.113.9 55000 10.0.0.5 56777' SSH_PORT=22 ENABLE_CROWDSEC=0 \
  REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
  bash "$T/scripts/protect.sh" >"$LOG7" 2>&1
rc=$?
set -e
if [ "$rc" -ne 0 ]; then echo "[x] ssh-port: apply упал (exit $rc)"; tail -25 "$LOG7"; fail=1; fi
grep -qF 'SSH-сессия пришла на :56777' "$LOG7" \
  || { echo "[x] ssh-port: нет warn про расхождение SSH_PORT с портом сессии"; fail=1; }
grep -q 'tcp dport { 22, 56777 }' "$NFTF" \
  || { echo "[x] ssh-port: в ruleset должны быть ОБА порта (заданный + порт сессии)"; fail=1; }
grep -q '^ssh_port=22,56777$' "$T/state/protect.installed" \
  || { echo "[x] ssh-port: эффективный список портов не в маркере"; fail=1; }
grep -q 'SSH_PORT:=22}' "$T/conf/protect.conf" \
  || { echo "[x] ssh-port: в protect.conf должен персиститься intent (22), а не транзитный порт сессии"; fail=1; }

# ── v4.2: none, явный SSH_PORT, локальные правила, DNAT_GUARD=0, снятие ctguard ──
reset_t
mkdir -p "$T/conf/na_filter.d/table" "$T/conf/na_filter.d/input"
echo '    set frontlist_v4 { type ipv4_addr; elements = { 192.0.2.10 } }' > "$T/conf/na_filter.d/table/front.nft"
echo '        ip saddr @frontlist_v4 tcp dport { 80, 443 } accept' > "$T/conf/na_filter.d/input/front.nft"
set +e
WHITELIST=203.0.113.50 UDP_PORTS=none NODE_PORT=none SSH_PORT=2222 DNAT_GUARD=0 ENABLE_CTGUARD=1 \
  ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-v42.log" 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "[x] v4.2: прогон упал"; tail -15 "$T/apply-v42.log"; fail=1; }
grep -q 'udp dport' "$NFTF" && grep -q 'udp dport 443 update' "$NFTF" && { echo "[x] v4.2: UDP_PORTS=none — UDP-правила всё ещё ставятся"; fail=1; }
grep -q 'counter name c_nodeport drop' "$NFTF" && { echo "[x] v4.2: NODE_PORT=none — правила node-порта есть"; fail=1; }
grep -q '^node_port=none$' "$T/state/protect.installed" || { echo "[x] v4.2: node_port=none не в маркере"; fail=1; }
grep -q 'UDP_PORTS:=none' "$T/conf/protect.conf" || { echo "[x] v4.2: UDP_PORTS=none не персистится словом none"; fail=1; }
grep -q 'NODE_PORT:=none' "$T/conf/protect.conf" || { echo "[x] v4.2: NODE_PORT=none не персистится"; fail=1; }
grep -q 'SSH_PORT:=2222' "$T/conf/protect.conf" && grep -qx '# explicit: SSH_PORT' "$T/conf/protect.conf" || { echo "[x] v4.2: явный SSH_PORT не персистится с меткой explicit"; fail=1; }
grep -q 'set frontlist_v4' "$NFTF" && grep -q 'ip saddr @frontlist_v4 tcp dport { 80, 443 } accept' "$NFTF" || { echo "[x] v4.2: локальные правила na_filter.d не вклеены"; fail=1; }
grep -q '^include_files=2$' "$T/state/protect.installed" || { echo "[x] v4.2: include_files=2 не в маркере"; fail=1; }
grep -q 'jump dnat_guard' "$NFTF" && { echo "[x] v4.2: DNAT_GUARD=0 — forward всё ещё ведёт в dnat_guard"; fail=1; }
[ -e "$T/sbin/na-ctguard" ] || { echo "[x] v4.2: ctguard не поставился (подготовка проверки снятия)"; fail=1; }
# второй прогон БЕЗ ENV: none держится, явный SSH_PORT держится; ctguard выключаем — снимается
set +e
ENABLE_CTGUARD=0 ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-v42b.log" 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "[x] v4.2: ре-ран упал"; tail -15 "$T/apply-v42b.log"; fail=1; }
grep -q 'udp dport 443 update' "$NFTF" && { echo "[x] v4.2: ре-ран без ENV вернул UDP_PORTS по умолчанию"; fail=1; }
grep -q 'tcp dport { 2222 } ct state new update @ssh4' "$NFTF" || { echo "[x] v4.2: ре-ран потерял явный SSH_PORT=2222"; fail=1; }
[ -e "$T/sbin/na-ctguard" ] && { echo "[x] v4.2: ENABLE_CTGUARD=0 не снял ctguard"; fail=1; }
[ -e "$T/conf/ctguard.conf" ] && { echo "[x] v4.2: ENABLE_CTGUARD=0 оставил ctguard.conf"; fail=1; }
# WHITELIST=none — явная очистка (пустой ENV значит «как в conf»)
set +e
WHITELIST=none ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-v42c.log" 2>&1
WHITELIST= ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-v42d.log" 2>&1
set -e
grep -q '203.0.113.50' "$NFTF" && { echo "[x] v4.2: WHITELIST=none не очистил whitelist"; fail=1; }
grep -q 'WHITELIST:=none' "$T/conf/protect.conf" || { echo "[x] v4.2: WHITELIST=none не персистится"; fail=1; }
# валидация новых ручек
for bad in 'SAFETY_DELAY=10' 'CROWDSEC_SCOPE=ports' 'DNAT_GUARD=2' 'REMNAWAVE_URL=https://p.example.com REMNAWAVE_TOKEN=abc;id FLEET_SYNC=1'; do
    set +e
    env $bad ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-bad.log" 2>&1
    rcb=$?
    set -e
    [ "$rcb" -ne 0 ] || { echo "[x] v4.2: не отвергнуто: $bad"; fail=1; }
done
# устаревший conf: SSH_PORT сохранён старой версией (без explicit), sshd на 22 → оба порта + warn
reset_t
printf ': "${SSH_PORT:=2200}"\n' > "$T/conf/protect.conf"
set +e
ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-v42e.log" 2>&1
set -e
grep -q 'tcp dport { 2200, 22 } ct state new update @ssh4' "$NFTF" || { echo "[x] v4.2: устаревший SSH_PORT из conf + детект — не оба порта"; fail=1; }
grep -qF 'сохранён старой версией (автодетект)' "$T/apply-v42e.log" || { echo "[x] v4.2: нет warn про устаревший SSH_PORT"; fail=1; }
# в conf остаётся исходный порт БЕЗ метки explicit — сверка (и warn) повторится на ре-ране,
# а не «оба порта навсегда»
grep -q 'SSH_PORT:=2200}' "$T/conf/protect.conf" && ! grep -qx '# explicit: SSH_PORT' "$T/conf/protect.conf" \
    || { echo "[x] v4.2: устаревший SSH_PORT закреплён (ждём :=2200 без explicit)"; fail=1; }

# ── timeout набора растёт с медленным rate; NA_RATE_TO_*=0 (вечные записи) отвергается ──
reset_t
set +e
PORTSCAN_RATE=1 PORTSCAN_BURST=30 ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
  bash "$T/scripts/protect.sh" >"$T/apply-slow.log" 2>&1
rc=$?
NA_RATE_TO_MIN=0 ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 \
  bash "$T/scripts/protect.sh" >"$T/apply-to0.log" 2>&1
rc0=$?
set -e
[ "$rc" -eq 0 ] || { echo "[x] slow-rate: прогон упал"; fail=1; }
# 30 пакетов при 1/мин = 30 мин восстановления → timeout 2×30 мин = 3600s (выше пола 10m)
grep -q 'set ps4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 3600s; }' "$NFTF" \
    || { echo "[x] slow-rate: timeout ps4 не вырос до 2× восстановления корзины"; fail=1; }
[ "$rc0" -ne 0 ] && grep -q 'NA_RATE_TO_MIN' "$T/apply-to0.log" || { echo "[x] NA_RATE_TO_MIN=0 должен отвергаться"; fail=1; }

# ── Файл автозагрузки меняется только после nft -c И успешного nft -f (v4.1.3) ──
# До v4.1.3 ruleset генерился прямо в na_filter.nft: провал проверки печатал «ничего не
# применено», а битый файл уже стоял на месте рабочего и поднимался первым же ребутом.
nft_fail_on() {   # nft_fail_on <check|apply> — стаб nft, падающий на nft -c или на nft -f
    if [ "$1" = check ]; then
        printf '#!/bin/sh\ncase "$*" in *-c*) exit 1;; esac\nexit 0\n' > "$T/bin/nft"
    else
        printf '#!/bin/sh\ncase "$*" in *-c*) exit 0;; "-f "*) exit 1;; esac\nexit 0\n' > "$T/bin/nft"
    fi
    chmod +x "$T/bin/nft"
}
for mode in check apply; do
    reset_t
    echo '# OLD-WORKING-RULESET' > "$NFTF"
    : > "$NA_TEST_SYSTEMCTL_LOG"
    nft_fail_on "$mode"
    LOG8="$T/apply-nftfail-$mode.log"
    set +e
    ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$LOG8" 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || { echo "[x] nft-$mode-fail: protect должен завершиться ошибкой"; fail=1; }
    grep -qx '# OLD-WORKING-RULESET' "$NFTF" || { echo "[x] nft-$mode-fail: файл автозагрузки подменён отвергнутым ruleset"; fail=1; }
    [ -s "$T/conf/na_filter.nft.rejected" ] || { echo "[x] nft-$mode-fail: отвергнутый ruleset не сохранён рядом (.rejected)"; fail=1; }
    ls "$T/conf"/.na_filter.nft.* >/dev/null 2>&1 && { echo "[x] nft-$mode-fail: остался временный кандидат"; fail=1; }
    [ -e "$T/state/protect.installed" ] && { echo "[x] nft-$mode-fail: маркер не должен писаться при отказе"; fail=1; }
    if [ "$mode" = apply ]; then
        # nft -f отвергнут → живая таблица прежняя → сейфти обязан быть снят, иначе он
        # через SAFETY_DELAY снёс бы рабочую таблицу и автозагрузку
        # arm_safety сам гасит прошлый таймер перед взводом → ждём ДВА stop: взвод + снятие
        [ "$(grep -c 'stop na-fw-safety.timer' "$NA_TEST_SYSTEMCTL_LOG")" -ge 2 ] \
            || { echo "[x] nft-apply-fail: сейфти не снят после отказа nft -f"; fail=1; }
    fi
done
# сейфти прошлого неинтерактивного прогона ещё взведён → при отказе nft -f его НЕ снимаем
reset_t
echo '# OLD-WORKING-RULESET' > "$NFTF"
: > "$NA_TEST_SYSTEMCTL_LOG"
nft_fail_on apply
set +e
NA_TEST_SAFETY_ACTIVE=1 ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-nftfail-pre.log" 2>&1
set -e
[ "$(grep -c 'stop na-fw-safety.timer' "$NA_TEST_SYSTEMCTL_LOG")" -eq 1 ] \
    || { echo "[x] nft-apply-fail: сейфти прошлого прогона снят (а должен остаться взведённым)"; fail=1; }
printf '#!/bin/sh\nexit 0\n' > "$T/bin/nft"; chmod +x "$T/bin/nft"
# успешный прогон: кандидат переименован в файл автозагрузки, прошлый — в бэкапе
reset_t
echo '# OLD-WORKING-RULESET' > "$NFTF"
set +e
ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-ok.log" 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "[x] nft-ok: прогон упал (exit $rc)"; tail -15 "$T/apply-ok.log"; fail=1; }
grep -q 'table inet na_filter {' "$NFTF" || { echo "[x] nft-ok: новый ruleset не стал файлом автозагрузки"; fail=1; }
grep -qx '# OLD-WORKING-RULESET' "$T/backup/na_filter.nft" 2>/dev/null || { echo "[x] nft-ok: прошлый ruleset не попал в бэкап"; fail=1; }
ls "$T/conf"/.na_filter.nft.* >/dev/null 2>&1 && { echo "[x] nft-ok: остался временный кандидат"; fail=1; }

# ── v4.3: интерактивный прогон на НАСТОЯЩЕМ pty (stdin — терминал, как из меню) ──
# В v4.3 меню install.sh запускает модули со stdin = терминал даже при `curl | bash`, и
# интерактивная ветка становится основной. Здесь она исполняется как есть: -t 0 истинно,
# read читает с терминала, Ctrl+D — настоящий EOF терминала. pty даёт python3 (он уже нужен
# diagnose-unit/na-report-unit); 6 пустых ответов — режим, SSH, TCP, UDP, node-agent,
# whitelist по умолчанию, дальше — ответ на «Соединение работает?».
cat > "$T/pty-run.py" <<'PY'
import os, pty, select, signal, sys, time
# pty-run.py <файл с вводом> <таймаут, с> <команда> [аргументы…] — вывод ребёнка в stdout, его код
inp = open(sys.argv[1], 'rb').read()
limit = float(sys.argv[2])
pid, fd = pty.fork()
if pid == 0:
    try:
        os.execvp(sys.argv[3], sys.argv[3:])
    finally:
        os._exit(127)
os.write(fd, inp)   # строки ждут в очереди терминала; ^D в начале строки — EOF для read
out = bytearray()
end = time.time() + limit
while True:
    left = end - time.time()
    if left <= 0:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        sys.stdout.buffer.write(bytes(out) + b'\n[pty-run] timeout\n')
        sys.exit(124)
    r, _, _ = select.select([fd], [], [], left)
    if not r:
        continue
    try:
        chunk = os.read(fd, 65536)
    except OSError:   # Linux: EIO, когда ребёнок закрыл терминал
        break
    if not chunk:     # macOS: EOF
        break
    out += chunk
_, st = os.waitpid(pid, 0)
sys.stdout.buffer.write(bytes(out))
sys.exit(os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st))
PY
pty_protect() {   # pty_protect <ответ на «Соединение работает?» (байты)> <лог> [VAR=знач…]
    local ans="$1" log="$2"; shift 2
    printf '\n\n\n\n\n\n%s' "$ans" > "$T/pty.in"
    : > "$NA_TEST_SYSTEMCTL_LOG"
    python3 "$T/pty-run.py" "$T/pty.in" 120 \
        env -u REMNAWAVE_NONINTERACTIVE ENABLE_CROWDSEC=0 DRY_RUN=0 "$@" bash "$T/scripts/protect.sh" >"$log" 2>&1
}
if ! command -v python3 >/dev/null 2>&1; then
    echo "[x] нужен python3 (pty для интерактивного прогона)"; fail=1
else
    # C-локаль: LC_CTYPE=UTF-8, который macOS передаёт по SSH, на Linux не существует → bash
    # в C, а там скобочное выражение — набор БАЙТОВ: «д» = D0 B4, «н» = D0 BD, и ответ
    # «нет» (или «н» — клавиша Y в русской раскладке) снимал сейфти, хотя вход НЕ работает.
    # EOF (Ctrl+D): под set -e голый read ронял скрипт молча — с ВЗВЕДЁННЫМ сейфти.
    i=0
    for ans in $'нет\n' $'н\n' $'\x04' $'y\n' $'д\n' $'Да\n'; do
        i=$((i+1)); reset_t; L="$T/apply-pty-$i.log"
        set +e; pty_protect "$ans" "$L" LC_ALL=C; rc=$?; set -e
        case "$ans" in $'\x04') what='EOF (Ctrl+D)';; *) what="«${ans%$'\n'}»";; esac
        grep -qF 'Режим файрвола' "$L" || { echo "[x] pty $what: интерактивная ветка не исполнялась"; tail -5 "$L"; fail=1; }
        [ "$rc" -eq 0 ] || { echo "[x] pty $what: прогон упал (exit $rc) — без слова о взведённом сейфти"; tail -5 "$L"; fail=1; }
        grep -qF 'Готово' "$L" || { echo "[x] pty $what: прогон не дошёл до «Готово»"; fail=1; }
        n="$(grep -c 'stop na-fw-safety.timer' "$NA_TEST_SYSTEMCTL_LOG" || true)"
        case "$ans" in
            $'нет\n'|$'н\n'|$'\x04')
                # взвод гасит прошлый таймер (1 stop); второй stop — это снятие сейфти
                [ "$n" -eq 1 ] || { echo "[x] pty LC_ALL=C $what: сейфти СНЯТ, хотя вход не подтверждён"; fail=1; }
                grep -qF 'Сейфти оставлен' "$L" || { echo "[x] pty LC_ALL=C $what: нет сообщения, что сейфти остался взведённым"; fail=1; } ;;
            *)
                [ "$n" -eq 2 ] || { echo "[x] pty LC_ALL=C $what: подтверждение не сняло сейфти"; fail=1; }
                grep -qF 'Сейфти-таймер снят' "$L" || { echo "[x] pty LC_ALL=C $what: нет сообщения о снятии сейфти"; fail=1; } ;;
        esac
    done
    # Ре-ран на настроенной ноде: вопрос про whitelist показывал «[пусто]», а Enter оставлял
    # список из protect.conf. Поверив подсказке, оператор вписывал «свой» адрес — и ЗАМЕНЯЛ им
    # весь список (адрес панели выпадал из whitelist).
    reset_t
    printf ': "${WHITELIST:=198.51.100.50,203.0.113.60}"\n' > "$T/conf/protect.conf"
    L="$T/apply-pty-wl.log"
    set +e; pty_protect $'y\n' "$L"; rc=$?; set -e
    [ "$rc" -eq 0 ] || { echo "[x] pty whitelist: прогон упал (exit $rc)"; tail -5 "$L"; fail=1; }
    grep -qF 'Whitelist IP/CIDR (панель, твои)  [198.51.100.50,203.0.113.60]' "$L" \
        || { echo "[x] pty whitelist: подсказка не показывает сохранённый список (Enter его оставляет)"; { grep -a 'Whitelist IP' "$L" || true; }; fail=1; }
    grep -q 'elements = { 198.51.100.50, 203.0.113.60' "$NFTF" || { echo "[x] pty whitelist: Enter не сохранил список из conf"; fail=1; }
fi

# ── Сейфти сработал, пока шли установки после взвода (apt jq/conntrack, фиды блок-листов,
# fleet-sync; SAFETY_DELAY бывает и 30 с) ──
# Неинтерактивный финал печатал «сейфти-таймер АКТИВЕН — подтверди доступ и сними», хотя
# таблицы уже нет и автозагрузка выключена: вход «работает» (файрвола-то нет), оператор
# снимал уже сработавший таймер и уходил с нодой без защиты. Ветка «y» это проверяет с v4.2.
grep -qF 'сейфти-таймер на 300s АКТИВЕН' "$LOG" || { echo "[x] safety: в обычном неинтерактивном прогоне нет «таймер АКТИВЕН»"; fail=1; }
reset_t
# таблицы na_filter нет — ровно то, что оставляет сработавший сейфти
printf '#!/bin/sh\ncase "$*" in "-t list table inet na_filter") exit 1;; esac\nexit 0\n' > "$T/bin/nft"; chmod +x "$T/bin/nft"
set +e
ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-fired.log" 2>&1
rc=$?
set -e
printf '#!/bin/sh\nexit 0\n' > "$T/bin/nft"; chmod +x "$T/bin/nft"
# код 3, а не 0: оркестратор и `install.sh all` считали такую ноду защищённой и шли дальше
[ "$rc" -eq 3 ] || { echo "[x] safety-fired: код $rc, ждали 3 (защиты нет — это не успех)"; tail -5 "$T/apply-fired.log"; fail=1; }
grep -qF 'АКТИВЕН' "$T/apply-fired.log" && { echo "[x] safety-fired: «таймер АКТИВЕН» при уже сработавшем сейфти"; fail=1; }
grep -qF 'Сейфти-таймер УЖЕ сработал' "$T/apply-fired.log" || { echo "[x] safety-fired: не сказано, что сейфти уже сработал и защиты нет"; fail=1; }

# ── Кривой токен fleet-sync отвергается ДО применения ──
# Проверка набора символов токенов стояла в блоке fleet-sync — ПОСЛЕ nft -f и взвода сейфти:
# прогон падал «недопустимые символы» с уже применённым ruleset и взведённым сейфти, а тот
# через SAFETY_DELAY снимал таблицу И автозагрузку — нода оставалась без файрвола (и после
# ребута), хотя оператор видел лишь ошибку валидации.
reset_t; : > "$NA_TEST_SYSTEMCTL_LOG"
set +e
FLEET_SYNC=1 REMNAWAVE_URL=https://panel.example.com REMNAWAVE_TOKEN=tok CADDY_AUTH_API_TOKEN='s3cr3t!#x' \
  ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-badtok.log" 2>&1
rc=$?
set -e
{ [ "$rc" -ne 0 ] && grep -qF 'CADDY_AUTH_API_TOKEN: недопустимые символы' "$T/apply-badtok.log"; } \
    || { echo "[x] bad-token: кривой токен не отвергнут"; tail -5 "$T/apply-badtok.log"; fail=1; }
grep -q 'stop na-fw-safety.timer' "$NA_TEST_SYSTEMCTL_LOG" && { echo "[x] bad-token: сейфти взведён до отказа (через SAFETY_DELAY снял бы таблицу и автозагрузку)"; fail=1; }
[ -e "$NFTF" ] && { echo "[x] bad-token: ruleset применён до отказа"; fail=1; }
# FW_MODE=skip: fleet-sync не ставится, токен не используется — отказа нет, как и раньше
reset_t
set +e
FW_MODE=skip FLEET_SYNC=1 REMNAWAVE_URL=https://panel.example.com REMNAWAVE_TOKEN=tok CADDY_AUTH_API_TOKEN='s3cr3t!#x' \
  ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-badtok-skip.log" 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "[x] bad-token: FW_MODE=skip (fleet не ставится) теперь отвергает неиспользуемый токен"; fail=1; }

# ── v4.3: списки портов с пробелами и пустыми элементами ─────────────────────────
# «443, 8443» — естественный ответ в интерактиве (из меню install.sh) — ронял прогон после
# всех вопросов; «,22»/хвостовая запятая уходили в ruleset как `{ , 22 }`. Теперь пробелы и
# пустые элементы убираются до проверки, а список из одних запятых — ошибка до применения.
reset_t
set +e
TCP_PORTS="443 8443" UDP_PORTS=",443,," SSH_PORT=" 22 " ENABLE_CROWDSEC=0 \
  REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-ports.log" 2>&1
rc=$?
set -e
[ "$rc" -eq 0 ] || { echo "[x] ports: «443 8443» уронил прогон (exit $rc)"; tail -5 "$T/apply-ports.log"; fail=1; }
grep -q 'tcp dport 4438443 ' "$NFTF" && { echo "[x] ports: «443 8443» склеен в один порт"; fail=1; }
{ grep -q 'tcp dport 443 ct state new accept' "$NFTF" && grep -q 'tcp dport 8443 ct state new accept' "$NFTF"; } \
    || { echo "[x] ports: в ruleset нет правил на 443 и 8443"; { grep -a 'ct state new accept' "$NFTF" 2>/dev/null | head -5 || true; }; fail=1; }
grep -q 'tcp dport { 22 } ct state new ip  saddr @ssh4 accept' "$NFTF" || { echo "[x] ports: SSH_PORT « 22 » не нормализован"; fail=1; }
grep -qE 'dport \{ *,|, *\}' "$NFTF" && { echo "[x] ports: пустой элемент дошёл до ruleset"; fail=1; }
grep -q '^: "${TCP_PORTS:=443,8443}"$' "$T/conf/protect.conf" || { echo "[x] ports: в protect.conf не нормализованный список"; fail=1; }
reset_t
set +e
TCP_PORTS="," ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-ports2.log" 2>&1
rc=$?
set -e
{ [ "$rc" -ne 0 ] && grep -qF "TCP_PORTS=',' — ни одного порта" "$T/apply-ports2.log"; } \
    || { echo "[x] ports: список из одних запятых не отвергнут"; tail -3 "$T/apply-ports2.log"; fail=1; }
[ -e "$NFTF" ] && { echo "[x] ports: ruleset применён при отвергнутом списке"; fail=1; }
reset_t
set +e
SSH_PORT=" , " ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect.sh" >"$T/apply-ports3.log" 2>&1
rc=$?
set -e
{ [ "$rc" -ne 0 ] && grep -qF "SSH_PORT=' , ' — ни одного порта" "$T/apply-ports3.log"; } \
    || { echo "[x] ports: пустой SSH_PORT не отвергнут"; tail -3 "$T/apply-ports3.log"; fail=1; }
grep -q 'словом none' "$T/apply-ports3.log" && { echo "[x] ports: для SSH_PORT предложено none (его SSH_PORT не принимает)"; fail=1; }

# ═══ v4.4 ═══════════════════════════════════════════════════════════════════════
UNIT="$T/sys/na-firewall.service"
run() {   # run <лог> [VAR=знач…] — неинтерактивный прогон без CrowdSec; код — в rc
    local log="$1"; shift
    set +e
    env ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 "$@" bash "$T/scripts/protect.sh" >"$log" 2>&1
    rc=$?
    set -e
}
bad() { echo "[x] $*"; fail=1; }

# ── юнит автозагрузки: порядок, наборы таймеров, сторож сейфти; юнит РЕАЛЬНО запущен ──
reset_t; : > "$NA_TEST_SYSTEMCTL_LOG"; : > "$T/systemd-run.log"
run "$T/v44-unit.log"
[ "$rc" -eq 0 ] || bad "v4.4 unit: прогон упал (exit $rc)"
# включённый дистрибутивный nftables.service начинает с flush ruleset: грузясь вторым, он стирал
# правила на каждом буте при «зелёном» na-firewall
grep -qE '^After=.*nftables\.service' "$UNIT" || bad "v4.4 unit: na-firewall не упорядочен после nftables.service"
for l in "ExecStartPost=-$T/bin/nft -f $T/state/fleet.nft" "ExecStartPost=-$T/bin/nft -f $T/state/blocklist.nft"; do
    grep -qxF -- "$l" "$UNIT" || bad "v4.4 unit: нет строки «$l»"
done
# сеть ждёт этот юнит (Before=network-pre.target), а на раннем буте нет системной шины: `systemd-run`
# или `systemctl start` отсюда вешали загрузку намертво — поймано на ВМ, заглушками не видно
grep -qE '^Exec.*(systemd-run|systemctl|safety)' "$UNIT" && bad "v4.4 unit: na-firewall.service на буте зовёт systemd — загрузка повиснет"
# до v4.4 юнит оставался enabled/inactive: `systemctl reload na-firewall` — ошибка, а поднимает ли
# он правила, выяснялось на ребуте
grep -qx 'start na-firewall.service' "$NA_TEST_SYSTEMCTL_LOG" || bad "v4.4 unit: na-firewall.service включён, но не запущен"

# ── сейфти: таймер на диске, взвод — файл; ребут внутри окна его не отменяет ──
P="$T/state/safety.pending"; TM="$T/sys/na-fw-safety.timer"; GD="$T/sys/na-fw-safety-guard.service"
{ [ -s "$P" ] && grep -q '^token=.' "$P"; } || bad "v4.4 safety: взвод не записан на диск"
for l in "ConditionPathExists=|$P" "ConditionPathExists=|$T/state/safety.firing" 'OnActiveSec=300s' 'RemainAfterElapse=no' 'WantedBy=timers.target'; do
    grep -qxF -- "$l" "$TM" 2>/dev/null || bad "v4.4 safety: в таймере нет «$l» — после ребута он не взведётся (или останется взведённым навсегда)"
done
# во время работы oneshot — «activating»: is-active его не видел, и confirm не ждал конца отката
grep -q 'Type=oneshot' "$T/sys/na-fw-safety.service" && bad "v4.4 safety: юнит отката — oneshot, ожидание его конца не работает"
for l in "ConditionPathExists=|$P" "ConditionPathExists=|$T/state/safety.firing" 'BindsTo=na-fw-safety.timer' 'After=na-fw-safety.timer' "ExecStop=$T/sbin/na-fw-safety-guard" 'WantedBy=na-fw-safety.timer'; do
    grep -qxF -- "$l" "$GD" 2>/dev/null || bad "v4.4 safety: в стороже нет «$l»"
done
grep -qx 'enable na-fw-safety.timer na-fw-safety-guard.service' "$NA_TEST_SYSTEMCTL_LOG" || bad "v4.4 safety: таймер не в автозагрузке — ребут снял бы подстраховку"
# срок — абсолютный: OnActiveSec любой daemon-reload начинает заново, и окно растягивалось. Старый срок убирается до
# перезапуска таймера: он в прошлом, и правила сняло бы мгновенно
export NA_TEST_DL="$T/run/systemd/system/na-fw-safety.timer.d/10-deadline.conf"
run "$T/v44-dl1.log" NA_TEST_T0=5000000000 NA_TEST_U0=4000000
[ "$(paste -sd'|' "$NA_TEST_DL" 2>/dev/null)" = '[Timer]|OnActiveSec=|OnStartupSec=5296s' ] || bad "v4.4 safety: срок «$(paste -sd'|' "$NA_TEST_DL" 2>/dev/null)»"
: > "$NA_TEST_SYSTEMCTL_LOG"; run "$T/v44-dl2.log" NA_TEST_T0=9000000000 NA_TEST_U0=4000000
grep -q 'СТАРЫЙ СРОК НА МЕСТЕ' "$NA_TEST_SYSTEMCTL_LOG" && bad "v4.4 safety: перевзвод с прошлым сроком — таймер сработал бы сразу"
grep -qx 'OnStartupSec=9296s' "$NA_TEST_DL" || bad "v4.4 safety: срок не обновлён при перевзводе"
[ "$(grep -nE '^(restart na-fw-safety.timer|show -p ActiveEnter.*|daemon-reload)$' "$NA_TEST_SYSTEMCTL_LOG" | cut -d: -f2 | cut -c1-14 | awk '/restart/{f=1} f' | head -3 | paste -sd'|' -)" = "restart na-fw-|show -p Active|daemon-reload" ] || bad "v4.4 safety: срок записан, а systemd его не перечитал"
run "$T/v44-dl3.log" NA_TEST_T0=; [ -e "$NA_TEST_DL" ] && bad "v4.4 safety: времени systemd нет — остался чужой срок"
unset NA_TEST_DL; : > "$NA_TEST_SYSTEMCTL_LOG"; run "$T/v44-unit.log"
# новая запись — только после остановки старого таймера и сторожа: его ExecStop стёр бы её
[ "$(grep -nE '^(stop na-fw-safety-guard.service|restart na-fw-safety.timer)$' "$NA_TEST_SYSTEMCTL_LOG" | cut -d: -f2 | paste -sd'|' -)" = "stop na-fw-safety-guard.service|restart na-fw-safety.timer" ] \
    || bad "v4.4 safety: порядок остановки старого взвода и нового"
grep -qF 'na-fw confirm' "$T/v44-unit.log" || bad "v4.4 safety: в финальном сообщении нет na-fw confirm"
# таймер остановили: руками — подтверждение; при выключении ноды — нет
guard() { bash "$T/sbin/na-fw-safety-guard" 2>/dev/null || true; }
echo token=T4 > "$P"; NA_TEST_SYS_STATE=stopping guard; [ -s "$P" ] || bad "v4.4 safety: выключение ноды принято за подтверждение доступа"
# systemd 245, выключая недогруженную систему, отвечает starting: второй ребут подряд снимал подстраховку
NA_TEST_SYS_STATE=starting NA_TEST_JOBS='  7 shutdown.target  start waiting' guard; [ -s "$P" ] || bad "v4.4 safety: ребут недогруженной системы принят за подтверждение"
[ -e "$T/run/na-fw-safety.rearm" ] && bad "v4.4 safety: метка перевзвода не убрана — systemctl stop не примется как подтверждение"
: > "$T/run/na-fw-safety.rearm"
NA_TEST_SYS_STATE=running guard; [ -s "$P" ] || bad "v4.4 safety: перевзвод стёр прежнюю запись — обрыв питания в этот миг оставил бы правила без таймера"
rm -f "$T/run/na-fw-safety.rearm"; echo x > "$T/state/safety.firing"
NA_TEST_SYS_STATE=running guard; [ -e "$P" ] && bad "v4.4 safety: systemctl stop таймера не принят как подтверждение"
[ -e "$T/state/safety.firing" ] && bad "v4.4 safety: после подтверждения остался след оборванного отката"
# кто первым забрал запись, тот и решил
cat > "$T/bin/nft-rec" <<NR
#!/bin/sh
case "\$1" in
    list) [ -e "$T/revert-table" ] && echo "table inet na_filter"; exit 0 ;;
    delete) echo "\$*" >> "$T/revert-nft.log"; [ -e "$T/revert-stuck" ] || rm -f "$T/revert-table" ;;
esac
NR
chmod +x "$T/bin/nft-rec"
sed -e "s#$T/bin/nft #$T/bin/nft-rec #" "$T/sbin/na-fw-safety-revert" > "$T/revert" 2>/dev/null || true
revert() { rm -f "$T/revert-nft.log"; : > "$T/revert-table"; sh "$T/revert" "$@" 2>/dev/null || true; [ -e "$T/revert-nft.log" ]; }
rm -f "$P"; revert && bad "v4.4 safety: доступ подтверждён (записи нет), а откат снял правила"
echo token=T5 > "$P"; revert || bad "v4.4 safety: не подтвердили — откат обязан снять правила"
{ [ ! -e "$P" ] && [ -s "$T/state/safety-fired.last" ]; } || bad "v4.4 safety: после отката взвод не снят или не отмечен"
# nft не удалил таблицу (или автозагрузка не выключилась) — запись остаётся: на буте откат повторится
: > "$T/revert-stuck"; echo token=T9 > "$P"; revert || true
[ -e "$T/state/safety.firing" ] || bad "v4.4 safety: откат не удался, а отметка снята — после ребута ни отката, ни подстраховки"
rm -f "$T/revert-stuck"; export NA_TEST_FW_ENABLED=1; revert || true
[ -e "$T/state/safety.firing" ] || bad "v4.4 safety: автозагрузка правил осталась, а отметка снята"
unset NA_TEST_FW_ENABLED; revert || true
[ -e "$T/state/safety.firing" ] && bad "v4.4 safety: повтор удался, а отметка осталась"
echo token=NEW > "$P"; revert OLD && bad "v4.4 safety: запасной таймер прошлого прогона снял новые правила"
[ -s "$P" ] || bad "v4.4 safety: …и забрал новую запись о взводе"
revert NEW || bad "v4.4 safety: запасной таймер этого прогона не сработал"
# откат оборвали ребутом: запись уже переименована, таблица ещё есть — на буте его надо довести
rm -f "$P"; echo token=T6 > "$T/state/safety.firing"; revert || bad "v4.4 safety: оборванный откат не доведён — правила остались без подстраховки"
[ -e "$T/state/safety.firing" ] && bad "v4.4 safety: след оборванного отката не убран"
# диск только на чтение: mv не смог, запись на месте — доступ НЕ подтверждён
mkdir -p "$T/nomv"; printf '#!/bin/sh\nexit 1\n' > "$T/nomv/mv"; chmod +x "$T/nomv/mv"
echo token=T7 > "$P"; ( PATH="$T/nomv:$PATH"; revert ) || bad "v4.4 safety: mv не удался — откат молча отказался, нода осталась под правилами"
rm -f "$P"
# подтверждение в прогоне: взвод снимается переименованием, идущий откат — дожидаемся
sed -n '/^safety_wait() {/,/^}/p; /^disarm_safety() {/,/^}/p' "$T/scripts/protect.sh" > "$T/disarm.sh"
echo token=T8 > "$P"; : > "$NA_TEST_SYSTEMCTL_LOG"; rm -f "$NA_TEST_SYSTEMCTL_LOG.ticks"
( . "$T/scripts/lib/common.sh"; STATE_DIR="$T/state"; SAFETY_PENDING="$P"; export NA_TEST_REVERT_TICKS=3; . "$T/disarm.sh"; disarm_safety ) >/dev/null 2>&1 || true
{ [ ! -e "$P" ] && grep -qx token=T8 "$T/state/safety.confirmed"; } || bad "v4.4 safety: «y» не снимает запись о взводе — таймер на буте вернётся"
[ "$(cat "$NA_TEST_SYSTEMCTL_LOG.ticks" 2>/dev/null)" = 3 ] || bad "v4.4 safety: идущий откат не дождались (опросов: $(cat "$NA_TEST_SYSTEMCTL_LOG.ticks" 2>/dev/null))"
# SAFETY_DELAY сохраняется: ре-ран без ENV не возвращал бы окно к умолчанию
grep -q 'SAFETY_DELAY:=300}' "$T/conf/protect.conf" || bad "v4.4 safety: SAFETY_DELAY не сохранён в protect.conf"
# баны возвращаются после старта юнита (он перечитывает файл и стёр бы их) — и возвращаются вообще
[ "$(grep -nE '^(systemctl start na-firewall\.service|restore_bans$)' "$REPO_ROOT/scripts/protect.sh" | sed -E 's/^[0-9]+:(systemctl start|restore_bans).*/\1/' | paste -sd'|' -)" = "systemctl start|restore_bans" ] \
    || bad "v4.4 баны: restore_bans должен идти один раз и после запуска юнита"
[ "$(grep -nE '^(local_rules_guard|ok "nft -c: синтаксис валиден"|crowdsec_step)$' "$REPO_ROOT/scripts/protect.sh" | cut -d: -f2 | cut -c1-14 | paste -sd'|' -)" = "local_rules_gu|ok \"nft -c|crowdsec_step" ] \
    || bad "v4.4 CrowdSec: настраивается до проверки ручных правил и nft -c"
[ "$(grep -cE '^ +cs_allowlist_sync$' "$REPO_ROOT/scripts/protect.sh")" -ge 1 ] || bad "v4.4 CrowdSec: cs_allowlist_sync не вызывается"
# systemd таймер не взял — запасной nohup-таймер, с меткой взвода
reset_t; run "$T/v44-nohup.log" NA_TEST_SAFETY_REFUSE=1
{ [ -s "$T/state/na-fw-safety.pid" ] && grep -qF 'safety: nohup pid' "$T/v44-nohup.log"; } || bad "v4.4 safety: без systemd-таймера нет запасного"
kill "$(cat "$T/state/na-fw-safety.pid" 2>/dev/null)" 2>/dev/null || true

# ── node-порт: в conf живёт намерение, а не вычисленное 0/1 ──
reset_t; run "$T/v44-np1.log"
grep -q 'NODE_PORT_WHITELIST_ONLY:=auto}' "$T/conf/protect.conf" || bad "v4.4 node-port: auto сохранён вычисленным значением"
run "$T/v44-np2.log" WHITELIST=203.0.113.50
grep -q 'ct state new counter name c_nodeport drop' "$NFTF" || bad "v4.4 node-port: после WHITELIST контрол-порт остался открыт миру"
# conf прежних версий: 0/1 без метки — тогдашнее auto; с противоположным WHITELIST — выбор оператора
reset_t; printf ': "${WHITELIST:=}"\n: "${NODE_PORT_WHITELIST_ONLY:=0}"\n' > "$T/conf/protect.conf"
run "$T/v44-np3.log" WHITELIST=203.0.113.50
{ grep -q 'NODE_PORT_WHITELIST_ONLY:=auto}' "$T/conf/protect.conf" && grep -q 'ct state new counter name c_nodeport drop' "$NFTF"; } || bad "v4.4 node-port: старый 0 без WHITELIST не распознан как auto"
reset_t; printf ': "${WHITELIST:=203.0.113.50}"\n: "${NODE_PORT_WHITELIST_ONLY:=0}"\n' > "$T/conf/protect.conf"
run "$T/v44-np4.log"; run "$T/v44-np4b.log"
{ grep -q 'NODE_PORT_WHITELIST_ONLY:=0}' "$T/conf/protect.conf" && grep -qx '# explicit: NODE_PORT_WHITELIST_ONLY' "$T/conf/protect.conf"; } || bad "v4.4 node-port: осознанный 0 при заданном WHITELIST потерян"
# порт агента и в TCP_PORTS — whitelist-only на него не действует
reset_t; run "$T/v44-np5.log" WHITELIST=203.0.113.50 NODE_PORT=3000 TCP_PORTS=443,3000
grep -qF 'порт node-агента 3000 указан и в TCP_PORTS' "$T/v44-np5.log" || bad "v4.4 node-port: молчим про контрол-порт, открытый миру через TCP_PORTS"
# пиры из conntrack — только входящие на адрес ноды: исходящие к соседям и DNAT чужого контейнера
# получали постоянный допуск к контрол-порту
cat > "$T/bin/conntrack" <<'CT'
#!/bin/sh
case "$*" in *"--dport 3000"*)
  echo 'tcp 6 431999 ESTABLISHED src=198.51.100.70 dst=192.0.2.5 sport=40001 dport=3000 src=192.0.2.5 dst=198.51.100.70 sport=3000 dport=40001 [ASSURED]'
  echo 'tcp 6 431999 ESTABLISHED src=192.0.2.5 dst=198.51.100.71 sport=40002 dport=3000 src=198.51.100.71 dst=192.0.2.5 sport=3000 dport=40002 [ASSURED]'
  echo 'tcp 6 431999 ESTABLISHED src=198.51.100.72 dst=192.0.2.5 sport=40003 dport=3000 src=172.18.0.3 dst=198.51.100.72 sport=3000 dport=40003 [ASSURED]' ;;
esac
CT
printf '#!/bin/sh\necho "2: eth0    inet 192.0.2.5/24 scope global eth0"\n' > "$T/bin/ip"; chmod +x "$T/bin/ip" "$T/bin/conntrack"
reset_t; run "$T/v44-np6.log" WHITELIST=203.0.113.50 NODE_PORT=3000
[ "$(sed -n 's/^    set na_nodeport_wl_v4 .*elements = { \(.*\) } }$/\1/p' "$NFTF" | tr -d ' ')" = "198.51.100.7,198.51.100.70" ] \
    || bad "v4.4 node-port: допуск к контрол-порту — «$(grep 'set na_nodeport_wl_v4' "$NFTF")»"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/conntrack"; rm -f "$T/bin/ip"

# ── ввод: ведущие нули, многострочный WHITELIST, опечатка в адресе ──
reset_t; run "$T/v44-in1.log" TCP_PORTS=0443,8443 WHITELIST=$'203.0.113.50\n198.51.100.0/29\t2001:db8::9'
[ "$rc" -eq 0 ] || bad "v4.4 ввод: прогон упал (exit $rc)"
{ grep -q 'tcp dport 443 ct state new accept' "$NFTF" && ! grep -q 'dport 0443' "$NFTF"; } || bad "v4.4 ввод: 0443 ушёл в nft как есть (восьмеричное: открылся бы порт 291)"
grep -qxF ': "${WHITELIST:=203.0.113.50,198.51.100.0/29,2001:db8::9}"' "$T/conf/protect.conf" || bad "v4.4 ввод: многострочный WHITELIST не сохранён в conf"
bash -n "$T/conf/protect.conf" 2>/dev/null || bad "v4.4 ввод: protect.conf не читается bash"
run "$T/v44-in2.log"
{ [ "$rc" -eq 0 ] && grep -q '203.0.113.50, 198.51.100.0/29' "$NFTF"; } || bad "v4.4 ввод: ре-ран без ENV потерял многострочный WHITELIST (exit $rc)"
# `08` проходило проверку «целое число», а $(( )) на нём падал и уносил весь блок файрвола: код 0, «Готово», правил нет
reset_t; run "$T/v44-oct.log" SSH_RATE=08 SYN_RATE=0100 PORTSCAN_BAN_TIME=09h FLEET_SYNC_INTERVAL=08min
{ [ "$rc" -eq 0 ] && grep -q 'limit rate over 8/minute' "$NFTF" && grep -q 'limit rate over 100/second' "$NFTF" && grep -q 'timeout 9h' "$NFTF"; } || bad "v4.4 ввод: ведущий ноль в числе (exit $rc)"
grep -q 'SSH_RATE:=8}' "$T/conf/protect.conf" || bad "v4.4 ввод: SSH_RATE=08 сохранён как есть — следующий ре-ран упадёт"
# …а любая другая такая ошибка внутри блока — отказ, а не «Готово»
sed 's/^rate_set() {/_boom=08; : "$((_boom + 0))"\n&/' "$T/scripts/protect.sh" > "$T/scripts/protect-boom.sh"
reset_t; set +e; env FW_DONE=1 ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=0 bash "$T/scripts/protect-boom.sh" > "$T/v44-boom.log" 2>&1; rc=$?; set -e
{ [ "$rc" -eq 1 ] && grep -qF 'прогон оборвался внутри блока файрвола' "$T/v44-boom.log" && ! grep -q 'Готово' "$T/v44-boom.log" && [ ! -e "$T/state/protect.installed" ]; } \
    || bad "v4.4: блок файрвола оборван, а прогон рапортует успех (exit $rc)"
for z in FLEET_SYNC_INTERVAL=0 BLOCKLIST_REFRESH=0h NA_CTG_INTERVAL=00s SSH_RATE=1234567890; do
    reset_t; run "$T/v44-zero.log" "$z"; { [ "$rc" -ne 0 ] && [ ! -e "$NFTF" ]; } || bad "v4.4 ввод: $z принят"
done
reset_t; run "$T/v44-dup.log" TCP_PORTS=443,8443,443
[ "$(grep -c 'tcp dport 443 ct state new accept' "$NFTF")" = 1 ] || bad "v4.4 ввод: повтор порта ушёл в ruleset (nft до 1.0.6 отвергает весь файл)"
reset_t; run "$T/v44-red.log" FLEET_SYNC=1 'REMNAWAVE_NODES_URL=https://user:p@ssw0rd@panel.example.com/$(id)?sig=S3CRET'
{ [ "$rc" -ne 0 ] && ! grep -qE 'ssw0rd|S3CRET' "$T/v44-red.log" && grep -qF 'https://***@panel.example.com/' "$T/v44-red.log"; } || bad "v4.4: пароль из ссылки попал на экран: $(tail -1 "$T/v44-red.log")"
reset_t; run "$T/v44-red2.log" FLEET_SYNC=1 REMNAWAVE_TOKEN=tok 'REMNAWAVE_NODES_URL=http://user:pass@panel.example.com/n?email=a@example.com&sig=S3CRET'
{ grep -qF "http://***@panel.example.com/n?***" "$T/v44-red2.log" && ! grep -qE 'S3CRET|user:pass' "$T/v44-red2.log"; } || bad "v4.4: подпись из ссылки попала на экран"
# допуск панели — над autoban и блок-листами: панель из чужого списка теряла ноду
printf '#!/bin/sh\ncase "$*" in *"--dport 3000"*) echo "tcp 6 431999 ESTABLISHED src=198.51.100.70 dst=192.0.2.5 sport=40001 dport=3000 src=192.0.2.5 dst=198.51.100.70 sport=3000 dport=40001 [ASSURED]" ;; esac\n' > "$T/bin/conntrack"
printf '#!/bin/sh\necho "2: eth0    inet 192.0.2.5/24 scope global eth0"\n' > "$T/bin/ip"; chmod +x "$T/bin/conntrack" "$T/bin/ip"
reset_t; run "$T/v44-order.log" WHITELIST=203.0.113.50 NODE_PORT=3000 ENABLE_BLOCKLISTS=1
[ "$(grep -oE 'saddr @(na_nodeport_wl_v4 accept|autoban_v4 counter name c_autoban drop|blocklist_v4 counter name c_blocklist drop)' "$NFTF" | awk '{print $2}' | paste -sd'|' -)" = "@na_nodeport_wl_v4|@autoban_v4|@blocklist_v4" ] \
    || bad "v4.4 node-port: допуск панели ниже autoban/блок-листа"
mkdir -p "$T/conf/na_filter.d/input"; echo '        ip saddr 198.51.100.70 tcp dport 3000 drop' > "$T/conf/na_filter.d/input/deny.nft"
run "$T/v44-order2.log" WHITELIST=203.0.113.50 NODE_PORT=3000
[ "$(grep -nE 'saddr 198.51.100.70 tcp dport 3000 drop|saddr @na_nodeport_wl_v4 accept' "$NFTF" | sed -E 's/.*(drop|accept)$/\1/' | paste -sd'|' -)" = "drop|accept" ] || bad "v4.4 node-port: запрет из na_filter.d обойдён допуском панели"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/conntrack"; rm -f "$T/bin/ip"
reset_t; run "$T/v44-in3.log" WHITELIST=203.0.113.400
{ [ "$rc" -ne 0 ] && [ ! -e "$NFTF" ]; } || bad "v4.4 ввод: WHITELIST=203.0.113.400 принят"

# ── DRY_RUN не меняет систему: ни пакетов, ни каталогов, ни модулей ядра, ни маркеров ──
reset_t; echo old > "$T/state/.synproxy-degraded"; rm -f "$T/apt.log" "$T/modprobe.log"; rm -rf "${T:?}/conf"
[ -e "$T/state/protect.lock" ] && bad "контроль: лок уже есть"
for m in strict skip; do
    set +e
    FW_MODE="$m" ENABLE_SYNPROXY=1 ENABLE_CROWDSEC=1 ENABLE_BLOCKLISTS=1 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=1 bash "$T/scripts/protect.sh" >"$T/v44-dry-$m.log" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 0 ] || bad "v4.4 dry-run $m: прогон упал (exit $rc): $(tail -2 "$T/v44-dry-$m.log")"
done
[ -e "$T/apt.log" ] && bad "v4.4 dry-run: ставит пакеты ($(paste -sd' ' "$T/apt.log"))"
[ -e "$T/conf" ] && bad "v4.4 dry-run: создал каталог конфигурации"
[ -e "$T/state/protect.lock" ] && bad "v4.4 dry-run: оставил файл лока"
[ "$(cat "$T/state/.synproxy-degraded" 2>/dev/null)" = old ] || bad "v4.4 dry-run: стёр маркер деградации SYNPROXY действующей установки"
mkdir -p "$T/conf"

# ── чистая нода, FW_MODE=skip: ctguard ставился только при уже существующем каталоге ──
reset_t; rm -rf "${T:?}/conf"
run "$T/v44-skip.log" FW_MODE=skip ENABLE_CTGUARD=1
{ [ "$rc" -eq 0 ] && [ -s "$T/conf/ctguard.conf" ] && [ -e "$T/sbin/na-ctguard" ]; } || bad "v4.4 skip: ctguard на чистой ноде не поставился (exit $rc)"

# ── ручные правила в na_filter.nft: ре-ран стирал их молча, и у ноды пропадал вход, который на них держался ──
cat > "$T/bin/nft" <<'NFTL'
#!/bin/sh
# живая таблица — файл live.nft рядом (его нет — таблицы нет); применённый файл ею и становится
case "$1:$2" in -f:/*) grep -q '^table inet na_filter {$' "$2" && cp "$2" "$NA_TEST_LIVE" ;; esac
case "$*" in
    "-t list table inet na_filter") [ -s "$NA_TEST_LIVE" ] && cat "$NA_TEST_LIVE" || exit 1 ;;
    "list set inet na_filter frontlist_v4")
        [ -s "$NA_TEST_LIVE" ] || exit 1
        printf 'table inet na_filter {\n\tset frontlist_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 192.0.2.0/24,\n\t\t\t     198.51.100.128/25 }\n\t}\n}\n' ;;
esac
exit 0
NFTL
chmod +x "$T/bin/nft"; export NA_TEST_LIVE="$T/live.nft"
hand() {   # вписать в файл автозагрузки то, что вписывают руками
    awk -v v="$1" '/# уже забаненные/ && !d { d = 1
        print "        ip saddr 198.51.100.68 tcp dport 14443 ct state new accept comment \"west-20261222\""
        if (v == "set") print "        ip saddr @frontlist_v4 tcp dport { 80, 443 } ct state new accept" } { print }
        v == "set" && /set whitelist_v6/ { print "    set frontlist_v4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 } }" }
        v == "fwd" && /chain forward/ { print "        iifname \"wg0\" accept" }' "$NFTF" > "$T/hand.nft"; cp "$T/hand.nft" "$NFTF"
}
rm -f "$NA_TEST_LIVE"; reset_t; run "$T/v44-lr0.log" TCP_PORTS=443,8443
[ "$rc" -eq 0 ] || bad "v4.4 ручные правила: чистый прогон упал (exit $rc)"
hand set; cp "$NFTF" "$T/before.nft"; cp "$T/conf/protect.conf" "$T/before.conf"; : > "$NA_TEST_SYSTEMCTL_LOG"
run "$T/v44-lr1.log" TCP_PORTS=443
{ [ "$rc" -eq 4 ] && cmp -s "$NFTF" "$T/before.nft" && cmp -s "$T/conf/protect.conf" "$T/before.conf" && [ ! -e "$T/state/safety.pending.new" ]; } \
    || bad "v4.4 ручные правила: ре-ран не остановился до изменений (exit $rc)"
{ grep -qF 'ip saddr 198.51.100.68 tcp dport 14443 ct state new accept comment "west-20261222"' "$T/v44-lr1.log" && grep -qF 'набор frontlist_v4' "$T/v44-lr1.log" && grep -qF 'NA_LOCAL_RULES=keep' "$T/v44-lr1.log"; } \
    || bad "v4.4 ручные правила: не показаны или нет подсказки"
grep -q 'tcp dport 8443' "$T/v44-lr1.log" && bad "v4.4 ручные правила: порт прошлой настройки принят за ручное правило"
grep -qE 'restart na-fw-safety.timer|start na-firewall' "$NA_TEST_SYSTEMCTL_LOG" && bad "v4.4 ручные правила: файрвол тронут до остановки"
cp "$T/state/protect.installed" "$T/marker.keep"
sed "s/^nft_sha256=.*/nft_sha256=$(sha256sum "$NFTF" | awk '{print $1}')/" "$T/marker.keep" > "$T/state/protect.installed"
run "$T/v44-lr1b.log"; [ "$rc" -eq 4 ] || bad "v4.4 ручные правила: метка сошлась (na-fw до 4.4 её пересчитывал) — и правила стёрты молча (exit $rc)"
cp "$T/marker.keep" "$T/state/protect.installed"
# DRY_RUN — показывает, но не падает
set +e; env ENABLE_CROWDSEC=0 REMNAWAVE_NONINTERACTIVE=1 DRY_RUN=1 bash "$T/scripts/protect.sh" > "$T/v44-lr2.log" 2>&1; rc=$?; set -e
{ [ "$rc" -eq 0 ] && grep -qF 'набор frontlist_v4' "$T/v44-lr2.log"; } || bad "v4.4 ручные правила: DRY_RUN их не показал (exit $rc)"
# keep: набор — с живыми адресами, правило — в input сразу после whitelist
cp "$NFTF" "$NA_TEST_LIVE"; run "$T/v44-lr3.log" NA_LOCAL_RULES=keep
{ [ "$rc" -eq 0 ] && [ "$(cat "$T/conf/na_filter.d/input"/40-kept-*.nft 2>/dev/null | grep -c '')" = 2 ] && grep -q '198.51.100.128/25' "$T/conf/na_filter.d/table"/40-kept-*.nft; } \
    || bad "v4.4 ручные правила: keep не перенёс (exit $rc): $(tail -2 "$T/v44-lr3.log")"
[ "$(grep -nE 'whitelist_v6 accept|dport 14443|# уже забаненные' "$NFTF" | sed -E 's/.*(whitelist_v6|14443|забаненные).*/\1/' | paste -sd'|' -)" = "whitelist_v6|14443|забаненные" ] || bad "v4.4 ручные правила: перенесённое правило не на месте"
[ "$(grep -c 'set frontlist_v4' "$NFTF")" = 1 ] || bad "v4.4 ручные правила: набор frontlist_v4 не попал в новый файл"
# дальше ре-ран молчит — и при смене портов, и если фрагмент убрали намеренно
cp "$NFTF" "$NA_TEST_LIVE"; run "$T/v44-lr4.log" TCP_PORTS=443
[ "$rc" -eq 0 ] || bad "v4.4 ручные правила: после переноса ре-ран снова остановился (exit $rc)"
cp "$NFTF" "$NA_TEST_LIVE"; rm -f "${T:?}/conf/na_filter.d/input"/40-kept-*.nft; run "$T/v44-lr5.log"
[ "$rc" -eq 0 ] || bad "v4.4 ручные правила: убранный оператором фрагмент принят за потерю (exit $rc)"
# файл цел, а правило добавили прямо в живую таблицу
{ cat "$NFTF"; printf 'table inet na_filter {\n\tchain input {\n\t\tip saddr 198.51.100.9 tcp dport 8447 counter packets 1105165 bytes 66309900 accept comment "live"\n\t}\n}\n'; } > "$NA_TEST_LIVE"
run "$T/v44-lr6.log"; { [ "$rc" -eq 4 ] && grep -qF 'tcp dport 8447 counter accept comment "live"' "$T/v44-lr6.log"; } || bad "v4.4 ручные правила: правило только в живой таблице не замечено (exit $rc)"
run "$T/v44-lr7.log" NA_LOCAL_RULES=drop; [ "$rc" -eq 0 ] || bad "v4.4 ручные правила: drop не продолжил (exit $rc)"
# не из input — сами не переносим
rm -f "$NA_TEST_LIVE"; hand fwd; run "$T/v44-lr8.log" NA_LOCAL_RULES=keep
{ [ "$rc" -eq 4 ] && grep -qF 'перенеси сам: [forward] iifname "wg0" accept' "$T/v44-lr8.log" && ! ls "$T/conf/na_filter.d/input"/40-kept-*.nft >/dev/null 2>&1; } || bad "v4.4 ручные правила: правило из forward (exit $rc)"
# эталон прошлого прогона: правило без своих адресов и портов (`tcp dport 443 drop`) тоже видно
rm -f "$NA_TEST_LIVE"; reset_t; run "$T/v44-lrA.log" TCP_PORTS=443
[ -s "$T/state/na_filter.generated" ] || bad "v4.4 ручные правила: эталон не сохранён"
awk '/# уже забаненные/ && !d { d = 1; print "        tcp dport 443 ct state new limit rate 5/second drop" } { print }' "$NFTF" > "$T/hand.nft"; cp "$T/hand.nft" "$NFTF"; rm -f "$NA_TEST_LIVE"
run "$T/v44-lrB.log"; { [ "$rc" -eq 4 ] && grep -qF 'tcp dport 443 ct state new limit rate 5/second drop' "$T/v44-lrB.log"; } || bad "v4.4 ручные правила: правило на известный порт не замечено (exit $rc)"
run "$T/v44-lrC.log" NA_LOCAL_RULES=keep; { [ "$rc" -eq 0 ] && grep -qF 'limit rate 5/second drop' "$NFTF"; } || bad "v4.4 ручные правила: …и не перенесено (exit $rc)"
rm -f "$NA_TEST_LIVE"; run "$T/v44-lrD.log"; [ "$rc" -eq 0 ] || bad "v4.4 ручные правила: после переноса снова остановка (exit $rc)"
# определение не прочитать — отказ, а не пустой перенос
rm -f "$NA_TEST_LIVE"; printf 'table inet na_filter {\n\tchain mine {\n\t\ttcp dport 443 drop\n\t}\n\tmap web {\n\t\ttype inet_service : verdict\n\t}\n\tchain input {\n\t\ttcp dport vmap @web\n\t}\n}\n' > "$NA_TEST_LIVE"
run "$T/v44-lrE.log" NA_LOCAL_RULES=keep
{ [ "$rc" -eq 4 ] && grep -qF 'map web (определение не прочитано)' "$T/v44-lrE.log" && ! ls "$T/conf/na_filter.d/table"/40-kept-*.nft >/dev/null 2>&1; } || bad "v4.4 ручные правила: пустой перенос принят за успех (exit $rc)"
rm -f "$NA_TEST_LIVE"
run "$T/v44-lr9.log" NA_LOCAL_RULES=да; [ "$rc" -eq 1 ] || bad "v4.4 ручные правила: мусор в NA_LOCAL_RULES принят"
unset NA_TEST_LIVE; reset_t

# ── копии списков fleet и блок-листов: поднимаются на ре-ране, а при выключенном модуле — убраны ──
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s/nft.log"\nexit 0\n' "$T" > "$T/bin/nft"; chmod +x "$T/bin/nft"
reset_t; : > "$T/nft.log"; mkdir -p "$T/state/blocklist.d"
echo '# fleet' > "$T/state/fleet.nft"; echo '# bl' > "$T/state/blocklist.nft"
run "$T/v44-snap.log" FLEET_SYNC=1 REMNAWAVE_NODES_URL=https://panel.example.com/n ENABLE_BLOCKLISTS=1
{ grep -qx -- "-f $T/state/fleet.nft" "$T/nft.log" && grep -qx -- "-f $T/state/blocklist.nft" "$T/nft.log"; } \
    || bad "v4.4 списки: ре-ран оставил наборы fleet/blocklist пустыми до первого тика"
# первый проход — юнитом в фоне: прямой вызов шёл наперегонки с таймером и съедал окно сейфти
{ grep -qx 'start --no-block na-fleet-sync.service' "$NA_TEST_SYSTEMCTL_LOG" && grep -qx 'start --no-block na-blocklist.service' "$NA_TEST_SYSTEMCTL_LOG"; } \
    || bad "v4.4 списки: первый проход не через systemd"
# подписанная ссылка: `&` раньше отвергался проверкой, хотя basic-auth и подпись — штатный способ
run "$T/v44-url.log" FLEET_SYNC=1 'REMNAWAVE_NODES_URL=https://u:p@panel.example.com/n.json?expires=1&sig=a%2Bb,c'
[ "$rc" -eq 0 ] && [ "$(. "$T/conf/fleet.env"; echo "$REMNAWAVE_NODES_URL")" = 'https://u:p@panel.example.com/n.json?expires=1&sig=a%2Bb,c' ] \
    || bad "v4.4 fleet.env: подписанная ссылка не принята или исказилась (exit $rc)"
run "$T/v44-url2.log" FLEET_SYNC=1 'REMNAWAVE_NODES_URL=https://panel.example.com/$(id)'
[ "$rc" -ne 0 ] || bad "v4.4 fleet.env: \$(…) в ссылке принят"
# umask 077 для fleet.env доставался всему остатку прогона
[ "$(stat -c %a "$T/conf/fleet.env")" = 600 ] || bad "v4.4 fleet.env: права $(stat -c %a "$T/conf/fleet.env"), ждали 600"
rm -f "$T/sys"/na-fleet-sync.*
( umask 022; run "$T/v44-umask.log" FLEET_SYNC=1 REMNAWAVE_NODES_URL=https://panel.example.com/n )
um="$(stat -c %a "$T/sys/na-fleet-sync.timer" 2>/dev/null || true)"
[ "$um" = 644 ] || bad "v4.4 umask: юнит создан с правами ${um:-?}"
run "$T/v44-off.log" FLEET_SYNC=0 ENABLE_BLOCKLISTS=0
{ grep -qx 'disable --now na-fleet-sync.timer' "$NA_TEST_SYSTEMCTL_LOG" && grep -qx 'disable --now na-blocklist.timer' "$NA_TEST_SYSTEMCTL_LOG"; } \
    || bad "v4.4 списки: модули выключены, а таймеры остались в автозагрузке"
grep -qF 'fleet.env с доступом к панели оставлен' "$T/v44-off.log" || bad "v4.4 списки: молчим про оставшийся на диске токен"
[ -e "$T/state/fleet.nft" ] || [ -e "$T/state/blocklist.nft" ] || [ -e "$T/state/blocklist.d" ] && bad "v4.4 списки: модули выключены, а копии остались (поднялись бы на буте)"
# ── MGMT_BLOCKLIST_URLS: правило только на порты управления, ссылка — вне юнита и протокола ──
reset_t; run "$T/mgmt.log" NODE_PORT=3000 TCP_PORTS=443 'MGMT_BLOCKLIST_URLS=https://u:S3CRET@lists.example.com/a.txt?sig=a%2Bb,c  https://lists.example.com/b.txt'
[ "$rc" -eq 0 ] || bad "mgmt: прогон упал (exit $rc): $(tail -2 "$T/mgmt.log")"
[ "$(grep -c 'counter name c_mgmt_list drop' "$NFTF")" -eq 2 ] && grep -qF 'tcp dport { 22, 3000 } ip  saddr @mgmt_blocklist_v4 counter name c_mgmt_list drop' "$NFTF" \
    || bad "mgmt: правило не на SSH и node-порт: $(grep c_mgmt_list "$NFTF")"
grep -qE '@blocklist_v4' "$NFTF" && bad "mgmt: без ENABLE_BLOCKLISTS поставлен общий блок-лист"
[ "$(cat "$T/conf/mgmt-blocklist.urls")" = "$(printf 'https://u:S3CRET@lists.example.com/a.txt?sig=a%%2Bb,c\nhttps://lists.example.com/b.txt')" ] || bad "mgmt: ссылки в файле исказились"
[ "$(stat -c %a "$T/conf/mgmt-blocklist.urls")" = 600 ] || bad "mgmt: права файла ссылок $(stat -c %a "$T/conf/mgmt-blocklist.urls"), ждали 600"
[ "$(grep -c '^ExecStart=' "$T/sys/na-blocklist.service")" = 1 ] && grep -q 'na-blocklist-update mgmt$' "$T/sys/na-blocklist.service" || bad "mgmt: юнит запускает не то: $(grep ^ExecStart= "$T/sys/na-blocklist.service")"
! grep -qr S3CRET "$T/sys" "$T/mgmt.log" || bad "mgmt: пароль из ссылки попал в юнит или на экран"
# ре-ран без ENV берёт ссылки из conf; оба модуля — один таймер, два прохода
echo '# mgmt' > "$T/state/mgmt_blocklist.nft"; : > "$T/nft.log"; run "$T/mgmt2.log" ENABLE_BLOCKLISTS=1
grep -q 'c_mgmt_list drop' "$NFTF" || bad "mgmt: ре-ран без ENV потерял списки"
[ "$(grep -c '^ExecStart=' "$T/sys/na-blocklist.service")" = 2 ] || bad "mgmt: вместе с ENABLE_BLOCKLISTS должно быть два прохода"
grep -qx -- "-f $T/state/mgmt_blocklist.nft" "$T/nft.log" || bad "mgmt: ре-ран оставил набор пустым до первого тика"
# сменили ссылку — прежний список не поднимаем
: > "$T/nft.log"; run "$T/mgmt3.log" MGMT_BLOCKLIST_URLS=https://lists.example.com/c.txt
[ "$rc" -eq 0 ] && [ ! -e "$T/state/mgmt_blocklist.nft" ] && ! grep -q 'mgmt_blocklist.nft' "$T/nft.log" || bad "mgmt: после смены ссылки поднят прежний список (exit $rc)"
# порт node-агента, который открыт и клиентам, не режем
run "$T/mgmt4.log" NODE_PORT=443 TCP_PORTS=443
grep -qF 'tcp dport { 22 } ip  saddr @mgmt_blocklist_v4' "$NFTF" && grep -qF 'node-порт 443 есть и в TCP_PORTS' "$T/mgmt4.log" || bad "mgmt: список действует на клиентский порт"
# выключили — ни правила, ни таймера, ни копий, ни ссылок; своё старое правило — не «ручное»
mkdir -p "$T/state/mgmt_blocklist.d"; : > "$NA_TEST_SYSTEMCTL_LOG"; run "$T/mgmt6.log" MGMT_BLOCKLIST_URLS=none ENABLE_BLOCKLISTS=0
[ "$rc" -eq 0 ] || bad "mgmt: выключение остановило прогон (exit $rc): $(tail -2 "$T/mgmt6.log")"
grep -q 'mgmt_blocklist' "$NFTF" && bad "mgmt: выключен, а правило осталось"
grep -qx 'disable --now na-blocklist.timer' "$NA_TEST_SYSTEMCTL_LOG" || bad "mgmt: выключен, а таймер остался"
[ -e "$T/state/mgmt_blocklist.d" ] || [ -e "$T/conf/mgmt-blocklist.urls" ] && bad "mgmt: выключен, а копии или ссылки остались"
# open: порт node-агента может быть inbound'ом
reset_t; run "$T/mgmt5.log" FW_MODE=open NODE_PORT=3000 MGMT_BLOCKLIST_URLS=https://lists.example.com/c.txt
grep -qF 'tcp dport { 22 } ip  saddr @mgmt_blocklist_v4' "$NFTF" || bad "mgmt: open: правило должно быть только на SSH (exit $rc)"
# без файрвола наборов нет: настройка не мешает прогону, таймер и файл ссылок не ставятся
reset_t; run "$T/mgmt-skip.log" FW_MODE=skip MGMT_BLOCKLIST_URLS=https://lists.example.com/c.txt
[ "$rc" -eq 0 ] && grep -qF 'блоклисты живут в сетах na_filter — пропущены' "$T/mgmt-skip.log" || bad "mgmt: FW_MODE=skip упал или промолчал (exit $rc): $(tail -2 "$T/mgmt-skip.log")"
{ [ ! -e "$T/conf/mgmt-blocklist.urls" ] && [ ! -e "$T/sys/na-blocklist.timer" ]; } || bad "mgmt: FW_MODE=skip поставил таймер или файл ссылок"
for u in http://lists.example.com/a.txt 'https://lists.example.com/$(id)' 'https://u:S3CRET@lists.example.com/a"b' ftp://x; do
    run "$T/mgmt7.log" "MGMT_BLOCKLIST_URLS=$u"
    { [ "$rc" -ne 0 ] && ! grep -q S3CRET "$T/mgmt7.log"; } || bad "mgmt: принята ссылка $u или пароль попал на экран"
done
printf '#!/bin/sh\nexit 0\n' > "$T/bin/nft"; chmod +x "$T/bin/nft"

# ── na-fw-top-talkers: TCP_PORTS=none — не повод молча считать :443; отказ ss — ошибка ──
reset_t; run "$T/v44-tt.log" TCP_PORTS=none
set +e
OUT="$(bash "$T/sbin/na-fw-top-talkers" 2>&1)"; rc=$?
set -e
{ [ "$rc" -ne 0 ] && grep -q 'TCP_PORTS=none' <<<"$OUT"; } || bad "v4.4 top-talkers: при TCP_PORTS=none — «$OUT» (код $rc)"
bash "$T/sbin/na-fw-top-talkers" 8443 | grep -c '198.51.100.7' >/dev/null || bad "v4.4 top-talkers: явный порт не разобран"
mv "$T/bin/ss" "$T/bin/ss.ok"; printf '#!/bin/sh\nexit 1\n' > "$T/bin/ss"; chmod +x "$T/bin/ss"
bash "$T/sbin/na-fw-top-talkers" 8443 >/dev/null 2>&1 && bad "v4.4 top-talkers: ss упал, а код 0"
mv "$T/bin/ss.ok" "$T/bin/ss"

if [ "$fail" -ne 0 ]; then
    echo "=== ХВОСТ ЛОГА (strict) ==="; tail -25 "$LOG"
    echo "APPLY-SMOKE: FAIL"; exit 1
fi
echo "APPLY-SMOKE: OK (apply-path protect.sh чист под set -u в режимах strict/open/skip + node-port детект/фолбэк/mismatch/caddy-auth, модули и артефакты на месте)"
