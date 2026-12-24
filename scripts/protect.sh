#!/usr/bin/env bash
#
# protect.sh — 🛡 Защита ноды.
#   • nftables (своя таблица inet na_filter, БЕЗ flush ruleset — сосуществует с
#     CrowdSec-bouncer и Docker-NAT):
#       AntiScan (portscan→autoban), flag-drop (XMAS/NULL/SYN+FIN/SYN+RST/FIN+RST/…),
#       anti-spoofing (bogon на WAN), SYN-flood + UDP-flood (per-IP rate-limit),
#       connect-flood SSH (per-IP→бан), per-IP connlimit (ct count), ICMP rate-limit.
#   • CrowdSec + crowdsec-firewall-bouncer-nftables — поведенческий IPS и community-блоклист.
#   • Авто-whitelist IP, с которого ты сейчас по SSH + сейфти-таймер от самоблокировки.
#
# Откат: scripts/rollback.sh protect
#
# ENV (всё опционально):
#   SSH_PORT, TCP_PORTS=443,2087, UDP_PORTS=443,2087
#   NODE_PORT=auto                     порт(ы) node-agent через запятую; auto = детект с
#                                      ноды (env контейнера remnawave/node → .env → ss),
#                                      не нашлось → оба известных дефолта 2222,3000
#   NODE_PORT_AUTOWL=auto              при whitelist-only пускать текущих established-пиров
#                                      node-порта отдельным сетом na_nodeport_wl_* (анти-
#                                      самоотстрел панели); auto|0|1
#   WHITELIST="1.2.3.4,5.6.7.0/24"     IP/CIDR панели/мониторинга (v4 и v6)
#   SYN_RATE=200  SYN_BURST=400        per-IP лимит новых TCP-конн./сек на сервисный порт
#   UDP_RATE=200  UDP_BURST=400        per-IP лимит UDP пакетов/сек
#   CONN_LIMIT=2048                    макс. одновременных конн. с одного IP (ct count)
#   SSH_RATE=6    SSH_BURST=5          per-IP новых SSH/мин до бана
#   SSH_BAN_TIME=24h  PORTSCAN_BAN_TIME=1h
#   PORTSCAN_LOG_RATE=60               строк [na portscan] в МИНУТУ в журнал (0 = не
#   PORTSCAN_LOG_BURST=30              логировать вовсе; на бан не влияет — он по meter'ам)
#   ENABLE_PORTSCAN_BAN=1  ENABLE_CROWDSEC=1  ENABLE_SYNPROXY=0
#   MGMT_BLOCKLIST_URLS="https://…"    списки адресов по ссылкам оператора: действуют ТОЛЬКО на
#                                      порты SSH и node-агента, клиентские порты их не видят
#   NA_LOCAL_RULES=keep|drop             правила, вписанные руками в na_filter.nft: перенести в na_filter.d
#                                        и продолжить | стереть. Не задан — прогон остановится (код 4)
#   CROWDSEC_STRICT=1                  ставить CrowdSec ТОЛЬКО из пиннингованного APT-репо;
#                                      не поднялся — пропустить (0 = разрешить curl|bash)
#   UDP_BULK_PORTS=""                  порты объёмного UDP-туннеля (Hysteria2/TUIC): свой,
#   UDP_BULK_RATE=50000                намного более высокий per-IP потолок, иначе общий
#   UDP_BULK_BURST=100000              UDP_RATE душит туннель до ~2 Мбит/с
#   FW_MODE=strict|open|skip           strict: блок всех портов, кроме разрешённых (дефолт);
#                                      open: защита без блокировки прочих портов (3x-ui);
#                                      skip: nftables не трогать вообще (только CrowdSec)
#   CROWDSEC_ENROLL_KEY=...            enroll в CrowdSec Console (опц.)
#   SAFETY_DELAY=300  DRY_RUN=0  REMNAWAVE_NONINTERACTIVE=1

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"

require_root
detect_os

# Один прогон protect за раз. Параллельные запуски (оркестратор из панели + руками)
# не рвут nft-транзакцию, но перекрываются сейфти-таймером: таймер прогона A удалит
# таблицу, которую прогон B уже применил и подтвердил. NA_NO_LOCK=1 — отключить.
if [[ "${NA_NO_LOCK:-0}" != "1" && "${DRY_RUN:-0}" != "1" ]] && command -v flock >/dev/null 2>&1 && mkdir -p "$STATE_DIR" 2>/dev/null; then
    exec 9>"$STATE_DIR/protect.lock"
    flock -n 9 || { err "уже идёт другой прогон protect.sh (лок $STATE_DIR/protect.lock) — не мешаю"; exit 1; }
fi

# DRY_RUN ничего не оставляет на системе: ни каталога бэкапа, ни пакетов, ни модулей ядра
if [[ "${DRY_RUN:-0}" == "1" ]]; then BACKUP=/nonexistent; else BACKUP="$(backup_dir)"; mkdir -p "$CONF_DIR"; fi

# SSH_PORT задан оператором (ENV сейчас) — запоминаем ДО подхвата conf: после него ключ
# «задан» всегда, и отличить намерение оператора от сохранённого автодетекта уже нельзя.
NA_SSH_PORT_ENV="${SSH_PORT:-}"
NA_NPWL_ENV="${NODE_PORT_WHITELIST_ONLY:-}"

# Подхватываем сохранённый конфиг ноды (если есть): ре-ран без ENV не сбрасывает
# поднятые под эту ноду ручки на дефолты. ENV по-прежнему всё переопределяет. Пустой ENV
# значит «как в conf» (обёртка с незаданной переменной не должна молча стереть whitelist);
# явное «пусто» — слово none (WHITELIST=none, UDP_PORTS=none, NODE_PORT=none).
load_conf "$CONF_DIR/protect.conf"

# ─── Параметры ───────────────────────────────────────────────────────────────
# SSH_PORT: явный (ENV / помечен explicit в conf) — как есть. Сохранённый БЕЗ пометки —
# это автодетект прошлых версий (до v4.2 он персистился и на ре-ране побеждал новый
# детект: сменил порт sshd — strict открывал старый). Такой сверяем с фактом: совпал —
# дальше не храним; расходится — открываем ОБА и предупреждаем.
NA_SSH_DETECTED="$(detect_ssh_port)"
NA_EXPLICIT_KEYS=""; NA_SSH_SAVE=""
if [[ -n "$NA_SSH_PORT_ENV" ]] || conf_is_explicit "$CONF_DIR/protect.conf" SSH_PORT; then
    NA_EXPLICIT_KEYS+=" SSH_PORT"
elif [[ -n "${SSH_PORT:-}" && "$SSH_PORT" != "$NA_SSH_DETECTED" ]]; then
    # В conf остаётся ИСХОДНОЕ значение без метки explicit: сверка (и это предупреждение) идёт
    # на каждом прогоне, пока оператор не закрепит порт, — а не «оба порта навсегда».
    warn "SSH_PORT=$SSH_PORT в protect.conf сохранён старой версией (автодетект), а sshd сейчас слушает $NA_SSH_DETECTED — открываю ОБА; закрепи нужный: SSH_PORT=<порт> ре-ран"
    NA_SSH_SAVE="$SSH_PORT"
    for _p in ${NA_SSH_DETECTED//,/ }; do [[ ",$SSH_PORT," == *",$_p,"* ]] || SSH_PORT+=",$_p"; done
    unset _p
else
    SSH_PORT=""
fi
SSH_PORT="${SSH_PORT:-$NA_SSH_DETECTED}"
TCP_PORTS="${TCP_PORTS:-443,2087}"
UDP_PORTS="${UDP_PORTS:-443,2087}"
# Порт(ы) node-agent. 'auto' (дефолт) = взять с самой ноды: env работающего контейнера
# remnawave/node → .env compose-каталога → ss (процесс rw-node). Remnawave node 2.x
# слушает :3000, старые гайды ставили :2222 — захардкоженный дефолт при несовпадении
# МОЛЧА отрезал панель от ноды (strict: не перечисленный порт падает в catch-all drop).
# Детект не нашёл ничего и прошлых прогонов не было → правила на ОБА дефолта (2222,3000).
NODE_PORT="${NODE_PORT:-auto}"
NODE_PORT_FALLBACK="2222,3000"
NODE_PORT_LAST="${NODE_PORT_LAST:-}"    # кэш последнего удачного детекта (persist)
WHITELIST="${WHITELIST:-}"
SYN_RATE="${SYN_RATE:-200}";  SYN_BURST="${SYN_BURST:-400}"
UDP_RATE="${UDP_RATE:-200}";  UDP_BURST="${UDP_BURST:-400}"
# Порты, по которым идёт объёмный туннельный UDP (Hysteria2/TUIC), а не запросы к сервису.
# UDP-лимит видит только НОВЫЕ потоки: после первого ответа сервиса поток established и проходит
# правилом выше. Но до ответа клиент успевает отправить пачку (0-RTT, port hopping — каждый
# прыжок порта это новый поток), и за CGNAT таких клиентов много: 200 пакетов/с на адрес режут
# их рукопожатия, клиент ретранслитит и видит огромную задержку либо N/A. Перечисленные здесь
# порты получают свой, намного более высокий per-IP потолок. Пусто по умолчанию: ослабление
# лимита должно быть осознанным. Порт должен присутствовать и в UDP_PORTS.
UDP_BULK_PORTS="${UDP_BULK_PORTS:-}"
UDP_BULK_RATE="${UDP_BULK_RATE:-50000}"; UDP_BULK_BURST="${UDP_BULK_BURST:-100000}"
# CONN_LIMIT — потолок ОДНОВРЕМЕННЫХ конн. с одного IP. За CGNAT (мобильные операторы,
# частый кейс в RU/IR) один egress-IP агрегирует много абонентов → держим с большим
# запасом, чтобы не рубить целые операторские пулы. Реальный VLESS-юзер — десятки конн.
CONN_LIMIT="${CONN_LIMIT:-2048}"
ICMP_RATE="${ICMP_RATE:-10}"; ICMP_BURST="${ICMP_BURST:-20}"   # PER-IP (не глобально)
SSH_RATE="${SSH_RATE:-6}";    SSH_BURST="${SSH_BURST:-5}"
SSH_BAN_TIME="${SSH_BAN_TIME:-24h}"
PORTSCAN_BAN_TIME="${PORTSCAN_BAN_TIME:-1h}"
# Порог автобана за скан: банить IP только если он бьёт по закрытым портам БЫСТРЕЕ
# порога (реальный сканер). Одиночные шальные SYN из CGNAT-пула не банят весь оператор.
PORTSCAN_RATE="${PORTSCAN_RATE:-15}"; PORTSCAN_BURST="${PORTSCAN_BURST:-30}"  # /minute, per-IP
# Сколько строк `[na portscan]` в МИНУТУ пишем в журнал (единицы как у PORTSCAN_RATE).
# До v4.1 тут было 5/second — до 432 000 строк в сутки. Вместе с journald-капом, который
# ставит наш же optimize (SystemMaxUse=300M), это давало на публичной ноде ГЛУБИНУ
# журнала меньше суток: скан вытеснял историю входов, а на Debian minimal journald —
# единственный её источник (ни rsyslog, ни wtmp). Замер флота: 405 822 строки за буту,
# журнал 291.8 МБ, самая старая запись — 20 часов назад (issue #35).
# 60/минуту (≈1/с) хватает, чтобы увидеть скан и построить топ сканеров в na-report.
# 0 = лог-правило анти-скана не ставится вовсе: САМ БАН от этого не меняется — он
# работает по meter'ам (add @suspect / add @autoban), а не по строкам лога.
PORTSCAN_LOG_RATE="${PORTSCAN_LOG_RATE:-60}"; PORTSCAN_LOG_BURST="${PORTSCAN_LOG_BURST:-30}"
ENABLE_PORTSCAN_BAN="${ENABLE_PORTSCAN_BAN:-1}"
ENABLE_CROWDSEC="${ENABLE_CROWDSEC:-1}"
# CROWDSEC_STRICT=1 (дефолт с v4.0) — никакого curl|bash-фоллбэка: не поднялся
# пиннингованный репо, значит CrowdSec просто не ставим. Фоллбэк форсируется атакующим
# (достаточно сделать packagecloud недостижимым — egress-фильтр, DNS), а это подмена
# проверенного по отпечатку APT-репо на неверифицированный код из сети, запускаемый
# root'ом. Осознанно ослабить до прежнего поведения можно `CROWDSEC_STRICT=0`.
CROWDSEC_STRICT="${CROWDSEC_STRICT:-1}"
ENABLE_SYNPROXY="${ENABLE_SYNPROXY:-0}"
# Режим файрвола:
#   strict — input policy drop: открыты ТОЛЬКО SSH/сервисные/node-agent порты
#            (Remnawave node: все нужные порты известны заранее).
#   open   — вся защита (bad-flags/анти-спуф/SYN+UDP-flood/SSH-бан/CrowdSec) активна,
#            но НЕ перечисленные порты НЕ блокируются (3x-ui: inbound-порты создаются
#            из панели динамически — strict их молча отрезал бы).
#   skip   — nftables-файрвол не ставится вообще (CrowdSec/ctguard — по своим флагам);
#            печатаем инструкцию, как закрыть порты вручную.
# Пусто = спросить интерактивно (с автодетектом 3x-ui); неинтерактивно = strict.
FW_MODE="${FW_MODE:-}"
SAFETY_DELAY="${SAFETY_DELAY:-300}"
DRY_RUN="${DRY_RUN:-0}"
WAN="$(default_iface || true)"

# ── v3.0: ban-once, защита node-port, блоклисты, fleet-sync, ctguard ──────────
# ban-once: первое нарушение → suspect (наблюдение, без drop), второе в окне →
# confirmed (drop). Режет ложные баны за CGNAT. 1=вкл (дефолт), 0=сразу банить.
ENABLE_BANONCE="${ENABLE_BANONCE:-1}"
SUSPECT_TIME="${SUSPECT_TIME:-30m}"        # окно наблюдения за «подозреваемым»
# node-agent порт: открыт миру (мягкий лимит) или только whitelist. 'auto' =
# whitelist-only, если оператор задал WHITELIST (значит, знает свой доверенный набор);
# если WHITELIST пуст — оставляем мягкий лимит, чтобы не отрезать неизвестную панель.
NODE_PORT_WHITELIST_ONLY="${NODE_PORT_WHITELIST_ONLY:-auto}"
# До v4.4 в conf сохранялось уже ВЫЧИСЛЕННОЕ 0/1, и на ре-ране оно выглядело выбором оператора:
# нода, поставленная без WHITELIST, держала контрол-порт открытым миру и после того, как
# WHITELIST задали, а поставленная с ним переставала подхватывать адрес панели. Значение без
# метки explicit, которое и так дало бы auto при тогдашнем WHITELIST, — это прежнее auto.
if [[ -n "$NA_NPWL_ENV" ]]; then
    [[ "$NA_NPWL_ENV" == auto ]] || NA_EXPLICIT_KEYS+=" NODE_PORT_WHITELIST_ONLY"
elif conf_is_explicit "$CONF_DIR/protect.conf" NODE_PORT_WHITELIST_ONLY; then
    NA_EXPLICIT_KEYS+=" NODE_PORT_WHITELIST_ONLY"
elif [[ "$NODE_PORT_WHITELIST_ONLY" =~ ^[01]$ ]]; then
    _wl_conf="$(sed -nE 's/^: "\$\{WHITELIST:?=([^}]*)\}".*/\1/p' "$CONF_DIR/protect.conf" 2>/dev/null | tail -1)"
    _was=1; [[ -z "$_wl_conf" || "$_wl_conf" == none ]] && _was=0
    if [[ "$NODE_PORT_WHITELIST_ONLY" == "$_was" ]]; then NODE_PORT_WHITELIST_ONLY=auto
    else NA_EXPLICIT_KEYS+=" NODE_PORT_WHITELIST_ONLY"; fi
    unset _wl_conf _was
fi
# Анти-самоотстрел панели: при whitelist-only текущие established-пиры node-порта
# (= панель, даже если её IP забыли в WHITELIST) пускаются отдельным сетом
# na_nodeport_wl_* (ТОЛЬКО этот порт, не общий whitelist) и персистятся. 'auto' =
# включено, когда whitelist-only ВЫВЕЛСЯ сам из заданного WHITELIST; при явном
# NODE_PORT_WHITELIST_ONLY=1 уважаем строгий intent (только warn). 1=форс, 0=выкл.
NODE_PORT_AUTOWL="${NODE_PORT_AUTOWL:-auto}"
NODE_PORT_PEERS="${NODE_PORT_PEERS:-}"   # персист авто-подхваченных пиров (IP через ,)
# Статич-блоклисты (Spamhaus DROP + FireHOL L1 [+ Tor]) — opt-in, обновляются таймером.
ENABLE_BLOCKLISTS="${ENABLE_BLOCKLISTS:-0}"
BLOCK_TOR="${BLOCK_TOR:-0}"
BLOCKLIST_REFRESH="${BLOCKLIST_REFRESH:-12h}"
# Списки по ссылкам оператора (https, через пробел) — ТОЛЬКО на порты управления: SSH и
# node-агент. На всех портах список одиночных адресов отрезал бы клиентов за CGNAT, где один
# заражённый телефон портит репутацию тысячам соседей (как community-лист CrowdSec до v4.2).
MGMT_BLOCKLIST_URLS="${MGMT_BLOCKLIST_URLS:-}"
# Remnawave fleet auto-sync: ноды флота сами держат IP друг друга в whitelist.
# 'auto' = вкл при заданных REMNAWAVE_URL+TOKEN (или REMNAWAVE_NODES_URL); 1=форс; 0=выкл.
# REMNAWAVE_NODES_URL — альтернатива БЕЗ токена панели на ноде: статический JSON того же
# вида, что /api/nodes (панель публикует кроном, доступ ограничить basic-auth/allowlist),
# либо plain-text: адрес/hostname на строку, # — комментарий. Снимает blast-radius
# полноценного API-токена, лежащего на каждой ноде.
REMNAWAVE_URL="${REMNAWAVE_URL:-}"
REMNAWAVE_TOKEN="${REMNAWAVE_TOKEN:-}"
REMNAWAVE_NODES_URL="${REMNAWAVE_NODES_URL:-}"
# Caddy Security / Tiny Auth перед панелью → заголовок X-Api-Key (как subscription-page).
# REMNAWAVE_CADDY_TOKEN — алиас (bedolaga-бот); приоритет у CADDY_AUTH_API_TOKEN.
CADDY_AUTH_API_TOKEN="${CADDY_AUTH_API_TOKEN:-${REMNAWAVE_CADDY_TOKEN:-}}"
FLEET_SYNC="${FLEET_SYNC:-auto}"
FLEET_SYNC_INTERVAL="${FLEET_SYNC_INTERVAL:-5min}"
# conntrack phantom-eviction (защита от distributed connect-and-hold) — opt-in,
# по умолчанию observe-режим (только лог, без эвикта), включать осознанно.
ENABLE_CTGUARD="${ENABLE_CTGUARD:-0}"
NA_CTG_ENFORCE="${NA_CTG_ENFORCE:-0}"
NA_CTG_PHANTOM_MIN="${NA_CTG_PHANTOM_MIN:-4000}"  # conntrack-порог «холдера» (выше CGNAT-churn)
NA_CTG_LIVE_FLOOR="${NA_CTG_LIVE_FLOOR:-2}"       # ≤ столько живых сокетов = фантом
NA_CTG_COARSE_MULT="${NA_CTG_COARSE_MULT:-3}"     # дамп conntrack только если ct ≥ ss×N
NA_CTG_BANTIME="${NA_CTG_BANTIME:-15m}"
NA_CTG_INTERVAL="${NA_CTG_INTERVAL:-20s}"
# Где действуют блок-листы CrowdSec. ssh (дефолт с v4.2) — только SSH-порт: community-лист
# CAPI (~25k адресов) на ВСЕХ портах отрезал целые пулы мобильных абонентов за CGNAT (адрес
# попал в лист за чужой перебор — аудит флота: сотни тысяч дропов клиентского трафика на
# ноде, где это не сузили руками). all — как раньше, на всех портах (bouncer сам ставит
# правила). CrowdSec на ноде парсит только журнал sshd, так что его собственные решения —
# это переборщики SSH: для них SSH-порт и есть нужная область.
CROWDSEC_SCOPE="${CROWDSEC_SCOPE:-ssh}"
# Опубликованные Docker-порты (bridge, DNAT) идут через hook forward и цепочку input не
# проходят: до v4.2 на них не действовали ни autoban, ни блок-листы, ни анти-спуф. 1 (дефолт)
# — в forward для НОВЫХ DNAT-соединений те же вердикты по источнику, что в input
# (whitelist → пропуск, autoban/blocklist/bogon → drop). 0 — forward не трогаем.
DNAT_GUARD="${DNAT_GUARD:-1}"
# Анти-амплификация: новые UDP на сервисные порты с исходных портов отражателей (DNS, NTP,
# SSDP, memcached, CLDAP, chargen) — это отражённый флуд, а не клиенты: per-IP лимиты против
# тысяч отражателей бессильны. Ответы на свои запросы ноды — established, их не касается.
UDP_AMP_DROP="${UDP_AMP_DROP:-1}"

# 3x-ui на этой машине? У него панель + inbound-порты создаются динамически —
# strict-файрвол молча отрежет всё, чего нет в TCP_PORTS/UDP_PORTS. Детект по
# типовым артефактам установщика 3x-ui/x-ui.
xui_detected() {
    [[ -f /etc/systemd/system/x-ui.service || -d /usr/local/x-ui ]] && return 0
    command -v x-ui >/dev/null 2>&1
}

if [[ -t 0 && -z "${REMNAWAVE_NONINTERACTIVE:-}" && "$DRY_RUN" != "1" && "${CROWDSEC_PROBE:-0}" != "1" ]]; then
    title "Параметры защиты"
    _fwdef="$FW_MODE"
    if [[ -z "$_fwdef" ]]; then _fwdef=strict; xui_detected && _fwdef=open; fi
    echo "Режим файрвола — блокировать ли все порты, кроме явно разрешённых:"
    echo "  1) strict — да: открыты только SSH + сервисные + node-agent порты"
    echo "              (Remnawave node: нужные порты известны заранее)"
    echo "  2) open   — нет: анти-флуд/баны/анти-спуф работают, прочие порты НЕ блокируются"
    echo "              (3x-ui: inbound-порты создаются из панели динамически)"
    echo "  3) skip   — файрвол не трогать вообще (только CrowdSec);"
    echo "              подскажу, как закрыть порты вручную"
    xui_detected && warn "Обнаружен 3x-ui: strict заблокирует панель и все не перечисленные inbound'ы!"
    _v=""; read -rp "Режим файрвола [1-3 или strict/open/skip, дефолт $_fwdef]: " _v || true
    case "${_v:-$_fwdef}" in
        1|strict) FW_MODE=strict;;
        2|open)   FW_MODE=open;;
        3|skip)   FW_MODE=skip;;
        *) warn "«$_v» не понял — беру $_fwdef"; FW_MODE="$_fwdef";;
    esac
    if [[ "$FW_MODE" != "skip" ]]; then
        read -rp "SSH порт                         [$SSH_PORT]: "  _v && SSH_PORT="${_v:-$SSH_PORT}"
        [[ -n "${_v:-}" ]] && NA_EXPLICIT_KEYS+=" SSH_PORT"
        read -rp "TCP порты сервиса (через ,)       [$TCP_PORTS]: " _v && TCP_PORTS="${_v:-$TCP_PORTS}"
        read -rp "UDP порты сервиса (через ,)       [$UDP_PORTS]: " _v && UDP_PORTS="${_v:-$UDP_PORTS}"
        # node-agent порт — понятие Remnawave; в open-режиме его правила не ставятся
        [[ "$FW_MODE" == "strict" ]] && read -rp "Порт node-agent (auto = детект)  [$NODE_PORT]: " _v && NODE_PORT="${_v:-$NODE_PORT}"
    fi
    # в подсказке — то, что оставит Enter (список из protect.conf/ENV): «[пусто]» при живом
    # списке подталкивало вписать «свой» адрес — и заменить им весь список (панель выпадала)
    read -rp "Whitelist IP/CIDR (панель, твои)  [${WHITELIST:-пусто}]: " _v && WHITELIST="${_v:-$WHITELIST}"
fi
# Неинтерактивно и без явного FW_MODE — strict (прежнее поведение не меняется).
[[ -z "$FW_MODE" ]] && FW_MODE=strict

# Списки портов: пробел — такой же разделитель, как запятая, пустые элементы убираются.
# «443, 8443» и «443 8443» — естественный ввод в интерактиве (с v4.3 меню install.sh задаёт
# эти вопросы и под curl|bash) — ронял прогон уже после всех ответов; «,22», «22,,2222» и
# хвостовая запятая проходили проверку и уходили в ruleset как `{ , 22 }`, и nft отвергал файл
# только после установки CrowdSec. Пробелы именно заменяются на запятые, а не вырезаются:
# «443 80» иначе склеилось бы в валидный порт 44380. Список из одних разделителей — ошибка,
# а не «портов нет»: закрыть все порты сервиса — осознанное слово none.
# Ведущие нули снимаем: `0443` nft читает как восьмеричное — открывался порт 291, а не 443.
_norm_port_list() {
    local v="${1//[[:space:]]/,}" x out=""
    for x in ${v//,/ }; do
        [[ "$x" =~ ^[0-9]{1,9}$ ]] && x=$(( 10#$x ))
        [[ ",$out," == *",$x,"* ]] && continue   # «443,443» nft до 1.0.6 отвергал вместе со всем файлом
        out+="${out:+,}$x"
    done
    printf '%s' "$out"
}
# WHITELIST из оркестратора бывает многострочным (YAML «|»): пробелы и переводы строк — те же
# разделители. Перевод строки в значении save_conf записать не может — список выпадал из conf.
for _k in WHITELIST NODE_PORT_PEERS; do
    _v="${!_k:-}"; _v="${_v//[[:space:]]/,}"
    while [[ "$_v" == *,,* ]]; do _v="${_v//,,/,}"; done
    _v="${_v#,}"; printf -v "$_k" '%s' "${_v%,}"
done
for _k in SSH_PORT TCP_PORTS UDP_PORTS NODE_PORT UDP_BULK_PORTS; do
    _v="$(_norm_port_list "${!_k:-}")"
    if [[ -n "${!_k:-}" && -z "$_v" ]]; then
        # SSH_PORT слова none не знает — закрыть SSH нельзя (локаут)
        err "$_k='${!_k}' — ни одного порта$([[ "$_k" != SSH_PORT ]] && echo ' (закрыть все — словом none)')"; exit 1
    fi
    printf -v "$_k" '%s' "$_v"
done
unset _k _v

# none = осознанно пусто (пустой ENV — «как в conf», см. load_conf выше). В conf уходит само
# слово none — иначе на следующем прогоне вернулся бы встроенный дефолт (UDP_PORTS → 443,2087).
NA_NONE_KEYS=""
for _k in TCP_PORTS UDP_PORTS WHITELIST UDP_BULK_PORTS NODE_PORT_PEERS MGMT_BLOCKLIST_URLS; do
    if [[ "${!_k:-}" == none ]]; then NA_NONE_KEYS+=" $_k"; printf -v "$_k" '%s' ""; fi
done
unset _k

# ─── Валидация ───────────────────────────────────────────────────────────────
_is_port()  { [[ "$1" =~ ^[0-9]+$ ]] && (( $1>=1 && $1<=65535 )); }
validate_port_list() {
    local v="$1" name="$2" p
    [[ -z "$v" ]] && return 0
    [[ "$v" =~ ^[0-9,]+$ ]] || { err "$name: '$v' — только цифры и запятые"; return 1; }
    for p in ${v//,/ }; do _is_port "$p" || { err "$name: '$p' вне 1..65535"; return 1; }; done
}
# SSH_PORT допускает список (sshd на двух портах — типичная миграция порта).
[[ -n "$SSH_PORT" ]] || { err "SSH_PORT пуст"; exit 1; }
validate_port_list "$SSH_PORT" SSH_PORT || exit 1
[[ "$NODE_PORT" == "auto" || "$NODE_PORT" == "none" ]] || validate_port_list "$NODE_PORT" NODE_PORT || exit 1
validate_port_list "$TCP_PORTS" TCP_PORTS || exit 1
validate_port_list "$UDP_PORTS" UDP_PORTS || exit 1
# Список, а не число: валидировать его как uint — значит уронить любой прогон с дефолтом
# (пустая строка не uint), поэтому только validate_port_list, который пустое пропускает.
validate_port_list "$UDP_BULK_PORTS" UDP_BULK_PORTS || exit 1
# кэш прошлого детекта приходит из conf — битый молча сбрасываем (уйдёт в nft-ruleset)
validate_port_list "$NODE_PORT_LAST" NODE_PORT_LAST 2>/dev/null || NODE_PORT_LAST=""

# Числовые/duration параметры тоже валидируем: они разворачиваются в nft-ruleset и
# (SAFETY_DELAY) в sh-таймер. Тулкит параметризуется неинтерактивно из панели/оркестратора,
# поэтому непровалидированный ENV здесь — не «root сам себе», а реальный вектор.
_is_uint()     { [[ "$1" =~ ^[0-9]{1,9}$ ]]; }
_is_duration() { [[ "$1" =~ ^[0-9]{1,9}(s|m|h|d)?$ ]]; }
# systemd-time (OnUnitActiveSec): один числовой терм с опц. словом-единицей. Уходит
# в .timer-юнит → валидируем, чтобы непровалидированный ENV не дописал директив.
_is_systime()  { [[ "$1" =~ ^[0-9]{1,9}(s|sec|m|min|h|hr|d|day)?$ ]]; }
# Ведущие нули снимаем и здесь: `SSH_RATE=08` — «целое число», но $(( )) читает его восьмеричным и падает,
# а Bash при этом бросает весь блок файрвола и идёт дальше мимо set -e: прогон писал «Готово» с кодом 0,
# не применив ни одного правила, и сохранял то же значение для следующих.
_no_zeros() { local n="${1%%[a-z]*}"; printf '%s%s' "$((10#$n))" "${1#"$n"}"; }
for _k in SYN_RATE SYN_BURST UDP_RATE UDP_BURST UDP_BULK_RATE UDP_BULK_BURST CONN_LIMIT ICMP_RATE ICMP_BURST \
          SSH_RATE SSH_BURST PORTSCAN_RATE PORTSCAN_BURST PORTSCAN_LOG_RATE PORTSCAN_LOG_BURST SAFETY_DELAY \
          NA_CTG_PHANTOM_MIN NA_CTG_LIVE_FLOOR NA_CTG_COARSE_MULT; do
    _is_uint "${!_k}" || { err "$_k='${!_k}' — ожидается целое число (до 9 цифр)"; exit 1; }
    printf -v "$_k" '%s' "$(_no_zeros "${!_k}")"
done
for _k in SSH_BAN_TIME PORTSCAN_BAN_TIME SUSPECT_TIME NA_CTG_BANTIME; do
    _is_duration "${!_k}" || { err "$_k='${!_k}' — ожидается число с опц. суффиксом s|m|h|d"; exit 1; }
    printf -v "$_k" '%s' "$(_no_zeros "${!_k}")"
done
for _k in BLOCKLIST_REFRESH FLEET_SYNC_INTERVAL NA_CTG_INTERVAL; do
    # ноль — таймер без паузы: хелпер запускался бы без остановки
    _is_systime "${!_k}" && (( 10#${!_k%%[a-z]*} > 0 )) || { err "$_k='${!_k}' — ожидается systemd-интервал больше нуля (напр. 12h, 5min)"; exit 1; }
    printf -v "$_k" '%s' "$(_no_zeros "${!_k}")"
done
# enum-флаги 0/1 (+auto где уместно)
for _k in ENABLE_PORTSCAN_BAN ENABLE_CROWDSEC ENABLE_SYNPROXY ENABLE_BANONCE \
          ENABLE_BLOCKLISTS BLOCK_TOR ENABLE_CTGUARD NA_CTG_ENFORCE CROWDSEC_STRICT DNAT_GUARD UDP_AMP_DROP; do
    [[ "${!_k}" =~ ^[01]$ ]] || { err "$_k='${!_k}' — ожидается 0 или 1"; exit 1; }
done
[[ "$NODE_PORT_WHITELIST_ONLY" =~ ^(auto|0|1)$ ]] || { err "NODE_PORT_WHITELIST_ONLY должно быть auto|0|1"; exit 1; }
[[ "$NODE_PORT_AUTOWL" =~ ^(auto|0|1)$ ]] || { err "NODE_PORT_AUTOWL должно быть auto|0|1"; exit 1; }
[[ "$FLEET_SYNC" =~ ^(auto|0|1)$ ]] || { err "FLEET_SYNC должно быть auto|0|1"; exit 1; }
[[ "$FW_MODE" =~ ^(strict|open|skip)$ ]] || { err "FW_MODE='$FW_MODE' — ожидается strict|open|skip"; exit 1; }
[[ "$CROWDSEC_SCOPE" =~ ^(ssh|all)$ ]] || { err "CROWDSEC_SCOPE='$CROWDSEC_SCOPE' — ожидается ssh|all"; exit 1; }
# Сейфти короче 30с снёс бы правила раньше, чем оператор успеет проверить вход (0 — сразу,
# наперегонки с nft -f и включением автозагрузки).
(( SAFETY_DELAY >= 30 )) || { err "SAFETY_DELAY=$SAFETY_DELAY — минимум 30 секунд"; exit 1; }
# в адресе источника бывают логин с паролем и подпись — на экран и в журнал оркестратора им не надо
_redact_url() { printf '%s' "$1" | sed -E 's|[?#].*$|?***|; s|^([A-Za-z][A-Za-z0-9+.-]*://)[^/]*@|\1***@|'; }
if [[ -n "$REMNAWAVE_URL" && ! "$REMNAWAVE_URL" =~ ^https?://[A-Za-z0-9._~:/?#=%@-]+$ ]]; then
    err "REMNAWAVE_URL='$(_redact_url "$REMNAWAVE_URL")' — ожидается http(s)://… без спецсимволов"; exit 1
fi
# `&`, `+` и `,` нужны подписанным ссылкам (?expires=…&signature=…); в fleet.env значение пишется
# через %q, а в curl уходит файлом конфигурации — оболочка их не увидит
if [[ -n "$REMNAWAVE_NODES_URL" && ! "$REMNAWAVE_NODES_URL" =~ ^https?://[A-Za-z0-9._~:/?#=%@\&+,-]+$ ]]; then
    err "REMNAWAVE_NODES_URL='$(_redact_url "$REMNAWAVE_NODES_URL")' — ожидается http(s)://… без спецсимволов"; exit 1
fi
# Списки портов управления: каждая ссылка — https (подменённый по пути список запер бы SSH кому
# угодно) и из того же набора символов, что REMNAWAVE_NODES_URL. Разделитель — пробел: запятые
# бывают в подписанных ссылках. Повторы убираем.
if [[ -n "$MGMT_BLOCKLIST_URLS" ]]; then
    _v=""; read -r -d '' -a _urls <<<"$MGMT_BLOCKLIST_URLS" || true
    for _u in ${_urls[@]+"${_urls[@]}"}; do
        [[ "$_u" =~ ^https://[A-Za-z0-9._~:/?#=%@\&+,-]+$ ]] \
            || { err "MGMT_BLOCKLIST_URLS: '$(_redact_url "$_u")' — ожидается https://… без спецсимволов (несколько — через пробел)"; exit 1; }
        [[ " $_v " == *" $_u "* ]] || _v+="${_v:+ }$_u"
    done
    MGMT_BLOCKLIST_URLS="$_v"; unset _v _u _urls
fi
# http:// + секрет = токен уходит по проводу открытым текстом. Редирект-даунгрейд мы
# блокируем (--proto-redir), а вот явно заданную cleartext-схему запретить нельзя
# (бывают внутренние сети) — но молчать об этом нельзя тем более.
if [[ -n "$CADDY_AUTH_API_TOKEN" || -n "$REMNAWAVE_TOKEN" ]]; then
    for _u in "$REMNAWAVE_URL" "$REMNAWAVE_NODES_URL"; do
        [[ "$_u" == http://* ]] && warn "'$(_redact_url "$_u")' по http:// — токен панели/Caddy уйдёт открытым текстом. Возьми https."
    done
    unset _u
fi
# Токены уходят в fleet.env (см. блок fleet-sync) — набор символов проверяем ЗДЕСЬ, до любых
# изменений, при том же условии, при котором fleet.env пишется. До v4.3 проверка стояла в
# блоке fleet-sync, ПОСЛЕ nft -f и взвода сейфти: кривой токен ронял прогон с уже применённым
# ruleset и взведённым сейфти, а тот через SAFETY_DELAY снимал таблицу И автозагрузку — нода
# оставалась без файрвола, хотя оператор видел лишь ошибку валидации.
if [[ "$FW_MODE" != "skip" && "$FLEET_SYNC" != "0" ]] \
   && { [[ -n "$REMNAWAVE_NODES_URL" ]] || [[ -n "$REMNAWAVE_URL" && -n "$REMNAWAVE_TOKEN" ]]; }; then
    for _k in REMNAWAVE_TOKEN CADDY_AUTH_API_TOKEN; do
        [[ -z "${!_k}" || "${!_k}" =~ ^[A-Za-z0-9._~+/=:-]+$ ]] \
            || { err "$_k: недопустимые символы (ожидается base64/JWT/hex-подобный токен)"; exit 1; }
    done
fi
unset _k

# Порт ТЕКУЩЕЙ SSH-сессии — ground truth (sshd её уже принял, гадать не нужно). Если он
# не входит в SSH_PORT (ошибка детекта, протухший protect.conf, порт меняли между
# прогонами), strict уронил бы его в catch-all drop → после срабатывания сейфти вход
# закрыт. Открываем ОБА + громкий warn — та же логика, что для node-port в v3.8.
# В маркер уходит эффективный список, в protect.conf — intent оператора (SSH_PORT).
SSH_EFF="$SSH_PORT"
SSH_SESSION_PORT="$(ssh_session_port || true)"
if [[ -n "$SSH_SESSION_PORT" && ",$SSH_EFF," != *",$SSH_SESSION_PORT,"* ]]; then
    warn "твоя SSH-сессия пришла на :$SSH_SESSION_PORT, а SSH_PORT=$SSH_PORT — открываю ОБА (иначе локаут после сейфти); сверь и закрепи SSH_PORT=$SSH_SESSION_PORT"
    SSH_EFF="$SSH_EFF,$SSH_SESSION_PORT"
fi
SSH_NFT="${SSH_EFF//,/, }"

# Резолв NODE_PORT_WHITELIST_ONLY=auto: whitelist-only только если оператор задал
# WHITELIST (знает доверенный набор). Пустой WHITELIST → мягкий лимит (не отрезаем панель).
# NPWL_SRC помнит, откуда взялось решение: авто-вывод из WHITELIST vs явный intent
# оператора — от этого зависит дефолт авто-допуска пиров (NODE_PORT_AUTOWL=auto).
# Вычисленное — в отдельной NPWL_EFF: в conf уходит то, что задал оператор (auto|0|1).
NPWL_SRC="explicit"; NPWL_EFF="$NODE_PORT_WHITELIST_ONLY"
if [[ "$NODE_PORT_WHITELIST_ONLY" == "auto" ]]; then
    NPWL_SRC="auto"
    [[ -n "$WHITELIST" ]] && NPWL_EFF=1 || NPWL_EFF=0
fi

# strict на машине с 3x-ui — почти наверняка отрежет панель и inbound'ы. Громко.
if [[ "$FW_MODE" == "strict" ]] && xui_detected; then
    warn "Найден 3x-ui, а FW_MODE=strict: панель и inbound-порты вне TCP_PORTS/UDP_PORTS ($TCP_PORTS / $UDP_PORTS) будут ЗАБЛОКИРОВАНЫ."
    warn "Для 3x-ui обычно нужен FW_MODE=open, либо перечисли порт панели и ВСЕ inbound-порты в TCP_PORTS/UDP_PORTS."
fi
# FW_MODE=open: понятия «закрытый порт» нет — любой порт может оказаться inbound'ом.
# Анти-скан meter ловил бы легитимные коннекты к неперечисленным портам → баны юзеров,
# поэтому автобан за скан в open-режиме не ставится (само значение ENABLE_PORTSCAN_BAN
# не трогаем — при возврате на strict оно снова заработает).
if [[ "$FW_MODE" == "open" && "$ENABLE_PORTSCAN_BAN" == "1" ]]; then
    info "FW_MODE=open: анти-скан автобан не ставится (нет закрытых портов — meter банил бы легитимный трафик на inbound-порты)"
fi

# whitelist → v4/v6
# Whitelist в na — это НЕ «доверенный список», а ПОЛНЫЙ обход защиты: accept стоит выше
# автобана, CrowdSec-бунсера и всех per-IP лимитов, а при whitelist-only даёт ещё и
# допуск к контрол-порту node-агента. Отсюда два правила гигиены (issue #38):
#   • дубликат из CSV оператора раньше уезжал как есть в nft-сет, в na_filter.nft и в
#     CrowdSec-yaml (на боевых нодах один адрес был прописан дважды во всех трёх местах
#     сразу) — дедупим, как это давно делает соседний add_npwl; /32 и /128 нормализуем к
#     голому адресу: для nft это одно и то же значение, а как ТЕКСТ — два разных, и
#     дедуп без нормализации их бы не поймал;
#   • широкий CIDR принимался молча: /24 в конфиге ноды означает «256 чужих адресов
#     имеют иммунитет», и такие строки живут годами — просто потому, что никто вслух
#     не сказал, что это иммунитет, а не «список наших».
# protect.conf при этом хранит WHITELIST РОВНО как задал оператор (это его intent),
# поэтому дубликат там только предупреждается, а не переписывается за него.
WL4=""; WL6=""
WL_DUP_SEEN=""
# Дубль: предупреждаем ОДИН раз на значение (CSV с тройным повтором не должен
# превращать вывод в простыню); из служебного источника (авто-IP сессии) — молча.
wl_warn_dup() {   # wl_warn_dup <адрес> <источник>
    [[ "$2" == "auto" ]] && return 0
    [[ ",$WL_DUP_SEEN," == *",$1,"* ]] && return 0
    WL_DUP_SEEN+="${WL_DUP_SEEN:+,}$1"
    warn "WHITELIST: '$1' указан дважды — в правила пойдёт один раз; в protect.conf твой список остаётся как есть, почисти его сам"
    return 0
}
# Широкий префикс: короче /29 (v4) или /64 (v6). 2^N — сколько адресов получают обход.
wl_warn_wide() {   # wl_warn_wide <cidr> <разрядность> <порог>
    local cidr="$1" width="$2" floor="$3" p n human=""
    [[ "$cidr" == */* ]] || return 0
    p="${cidr#*/}"
    [[ "$p" =~ ^[0-9]+$ ]] || return 0
    (( p < floor )) || return 0
    n=$(( width - p ))
    if (( n <= 31 )); then human=" ($(( 1 << n )))"; fi
    warn "WHITELIST: $cidr — это ПОЛНЫЙ обход защиты (accept раньше автобана/CrowdSec/лимитов, допуск к node-port при whitelist-only) для 2^$n адресов$human; сузь до хостов"
    return 0
}
add_wl() {   # add_wl <csv> [auto]  — 'auto' = служебный источник (IP текущей SSH-сессии)
    local x src="${2:-}"
    for x in ${1//,/ }; do
        [[ -z "$x" ]] && continue
        if [[ "$x" == *:* ]]; then
            # строго hex+двоеточия (+опц. /prefix) — иначе значение уходит дословно в
            # nft-heredoc 'elements = { ... }' и может дописать произвольные правила
            # + это настоящий адрес (ip6_ok): опечатка доезжала до whitelist CrowdSec раньше,
            # чем nft -c отвергал прогон, и CrowdSec не поднимался после перезапуска
            ip6_ok "$x" || { err "WHITELIST: '$x' не валидный IPv6/CIDR"; return 1; }
            [[ "$x" == */128 ]] && x="${x%/128}"
            if [[ ",${WL6//, /,}," == *",$x,"* ]]; then wl_warn_dup "$x" "$src"; continue; fi
            wl_warn_wide "$x" 128 64
            WL6+="${WL6:+, }$x"
        elif ip4_ok "$x"; then
            [[ "$x" == */32 ]] && x="${x%/32}"
            if [[ ",${WL4//, /,}," == *",$x,"* ]]; then wl_warn_dup "$x" "$src"; continue; fi
            wl_warn_wide "$x" 32 29
            WL4+="${WL4:+, }$x"
        else err "WHITELIST: '$x' не IPv4/IPv6/CIDR"; return 1; fi
    done
}
add_wl "$WHITELIST" || exit 1
ADMIN_IP="$(ssh_client_ip || true)"
if [[ -n "$ADMIN_IP" ]]; then
    if add_wl "$ADMIN_IP" auto; then info "Авто-whitelist твоего SSH-IP: $ADMIN_IP (защита от самоблокировки)"
    else warn "твой SSH-IP «$ADMIN_IP» в whitelist не попал (link-local с зоной?) — проверь доступ из второго окна до снятия сейфти"; ADMIN_IP=""; fi
elif [[ -t 0 && "$FW_MODE" != "skip" && "$DRY_RUN" != "1" ]]; then
    # Сессия есть (терминал), а SSH_CONNECTION не нашли ни у себя, ни у предков: screen/tmux,
    # su без -l, нестандартный sudo. Молчать нельзя — защиты от самоблокировки сейчас нет.
    warn "SSH-сессию не вижу (нет SSH_CONNECTION у процесса и предков: screen/tmux/su?) — твой IP НЕ добавлен в whitelist и порт сессии не закреплён. Проверь SSH_PORT и доступ из второго окна до снятия сейфти."
fi

# ─── Зависимости ─────────────────────────────────────────────────────────────
title "Зависимости"
if [[ "$DRY_RUN" == "1" && "${CROWDSEC_PROBE:-0}" != "1" ]]; then
    # «только сгенерировать и проверить» не должно ставить пакеты и чинить dpkg
    command -v nft >/dev/null 2>&1 || { err "DRY_RUN: нет nft, проверить правила нечем (apt install nftables)"; exit 1; }
    ok "DRY_RUN: пакеты не ставлю"
else
    apt_install nftables curl ca-certificates iproute2 gnupg
    ok "ok"
fi

# ─── CrowdSec: пиннингованный APT-репозиторий (supply-chain) ─────────────────
# Вместо curl|bash с install.crowdsec.net — их packagecloud-репо с проверкой ПОЛНОГО
# отпечатка ключа (64-битный keyid подделать дёшево) и экспортом в keyring РОВНО этого
# ключа (см. import_pinned_key).
# Порядок suite-кандидатов:
#   1. any/any — канон апстрима (их же install.crowdsec.net пишет именно его). Один
#      набор пакетов на все дистрибутивы, Release всегда есть;
#   2. <os>/<codename> — нативный suite, если он у них собран;
#   3. <os>/bookworm|noble — фоллбэк для свежих релизов.
# Почему any/any первым: под Debian 13 (trixie) suite debian/trixie у CrowdSec ПУСТОЙ —
# нет Release-файла (upstream issues #3834/#3909), а родной пакет самого Debian 13 —
# древний 1.4.6, который апстрим сам не рекомендует.
CROWDSEC_FP="6A89E3C2303A901A889971D3376ED5326E93CD0C"
setup_crowdsec_repo() {
    local keyring=/etc/apt/keyrings/crowdsec-archive-keyring.gpg
    local list=/etc/apt/sources.list.d/crowdsec.list
    local os="$OS_ID" codename fb tmpkey cand path suite seen="" okrepo=0
    codename="$(os_codename)"; [[ -n "$codename" ]] || codename=bookworm
    fb=bookworm; [[ "$os" == "ubuntu" ]] && fb=noble
    mkdir -p /etc/apt/keyrings
    tmpkey="$(mktemp)" || return 1
    if ! curl "${NA_CURL_RETRY[@]}" https://packagecloud.io/crowdsec/crowdsec/gpgkey -o "$tmpkey"; then
        warn "ключ CrowdSec (packagecloud) недоступен"; rm -f "$tmpkey"; return 1
    fi
    if ! import_pinned_key "$tmpkey" "$CROWDSEC_FP" "$keyring"; then
        warn "ключ CrowdSec не сошёлся с отпечатком $CROWDSEC_FP — отказываюсь использовать"
        rm -f "$tmpkey"; return 1
    fi
    rm -f "$tmpkey"
    # ВАЖНО: обновляем ТОЛЬКО свой list. Глобальный `apt-get update` вернул бы rc≠0 из-за
    # ЛЮБОГО постороннего битого источника на боксе (протухший сторонний репо — типовой
    # съёмный VPS), и пиннинг ложно самоотключился бы на живом packagecloud. Скоуп через
    # Dir::Etc даёт вердикт именно о нашем репо.
    # Error-Mode=any: обрыв сети `apt-get update` сам по себе ошибкой не считает (код 0)
    local -a UPDSC=(-o "Dir::Etc::sourcelist=$list" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 -o APT::Update::Error-Mode=any)
    for cand in "any any" "$os $codename" "$os $fb"; do
        path="${cand%% *}"; suite="${cand##* }"
        [[ ",$seen," == *",$path/$suite,"* ]] && continue
        seen+="${seen:+,}$path/$suite"
        echo "deb [signed-by=$keyring] https://packagecloud.io/crowdsec/crowdsec/$path $suite main" > "$list"
        if na_apt update -qq "${UPDSC[@]}" 2>/dev/null; then okrepo=1; break; fi
        warn "репо CrowdSec '$path $suite' не поднялся — пробую следующий вариант"
    done
    if [[ "$okrepo" != "1" ]]; then
        rm -f "$list"; na_apt update -qq 2>/dev/null || true; return 1
    fi
    # общий кэш подтянуть (наш list валиден); чужие битые источники тут не фатальны
    na_apt update -qq 2>/dev/null || true
    return 0
}

# PROBE: репозиторий+ключ+пакеты CrowdSec резолвятся на этой ОС, БЕЗ установки.
# Для CI-матрицы и ops-проверки совместимости (аналог XANMOD_PROBE в optimize.sh).
if [[ "${CROWDSEC_PROBE:-0}" == "1" ]]; then
    setup_crowdsec_repo || { err "CROWDSEC_PROBE: репозиторий не поднялся"; exit 1; }
    apt-cache show crowdsec >/dev/null 2>&1 \
        && ok "CROWDSEC_PROBE: пакет crowdsec резолвится" \
        || { err "CROWDSEC_PROBE: пакет crowdsec не резолвится"; exit 1; }
    apt-cache show crowdsec-firewall-bouncer-nftables >/dev/null 2>&1 \
        && ok "CROWDSEC_PROBE: bouncer резолвится" \
        || warn "CROWDSEC_PROBE: crowdsec-firewall-bouncer-nftables не резолвится в этом suite"
    exit 0
fi

# ─── Область действия блок-листов CrowdSec (CROWDSEC_SCOPE) ─────────────────────
# ssh: bouncer только наполняет наборы (set-only), а правило, которое по ним дропает, ставим
# мы — на SSH-порт(ы), с исключением для whitelist (адрес админа/панели может оказаться в
# community-листе: whitelist парсера CrowdSec от решений CAPI не защищает). Таблицы и наборы
# — те, что прописаны в конфиге bouncer'а; файл грузит na-crowdsec-scope.service ДО
# bouncer'а. all: прежнее поведение — правила ставит сам bouncer, на всех портах.
CS_BOUNCER_YAML="${CS_BOUNCER_YAML:-/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml}"
CS_SCOPE_NFT="$CONF_DIR/na-crowdsec-scope.nft"
CS_SCOPE_UNIT="/etc/systemd/system/na-crowdsec-scope.service"
CROWDSEC_SCOPE_EFF=""
_cs_yaml_get() {   # _cs_yaml_get <ключ верхнего уровня> | <ipv4|ipv6> <ключ> — значение из yaml bouncer'а
    if [[ $# -eq 1 ]]; then
        awk -F': *' -v k="$1" '$1==k{gsub(/[" ]/,"",$2); print $2; exit}' "$CS_BOUNCER_YAML" 2>/dev/null
    else
        awk -v fam="$1" -v k="$2" '
            /^nftables:/ {in_nft=1; next}
            in_nft && /^[^ ]/ {in_nft=0}
            in_nft && $1==fam":" {in_fam=1; next}
            in_nft && in_fam && /^  [a-z]/ && $1!=k":" && $1 ~ /^(ipv4|ipv6):$/ {in_fam=0}
            in_nft && in_fam && $1==k":" {v=$2; gsub(/"/,"",v); print v; exit}' "$CS_BOUNCER_YAML" 2>/dev/null
    fi
}
CS_LEGACY_FLAG="$STATE_DIR/crowdsec-legacy-scope.disabled"
# Порядок переключения важен: bouncer в обычном режиме на ОСТАНОВКЕ удаляет свою таблицу, а в
# set-only при старте ищет готовую. Рестарт «после» наших таблиц убивал бы их на выходе
# старого процесса — новый не находил таблицу и не стартовал (CrowdSec не блокировал вообще
# ничего). Поэтому: stop → свои таблицы/режим → start → проверка; не поднялся — назад на all.
_cs_bouncer_up() {   # _cs_bouncer_up [<таблица> <набор>] — bouncer active (и набор на месте)
    local n=0
    until systemctl is-active --quiet crowdsec-firewall-bouncer 2>/dev/null; do
        (( ++n > 45 )) && return 1
        # LAPI, перечитывая настройки, отвечает баунсеру «access forbidden», тот выходит, а systemd повторит
        # его только через RestartSec (10 с). Ждали мы те же 10 с — и область уезжала на все порты
        (( n % 5 )) || systemctl start crowdsec-firewall-bouncer >/dev/null 2>&1 || true
        sleep 1
    done
    [[ -z "${1:-}" ]] || nft list set ip "$1" "$2" >/dev/null 2>&1
}
_cs_tables() {   # → «t4 t6 s4 s6» из конфига bouncer'а
    local t4 t6 s4 s6
    t4="$(_cs_yaml_get ipv4 table)"; t6="$(_cs_yaml_get ipv6 table)"
    s4="$(_cs_yaml_get blacklists_ipv4)"; s6="$(_cs_yaml_get blacklists_ipv6)"
    echo "${t4:-crowdsec} ${t6:-crowdsec6} ${s4:-crowdsec-blacklists} ${s6:-crowdsec6-blacklists}"
}
_cs_to_all() {   # bouncer снова сам ставит правила (на всех портах)
    local t4 t6 _s4 _s6
    read -r t4 t6 _s4 _s6 <<<"$(_cs_tables)"
    systemctl stop crowdsec-firewall-bouncer >/dev/null 2>&1 || true
    sed -i.na-tmp -E 's/^([[:space:]]+set-only:)[[:space:]]*true[[:space:]]*$/\1 false/' "$CS_BOUNCER_YAML" && rm -f "$CS_BOUNCER_YAML.na-tmp"
    if [[ -f "$CS_SCOPE_UNIT" ]]; then
        systemctl disable na-crowdsec-scope.service >/dev/null 2>&1 || true
        rm -f "$CS_SCOPE_UNIT" "$CS_SCOPE_NFT"
        systemctl daemon-reload 2>/dev/null || true
    fi
    # наши таблицы (bouncer в обычном режиме создаст свои заново)
    nft delete table ip "$t4" 2>/dev/null || true
    nft delete table ip6 "$t6" 2>/dev/null || true
    systemctl start crowdsec-firewall-bouncer >/dev/null 2>&1 || true
}
# Коллекции уже стоят — в сеть не ходим: `install` сперва обновляет индекс Hub, а он отвечает не отовсюду, и
# ре-ран молча ждал его две минуты. Не поставились — говорим: без них CrowdSec не видит перебор паролей SSH.
cs_collections() {
    local c have missing=()
    have="$(timeout 10 cscli collections list -o raw 2>/dev/null | cut -d, -f1 || true)"
    for c in crowdsecurity/sshd crowdsecurity/linux; do
        grep -qxF "$c" <<<"$have" || missing+=("$c")
    done
    (( ${#missing[@]} )) || return 0
    timeout 90 cscli collections install "${missing[@]}" >/dev/null 2>&1 \
        || warn "CrowdSec: коллекции не поставились (${missing[*]}) — Hub не ответил? Повторить: cscli hub update && cscli collections install ${missing[*]}"
}
crowdsec_scope_apply() {
    local want="$CROWDSEC_SCOPE" t4 t6 s4 s6 wl4 wl6 legacy=crowdsec-nft-scope.service was_ssh=0
    if [[ -f "$CS_SCOPE_UNIT" ]] || systemctl is-enabled --quiet "$legacy" 2>/dev/null; then was_ssh=1; fi
    [[ -f "$CS_BOUNCER_YAML" ]] || { info "CrowdSec scope: конфига bouncer'а нет ($CS_BOUNCER_YAML) — пропуск"; return 0; }
    if [[ "$want" == ssh ]] && ! grep -qE '^[[:space:]]+set-only:' "$CS_BOUNCER_YAML"; then
        warn "CrowdSec scope: bouncer без опции set-only (старая версия) — блок-листы остаются на ВСЕХ портах (как CROWDSEC_SCOPE=all)"
        want=all
    fi
    backup_file "$CS_BOUNCER_YAML" "$BACKUP"
    if [[ "$want" == all ]]; then
        # уже в обычном режиме и без нашего юнита — менять нечего; лишний stop/start на каждом
        # ре-ране оставлял окно без блок-листов и перегружал все решения из LAPI
        if grep -qE '^[[:space:]]+set-only:[[:space:]]*true[[:space:]]*$' "$CS_BOUNCER_YAML" || [[ -f "$CS_SCOPE_UNIT" ]]; then
            _cs_to_all
        fi
        if systemctl is-enabled --quiet "$legacy" 2>/dev/null; then
            warn "CrowdSec scope: найден ручной $legacy (сужает блок-листы до SSH) — CROWDSEC_SCOPE=all его не трогает; сними сам, если нужно"
        fi
        rm -f "$CS_LEGACY_FLAG"   # оператор явно выбрал all — ручной юнит при откате не возвращаем
        _cs_bouncer_up || warn "CrowdSec scope: bouncer не active после переключения на all — проверь: systemctl status crowdsec-firewall-bouncer"
        CROWDSEC_SCOPE_EFF=all
        info "CrowdSec: блок-листы действуют на ВСЕХ портах (CROWDSEC_SCOPE=all)"
        return 0
    fi
    read -r t4 t6 s4 s6 <<<"$(_cs_tables)"
    # whitelist — именованные интервальные наборы (auto-merge: IP админа внутри CIDR из
    # WHITELIST не ломает загрузку); строки с меткой na-wl4/na-wl6 переписывает `na-fw allow`
    wl4="    set na_wl4 { type ipv4_addr; flags interval; auto-merge; } # na-wl4"
    wl6="    set na_wl6 { type ipv6_addr; flags interval; auto-merge; } # na-wl6"
    [[ -n "$WL4" ]] && wl4="    set na_wl4 { type ipv4_addr; flags interval; auto-merge; elements = { $WL4 } } # na-wl4"
    [[ -n "$WL6" ]] && wl6="    set na_wl6 { type ipv6_addr; flags interval; auto-merge; elements = { $WL6 } } # na-wl6"
    cat > "$CS_SCOPE_NFT.new" <<CSN
#!/usr/sbin/nft -f
# node-accelerator: блок-листы CrowdSec только на SSH (CROWDSEC_SCOPE=ssh).
# Наборы наполняет crowdsec-firewall-bouncer (set-only: true), правила — здесь.
table ip $t4 {}
delete table ip $t4
table ip $t4 {
    set $s4 { type ipv4_addr; flags timeout; }
$wl4
    chain na-scope-input {
        type filter hook input priority filter - 10; policy accept;
        ip saddr @na_wl4 return
        tcp dport { ${SSH_NFT} } ip saddr @$s4 counter drop
    }
}
table ip6 $t6 {}
delete table ip6 $t6
table ip6 $t6 {
    set $s6 { type ipv6_addr; flags timeout; }
$wl6
    chain na-scope-input {
        type filter hook input priority filter - 10; policy accept;
        ip6 saddr @na_wl6 return
        tcp dport { ${SSH_NFT} } ip6 saddr @$s6 counter drop
    }
}
CSN
    if ! nft -c -f "$CS_SCOPE_NFT.new" 2>/dev/null; then
        rm -f "$CS_SCOPE_NFT.new"
        warn "CrowdSec scope: сгенерированные правила не прошли nft -c — оставляю как было"
        return 0
    fi
    systemctl stop crowdsec-firewall-bouncer >/dev/null 2>&1 || true
    mv -f "$CS_SCOPE_NFT.new" "$CS_SCOPE_NFT"
    sed -i.na-tmp -E 's/^([[:space:]]+set-only:)[[:space:]]*false[[:space:]]*$/\1 true/' "$CS_BOUNCER_YAML" && rm -f "$CS_BOUNCER_YAML.na-tmp"
    cat > "$CS_SCOPE_UNIT" <<CSU
[Unit]
Description=node-accelerator: CrowdSec blocklists on SSH only (set-only bouncer)
DefaultDependencies=no
After=local-fs.target nftables.service
Before=crowdsec-firewall-bouncer.service network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $CS_SCOPE_NFT
[Install]
WantedBy=multi-user.target
CSU
    if systemctl is-enabled --quiet "$legacy" 2>/dev/null; then
        systemctl disable "$legacy" >/dev/null 2>&1 || true
        mkdir -p "$STATE_DIR" 2>/dev/null && : > "$CS_LEGACY_FLAG"
        info "CrowdSec scope: ручной $legacy выключен из автозагрузки — его роль теперь у na-crowdsec-scope.service (файл оставлен; rollback вернёт его)"
    fi
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable na-crowdsec-scope.service >/dev/null 2>&1 || true
    # через сам юнит, а не голым `nft -f`: до v4.4 он оставался enabled, но ни разу не
    # запущенным — systemctl показывал inactive при живых правилах, и работает ли он вообще,
    # выяснялось только на ребуте
    local loaded=1 n=0
    # баунсеру нужна готовая LAPI, а её настройки мы перечитали только что
    if command -v cscli >/dev/null 2>&1; then
        until timeout 5 cscli lapi status >/dev/null 2>&1; do (( ++n > 20 )) && break; sleep 1; done
    fi
    systemctl restart na-crowdsec-scope.service >/dev/null 2>&1 || nft -f "$CS_SCOPE_NFT" 2>/dev/null || loaded=0
    systemctl start crowdsec-firewall-bouncer >/dev/null 2>&1 || true
    # не загрузились — на месте могла остаться таблица прошлого прогона со старым портом SSH: bouncer
    # с ней «жив», а маркер обещал бы новый порт
    if [[ "$loaded" == 0 ]] || ! _cs_bouncer_up "$t4" "$s4"; then
        # Область уже работала до нас, и правила на месте: не поднялся только баунсер. Открыть блок-листам все
        # порты — отрезать клиентов за CGNAT ради SSH; systemd поднимет его сам, как только ответит LAPI.
        if [[ "$loaded" == 1 && "$was_ssh" == 1 ]]; then
            warn "CrowdSec: баунсер не поднялся за 45 с — область остаётся на SSH, баны пока не действуют. Проверь: systemctl status crowdsec-firewall-bouncer"
            CROWDSEC_SCOPE_EFF=ssh
            return 0
        fi
        warn "CrowdSec scope: правила не загрузились или bouncer не поднялся в set-only (нет набора $s4) — возвращаю CROWDSEC_SCOPE=all, чтобы CrowdSec не остался без правил"
        _cs_to_all
        CROWDSEC_SCOPE_EFF=all
        return 0
    fi
    CROWDSEC_SCOPE_EFF=ssh
    ok "CrowdSec: блок-листы — только на SSH (:${SSH_EFF}); whitelist исключён; клиентские порты их не видят (CROWDSEC_SCOPE=all — как раньше)"
}

# ─── Allowlist CrowdSec ──────────────────────────────────────────────────────
# Whitelist парсера (s02-enrich) действует только на журнал ЭТОЙ ноды. Решения community-листа
# CAPI и подписок приходят готовыми и его не спрашивают: адрес админа или панели, попавший в
# чужой список, bouncer резал, хотя тот стоял в WHITELIST. `cscli allowlists` (CrowdSec 1.6.6+)
# LAPI сверяет для любого решения и снимает уже действующие. Ведём СВОЙ список с одним именем:
# чужие allowlist'ы оператора не трогаем.
CS_ALLOWLIST=node-accelerator
cs_allowlist_sync() {
    local n=0 have want x
    timeout 10 cscli allowlists --help >/dev/null 2>&1 || return 0   # старый CrowdSec
    # LAPI после старта отвечает не сразу
    until timeout 5 cscli lapi status >/dev/null 2>&1; do (( ++n > 10 )) && break; sleep 1; done
    timeout 10 cscli allowlists create "$CS_ALLOWLIST" -d "node-accelerator: WHITELIST из protect.conf" >/dev/null 2>&1 || true
    have="$(timeout 10 cscli allowlists inspect "$CS_ALLOWLIST" -o raw 2>/dev/null | awk -F, 'NR > 1 && $3 != "" { print $3 }' | sort -u || true)"
    want="$(tr -d ' ' <<<"$WL4,$WL6" | tr ',' '\n' | grep . | sort -u || true)"
    for x in $(comm -13 <(printf '%s\n' "$have") <(printf '%s\n' "$want")); do
        timeout 10 cscli allowlists add "$CS_ALLOWLIST" "$x" >/dev/null 2>&1 || { warn "CrowdSec allowlist: $x не добавлен (cscli allowlists add $CS_ALLOWLIST $x)"; return 0; }
    done
    for x in $(comm -23 <(printf '%s\n' "$have") <(printf '%s\n' "$want")); do
        timeout 10 cscli allowlists remove "$CS_ALLOWLIST" "$x" >/dev/null 2>&1 || true
    done
    [[ -n "$want" ]] && ok "CrowdSec allowlist «$CS_ALLOWLIST»: $(grep -c . <<<"$want") адрес(ов) — решения CAPI и списков их не касаются"
    return 0
}

# ─── Сейфти-таймер: если потеряем SSH — снести нашу таблицу через N сек ───────
# Действие сработавшей подстраховки. Снимает и живую таблицу, И автозагрузку правил.
# Почему второе обязательно: раньше сейфти удалял ТОЛЬКО таблицу, а na-firewall.service
# оставался enabled — доступ возвращался, оператор видел живой бокс и уходил, а ПЕРВЫЙ
# ЖЕ ребут применял тот самый локаут-руллсет заново, теперь уже без всякого сейфти.
#
# Ребут внутри окна (доступ отрезан → перезагрузка из панели хостера, первое, что делают) до
# v4.4 снимал подстраховку: таймер был transient, жил в памяти, а автозагрузка возвращала те же
# правила уже без него. Теперь таймер — обычный юнит на диске, а взвод — файл safety.pending: пока он
# есть, таймер запускает сам systemd на каждом буте (ConditionPathExists). Из na-firewall.service его
# взводить нельзя: `systemd-run --on-active` ждёт задание таймера (--no-block для него не действует), оно —
# sysinit.target, а в облачных образах sysinit ждёт сеть, которая стоит за нашим юнитом, — нода не
# поднималась вовсе. Отсчёт OnActiveSec любой `systemctl daemon-reload` начинает заново (apt, docker, наш же
# прогон): окно растягивалось. Поэтому на текущую загрузку срок — абсолютный, от старта systemd (OnStartupSec
# drop-in'ом в /run); после ребута /run пуст, и действует обычный отсчёт с диска.
# Кто первым забрал safety.pending, тот и решил: откат — снимать правила, подтверждение — нет. Откат
# переименовывает её в safety.firing; оборвали его ребутом — по ней же таймер запустится на буте и доведёт.
SAFETY_PENDING="$STATE_DIR/safety.pending"
write_safety_revert() {
    cat > /usr/local/sbin/na-fw-safety-revert <<'SREV'
#!/bin/sh
# na-fw-safety-revert [<метка>] — аварийный откат файрвола (ставится protect.sh, снимается rollback).
S=/var/lib/node-accelerator
# метка — у запасного таймера (nohup): от прошлого прогона он не вправе снять новые правила
[ -z "${1:-}" ] || [ "$(sed -n 's/^token=//p' "$S/safety.pending" 2>/dev/null | head -n 1)" = "$1" ] || exit 0
# записи нет — доступ подтвердили в ту же секунду, когда таймер уже запустил нас: откатывать нечего. Осталась
# (mv не смог — диск только на чтение) или лежит firing от оборванного отката — снимаем.
mv "$S/safety.pending" "$S/safety.firing" 2>/dev/null || [ -e "$S/safety.firing" ] || [ -e "$S/safety.pending" ] || exit 0
# Готово — только когда таблицы нет И автозагрузка выключена. Иначе запись остаётся: таймер на буте повторит,
# а не оставит ноду под теми же правилами уже без подстраховки.
for try in 1 2 3; do
    /usr/sbin/nft delete table inet na_filter 2>/dev/null
    systemctl disable na-firewall.service >/dev/null 2>&1
    left=""
    [ "$(/usr/sbin/nft list tables 2>/dev/null | grep -c 'inet na_filter$')" = 0 ] || left="таблица na_filter"
    [ "$(systemctl is-enabled na-firewall.service 2>/dev/null)" != enabled ] || left="${left:+$left, }автозагрузка правил"
    [ -n "$left" ] || break
    sleep 1
done
date +%s > "$S/safety-fired.last" 2>/dev/null
if [ -n "$left" ]; then
    logger -t na-fw-safety "СЕЙФТИ СРАБОТАЛ, но не всё снято: $left. Повторю после перезагрузки; руками: nft delete table inet na_filter; systemctl disable na-firewall"
    exit 1
fi
rm -f "$S/na-fw-safety.pid" "$S/safety.firing" "$S/safety.pending" 2>/dev/null
logger -t na-fw-safety "СЕЙФТИ СРАБОТАЛ: na_filter удалена, автозагрузка правил выключена — защиты сейчас НЕТ, нужен повторный прогон protect"
exit 0
SREV
    # Сторож живёт ровно столько, сколько таймер (BindsTo): `systemctl stop na-fw-safety.timer` —
    # привычное подтверждение доступа — останавливает и его, и взвод снимается. При выключении ноды —
    # нет: запись остаётся, и таймер запустится на буте. Сам таймер, сработав, гаснет только после
    # отката, когда запись уже забрана.
    cat > /usr/local/sbin/na-fw-safety-guard <<'SGRD'
#!/bin/sh
# na-fw-safety-guard — таймер na-fw-safety остановлен: руками — доступ подтверждён, при выключении
# ноды — нет (ставит protect.sh, снимает rollback).
# protect взводит таймер заново — прежняя запись нужна, пока не готова новая
[ ! -e /run/na-fw-safety.rearm ] || exit 0
[ "$(systemctl is-system-running 2>/dev/null)" != stopping ] || exit 0
# systemd 245 (Ubuntu 20.04), выключая недогруженную систему, отвечает «starting» — смотрим очередь заданий
case "$(systemctl list-jobs --no-legend 2>/dev/null)" in *shutdown.target*) exit 0 ;; esac
rm -f /var/lib/node-accelerator/safety.pending /var/lib/node-accelerator/safety.firing
exit 0
SGRD
    chmod +x /usr/local/sbin/na-fw-safety-revert /usr/local/sbin/na-fw-safety-guard
    cat > /etc/systemd/system/na-fw-safety.service <<'EOF'
[Unit]
Description=node-accelerator: доступ не подтверждён — снять na_filter и автозагрузку правил
# не oneshot: тот во время работы «activating», и is-active — им ждут конца отката — его не видел
[Service]
ExecStart=/usr/local/sbin/na-fw-safety-revert
EOF
    cat > /etc/systemd/system/na-fw-safety.timer <<EOF
[Unit]
Description=node-accelerator: сейфти-таймер (подтвердить доступ: na-fw confirm)
ConditionPathExists=|$SAFETY_PENDING
ConditionPathExists=|$STATE_DIR/safety.firing
[Timer]
OnActiveSec=${SAFETY_DELAY}s
AccuracySec=1s
RemainAfterElapse=no
[Install]
WantedBy=timers.target
EOF
    cat > /etc/systemd/system/na-fw-safety-guard.service <<EOF
[Unit]
Description=node-accelerator: остановка сейфти-таймера руками — подтверждение доступа
ConditionPathExists=|$SAFETY_PENDING
ConditionPathExists=|$STATE_DIR/safety.firing
BindsTo=na-fw-safety.timer
After=na-fw-safety.timer
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
ExecStop=/usr/local/sbin/na-fw-safety-guard
[Install]
WantedBy=na-fw-safety.timer
EOF
}

# safety_wait — откат уже выполняется: ждём, чем он кончится (до 5 с)
safety_wait() {
    local _i
    for _i in 1 2 3 4 5 6 7 8 9 10; do systemctl is-active --quiet na-fw-safety.service 2>/dev/null || break; sleep 0.5; done
    return 0
}

arm_safety() {
    [[ "$DRY_RUN" == "1" ]] && return 0
    title "Подстраховка от блокировки"
    warn "Если SSH отвалится — через ${SAFETY_DELAY}s na_filter удалится И автозагрузка правил выключится (доступ вернётся, в т.ч. после ребута)."
    local tok pid pidf="$STATE_DIR/na-fw-safety.pid" logf="$STATE_DIR/na-fw-safety.log"
    tok="$(date +%s)-$$"
    mkdir -p "$STATE_DIR"
    # запасной таймер прошлого прогона — раньше он переживал взвод через systemd-run и снимал
    # уже НОВЫЕ правила
    pid="$(na_safety_pid "$pidf" || true)"; [[ -n "$pid" ]] && { kill "$pid" 2>/dev/null || true; }
    # таймер прошлого прогона (до v4.4 — transient с тем же именем) и начатый им откат — до конца: он не
    # должен забрать новую запись о взводе. Прежняя запись живёт, пока её не сменит новая: обрыв питания между
    # ними оставил бы неподтверждённые правила без таймера (метка — в /run, сторож по ней запись не сотрёт)
    : > /run/na-fw-safety.rearm 2>/dev/null || true
    systemctl stop na-fw-safety.timer 2>/dev/null || true
    systemctl stop na-fw-safety-guard.service 2>/dev/null || true
    safety_wait
    systemctl reset-failed na-fw-safety.timer na-fw-safety.service na-fw-safety-guard.service 2>/dev/null || true
    rm -f "$pidf" "$STATE_DIR/safety.confirmed" "$STATE_DIR/safety.firing"
    write_safety_revert
    printf 'token=%s\narmed_at=%s\ndelay=%s\n' "$tok" "$(date +%s)" "$SAFETY_DELAY" > "$SAFETY_PENDING.new"
    mv -f "$SAFETY_PENDING.new" "$SAFETY_PENDING"
    # срок прошлого взвода — убрать ДО перезапуска: он уже в прошлом, и таймер сработал бы в ту же секунду
    local t0 u0 dl=/run/systemd/system/na-fw-safety.timer.d/10-deadline.conf
    rm -f "$dl"
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable na-fw-safety.timer na-fw-safety-guard.service >/dev/null 2>&1 || true
    if systemctl restart na-fw-safety.timer >/dev/null 2>&1 && systemctl is-active --quiet na-fw-safety.timer 2>/dev/null; then
        rm -f /run/na-fw-safety.rearm
        # время берём у самого systemd: /proc/uptime в контейнере — не его часы
        t0="$(systemctl show -p ActiveEnterTimestampMonotonic --value na-fw-safety.timer 2>/dev/null || true)"
        u0="$(systemctl show -p UserspaceTimestampMonotonic --value 2>/dev/null || true)"
        if [[ "$t0" =~ ^[1-9][0-9]{0,17}$ && "$u0" =~ ^[0-9]{1,18}$ ]] && (( t0 > u0 )) && mkdir -p "${dl%/*}" 2>/dev/null \
           && printf '[Timer]\nOnActiveSec=\nOnStartupSec=%ss\n' "$(( (t0 - u0) / 1000000 + SAFETY_DELAY ))" > "$dl" 2>/dev/null; then
            systemctl daemon-reload 2>/dev/null || true
        else rm -f "$dl" 2>/dev/null || true; fi
        ok "safety: systemd-таймер na-fw-safety на ${SAFETY_DELAY}s"; return 0
    fi
    rm -f /run/na-fw-safety.rearm
    # fallback (systemd таймер не взял): nohup-таймер. Стейт в $STATE_DIR (root-only), НЕ в общей
    # /tmp — убирает симлинк/TOCTOU через предсказуемый путь. SAFETY_DELAY и pid передаём
    # позиционными аргументами в sh -c (без интерполяции в строку оболочки).
    # 9>&- — лок protect (exec 9> в начале прогона) фоновому таймеру не нужен: унаследовав
    # его, `sleep` держал лок весь SAFETY_DELAY — и после «y» (kill гасит sh, а не sleep):
    # ре-ран protect и na-fw отказывались запускаться («идёт прогон protect»).
    nohup sh -c 'sleep "$1"; /usr/local/sbin/na-fw-safety-revert "$3" 2>/dev/null; rm -f "$2"' \
        _ "$SAFETY_DELAY" "$pidf" "$tok" >"$logf" 2>&1 9>&- &
    echo $! > "$pidf"
    ok "safety: nohup pid $(cat "$pidf")"
}
disarm_safety() {
    local pid pidf="$STATE_DIR/na-fw-safety.pid"
    # запись о взводе — первой: таймер мог сработать прямо сейчас, и откат без неё ничего не тронет
    mv -f "$SAFETY_PENDING" "$STATE_DIR/safety.confirmed" 2>/dev/null \
        || mv -f "$STATE_DIR/safety.firing" "$STATE_DIR/safety.confirmed" 2>/dev/null || true
    systemctl stop na-fw-safety.timer 2>/dev/null || true
    pid="$(na_safety_pid "$pidf" || true)"; [[ -n "$pid" ]] && { kill "$pid" 2>/dev/null || true; }
    safety_wait   # проверка «таблица на месте» идёт сразу после нас
    rm -f "$pidf"
}

# ─── FW_MODE=skip: nftables-файрвол не ставим ────────────────────────────────
print_fw_howto() {
    info "Как закрыть порты самому, когда определишься со списком:"
    echo "  A) Этим же модулем (рекомендуется — + анти-скан/флуд/автобаны/анти-спуф):"
    echo "       FW_MODE=strict TCP_PORTS=443,8443 UDP_PORTS=443 bash install.sh protect"
    echo "     Для 3x-ui: перечисли порт панели (по умолч. 2053) и ВСЕ порты inbound'ов —"
    echo "     всё, чего нет в списке (кроме SSH), будет заблокировано."
    echo "  B) Вручную минимальным nftables-allowlist'ом:"
    echo "       nft add table inet my_fw"
    echo "       nft 'add chain inet my_fw input { type filter hook input priority 0; policy drop; }'"
    echo "       nft add rule inet my_fw input iif lo accept"
    echo "       nft add rule inet my_fw input ct state established,related accept"
    echo "       nft add rule inet my_fw input meta l4proto { icmp, ipv6-icmp } accept"
    echo "       nft add rule inet my_fw input tcp dport { 22, 443 } accept   # СНАЧАЛА впиши свой SSH-порт!"
    echo "       nft add rule inet my_fw input udp dport { 443 } accept"
    echo "     Персист через reboot: положи ТОЛЬКО свою таблицу в файл (nft list table inet my_fw > /etc/nftables.d/my_fw.nft)"
    echo "     и грузи его своим юнитом. НЕ делай 'nft list ruleset > /etc/nftables.conf': туда уедут"
    echo "     таблицы CrowdSec/Docker, а дефолтный nftables.service начинает с 'flush ruleset'."
    echo "  C) Или ufw: ufw default deny incoming && ufw allow 22/tcp && ufw allow 443 && ufw enable"
}
if [[ "$FW_MODE" == "skip" ]]; then
    title "Файрвол (nftables)"
    warn "FW_MODE=skip: nftables-защита НЕ ставится — порты не блокируются, анти-скан/флуд-лимиты/автобаны выключены."
    print_fw_howto
    # Переключение strict→skip: старая na_filter сама не исчезнет — порты остались бы
    # заблокированы «непонятно чем». Интерактивно предлагаем снять, иначе громкий hint.
    if [[ "$DRY_RUN" != "1" ]] && { nft -t list table inet na_filter >/dev/null 2>&1 || [[ -f /etc/systemd/system/na-firewall.service ]]; }; then
        warn "Найден ранее установленный файрвол na_filter — FW_MODE=skip сам его НЕ удаляет."
        if [[ -t 0 && -z "${REMNAWAVE_NONINTERACTIVE:-}" ]] && confirm "Удалить na_filter сейчас (порты разблокируются)?"; then
            disarm_safety   # иначе через SAFETY_DELAY в диагностике — «СЕЙФТИ СРАБОТАЛ»
            nft delete table inet na_filter 2>/dev/null || true
            systemctl disable --now na-firewall.service >/dev/null 2>&1 || true
            systemctl disable --now na-fleet-sync.timer na-blocklist.timer >/dev/null 2>&1 || true
            rm -f /etc/systemd/system/na-firewall.service "$CONF_DIR/na_filter.nft" \
                  "$CONF_DIR/na_filter.nft.rejected" "$CONF_DIR"/.na_filter.nft.*
            systemctl daemon-reload 2>/dev/null || true
            ok "na_filter удалена, порты разблокированы (полный откат модуля: bash install.sh rollback protect)"
        else
            info "Оставил как есть. Снять целиком: bash install.sh rollback protect"
        fi
    fi
    if [[ "$DRY_RUN" == "1" ]]; then
        ok "DRY-RUN: FW_MODE=skip — генерировать нечего."
        exit 0
    fi
fi

# ─── CrowdSec + firewall-bouncer ─────────────────────────────────────────────
# Стоит ДО файрвола: установка CrowdSec — самая долгая сетевая операция прогона, и раньше
# она шла уже под взведённым сейфти — таймер мог сработать посреди прогона, а на «y» скрипт
# всё равно печатал «защита активна». В DRY_RUN не ставим ничего.
# Настройка — функцией: файрвол она ждёт (проверку ручных правил и nft -c), иначе остановленный прогон оставлял бы
# CrowdSec с новым whitelist и областью при старых правилах. При FW_MODE=skip ждать нечего.
crowdsec_step() {
if [[ "$ENABLE_CROWDSEC" == "1" && "$DRY_RUN" != "1" ]]; then
    title "CrowdSec + nftables firewall-bouncer"
    if ! command -v cscli >/dev/null 2>&1; then
        info "Подключаю APT-репозиторий CrowdSec (пиннингованный ключ $CROWDSEC_FP)…"
        if setup_crowdsec_repo; then
            na_apt install -y -qq crowdsec >/dev/null 2>&1 || warn "crowdsec не установился"
        elif [[ "$CROWDSEC_STRICT" == "1" ]]; then
            warn "пиннингованный репо CrowdSec не поднялся, CROWDSEC_STRICT=1 → CrowdSec пропущен (curl|bash-фоллбэк запрещён)"
        else
            # last-resort: официальный установщик. -fsSL (а не -s): при HTTP-ошибке/
            # редиректе curl падает, а не отдаёт HTML в bash. Осознанный компромисс:
            # достаточно СДЕЛАТЬ packagecloud недостижимым (egress-фильтр/DNS), чтобы
            # сюда свалиться — кто параноит, ставит CROWDSEC_STRICT=1.
            warn "пиннингованный репо не поднялся — fallback на официальный установщик (curl|bash; отключается CROWDSEC_STRICT=1)"
            curl -fsSL https://install.crowdsec.net | bash >/dev/null 2>&1 || warn "install.crowdsec.net недоступен"
            na_apt install -y -qq crowdsec >/dev/null 2>&1 || warn "crowdsec не установился"
        fi
    fi
    if command -v cscli >/dev/null 2>&1; then
        systemctl enable --now crowdsec >/dev/null 2>&1 || true
        sleep 2
        cs_collections

        # whitelist админа/панели в самом CrowdSec — чтобы IPS их не банил.
        # Ключи ip:/cidr: пишем ТОЛЬКО при наличии записей (пустые ключи валят парсер).
        mkdir -p /etc/crowdsec/parsers/s02-enrich
        # Источник — УЖЕ разобранные WL4/WL6 (дедуп + нормализация /32,/128), а не сырой
        # WHITELIST: иначе дубликат из CSV оператора попадал сюда третьим экземпляром,
        # мимо чистки, сделанной для nft-сета и na_filter.nft (issue #38). ADMIN_IP тут
        # отдельно не нужен — add_wl уже влил его в WL4/WL6.
        IP_ITEMS=""; CIDR_ITEMS=""
        for x in ${WL4//,/ } ${WL6//,/ }; do
            [[ -z "$x" ]] && continue
            if [[ "$x" == */* ]]; then CIDR_ITEMS+="    - \"$x\""$'\n'; else IP_ITEMS+="    - \"$x\""$'\n'; fi
        done
        if [[ -n "$IP_ITEMS$CIDR_ITEMS" ]]; then
            {
                echo "name: node-accelerator/whitelist"
                echo "description: never ban admin/panel"
                echo "whitelist:"
                echo "  reason: node-accelerator trusted"
                [[ -n "$IP_ITEMS"   ]] && { echo "  ip:";   printf "%s" "$IP_ITEMS"; }
                [[ -n "$CIDR_ITEMS" ]] && { echo "  cidr:"; printf "%s" "$CIDR_ITEMS"; }
            } > /etc/crowdsec/parsers/s02-enrich/na-whitelist.yaml
        else
            rm -f /etc/crowdsec/parsers/s02-enrich/na-whitelist.yaml
        fi

        # источник логов sshd через journald (на системах без /var/log/auth.log)
        mkdir -p /etc/crowdsec/acquis.d
        cat > /etc/crowdsec/acquis.d/na-sshd.yaml <<'ACQ'
source: journalctl
journalctl_filter:
  - "_SYSTEMD_UNIT=ssh.service"
labels:
  type: syslog
---
source: journalctl
journalctl_filter:
  - "_SYSTEMD_UNIT=sshd.service"
labels:
  type: syslog
ACQ
        systemctl reload crowdsec >/dev/null 2>&1 || systemctl restart crowdsec >/dev/null 2>&1 || true

        # firewall-bouncer (nftables-режим): своя таблица crowdsec/crowdsec6, priority -10
        # na_apt даёт годный TERM: postinst баунсера под set -e зовёт `tput setaf` и без него
        # падал — пакет half-configured, apt сломан на всей ноде. `dpkg -s` на такой пакет
        # отвечает «стоит», и ре-ран его не чинил.
        if ! pkg_ok crowdsec-firewall-bouncer-nftables; then
            na_apt install -y -qq crowdsec-firewall-bouncer-nftables >/dev/null 2>&1 || na_dpkg_repair
            pkg_ok crowdsec-firewall-bouncer-nftables || warn "bouncer не установился (dpkg --audit; TERM=xterm dpkg --configure -a)"
        fi
        systemctl enable --now crowdsec-firewall-bouncer >/dev/null 2>&1 || true
        crowdsec_scope_apply
        cs_allowlist_sync

        # опциональный enroll в Console
        if [[ -n "${CROWDSEC_ENROLL_KEY:-}" ]]; then
            cscli console enroll "$CROWDSEC_ENROLL_KEY" >/dev/null 2>&1 \
                && { systemctl reload crowdsec >/dev/null 2>&1 || true; ok "enroll в CrowdSec Console отправлен"; } \
                || warn "enroll не прошёл (проверь ключ)"
        fi

        if systemctl is-active --quiet crowdsec && systemctl is-active --quiet crowdsec-firewall-bouncer; then
            ok "CrowdSec + bouncer активны (community-блоклист + поведенческий бан)"
        else
            warn "CrowdSec/bouncer установлены, но сервис не active — проверь: cscli metrics"
        fi
    fi
elif [[ "$ENABLE_CROWDSEC" != "1" ]]; then
    info "ENABLE_CROWDSEC=0 — CrowdSec пропущен"
fi
}
[[ "$FW_MODE" != "skip" ]] || crowdsec_step


# fleet-sync живёт в сетах таблицы na_filter → при FW_MODE=skip невозможен.
FLEET_ON=0
FW_DONE=0
if [[ "$FW_MODE" != "skip" ]]; then
    case "$FLEET_SYNC" in
        1) FLEET_ON=1;;
        auto) { [[ -n "$REMNAWAVE_URL" && -n "$REMNAWAVE_TOKEN" ]] || [[ -n "$REMNAWAVE_NODES_URL" ]]; } && FLEET_ON=1 \
              || { [[ -f "$CONF_DIR/fleet.env" ]] && FLEET_ON=1; };;
    esac
elif [[ "$FLEET_SYNC" == "1" || -n "$REMNAWAVE_NODES_URL" || ( -n "$REMNAWAVE_URL" && -n "$REMNAWAVE_TOKEN" ) ]]; then
    info "FW_MODE=skip: fleet-sync живёт в сетах na_filter — пропущен"
fi
[[ "$FW_MODE" == "skip" && ( "$ENABLE_BLOCKLISTS" == "1" || -n "$MGMT_BLOCKLIST_URLS" ) ]] && info "FW_MODE=skip: блоклисты живут в сетах na_filter — пропущены"

# Зависимости только под включённые модули (jq — fleet/blocklists, conntrack — ctguard). Ставим
# ДО взвода сейфти: apt, ждущий чужой dpkg-лок, съедал окно, и таймер снимал рабочие правила
# раньше, чем оператора спрашивали про доступ.
if [[ "$DRY_RUN" != "1" ]]; then
    _dep_list=()
    { [[ "$FLEET_ON" == "1" ]] || [[ "$ENABLE_BLOCKLISTS" == "1" && "$FW_MODE" != "skip" ]]; } && _dep_list+=(jq)
    [[ "$ENABLE_CTGUARD" == "1" ]] && _dep_list+=(conntrack)
    if [[ "${#_dep_list[@]}" -gt 0 ]]; then
        apt_install "${_dep_list[@]}" || warn "не доустановил зависимости: ${_dep_list[*]}"
    fi
fi

# ═══ ФАЙРВОЛ (nftables) — весь блок до CrowdSec пропускается при FW_MODE=skip ═══
NP_EFF="$NODE_PORT"   # skip-режим: детект не гоняем, в маркер значение уходит как есть
if [[ "$FW_MODE" != "skip" ]]; then

# ─── Резолв NODE_PORT: auto → фактический порт node-агента ───────────────────
# Правило надёжности: панель никогда не должна МОЛЧА терять ноду из-за порта.
#   auto + детект ок     → детект (кэш в NODE_PORT_LAST на случай остановленного агента);
#   auto + агент молчит  → прошлый детект, иначе оба известных дефолта (2222,3000);
#   явный порт ≠ детекту → правила на ОБА + громкий warn (кейс миграции агента 2222→3000:
#                          сохранённый conf держал 2222, strict ронял :3000 в catch-all drop).
NP_DETECTED="$(detect_node_port || true)"
if [[ "$NP_DETECTED" == *,* ]]; then
    warn "node-agent: на хосте несколько агентов с host-сетью (порты $NP_DETECTED) — правила node-порта ставлю на все; если часть не твоя — закрепи NODE_PORT=<порт>"
fi
if [[ "$NODE_PORT" == "none" ]]; then
    # Явный отказ от правил node-порта (бокс без агента: панель, CDN-origin). Фолбэк на
    # 2222,3000 там открывал бы миру два порта, которые никто не слушает.
    NP_EFF=""
    info "NODE_PORT=none: правила node-порта не ставятся"
elif [[ "$NODE_PORT" == "auto" ]]; then
    if [[ -n "$NP_DETECTED" ]]; then
        NP_EFF="$NP_DETECTED"
        ok "node-agent: автодетект порта → $NP_EFF"
    elif [[ -n "$NODE_PORT_LAST" ]]; then
        NP_EFF="$NODE_PORT_LAST"
        warn "node-agent сейчас не детектится (контейнер остановлен?) — беру прошлый детект: $NP_EFF"
    else
        NP_EFF="$NODE_PORT_FALLBACK"
        warn "node-agent не найден — правила на оба известных дефолта ($NP_EFF); закрепить: NODE_PORT=<порт>"
    fi
else
    NP_EFF="$NODE_PORT"
    if [[ -n "$NP_DETECTED" ]]; then
        for _p in ${NP_DETECTED//,/ }; do
            if [[ ",$NP_EFF," != *",$_p,"* ]]; then
                NP_EFF+=",$_p"
                warn "node-agent фактически слушает :$_p (задан NODE_PORT=$NODE_PORT) — открываю ОБА, чтобы не отрезать панель; сверь и закрепи NODE_PORT"
            fi
        done
        unset _p
    fi
fi
[[ -n "$NP_DETECTED" ]] && NODE_PORT_LAST="$NP_DETECTED"
NP_NFT="${NP_EFF//,/, }"
# Порт агента, перечисленный и в TCP_PORTS, открыт миру правилом сервисного порта — оно выше.
# Обещание «whitelist-only» в отчёте тогда ложь: говорим прямо, решает оператор.
if [[ "$NPWL_EFF" == 1 && "$FW_MODE" == strict ]]; then
    for _p in ${NP_EFF//,/ }; do
        [[ ",$TCP_PORTS," == *",$_p,"* ]] && warn "порт node-агента $_p указан и в TCP_PORTS — он ОТКРЫТ МИРУ, whitelist-only на него не действует; убери $_p из TCP_PORTS"
    done
    unset _p
fi

# ─── Наборы per-IP лимитеров ─────────────────────────────────────────────────
# До v4.1.3 каждый per-IP лимит был голым `meter … { ip saddr limit rate … } accept`:
# набор `size 65535; flags dynamic` БЕЗ timeout. Записи с `limit` ядро не чистит никогда
# (в отличие от `ct count`, у которого есть GC), поэтому набор копил КАЖДЫЙ адрес,
# хоть раз пришедший на порт, до ребута или перезагрузки таблицы. Аудит флота: 22 764
# адреса в syn4_2087 за 32 дня аптайма, рост 700–1300 в сутки на порт. На полном наборе
# ядро не может завести запись новому адресу, правило `… accept` для него не срабатывает,
# и пакет падает в `ct state new drop` — новые клиенты молча отрезаны (а для ssh4 новый
# адрес админа уходит в suspect/бан).
# Теперь: набор объявлен явно, с timeout (запись живёт, пока адрес активен: `update`
# продлевает её на каждом пакете), а правило построено «превысил → drop, иначе accept».
# Переполнение (спуф-флуд с десятков тысяч адресов) тогда выключает лимит для новых
# адресов, а не отрезает их: syncookies и ct count продолжают работать.
# Timeout — не меньше пола и не меньше ДВУХ времён восстановления корзины (burst/rate):
# иначе адрес после паузы получал бы свежий burst. Пол: секундным лимитам 60s, минутным
# (SSH, анти-скан) 10m; при медленном rate (PORTSCAN_RATE=1, burst 30 → 30 мин) timeout
# растёт вместе с ним. Ручки NA_RATE_* — для тестов на настоящем nft (маленький набор,
# быстрое истечение), оператору их трогать незачем.
NA_RATE_SET_SIZE="${NA_RATE_SET_SIZE:-65535}"
NA_RATE_TO_SEC="${NA_RATE_TO_SEC:-60s}"
NA_RATE_TO_MIN="${NA_RATE_TO_MIN:-10m}"
_is_uint "$NA_RATE_SET_SIZE" && NA_RATE_SET_SIZE="$(_no_zeros "$NA_RATE_SET_SIZE")" && (( NA_RATE_SET_SIZE > 0 )) || { err "NA_RATE_SET_SIZE='$NA_RATE_SET_SIZE' — ожидается целое > 0"; exit 1; }
for _k in NA_RATE_TO_SEC NA_RATE_TO_MIN; do
    # 0 = запись без срока, то есть ровно та вечная корзина, от которой и уходим
    _is_duration "${!_k}" && (( $(systime_to_s "${!_k}") > 0 )) || { err "$_k='${!_k}' — ожидается длительность > 0 (напр. 60s, 10m)"; exit 1; }
done
unset _k
RATE_SETS=""
rate_set() {   # rate_set <имя> <ipv4_addr|ipv6_addr> <rate> <burst> <second|minute>
    local unit_s=1 floor refill to
    [[ "$5" == minute ]] && unit_s=60
    if [[ "$5" == minute ]]; then floor="$(systime_to_s "$NA_RATE_TO_MIN")"; else floor="$(systime_to_s "$NA_RATE_TO_SEC")"; fi
    refill=$(( ($4 * unit_s + $3 - 1) / ($3 > 0 ? $3 : 1) ))
    to=$(( refill * 2 > floor ? refill * 2 : floor ))
    RATE_SETS+="
    set $1 { type $2; size ${NA_RATE_SET_SIZE}; flags dynamic,timeout; timeout ${to}s; }"
}

# ─── Сборка per-port правил ──────────────────────────────────────────────────
TCP_RULES=""
for p in ${TCP_PORTS//,/ }; do
    [[ -z "$p" ]] && continue
    TCP_RULES+="
        # порт ${p}: per-IP лимит одновременных коннектов (анти-exhaustion; записи ct count ядро чистит само)
        tcp dport ${p} ct state new meter cc4_${p} { ip saddr ct count over ${CONN_LIMIT} } drop
        tcp dport ${p} ct state new meter cc6_${p} { ip6 saddr ct count over ${CONN_LIMIT} } drop
        # порт ${p}: per-IP SYN-rate (масштабируется по числу клиентов, не глобальный потолок)
        tcp dport ${p} ct state new update @syn4_${p} { ip saddr limit rate over ${SYN_RATE}/second burst ${SYN_BURST} packets } jump synflood_drop
        tcp dport ${p} ct state new update @syn6_${p} { ip6 saddr limit rate over ${SYN_RATE}/second burst ${SYN_BURST} packets } jump synflood_drop
        tcp dport ${p} ct state new accept"
    rate_set "syn4_${p}" ipv4_addr "$SYN_RATE" "$SYN_BURST" second
    rate_set "syn6_${p}" ipv6_addr "$SYN_RATE" "$SYN_BURST" second
done

UDP_RULES=""
for p in ${UDP_PORTS//,/ }; do
    [[ -z "$p" ]] && continue
    # порт объёмного туннеля получает свой потолок (см. UDP_BULK_PORTS выше)
    _urate="$UDP_RATE"; _uburst="$UDP_BURST"; _ukind="анти-UDP-flood"
    if [[ ",${UDP_BULK_PORTS}," == *",${p},"* ]]; then
        _urate="$UDP_BULK_RATE"; _uburst="$UDP_BULK_BURST"; _ukind="объёмный туннель, высокий потолок"
    fi
    UDP_RULES+="
        # порт ${p}/udp: per-IP rate (QUIC/Hysteria2/TUIC) — ${_ukind}
        udp dport ${p} update @udp4_${p} { ip saddr limit rate over ${_urate}/second burst ${_uburst} packets } counter name c_udpflood drop
        udp dport ${p} update @udp6_${p} { ip6 saddr limit rate over ${_urate}/second burst ${_uburst} packets } counter name c_udpflood drop
        udp dport ${p} accept"
    rate_set "udp4_${p}" ipv4_addr "$_urate" "$_uburst" second
    rate_set "udp6_${p}" ipv6_addr "$_urate" "$_uburst" second
done
# анти-амплификация: новые UDP на сервисные порты с исходных портов типичных отражателей
# (chargen 19, qotd 17, DNS 53, NTP 123, CLDAP 389, SSDP 1900, memcached 11211) — отражённый
# флуд, а не клиенты (их исходный порт — эфемерный). Стоит ДО per-IP лимитов: против тысяч
# отражателей они бессильны. Ответы на запросы самой ноды — established, сюда не доходят.
UDP_AMP=""
if [[ "$UDP_AMP_DROP" == "1" && -n "$UDP_PORTS" ]]; then
    UDP_AMP="        # анти-амплификация (UDP_AMP_DROP=0 — выключить)
        udp sport { 17, 19, 53, 123, 389, 1900, 11211 } udp dport { ${UDP_PORTS//,/, } } ct state new counter name c_udp_amp drop"
fi
# Порт в bulk-списке, но не в UDP_PORTS — правило для него не сгенерится вообще: молчать нельзя.
for p in ${UDP_BULK_PORTS//,/ }; do
    [[ -z "$p" ]] && continue
    [[ ",${UDP_PORTS}," == *",${p},"* ]] || warn "UDP_BULK_PORTS: порт $p не входит в UDP_PORTS — правило для него не создаётся"
done

# anti-spoofing (только на WAN-интерфейсе)
ANTISPOOF=""
if [[ -n "$WAN" ]]; then
    # DHCP-ответы (v4 и v6) — до анти-спуфа: в strict их отрезал бы catch-all, и на хосте со
    # stateful DHCPv6 адрес/маршрут v6 пропадали бы с истечением аренды
    ANTISPOOF="        # anti-spoofing: приватные/bogon источники на WAN = спуф
        udp sport 67 udp dport 68 accept
        ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
        iifname \"${WAN}\" ip saddr @bogon_v4 counter name c_bogon drop
        iifname \"${WAN}\" ip6 saddr @bogon_v6 counter name c_bogon drop"
fi

# node-agent порт: whitelist-only (drop мир) или мягкий per-IP лимит для неизвестных.
# FW_MODE=open: блок не ставим вовсе — node-agent это понятие Remnawave, а на 3x-ui
# NODE_PORT может оказаться чьим-то inbound'ом: скрытый drop/лимит именно на нём
# стал бы кошмаром при отладке.
#
# Анти-самоотстрел панели (whitelist-only): IP панели узнаётся ПО ФАКТУ — established-
# пиры node-порта (ss + conntrack: панель могла оказаться между keepalive-коннектами,
# «0 established в моменте» — норма) идут в отдельный сет na_nodeport_wl_* (допуск
# ТОЛЬКО к node-порту, НЕ общий whitelist) и персистятся в NODE_PORT_PEERS.
harvest_node_port_peers() {   # stdout: IP через запятую (v4/v6, без портов/скобок)
    local filt="" p self
    for p in ${NP_EFF//,/ }; do filt="${filt:+$filt or }sport = :$p"; done
    [[ -n "$filt" ]] || return 0
    {
        ss -Hnt state established "( $filt )" 2>/dev/null | awk '{print $NF}' \
            | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//'
        # из conntrack — только входящие НА ЭТОТ ХОСТ: с тем же dport там лежат исходящие ноды к
        # соседям по флоту и DNAT-трафик чужого контейнера, и их адреса получали постоянный
        # допуск к контрол-порту (а больше 16 таких стирали и адрес панели)
        if command -v conntrack >/dev/null 2>&1; then
            self=" $(ip -o addr show 2>/dev/null | awk '{sub(/\/.*/, "", $4); printf "%s ", $4}')"
            for p in ${NP_EFF//,/ }; do
                conntrack -L -p tcp --dport "$p" --state ESTABLISHED 2>/dev/null \
                    | awk -v self="$self" '{ s = d = rs = ""
                        for (i = 1; i <= NF; i++) {
                            if ($i ~ /^src=/) { if (s == "") s = substr($i, 5); else if (rs == "") rs = substr($i, 5) }
                            else if ($i ~ /^dst=/ && d == "") d = substr($i, 5)
                        }
                        if (s != "" && index(self, " " d " ") && rs == d && !index(self, " " s " ")) print s }'
            done
        fi
    } | sed -E 's/^::ffff:([0-9.]+)$/\1/' \
      | awk 'NF && $0!="127.0.0.1" && $0!="::1"' | sort -u | paste -sd, -
}
NPWL4=""; NPWL6=""
add_npwl() {   # как add_wl, но в сет только-node-порта; битые значения warn+skip (не fatal)
    local x
    for x in ${1//,/ }; do
        [[ -z "$x" ]] && continue
        if [[ "$x" == *:* ]]; then
            [[ "$x" != */* ]] && ip6_ok "$x" || { warn "node-port peers: '$x' не IPv6 — пропущен"; continue; }
            [[ ",$NPWL6," == *",$x,"* ]] || NPWL6+="${NPWL6:+,}$x"
        elif [[ "$x" != */* ]] && ip4_ok "$x"; then
            [[ ",$NPWL4," == *",$x,"* ]] || NPWL4+="${NPWL4:+,}$x"
        else warn "node-port peers: '$x' не IP — пропущен"; fi
    done
}
NP_SETS=""
if [[ -z "$NP_EFF" ]]; then
    NODE_RULES=""   # NODE_PORT=none
elif [[ "$FW_MODE" == "open" ]]; then
    NODE_RULES=""
    [[ "$NPWL_EFF" == "1" ]] && \
        info "FW_MODE=open: node-port правила не ставятся — NODE_PORT_WHITELIST_ONLY не действует (на 3x-ui порт(ы) ${NP_EFF} могут быть inbound'ом)"
elif [[ "$NPWL_EFF" == "1" ]]; then
    # авто-допуск пиров: auto = вкл, когда whitelist-only ВЫВЕЛСЯ из WHITELIST;
    # явный NODE_PORT_WHITELIST_ONLY=1 — уважаем строгий intent (warn вместо допуска)
    NP_AUTOWL_ON=0
    case "$NODE_PORT_AUTOWL" in
        1) NP_AUTOWL_ON=1;;
        auto) [[ "$NPWL_SRC" == "auto" ]] && NP_AUTOWL_ON=1;;
    esac
    NP_FRESH="$(harvest_node_port_peers || true)"
    if [[ "$NP_AUTOWL_ON" == "1" ]]; then
        add_npwl "$NODE_PORT_PEERS"
        add_npwl "$NP_FRESH"
        NODE_PORT_PEERS="$NPWL4${NPWL4:+${NPWL6:+,}}$NPWL6"
        # cap: десятки «пиров» = это не контрол-порт панели (порт перепутан с сервисным?)
        _npc=0; for _p in ${NODE_PORT_PEERS//,/ }; do _npc=$((_npc+1)); done
        if (( _npc > 16 )); then
            warn "node-port peers: $_npc адресов — не похоже на контрол-порт панели; авто-допуск пропущен, проверь NODE_PORT"
            NPWL4=""; NPWL6=""; NODE_PORT_PEERS=""
        fi
        unset _npc _p
    fi
    NP_WL4_LINE=""; [[ -n "$NPWL4" ]] && NP_WL4_LINE="elements = { ${NPWL4//,/, } }"
    NP_WL6_LINE=""; [[ -n "$NPWL6" ]] && NP_WL6_LINE="elements = { ${NPWL6//,/, } }"
    NP_SETS="    set na_nodeport_wl_v4 { type ipv4_addr; $NP_WL4_LINE }
    set na_nodeport_wl_v6 { type ipv6_addr; $NP_WL6_LINE }"
    # выше autoban и блок-листов: панель из чужого списка теряла ноду, хотя допуск ей был выдан
    NP_ACCEPT="        # node-agent: пиры панели из @na_nodeport_wl_* — допуск лишь к этому порту.
        # Пожарно пустить панель без ре-рана: nft add element inet na_filter na_nodeport_wl_v4 '{ <IP> }'
        tcp dport { ${NP_NFT} } ip  saddr @na_nodeport_wl_v4 accept
        tcp dport { ${NP_NFT} } ip6 saddr @na_nodeport_wl_v6 accept"
    NODE_RULES="        # node-agent: whitelist и пиры панели приняты выше — остальным drop (контрол-порт не светим)
        tcp dport { ${NP_NFT} } ct state new counter name c_nodeport drop"
    info "node-agent порт(ы) ${NP_EFF}: whitelist-only (WHITELIST задан)"
    if [[ "$NP_AUTOWL_ON" == "1" && -n "$NODE_PORT_PEERS" ]]; then
        ok "node-agent: авто-допуск established-пиров (панель): $NODE_PORT_PEERS (сет na_nodeport_wl_*; выкл: NODE_PORT_AUTOWL=0)"
    elif [[ "$NP_AUTOWL_ON" != "1" && -n "$NP_FRESH" ]]; then
        warn "node-port сейчас держат коннект: $NP_FRESH — если среди них панель, добавь её в WHITELIST (или авто-допуск: NODE_PORT_AUTOWL=1)"
    elif [[ -z "$NP_FRESH" && -z "$NODE_PORT_PEERS" ]]; then
        warn "established-пиров node-порта не вижу — УБЕДИСЬ, что IP панели в WHITELIST, иначе нода отвалится от панели"
    fi
else
    NODE_RULES="        # node-agent: whitelist (выше) + мягкий per-IP лимит для неизвестных
        tcp dport { ${NP_NFT} } ct state new update @na4 { ip saddr limit rate over 30/second burst 60 packets } counter name c_nodeport drop
        tcp dport { ${NP_NFT} } ct state new update @na6 { ip6 saddr limit rate over 30/second burst 60 packets } counter name c_nodeport drop
        tcp dport { ${NP_NFT} } ct state new accept"
    rate_set na4 ipv4_addr 30 60 second
    rate_set na6 ipv6_addr 30 60 second
fi

# portscan → autoban (включается флагом). При ENABLE_BANONCE=1 — двухступенчато:
# 1-й быстрый скан → suspect (наблюдение, БЕЗ полного бана: скан-пакеты и так дропает
# финальный catch-all, но легит-трафик IP не режется), повторный в окне SUSPECT_TIME →
# confirmed-бан. Снимает ложные баны целых CGNAT-операторов из-за одного шального скана.
PORTSCAN=""; PORTSCAN_CHAINS=""
if [[ "$ENABLE_PORTSCAN_BAN" == "1" && "$FW_MODE" != "open" ]]; then
    # Лог анти-скана — ТОЛЬКО на переходе адреса в suspect/бан (цепочки ps_suspect*/ps_ban*).
    # До v4.2 лог-правило стояло первым и писало КАЖДЫЙ новый SYN в закрытый порт: одиночные
    # стуки интернет-шума в 23/445/3389 давали 70–99% всех строк журнала (аудит флота), а
    # настоящие сканеры среди них терялись. Теперь в журнал попадает адрес, который превысил
    # порог, — один раз при пометке suspect и один раз при бане; PORTSCAN_LOG_RATE — общий
    # потолок этих строк в минуту (0 = не логировать; бан от лога не зависит). Объём всего
    # отброшенного сканом — в счётчиках (c_catchall, c_portscan), а не в строках журнала.
    _ps_log="# лог анти-скана выключен (PORTSCAN_LOG_RATE=0) — бан и счётчики работают и без него"
    [[ "$PORTSCAN_LOG_RATE" != "0" ]] && \
        _ps_log="limit rate ${PORTSCAN_LOG_RATE}/minute burst ${PORTSCAN_LOG_BURST} packets log prefix \"[na portscan] \" level info"
    _syn="tcp flags & (fin|syn|rst|ack) == syn ct state new"
    PORTSCAN_CHAINS="    # адрес превысил порог скана → бан ${PORTSCAN_BAN_TIME} (лог — один раз, дальше его режет autoban)
    chain ps_ban4 {
        add @autoban_v4 { ip saddr timeout ${PORTSCAN_BAN_TIME} }
        $_ps_log
        counter name c_portscan drop
    }
    chain ps_ban6 {
        add @autoban_v6 { ip6 saddr timeout ${PORTSCAN_BAN_TIME} }
        $_ps_log
        counter name c_portscan drop
    }"
    if [[ "$ENABLE_BANONCE" == "1" ]]; then
        PORTSCAN_CHAINS+="
    # первый быстрый скан → suspect на ${SUSPECT_TIME} (без бана; сам пакет дропнет catch-all);
    # уже suspect — без повторного лога
    chain ps_suspect4 {
        ip saddr @suspect_v4 return
        add @suspect_v4 { ip saddr timeout ${SUSPECT_TIME} }
        $_ps_log
    }
    chain ps_suspect6 {
        ip6 saddr @suspect_v6 return
        add @suspect_v6 { ip6 saddr timeout ${SUSPECT_TIME} }
        $_ps_log
    }"
        PORTSCAN="        # ANTI-SCAN (ban-once): 1-й быстрый скан → suspect, 2-й в окне ${SUSPECT_TIME} → бан.
        # уже suspect и снова бьёт быстрее порога → confirmed-бан
        meta nfproto ipv4 $_syn ip saddr @suspect_v4 update @psc4 { ip saddr limit rate over ${PORTSCAN_RATE}/minute burst ${PORTSCAN_BURST} packets } jump ps_ban4
        meta nfproto ipv6 $_syn ip6 saddr @suspect_v6 update @psc6 { ip6 saddr limit rate over ${PORTSCAN_RATE}/minute burst ${PORTSCAN_BURST} packets } jump ps_ban6
        # ещё не suspect и бьёт быстрее порога → пометить suspect
        meta nfproto ipv4 $_syn update @ps4 { ip saddr limit rate over ${PORTSCAN_RATE}/minute burst ${PORTSCAN_BURST} packets } jump ps_suspect4
        meta nfproto ipv6 $_syn update @ps6 { ip6 saddr limit rate over ${PORTSCAN_RATE}/minute burst ${PORTSCAN_BURST} packets } jump ps_suspect6"
    else
        PORTSCAN="        # ANTI-SCAN: бьёт по закрытым портам быстрее ${PORTSCAN_RATE}/min → бан ${PORTSCAN_BAN_TIME}.
        meta nfproto ipv4 $_syn update @ps4 { ip saddr limit rate over ${PORTSCAN_RATE}/minute burst ${PORTSCAN_BURST} packets } jump ps_ban4
        meta nfproto ipv6 $_syn update @ps6 { ip6 saddr limit rate over ${PORTSCAN_RATE}/minute burst ${PORTSCAN_BURST} packets } jump ps_ban6"
    fi
fi
# наборы анти-скана — вне блока выше: tests/protect-unit.sh исполняет его отдельно
if [[ -n "$PORTSCAN" ]]; then
    rate_set ps4 ipv4_addr "$PORTSCAN_RATE" "$PORTSCAN_BURST" minute
    rate_set ps6 ipv6_addr "$PORTSCAN_RATE" "$PORTSCAN_BURST" minute
    if [[ "$ENABLE_BANONCE" == "1" ]]; then
        rate_set psc4 ipv4_addr "$PORTSCAN_RATE" "$PORTSCAN_BURST" minute
        rate_set psc6 ipv6_addr "$PORTSCAN_RATE" "$PORTSCAN_BURST" minute
    fi
fi

# ─── Порты управления для списков MGMT_BLOCKLIST_URLS ────────────────────────
# SSH — всегда (как CROWDSEC_SCOPE=ssh). Порт node-агента — только где он точно не клиентский: в
# open он может быть inbound'ом 3x-ui, а порт из TCP_PORTS и есть клиентский.
MGMT_NFT=""
if [[ -n "$MGMT_BLOCKLIST_URLS" ]]; then
    MGMT_NFT="$SSH_NFT"
    if [[ "$FW_MODE" != "open" ]]; then
        for _p in ${NP_EFF//,/ }; do
            if [[ ",$TCP_PORTS," == *",$_p,"* ]]; then
                warn "node-порт $_p есть и в TCP_PORTS — это клиентский порт, списки MGMT_BLOCKLIST_URLS на него не действуют"
            elif [[ ",$SSH_EFF," != *",$_p,"* ]]; then
                MGMT_NFT+=", $_p"
            fi
        done
        unset _p
    fi
fi

# ─── SYNPROXY (опционально, done-right) ──────────────────────────────────────
# ⚠️ На VPN-relay (профиль connect-and-hold / PPS-флуд) SYNPROXY обычно ИЗБЫТОЧЕН:
# его единственный реальный плюс — анти-спуф SYN — уже закрыт tcp_syncookies=1 +
# per-IP ct-лимитами (CONN_LIMIT/SYN_RATE), а издержки (обязательный be_liberal=1,
# per-packet overhead, поломка TFO на защищённых портах) не оправданы. Против самого
# распространённого вектора (connect-and-hold / реальный PPS) он не помогает вовсе.
# Поэтому default OFF; включать ТОЛЬКО под подтверждённый спуфнутый SYN-флуд. Оставлен
# opt-in для не-relay сценариев (голый L4-фронт без syncookies-достаточности).
#
# notrack ТОЛЬКО для трафика к самому хосту (fib daddr type local): иначе правило в
# prerouting цепляет conntrack/NAT ТРАНЗИТА (Docker-контейнер панели → удалённая нода)
# и ломает его. Требует ядро ≥5.14 + модуль nft_synproxy (тянет nf_synproxy_core). Модуля
# с именем nf_synproxy в современных ядрах нет вовсе — до v4.2 проверка `modprobe nf_synproxy`
# проваливалась на любом ядре флота (сток 6.12, XanMod 6.18), и ENABLE_SYNPROXY=1 всегда
# уходил в degraded. Запрошен, но недоступен →
# fail-loud (маркер degraded + warn), БЕЗ тихой деградации; synproxy-правила не ставятся.
SYNPROXY_PRE=""; SYNPROXY_IN=""; SP_MODPROBE=""; SYNPROXY_OK=0
[[ "$DRY_RUN" == "1" ]] || rm -f "$STATE_DIR/.synproxy-degraded" 2>/dev/null || true
if [[ "$ENABLE_SYNPROXY" == "1" && -z "$TCP_PORTS" ]]; then
    # пустой TCP_PORTS дал бы `tcp dport {  }` — nft -c падает и прерывает весь прогон
    warn "SYNPROXY запрошен, но TCP_PORTS пуст — защищать нечего, synproxy не ставлю"
elif [[ "$ENABLE_SYNPROXY" == "1" ]]; then
    _kmaj="$(uname -r | cut -d. -f1)"; _kmin="$(uname -r | cut -d. -f2)"
    [[ "$_kmaj" =~ ^[0-9]+$ ]] || _kmaj=0; [[ "$_kmin" =~ ^[0-9]+$ ]] || _kmin=0
    if { [[ "$_kmaj" -gt 5 ]] || { [[ "$_kmaj" -eq 5 ]] && [[ "$_kmin" -ge 14 ]]; }; } && modprobe nft_synproxy 2>/dev/null; then
        SYNPROXY_OK=1
        SP_SET="$TCP_PORTS"
        # mss из MTU аплинка (−40Б IPv4+TCP), wscale 7 (дефолт Linux); клампим в 536..1460.
        _mtu="$(cat /sys/class/net/"$WAN"/mtu 2>/dev/null || echo 1500)"; [[ "$_mtu" =~ ^[0-9]+$ ]] || _mtu=1500
        SP_MSS=$(( _mtu - 40 )); { [[ "$SP_MSS" -gt 1460 ]] || [[ "$SP_MSS" -lt 536 ]]; } && SP_MSS=1460
        SP_MODPROBE="ExecStartPre=/bin/sh -c 'modprobe nft_synproxy 2>/dev/null || true'"
        SYNPROXY_PRE="    chain prerouting {
        type filter hook prerouting priority -300; policy accept;
        fib daddr type local tcp dport { ${SP_SET} } tcp flags syn notrack
    }"
        # Место правила — ДО `ct state invalid drop`: при nf_conntrack_tcp_loose=0 (обязателен для
        # synproxy, ставится ниже) третий ACK рукопожатия conntrack видит как invalid, и до
        # v4.2 его съедал invalid-drop раньше synproxy — новые TCP на TCP_PORTS не
        # устанавливались вовсе (а при loose=1 ACK шёл мимо synproxy в сокет и получал RST).
        # Всё, что должно решиться ДО рукопожатия, стоит здесь же: после synproxy соединение
        # уже established, и автобан/блок-листы/per-IP лимиты ниже (они на `ct state new`) его
        # не увидят. Whitelist сильнее бана (как в основной цепочке). ct count для этих
        # портов не действует — у untracked SYN ещё нет состояния; SYN-rate — своим набором.
        _sp_bl=""
        [[ "$ENABLE_BLOCKLISTS" == "1" ]] && _sp_bl="
        tcp dport { ${SP_SET} } ip  saddr @blocklist_v4 ip  saddr != @whitelist_v4 counter name c_blocklist drop
        tcp dport { ${SP_SET} } ip6 saddr @blocklist_v6 ip6 saddr != @whitelist_v6 counter name c_blocklist drop"
        # SSH-порт, оставленный и в TCP_PORTS, тоже проходит через synproxy — список решается до него.
        # Правило флота стоит ниже, поэтому его ноды исключаем здесь
        _fl4=""; _fl6=""; [[ "$FLEET_ON" != "1" ]] || { _fl4=" ip  saddr != @na_fleet_v4"; _fl6=" ip6 saddr != @na_fleet_v6"; }
        for _p in ${SSH_EFF//,/ }; do
            [[ -n "$MGMT_NFT" && ",$TCP_PORTS," == *",$_p,"* ]] && _sp_bl+="
        tcp dport ${_p} ip  saddr @mgmt_blocklist_v4 ip  saddr != @whitelist_v4${_fl4} counter name c_mgmt_list drop
        tcp dport ${_p} ip6 saddr @mgmt_blocklist_v6 ip6 saddr != @whitelist_v6${_fl6} counter name c_mgmt_list drop"
        done
        SYNPROXY_IN="        # SYNPROXY (до invalid-drop; бан/блок-листы/SYN-rate — раньше него, whitelist сильнее бана)
        tcp dport { ${SP_SET} } ip  saddr @autoban_v4 ip  saddr != @whitelist_v4 counter name c_autoban drop
        tcp dport { ${SP_SET} } ip6 saddr @autoban_v6 ip6 saddr != @whitelist_v6 counter name c_autoban drop$_sp_bl
        tcp dport { ${SP_SET} } ct state untracked ip  saddr != @whitelist_v4 update @spsyn4 { ip saddr limit rate over ${SYN_RATE}/second burst ${SYN_BURST} packets } jump synflood_drop
        tcp dport { ${SP_SET} } ct state untracked ip6 saddr != @whitelist_v6 update @spsyn6 { ip6 saddr limit rate over ${SYN_RATE}/second burst ${SYN_BURST} packets } jump synflood_drop
        tcp dport { ${SP_SET} } ct state invalid,untracked synproxy mss ${SP_MSS} wscale 7 timestamp sack-perm"
        unset _sp_bl _p _fl4 _fl6
        rate_set spsyn4 ipv4_addr "$SYN_RATE" "$SYN_BURST" second
        rate_set spsyn6 ipv6_addr "$SYN_RATE" "$SYN_BURST" second
        warn "SYNPROXY: nf_conntrack_tcp_loose=0 действует на ВЕСЬ хост — TCP-сессии, пережившие сброс conntrack или простоявшие дольше CT_EST_TIMEOUT без пакетов (SSH без keepalive), будут сброшены как invalid"
        ok "SYNPROXY: ядро $(uname -r) ок, mss ${SP_MSS} wscale 7 (notrack только host-local)"
    else
        warn "SYNPROXY запрошен, но недоступен (нужно ядро ≥5.14 + модуль nft_synproxy). Защита БЕЗ synproxy."
        [[ "$DRY_RUN" == "1" ]] || { mkdir -p "$STATE_DIR"; echo "kernel=$(uname -r) reason=no_nft_synproxy at=$(date -Is)" > "$STATE_DIR/.synproxy-degraded"; }
    fi
fi

# ── Условные сеты/правила v3.0 (ban-once / blocklists / fleet) ────────────────
# suspect-сеты для ban-once (timeout + size-cap как у autoban).
SUSPECT_SETS=""
if [[ "$ENABLE_BANONCE" == "1" ]]; then
    SUSPECT_SETS="    set suspect_v4 { type ipv4_addr; flags timeout; size 65536; }
    set suspect_v6 { type ipv6_addr; flags timeout; size 65536; }"
fi

# blocklist-сеты (наполняет na-blocklist-update таймером) + drop-правило.
BLOCKLIST_SETS=""; BLOCKLIST_DROP=""
if [[ "$ENABLE_BLOCKLISTS" == "1" ]]; then
    BLOCKLIST_SETS="    set blocklist_v4 { type ipv4_addr; flags interval; auto-merge; }
    set blocklist_v6 { type ipv6_addr; flags interval; auto-merge; }"
    BLOCKLIST_DROP="        # статич-блоклисты (Spamhaus DROP / FireHOL L1 [/ Tor]) — обновляет na-blocklist-update
        ip  saddr @blocklist_v4 counter name c_blocklist drop
        ip6 saddr @blocklist_v6 counter name c_blocklist drop"
fi

# списки оператора (MGMT_BLOCKLIST_URLS): свои наборы и правило только на порты управления
MGMT_SETS=""; MGMT_DROP=""
if [[ -n "$MGMT_NFT" ]]; then
    MGMT_SETS="    set mgmt_blocklist_v4 { type ipv4_addr; flags interval; auto-merge; }
    set mgmt_blocklist_v6 { type ipv6_addr; flags interval; auto-merge; }"
    MGMT_DROP="        # списки MGMT_BLOCKLIST_URLS — только SSH и node-агент, клиентские порты не трогаем
        tcp dport { ${MGMT_NFT} } ip  saddr @mgmt_blocklist_v4 counter name c_mgmt_list drop
        tcp dport { ${MGMT_NFT} } ip6 saddr @mgmt_blocklist_v6 counter name c_mgmt_list drop"
fi

# fleet-сеты (наполняет na-fleet-sync с панели Remnawave) + accept сразу после whitelist.
# FLEET_ON резолвится выше (до блока файрвола — нужен и в skip-режиме).
FLEET_SETS=""; FLEET_ACCEPT=""
if [[ "$FLEET_ON" == "1" ]]; then
    FLEET_SETS="    set na_fleet_v4 { type ipv4_addr; flags interval; auto-merge; }
    set na_fleet_v6 { type ipv6_addr; flags interval; auto-merge; }"
    FLEET_ACCEPT="        # ноды флота (авто-синк с панели) — свои серверы, обходят все лимиты
        ip  saddr @na_fleet_v4 accept
        ip6 saddr @na_fleet_v6 accept"
fi

# SSH connect-flood: превысил лимит → цепочка ssh_flood (ban-once: suspect→confirmed,
# иначе прямой бан), в пределах лимита → accept. Последний drop цепочки — страховка:
# если сет suspect/autoban полон и запись не легла, пакет сверх лимита всё равно не
# проходит (иначе он вернулся бы из цепочки и упал в accept ниже).
# В отличие от сервисных портов, SSH на ПОЛНОМ наборе не открываем: держать ssh4 полным
# дёшево (≈110 SYN/с со спуфнутых адресов на 10m timeout, для v6 хватает своей /64), и
# fail-open выключил бы защиту от перебора. Адрес, которому не нашлось записи, идёт под
# общий потолок без бана (админ из whitelist проходит выше, остальным хватит 30/мин).
SSH_RULES="        # SSH connect-flood: >${SSH_RATE}/мин новых с одного IP → цепочка ssh_flood
        tcp dport { ${SSH_NFT} } ct state new update @ssh4 { ip saddr limit rate over ${SSH_RATE}/minute burst ${SSH_BURST} packets } jump ssh_flood
        tcp dport { ${SSH_NFT} } ct state new update @ssh6 { ip6 saddr limit rate over ${SSH_RATE}/minute burst ${SSH_BURST} packets } jump ssh_flood
        tcp dport { ${SSH_NFT} } ct state new ip  saddr @ssh4 accept
        tcp dport { ${SSH_NFT} } ct state new ip6 saddr @ssh6 accept
        # набор переполнен (флуд со множества адресов) — общий потолок, без бана
        tcp dport { ${SSH_NFT} } ct state new limit rate 30/minute burst 30 packets accept
        tcp dport { ${SSH_NFT} } ct state new counter name c_sshflood drop"
rate_set ssh4 ipv4_addr "$SSH_RATE" "$SSH_BURST" minute
rate_set ssh6 ipv6_addr "$SSH_RATE" "$SSH_BURST" minute
if [[ "$ENABLE_BANONCE" == "1" ]]; then
    # Ban-once по-настоящему: «2-й раз» — это повторный ПЕРЕБОР, а не следующий пакет. До
    # v4.2 любой SYN сверх лимита от уже-suspect адреса банил на SSH_BAN_TIME — а клиент,
    # которому дропнули SYN, сам перешлёт его через ~1 с: CI/Ansible, открывшие на одно
    # соединение больше лимита, ловили суточный бан с первого превышения. Теперь suspect
    # банится, только когда его пакеты сверх лимита сами превышают втрое больший burst.
    _ssh_esc_burst=$(( SSH_BURST * 3 ))
    SSH_FLOOD_CHAIN="    # SSH сверх лимита (ban-once): 1-й раз suspect+drop; повторный перебор в окне ${SUSPECT_TIME} → бан ${SSH_BAN_TIME}
    chain ssh_flood {
        limit rate 5/second log prefix \"[na ssh-flood] \" level warn
        ip saddr @suspect_v4 update @sshs4 { ip saddr limit rate over ${SSH_RATE}/minute burst ${_ssh_esc_burst} packets } add @autoban_v4 { ip saddr timeout ${SSH_BAN_TIME} } counter name c_sshflood drop
        ip6 saddr @suspect_v6 update @sshs6 { ip6 saddr limit rate over ${SSH_RATE}/minute burst ${_ssh_esc_burst} packets } add @autoban_v6 { ip6 saddr timeout ${SSH_BAN_TIME} } counter name c_sshflood drop
        ip saddr @suspect_v4 counter name c_sshflood drop
        ip6 saddr @suspect_v6 counter name c_sshflood drop
        meta nfproto ipv4 add @suspect_v4 { ip saddr timeout ${SUSPECT_TIME} } counter name c_sshflood drop
        meta nfproto ipv6 add @suspect_v6 { ip6 saddr timeout ${SUSPECT_TIME} } counter name c_sshflood drop
        counter name c_sshflood drop
    }"
    rate_set sshs4 ipv4_addr "$SSH_RATE" "$_ssh_esc_burst" minute
    rate_set sshs6 ipv6_addr "$SSH_RATE" "$_ssh_esc_burst" minute
else
    SSH_FLOOD_CHAIN="    # SSH сверх лимита: бан ${SSH_BAN_TIME}
    chain ssh_flood {
        limit rate 5/second log prefix \"[na ssh-flood] \" level warn
        meta nfproto ipv4 add @autoban_v4 { ip saddr timeout ${SSH_BAN_TIME} } counter name c_sshflood drop
        meta nfproto ipv6 add @autoban_v6 { ip6 saddr timeout ${SSH_BAN_TIME} } counter name c_sshflood drop
        counter name c_sshflood drop
    }"
fi

WL4_LINE=""; [[ -n "$WL4" ]] && WL4_LINE="elements = { $WL4 }"
WL6_LINE=""; [[ -n "$WL6" ]] && WL6_LINE="elements = { $WL6 }"

# Финал input-цепочки по режиму: strict = policy drop + catch-all drop (всё не
# разрешённое блокируется); open = policy accept + catch-all: не перечисленные порты
# получают ТЕ ЖЕ per-IP флуд-лимиты, что и перечисленные выше (conn-limit / SYN-rate /
# UDP-rate; сверх лимита — транзитный drop пакета, НЕ бан IP), затем accept. Без этого
# динамические inbound'ы 3x-ui — ради которых open и существует — оставались бы совсем
# без анти-флуда. Прочие протоколы (ICMP отработан выше, GRE/ESP и т.п.) — accept.
FW_POLICY=drop
FW_CATCHALL="counter name c_catchall drop"
if [[ "$FW_MODE" == "open" ]]; then
    FW_POLICY=accept
    FW_CATCHALL="# FW_MODE=open: не перечисленные порты НЕ блокируются (динамические inbound'ы 3x-ui),
        # но per-IP лимиты им — те же, что перечисленным портам (drop сверх лимита ≠ бан)
        meta l4proto tcp ct state new meter occ4 { ip saddr ct count over ${CONN_LIMIT} } drop
        meta l4proto tcp ct state new meter occ6 { ip6 saddr ct count over ${CONN_LIMIT} } drop
        meta l4proto tcp ct state new update @osyn4 { ip saddr limit rate over ${SYN_RATE}/second burst ${SYN_BURST} packets } jump synflood_drop
        meta l4proto tcp ct state new update @osyn6 { ip6 saddr limit rate over ${SYN_RATE}/second burst ${SYN_BURST} packets } jump synflood_drop
        meta l4proto udp update @oudp4 { ip saddr limit rate over ${UDP_RATE}/second burst ${UDP_BURST} packets } counter name c_udpflood drop
        meta l4proto udp update @oudp6 { ip6 saddr limit rate over ${UDP_RATE}/second burst ${UDP_BURST} packets } counter name c_udpflood drop
        counter accept"
    rate_set osyn4 ipv4_addr "$SYN_RATE" "$SYN_BURST" second; rate_set osyn6 ipv6_addr "$SYN_RATE" "$SYN_BURST" second
    rate_set oudp4 ipv4_addr "$UDP_RATE" "$UDP_BURST" second; rate_set oudp6 ipv6_addr "$UDP_RATE" "$UDP_BURST" second
fi

# per-IP лимит ICMP echo — тоже набор с timeout (см. «Наборы per-IP лимитеров»)
rate_set icmp4 ipv4_addr "$ICMP_RATE" "$ICMP_BURST" second
rate_set icmp6 ipv6_addr "$ICMP_RATE" "$ICMP_BURST" second

# ─── Локальные правила оператора (na_filter.d) ───────────────────────────────
# Ручные правки na_filter.nft (свой сет фронт-прокси, лишний порт) молча стирал любой
# ре-ран, а диагностика их не видела. Свои фрагменты кладутся сюда и вклеиваются в КАЖДУЮ
# генерацию (проверяются общим nft -c: битый фрагмент = ничего не применено):
#   na_filter.d/table/*.nft — на уровне таблицы (set …, свои цепочки);
#   na_filter.d/input/*.nft — в цепочку input сразу после whitelist/fleet (accept-правила
#                             своих адресов идут раньше автобана и лимитов).
NA_INCLUDE_DIR="$CONF_DIR/na_filter.d"
load_includes() {
    local _kind _f _body
    INCLUDE_TABLE=""; INCLUDE_INPUT=""; INCLUDE_N=0
    for _kind in table input; do
        for _f in "$NA_INCLUDE_DIR/$_kind"/*.nft; do
            [[ -f "$_f" && ! -L "$_f" ]] || continue
            _body="$(cat "$_f")"
            if [[ "$_kind" == table ]]; then
                INCLUDE_TABLE+=$'\n'"    # ── локальное: $_f"$'\n'"$_body"$'\n'"    # ── конец локального"$'\n'
            else
                INCLUDE_INPUT+=$'\n'"        # ── локальное: $_f"$'\n'"$_body"$'\n'"        # ── конец локального"$'\n'
            fi
            INCLUDE_N=$((INCLUDE_N+1))
        done
    done
}
load_includes
[[ "$INCLUDE_N" -gt 0 ]] && info "локальные правила оператора: $INCLUDE_N файл(ов) из $NA_INCLUDE_DIR"

# ─── Опубликованные Docker-порты (forward) ───────────────────────────────────
# Трафик к контейнеру с `-p` (bridge) после DNAT идёт через hook forward, а не input: на
# него не действовали ни autoban, ни блок-листы, ни анти-спуф, и strict не закрывал такие
# порты (аудит флота: Caddy панели и второй тенант на нодах — целиком мимо na_filter).
# Здесь — те же вердикты ПО ИСТОЧНИКУ для новых DNAT-соединений. Лимиты и список портов
# не трогаем: у контейнеров свой жизненный цикл и свои потребители (CDN, второй тенант).
DNAT_JUMP=""; DNAT_CHAIN=""
if [[ "$DNAT_GUARD" == "1" ]]; then
    DNAT_JUMP="        ct status dnat ct state new jump dnat_guard"
    _dnat_bogon=""
    [[ -n "$WAN" ]] && _dnat_bogon="        iifname \"${WAN}\" ip  saddr @bogon_v4 counter name c_dnat_guard drop
        iifname \"${WAN}\" ip6 saddr @bogon_v6 counter name c_dnat_guard drop"
    _dnat_fleet=""
    [[ "$FLEET_ON" == "1" ]] && _dnat_fleet="        ip  saddr @na_fleet_v4 return
        ip6 saddr @na_fleet_v6 return"
    _dnat_bl=""
    [[ "$ENABLE_BLOCKLISTS" == "1" ]] && _dnat_bl="        ip  saddr @blocklist_v4 counter name c_dnat_guard drop
        ip6 saddr @blocklist_v6 counter name c_dnat_guard drop"
    DNAT_CHAIN="    # новые соединения к опубликованным Docker-портам: вердикты по источнику (DNAT_GUARD=0 — выкл)
    chain dnat_guard {
        ip  saddr @whitelist_v4 return
        ip6 saddr @whitelist_v6 return
$_dnat_fleet
        ip  saddr @autoban_v4 counter name c_dnat_guard drop
        ip6 saddr @autoban_v6 counter name c_dnat_guard drop
$_dnat_bl
$_dnat_bogon
    }"
    unset _dnat_bogon _dnat_fleet _dnat_bl
fi

# Именованные счётчики отброшенного: объём атаки — в цифрах, а не в строках журнала
# (лог под rate-limit, на насыщении он молчит). Читает na-fw-status / na-diagnose.
COUNTERS=""
for _c in c_synflood c_udpflood c_udp_amp c_portscan c_autoban c_blocklist c_mgmt_list c_bogon c_badflags \
          c_nodeport c_catchall c_dnat_guard c_sshflood; do
    COUNTERS+="    counter $_c { packets 0 bytes 0 }"$'\n'
done
unset _c

# ─── Генерация nft-файла ─────────────────────────────────────────────────────
# NFT_FILE — файл автозагрузки (его грузит na-firewall.service). Кандидат пишется рядом
# (та же ФС → атомарный mv) и становится файлом автозагрузки только после `nft -c` И
# успешного `nft -f`. До v4.1.3 генерация шла прямо в файл автозагрузки: провал проверки
# печатал «ничего не применено», а битый файл уже лежал на месте рабочего — и первый же
# ребут поднимал ноду без файрвола. В DRY_RUN кандидат и есть результат (/tmp).
NFT_FILE="$CONF_DIR/na_filter.nft"
if [[ "$DRY_RUN" == "1" ]]; then
    NFT_FILE="$(mktemp /tmp/na_filter.XXXXXX.nft)"; NFT_NEW="$NFT_FILE"
else
    NFT_NEW="$(mktemp "$CONF_DIR/.na_filter.nft.XXXXXX")"
    trap 'rm -f "$NFT_NEW" 2>/dev/null || true' EXIT
fi
NFT_REJECTED="$CONF_DIR/na_filter.nft.rejected"
title "Генерация nftables → $NFT_FILE"

gen_ruleset() {
cat > "$NFT_NEW" <<NFT
#!/usr/sbin/nft -f
# node-accelerator / protect.sh @ $(date -Is)
# FW_MODE=$FW_MODE
# Управляем ТОЛЬКО своей таблицей — НЕ flush ruleset (живём рядом с CrowdSec/Docker).

table inet na_filter {}
delete table inet na_filter

table inet na_filter {

$COUNTERS
    set whitelist_v4 { type ipv4_addr; flags interval; auto-merge; $WL4_LINE }
    set whitelist_v6 { type ipv6_addr; flags interval; auto-merge; $WL6_LINE }

    # size — потолок записей: portscan-бан ловит чистый SYN (тривиально спуфится),
    # без лимита спуф-флуд раздул бы set в памяти ядра. При переполнении новые баны
    # просто не добавляются (старые живут по timeout).
    set autoban_v4 { type ipv4_addr; flags timeout; size 65536; }
    set autoban_v6 { type ipv6_addr; flags timeout; size 65536; }
$SUSPECT_SETS
$BLOCKLIST_SETS
$MGMT_SETS
$FLEET_SETS
$NP_SETS

    # per-IP лимитеры: записи живут, пока адрес активен (timeout продлевается update'ом)
$RATE_SETS
$INCLUDE_TABLE

    # bogon/martian источники (RFC1918, CGNAT, loopback, link-local, TEST-NET, multicast)
    set bogon_v4 {
        type ipv4_addr; flags interval; auto-merge
        elements = {
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
            169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24,
            192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24,
            224.0.0.0/3
        }
    }

    # bogon-источники IPv6, которые НЕ могут легитимно прийти как saddr на WAN.
    # СОЗНАТЕЛЬНО без fe80::/10 (NDP/RA — link-local source), без ff00::/8 (multicast) и без
    # :: — неуказанного адреса: с него идут NS проверки дублей (DAD), до v4.2 он тут был и
    # ломал автоконфиг v6. Только однозначно поддельные диапазоны.
    set bogon_v6 {
        type ipv6_addr; flags interval; auto-merge
        elements = {
            ::1/128, ::ffff:0:0/96, 100::/64, 2001:db8::/32, fc00::/7
        }
    }

    # битые TCP-флаги / скан-пакеты → лог(rl) + drop
    chain scan_drop {
        limit rate 5/second log prefix "[na badflags] " level info
        counter name c_badflags drop
    }

    # новые TCP сверх per-IP SYN-rate → лог(rl) + drop
    chain synflood_drop {
        limit rate 5/second log prefix "[na synflood] " level info
        counter name c_synflood drop
    }

$SSH_FLOOD_CHAIN

$PORTSCAN_CHAINS

$DNAT_CHAIN

$SYNPROXY_PRE

    chain input {
        type filter hook input priority filter; policy ${FW_POLICY};

        iif lo accept
        ct state established,related accept
$SYNPROXY_IN
        ct state invalid drop

        # whitelist — всегда сверху (в т.ч. твой текущий SSH-IP)
        ip  saddr @whitelist_v4 accept
        ip6 saddr @whitelist_v6 accept
$FLEET_ACCEPT
$INCLUDE_INPUT
${NP_ACCEPT:-}
        # уже забаненные
        ip  saddr @autoban_v4 counter name c_autoban drop
        ip6 saddr @autoban_v6 counter name c_autoban drop
$BLOCKLIST_DROP
$MGMT_DROP

$ANTISPOOF

        # flag-drop: NULL, XMAS, SYN+FIN, SYN+RST, FIN+RST и прочие невалидные комбинации
        tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0                       jump scan_drop
        tcp flags & (fin|syn|rst|psh|ack|urg) == (fin|syn|rst|psh|ack|urg) jump scan_drop
        tcp flags & (fin|psh|urg) == (fin|psh|urg)                         jump scan_drop
        tcp flags & (syn|fin) == (syn|fin)                                 jump scan_drop
        tcp flags & (syn|rst) == (syn|rst)                                 jump scan_drop
        tcp flags & (fin|rst) == (fin|rst)                                 jump scan_drop
        tcp flags & (fin|ack) == fin                                       jump scan_drop
        tcp flags & (psh|ack) == psh                                       jump scan_drop
        tcp flags & (ack|urg) == urg                                       jump scan_drop

        # ICMP: пинг работает, флуд режется. Лимит PER-IP (meter), НЕ глобальный — иначе
        # нода с сотнями пингующих клиентов упирается в общий потолок и пинг «пропадает».
        ip protocol icmp icmp type echo-request update @icmp4 { ip saddr limit rate over ${ICMP_RATE}/second burst ${ICMP_BURST} packets } drop
        ip protocol icmp icmp type echo-request accept
        ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
        icmpv6 type echo-request update @icmp6 { ip6 saddr limit rate over ${ICMP_RATE}/second burst ${ICMP_BURST} packets } drop
        icmpv6 type echo-request accept
        icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, packet-too-big, time-exceeded, parameter-problem, destination-unreachable, mld-listener-query, mld-listener-report, mld-listener-done } accept

$SSH_RULES

        # сервисные TCP-порты (per-IP лимиты)
$TCP_RULES

        # сервисные UDP-порты (per-IP лимиты)
$UDP_AMP
$UDP_RULES

$NODE_RULES

$PORTSCAN

        $FW_CATCHALL
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
$DNAT_JUMP
    }
    chain output  { type filter hook output  priority filter; policy accept; }
}
NFT
}
gen_ruleset

# ─── Ручные правила в na_filter.nft ──────────────────────────────────────────
# Правило, вписанное прямо в na_filter.nft или в живую таблицу (вход с соседнего сервера, свой порт), любой
# ре-ран стирал молча — и у ноды пропадал тот вход, который на нём держался. Аудит флота: такие правила — на
# каждой четвёртой ноде, под трафиком клиентов. Теперь прогон показывает их и останавливается (код 4), пока
# оператор не выберет: NA_LOCAL_RULES=keep — перенести в na_filter.d и продолжить, drop — больше не нужны.
# lost_rules <прежнее> <основа…> — правила, наборы и цепочки прежнего файла, которых в новом не будет.
# Сравниваем не строки (между версиями меняется оформление), а то, на что правило ссылается: порты, адреса,
# наборы, протоколы, интерфейсы. Основа — новый файл, маркер и conf: порты прошлой настройки — не ручные.
# stdout: «<цепочка><TAB><правило>», «set|map|flowtable|chain<TAB><имя>».
lost_rules() {
    local prev="$1"; shift
    awk '
        # DHCP генератор ставит, только если нашёл внешний интерфейс, — без него это не ручные правила
        BEGIN { k = split("порт 67|порт 68|порт 546|порт 547|адрес fe80::/10", a, "|"); for (i = 1; i <= k; i++) base[a[i]] = 1 }
        # без /etc/protocols (образ без netbase) старый nft печатает номер протокола вместо имени
        BEGIN { proto[1] = "icmp"; proto[6] = "tcp"; proto[17] = "udp"; proto[58] = "ipv6-icmp" }
        # refs: на что ссылается строка — в T[1..n]; комментарии и префиксы лога — не ссылки
        function refs(s, T,  n, l, m, a, i, k) {
            n = 0; gsub(/(comment|prefix) "[^"]*"/, "", s); sub(/#.*$/, "", s)
            l = s
            while (match(l, /[ds]port (!= |== )?(\{[^}]*\}|[0-9][0-9-]*)/)) {
                m = substr(l, RSTART + 6, RLENGTH - 6); l = substr(l, RSTART + RLENGTH); if (sub(/^!= /, "", m)) T[++n] = "отрицание порта"; sub(/^== /, "", m)
                gsub(/[{},]/, " ", m); k = split(m, a, " "); for (i = 1; i <= k; i++) T[++n] = "порт " a[i]
            }
            l = s
            while (match(l, /(ip protocol|ip6 nexthdr|meta l4proto) (\{[^}]*\}|[a-z0-9-]+)/)) {
                m = substr(l, RSTART, RLENGTH); l = substr(l, RSTART + RLENGTH)
                sub(/^(ip protocol|ip6 nexthdr|meta l4proto) /, "", m); gsub(/[{},]/, " ", m)
                k = split(m, a, " "); for (i = 1; i <= k; i++) T[++n] = "протокол " (a[i] in proto ? proto[a[i]] : a[i])
            }
            l = s
            if (l ~ /(accept|return|jump|goto)/) while (match(l, /[io]if(name)? (\{[^}]*\}|"[^"]*"|[A-Za-z0-9_.*-]+)/)) {
                m = substr(l, RSTART, RLENGTH); l = substr(l, RSTART + RLENGTH)
                sub(/^[io]if(name)? /, "", m); gsub(/[{},"]/, " ", m)
                k = split(m, a, " "); for (i = 1; i <= k; i++) T[++n] = "интерфейс " a[i]
            }
            if (match(s, /(jump|goto) [A-Za-z0-9_.-]+/)) { m = substr(s, RSTART, RLENGTH); sub(/^(jump|goto) /, "", m); if (!ourchain(m)) T[++n] = "цепочка " m }
            gsub(/[{},;"]/, " ", s); k = split(s, a, " ")
            for (i = 1; i <= k; i++) {
                if (a[i] ~ /^@/) T[++n] = a[i]
                else if (a[i] ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ || (a[i] ~ /:.*:/ && a[i] ~ /^[0-9a-fA-F:.\/-]+$/)) T[++n] = "адрес " tolower(a[i])
            }
            return n
        }
        # имена наборов генератора, в том числе прошлых версий
        function ours(n) {
            return n ~ /^(whitelist|autoban|suspect|blocklist|mgmt_blocklist|bogon|na_fleet|na_nodeport_wl)_v[46]$/ \
                || n ~ /^(ssh|sshs|icmp|na|psc?|spsyn|osyn|oudp|occ)[46]$/ || n ~ /^(syn|udp|cc|amp)[46]_[0-9]+$/
        }
        function ourchain(n) { return n ~ /^(input|forward|output|prerouting|scan_drop|synflood_drop|ssh_flood|dnat_guard|ps_(ban|suspect)[46])$/ }
        FNR == 1 { chain = "" }
        { line = $0; gsub(/^[ \t]+|[ \t]+$/, "", line) }
        line ~ /^(set|map|flowtable) [^ ]+ \{/ { name = $2; if (!old) known[name] = 1; else if (!(name in known) && !ours(name) && !seen["s" name]++) print $1 "\t" name; if (old) next }
        line ~ /^chain [^ ]+ *\{/      { chain = $2; if (!old) { chains[chain] = 1; base["цепочка " chain] = 1 } else if (!(chain in chains) && !ourchain(chain) && !seen["c" chain]++) print "chain\t" chain; if (old) next }
        !old {
            n = refs(line, T); for (i = 1; i <= n; i++) base[T[i]] = 1
            # conf и маркер: KEY:=443,8443 и tcp_ports=443,8443
            if (line ~ /^(: "\$\{)?[A-Za-z_]+(:=|=)/) { gsub(/^[^=]*=|[}"]/, "", line); k = split(line, a, /[, ]+/)
                for (i = 1; i <= k; i++) { base["порт " a[i]] = 1; base["адрес " tolower(a[i])] = 1 } }
            next
        }
        {
            gsub(/counter packets [0-9]+ bytes [0-9]+/, "counter", line); bare = line
            gsub(/(comment|prefix) "[^"]*"/, "", bare); sub(/#.*$/, "", bare)
            if (bare !~ /(^|[ \t}])(accept|drop|reject|return|masquerade|notrack|queue|(jump|goto|dnat|snat|redirect)( .*)?|(mark|dscp|size) set .*|vmap .*|flow (add|offload) .*)[ \t;]*$/) next
            # одно правило из файла и из живой таблицы — один раз; похожие, но разные (ct state) — оба
            n = refs(bare, T); lost = 0; id = chain "|" bare; gsub(/[ \t]+/, " ", id); sub(/ counter /, " ", id); sub(/[ ;]+$/, "", id)
            # Настройку выключили — и ссылок её правил в новом файле нет: порты отражателей (UDP_PORTS=none,
            # UDP_AMP_DROP=0), «весь tcp/udp» режима open (возврат в strict). Лишний порт или адрес в них — ручной
            amp = bare ~ /^udp sport .* counter name "?c_udp_amp"? drop$/; lim = bare ~ /(meter |@)o(cc|syn|udp)[46] /
            for (i = 1; i <= n; i++) {
                if (amp && T[i] ~ /^порт (17|19|53|123|389|1900|11211)$/) continue
                if (lim && T[i] ~ /^протокол (tcp|udp)$/) continue
                if (!(T[i] in base) && !(T[i] ~ /^@/ && (substr(T[i], 2) in known || ours(substr(T[i], 2))))) lost = 1
            }
            if (lost && !seen[id]++) print (chain == "" ? "?" : chain) "\t" line
        }
    ' "$@" old=1 "$prev"
}

# nft_block <set|chain> <имя> — определение целиком со stdin, по балансу скобок
nft_block() {
    awk -v kind="$1" -v name="$2" '
        !on && $1 == kind && $2 == name { on = 1 }
        on { gsub(/ expires [0-9a-z]+/, ""); sub(/^[ \t]+/, "        "); print; line = $0; gsub(/"[^"]*"|#.*$/, "", line)
             depth += gsub(/\{/, "", line); depth -= gsub(/\}/, "", line); if (depth <= 0) exit }'
}
# hand_lines <файл> <эталон> <новый> — строки файла, которых не было ни в сгенерированном, ни в новом. Эталон есть с
# v4.4 и ловит то, чего не видно по ссылкам: `tcp dport 443 drop` — порт-то известный.
hand_lines() {
    awk 'function norm(s) { gsub(/#.*$/, "", s); gsub(/[ \t]+/, " ", s); sub(/^ /, "", s); sub(/ $/, "", s); return s }
        FNR == 1 { file++; chain = "" }
        { l = norm($0) }
        file < 3 { have[l] = 1; if (file == 2 && $1 ~ /^(set|map|flowtable|chain)$/) named[$2] = 1; next }
        $1 == "chain" { chain = $2 }
        l == "" || (l in have) || l ~ /^[{}]*$/ || $1 == "chain" || ($1 == "set" && $2 ~ /^whitelist_v[46]$/) { next }
        $1 ~ /^(set|map|flowtable)$/ { if (!($2 in named)) print $1 "\t" $2; next }
        chain != "" { sub(/^[ \t]+/, ""); print chain "\t" $0 }' "$2" "$3" "$1"
}
keep_local_rules() {   # keep_local_rules <список lost_rules> <прежний файл> — в na_filter.d и сгенерировать заново
    local kind what ts f_in f_tb other="" block b_in="" b_tb=""
    ts="$(date +%Y%m%d-%H%M%S)"; f_in="$NA_INCLUDE_DIR/input/40-kept-$ts.nft"; f_tb="$NA_INCLUDE_DIR/table/40-kept-$ts.nft"
    while IFS=$'\t' read -r kind what; do
        case "$kind" in
            input) b_in+="        $what"$'\n' ;;
            set|map|flowtable|chain)   # живое определение — с адресами, которые в нём сейчас; нет — из файла
                block="$(nft list "$kind" inet na_filter "$what" 2>/dev/null | nft_block "$kind" "$what" || true)"
                [[ -n "$block" ]] || block="$(nft_block "$kind" "$what" < "$2" 2>/dev/null || true)"
                if [[ -z "$block" ]]; then other+="${other:+; }$kind $what (определение не прочитано)"
                elif [[ "$block" == *" expires "* ]]; then other+="${other:+; }$kind $what (адреса с истекающим сроком)"
                else b_tb+="$block"$'\n'; fi ;;
            *) other+="${other:+; }[$kind] $what" ;;
        esac
    done <<<"$1"
    [[ -z "$other" ]] || { err "автоматически переношу правила цепочки input и обычные наборы; это перенеси сам: $other"; return 1; }
    mkdir -p "$NA_INCLUDE_DIR/input" "$NA_INCLUDE_DIR/table" || { err "не создан каталог $NA_INCLUDE_DIR"; return 1; }
    if [[ -n "$b_in" ]]; then printf '%s' "$b_in" > "$f_in" || { rm -f "$f_in"; err "не записан $f_in"; return 1; }; fi
    if [[ -n "$b_tb" ]]; then printf '%s' "$b_tb" > "$f_tb" || { rm -f "$f_in" "$f_tb"; err "не записан $f_tb"; return 1; }; fi
    load_includes; gen_ruleset
    if ! nft -c -f "$NFT_NEW" || [[ -n "$(local_rules_lost "$2")" ]]; then
        rm -f "$f_in" "$f_tb"; err "перенос не удался: nft -c не принял фрагмент или часть правил в него не попала — перенеси сам"; return 1
    fi
    ok "ручные правила перенесены — теперь они переживут любой ре-ран: $(ls "$f_in" "$f_tb" 2>/dev/null | paste -sd' ' - || true)"
    [[ -z "$b_in" ]] || info "они встали сразу после whitelist — раньше autoban, блок-листов и лимитов"
}
local_rules_lost() {   # local_rules_lost <прежний файл> — что из действующего не попало в $NFT_NEW
    local cur="$1" tmp
    tmp="$(mktemp -d)" || return 0
    nft -t list table inet na_filter > "$tmp/live" 2>/dev/null || : > "$tmp/live"
    cat "$STATE_DIR/protect.installed" "$CONF_DIR/protect.conf" > "$tmp/known" 2>/dev/null || true
    : > "$tmp/frag"; : > "$tmp/all"
    if [[ -r "$cur" ]]; then
        # фрагмент из na_filter.d, который оператор убрал сам, — не потеря
        awk '/# ── локальное: /{f=1} /# ── конец локального|# уже забаненные/{f=0} f' "$cur" > "$tmp/frag"
        cat "$cur" > "$tmp/all"
    fi
    # контрольной сумме в маркере не верим: na-fw до v4.4 пересчитывал её и поверх ручных правок
    cat "$tmp/live" >> "$tmp/all"
    { lost_rules "$tmp/all" "$NFT_NEW" "$tmp/known" "$tmp/frag" || true
      [[ ! -s "$STATE_DIR/na_filter.generated" || ! -r "$cur" ]] || hand_lines "$cur" "$STATE_DIR/na_filter.generated" "$NFT_NEW" || true
    } | awk '!seen[$0]++'
    rm -rf "${tmp:?}"
}
local_rules_guard() {
    local cur="$CONF_DIR/na_filter.nft" lost mark
    lost="$(local_rules_lost "$cur")" || lost=""
    if [[ -z "$lost" && -r "$cur" ]]; then
        # правка есть, а по ссылкам её не видно (эталона от прошлой версии нет) — хотя бы сказать
        mark="$(sed -n 's/^nft_sha256=//p' "$STATE_DIR/protect.installed" 2>/dev/null | tail -n 1 || true)"
        [[ -z "$mark" || "$(sha256sum "$cur" | awk '{print $1}')" == "$mark" ]] \
            || warn "$cur правлен руками после прошлого прогона; своих адресов, портов и наборов в нём не нашёл. Прежний файл — в $BACKUP"
    fi
    [[ -n "$lost" ]] || return 0
    warn "в действующем файрволе есть своё — вписано руками в na_filter.nft или в живую таблицу, в новом файле его не будет:"
    awk -F'\t' '{ print "      " ($1 == "set" ? "набор " $2 : $1 == "chain" ? "цепочка " $2 : ($1 == "input" ? "" : "[" $1 "] ") $2) }' <<<"$lost" >&2
    case "${NA_LOCAL_RULES:-}" in
        drop) warn "NA_LOCAL_RULES=drop — не переношу"; return 0 ;;
        keep) if [[ "$DRY_RUN" == 1 ]]; then info "DRY-RUN: NA_LOCAL_RULES=keep перенёс бы их в $NA_INCLUDE_DIR"; return 0; fi
              if keep_local_rules "$lost" "$cur"; then return 0; fi ;;
        *)  [[ "$DRY_RUN" != 1 ]] || { info "DRY-RUN: настоящий прогон на этом остановится (NA_LOCAL_RULES=keep|drop)"; return 0; }
            if [[ -t 0 && -z "${REMNAWAVE_NONINTERACTIVE:-}" ]] && confirm "Перенести их в $NA_INCLUDE_DIR и продолжить?"; then
                if keep_local_rules "$lost" "$cur"; then return 0; fi
            fi ;;
    esac
    rm -f "$NFT_NEW"
    err "остановлено до изменений файрвола: действующие правила прежние. Перенести свои правила в $NA_INCLUDE_DIR (встанут сразу после whitelist) и продолжить — NA_LOCAL_RULES=keep; больше не нужны — NA_LOCAL_RULES=drop"
    exit 4
}
[[ -z "${NA_LOCAL_RULES:-}" || "$NA_LOCAL_RULES" == keep || "$NA_LOCAL_RULES" == drop ]] || { err "NA_LOCAL_RULES='$NA_LOCAL_RULES' — ожидается keep|drop"; exit 1; }
local_rules_guard

# ─── Проверка синтаксиса ДО применения ───────────────────────────────────────
chmod 0644 "$NFT_NEW"
if ! nft -c -f "$NFT_NEW"; then
    if [[ "$DRY_RUN" == "1" ]]; then
        err "Сгенерированный ruleset не прошёл nft -c. Файл: $NFT_NEW (ничего не применено)."
    else
        mv -f "$NFT_NEW" "$NFT_REJECTED"
        err "Сгенерированный ruleset не прошёл nft -c — ничего не применено, файл автозагрузки $NFT_FILE не тронут. Отвергнутый ruleset: $NFT_REJECTED"
    fi
    exit 1
fi
ok "nft -c: синтаксис валиден"
crowdsec_step

# ─── Бюджет журнала под лог анти-скана (issue #35) ───────────────────────────
# Тулкит одной рукой включает поток `[na portscan]`, другой (optimize) ограничивает
# journald капом — и до v4.1 нигде не говорил, что вместе это даёт ретеншен меньше
# суток. Считаем ДО применения (в DRY_RUN тоже) и говорим вслух.
# ~500 Б — размер ЗАПИСИ journald, а не длины текста: сама строка «[na portscan] IN=…
# SRC=… DPT=…» это ~120 Б, но journald хранит её с заголовком и двумя десятками полей
# метаданных (_PID/_COMM/_BOOT_ID/_MACHINE_ID/…), а Compress=yes не сжимает записи
# мельче 512 Б. Замер флота даёт верхнюю границу ~700 Б/запись (405 822 строки при
# журнале 291.8 МБ) — берём 500 как срединную оценку.
NA_JOURNAL_LINE_BYTES=500
# Кап журнала в байтах. Порядок как у systemd: journald.conf, поверх — drop-in'ы
# journald.conf.d/*.conf (побеждает последний), закомментированные строки не в счёт.
# Не нашли — считаем 300M: столько ставит наш же optimize, и это худший реалистичный
# случай (на ноде без optimize кап по умолчанию — 10% от размера /var/log).
journald_cap_bytes() {
    local f v last="" n u
    for f in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do
        [[ -f "$f" ]] || continue
        v="$(awk -F= '/^[[:space:]]*SystemMaxUse[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); print $2}' "$f" 2>/dev/null | tail -1)"
        [[ -n "$v" ]] && last="$v"
    done
    [[ -n "$last" ]] || { echo $((300*1024*1024)); return 0; }
    n="$(printf '%s' "$last" | grep -oE '^[0-9]+')" || true
    [[ -n "$n" ]] || { echo $((300*1024*1024)); return 0; }
    u="$(printf '%s' "${last#"$n"}" | tr '[:lower:]' '[:upper:]')"
    case "$u" in
        K) echo $((n*1024));;
        M) echo $((n*1024*1024));;
        G) echo $((n*1024*1024*1024));;
        T) echo $((n*1024*1024*1024*1024));;
        *) echo "$n";;   # без суффикса systemd читает как байты
    esac
}
_hbytes() {   # байты → человекочитаемо (МБ/ГБ), без bc
    local b="$1"
    if   (( b >= 1024*1024*1024 )); then printf '%d.%02d ГБ' $((b/1024/1024/1024)) $(( (b*100/1024/1024/1024)%100 ))
    elif (( b >= 1024*1024 ));      then printf '%d МБ' $((b/1024/1024))
    else printf '%d КБ' $((b/1024)); fi
}
check_journal_budget() {
    [[ "$ENABLE_PORTSCAN_BAN" == "1" && "$FW_MODE" != "open" ]] || return 0
    (( PORTSCAN_LOG_RATE > 0 )) || return 0
    local cap day pct
    cap="$(journald_cap_bytes)"
    (( cap > 0 )) || return 0
    # лог-правил анти-скана несколько (v4/v6 × suspect/бан) и у каждого свой лимит — это
    # потолок сверху; на деле переходов в suspect/бан на порядки меньше одного в секунду
    local nrules=2; [[ "${ENABLE_BANONCE:-1}" == "1" ]] && nrules=4
    day=$(( PORTSCAN_LOG_RATE * 1440 * NA_JOURNAL_LINE_BYTES * nrules ))
    pct=$(( day * 100 / cap ))
    # с v4.2 строки пишутся только на переходах — предупреждаем, лишь если даже теоретический
    # потолок съедает весь кап журнала за сутки (иначе дефолт 60/мин давал бы ложный warn)
    (( pct > 100 )) || return 0
    warn "журнал: лог анти-скана при PORTSCAN_LOG_RATE=$PORTSCAN_LOG_RATE даёт ~$(_hbytes "$day")/сутки при капе journald $(_hbytes "$cap") (${pct}% в сутки) — история в журнале проживёт меньше $(( 100 / pct )) суток и вытеснит логи входов/сервисов"
    warn "снизь PORTSCAN_LOG_RATE (0 = не логировать, на бан не влияет) или подними NA_JOURNAL_MAX_USE (optimize)"
    return 0
}
check_journal_budget

if [[ "$DRY_RUN" == "1" ]]; then
    ok "DRY-RUN: файл сгенерирован и проверен. Применение пропущено."
    info "Посмотреть: cat $NFT_FILE"
    exit 0
fi

# ─── Активные баны переживают ре-ран ─────────────────────────────────────────
# Ре-ран пересоздаёт таблицу целиком — до v4.2 вместе с ней обнулялись autoban и suspect:
# сканер, забаненный на час, возвращался сразу после любого ре-рана protect (а ре-раны
# на флоте делаются при каждой правке whitelist). Снимаем живые записи с ОСТАВШИМСЯ сроком
# и возвращаем их в новую таблицу. Best-effort: не вышло — новая таблица просто без них.
BAN_SNAP=""
snapshot_bans() {
    local set
    mkdir -p "$STATE_DIR" 2>/dev/null || return 0
    BAN_SNAP="$(mktemp "$STATE_DIR/.bans.XXXXXX")" || { BAN_SNAP=""; return 0; }
    for set in autoban_v4 autoban_v6 suspect_v4 suspect_v6; do
        [[ "$set" == suspect_* && "$ENABLE_BANONCE" != "1" ]] && continue
        nft list set inet na_filter "$set" 2>/dev/null | sed -n '/elements = {/,/^[[:space:]]*}/p' \
          | grep -oE '[0-9a-fA-F:.]+(/[0-9]+)? timeout [0-9dhms]+ expires [0-9dhms]+' \
          | awk -v set="$set" '{ e=$5; sub(/[0-9]+ms$/, "", e); if (e != "") print set, $1, e }' || true
    done | awk '
        { k=$1; v=$2 " timeout " $3
          n[k]++; buf[k]=buf[k] (buf[k]==""?"":", ") v
          if (n[k] % 500 == 0) { print "add element inet na_filter " k " { " buf[k] " }"; buf[k]="" } }
        END { for (k in buf) if (buf[k] != "") print "add element inet na_filter " k " { " buf[k] " }" }
    ' > "$BAN_SNAP"
    [[ -s "$BAN_SNAP" ]] || { rm -f "$BAN_SNAP"; BAN_SNAP=""; }
}
restore_bans() {
    [[ -n "$BAN_SNAP" && -s "$BAN_SNAP" ]] || return 0
    local n
    n="$(grep -oE 'timeout' "$BAN_SNAP" | wc -l | tr -d ' ')"
    if nft -f "$BAN_SNAP" 2>/dev/null; then
        ok "перенесено записей autoban/suspect из прошлой таблицы: $n (с оставшимся сроком)"
    else
        warn "не удалось перенести $n записей autoban/suspect — новая таблица начнёт с чистого листа"
    fi
    rm -f "$BAN_SNAP"; BAN_SNAP=""
}
snapshot_bans

# ─── Применяем (с сейфти-таймером) ───────────────────────────────────────────
# Был ли сейфти взведён ДО нас (прошлый неинтерактивный прогон без подтверждения):
# arm_safety его перевзводит, и при отказе nft -f его надо вернуть, а не снять.
SAFETY_PRE=0
{ systemctl is-active --quiet na-fw-safety.timer 2>/dev/null || na_safety_pid "$STATE_DIR/na-fw-safety.pid" >/dev/null; } && SAFETY_PRE=1
: > "$STATE_DIR/protect.applying"   # na-fw confirm: правила меняются прямо сейчас
arm_safety
if ! nft -f "$NFT_NEW"; then
    rm -f "$STATE_DIR/protect.applying"
    # Ядро отвергло транзакцию целиком — живая таблица осталась прежней. Взведённый сейфти
    # через SAFETY_DELAY снёс бы её И выключил автозагрузку: нода, которой ре-ран не
    # изменил ничего, осталась бы без защиты. Чужой (прошлого прогона) сейфти — оставляем.
    [[ "$SAFETY_PRE" == "1" ]] || disarm_safety
    [[ -n "$BAN_SNAP" ]] && rm -f "$BAN_SNAP"
    mv -f "$NFT_NEW" "$NFT_REJECTED"
    err "nft -f не применил ruleset (ядро отвергло транзакцию) — живые правила и файл автозагрузки прежние. Отвергнутый ruleset: $NFT_REJECTED"
    exit 1
fi
rm -f "$STATE_DIR/protect.applying"
backup_file "$NFT_FILE" "$BACKUP"
mv -f "$NFT_NEW" "$NFT_FILE"
cp -f "$NFT_FILE" "$STATE_DIR/na_filter.generated" 2>/dev/null || true   # эталон: чем файл был до ручных правок
rm -f "$NFT_REJECTED" 2>/dev/null || true
# хэш файла автозагрузки: ручная правка na_filter.nft видна в na-diagnose (ре-ран её сотрёт)
NFT_SHA="$(sha256sum "$NFT_FILE" 2>/dev/null | awk '{print $1}')"
ok "nftables na_filter применён"
# новый руллсет применён → прошлое срабатывание сейфти больше не актуально
rm -f "$STATE_DIR/safety-fired.last" 2>/dev/null || true

# boot-persist через свой сервис (не трогаем /etc/nftables.conf и чужие таблицы)
# Порядок как у дистрибутивного nftables.service: правила встают ДО network-pre.target, то
# есть до подъёма сети. До v4.2 стояло After=network-pre.target без DefaultDependencies=no —
# окно, в котором сеть уже поднята, а na_filter ещё нет.
cat > /etc/systemd/system/na-firewall.service <<EOF
[Unit]
Description=node-accelerator nftables (na_filter)
DefaultDependencies=no
# после nftables.service: включённый дистрибутивный юнит начинает с flush ruleset, и если он
# грузился вторым, правила исчезали на каждом буте при «зелёном» na-firewall
After=local-fs.target nftables.service
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
$SP_MODPROBE
ExecStart=/usr/sbin/nft -f $NFT_FILE
# последние удачные списки fleet-sync и блок-листов: файл выше создаёт их пустыми, и до
# первого тика (а при лежащей панели — неограниченно) нода жила без них
ExecStartPost=-/usr/sbin/nft -f $STATE_DIR/fleet.nft
ExecStartPost=-/usr/sbin/nft -f $STATE_DIR/blocklist.nft
ExecStartPost=-/usr/sbin/nft -f $STATE_DIR/mgmt_blocklist.nft
ExecReload=/usr/sbin/nft -f $NFT_FILE
ExecReload=-/usr/sbin/nft -f $STATE_DIR/fleet.nft
ExecReload=-/usr/sbin/nft -f $STATE_DIR/blocklist.nft
ExecReload=-/usr/sbin/nft -f $STATE_DIR/mgmt_blocklist.nft

[Install]
WantedBy=multi-user.target
EOF
# nft_synproxy грузим на boot (и на стоковых, и на XanMod — модуль, CONFIG_NFT_SYNPROXY=m).
# SYNPROXY требует nf_conntrack_tcp_loose=0: при loose=1 conntrack «подхватывает» третий
# ACK как новое соединение, synproxy его не видит, и сокет отвечает RST. Плата: после
# сброса conntrack (ребут модуля, failover) уже установленные соединения не подхватываются.
if [[ "$SYNPROXY_OK" == "1" ]]; then
    echo "nft_synproxy" > /etc/modules-load.d/na-synproxy.conf
    printf '# node-accelerator: SYNPROXY (ENABLE_SYNPROXY=1)\nnet.netfilter.nf_conntrack_tcp_loose = 0\n' > /etc/sysctl.d/99-na-synproxy.conf
    sysctl -q -w net.netfilter.nf_conntrack_tcp_loose=0 2>/dev/null || warn "не смог выставить nf_conntrack_tcp_loose=0 — SYNPROXY не будет завершать рукопожатия"
else
    rm -f /etc/modules-load.d/na-synproxy.conf 2>/dev/null || true
    if [[ -f /etc/sysctl.d/99-na-synproxy.conf ]]; then
        rm -f /etc/sysctl.d/99-na-synproxy.conf
        sysctl -q -w net.netfilter.nf_conntrack_tcp_loose=1 2>/dev/null || true
    fi
fi
systemctl daemon-reload
systemctl enable na-firewall.service >/dev/null 2>&1 || warn "na-firewall.service не включился — после ребута правил не будет (systemctl enable na-firewall)"
# Первый прогон: юнит ещё ни разу не запускался. До v4.4 он так и оставался enabled/inactive:
# `systemctl reload na-firewall` отвечал ошибкой, а поднимает ли юнит правила, выяснялось на
# ребуте. Запуск грузит тот же файл (одной транзакцией); активный юнит start не трогает.
systemctl start na-firewall.service >/dev/null 2>&1 || warn "na-firewall.service не стартовал — journalctl -u na-firewall.service (правила сейчас загружены напрямую)"
restore_bans
# наборы, которые наполняют таймеры, — из последней удачной копии, не дожидаясь тика
[[ "$FLEET_ON" == "1" ]] || rm -f "$STATE_DIR/fleet.nft"
[[ "$ENABLE_BLOCKLISTS" == "1" ]] || rm -rf "${STATE_DIR:?}/blocklist.nft" "${STATE_DIR:?}/blocklist.d"
# ссылки сменились или убраны — прежний список поднимать нельзя
if [[ -z "$MGMT_BLOCKLIST_URLS" ]]; then rm -rf "${STATE_DIR:?}/mgmt_blocklist.nft" "${STATE_DIR:?}/mgmt_blocklist.d" "$STATE_DIR/mgmt_blocklist.last" "$CONF_DIR/mgmt-blocklist.urls"
elif [[ "$(cat "$CONF_DIR/mgmt-blocklist.urls" 2>/dev/null)" != "${MGMT_BLOCKLIST_URLS// /$'\n'}" ]]; then rm -f "$STATE_DIR/mgmt_blocklist.nft"; fi
for _f in fleet blocklist mgmt_blocklist; do [[ -s "$STATE_DIR/$_f.nft" ]] && { nft -f "$STATE_DIR/$_f.nft" 2>/dev/null || true; }; done
unset _f
# Дистрибутивный nftables.service НЕ включаем (до v4.1.2 включали «для персиста»):
# его конфиг /etc/nftables.conf тулкит не пишет, а дефолтный шаблон начинается с
# `flush ruleset` и ExecStop у юнита = `nft flush ruleset` — любой stop/restart/reload
# такого «ничейного» юнита снёс бы na_filter, таблицы CrowdSec и Docker. Персист даёт
# только na-firewall.service; состояние nftables.service — решение оператора, не трогаем
# ни на первом прогоне, ни на ре-ране.
ok "na-firewall.service включён (правила переживут reboot — если не сработает сейфти-таймер: он теперь снимает и автозагрузку)"

FW_DONE=1
fi  # ═══ конец блока файрвола (FW_MODE=skip его пропускает) ═══
# Ошибка внутри $(( )) обрывает весь блок выше и продолжает прогон мимо set -e — «Готово» было бы неправдой
if [[ "$FW_MODE" != "skip" && "${FW_DONE:-0}" != 1 ]]; then
    err "прогон оборвался внутри блока файрвола (см. ошибку выше) — новые правила НЕ применены, настройки не сохранены"
    exit 1
fi

# ═══ v3.0 МОДУЛИ: fleet-sync · blocklists · ctguard ═══════════════════════════

# Хелперы, которые остаются на ноде, — самостоятельные скрипты: каталога с библиотекой рядом с ними
# может не быть (curl|bash гоняет модули из временной папки), поэтому общие функции из common.sh
# вшиваются в них через `declare -f`.
write_fleet_sync() {
    {
        echo '#!/usr/bin/env bash'
        echo '# na-fleet-sync — держит адреса нод флота в nft-наборах na_fleet_v4/v6 (ставит protect.sh,'
        echo '# снимает rollback). Функции ниже вшиты из lib/common.sh.'
        declare -f ip4_ok ip6_ok v6_full_stream nft_set_replace
        cat <<'FSYNC'
# Наборы принимаются сразу после whitelist. Источник (из /etc/node-accelerator/fleet.env):
#   1) REMNAWAVE_NODES_URL — статический список БЕЗ токена панели на ноде: JSON того же
#      вида, что /api/nodes, ИЛИ plain-text «адрес на строку» (# — комментарий).
#   2) REMNAWAVE_URL + REMNAWAVE_TOKEN — GET /api/nodes по Bearer. Токен уходит ТОЛЬКО
#      на заданный оператором URL. CADDY_AUTH_API_TOKEN (опц.) → X-Api-Key для Caddy
#      Security / Tiny Auth перед панелью.
# Fail-safe: источник недоступен, ответ оборван или не разобран → прошлый список НЕ трогаем
# (last-known-good). Набор меняется целиком (nft_set_replace), а удачный список ложится и на диск
# (fleet.nft): его поднимает na-firewall.service, не дожидаясь панели. Успех отмечается в
# fleet-sync.last — na-diagnose показывает его возраст (протухший токен виден, а не молчит).
set -u
export LC_ALL=C
umask 077   # адреса флота — не для всех пользователей ноды
TAG=na-fleet-sync
ENVF=/etc/node-accelerator/fleet.env
STATE=/var/lib/node-accelerator
STAMP="$STATE/fleet-sync.last"
SNAP="$STATE/fleet.nft"
NAMES="$STATE/fleet-names"   # «имя адрес» последнего удачного разрешения
MAX=2000
log() { logger -t "$TAG" "$*"; }
[ -r "$ENVF" ] || { log "нет $ENVF — выкл"; exit 0; }
# shellcheck disable=SC1090
. "$ENVF"
URL="${REMNAWAVE_URL:-}"; TOKEN="${REMNAWAVE_TOKEN:-}"; NURL="${REMNAWAVE_NODES_URL:-}"
CADDY="${CADDY_AUTH_API_TOKEN:-}"
{ [ -n "$NURL" ] || { [ -n "$URL" ] && [ -n "$TOKEN" ]; }; } || { log "источник не задан — выкл"; exit 0; }
command -v curl >/dev/null 2>&1 || { log "нет curl"; exit 1; }
nft list set inet na_filter na_fleet_v4 >/dev/null 2>&1 || { log "сет na_fleet нет (protect без fleet) — выкл"; exit 0; }

has_elems() { nft list set inet na_filter "$1" 2>/dev/null | awk '/elements = \{/ { f = 1 } END { exit !f }'; }
# источник подвёл: список остаётся прежним; а если наборы пусты (таблицу перезагрузили руками) —
# поднимаем их из последней удачной копии
keep() {
    log "$* — last-known-good"
    if [ -s "$SNAP" ] && ! has_elems na_fleet_v4 && ! has_elems na_fleet_v6 && nft -f "$SNAP" 2>/dev/null; then
        log "наборы были пусты — подняты из копии $SNAP"
    fi
    exit 0
}
# в журнал — URL без userinfo и query: README сам предлагает закрывать список basic-auth'ом
# (https://user:pass@host/nodes.json), бывают и подписанные ссылки (?sig=…), а журнал читает кто
# угодно с доступом к journalctl — секрет повторялся бы там каждый тик
redact_url() { printf '%s' "$1" | sed -E 's|[?#].*$|?***|; s|^([A-Za-z][A-Za-z0-9+.-]*://)[^/]*@|\1***@|'; }   # до последней @: в пароле она тоже бывает

TMP="$(mktemp -d)" && [ -d "$TMP" ] || { logger -t "$TAG" "не создан временный каталог (диск полон?)"; exit 1; }
trap 'rm -rf "$TMP"' EXIT
# Секреты — в ФАЙЛАХ внутри 0700-каталога, а не в argv: аргументы процесса видны всей системе
# через /proc/<pid>/cmdline на всё время запроса. Токены — файлом заголовков, URL (с тем самым
# basic-auth и подписью) — файлом конфигурации curl.
HDRF="$TMP/hdr"; CFG="$TMP/curl.cfg"
: > "$HDRF"
[ -n "$CADDY" ] && printf 'X-Api-Key: %s\n' "$CADDY" >> "$HDRF"
# curl срезает Authorization на кросс-хост редиректе, но кастомный X-Api-Key — НЕТ:
# с -L токен Caddy утёк бы на хост-цель редиректа. При заданном токене редиректы НЕ
# следуем (оператор задаёт финальный https-URL сам). Без токена -L оставляем, но
# --proto-redir '=https' не даёт редиректу увести фетч списка нод на cleartext http.
if [ -n "$NURL" ]; then
    SRC="$NURL"
    FS_REDIR=(-L --max-redirs 3 --proto-redir '=https')
    [ -n "$CADDY" ] && FS_REDIR=(--max-redirs 0 --proto-redir '=https')
else
    command -v jq >/dev/null 2>&1 || { log "нет jq (нужен для /api/nodes)"; exit 1; }
    SRC="${URL%/}/api/nodes"
    FS_REDIR=()
    { printf 'Authorization: Bearer %s\n' "$TOKEN"; printf 'Accept: application/json\n'; } >> "$HDRF"
fi
CURL_HDR=(); [ -s "$HDRF" ] && CURL_HDR=(-H @"$HDRF")
u="${SRC//\\/\\\\}"; printf 'url = "%s"\n' "${u//\"/\\\"}" > "$CFG"
# ulimit: --max-filesize у curl до 8.4 не действует на ответ без Content-Length
HTTP="$(ulimit -f 8192; curl -fsS "${FS_REDIR[@]}" --connect-timeout 10 --max-time 30 --max-filesize 8388608 -K "$CFG" \
        "${CURL_HDR[@]}" -o "$TMP/r" -w '%{http_code}' 2>/dev/null)"; RC=$?
# код curl важен и при 200: оборванный ответ уже отдал статус, и кусок списка заменял весь список
{ [ "$RC" -eq 0 ] && [ "$HTTP" = 200 ] && [ -s "$TMP/r" ]; } \
    || keep "источник недоступен (curl=$RC, HTTP=${HTTP:-нет}) $(redact_url "$SRC")"

# ── разбор: JSON (/api/nodes и его копия) или plain-text ──
sed -i '1s/^\xEF\xBB\xBF//' "$TMP/r"   # BOM из Windows-редактора прилипал к первому адресу
case "$(tr -d ' \t\r\n' < "$TMP/r" | head -c 1)" in
    '{'|'[')
        command -v jq >/dev/null 2>&1 || keep "ответ — JSON, а jq нет (apt install jq)"
        jq -r '.. | objects | .address? // empty | strings' "$TMP/r" > "$TMP/addr" 2>/dev/null || keep "JSON не разобран" ;;
    '<')
        keep "пришла HTML-страница (вход в панель?), а не список нод" ;;
    *)
        [ -n "$NURL" ] || keep "ответ /api/nodes — не JSON"
        # CRLF-файлы (Windows/панель/CDN) иначе оставляют \r в адресе → 0 валидных навсегда
        sed -E 's/\r$//; s/#.*$//' "$TMP/r" | awk 'NF { print $1 }' > "$TMP/addr" ;;
esac
sort -u -o "$TMP/addr" "$TMP/addr"
[ "$(wc -l < "$TMP/addr")" -le "$MAX" ] || keep "в ответе больше $MAX адресов — это не список нод"

# ── адреса и имена ──
: > "$TMP/v4"; : > "$TMP/v6"; : > "$TMP/names"
bad=0; lost=""; stale=""; dns_fail=0
while IFS= read -r a; do
    [ -n "$a" ] || continue
    case "$a" in
        # подсети не берём: опечатка в источнике открыла бы ноду целому диапазону
        */*) bad=$((bad+1)); continue ;;
        *:*) if ip6_ok "$a"; then echo "$a" >> "$TMP/v6"; else bad=$((bad+1)); fi; continue ;;
    esac
    if ip4_ok "$a"; then echo "$a" >> "$TMP/v4"; continue; fi
    # имя: буква обязательна (1.2.3.400 — опечатка в адресе, а не имя)
    case "$a" in *[!A-Za-z0-9._-]*|[.-]*) bad=$((bad+1)); continue ;; *[A-Za-z]*) ;; *) bad=$((bad+1)); continue ;; esac
    got=""
    # три отказа подряд — лежит резолвер: дальше не спрашиваем, иначе тик ждал бы таймаут на каждом имени
    if [ "$dns_fail" -lt 3 ]; then
        got="$(timeout 10 getent ahosts "$a" 2>/dev/null | awk '{ print $1 }' | sort -u)"
        if [ -n "$got" ]; then dns_fail=0; else dns_fail=$((dns_fail+1)); fi
    fi
    # не разрешилось — берём прошлые адреса этого имени: до v4.4 нода с таким именем молча выпадала из whitelist
    if [ -z "$got" ]; then
        got="$(awk -v n="$a" '$1 == n { print $2 }' "$NAMES" 2>/dev/null)"
        if [ -n "$got" ]; then stale="$stale $a"; else lost="$lost $a"; fi
    fi
    for x in $got; do
        if ip4_ok "$x"; then echo "$x" >> "$TMP/v4"; elif ip6_ok "$x"; then echo "$x" >> "$TMP/v6"; else continue; fi
        printf '%s %s\n' "$a" "$x" >> "$TMP/names"
    done
done < "$TMP/addr"
sort -u -o "$TMP/v4" "$TMP/v4"
# один IPv6 в двух записях (2001:db8::1 и 2001:0db8::1) nft считает повтором и отвергает весь список
paste -d' ' <(v6_full_stream < "$TMP/v6") "$TMP/v6" | sort -u -k1,1 | cut -d' ' -f2 | awk 'NF' > "$TMP/v6.u"
{ [ -s "$TMP/v4" ] || [ -s "$TMP/v6.u" ]; } || keep "в ответе нет ни одного адреса (строк не с адресами: $bad)"
err="$({ nft_set_replace inet na_filter na_fleet_v4 < "$TMP/v4" && nft_set_replace inet na_filter na_fleet_v6 < "$TMP/v6.u"; } 2>&1)" \
    || keep "nft не принял список: $err"
{
    echo "flush set inet na_filter na_fleet_v4"
    [ -s "$TMP/v4" ] && echo "add element inet na_filter na_fleet_v4 { $(paste -sd, "$TMP/v4") }"
    echo "flush set inet na_filter na_fleet_v6"
    [ -s "$TMP/v6.u" ] && echo "add element inet na_filter na_fleet_v6 { $(paste -sd, "$TMP/v6.u") }"
} > "$TMP/upd.nft"
# копия на диск — через переименование: ребут посреди записи не должен оставить половину файла
put() { cp "$1" "$2.new" && mv -f "$2.new" "$2"; }
mkdir -p "$STATE"
put "$TMP/upd.nft" "$SNAP"; put "$TMP/names" "$NAMES"
date +%s > "$STAMP"; chmod 0644 "$STAMP"
msg="whitelist нод обновлён: $(wc -l < "$TMP/v4") v4 + $(wc -l < "$TMP/v6.u") v6 (из $(redact_url "$SRC"))"
[ "$bad" -gt 0 ] && msg="$msg; пропущено строк не с адресами: $bad"
[ -n "$stale" ] && msg="$msg; не разрешились, взяты прошлые адреса:$stale"
[ -n "$lost" ] && msg="$msg; не разрешились:$lost"
log "$msg"
FSYNC
    } > /usr/local/sbin/na-fleet-sync
    chmod +x /usr/local/sbin/na-fleet-sync
}

write_blocklist_update() {
    {
        echo '#!/usr/bin/env bash'
        echo '# na-blocklist-update — обновляет nft-наборы blocklist_v4/v6 из публичных threat-фидов, а с'
        echo '# аргументом mgmt — mgmt_blocklist_v4/v6 (порты управления) по ссылкам оператора (ставит'
        echo '# protect.sh, снимает rollback). Функции ниже вшиты из lib/common.sh.'
        declare -f ip6_ok v6_full_stream nft_set_replace
        cat <<'BLUP'
# Источники: Spamhaus DROP (json v4+v6), FireHOL Level 1 (v4), опц. Tor exit-list.
# Плюс /etc/node-accelerator/custom-blocklist.txt (локальные дополнения оператора).
# У каждого фида своя копия на диске (blocklist.d/<фид>.v4|v6): меняется, только когда фид скачался
# и разобрался целиком, а набор — это объединение копий. До v4.4 всё сливалось в один файл: лежащий
# Spamhaus при живом FireHOL просто пропадал из набора, а журнал писал «обновлён». v4 и v6 уходят в
# nft порознь — ошибка в одном семействе не держит другое. Удачный набор ложится в blocklist.nft:
# его поднимает na-firewall.service, не дожидаясь первого тика.
set -u
export LC_ALL=C
TAG=na-blocklist
SET=blocklist; [ "${1:-0}" = mgmt ] && SET=mgmt_blocklist
BLOCK_TOR_FLAG="${1:-0}"
CUSTOM=/etc/node-accelerator/custom-blocklist.txt
URLS=/etc/node-accelerator/mgmt-blocklist.urls   # по ссылке на строку; бывают с подписью или паролем
STATE=/var/lib/node-accelerator
D="$STATE/$SET.d"
log() { logger -t "$TAG" "$*"; }
nft list set inet na_filter "${SET}_v4" >/dev/null 2>&1 || { log "сет $SET нет — выкл"; exit 0; }
command -v curl >/dev/null 2>&1 || { log "нет curl"; exit 1; }
TMP="$(mktemp -d)" && [ -d "$TMP" ] || { logger -t "$TAG" "не создан временный каталог (диск полон?)"; exit 1; }
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$D"

# clean4 — строки → «адрес-сети-числом длина». Берём запись ЦЕЛИКОМ (выдирание подстрокой делало из
# ::ffff:1.2.3.4 блок на 1.2.3.4). Приватные, CGNAT, loopback и 224.0.0.0/3 — молча мимо: их и так
# режет анти-спуф, а FireHOL L1 перечисляет их намеренно. Остальное шире /8 — отказ: одна строка
# `x.x.x.x/0` в custom-blocklist.txt или в испорченном фиде заблокировала бы весь интернет.
clean4() {
    awk -v note="$TMP/note" '
        { sub(/[#;].*/, ""); gsub(/\r/, ""); if (!NF || $1 ~ /:/) next
          p = 32
          if ($1 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) { junk++; next }
          if (split($1, s, "/") == 2) p = s[2] + 0
          split(s[1], o, ".")
          if (o[1] > 255 || o[2] > 255 || o[3] > 255 || o[4] > 255 || p > 32) { junk++; next }
          if (o[1] >= 224) next
          if (p < 8) { wide++; next }
          if (o[1] == 0 || o[1] == 10 || o[1] == 127 || (o[1] == 100 && o[2] >= 64 && o[2] <= 127) || (o[1] == 169 && o[2] == 254) || (o[1] == 172 && o[2] >= 16 && o[2] <= 31) || (o[1] == 192 && o[2] == 168)) next
          ip = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
          ip -= ip % (2 ^ (32 - p))
          printf "%.0f %d\n", ip, p }
        END { printf "%d %d\n", wide, junk > note }'
}
# merge4 — «число длина» → список для nft без вложенных сетей: адрес одного фида внутри сети другого
# старые nft считают наложением интервалов, да и набор так вдвое короче
merge4() {
    sort -k1,1n -k2,2n | awk '
        $1 < end { next }
        { end = $1 + 2 ^ (32 - $2)
          a = int($1 / 16777216); r = $1 - a * 16777216; b = int(r / 65536); r -= b * 65536; c = int(r / 256)
          printf "%d.%d.%d.%d%s\n", a, b, c, r - c * 256, ($2 < 32 ? "/" $2 : "") }'
}
# clean6/merge6 — то же для IPv6: «32 hex-цифры сети длина». Источником снаружи бывает только 2000::/3
MASK6='function mask(h, p,   k, m, d) {
           k = int(p / 4); if (p % 4 == 0) return substr(h, 1, k) substr("00000000000000000000000000000000", 1, 32 - k)
           m = 2 ^ (4 - p % 4); d = index("0123456789abcdef", substr(h, k + 1, 1)) - 1
           return substr(h, 1, k) substr("0123456789abcdef", d - d % m + 1, 1) substr("00000000000000000000000000000000", 1, 31 - k) }'
clean6() {
    sed -E 's/[#;].*//; s/\r//g' | awk '$1 ~ /:/ { print $1 }' | {
        junk=0
        while IFS= read -r t; do if ip6_ok "$t"; then printf '%s\n' "$t"; else junk=$((junk+1)); fi; done
        echo "junk $junk"
    } | v6_full_stream | awk -v note="$TMP/note" "$MASK6"'
        $1 == "junk" { junk = $2; next }
        { p = 128; if (split($1, s, "/") == 2) p = s[2] + 0
          h = s[1]; gsub(/:/, "", h)
          if (p < 19) { wide++; next }
          if (h !~ /^[23]/) next
          print mask(h, p), p }
        END { printf "%d %d\n", wide, junk > note }'
}
merge6() {
    sort -k1,1 -k2,2n | awk "$MASK6"'
        last != "" && $2 >= lp && mask($1, lp) == last { next }
        { last = $1; lp = $2; out = substr($1, 1, 4)
          for (i = 5; i <= 29; i += 4) out = out ":" substr($1, i, 4)
          print out ($2 < 128 ? "/" $2 : "") }'
}
rows() { grep -c . "$1" 2>/dev/null || true; }   # на пустом файле grep -c сам печатает 0 (и rc=1)
say_note() {   # say_note <откуда> — что clean4/clean6 отбросили
    local wide=0 junk=0
    read -r wide junk < "$TMP/note" 2>/dev/null || true
    [ "${wide:-0}" -gt 0 ] && log "$1: отброшено $wide префиксов шире /8 (v6 — /19): ошибка фида или опечатка"
    [ "${junk:-0}" -gt 0 ] && log "$1: не разобрано строк: $junk"
    return 0
}

stale=""
get() {   # get <url | -K файл> — ответ в $TMP/raw
    # только https, в том числе на редиректах: подменённый по пути фид блокирует кого угодно
    # ulimit: --max-filesize у curl до 8.4 не действует на ответ без Content-Length
    ( ulimit -f 32768; curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 3 --connect-timeout 10 \
        --max-time 60 --max-filesize 33554432 -o "$TMP/raw" "$@" ) 2>/dev/null
}
feed() {   # feed <имя> <4|6> <json|text> <url>
    local copy="$D/$1.v$2" rc
    get "$4"; rc=$?
    if [ "$rc" = 0 ]; then
        if [ "$3" = json ]; then jq -r '.cidr // empty' "$TMP/raw" > "$TMP/lst" 2>/dev/null || rc="битый JSON"
        else cp "$TMP/raw" "$TMP/lst"; fi
    fi
    if [ "$rc" = 0 ]; then
        "clean$2" < "$TMP/lst" > "$TMP/clean"
        if [ -s "$TMP/clean" ]; then
            say_note "фид $1 (v$2)"
            cp "$TMP/clean" "$copy.new" && mv -f "$copy.new" "$copy" && return 0
        fi
        rc="ни одной записи"
    fi
    stale="$stale $1(v$2)"
    if [ -s "$copy" ]; then log "фид $1 (v$2) не обновился: $rc — действует копия от $(date -r "$copy" '+%F %R'), записей: $(rows "$copy")"
    else log "фид $1 (v$2) не скачался: $rc — прошлой копии нет"; fi
}
# Список оператора: v4 и v6 в одном файле, адрес — первое слово строки. Нет одного семейства — не
# ошибка (бывают списки только v4). Копия названа по хэшу ссылки: сменил ссылку — старый список ушёл.
mgmt_feed() {   # mgmt_feed <url>
    local id host rc f
    id="$(printf %s "$1" | sha256sum | cut -c 1-16)"; keep="$keep $id"
    host="${1#https://}"; host="${host%%[/?#]*}"; host="${host##*@}"   # в журнал — без пароля и подписи
    printf 'url = "%s"\n' "$1" > "$TMP/cfg"; get -K "$TMP/cfg"; rc=$?
    if [ "$rc" = 0 ]; then
        clean4 < "$TMP/raw" > "$TMP/c4"; say_note "список $host (v4)"
        clean6 < "$TMP/raw" > "$TMP/c6"; say_note "список $host (v6)"
        if [ -s "$TMP/c4" ] || [ -s "$TMP/c6" ]; then
            for f in 4 6; do cp "$TMP/c$f" "$D/$id.v$f.new" && mv -f "$D/$id.v$f.new" "$D/$id.v$f"; done
            return 0
        fi
        rc="ни одной записи"
    fi
    stale="$stale $host"
    if [ -e "$D/$id.v4" ]; then log "список $host не обновился: $rc — действует копия от $(date -r "$D/$id.v4" '+%F %R'), записей: $(cat "$D/$id".v[46] | rows -)"
    else log "список $host не скачался: $rc — прошлой копии нет"; fi
}
: > "$TMP/custom.v4"; : > "$TMP/custom.v6"
if [ "$SET" = mgmt_blocklist ]; then
    keep=""
    while IFS= read -r u; do [ -n "$u" ] && mgmt_feed "$u"; done < "$URLS"
    for f in "$D"/*.v4 "$D"/*.v6; do
        [ -e "$f" ] || continue
        id="${f##*/}"; case "$keep " in *" ${id%.v?} "*) ;; *) rm -f "$f" ;; esac
    done
else
if command -v jq >/dev/null 2>&1; then
    feed spamhaus 4 json https://www.spamhaus.org/drop/drop_v4.json
    feed spamhaus 6 json https://www.spamhaus.org/drop/drop_v6.json
else
    stale=" spamhaus"; log "нет jq — Spamhaus DROP не обновляется (apt install jq)"
fi
feed firehol 4 text https://iplists.firehol.org/files/firehol_level1.netset
if [ "$BLOCK_TOR_FLAG" = 1 ]; then feed tor 4 text https://check.torproject.org/torbulkexitlist; else rm -f "$D/tor.v4"; fi
# локальные дополнения оператора (v4 и v6 вперемешку) — читаются заново на каждом прогоне
if [ -r "$CUSTOM" ]; then
    clean4 < "$CUSTOM" > "$TMP/custom.v4"; say_note "$CUSTOM (v4)"
    clean6 < "$CUSTOM" > "$TMP/custom.v6"; say_note "$CUSTOM (v6)"
fi
fi

apply() {   # apply <4|6> — набор семейства целиком
    local set="$TMP/set$1" err
    cat "$D"/*.v"$1" "$TMP/custom.v$1" 2>/dev/null | "merge$1" > "$set"
    # списки оператора: семейство, которого нет ни в одной копии, — пустое, а не «не скачалось»
    if [ ! -s "$set" ] && { [ "$SET" = blocklist ] || [ -z "$(cat "$D"/*.v[46] 2>/dev/null | head -c 1)" ]; }; then
        [ "$1" = 4 ] && log "0 v4-записей (фиды недоступны?) — last-known-good"
        return 1
    fi
    if err="$(nft_set_replace inet na_filter "${SET}_v$1" < "$set" 2>&1)"; then
        { echo "flush set inet na_filter ${SET}_v$1"
          [ ! -s "$set" ] || echo "add element inet na_filter ${SET}_v$1 { $(paste -sd, "$set") }"; } > "$D/live$1.nft"
        return 0
    fi
    log "${SET}_v$1: nft не принял список — last-known-good: $err"
    # замена в два шага (nft 0.9.3) могла оставить набор пустым — возвращаем прошлый удачный
    nft list set inet na_filter "${SET}_v$1" 2>/dev/null | awk '/elements = \{/ { f = 1 } END { exit !f }' \
        || { [ -s "$D/live$1.nft" ] && nft -f "$D/live$1.nft" 2>/dev/null; }
    return 1
}
ok=0
apply 4 && ok=1
apply 6 && ok=1
[ "$ok" = 1 ] || exit 0
cat "$D"/live[46].nft > "$STATE/$SET.nft.new" 2>/dev/null && mv -f "$STATE/$SET.nft.new" "$STATE/$SET.nft"
# возраст набора — по самому старому фиду: свежий FireHOL не должен скрывать давно мёртвый Spamhaus
date +%s > "$STATE/$SET.last"
for f in "$D"/*.v4 "$D"/*.v6; do [ -e "$f" ] && stat -c %Y "$f"; done | sort -n | head -n 1 > "$TMP/oldest"
[ -s "$TMP/oldest" ] && cat "$TMP/oldest" > "$STATE/$SET.last"
log "$SET обновлён: $(rows "$TMP/set4") v4 + $(rows "$TMP/set6") v6${stale:+; из прошлых копий или без них:$stale}"
BLUP
    } > /usr/local/sbin/na-blocklist-update
    chmod +x /usr/local/sbin/na-blocklist-update
}

# ── Fleet auto-sync: ноды флота из Remnawave-панели → nft-сет na_fleet_* ──────
if [[ "$FLEET_ON" == "1" ]]; then
    title "Fleet auto-sync (ноды флота → whitelist)"
    if [[ -n "$REMNAWAVE_NODES_URL" ]] || [[ -n "$REMNAWAVE_URL" && -n "$REMNAWAVE_TOKEN" ]]; then
        # fleet.env хелпер подключает через `.` от root каждые 5 минут: до v4.2 значения
        # писались как есть, и токен вида `abc;cmd` исполнял cmd, а `abc def` молча давал
        # пустой токен (синк навсегда на last-known-good). Набор символов токена проверен в
        # валидации (до применения), значения пишем в экранированном виде (%q). umask — в
        # подоболочке: до v4.4 он доставался всему остатку прогона, и юниты systemd с хелперами
        # ложились с правами 0600.
        (
            umask 077; mkdir -p "$CONF_DIR"
            {
                [[ -z "$REMNAWAVE_URL"            ]] || printf 'REMNAWAVE_URL=%q\n' "$REMNAWAVE_URL"
                [[ -z "$REMNAWAVE_TOKEN"          ]] || printf 'REMNAWAVE_TOKEN=%q\n' "$REMNAWAVE_TOKEN"
                [[ -z "$REMNAWAVE_NODES_URL"      ]] || printf 'REMNAWAVE_NODES_URL=%q\n' "$REMNAWAVE_NODES_URL"
                [[ -z "$CADDY_AUTH_API_TOKEN"     ]] || printf 'CADDY_AUTH_API_TOKEN=%q\n' "$CADDY_AUTH_API_TOKEN"
            } > "$CONF_DIR/fleet.env"
        )
        chmod 0600 "$CONF_DIR/fleet.env"; chown root:root "$CONF_DIR/fleet.env" 2>/dev/null || true
        if [[ -n "$REMNAWAVE_NODES_URL" ]]; then
            ok "источник нод сохранён в $CONF_DIR/fleet.env (NODES_URL — без API-токена на ноде)"
        else
            ok "токен панели сохранён в $CONF_DIR/fleet.env (root:root 0600, НЕ в protect.conf)"
        fi
    elif [[ -f "$CONF_DIR/fleet.env" ]]; then
        info "использую сохранённый $CONF_DIR/fleet.env"
    fi
    write_fleet_sync
    cat > /etc/systemd/system/na-fleet-sync.service <<'EOF'
[Unit]
Description=node-accelerator fleet whitelist sync (Remnawave /api/nodes)
After=na-firewall.service network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/na-fleet-sync
EOF
    cat > /etc/systemd/system/na-fleet-sync.timer <<EOF
[Unit]
Description=node-accelerator fleet sync timer
[Timer]
OnBootSec=60s
OnUnitActiveSec=$FLEET_SYNC_INTERVAL
[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now na-fleet-sync.timer >/dev/null 2>&1 || true
    # первый синк — самим юнитом и в фоне: прямой вызов отсюда шёл наперегонки с тиком таймера
    # (поздний ответ перезаписывал свежий) и съедал окно сейфти, пока панель молчит
    systemctl start --no-block na-fleet-sync.service >/dev/null 2>&1 || true
    ok "fleet-sync включён (интервал $FLEET_SYNC_INTERVAL). Лог: journalctl -t na-fleet-sync"
elif [[ "$FW_MODE" != "skip" && -f /etc/systemd/system/na-fleet-sync.timer ]]; then
    systemctl disable --now na-fleet-sync.timer >/dev/null 2>&1 || true
    info "fleet-sync выключен — таймер снят$([[ -f "$CONF_DIR/fleet.env" ]] && echo "; $CONF_DIR/fleet.env с доступом к панели оставлен: не нужен — удали")"
fi

# ── Статич-блоклисты: Spamhaus DROP + FireHOL L1 [+ Tor] → nft-сет blocklist_* ─
# ── Списки оператора MGMT_BLOCKLIST_URLS → nft-сет mgmt_blocklist_* (порты управления) ─
# (при FW_MODE=skip этих сетов не существует — модуль пропускается, info выше)
if [[ "$FW_MODE" != "skip" && ( "$ENABLE_BLOCKLISTS" == "1" || -n "$MGMT_NFT" ) ]]; then
    _bl_exec=""
    if [[ "$ENABLE_BLOCKLISTS" == "1" ]]; then
        title "Статич-блоклисты (Spamhaus DROP / FireHOL L1$([[ "$BLOCK_TOR" == "1" ]] && echo ' / Tor'))"
        _bl_exec="ExecStart=/usr/local/sbin/na-blocklist-update $BLOCK_TOR"
    fi
    if [[ -n "$MGMT_NFT" ]]; then
        title "Списки для портов управления (MGMT_BLOCKLIST_URLS)"
        # ссылки — файлом: юнит читают все, а в ссылке бывает подпись или пароль
        ( umask 077; mkdir -p "$CONF_DIR"; printf '%s\n' "${MGMT_BLOCKLIST_URLS// /$'\n'}" > "$CONF_DIR/mgmt-blocklist.urls" )
        chmod 0600 "$CONF_DIR/mgmt-blocklist.urls"
        _bl_exec+="${_bl_exec:+$'\n'}ExecStart=/usr/local/sbin/na-blocklist-update mgmt"
    fi
    write_blocklist_update
    cat > /etc/systemd/system/na-blocklist.service <<EOF
[Unit]
Description=node-accelerator threat blocklist update
After=na-firewall.service network-online.target
Wants=network-online.target
[Service]
Type=oneshot
$_bl_exec
EOF
    cat > /etc/systemd/system/na-blocklist.timer <<EOF
[Unit]
Description=node-accelerator blocklist refresh timer
[Timer]
OnBootSec=120s
OnUnitActiveSec=$BLOCKLIST_REFRESH
RandomizedDelaySec=300
[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now na-blocklist.timer >/dev/null 2>&1 || true
    # в фоне и самим юнитом — см. fleet-sync выше (фиды качаются до минуты каждый)
    systemctl start --no-block na-blocklist.service >/dev/null 2>&1 || true
    [[ "$ENABLE_BLOCKLISTS" != "1" ]] || ok "блоклисты включены (обновление $BLOCKLIST_REFRESH). Лог: journalctl -t na-blocklist"
    [[ -z "$MGMT_NFT" ]] || ok "списки MGMT_BLOCKLIST_URLS включены: только порты ${MGMT_NFT//, /,}, whitelist исключён (обновление $BLOCKLIST_REFRESH). Лог: journalctl -t na-blocklist"
    unset _bl_exec
elif [[ "$FW_MODE" != "skip" && -f /etc/systemd/system/na-blocklist.timer ]]; then
    systemctl disable --now na-blocklist.timer >/dev/null 2>&1 || true
    info "блоклисты выключены — таймер снят"
fi

# ── conntrack phantom-eviction (защита от distributed connect-and-hold) ───────
if [[ "$ENABLE_CTGUARD" == "1" ]]; then
    title "conntrack-guard (phantom-eviction)$([[ "$NA_CTG_ENFORCE" == "1" ]] && echo ' [ENFORCE]' || echo ' [observe]')"
    cat > "$CONF_DIR/ctguard.conf" <<EOF
# node-accelerator ctguard — детект distributed connect-and-hold по «живым» сокетам.
# Источник-фантом: conntrack ≫ живых сокетов (ss) → соединения брошены. CGNAT-safe:
# эвикт только концентрированный холдер с conntrack ≥ PHANTOM_MIN и live ≤ LIVE_FLOOR.
NA_CTG_ENFORCE=$NA_CTG_ENFORCE
NA_CTG_PHANTOM_MIN=${NA_CTG_PHANTOM_MIN:-4000}
NA_CTG_LIVE_FLOOR=${NA_CTG_LIVE_FLOOR:-2}
NA_CTG_BANTIME=${NA_CTG_BANTIME:-15m}
NA_CTG_COARSE_MULT=${NA_CTG_COARSE_MULT:-3}
EOF
    chmod 0640 "$CONF_DIR/ctguard.conf"
    cat > /usr/local/sbin/na-ctguard <<'CTG'
#!/usr/bin/env bash
# na-ctguard — liveness-aware защита от distributed connect-and-hold флуда. Класс атаки,
# который статичные rate-limit'ы не ловят: сотни IP открывают тысячи TCP, проходят
# handshake и БРОСАЮТ их — conntrack пухнет, приложение (xray) захлёбывается, но per-IP
# счётчики молчат (пик атаки пересекается с легит-CGNAT-потолком). Признак фантома:
# conntrack ≫ живых сокетов (ss). Дёшево: дорогой `conntrack -L` только если коарс-гейт
# (conntrack ≫ ss) сработал. CGNAT-safe: пропускаем источники с живыми сокетами,
# малым conntrack или в whitelist. observe-режим (NA_CTG_ENFORCE=0) — только лог.
set -u
TAG=na-ctguard
CONF=/etc/node-accelerator/ctguard.conf
# shellcheck disable=SC1090
[ -r "$CONF" ] && . "$CONF"
ENFORCE="${NA_CTG_ENFORCE:-0}"
PHANTOM_MIN="${NA_CTG_PHANTOM_MIN:-4000}"
LIVE_FLOOR="${NA_CTG_LIVE_FLOOR:-2}"
BANTIME="${NA_CTG_BANTIME:-15m}"
COARSE_MULT="${NA_CTG_COARSE_MULT:-3}"
command -v conntrack >/dev/null 2>&1 || { logger -t "$TAG" "нет conntrack-tools"; exit 0; }
# Сборщик не ответил — тик пропускаем. Пустой вывод ss читался как «живых сокетов нет ни у кого», и
# в ENFORCE эвиктился каждый крупный клиент; пустой `ip addr` снимал защиту с адреса самой ноды.
skip() { logger -t "$TAG" "тик пропущен: $1 не ответил"; exit 0; }

# своя изолированная таблица (priority -5 → раньше na_filter); rollback = удалить таблицу
nft list table inet na_ctguard >/dev/null 2>&1 || nft -f - <<'NFTG'
table inet na_ctguard {
    set phantom_v4 { type ipv4_addr; flags timeout; size 131072; }
    set phantom_v6 { type ipv6_addr; flags timeout; size 131072; }
    chain input {
        type filter hook input priority -5; policy accept;
        ip  saddr @phantom_v4 drop
        ip6 saddr @phantom_v6 drop
    }
}
NFTG

# observe — только журнал: блокировки, оставшиеся от ENFORCE, снимаем сразу, а не по истечении срока
# (до v4.4 оператор, отключивший ENFORCE из-за ложного бана, ждал ещё весь BANTIME)
if [ "$ENFORCE" != 1 ]; then
    for s in phantom_v4 phantom_v6; do
        nft list set inet na_ctguard "$s" 2>/dev/null | awk '/elements = \{/ { f = 1 } END { exit !f }' || continue
        nft flush set inet na_ctguard "$s" 2>/dev/null && logger -t "$TAG" "[observe] $s очищен: блокировки ENFORCE сняты"
    done
fi

CT_TOTAL="$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)"
# коарс-гейт: дорогой дамп только если conntrack заметно больше живых сокетов И велик
[ "$CT_TOTAL" -ge "$PHANTOM_MIN" ] || exit 0
TMP="$(mktemp -d)" && [ -d "$TMP" ] || { logger -t "$TAG" "не создан временный каталог (диск полон?)"; exit 1; }
trap 'rm -rf "$TMP"' EXIT
ss -tnH state established > "$TMP/ss" 2>/dev/null || skip ss
SS_TOTAL="$(wc -l < "$TMP/ss")"
[ "$CT_TOTAL" -ge $((SS_TOTAL * COARSE_MULT)) ] || exit 0

# Живые established по src-IP клиента.
# `::ffff:` снимаем обязательно: когда сервис слушает на `*:443` (v6-сокет принимает
# v4-mapped), ss печатает пиров как `[::ffff:1.2.3.4]`, а conntrack — голым `1.2.3.4`.
# Без нормализации лукап живых сокетов не матчится НИКОГДА, live всегда читается как 0,
# и LIVE_FLOOR — вся CGNAT-защита — не срабатывает: эвиктится любой холдер выше
# PHANTOM_MIN. Ровно та же нормализация давно стоит в harvest_node_port_peers().
awk '{print $NF}' "$TMP/ss" \
  | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//; s/^::ffff:([0-9.]+)$/\1/' | sort | uniq -c > "$TMP/live"
# Адреса, которые НЕ могут быть источником входящей атаки и потому не бывают кандидатами.
# Первый src= в записи conntrack — клиентский IP только для ВХОДЯЩИХ соединений; для
# исходящих (xray → сайт) это адрес самой ноды, а на relay исходящие доминируют. Без
# фильтра нода становится крупнейшим «фантом-холдером»: банит сама себя, и `conntrack -D`
# по своему адресу сносит состояние всех проксируемых сессий разом. Приватные диапазоны
# отсекаем по той же причине — там живут docker-бриджи и туннельные плечи.
ip -o addr show scope global > "$TMP/ip" 2>/dev/null || skip ip
SELF_RE="$( { awk '{print $4}' "$TMP/ip" | cut -d/ -f1
              printf '127.0.0.1\n::1\n'; } | sed 's/\./\\./g' | paste -sd'|' - )"
PRIV_RE='^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|f[cd]|fe[89ab])'
# conntrack по ПЕРВОМУ src= — только tcp, без собственных и служебных адресов
# DNAT-потоки (опубликованные порты контейнеров, второй тенант на боксе) пропускаем:
# их живые сокеты — в netns контейнера, ss хоста их не видит, и клиент выглядел бы фантомом
# (бан на input отрезал бы его от сервисов ЭТОЙ ноды). DNAT = reply-src ≠ orig-dst.
conntrack -L -p tcp > "$TMP/raw" 2>/dev/null || skip conntrack
awk '{ s=""; d=""; rs="";
           for(i=1;i<=NF;i++){
               if($i ~ /^src=/){ if(s=="") s=substr($i,5); else if(rs=="") rs=substr($i,5) }
               else if($i ~ /^dst=/ && d=="") d=substr($i,5)
           }
           if (s != "" && (rs == "" || rs == d)) print s }' "$TMP/raw" \
  | grep -Ev "^(${SELF_RE})$" | grep -Ev "$PRIV_RE" \
  | sort | uniq -c | sort -rn > "$TMP/ct"

is_white() {  # в whitelist na_filter или в fleet-сете?
    local ip="$1" s4 s6
    if printf '%s' "$ip" | grep -q ':'; then s4=whitelist_v6; s6=na_fleet_v6; else s4=whitelist_v4; s6=na_fleet_v4; fi
    nft get element inet na_filter "$s4" "{ $ip }" >/dev/null 2>&1 && return 0
    nft get element inet na_filter "$s6" "{ $ip }" >/dev/null 2>&1 && return 0
    return 1
}
cand=0; eict=0
while read -r cnt ip; do
    [ -n "${ip:-}" ] || continue
    [ "$cnt" -ge "$PHANTOM_MIN" ] || break   # отсортировано по убыванию → дальше только меньше
    is_white "$ip" && continue
    live="$(awk -v ip="$ip" '$2==ip{print $1; f=1} END{if(!f)print 0}' "$TMP/live")"
    [ "${live:-0}" -le "$LIVE_FLOOR" ] || continue   # есть живые сокеты → легит/shared-front, щадим
    cand=$((cand+1))
    if [ "$ENFORCE" = "1" ]; then
        if printf '%s' "$ip" | grep -q ':'; then setn=phantom_v6; else setn=phantom_v4; fi
        # удаляем только TCP: по нему и решали. Без -p уходили и UDP-потоки того же адреса (Hysteria)
        if nft add element inet na_ctguard "$setn" "{ $ip timeout $BANTIME }" 2>/dev/null; then
            eict=$((eict+1)); r=""
            conntrack -D -p tcp -s "$ip" >/dev/null 2>&1 || r="; записи conntrack не удалены"
            logger -t "$TAG" "evict $ip ct=$cnt live=$live (bantime $BANTIME$r)"
        else
            logger -t "$TAG" "кандидат $ip ct=$cnt live=$live: nft не принял блокировку"
        fi
    else
        logger -t "$TAG" "[observe] phantom-кандидат $ip ct=$cnt live=$live (NA_CTG_ENFORCE=0 — без эвикта)"
    fi
done < "$TMP/ct"
[ "$cand" -gt 0 ] && logger -t "$TAG" "тик: ct_total=$CT_TOTAL ss=$SS_TOTAL кандидатов=$cand эвиктов=$eict enforce=$ENFORCE"
exit 0
CTG
    chmod +x /usr/local/sbin/na-ctguard
    cat > /etc/systemd/system/na-ctguard.service <<'EOF'
[Unit]
Description=node-accelerator conntrack phantom-eviction
After=na-firewall.service
[Service]
Type=oneshot
# не отбираем CPU у xray под атакой
Nice=10
IOSchedulingClass=idle
ExecStart=/usr/local/sbin/na-ctguard
EOF
    cat > /etc/systemd/system/na-ctguard.timer <<EOF
[Unit]
Description=node-accelerator ctguard timer
[Timer]
OnBootSec=90s
OnUnitActiveSec=${NA_CTG_INTERVAL:-20s}
[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now na-ctguard.timer >/dev/null 2>&1 || true
    if [[ "$NA_CTG_ENFORCE" == "1" ]]; then
        ok "ctguard ENFORCE: фантом-холдеры эвиктятся. Лог: journalctl -t na-ctguard"
    else
        warn "ctguard в OBSERVE (только лог). Убедись по journalctl -t na-ctguard, что кандидаты = только атакеры (live≤$NA_CTG_LIVE_FLOOR), затем NA_CTG_ENFORCE=1 + ре-ран protect."
    fi
fi

# ctguard выключен, а от прошлого прогона остались таймер/таблица/конфиг (NA_CTG_ENFORCE=1
# эвиктил бы и дальше каждые 20с): до v4.2 ENABLE_CTGUARD=0 на ре-ране не снимал ничего.
if [[ "$ENABLE_CTGUARD" != "1" ]] && { [[ -f /etc/systemd/system/na-ctguard.timer ]] || nft list table inet na_ctguard >/dev/null 2>&1; }; then
    systemctl disable --now na-ctguard.timer na-ctguard.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/na-ctguard.timer /etc/systemd/system/na-ctguard.service \
          /usr/local/sbin/na-ctguard "$CONF_DIR/ctguard.conf"
    systemctl daemon-reload 2>/dev/null || true
    nft delete table inet na_ctguard 2>/dev/null || true
    ok "ctguard снят (ENABLE_CTGUARD=0): таймер, таблица na_ctguard и конфиг удалены"
fi

# ─── fw-status хелпер ────────────────────────────────────────────────────────
# Все счётчики наборов идут через nft_set_count из lib/common.sh, а тело функций
# ВШИВАЕТСЯ в хелпер через `declare -f`: na-fw-status — самостоятельный скрипт на ноде,
# и lib/common.sh рядом с ним может не лежать вовсе (curl|bash гоняет модули из
# временной папки, которой после установки уже нет).
# Почему не `grep -c` по выводу nft: в заголовке ЛЮБОГО динамического набора всегда есть
# строка `flags dynamic,timeout`, поэтому `grep -c timeout` рисовал «1» на ПУСТОМ наборе
# и +1 на непустом, а элементы nft переносит по несколько в строку — «строка = адрес» не
# выполняется в принципе. Один и тот же autoban считался в na-fw-status и в na-diagnose
# двумя разными способами, и команды расходились между собой на живой ноде (issue #32/#36).
write_fw_status() {
    {
        echo '#!/usr/bin/env bash'
        echo '# na-fw-status — сводка защиты (ставит protect.sh, снимает rollback).'
        echo '# Счётчики наборов — общий хелпер lib/common.sh, вшит сюда declare -f: скрипт'
        echo '# должен работать на ноде сам по себе, без каталога с библиотекой рядом.'
        declare -f nft_set_count nft_set_elems
        cat <<'STAT'
echo "── nft table inet na_filter ──"
# -t: без содержимого наборов — лимитеры держат десятки тысяч записей
nft -t list table inet na_filter 2>/dev/null | grep -E 'policy' | head -5
echo
echo "── отброшено (именованные счётчики, с загрузки таблицы) ──"
nft list counters table inet na_filter 2>/dev/null \
  | awk '/counter c_/{n=$2} /packets/{for(i=1;i<=NF;i++) if($i=="packets"){p=$(i+1); b=$(i+3)}; if(n!=""){printf "  %-14s %12s пакетов %14s байт\n", n, p, b; n=""}}'
echo
echo "── autoban (живые баны) ──"
echo "v4: $(nft_set_count inet na_filter autoban_v4)   v6: $(nft_set_count inet na_filter autoban_v6)"
# Кто именно забанен и до когда. Срез строго по блоку `elements = { … }`: вне его те же
# слова timeout/expires живут в заголовке набора.
nft list set inet na_filter autoban_v4 2>/dev/null | sed -n '/elements = {/,/^[[:space:]]*}/p' \
  | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3} (timeout|expires)[^,}]*' | head -15
if nft list set inet na_filter suspect_v4 >/dev/null 2>&1; then
    echo "suspect (наблюдение, ban-once) v4: $(nft_set_count inet na_filter suspect_v4)   v6: $(nft_set_count inet na_filter suspect_v6)"
fi
echo
if nft list set inet na_filter blocklist_v4 >/dev/null 2>&1; then
    echo "── threat-блоклисты ──"
    echo "v4: $(nft_set_count inet na_filter blocklist_v4)   v6: $(nft_set_count inet na_filter blocklist_v6)   (обновляет na-blocklist-update)"
    echo
fi
if nft list set inet na_filter mgmt_blocklist_v4 >/dev/null 2>&1; then
    echo "── списки MGMT_BLOCKLIST_URLS (только порты управления) ──"
    echo "v4: $(nft_set_count inet na_filter mgmt_blocklist_v4)   v6: $(nft_set_count inet na_filter mgmt_blocklist_v6)   (обновляет na-blocklist-update mgmt)"
    echo
fi
if nft list set inet na_filter na_fleet_v4 >/dev/null 2>&1; then
    echo "── fleet-sync (ноды флота → whitelist) ──"
    echo "v4: $(nft_set_count inet na_filter na_fleet_v4)   v6: $(nft_set_count inet na_filter na_fleet_v6)   (последний синк: $(journalctl -t na-fleet-sync -n1 --no-pager -o cat 2>/dev/null | head -c 80))"
    echo
fi
if nft list table inet na_ctguard >/dev/null 2>&1; then
    echo "── ctguard (phantom-eviction) ──"
    enf="$(awk -F= '/^NA_CTG_ENFORCE/{print $2}' /etc/node-accelerator/ctguard.conf 2>/dev/null)"
    echo "режим: $([ "${enf:-0}" = 1 ] && echo ENFORCE || echo observe)   фантомов в блоке v4: $(nft_set_count inet na_ctguard phantom_v4)   v6: $(nft_set_count inet na_ctguard phantom_v6)"
    journalctl -t na-ctguard -n3 --no-pager -o cat 2>/dev/null | sed 's/^/    /'
    echo
fi
if [ -f /var/lib/node-accelerator/.synproxy-degraded ]; then
    echo "⚠ SYNPROXY DEGRADED: $(cat /var/lib/node-accelerator/.synproxy-degraded)"
    echo
fi
if command -v cscli >/dev/null 2>&1; then
    echo "── CrowdSec ──"
    cscli decisions list 2>/dev/null | head -20
    echo
    cscli metrics 2>/dev/null | sed -n '1,25p'
fi
STAT
    } > /usr/local/sbin/na-fw-status
    chmod +x /usr/local/sbin/na-fw-status
}
write_fw_status

# ─── na-fw: whitelist, разбан и подтверждение доступа одной командой ─────────
# Whitelist живёт в пяти местах (живой сет, na_filter.nft, WHITELIST= в protect.conf, парсер и
# allowlist CrowdSec), и до v4.2 штатного способа поменять его, кроме полного ре-рана, не было:
# на флоте их правили sed'ом по отдельности (сотни *.bak-*), слои расходились, а ре-ран
# молча возвращал старое. na-fw меняет все слои разом, файл проверяет nft -c до замены.
write_na_fw() {
    {
        cat <<'NAFWH'
#!/usr/bin/env bash
# na-fw — whitelist, разбан и подтверждение доступа (ставит protect.sh, снимает rollback).
#   na-fw confirm                — вход проверен: снять сейфти-таймер, правила остаются
#   na-fw allow add <ip|cidr>…   — в whitelist: protect.conf, na_filter.nft, живой сет,
#                                  CrowdSec (парсер, allowlist, правило CROWDSEC_SCOPE=ssh)
#   na-fw allow del <ip|cidr>…   — убрать оттуда же
#   na-fw allow list             — что сейчас в whitelist (живой сет и protect.conf)
#   na-fw unban <ip>…            — снять autoban/suspect, блок ctguard и решения CrowdSec
# Код возврата: 0 — сделано, 2 — сделано не во всех слоях (что именно — в строках [!]), 1 — отказ.
# Функции до «set -euo» вшиты из lib/common.sh.
NAFWH
        declare -f ip4_ok ip6_ok v6_full_stream v6_full na_safety_pid nft_set_replace
        cat <<'NAFW'
set -euo pipefail
CONF_DIR=/etc/node-accelerator
STATE_DIR=/var/lib/node-accelerator
CONF="$CONF_DIR/protect.conf"
NFT_FILE="$CONF_DIR/na_filter.nft"
CS_YAML=/etc/crowdsec/parsers/s02-enrich/na-whitelist.yaml
CS_ALLOWLIST=node-accelerator
SCOPE_NFT="$CONF_DIR/na-crowdsec-scope.nft"
PARTIAL=0
die() { echo "[x] $*" >&2; exit 1; }
say() { echo "[+] $*"; }
note() { echo "[!] $*" >&2; PARTIAL=1; }   # слой не обновлён
[[ ${EUID:-$(id -u)} -eq 0 ]] || die "нужен root"
fam_of() {   # fam_of <адрес> → 4|6; rc=1 — не адрес
    if ip4_ok "$1"; then echo 4; elif ip6_ok "$1"; then echo 6; else return 1; fi
}
# /32 — хост только у v4: у v6 это префикс на 2^96 адресов (до v4.3 срезался у любого, и
# `allow add 2001:db8::/32` клал в whitelist хост 2001:db8:: вместо префикса)
norm() {
    local a="$1" p n o1 o2 o3 o4
    if [[ "$a" == *:* ]]; then
        [[ "$a" == */* ]] && ip6_ok "$a" && a="${a%/*}/$((10#${a#*/}))"   # /064 — это /64
        printf '%s' "${a%/128}"; return
    fi
    a="${a%/32}"
    if [[ "$a" == */* ]] && ip4_ok "$a"; then   # 198.51.100.77/24 — та же сеть, что 198.51.100.0/24
        p=$(( 10#${a#*/} )); IFS=. read -r o1 o2 o3 o4 <<<"${a%/*}"
        n=$(( (o1 << 24 | o2 << 16 | o3 << 8 | o4) & ~((1 << (32 - p)) - 1) ))
        a="$((n >> 24)).$((n >> 16 & 255)).$((n >> 8 & 255)).$((n & 255))/$p"
    fi
    printf '%s' "$a"
}
nonempty() { grep -v '^$' || true; }   # под pipefail пустой вход — не ошибка
# Один IPv6 пишут по-разному (2001:db8::7 и 2001:0db8:0:0:0:0:0:7): сравнение строк адреса не
# узнавало — del рапортовал «снят», а запись оставалась в conf и файле. Сравниваем полную форму.
key() {
    local a h p i d b out=""; a="$(norm "$1")"
    [[ "$a" == *:* ]] || { printf '%s\n' "$a"; return; }
    a="$(v6_full "$a")"
    [[ "$a" == */* ]] || { printf '%s\n' "$a"; return; }
    h="${a%/*}"; h="${h//:/}"; p="${a#*/}"   # сеть с битами хоста (2001:db8::1/64) — та же сеть
    for (( i = 0; i < 32; i++ )); do
        d=$(( 16#${h:i:1} )); b=$(( p - 4 * i ))
        if (( b <= 0 )); then d=0; elif (( b < 4 )); then d=$(( d & (15 << (4 - b)) & 15 )); fi
        out+="$(printf %x "$d")"
    done
    printf '%s/%s\n' "$out" "$p"
}
without() {   # without <адрес> < список по строке — список без этого адреса
    local want x; want="$(key "$1")"
    while IFS= read -r x; do [[ -z "$x" || "$(key "$x")" == "$want" ]] || printf '%s\n' "$x"; done
}
listed() {   # listed <адрес> < список — есть ли он там
    local want x hit=1; want="$(key "$1")"
    while IFS= read -r x; do [[ -n "$x" && "$(key "$x")" == "$want" ]] && hit=0; done
    return "$hit"
}
# нет conf (сброс к дефолтам — `rm protect.conf`, так советует шапка самого файла) — пустой
# список, conf_set создаст файл: под pipefail отказ sed ронял `cur="$(conf_list)"` молча, rc≠0
conf_list() { [[ -f "$CONF" ]] || return 0; sed -nE 's/^: "\$\{WHITELIST:?=([^}]*)\}".*/\1/p' "$CONF" 2>/dev/null | tail -1; }
# WHITELIST в protect.conf — дословно, как задал оператор: protect режет его и по запятым, и
# по пробелам («a, b» — естественный ввод в интерактиве) и сам срезает /32. Сравнивать надо в
# той же нормализации: строкой целиком del не находил « b» или «b/32», адрес оставался в conf
# (при отчёте «во всех слоях»), и ре-ран protect молча возвращал его в whitelist.
conf_norm() { tr ', \t' '\n\n\n' | nonempty | while IFS= read -r x; do norm "$x"; echo; done; }
conf_set() {   # conf_set <csv> — переписать WHITELIST= в protect.conf (none = пусто)
    local v="${1:-none}" tmp
    [[ -f "$CONF" ]] || ( umask 077; : > "$CONF" )
    tmp="$(mktemp "$CONF.XXXXXX")"
    if grep -qE '^: "\$\{WHITELIST:?=' "$CONF"; then
        sed -E "s|^: \"\\\$\\{WHITELIST(:?)=[^}]*\\}\"|: \"\\\${WHITELIST\\1=$v}\"|" "$CONF" > "$tmp"
    else
        cat "$CONF" > "$tmp"; printf ': "${WHITELIST:=%s}"\n' "$v" >> "$tmp"
    fi
    chmod 0600 "$tmp"; mv -f "$tmp" "$CONF"
}
file_elems() {   # file_elems 4|6 — элементы whitelist_vN из na_filter.nft
    sed -nE "s/.*set whitelist_v$1 \\{.*elements = \\{ ([^}]*) \\}.*/\\1/p" "$NFT_FILE" 2>/dev/null | tr -d ' ' | tr ',' '\n' | nonempty
}
set_line() {   # set_line <4|6> <имя набора> <отступ> <элементы через \n> [хвост]
    local typ=ipv4_addr list
    [[ "$1" == 6 ]] && typ=ipv6_addr
    list="$(printf '%s\n' "$4" | nonempty | sort -u | paste -sd, - | sed 's/,/, /g')"
    if [[ -n "$list" ]]; then printf '%sset %s { type %s; flags interval; auto-merge; elements = { %s } }%s' "$3" "$2" "$typ" "$list" "${5:-}"
    else printf '%sset %s { type %s; flags interval; auto-merge; }%s' "$3" "$2" "$typ" "${5:-}"; fi
}
live_elems() {   # live_elems 4|6 — живой whitelist; слитые соседние адреса nft печатает интервалом a-b
    local re='([0-9]{1,3}\.){3}[0-9]{1,3}'
    [[ "$1" == 6 ]] && re='[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}'
    nft list set inet na_filter "whitelist_v$1" 2>/dev/null | sed -n '/elements = {/,/}/p' | grep -oE "$re(/[0-9]+|-$re)?" | paste -sd' ' - || true
}
# Живой набор = файл. Отказ nft раньше глотался, а отчёт всё равно был «обновлён во всех слоях».
# Аргументы: <семейство таблицы> <таблица> <набор> <4|6> [<адрес>]
live_sync() { file_elems "$4" | nft_set_replace "$1" "$2" "$3" 2>/dev/null; }
live_add() {   # отказ — ещё не беда: адрес может быть уже покрыт сетью из набора (старый nft такой add отвергает)
    nft add element "$1" "$2" "$3" "{ $5 }" 2>/dev/null || nft get element "$1" "$2" "$3" "{ $5 }" >/dev/null 2>&1 || live_sync "$@"
}
# Удаляем не поэлементно, а перечитывая набор: он с auto-merge, и соседние адреса с сетями склеены в
# один интервал. `delete element` на нём ведёт себя по-разному: nft 1.0.2–1.0.6 вместе с сетью стирал
# отдельно внесённые адреса внутри неё (панель теряла доступ), 1.0.9+ выбивал дыру в сети, которая
# осталась в файле, 0.9.x отказывал.
live_del() { live_sync "$@"; }
lock() {   # один исполнитель на файрвол: параллельный прогон protect перезаписал бы файл и вернул баны
    command -v flock >/dev/null 2>&1 || return 0
    mkdir -p "$STATE_DIR"; exec 9>"$STATE_DIR/protect.lock"
    flock -n 9 || die "идёт прогон protect (лок $STATE_DIR/protect.lock) — повтори после него"
}
has_table() { nft -t list table inet na_filter >/dev/null 2>&1; }
cs_allowlist() {   # cs_allowlist add|remove <адрес> — решения CAPI и подписок (CrowdSec 1.6.6+)
    command -v cscli >/dev/null 2>&1 && timeout 10 cscli allowlists --help >/dev/null 2>&1 || return 0
    local v="$2" x
    if [[ "$1" == add ]]; then
        timeout 10 cscli allowlists create "$CS_ALLOWLIST" -d "node-accelerator: WHITELIST из protect.conf" >/dev/null 2>&1 || true
    else
        # запись могла лечь в другой форме (2001:db8::7 и 2001:0db8::7), а remove чужой строки отвечает кодом 0
        v=""
        if ! x="$(timeout 10 cscli allowlists inspect "$CS_ALLOWLIST" -o raw 2>/dev/null)"; then
            # списка нет — снимать нечего; cscli не ответил — адрес мог остаться в исключениях
            timeout 10 cscli allowlists list -o raw >/dev/null 2>&1 || note "$2: allowlist CrowdSec не прочитан — адрес мог в нём остаться (cscli allowlists inspect $CS_ALLOWLIST)"
            return 0
        fi
        for x in $(awk -F, 'NR > 1 && $3 != "" { print $3 }' <<<"$x"); do
            [[ "$(key "$x")" == "$(key "$2")" ]] && v="$x"
        done
        [[ -n "$v" ]] || return 0
    fi
    timeout 10 cscli allowlists "$1" "$CS_ALLOWLIST" "$v" >/dev/null 2>&1 \
        || note "$2: allowlist CrowdSec не обновлён (cscli allowlists $1 $CS_ALLOWLIST $v)"
}
cmd="${1:-}"; sub="${2:-}"
case "$cmd" in
    confirm)
        # Без лока: protect, спросив «Соединение работает?», держит его, пока ждёт ответа, а
        # подтверждают как раз из второго окна.
        if [[ -e "$STATE_DIR/protect.applying" ]] && command -v flock >/dev/null 2>&1 && ! ( exec 8>"$STATE_DIR/protect.lock"; flock -n 8 ); then
            die "protect прямо сейчас меняет правила — проверь вход и повтори через несколько секунд"
        fi
        pend="$STATE_DIR/safety.pending"; fire="$STATE_DIR/safety.firing"; pidf="$STATE_DIR/na-fw-safety.pid"; armed=0
        reverting() { systemctl is-active --quiet na-fw-safety.service 2>/dev/null || pgrep -f '^(/usr)?/bin/sh /usr/local/sbin/na-fw-safety-revert' >/dev/null 2>&1; }
        pid="$(na_safety_pid "$pidf" || true)"
        if [[ -n "$pid" ]] || systemctl is-active --quiet na-fw-safety.timer 2>/dev/null; then armed=1; fi
        # запись о взводе — первой: таймер мог сработать прямо сейчас, и откат без неё ничего не тронет
        if mv -f "$pend" "$STATE_DIR/safety.confirmed" 2>/dev/null; then armed=1; fi
        systemctl stop na-fw-safety.timer 2>/dev/null || true
        if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; fi
        # откат уже выполняется — ждём, чем он кончится, иначе таблица исчезла бы после «подтверждено»
        for _ in {1..40}; do reverting || break; sleep 0.5; done
        ! reverting || die "сейфти сейчас снимает правила — дождись конца (journalctl -t na-fw-safety) и повтори protect"
        # firing без идущего отката — след оборванного ребутом: доступ подтверждён, доводить его не надо
        if mv -f "$fire" "$STATE_DIR/safety.confirmed" 2>/dev/null; then armed=1; fi
        rm -f "$pidf"
        has_table || die "таблицы na_filter нет: сейфти уже сработал (или protect не применён) — защиты сейчас НЕТ. Повтори protect, SAFETY_DELAY=… побольше"
        if [[ "$armed" == 1 ]]; then say "доступ подтверждён: сейфти снят, правила остаются и переживут перезагрузку"
        else say "сейфти не взведён — подтверждать нечего, na_filter на месте"; fi ;;
    allow)
        [[ -f "$NFT_FILE" ]] || die "нет $NFT_FILE — protect не ставился (или FW_MODE=skip)"
        sha_was="$(sha256sum "$NFT_FILE" | awk '{print $1}')"
        case "$sub" in
            list)
                has_table || note "живой таблицы na_filter нет — правила сейчас не действуют"
                echo "живой сет v4: $(live_elems 4)"
                echo "живой сет v6: $(live_elems 6)"
                echo "protect.conf: $(conf_list)"; exit 0 ;;
            add|del) ;;
            *) die "использование: na-fw allow add|del|list <ip|cidr>…" ;;
        esac
        shift 2; [[ $# -gt 0 ]] || die "не указан адрес"
        lock
        cur="$(conf_list | conf_norm)"; [[ "$cur" == none ]] && cur=""
        e4="$(file_elems 4)"; e6="$(file_elems 6)"
        items=()
        for a in "$@"; do
            fam="$(fam_of "$a")" || die "'$a' — не IPv4/IPv6/CIDR"
            a="$(norm "$a")"
            if [[ "$a" == */* ]]; then
                pfx=$(( 10#${a#*/} )); deny_lt=8; warn_lt=29
                [[ "$fam" == 6 ]] && { deny_lt=16; warn_lt=64; }
                (( pfx >= deny_lt )) || die "'$a' — слишком широко для whitelist (полный обход защиты для огромного диапазона)"
                [[ "$sub" == del ]] || (( pfx >= warn_lt )) || echo "[!] $a — это ПОЛНЫЙ обход защиты для всего диапазона; сузь до хостов, если можно" >&2
            fi
            if [[ "$fam" == 4 ]]; then have="$e4"; else have="$e6"; fi
            if [[ "$sub" == add ]]; then
                listed "$a" <<<"$cur" || cur+=$'\n'"$a"
                listed "$a" <<<"$have" || have+=$'\n'"$a"
            else
                if ! listed "$a" <<<"$cur"$'\n'"$have" \
                   && ! nft get element inet na_filter "whitelist_v$fam" "{ $a }" >/dev/null 2>&1; then
                    note "$a: в whitelist его нет — снимать нечего"; continue
                fi
                cur="$(without "$a" <<<"$cur")"; have="$(without "$a" <<<"$have")"
            fi
            if [[ "$fam" == 4 ]]; then e4="$have"; else e6="$have"; fi
            items+=("$fam $a")
        done
        (( ${#items[@]} )) || exit 2
        # 1) файл автозагрузки: обе строки сразу, nft -c ДО замены — не прошло, ничего не тронуто
        tmp="$(mktemp "$NFT_FILE.XXXXXX")"
        l4="$(set_line 4 whitelist_v4 '    ' "$e4")"; l6="$(set_line 6 whitelist_v6 '    ' "$e6")"
        awk -v l4="$l4" -v l6="$l6" '/^[[:space:]]*set whitelist_v4 \{/{print l4; next} /^[[:space:]]*set whitelist_v6 \{/{print l6; next} {print}' "$NFT_FILE" > "$tmp"
        nft -c -f "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; die "изменённый na_filter.nft не прошёл nft -c — ничего не тронуто"; }
        chmod 0644 "$tmp"; mv -f "$tmp" "$NFT_FILE"
        # 2) живые наборы
        live=1
        has_table || { live=0; note "живой таблицы na_filter нет (сработал сейфти?) — адреса записаны в файлы, но правила сейчас не действуют: повтори protect"; }
        for x in "${items[@]}"; do
            f="${x%% *}"; a="${x#* }"
            if [[ "$sub" == add ]]; then
                if (( live )); then
                    live_add inet na_filter "whitelist_v$f" "$f" "$a" || note "$a не добавлен в живой сет — подействует при ребуте/ре-ране protect"
                    nft delete element inet na_filter "autoban_v$f" "{ $a }" 2>/dev/null || true
                fi
                say "allow $a"
            else
                if (( live )); then
                    if ! live_del inet na_filter "whitelist_v$f" "$f" "$a"; then note "$a не удалён из живого сета — уйдёт при ребуте/ре-ране protect"
                    elif [[ "$a" != */* ]] && nft get element inet na_filter "whitelist_v$f" "{ $a }" >/dev/null 2>&1; then
                        echo "[!] $a по-прежнему проходит: он внутри другой записи whitelist (na-fw allow list)" >&2
                    fi
                fi
                say "deny $a (снят из whitelist)"
            fi
        done
        # 3) protect.conf — ре-ран protect применит то же самое
        conf_set "$(nonempty <<<"$cur" | paste -sd, -)"
        # 4) CrowdSec: парсер (решения по журналу ЭТОЙ ноды) — из итогового файла, allowlist — поадресно
        if [[ -d "$(dirname "$CS_YAML")" ]]; then
            ip=""; cidr=""
            for x in $(file_elems 4) $(file_elems 6); do
                if [[ "$x" == */* ]]; then cidr+="    - \"$x\""$'\n'; else ip+="    - \"$x\""$'\n'; fi
            done
            if [[ -n "$ip$cidr" ]]; then
                { echo "name: node-accelerator/whitelist"; echo "description: never ban admin/panel"; echo "whitelist:"
                  echo "  reason: node-accelerator trusted"
                  [[ -z "$ip"   ]] || { echo "  ip:";   printf "%s" "$ip"; }
                  [[ -z "$cidr" ]] || { echo "  cidr:"; printf "%s" "$cidr"; }; } > "$CS_YAML"
            else rm -f "$CS_YAML"; fi
            systemctl reload crowdsec >/dev/null 2>&1 || true
            for x in "${items[@]}"; do cs_allowlist "$([[ "$sub" == add ]] && echo add || echo remove)" "${x#* }"; done
        fi
        # 5) правило CROWDSEC_SCOPE=ssh: строки-наборы в файле + живые наборы (без рестарта bouncer'а)
        if [[ -f "$SCOPE_NFT" ]]; then
            t4="$(awk '$1=="table" && $2=="ip" {print $3; exit}' "$SCOPE_NFT")"
            t6="$(awk '$1=="table" && $2=="ip6" {print $3; exit}' "$SCOPE_NFT")"
            s4l="$(set_line 4 na_wl4 '    ' "$(file_elems 4)" ' # na-wl4')"
            s6l="$(set_line 6 na_wl6 '    ' "$(file_elems 6)" ' # na-wl6')"
            tmp="$(mktemp "$SCOPE_NFT.XXXXXX")"
            awk -v l4="$s4l" -v l6="$s6l" '/# na-wl4$/{print l4; next} /# na-wl6$/{print l6; next} {print}' "$SCOPE_NFT" > "$tmp"
            mv -f "$tmp" "$SCOPE_NFT"
            for x in "${items[@]}"; do
                f="${x%% *}"; a="${x#* }"; tb="$t4"; fm=ip; [[ "$f" == 6 ]] && { tb="$t6"; fm=ip6; }
                [[ -n "$tb" ]] || continue
                if [[ "$sub" == add ]]; then
                    live_add "$fm" "$tb" "na_wl$f" "$f" "$a" || note "$a не добавлен в живой набор na_wl$f правила CrowdSec — применится при ребуте/ре-ране protect"
                else
                    live_del "$fm" "$tb" "na_wl$f" "$f" "$a" || note "$a не удалён из живого набора na_wl$f правила CrowdSec — уйдёт при ребуте/ре-ране protect"
                fi
            done
        fi
        # 6) хэш файла в маркере: правка через na-fw — не «ручная». Но если файл уже был правлен руками, метку
        # не освежаем: иначе диагностика перестаёт о нём предупреждать
        if grep -qxF "nft_sha256=$sha_was" "$STATE_DIR/protect.installed" 2>/dev/null; then
            sha="$(sha256sum "$NFT_FILE" | awk '{print $1}')"
            sed -i.na-tmp -E "s/^nft_sha256=.*/nft_sha256=$sha/" "$STATE_DIR/protect.installed" && rm -f "$STATE_DIR/protect.installed.na-tmp"
        fi
        if (( PARTIAL )); then echo "[!] whitelist обновлён не во всех слоях — см. строки [!] выше" >&2; exit 2; fi
        say "whitelist обновлён во всех слоях (сет, na_filter.nft, protect.conf, CrowdSec)" ;;
    unban)
        shift; [[ $# -gt 0 ]] || die "не указан адрес"
        lock   # protect снимает копию банов и возвращает её в новую таблицу — разбан между ними пропал бы
        for a in "$@"; do
            [[ "$a" != */* ]] && fam="$(fam_of "$a")" || die "'$a' — не IP"
            got=""
            for x in "na_filter autoban" "na_filter suspect" "na_ctguard phantom"; do
                nft delete element inet "${x% *}" "${x#* }_v$fam" "{ $a }" 2>/dev/null && got+="${got:+, }${x#* }"
            done
            if command -v cscli >/dev/null 2>&1; then
                if out="$(timeout 20 cscli decisions delete --ip "$a" 2>&1)"; then
                    n="$(grep -oE '[0-9]+ decision' <<<"$out" | grep -oE '^[0-9]+' | head -n 1 || true)"
                    (( ${n:-0} > 0 )) && got+="${got:+, }CrowdSec ($n)"
                else note "$a: cscli не ответил — решения CrowdSec могли остаться"; fi
            fi
            if [[ -n "$got" ]]; then say "unban $a: снят из $got"
            else say "unban $a: забанен не был (autoban, suspect, ctguard, CrowdSec)"; fi
        done
        has_table || note "живой таблицы na_filter нет — защита сейчас не действует, снимать там нечего"
        (( PARTIAL == 0 )) || exit 2 ;;
    *) sed -n '2,9p' "$0"; exit 1 ;;
esac
NAFW
    } > /usr/local/sbin/na-fw
    chmod +x /usr/local/sbin/na-fw
}
write_na_fw

# ─── top-talkers хелпер ──────────────────────────────────────────────────────
# Если нода за реверс-прокси/балансировщиком/CDN — трафик идёт с горстки upstream-IP,
# и per-IP лимиты их режут. Хелпер показывает топ источников → кандидаты в WHITELIST=.
cat > /usr/local/sbin/na-fw-top-talkers <<'TT'
#!/usr/bin/env bash
# Топ удалённых IP по числу установленных TCP-соединений на сервисных портах.
# Если нода за реверс-прокси/балансировщиком/CDN — легитимный трафик приходит с
# небольшого набора upstream-адресов; их стоит занести в WHITELIST=, чтобы per-IP
# лимиты (CONN_LIMIT/SYN_RATE) их не резали. Хелпер показывает кандидатов.
#   na-fw-top-talkers [порт[,порт...]] [N]   (по умолчанию порты из protect, N=25)
set -u
MARK=/var/lib/node-accelerator/protect.installed
DEF=443
# пустое tcp_ports= — это TCP_PORTS=none, а не «не знаю»: раньше тут молча подставлялся 443
if [ -r "$MARK" ] && grep -q '^tcp_ports=' "$MARK"; then DEF="$(awk -F= '/^tcp_ports=/{print $2}' "$MARK")"; fi
PORTS="${1:-$DEF}"
N="${2:-25}"
filt=""
for p in ${PORTS//,/ }; do
    [ -n "$p" ] || continue
    filt="${filt:+$filt or }sport = :$p"
done
[ -n "$filt" ] || { echo "сервисных TCP-портов у protect нет (TCP_PORTS=none) — укажи порт: na-fw-top-talkers <порт>"; exit 1; }
out="$(ss -Hnt state established "( $filt )" 2>/dev/null)" || { echo "ss не ответил (порты: $PORTS)" >&2; exit 1; }
echo "── Топ-$N удалённых IP по established TCP на портах: $PORTS ──"
# при `state established` ss не печатает колонку State — адрес пира последний, а не 5-й
printf '%s\n' "$out" \
    | awk 'NF {print $NF}' \
    | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//; s/^::ffff:([0-9.]+)$/\1/' \
    | sort | uniq -c | sort -rn | head -n "$N"
TT
chmod +x /usr/local/sbin/na-fw-top-talkers

# ─── Маркер ──────────────────────────────────────────────────────────────────
mkdir -p "$STATE_DIR"
cat > "$STATE_DIR/protect.installed" <<EOF
installed_at=$(date -Is)
na_version=$NA_VERSION
backup=$BACKUP
fw_mode=$FW_MODE
ssh_port=$SSH_EFF
tcp_ports=$TCP_PORTS
udp_ports=$UDP_PORTS
node_port=${NP_EFF:-none}
crowdsec=$ENABLE_CROWDSEC
nft_file=${NFT_FILE:-}
crowdsec_scope=${CROWDSEC_SCOPE_EFF:-}
dnat_guard=$([[ "$FW_MODE" != "skip" ]] && echo "$DNAT_GUARD" || echo 0)
nft_sha256=${NFT_SHA:-}
include_dir=$CONF_DIR/na_filter.d
include_files=${INCLUDE_N:-0}
EOF

# Персист эффективного конфига → ре-ран без ENV сохранит эти значения (ENV всё ещё
# переопределяет). WHITELIST хранит только заданный оператором список (без транзитного
# авто-IP текущей SSH-сессии — тот добавляется в WL4/WL6 отдельно).
# REMNAWAVE_URL/TOKEN сюда НЕ пишем — токен живёт в fleet.env (0600), fleet-режим
# восстанавливается по наличию fleet.env.
# none-ключи возвращаем словом none (иначе следующий прогон взял бы встроенный дефолт);
# SSH_PORT пишем, только если он задан оператором — автодетект каждый прогон делает заново.
for _k in $NA_NONE_KEYS; do printf -v "$_k" '%s' none; done
_ssh_key=""; [[ " $NA_EXPLICIT_KEYS " == *" SSH_PORT "* ]] && _ssh_key=SSH_PORT
[[ -n "$NA_SSH_SAVE" && -z "$_ssh_key" ]] && { _ssh_key=SSH_PORT; SSH_PORT="$NA_SSH_SAVE"; }
export NA_EXPLICIT_KEYS
save_conf "$CONF_DIR/protect.conf" \
    FW_MODE $_ssh_key TCP_PORTS UDP_PORTS NODE_PORT WHITELIST CROWDSEC_SCOPE DNAT_GUARD UDP_AMP_DROP \
    SYN_RATE SYN_BURST UDP_RATE UDP_BURST UDP_BULK_PORTS UDP_BULK_RATE UDP_BULK_BURST CONN_LIMIT \
    ICMP_RATE ICMP_BURST SSH_RATE SSH_BURST SSH_BAN_TIME \
    PORTSCAN_BAN_TIME PORTSCAN_RATE PORTSCAN_BURST PORTSCAN_LOG_RATE PORTSCAN_LOG_BURST \
    ENABLE_PORTSCAN_BAN ENABLE_CROWDSEC CROWDSEC_STRICT ENABLE_SYNPROXY \
    ENABLE_BLOCKLISTS BLOCK_TOR BLOCKLIST_REFRESH MGMT_BLOCKLIST_URLS ENABLE_BANONCE SUSPECT_TIME \
    FLEET_SYNC FLEET_SYNC_INTERVAL \
    NODE_PORT_WHITELIST_ONLY NODE_PORT_LAST NODE_PORT_AUTOWL NODE_PORT_PEERS SAFETY_DELAY \
    ENABLE_CTGUARD NA_CTG_ENFORCE NA_CTG_PHANTOM_MIN NA_CTG_LIVE_FLOOR \
    NA_CTG_COARSE_MULT NA_CTG_BANTIME NA_CTG_INTERVAL

# ─── Подтверждение работы ────────────────────────────────────────────────────
if [[ "$FW_MODE" == "skip" ]]; then
    # nftables не ставился — сейфти-таймер не взводился, самоблокировка невозможна.
    echo
    ok "Готово. Файрвол не ставился (FW_MODE=skip). Решишь закрыть порты — инструкция выше, либо ре-ран с FW_MODE=strict. Статус CrowdSec: na-fw-status"
else
    title "Подтверждение (защита от самоблокировки)"
    echo "  Открой НОВОЕ окно и проверь: ssh root@<этот сервер>"
    if [[ -n "$ADMIN_IP" ]]; then
        echo "  (твой текущий IP $ADMIN_IP уже в whitelist, но лучше убедиться.)"
    else
        echo "  (IP текущей сессии не определён — в whitelist его НЕТ: проверь обязательно.)"
    fi
    echo
    if [[ -t 0 && -z "${REMNAWAVE_NONINTERACTIVE:-}" ]]; then
        # EOF (Ctrl+D) — это не «да»: голый read под set -e ронял скрипт молча, с ВЗВЕДЁННЫМ
        # сейфти, и через SAFETY_DELAY защита пропадала без единого слова. Строка, оборванная
        # EOF без Enter, — тоже не подтверждение.
        c=""
        read -r -p "Соединение работает? [y/N]: " c || { c=""; echo; }
        # is_yes (common.sh) — глоб, а не регэксп ^[yYдД]: в C-локали (LC_CTYPE=UTF-8, который
        # macOS передаёт по SSH, на Linux не существует → bash в C) скобочное выражение — набор
        # БАЙТОВ, и «нет»/«н» (первый байт 0xD0, как у «д») снимали сейфти, хотя вход НЕ работает.
        if is_yes "$c"; then
            disarm_safety
            # сейфти мог сработать, пока шли установки модулей: «защита активна» без таблицы — ложь
            if nft -t list table inet na_filter >/dev/null 2>&1; then
                ok "Сейфти-таймер снят. Защита активна."
            else
                err "Сейфти-таймер УЖЕ сработал (таблицы na_filter нет, автозагрузка выключена) — защиты сейчас нет. Прогони protect заново (SAFETY_DELAY=… побольше)."
                exit 3
            fi
        elif [[ -s "$STATE_DIR/safety.confirmed" ]] && nft -t list table inet na_filter >/dev/null 2>&1; then
            ok "Доступ уже подтверждён из другого окна (na-fw confirm) — сейфти снят, защита активна."
        else
            warn "Сейфти оставлен: через ${SAFETY_DELAY}s na_filter удалится сам."
            warn "Если всё ок — подтверди: na-fw confirm"
        fi
    elif nft -t list table inet na_filter >/dev/null 2>&1; then
        warn "Неинтерактивно: сейфти-таймер на ${SAFETY_DELAY}s АКТИВЕН."
        warn "Проверь вход и подтверди: na-fw confirm. Без подтверждения правила снимутся; перезагрузка его не заменяет — после неё таймер взведётся заново."
    else
        # Сейфти успел сработать, пока после взвода шли apt (jq/conntrack), фиды блок-листов и
        # fleet-sync. «Таймер АКТИВЕН — подтверди и сними» тут ложь: вход работает (файрвола-то
        # нет), оператор снимал уже сработавший таймер и уходил с нодой без защиты.
        err "Сейфти-таймер УЖЕ сработал (таблицы na_filter нет, автозагрузка выключена) — защиты сейчас нет. Прогони protect заново (SAFETY_DELAY=… побольше)."
        # не 0: оркестратор и `install.sh all` считали такую ноду защищённой и шли дальше
        exit 3
    fi
    echo
    [[ "$FW_MODE" == "open" ]] && info "FW_MODE=open: не перечисленные порты открыты. Появится полный список — закрой всё ре-раном с FW_MODE=strict TCP_PORTS=… UDP_PORTS=…"
    ok "Готово. Статус: na-fw-status | топ источников (для WHITELIST за CDN/LB): na-fw-top-talkers"
fi
