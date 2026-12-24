#!/usr/bin/env bash
#
# diagnose.sh — 🩺 Диагностика ноды (read-only: конфигурацию не меняет; пишет только свой
# снимок счётчиков $STATE_DIR/diag-counters.last, чтобы считать дельты между запусками).
# Проверяет ядро/BBR, sysctl, лимиты, conntrack, MSS-коллапс, NIC/RPS, firewall,
# blocklists/fleet/ctguard, CrowdSec — печатает итог ✔/▲/✘ с рекомендациями.
#   diagnose.sh             — человекочитаемый отчёт
#   diagnose.sh --json      — один JSON-объект для флот-мониторинга (Zabbix/Prometheus)
#   diagnose.sh --retrans [--window N]  — глубокий разбор причин TCP-retransmits
#
# ENV-ручки:
#   NA_NODE_CONTAINER=<имя>   — контейнер node-агента (дефолт remnanode); на панели/
#                               CDN-origin контейнер зовётся иначе или его нет вовсе
#   NA_CERT_PATHS='<p1> <p2>' — доп. пути к fullchain для сенсора сроков TLS
#   NA_CERT_IGNORE='<глоб> …' — пути сертов, которые сенсор сроков не смотрит (брошенные)

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"

OKC=0; WARNC=0; FAILC=0
pass() { status_line OK   "$*"; OKC=$((OKC+1)); }
wrn()  { status_line WARN "$*"; WARNC=$((WARNC+1)); }
bad()  { status_line FAIL "$*"; FAILC=$((FAILC+1)); }
val()  { sysctl -n "$1" 2>/dev/null; }

# diagnose read-only — должен работать и на не-Debian/чужой ОС, поэтому НЕ зовём
# фатальный detect_os (он exit'ит на не-Ubuntu/Debian), просто подтягиваем os-release
# для PRETTY_NAME, если есть.
[[ -f /etc/os-release ]] && { . /etc/os-release 2>/dev/null || true; }

# Имя контейнера node-агента. На панели Remnawave и на CDN-origin контейнер зовётся
# иначе или его нет вовсе, а сенсор жёстко смотрел на `remnanode` — и на таком боксе
# рапортовал «node-агент лежит» (issue #27/#33). Ручка даёт сказать правду обоим.
NA_NODE_CONTAINER="${NA_NODE_CONTAINER:-remnanode}"

# ─── Локальные хелперы сенсоров (нужны и --json, и человекочитаемой ветке) ────

# Числовые границы нужны и сверке слоёв, и подсчёту соединений: разбор диапазона
# по двум отдельным адресам не прикрывал пиры посередине после auto-merge.
WL_AWK_IPV4='
        function ip4(s,  o, i) {
            if (split(s, o, ".") != 4) return -1
            for (i = 1; i <= 4; i++) if (o[i] !~ /^[0-9]+$/ || o[i] + 0 > 255) return -1
            return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
        }
        # rng(e): 1 — e это IPv4 (адрес, CIDR или диапазон a-b), границы — в L/H
        function rng(e,  b, p, m) {
            if (index(e, "-")) { if (split(e, b, "-") != 2) return 0; L = ip4(b[1]); H = ip4(b[2]); return L >= 0 && H >= L }
            p = 32
            if (index(e, "/")) { split(e, b, "/"); e = b[1]; if (b[2] !~ /^[0-9]+$/ || b[2] + 0 > 32) return 0; p = b[2] + 0 }
            L = ip4(e); if (L < 0) return 0
            m = 2 ^ (32 - p); L = int(L / m) * m; H = L + m - 1; return 1
        }
'
# То же для IPv6 в полной форме (v6_full_stream). Числа awk — double и 128 бит не держат, а строки
# одинаковой длины сравниваются как числа; «x» впереди — чтобы awk не счёл их числами сам.
WL_AWK_IPV6='
        function hexd(c) { return index("0123456789abcdef", c) - 1 }
        # rng6(e): 1 — e это IPv6 (адрес, префикс или диапазон a-b), границы — в L6/H6
        function rng6(e,  a, n, p, h, i, k, b, d, lo, hi) {
            if (e !~ /:/) return 0
            gsub(/:/, "", e)
            if ((n = split(e, a, "-")) == 2) {
                if (length(a[1]) != 32 || length(a[2]) != 32 || a[1] a[2] !~ /^[0-9a-f]+$/) return 0
                L6 = "x" a[1]; H6 = "x" a[2]; return L6 <= H6
            }
            n = split(e, a, "/"); h = a[1]; p = (n == 2 ? a[2] : "128")
            if (length(h) != 32 || h !~ /^[0-9a-f]+$/ || p !~ /^[0-9]+$/ || p + 0 > 128) return 0
            p += 0; k = int(p / 4); lo = hi = substr(h, 1, k)
            if (p % 4) {
                k++; b = 2 ^ (4 - p % 4); d = hexd(substr(h, k, 1)); d -= d % b
                lo = lo substr("0123456789abcdef", d + 1, 1); hi = hi substr("0123456789abcdef", d + b, 1)
            }
            for (i = k; i < 32; i++) { lo = lo "0"; hi = hi "f" }
            L6 = "x" lo; H6 = "x" hi; return 1
        }
        # inc6(h): следующий адрес — соседние отрезки склеиваются (::2 и ::3 nft хранит как ::2/127)
        function inc6(h,  i, c) {
            for (i = 33; i > 1; i--) if ((c = substr(h, i, 1)) != "f")
                return substr(h, 1, i - 1) substr("0123456789abcdef", hexd(c) + 2, 1) substr("00000000000000000000000000000000", 1, 33 - i)
            return h "g"
        }
'
# Группировка по одному пиру складывала коннекты разных портов, хотя лимиты отдельные.
# Whitelist и fleet обходят лимитеры: сверяем покрытия разом, без процессов на каждый пир.
conn_per_ip_max() {
    local ports="${1:-}" p filt="" sockets
    for p in ${ports//,/ }; do
        [[ "$p" =~ ^[0-9]+$ ]] || continue
        filt+="${filt:+ or }sport = :$p"
    done
    [[ -n "$filt" ]] || return 1
    sockets="$(ss -tnH state established "( $filt )" 2>/dev/null)" || return 1
    {
        wl_live whitelist_v4; wl_live whitelist_v6
        wl_live na_fleet_v4; wl_live na_fleet_v6
        echo --
        sed -nE 's/^.*[[:blank:]][^[:blank:]]*:([0-9]+)[[:blank:]]+([^[:blank:]]+):[0-9]+[[:blank:]]*$/\1 \2/p' <<<"$sockets" \
            | sed -E 's/[][]//g; s/%.*$//; s/ ::[fF]{4}:([0-9.]+)$/ \1/; s/ /\n/'
    } | v6_full_stream | awk -v ports="$ports" "$WL_AWK_IPV4$WL_AWK_IPV6"'
        BEGIN { count=split(ports,a,","); for (i=1;i<=count;i++) wanted[a[i]]=1 }
        $0 == "--" { sep=1; next }
        !sep {
            if (rng($0)) { lo[++n]=L; hi[n]=H }
            else if (rng6($0)) { lo6[++m6]=L6; hi6[m6]=H6 }
            next
        }
        !haveport { port=$0; haveport=1; next }
        {
            haveport=0; peer=$0
            if (!(port in wanted) || peer ~ /^127\./ || peer == "0000:0000:0000:0000:0000:0000:0000:0001") next
            if (!(peer in exempt)) {
                covered=0; addr=ip4(peer)
                if (addr>=0) {
                    for (i=1;i<=n;i++) if (lo[i]<=addr && addr<=hi[i]) { covered=1; break }
                } else if (rng6(peer)) {
                    for (i=1;i<=m6;i++) if (lo6[i]<=L6 && L6<=hi6[i]) { covered=1; break }
                }
                exempt[peer]=covered
            }
            if (!exempt[peer] && ++cnt[port,peer]>max) max=cnt[port,peer]
        }
        END { print max+0 }'
}

# psi_state — on | off-by-default | absent | unknown. XanMod (и сток Debian) собран с
# CONFIG_PSI_DEFAULT_DISABLED=y: PSI ЕСТЬ, но /proc/pressure появляется только при
# `psi=1` в cmdline. v4.0 знал два состояния и объяснял пропажу «старым ядром» на ядре
# 6.18 — сенсор давления молчал на 100% боксов, и это выглядело как норма (issue #37).
psi_state() {
    [[ -r /proc/pressure/cpu ]] && { echo on; return 0; }
    local kr cfg=""
    kr="$(uname -r 2>/dev/null)"
    if [[ -n "$kr" && -r "/boot/config-$kr" ]]; then
        cfg="$(grep -E '^CONFIG_PSI(_DEFAULT_DISABLED)?=' "/boot/config-$kr" 2>/dev/null)"
    elif [[ -r /proc/config.gz ]] && command -v zcat >/dev/null 2>&1; then
        cfg="$(zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_PSI(_DEFAULT_DISABLED)?=')"
    fi
    [[ -n "$cfg" ]] || { echo unknown; return 0; }
    grep -q '^CONFIG_PSI=y' <<<"$cfg" || { echo absent; return 0; }
    if grep -q '^CONFIG_PSI_DEFAULT_DISABLED=y' <<<"$cfg" && ! grep -qw 'psi=1' /proc/cmdline 2>/dev/null; then
        echo off-by-default; return 0
    fi
    echo unknown
}

# journal_span_h — на сколько часов назад хватает journald (возраст самой старой записи).
# Поток `[na portscan]` на публичной ноде (5/сек ≈ 50 МБ/сутки) вытесняет из журнала при
# SystemMaxUse=300M всё остальное, и глубина падает ниже суток: разбор вчерашнего
# инцидента становится невозможен, а на Debian 13 minimal journald — единственный
# источник истории входов (issue #35). rc=1 = не измерено.
journal_span_h() {
    command -v journalctl >/dev/null 2>&1 || return 1
    local first now
    # -o short-unix отдаёт запись с самой старой первой строкой; head закрывает пайп
    # сразу, поэтому цена не зависит от размера журнала.
    first="$(_to 10 journalctl -q --no-pager -o short-unix 2>/dev/null | head -n1 | awk '{print $1}' | cut -d. -f1)"
    [[ "$first" =~ ^[0-9]+$ ]] || return 1
    now="$(date +%s 2>/dev/null)"; [[ "$now" =~ ^[0-9]+$ ]] || return 1
    (( now > first )) || { echo 0; return 0; }
    echo $(( (now - first) / 3600 ))
}

# portscan_log_lines — строк `[na portscan]` за текущую загрузку (сколько журнала съел
# лог анти-скана). echo: число; rc=1 = не измерено (нет journalctl / сборка без `-g` /
# не уложились в таймаут — частичный счёт лучше не выдавать за точный).
portscan_log_lines() {
    command -v journalctl >/dev/null 2>&1 || return 1
    # `-g` (grep по журналу) есть не во всех сборках systemd — спрашиваем help, а не
    # пробный запуск: пустой результат пробы неотличим от «опция не поддержана».
    # Не `journalctl --help | grep -q`: под pipefail grep -q закрывает пайп на первом
    # совпадении, а справка (5 КБ) уходит в него двумя записями — вторая ловит SIGPIPE,
    # пайплайн отдаёт 141, и сенсор через раз молча становится «-1» (аудит флота: на
    # 8 нодах из 8 проверенных, -1 и число чередовались между соседними прогонами).
    local help
    help="$(_to 5 journalctl --help 2>/dev/null)"
    [[ "$help" == *--grep* ]] || return 1
    portscan_journal 15 -b -k
}

# journalctl -q -g возвращает 1 без строк, когда совпадений нет. Ошибка с диагностикой
# или обрыв после частичного вывода также могут вернуть 1: это уже не ноль событий.
# Предупреждение о файле, недописанном при жёсткой перезагрузке («…, ignoring file»), — не
# ошибка и не событие: раньше такая строка давала −1 вместо нуля и +1 к счёту.
portscan_journal() {
    local out n bad rc t="$1"; shift
    out="$(_to "$t" journalctl -q --no-pager "$@" -g '\[na portscan\]' 2>&1 | awk '
        /\[na portscan\]/ { n++; next }
        !/ignoring file/ && NF { bad++ }
        END { print n+0, bad+0 }')"; rc=$?
    read -r n bad <<<"$out"
    [[ "$rc" == 0 || ( "$rc" == 1 && "$n $bad" == "0 0" ) ]] || return 1
    echo "$n"
}

# cert_retired <path/to/fullchain> — серт acme.sh, снятый с renew. `acme.sh --remove`
# оставляет каталог с сертом на диске, но переименовывает <domain>.conf →
# <domain>.conf.removed: продлеваться он уже не будет, и его notAfter — гарантированная
# ложная тревога по домену, которого в проде нет (issue #39).
cert_retired() {
    local d; d="$(dirname "$1")"
    compgen -G "$d/*.conf" >/dev/null 2>&1 && return 1
    compgen -G "$d/*.conf.removed" >/dev/null 2>&1 && return 0
    return 1
}

# Пути сертов: LE, acme.sh, фасадный selfsteal-каталог (/opt/<стек>/certs/...) и
# NA_CERT_PATHS. Нестандартного /opt-каталога в v4.0 не было, и на selfsteal-ноде
# сенсор отдавал cert_min_days=-1 — молчал ровно там, где серт и надо стеречь (#39).
# v4.2: хранилище Caddy — в docker volume (панель/CDN-origin за Caddy) и у пакетного
# Caddy; плюс ssl_certificate из конфигов nginx (nginx_cert_paths).
NA_CERT_GLOBS='/etc/letsencrypt/live/*/fullchain.pem /root/.acme.sh/*/fullchain.cer /opt/*/certs/*/fullchain.cer /opt/*/certs/*/fullchain.pem /opt/*/certs/fullchain.cer /opt/*/certs/fullchain.pem'
NA_CERT_GLOBS+=' /var/lib/docker/volumes/*/_data/caddy/certificates/*/*/*.crt /var/lib/caddy/.local/share/caddy/certificates/*/*/*.crt'

# tls_listening — на :443/:8443 кто-то слушает? Если сертов при этом не нашли, сенсор
# не «чист», а слеп — это warn, а не info (issue #39).
tls_listening() {
    # awk дочитывает вход до конца (не grep -q: SIGPIPE под pipefail, см. portscan_log_lines)
    ss -tlnH 2>/dev/null | awk '$4 ~ /[:.](443|8443)$/{f=1} END{exit !f}'
}

# reboot_pending — в lib/common.sh (общий с шапкой меню install.sh).

# dynset_fill — заполненность наборов-лимитеров na_filter (SYN/UDP/SSH/ICMP/анти-скан/
# node-port/open). До v4.1.3 они создавались `meter` без timeout: записи не истекали, и на
# полном наборе (65535) новые клиенты на порт отсекались (аудит флота: 22 764 адреса за
# 32 дня). Берём ТОЛЬКО лимитеры по имени: nft помечает dynamic и сеты autoban/suspect
# (в них пишет правило), а timeout у тех — на каждой записи, не в объявлении. Старые
# meter на nft 1.0.6 — анонимные: в `-t list table` они есть только внутри правил
# (`meter NAME size N {`), содержимое отдаёт `nft list meter`.
# stdout: «имя<TAB>элементов<TAB>size<TAB>timeout(1|0)»; набор, который не уложился в
# таймаут (флуд — десятки тысяч записей), пропускается. rc=1 — таблицы нет.
NA_LIMITER_RE='^((syn|udp|osyn|oudp)[46](_[0-9]+)?|(ssh|sshs|spsyn)[46]|icmp[46]|na[46]|psc?[46])$'
_dyn_count() {   # _dyn_count set|meter <имя> → число записей; rc≠0 — не измерено
    local out
    out="$(_to 5 nft list "$1" inet na_filter "$2" 2>/dev/null)" || return 1
    # grep без совпадений возвращает 1, хотя чтение пустого набора удалось.
    # Отказ nft уже проверен выше, поэтому пустой набор даёт измеренные 0%.
    printf '%s\n' "$out" | sed -n '/elements = {/,/^[[:space:]]*}/p' \
        | { grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]+)?|[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}(/[0-9]+)?' || [[ $? == 1 ]]; } \
        | sort -u | awk 'END {print NR+0}'
}
dynset_fill() {
    local terse kind name size to n
    terse="$(_to 10 nft -t list table inet na_filter 2>/dev/null)" || return 1
    [[ -n "$terse" ]] || return 1
    while IFS=$'\t' read -r kind name size to; do
        [[ "$name" =~ $NA_LIMITER_RE && "$size" =~ ^[0-9]+$ ]] && (( size > 0 )) || continue
        n="$(_dyn_count "$kind" "$name")" && [[ "$n" =~ ^[0-9]+$ ]] || continue
        printf '%s\t%s\t%s\t%s\n' "$name" "$n" "$size" "$to"
    done < <(awk '
        /^[[:space:]]*set [A-Za-z0-9_]+ \{/ { name=$2; size=0; to=0; inset=1; next }
        inset && /^[[:space:]]*size [0-9]+/  { size=$2 }
        inset && /^[[:space:]]*timeout /     { to=1 }
        inset && /^[[:space:]]*}/            { print "set\t" name "\t" size "\t" to; seen[name]=1; inset=0; next }
        { while (match($0, /meter [A-Za-z0-9_]+ size [0-9]+/)) {
              split(substr($0, RSTART, RLENGTH), m, " ")
              if (!(m[2] in meters)) meters[m[2]] = m[4]
              $0 = substr($0, RSTART + RLENGTH)
          } }
        END { for (k in meters) if (!(k in seen)) print "meter\t" k "\t" meters[k] "\t0" }
    ' <<<"$terse")
}

# ─── v4.2: хелперы сенсоров по аудиту флота ──────────────────────────────────

# conf_val <файл> <КЛЮЧ> — значение из сохранённого conf модуля. save_conf пишет
# `: "${KEY:=v}"`; руками нередко правят в `: "${KEY=v}"` — понимаем обе идиомы,
# последняя строка выигрывает (как при source).
conf_val() {
    [[ -r "$1" ]] || return 0
    sed -nE 's/^[[:space:]]*:[[:space:]]+"\$\{'"$2"':?=([^}]*)\}"[[:space:]]*$/\1/p' "$1" 2>/dev/null | tail -1
}
# conf_has <файл> <КЛЮЧ> — ключ вообще записан (пустое значение — тоже значение: UDP_PORTS=)
conf_has() { grep -qE '^[[:space:]]*:[[:space:]]+"\$\{'"$2"':?=' "$1" 2>/dev/null; }
# mark_val <ключ> [файл] — значение из маркера protect (или указанного маркера)
mark_val() {
    awk -F= -v k="$1" '$1 == k { sub(/^[^=]*=/, ""); v = $0 } END { printf "%s", v }' \
        "${2:-$STATE_DIR/protect.installed}" 2>/dev/null
}
# csv_norm <список> — порты через запятую: только числа, по возрастанию, без повторов
# Метки синка и сейфти переживают сбои и ручные правки. Битая или будущая
# метка не даёт возраста, а нули слева не должны ломать арифметику Bash.
# Время — после чтения метки: синк, закончившийся по ходу отчёта, выглядел «меткой из будущего».
mark_age() {
    local stamp now
    stamp="$(na_int_file "$STATE_DIR/$1.last")"
    now="$(date +%s)"
    [[ -n "$stamp" ]] && (( stamp <= now )) || return 1
    echo "$(( now - stamp ))"
}
safety_armed() {
    systemctl is-active --quiet na-fw-safety.timer 2>/dev/null \
        || na_safety_pid "$STATE_DIR/na-fw-safety.pid" >/dev/null
}
csv_norm() { tr ', ' '\n\n' <<<"$1" | grep -E '^[0-9]+$' | sort -un | paste -sd, -; }
# окно дельт по-человечески: «45 с» / «12 мин» (а не «за 0 мин» при коротком окне)
# cs_live_scope — где РЕАЛЬНО действуют блок-листы CrowdSec, по живым правилам таблиц
# bouncer'а (маркер есть только после protect 4.2, а на части флота CrowdSec сужали до SSH
# руками): all — есть drop по набору без ограничения портом; ports:<список> — все такие
# правила с dport; none — правил нет вовсе (set-only без своих правил: решения никого не
# режут); rc=1 — таблиц bouncer'а нет.
cs_live_scope() {
    local t rules
    t="$( { nft -t list table ip crowdsec 2>/dev/null; nft -t list table ip6 crowdsec6 2>/dev/null; } )"
    [[ -n "$t" ]] || return 1
    rules="$(grep -E 'saddr @[A-Za-z0-9_.-]+ .*(drop|reject)' <<<"$t" || true)"
    if [[ -z "$rules" ]]; then echo none
    elif grep -qvE 'dport' <<<"$rules"; then echo all
    else echo "ports:$(grep -oE 'dport (\{[^}]*\}|[0-9]+)' <<<"$rules" | grep -oE '[0-9]+' | sort -un | paste -sd, -)"
    fi
}
dw_h() { if (( ${DW:-0} < 60 )); then echo "${DW:-0} с"; else echo "$(( DW / 60 )) мин"; fi; }

# Живая input-цепочка na_filter — читаем ОДИН раз (её смотрят несколько сенсоров).
NA_CHAIN=""; NA_CHAIN_READ=0
chain_load() {
    [[ "$NA_CHAIN_READ" == 1 ]] && return 0
    NA_CHAIN_READ=1
    NA_CHAIN="$(_to 10 nft list chain inet na_filter input 2>/dev/null)" || NA_CHAIN=""
    return 0
}
# Маркер отражает последний запуск protect. После правок nft он мог сообщать drop
# при живой accept, а старый node_port скрывал отсутствие порта в цепочке.
input_policy() {
    chain_load
    awk '$1=="type" && $3=="hook" && $4=="input" {
        for (i=1; i<NF; i++) if ($i=="policy" && $(i+1) ~ /^(drop|accept);?$/) {
            sub(/;$/, "", $(i+1)); print $(i+1); exit
        }
    }' <<<"$NA_CHAIN"
}
input_has_dport() {
    local port="$1" expr set
    while read -r expr; do
        case "$expr" in
            @*)
                set="${expr#@}"
                nft get element inet na_filter "$set" "{ $port }" >/dev/null 2>&1 && return 0 ;;
            *) awk -v p="$port" '
                { gsub(/[{},]/, " "); for (i=1;i<=NF;i++) {
                    if ($i ~ /^[0-9]+$/ && $i+0==p) found=1
                    if ($i ~ /^[0-9]+-[0-9]+$/ && split($i,a,"-")==2 && a[1]+0<=p && p<=a[2]+0) found=1
                } }
                END { exit !found }' <<<"$expr" && return 0 ;;
        esac
    done < <(sed 's/ comment ".*//' <<<"$NA_CHAIN" \
        | grep -oE '(^|[[:space:]])(tcp|th)[[:space:]]+dport[[:space:]]+(\{[^}]*\}|@[[:alnum:]_.-]+|[0-9]+(-[0-9]+)?)' \
        | sed -E 's/^[[:space:]]*(tcp|th)[[:space:]]+dport[[:space:]]+//')
    return 1
}
# Пересобранная вручную таблица могла потерять переход, хотя маркер остался.
# Наличие самой dnat_guard без jump в forward ничего не говорит о фильтрации DNAT.
dnat_guard_live() {
    local forward
    if forward="$(_to 10 nft list chain inet na_filter forward 2>/dev/null)"; then
        awk '{ sub(/ comment ".*/, ""); for (i=1;i<NF;i++) if ($i=="jump" && $(i+1) ~ /^dnat_guard;?$/) found=1 }
            END {print found+0}' <<<"$forward"
    elif _to 10 nft -t list table inet na_filter >/dev/null 2>&1; then
        echo 0
    else
        echo -1
    fi
}
# foreign_hook <input|forward> [drop] — чужие таблицы nft со своей цепочкой на этом хуке (с drop — только с
# policy drop): файрвол соседнего стека или самого оператора. Docker, CrowdSec и iptables-nft — не в счёт.
foreign_hook() {
    _to 10 nft -t list ruleset 2>/dev/null | awk -v hook="$1" -v pol="${2:-}" '
        $1 == "table" { t = $2 " " $3; skip = ($3 ~ /^(na_|crowdsec|docker)/ || ($2 ~ /^ip6?$/ && $3 ~ /^(nat|filter|raw|mangle|security)$/)); next }
        !skip && /hook / { for (i = 1; i < NF; i++) if ($i == "hook" && $(i + 1) == hook && (pol == "" || $0 ~ "policy " pol)) if (!s[t]++) l = l (l ? ", " : "") t }
        END { print l }'
}
# grub_pinned — пункт меню, на котором закреплён GRUB (GRUB_DEFAULT=saved + saved_entry); rc=1 — не закреплён
grub_pinned() {
    local d e
    d="$(cat /etc/default/grub /etc/default/grub.d/*.cfg 2>/dev/null | sed -nE "s/^[[:space:]]*GRUB_DEFAULT=[\"']?([^\"'#]*)[\"']?.*/\1/p" | tail -n 1)"
    [[ "$d" == saved ]] && command -v grub-editenv >/dev/null 2>&1 || return 1
    e="$(grub-editenv list 2>/dev/null | sed -n 's/^saved_entry=//p')"
    [[ -n "$e" ]] || return 1
    echo "$e"
}
# fw_live_ports tcp|udp — сервисные порты из ЖИВЫХ правил (то, что действует сейчас):
# per-port наборы cc4_<порт> (TCP: `meter cc4_443` на nft 1.0.6, `@cc4_443` на 1.1) и
# udp4_<порт> (UDP).
fw_live_ports() {
    local pre=cc4_; [[ "$1" == udp ]] && pre=udp4_
    chain_load
    grep -oE "(^|[^a-z0-9_])${pre}[0-9]+" <<<"$NA_CHAIN" | grep -oE '[0-9]+$' | sort -un | paste -sd, -
}
# fw_ports tcp|udp — порты для сенсоров. Таблица есть → живые правила (истина «сейчас»);
# нет → protect.conf → маркер. tcp_ports= в маркере пишется только прогоном protect и
# устаревает после ручной правки правил/conf (аудит флота: порты «мимо маркера»).
fw_ports() {
    local K=TCP_PORTS mk=tcp_ports
    [[ "$1" == udp ]] && { K=UDP_PORTS; mk=udp_ports; }
    chain_load
    if [[ -n "$NA_CHAIN" ]]; then fw_live_ports "$1"; return 0; fi
    local v; v="$(csv_norm "$(conf_val "$CONF_DIR/protect.conf" "$K")")"
    [[ -n "$v" ]] || v="$(csv_norm "$(mark_val "$mk")")"
    echo "$v"
}

# ─── CPU steal: окно + среднее с загрузки ────────────────────────────────────
# Секундный семпл на флоте прыгал 0↔8% между соседними прогонами: решение принималось по
# шуму. Окно 3 с + среднее с загрузки (/proc/stat копит steal с момента старта).
cpu_stat() { awk '/^cpu /{ t = 0; for (i = 2; i <= 9; i++) t += $i; printf "%.0f %.0f\n", $9, t; exit }' /proc/stat 2>/dev/null; }
cpu_steal_measure() {   # → «окно% с_загрузки%»
    local w="${1:-3}" s1 t1 s2 t2 win=0 boot=0
    read -r s1 t1 <<<"$(cpu_stat)"
    [[ "$s1" =~ ^[0-9]+$ && "$t1" =~ ^[0-9]+$ ]] || { echo "0 0"; return 1; }
    (( t1 > 0 )) && boot=$(( s1 * 100 / t1 ))
    sleep "$w"
    read -r s2 t2 <<<"$(cpu_stat)"
    if [[ "$s2" =~ ^[0-9]+$ && "$t2" =~ ^[0-9]+$ ]] && (( t2 > t1 && s2 >= s1 )); then
        win=$(( (s2 - s1) * 100 / (t2 - t1) ))
    fi
    echo "$win $boot"
}

# ─── Дельты счётчиков между запусками ────────────────────────────────────────
# UDP RcvbufErrors, softnet drop/squeeze, ListenOverflows, steal копятся с загрузки: на
# ноде с аптаймом в месяц одна давняя вспышка горела ▲ вечно, а свежий рост тонул в старом
# итоге (аудит флота: «UDP RcvbufErrors» на всех нодах при нулевом приросте). Каждый запуск
# оставляет снимок, следующий считает разницу, если загрузка та же и прошло ≥30 с; окно
# короче — копим от старого снимка, иначе частый опрос мониторинга не дал бы окна никогда.
# Это ЕДИНСТВЕННОЕ, что diagnose пишет на диск; не вышло (не root) — просто нет дельт.
NA_CNT_FILE="$STATE_DIR/diag-counters.last"
NA_DELTA_MIN_S=30
counters_now() {
    local bid ep u4 u6 sn lo st
    bid="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
    ep="$(date +%s)"
    u4="$(awk '/^Udp:/ { if (!h) { for (i = 2; i <= NF; i++) n[i] = $i; h = 1; next }
                        for (i = 2; i <= NF; i++) { if (n[i] == "RcvbufErrors") e = $i; if (n[i] == "InDatagrams") d = $i } }
               END { printf "%.0f %.0f", e, d }' /proc/net/snmp 2>/dev/null)"
    u6="$(awk '$1 == "Udp6RcvbufErrors" { e = $2 } $1 == "Udp6InDatagrams" { d = $2 }
               END { printf "%.0f %.0f", e, d }' /proc/net/snmp6 2>/dev/null)"
    # softnet_stat: строка на CPU, hex; 2-я колонка — dropped (backlog полон), 3-я — time_squeeze
    sn="$(awk 'function hx(s,  i, c, v) { v = 0; s = tolower(s)
                   for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)); if (!c) break; v = v * 16 + c - 1 }
                   return v }
               NF >= 3 { d += hx($2); q += hx($3) } END { printf "%.0f %.0f", d, q }' /proc/net/softnet_stat 2>/dev/null)"
    lo="$(awk '/^TcpExt:/ { if (!h) { for (i = 2; i <= NF; i++) n[i] = $i; h = 1; next }
                           for (i = 2; i <= NF; i++) { if (n[i] == "ListenOverflows") o = $i; if (n[i] == "ListenDrops") d = $i } }
               END { printf "%.0f %.0f", o, d }' /proc/net/netstat 2>/dev/null)"
    st="$(cpu_stat)"
    local ue ui ve vi sd sq lov ldr cs ct
    read -r ue ui <<<"$u4"; read -r ve vi <<<"$u6"; read -r sd sq <<<"$sn"
    read -r lov ldr <<<"$lo"; read -r cs ct <<<"$st"
    printf 'boot_id=%s\nepoch=%s\nudp_err=%s\nudp_in=%s\nsn_drop=%s\nsn_squeeze=%s\nlisten_ovf=%s\nlisten_drops=%s\nsteal=%s\ncpu_total=%s\n' \
        "$bid" "$ep" "$(( ${ue:-0} + ${ve:-0} ))" "$(( ${ui:-0} + ${vi:-0} ))" "${sd:-0}" "${sq:-0}" \
        "${lov:-0}" "${ldr:-0}" "${cs:-0}" "${ct:-0}"
}
# delta_load — глобальные C_* (с загрузки) и D_* (за окно DW секунд; −1 = окна нет).
NA_DELTA_DONE=0
DW=-1; D_UDPERR=-1; D_UDPIN=-1; D_SNDROP=-1; D_SQZ=-1; D_LOVF=-1; D_LDROP=-1; D_STEAL=-1
C_UDPERR=0; C_UDPIN=0; C_SNDROP=0; C_SQZ=0; C_LOVF=0; C_LDROP=0
delta_load() {
    [[ "$NA_DELTA_DONE" == 1 ]] && return 0
    NA_DELTA_DONE=1
    local now k v w keep=0
    # Старый снимок мог содержать epoch с ведущим нулём или переполнением.
    # При неверной метке интервала ещё нет, готовим новый снимок.
    local -A cur=() prev=()
    now="$(counters_now)"
    while IFS='=' read -r k v; do [[ -n "$k" ]] && cur[$k]="$v"; done <<<"$now"
    if [[ -r "$NA_CNT_FILE" ]]; then
        while IFS='=' read -r k v; do [[ -n "$k" ]] && prev[$k]="$v"; done < "$NA_CNT_FILE"
    fi
    C_UDPERR="${cur[udp_err]:-0}"; C_UDPIN="${cur[udp_in]:-0}"; C_SNDROP="${cur[sn_drop]:-0}"
    C_SQZ="${cur[sn_squeeze]:-0}"; C_LOVF="${cur[listen_ovf]:-0}"; C_LDROP="${cur[listen_drops]:-0}"
    if [[ -n "${cur[boot_id]:-}" && "${prev[boot_id]:-}" == "${cur[boot_id]}" \
          && "${prev[epoch]:-}" =~ ^[0-9]{1,15}$ && "${cur[epoch]:-}" =~ ^[0-9]{1,15}$ ]]; then
        w=$(( 10#${cur[epoch]} - 10#${prev[epoch]} ))
        if (( w >= NA_DELTA_MIN_S )); then
            DW="$w"
            _dl() { local a="${cur[$1]:-}" b="${prev[$1]:-}"; [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] && (( a >= b )) && echo $(( a - b )) || echo -1; }
            D_UDPERR="$(_dl udp_err)"; D_UDPIN="$(_dl udp_in)"; D_SNDROP="$(_dl sn_drop)"
            D_SQZ="$(_dl sn_squeeze)"; D_LOVF="$(_dl listen_ovf)"; D_LDROP="$(_dl listen_drops)"
            local ds dt; ds="$(_dl steal)"; dt="$(_dl cpu_total)"
            [[ "$ds" -ge 0 && "$dt" -gt 0 ]] && D_STEAL=$(( ds * 100 / dt ))
            unset -f _dl
        elif (( w >= 0 )); then
            keep=1
        fi
    fi
    if [[ "$keep" == 0 ]]; then
        { mkdir -p "$STATE_DIR" && printf '%s\n' "$now" > "$NA_CNT_FILE.tmp.$$" \
            && mv -f "$NA_CNT_FILE.tmp.$$" "$NA_CNT_FILE"; } 2>/dev/null || rm -f "$NA_CNT_FILE.tmp.$$" 2>/dev/null
    fi
    return 0
}

# ─── Слушатели и опубликованные порты ────────────────────────────────────────
NA_LT=""; NA_LU=""; NA_L_READ=0
listen_load() {
    [[ "$NA_L_READ" == 1 ]] && return 0
    NA_L_READ=1
    NA_LT="$(ss -Htlnp 2>/dev/null)"; NA_LU="$(ss -Hulnp 2>/dev/null)"
    return 0
}
# listen_rows tcp|udp — «адрес<TAB>порт<TAB>процесс» (адрес без [] и %iface).
# UDP: исходящие сокеты xray (UNCONN на случайном эфемерном порту — каждый UDP-запрос
# клиента через ноду) в `ss -ul` неотличимы от слушателей. Их десятки, и без фильтра они
# шли в «слушают публично» и в резерв эфемерных портов (проверено на нодах флота). Входящий
# UDP у xray — всегда явный порт из UDP_PORTS: UDP-сокет xray/rw-core в эфемерном диапазоне
# вне UDP_PORTS — исходящий, пропускаем.
NA_UDP_OK=""; NA_UDP_OK_READ=0
listen_rows() {
    listen_load
    local src="$NA_LT" lo=0 hi=0
    if [[ "$1" == udp ]]; then
        src="$NA_LU"
        if [[ "$NA_UDP_OK_READ" == 0 ]]; then NA_UDP_OK="$(fw_ports udp 2>/dev/null)"; NA_UDP_OK_READ=1; fi
        read -r lo hi <<<"$(val net.ipv4.ip_local_port_range)"
        [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || { lo=0; hi=0; }
    fi
    awk -v lo="$lo" -v hi="$hi" -v ok=",$NA_UDP_OK," '$1 == "LISTEN" || $1 == "UNCONN" {
        la = $4; p = la; sub(/.*:/, "", p); a = substr(la, 1, length(la) - length(p) - 1)
        sub(/%.*/, "", a); gsub(/[][]/, "", a)
        proc = "?"; if (match($0, /users:\(\("[^"]+"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
        if (p !~ /^[0-9]+$/) next
        if ($1 == "UNCONN" && hi > 0 && (proc == "xray" || proc == "rw-core") \
            && p + 0 >= lo + 0 && p + 0 <= hi + 0 && index(ok, "," p ",") == 0) next
        print a "\t" p "\t" proc
    }' <<<"$src"
}
# addr_public <адрес> — wildcard или глобальный (не loopback/link-local/частный/CGNAT)
addr_public() {
    case "$1" in
        "*"|0.0.0.0|::) return 0 ;;
        127.*|::1|::ffff:127.*|fe80:*|10.*|192.168.*|169.254.*|fc*|fd*) return 1 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 1 ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 1 ;;
    esac
    return 0
}
# dnat_ports — публичные порты, приходящие на ноду через DNAT (Docker `-p`, ручные relay):
# «порт/proto» через запятую. Такой трафик идёт хуком forward, мимо input-цепочки
# na_filter: strict его не закрывает, autoban/блоклисты/лимиты не действуют (аудит флота:
# Caddy панели за Docker, тенант на соседнем контейнере, ручные relay-DNAT).
dnat_ports() {
    {
        if command -v docker >/dev/null 2>&1; then
            docker ps --format '{{.Ports}}' 2>/dev/null | tr ',' '\n' \
              | sed -nE 's#^[[:space:]]*\[?([0-9a-fA-F:.]*)\]?:([0-9]+(-[0-9]+)?)->[0-9]+(-[0-9]+)?/(tcp|udp|sctp).*$#\1 \2/\5#p' \
              | awk '$1 !~ /^(127\.|::1$)/ { print $2 }'
        fi
        # -t: без содержимого наборов (у CrowdSec — десятки тысяч адресов)
        _to 10 nft -t list ruleset 2>/dev/null | awk '
            / dnat / {
                if ($0 ~ /ip6? daddr (127\.|::1)/) next
                if ($0 ~ /tcp dport/) proto = "tcp"; else if ($0 ~ /udp dport/) proto = "udp"; else next
                s = $0; sub(/.*(tcp|udp) dport /, "", s)
                if (s ~ /^\{/) {
                    sub(/^\{ */, "", s); sub(/ *\}.*/, "", s); n = split(s, a, / *, */)
                    for (i = 1; i <= n; i++) if (a[i] ~ /^[0-9]+(-[0-9]+)?$/) print a[i] "/" proto
                } else { sub(/ .*/, "", s); if (s ~ /^[0-9]+(-[0-9]+)?$/) print s "/" proto }
            }'
    } | sort -u | sort -t/ -k1,1n | paste -sd, -
}

# ─── CrowdSec ────────────────────────────────────────────────────────────────
# cs_decisions — «локальные CAPI/списки»: `-a` включает решения центрального API. Без
# него `cscli decisions list` показывает только локальные: на ноде с 25 тыс. адресов
# community-блоклиста отчёт печатал «1», а режет bouncer по всем. rc=1 — не измерено.
cs_decisions() {
    command -v cscli >/dev/null 2>&1 || return 1
    local out
    # --limit 0: по умолчанию cscli отдаёт 100 последних алертов — при потоке локальных
    # CAPI-алерты выпадали, и счёт CAPI (а с ним ▲ «режет все порты») занижался
    out="$(_to 15 cscli decisions list -a --limit 0 -o raw 2>/dev/null)" || return 1
    # строки данных начинаются с числового id (заголовок CSV — нет); 2-я колонка — origin
    awk -F, '$1 ~ /^[0-9]+$/ { s = tolower($2); if (s ~ /^(capi|lists)/) c++; else l++ }
             END { printf "%d %d\n", l, c }' <<<"$out"
}
# cs_acquis — источники логов CrowdSec из acquis.yaml / acquis.d: «тип[фильтр/пути]» по строке
cs_acquis() {
    local f
    for f in /etc/crowdsec/acquis.yaml /etc/crowdsec/acquis.d/*.yaml /etc/crowdsec/acquis.d/*.yml; do
        [[ -f "$f" ]] || continue
        awk '
            function flush() { if (src != "" || items != "") { if (src == "") src = "file"; print src "[" items "]" } src = ""; items = ""; lk = 0 }
            function add(v) { gsub(/["'\'']/, "", v); sub(/[[:space:]]+#.*/, "", v); sub(/^[[:space:]]+/, "", v); if (v != "") items = items (items == "" ? "" : ",") v }
            /^---/ { flush(); next }
            /^source:/ { v = $0; sub(/^source:[[:space:]]*/, "", v); gsub(/["'\'']/, "", v); src = v; lk = 0; next }
            # значение в строке (`filename: /var/log/x`, `filenames: [a, b]`) или списком ниже
            /^(filenames?|journalctl_filter|container_name|container_id):/ {
                v = $0; sub(/^[a-z_]+:[[:space:]]*/, "", v); gsub(/[][]/, "", v)
                lk = (v == ""); n = split(v, a, ","); for (i = 1; i <= n; i++) add(a[i]); next }
            /^[^[:space:]-]/ { lk = 0; next }
            lk && /^[[:space:]]*-[[:space:]]*/ { v = $0; sub(/^[[:space:]]*-[[:space:]]*/, "", v); add(v); next }
            END { flush() }' "$f"
    done | sort -u
}
# cs_allowlist — ЭФФЕКТИВНЫЙ allowlist CrowdSec: объединение ip/cidr всех парсеров
# s02-enrich с секцией whitelist (наш na-whitelist.yaml, хабовый whitelists, ручные
# файлы операторов). Сверять только наш файл — значит не видеть, что адрес прикрыт
# соседним, или считать прикрытым то, что из нашего файла выпало.
cs_parser_allowlist() {
    local f
    for f in /etc/crowdsec/parsers/s02-enrich/*.yaml /etc/crowdsec/parsers/s02-enrich/*.yml; do
        [[ -f "$f" ]] || continue
        awk '
            /^[^[:space:]#-]/ { inwl = ($1 == "whitelist:"); mode = 0; next }
            !inwl { next }
            /^[[:space:]]+(ip|cidr):/ {
                mode = 1; v = $0; sub(/^[^:]*:/, "", v)
                if (v ~ /\[/) { gsub(/[][ "'\'']/, "", v); n = split(v, a, ","); for (i = 1; i <= n; i++) if (a[i] != "") print a[i] }
                next }
            /^[[:space:]]+[A-Za-z_]+:/ { mode = 0; next }
            mode && /^[[:space:]]*-[[:space:]]*/ { v = $0; sub(/^[[:space:]]*-[[:space:]]*/, "", v); gsub(/["'\'']/, "", v); sub(/[[:space:]]*#.*/, "", v); if (v != "") print v }
        ' "$f"
    done | sort -u
}
# Нативные allowlists появились после парсеров s02-enrich. Берём строки полей JSON
# независимо от переноса строк, без обязательного jq на узле с одним CrowdSec.
cs_allowlist_field() {
    awk -v key="\"$1\"" '
        {
            while (match($0, /"([^"\\]|\\.)*"|[^[:space:]]/)) {
                token=substr($0,RSTART,RLENGTH); $0=substr($0,RSTART+RLENGTH)
                if (field && colon && token ~ /^"[^"\\]+"$/) print substr(token,2,length(token)-2)
                if (field && token==":") colon=1
                else { field=(token==key); colon=0 }
            }
        }'
}
CS_CREDS=/etc/crowdsec/local_api_credentials.yaml
cs_native_allowlist() {
    local lists name out
    command -v cscli >/dev/null 2>&1 || return 0
    # LAPI лежит — cscli повторяет запрос, пока не остановим: `--fast --json` шёл 11 с вместо одной
    # (агент остановлен, но LAPI на другой машине — спрашиваем: баунсер слушается её)
    systemctl is-active --quiet crowdsec 2>/dev/null \
        || { [[ -r "$CS_CREDS" ]] && ! grep -qE '^url:[[:space:]]*"?https?://(127\.|localhost|\[::1\])' "$CS_CREDS"; } || return 0
    lists="$(_to 3 cscli allowlists list -o json 2>/dev/null)" || return 0
    # адреса обычно уже в самом списке; старые версии отдают только имена
    out="$(cs_allowlist_field value <<<"$lists")"
    [[ -z "$out" ]] || { printf '%s\n' "$out"; return 0; }
    while IFS= read -r name; do
        [[ -n "$name" && "$name" != -* ]] || continue
        out="$(_to 3 cscli allowlists inspect "$name" -o json 2>/dev/null)" || continue
        cs_allowlist_field value <<<"$out"
    done < <(cs_allowlist_field name <<<"$lists" | sort -u)
}
# После auto-merge nft может показать a-b: если выделять отдельные адреса,
# середина выпадает из сверки, а IPv6-диапазон выглядит как два чужих адреса.
wl_elements() {
    awk '
        # comment "hub.example.net" и «# до 10.12» — не адреса, хотя точка в них есть
        { gsub(/comment[ \t]+"[^"]*"/, ""); sub(/#.*/, "") }
        /elements[[:space:]]*=/ { inside=1; sub(/^.*elements[[:space:]]*=[[:space:]]*\{/, "") }
        inside {
            if (index($0,"}")) { sub(/}.*/, ""); inside=0 }
            gsub(/,/, " ")
            for (i=1;i<=NF;i++) if ($i ~ /[:.]/) print $i
        }' | sort -u
}
wl_live() {
    _to 10 nft list set inet na_filter "$1" 2>/dev/null | wl_elements
}
wl_file() {
    awk -v name="$1" '
        { gsub(/comment[ \t]+"[^"]*"/, ""); sub(/#.*/, "") }
        $1=="set" && $2==name { inside=1 }
        inside {
            print
            depth+=gsub(/\{/,"{")-gsub(/\}/,"}")
            if (depth<=0) exit
        }
    ' "$2" | wl_elements
}
wl_config() {
    conf_val "$CONF_DIR/protect.conf" WHITELIST | tr ',[:space:]' '\n' \
        | awk -v fam="$1" '(fam==6 && /:/) || (fam==4 && !/:/ && /\./)' | sort -u
}
# Живой набор склеен auto-merge, а в конфиге и allowlist остаются исходные записи: сверяем не
# текст, а покрытие отрезками адресов — в обоих семействах.
wl_uncovered() {
    { printf '%s\n' "$2"; echo '--'; printf '%s\n' "$1"; } | sed -E '/:/{s#/128$##; b;}; s#/32$##' | v6_full_stream | awk "$WL_AWK_IPV4$WL_AWK_IPV6"'
        # сортировка вставками (записей — десятки) и склейка пересекающихся и соседних отрезков
        function merge(n, lo, hi, ml, mh, six,  i, j, a, b, k) {
            for (i = 2; i <= n; i++) {
                a = lo[i]; b = hi[i]
                for (j = i - 1; j >= 1 && lo[j] > a; j--) { lo[j + 1] = lo[j]; hi[j + 1] = hi[j] }
                lo[j + 1] = a; hi[j + 1] = b
            }
            k = 0
            for (i = 1; i <= n; i++) {
                if (k && lo[i] <= (six ? inc6(mh[k]) : mh[k] + 1)) { if (hi[i] > mh[k]) mh[k] = hi[i] }
                else { k++; ml[k] = lo[i]; mh[k] = hi[i] }
            }
            return k
        }
        $0 == "--" { sep = 1; next }
        $0 == ""   { next }
        !sep {
            if (rng($0)) { n4++; lo4[n4] = L; hi4[n4] = H }
            else if (rng6($0)) { n6++; lo6[n6] = L6; hi6[n6] = H6 }
            else exact[$0] = 1
            next
        }
        { chk[++c] = $0 }
        END {
            k4 = merge(n4, lo4, hi4, ml4, mh4, 0); k6 = merge(n6, lo6, hi6, ml6, mh6, 1)
            for (i = 1; i <= c; i++) {
                e = chk[i]; f = (e in exact)
                if (!f && rng(e)) { for (j = 1; j <= k4; j++) if (ml4[j] <= L && H <= mh4[j]) { f = 1; break } }
                else if (!f && rng6(e)) for (j = 1; j <= k6; j++) if (ml6[j] <= L6 && H6 <= mh6[j]) { f = 1; break }
                if (!f) print e
            }
        }'
}

# ─── Прочее ──────────────────────────────────────────────────────────────────
# fw_counters — ненулевые именованные счётчики na_filter (protect v4.2: c_synflood,
# c_portscan, c_autoban…): «имя=пакетов» через пробел. Лог ограничен по скорости, а
# счётчик — нет: это форензика, когда лог уже молчит.
fw_counters() {
    _to 5 nft list counters table inet na_filter 2>/dev/null | awk '
        /counter c_[A-Za-z0-9_]+ \{/ { n = $2; next }
        n != "" && /packets [0-9]+/ { for (i = 1; i < NF; i++) if ($i == "packets") p = $(i + 1); if (p + 0 > 0) printf "%s%s=%s", (o++ ? " " : ""), n, p; n = "" }'
}
# file_sha256 <файл>
file_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" 2>/dev/null | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
    fi
}
# xanmod_update — «пакет кандидат», если apt знает версию мета-пакета XanMod новее
# установленной И она из репозитория XanMod. По кэшу apt: сеть не трогаем. rc=1 — нет.
xanmod_update() {
    command -v apt-cache >/dev/null 2>&1 || return 1
    local pkg pol inst cand
    pkg="$(cat "$STATE_DIR/xanmod.pkg" 2>/dev/null)"
    if [[ -z "$pkg" ]] && command -v dpkg-query >/dev/null 2>&1; then
        pkg="$(dpkg-query -W -f='${Package} ${db:Status-Abbrev}\n' 'linux-xanmod*' 2>/dev/null \
               | awk '$2 ~ /^ii/ && $1 !~ /(image|headers)/ { print $1; exit }')"
    fi
    [[ "$pkg" =~ ^[a-z0-9.+-]+$ ]] || return 1
    pol="$(_to 10 apt-cache policy "$pkg" 2>/dev/null)" || return 1
    inst="$(awk '$1 == "Installed:" { print $2; exit }' <<<"$pol")"
    cand="$(awk '$1 == "Candidate:" { print $2; exit }' <<<"$pol")"
    [[ -n "$inst" && "$inst" != "(none)" && -n "$cand" && "$cand" != "(none)" && "$inst" != "$cand" ]] || return 1
    # источник кандидата: строки репозиториев под строкой его версии в «Version table»
    awk -v c="$cand" '
        /^ +(\*\*\* )?[^ ]+ [0-9]+$/ { v = $1; if (v == "***") v = $2; inv = (v == c); next }
        inv && /xanmod/ { f = 1 }
        END { exit !f }' <<<"$pol" || return 1
    echo "$pkg $cand"
}
# reboot_required_pkgs — /run/reboot-required: «why<TAB>пакеты». why: stock — только
# стоковые ядра при работающем XanMod (ребут ради них ничего не даст), other — иное.
reboot_required_pkgs() {
    [[ -f /run/reboot-required ]] || return 1
    local pk kr why=other
    pk="$(sort -u /run/reboot-required.pkgs 2>/dev/null | paste -sd' ' -)"
    kr="$(uname -r)"
    if [[ "${kr,,}" == *xanmod* && -n "$pk" ]] \
       && ! grep -qvE '^linux-(image|headers|modules|modules-extra)-[0-9].*$|^linux-(image|headers)-(amd64|generic|virtual|cloud-amd64)$' \
            <<<"$(tr ' ' '\n' <<<"$pk")" \
       && ! grep -qi xanmod <<<"$pk"; then
        why=stock
    fi
    printf '%s\t%s\n' "$why" "$pk"
}
# Пути сертов Caddy (docker volume и пакетный) и nginx ssl_certificate: на панели/
# CDN-origin серт живёт именно там, и сенсор сроков молчал (аудит флота).
nginx_cert_paths() {
    [[ -d /etc/nginx ]] || return 0
    local f p
    while IFS= read -r f; do
        while IFS= read -r p; do
            [[ -n "$p" && "$p" != *'$'* ]] || continue
            [[ "$p" == /* ]] || p="/etc/nginx/$p"
            printf '%s\n' "$p"
        done < <(sed -nE "s/^[[:space:]]*ssl_certificate[[:space:]]+[\"']?([^\"'; ]+)[\"']?[[:space:]]*;.*/\1/p" "$f" 2>/dev/null)
    done < <(find -L /etc/nginx -type f \( -path '*/sites-enabled/*' -o \( -name '*.conf' ! -path '*/sites-available/*' \) \) 2>/dev/null)
}
cert_candidates() {   # → «<x|g>\t<путь>»: x — явно задан (nginx, NA_CERT_PATHS), g — найден глобом
    local cf
    # shellcheck disable=SC2086  # глобы и NA_CERT_PATHS обязаны раскрыться
    for cf in ${NA_CERT_PATHS:-}; do [[ -f "$cf" ]] && printf 'x\t%s\n' "$cf"; done
    nginx_cert_paths | sed 's/^/x\t/'
    # shellcheck disable=SC2086
    for cf in $NA_CERT_GLOBS; do [[ -f "$cf" ]] && printf 'g\t%s\n' "$cf"; done
}
# cert_served <путь> — найденный глобом серт кто-то обслуживает или продлевает (rc=0).
# Глобы цепляют и брошенное: каталог letsencrypt/live после смены домена, серт в хранилище
# Caddy, который больше не поднимается, старый /opt/<стек>/certs. Их срок — не повод для ✘
# «клиенты получают ошибку TLS». Обслуживается = renewal-конфиг certbot/acme.sh, путь
# упомянут в conf acme.sh (--install-cert) или Caddyfile, лежит под mount работающего
# контейнера (volume Caddy, bind /opt/<стек>/certs) или это хранилище активного caddy.
CERT_MOUNTS=""; CERT_MOUNTS_DONE=0
cert_served() {
    local f="$1" d m
    case "$f" in
        /etc/letsencrypt/live/*)
            d="${f#/etc/letsencrypt/live/}"; d="${d%%/*}"
            [[ -f "/etc/letsencrypt/renewal/$d.conf" ]] && return 0 ;;
        /root/.acme.sh/*)
            compgen -G "$(dirname "$f")/*.conf" >/dev/null 2>&1 && return 0 ;;
    esac
    grep -lsF -- "$f" /root/.acme.sh/*/*.conf >/dev/null 2>&1 && return 0
    grep -sF -- "$f" /etc/caddy/Caddyfile >/dev/null 2>&1 && return 0
    if [[ "$CERT_MOUNTS_DONE" == 0 ]]; then
        CERT_MOUNTS_DONE=1
        if command -v docker >/dev/null 2>&1; then
            local ids; ids="$(_to 5 docker ps -q 2>/dev/null)" || ids=""
            # shellcheck disable=SC2086  # список id — нарочно словами
            [[ -n "$ids" ]] && CERT_MOUNTS="$(_to 5 docker inspect -f '{{range .Mounts}}{{println .Source}}{{end}}' $ids 2>/dev/null)" || true
        fi
    fi
    while IFS= read -r m; do
        [[ -n "$m" && ( "$f" == "$m" || "$f" == "${m%/}"/* ) ]] && return 0
    done <<<"$CERT_MOUNTS"
    [[ "$f" == /var/lib/caddy/* ]] && systemctl is-active --quiet caddy 2>/dev/null && return 0
    return 1
}
# cert_scan — ближайший к истечению серт: CERT_FOUND (0|1), CERT_MIN (дни, ≤0 = истёк или
# истекает в ближайшие сутки), CERT_MIN_F. Раньше −1 значил «не найдено», и просроченный
# серт (−10 дней) терялся: следующий живой (30) его «перекрывал».
# v4.2: серт в зоне тревоги (< 14 дн), найденный глобом, считается, только если его кто-то
# обслуживает (cert_served); иначе — «брошенный»: CERT_STALE (сколько), CERT_STALE_F/_D
# (ближайший). Старая копия, у которой есть живой серт на тот же CN, пропускается молча.
# NA_CERT_IGNORE='<глоб> …' — исключить пути совсем.
CERT_FOUND=0; CERT_MIN=-1; CERT_MIN_F=""; CERT_STALE=0; CERT_STALE_F=""; CERT_STALE_D=0
cert_scan() {
    CERT_FOUND=0; CERT_MIN=-1; CERT_MIN_F=""; CERT_STALE=0; CERT_STALE_F=""; CERT_STALE_D=0
    command -v openssl >/dev/null 2>&1 || return 1
    local src cf out cend cn cends now df d ig i skip
    local -a P=() S=() D=() C=()
    local -A OKCN=()
    local -a IGN=()
    read -ra IGN <<<"${NA_CERT_IGNORE:-}"
    now="$(date +%s)"
    while IFS=$'\t' read -r src cf; do
        [[ -f "$cf" ]] || continue
        skip=0
        # глоб — шаблон сравнения, а не путь: раскрытие в `for` дало бы имя каталога
        for ig in ${IGN[@]+"${IGN[@]}"}; do
            # shellcheck disable=SC2053  # правая часть — нарочно шаблон
            [[ "$cf" == $ig ]] && { skip=1; break; }
        done
        [[ "$skip" == 1 ]] && continue
        [[ "$src" == g ]] && cert_retired "$cf" && continue
        # certificates/local/ в хранилище Caddy — серты ВСТРОЕННОГО CA (`tls internal`, сайты
        # на localhost/IP): живут 12 ч и перевыпускаются самим Caddy за треть срока, то есть
        # ВСЕГДА «истекают в ближайшие сутки». На панели с catch-all `tls internal` это был
        # вечный ✘ «renewal сломан?» и cert_min_days=0 в мониторинге (без активного Caddy — ▲
        # «брошенный»). Публичным TLS они не являются; явно заданный путь смотрим как есть.
        [[ "$src" == g && "$cf" == */caddy/certificates/local/* ]] && continue
        out="$(openssl x509 -noout -enddate -subject -nameopt RFC2253 -in "$cf" 2>/dev/null)"
        cend="$(sed -n 's/^notAfter=//p' <<<"$out")"; [[ -n "$cend" ]] || continue
        cn="$(sed -nE 's/^subject=.*CN=([^,]+).*/\1/p' <<<"$out")"
        cends="$(date -d "$cend" +%s 2>/dev/null)" || continue; [[ "$cends" =~ ^[0-9]+$ ]] || continue
        df=$(( cends - now ))
        if (( df >= 0 )); then d=$(( df / 86400 )); else d=$(( -((-df + 86399) / 86400) )); fi
        P+=("$cf"); S+=("$src"); D+=("$d"); C+=("$cn")
        [[ -n "$cn" ]] && (( d >= 14 )) && OKCN[$cn]=1
    done < <(cert_candidates | awk -F'\t' '!seen[$2]++')
    for i in "${!P[@]}"; do
        d="${D[$i]}"; cf="${P[$i]}"
        if (( d < 14 )); then
            # Совпадение CN помогает отсеять копии из глоба. Для явно заданного пути
            # живой сертификат с тем же CN не доказывает, что сервис его загрузил.
            [[ "${S[$i]}" == g && -n "${C[$i]}" && -n "${OKCN[${C[$i]}]:-}" ]] && continue
            if [[ "${S[$i]}" == g ]] && ! cert_served "$cf"; then
                if [[ "$CERT_STALE" == 0 ]] || (( d < CERT_STALE_D )); then CERT_STALE_D="$d"; CERT_STALE_F="$cf"; fi
                CERT_STALE=$(( CERT_STALE + 1 ))
                continue
            fi
        fi
        if [[ "$CERT_FOUND" == 0 ]] || (( d < CERT_MIN )); then CERT_MIN="$d"; CERT_MIN_F="$cf"; fi
        CERT_FOUND=1
    done
    return 0
}
# docker_nocap — работающие контейнеры с json-file БЕЗ max-size: их лог растёт без предела
# (daemon.json log-opts в inspect уже подмешаны — пусто значит «капа нет»)
docker_nocap() {
    command -v docker >/dev/null 2>&1 || return 0
    local ids; ids="$(docker ps -q 2>/dev/null)"; [[ -n "$ids" ]] || return 0
    # shellcheck disable=SC2086  # список id — нарочно словами
    docker inspect -f '{{.Name}} {{.HostConfig.LogConfig.Type}} {{index .HostConfig.LogConfig.Config "max-size"}}' $ids 2>/dev/null \
        | awk '($2 == "json-file" || $2 == "") && ($3 == "" || $3 == "<no") { sub(/^\//, "", $1); print $1 }'
}
# portscan_24h — «строк [na portscan] всего_строк» в журнале за сутки ПО ВСЕМ загрузкам
# (_TRANSPORT=kernel = `-k` без неявного `-b`: после ребута «за загрузку» — это часы).
# всего = −1, если не уложились в таймаут. rc=1 — не измерено.
portscan_24h() {
    command -v journalctl >/dev/null 2>&1 || return 1
    local help n tot
    help="$(_to 5 journalctl --help 2>/dev/null)"
    [[ "$help" == *--grep* ]] || return 1
    n="$(portscan_journal 10 --since -24h _TRANSPORT=kernel)" || return 1
    tot="$(_to 10 journalctl -q --no-pager --since -24h -o cat 2>/dev/null | awk 'END {print NR+0}')" || tot=-1
    echo "$n $tot"
}
# journal_volatile — журнал только в RAM (/run/log/journal, нет /var/log/journal)
journal_volatile() { [[ -d /run/log/journal && ! -d /var/log/journal ]]; }
# sock_tier — «sock_max sock_def» от RAM, как ставит optimize (маркер; нет — тот же расчёт):
# tier1 (≤1.2G) получает 16M, и порог 32M давал ложный ▲ на каждой маленькой ноде.
sock_tier() {
    local f="$STATE_DIR/optimize.installed" mx df mb
    mx="$(mark_val sock_max "$f")"; df="$(mark_val sock_def "$f")"
    if [[ "$mx" =~ ^[0-9]+$ && "$df" =~ ^[0-9]+$ ]]; then echo "$mx $df"; return 0; fi
    mb="$(awk '/^MemTotal:/{ printf "%d", $2 / 1024 }' /proc/meminfo 2>/dev/null)"; [[ "$mb" =~ ^[0-9]+$ ]] || mb=4096
    if   (( mb <= 1200 )); then echo "16777216 524288"
    elif (( mb <= 2500 )); then echo "33554432 1048576"
    elif (( mb <= 8500 )); then echo "67108864 2097152"
    else                        echo "134217728 2097152"; fi
}
# port_in_list <порт> <список «a,b-c»> — порт покрыт списком (числом или диапазоном)?
port_in_list() {
    local p="$1" t
    for t in ${2//,/ }; do
        [[ "$t" =~ ^[0-9]+(-[0-9]+)?$ ]] || continue
        if [[ "$t" == *-* ]]; then (( p >= ${t%-*} && p <= ${t#*-} )) && return 0
        elif (( p == t )); then return 0; fi
    done
    return 1
}
# node_eph_unreserved — порты ноды (xray/rw-core/rw-node, включая 127.0.0.1) внутри
# ip_local_port_range и вне ip_local_reserved_ports: «порт(процесс)» через пробел.
node_eph_unreserved() {
    local lo hi resv a p pr out=""
    read -r lo hi <<<"$(val net.ipv4.ip_local_port_range)"
    [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || return 0
    resv="$(val net.ipv4.ip_local_reserved_ports)"
    while IFS=$'\t' read -r a p pr; do
        [[ "$p" =~ ^[0-9]+$ ]] && (( p >= lo && p <= hi )) || continue
        port_in_list "$p" "$resv" && continue
        [[ " $out " == *" $p($pr) "* ]] || out+="${out:+ }$p($pr)"
    done < <({ listen_rows tcp | while IFS=$'\t' read -r a p pr; do addr_public "$a" && printf '%s\t%s\t%s\n' "$a" "$p" "$pr"; done
               { listen_rows tcp; listen_rows udp; } | awk -F'\t' '$3 == "xray" || $3 == "rw-core" || $3 == "rw-node"'; } | sort -u -t$'\t' -k2,3)
    echo "$out"
}

# ─── JSON-режим (для флот-мониторинга: Zabbix/Prometheus/SSH-поллинг) ─────────
# `diagnose.sh --json` печатает один машинно-читаемый объект и выходит. Read-only.
# Sysctl показывает настройку по умолчанию. После смены её значения интерфейс
# может ещё жить со старым qdisc, а у mq планировщик виден на очередях.
qdisc_live() {
    [[ -n "$1" ]] && command -v tc >/dev/null 2>&1 || return 0
    local out
    out="$(tc qdisc show dev "$1" 2>/dev/null)" || return 0
    awk '
        $1=="qdisc" && $4=="root" { root=$2; parent=$3; next }
        $1=="qdisc" && $4=="parent" && !seen[$2,$5]++ { child[++n]=$2; link[n]=$5 }
        END {
            if (root=="mq") {
                if (parent=="0:") parent=":"
                for (i=1;i<=n;i++)
                    if (index(link[i],parent)==1 && !used[child[i]]++) list=list (list ? "," : "") child[i]
            }
            print (list ? list : root)
        }' <<<"$out"
}
# qdisc_foreign <интерфейс> — корневой планировщик поставлен явно (handle не 0:), а не ядром по
# умолчанию: свой htb/cake оператора default_qdisc не касается, и «встанет после ребута» — неправда
qdisc_foreign() {
    tc qdisc show dev "$1" 2>/dev/null | awk '$1=="qdisc" && $4=="root" { h=$3 } END { exit !(h != "" && h != "0:") }'
}
nic_driver() {
    [[ -n "$1" ]] || return 0
    local out
    if out="$(ethtool -i "$1" 2>/dev/null)"; then
        awk '/^driver:/{print $2}' <<<"$out"
    elif out="$(readlink "/sys/class/net/$1/device/driver" 2>/dev/null)"; then
        printf '%s\n' "${out##*/}"
    fi
}
nic_offloads() {
    [[ -n "$1" ]] || return 0
    ethtool -k "$1" 2>/dev/null | awk '$1 ~ /^(generic-receive-offload|tcp-segmentation-offload|generic-segmentation-offload):$/ { print $1$2 }'
}
nic_tso() {
    awk -F: '$1=="tcp-segmentation-offload" && $2 ~ /^(on|off)$/ {print $2}'
}

# После ребута исчезают и TX-зависания, и OOM из выборки текущей загрузки.
# Фильтр транспорта читает ядро всех загрузок, как и для прежнего датчика OOM.
kernel_events_24h() {
    _to 15 journalctl -q --no-pager --since '-24h' _TRANSPORT=kernel 2>/dev/null | awk -v fast="$NA_FAST" '
        { line=tolower($0) }
        line ~ /out of memory|oom-killer|soft lockup|hung task/ { oom++ }
        !fast && line ~ /netdev watchdog|transmit queue .* timed out/ { tx++ }
        END {print oom+0, (fast ? -1 : tx+0)}'
}
# Прошивку грузят на старте, а журнал ядра с логом скана бывает в сотни мегабайт: читаем потоком
# и только начало загрузки (awk выходит — journalctl получает SIGPIPE, это не ошибка).
nic_firmware_missing() {
    { _to 10 journalctl -q --no-pager -k -b 2>/dev/null || true; } | awk '
        NR > 20000 { exit }
        tolower($0) ~ /firmware: failed to load|unable to load firmware|direct firmware load for .* failed/ {
            for (i = 1; i <= NF; i++) {
                f = $i; gsub(/^[^[:alnum:]]+|[^[:alnum:]]+$/, "", f)
                if (f ~ /^([^\/]+\/)*(rtl_nic|bnx2x?|tigon|tg3|ice|qed)[\/_]/) print f
            }
        }' | sort -u
}

# После прерванного postinst пакет может числиться установленным, хотя настройка
# не завершилась. В выводе аудита один пакет бывает в нескольких разделах.
dpkg_audit_packages() {
    local out
    command -v dpkg >/dev/null 2>&1 || return 1
    out="$(LC_ALL=C dpkg --audit 2>/dev/null)" || return 1
    awk '/^[[:space:]]/ && $1 ~ /^[a-z0-9][a-z0-9+.-]+(:[a-z0-9-]+)?$/ && !seen[$1]++ {print $1}' <<<"$out"
}

emit_json() {
    local kern xanmod virt cc qd ctmax ctcnt ctpct uln minsnd mtuprobe collapsed
    local fw fwm ab4 ab6 susp bl4 bl6 fl4 fl6 crowd ctg syndeg safety rebootn
    local steal out rtx rtxpct
    local nav host up load1 mempct wi wanrx wantx ip6def udperr
    local driver tso qlive tx24 dpkg_broken
    local rnst rnrc rnse fsa bla certd certf npd npfw
    local mcpi jsp psl psist wdc csd tcpp wl_live wl_conf tmpv
    local dsf dsfn dsnt _dn _dc _ds _dt
    local stealb csl csc wdcs wl_all csal dnp dng xmu cfound ps24 pst psh csscope
    kern="$(uname -r)"; [[ "${kern,,}" == *xanmod* ]] && xanmod=true || xanmod=false
    virt="$(detect_virt)"
    cc="$(val net.ipv4.tcp_congestion_control)"; qd="$(val net.core.default_qdisc)"
    ctmax="$(val net.netfilter.nf_conntrack_max)"; ctmax="${ctmax:-0}"
    ctcnt="$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)"
    # пусто — модуль conntrack не загружен (0), не число — источник сломан (−1): пустой таблицей это не назвать
    [[ "${ctmax:-0}" =~ ^(0|[1-9][0-9]*)$ ]] || ctmax=-1; [[ "${ctcnt:-0}" =~ ^(0|[1-9][0-9]*)$ ]] || ctcnt=-1
    ctmax="${ctmax:-0}"; ctcnt="${ctcnt:-0}"; ctpct=0
    if (( ctmax < 0 || ctcnt < 0 )); then ctpct=-1; elif (( ctmax > 0 )); then ctpct=$(( ctcnt * 100 / ctmax )); fi
    uln="$(ulimit -n 2>/dev/null || echo 0)"; [[ "$uln" =~ ^[0-9]+$ ]] || uln=0   # RLIMIT=infinity → "unlimited" сломал бы JSON-число
    minsnd="$(val net.ipv4.tcp_min_snd_mss)"; minsnd="${minsnd:-0}"
    mtuprobe="$(val net.ipv4.tcp_mtu_probing)"; mtuprobe="${mtuprobe:-0}"
    # только established: отмирающие сокеты (TIME-WAIT и пр.) давали ложный «коллапс»;
    # только поле mss: (send-MSS), а не rcvmss:/advmss: — см. секцию MSS отчёта
    collapsed="$(ss -tin state established 2>/dev/null | grep -oE '[[:space:]]mss:[0-9]+' | awk -F: '$2>0 && $2<256{c++} END{print c+0}')"
    # CPU steal: окно 3 с + среднее с загрузки (секундный семпл был шумом)
    steal=0; stealb=0
    [[ -r /proc/stat ]] && read -r steal stealb <<<"$(cpu_steal_measure "$( [[ "$NA_FAST" == 1 ]] && echo 1 || echo 3)")"
    [[ "$steal" =~ ^[0-9]+$ ]] || steal=0; [[ "$stealb" =~ ^[0-9]+$ ]] || stealb=0
    # дельты счётчиков к прошлому запуску (diag-counters.last)
    delta_load
    out=0; rtx=0; rtxpct=0
    if [[ -r /proc/net/snmp ]]; then
        eval "$(awk '/^Tcp:/{ if(!h){for(i=2;i<=NF;i++)nm[i]=$i;h=1;next} for(i=2;i<=NF;i++){if(nm[i]=="OutSegs")print "out="$i;if(nm[i]=="RetransSegs")print "rtx="$i} }' /proc/net/snmp 2>/dev/null)"
        out="${out:-0}"; rtx="${rtx:-0}"; [[ "$out" -gt 0 ]] && rtxpct=$(( rtx * 100 / out ))
    fi
    nft -t list table inet na_filter >/dev/null 2>&1 && fw=true || fw=false
    # режим файрвола из маркера protect (strict|open|skip; пусто = protect не гонялся
    # или старая версия без fw_mode) — панель отличает осознанный skip/open от «защиты нет»
    fwm="$(awk -F= '/^fw_mode=/{print $2}' "$STATE_DIR/protect.installed" 2>/dev/null)"; fwm="${fwm:-}"
    # Считаем АДРЕСА, а не строки вывода nft: в заголовке динамического набора всегда
    # есть `flags dynamic,timeout` → `grep -c timeout` давал «1» на пустом наборе и +1
    # (с 'expires' — +2) на непустом, и этот ряд уезжал прямо в Zabbix/Prometheus
    # («autoban > 0» горел вечно). Общий хелпер — в lib/common.sh (issue #32/#36).
    ab4="$(nft_set_count inet na_filter autoban_v4)"
    ab6="$(nft_set_count inet na_filter autoban_v6)"
    susp="$(nft_set_count inet na_filter suspect_v4)"
    bl4="$(nft_set_count inet na_filter blocklist_v4)"
    bl6="$(nft_set_count inet na_filter blocklist_v6)"
    fl4="$(nft_set_count inet na_filter na_fleet_v4)"
    fl6="$(nft_set_count inet na_filter na_fleet_v6)"
    command -v cscli >/dev/null 2>&1 && { systemctl is-active --quiet crowdsec && crowd=true || crowd=false; } || crowd=false
    if nft list table inet na_ctguard >/dev/null 2>&1; then
        local enf; enf="$(awk -F= '/^NA_CTG_ENFORCE/{print $2}' /etc/node-accelerator/ctguard.conf 2>/dev/null)"
        [[ "${enf:-0}" == 1 ]] && ctg=enforce || ctg=observe
    else ctg=off; fi
    [[ -f "$STATE_DIR/.synproxy-degraded" ]] && syndeg=true || syndeg=false
    safety_armed && safety=true || safety=false
    rebootn=false; reboot_pending && rebootn=true

    # ── na-panel extras: identity, нагрузка, WAN-счётчики, стек ноды, свежесть, серты ──
    nav="${NA_VERSION:-?}"
    host="$(hostname 2>/dev/null || echo '?')"
    up="$(awk '{printf "%d",$1}' /proc/uptime 2>/dev/null)"; up="${up:-0}"
    load1="$(awk '{print $1+0}' /proc/loadavg 2>/dev/null)"; load1="${load1:-0}"
    mempct="$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{if(t>0)printf "%d",(t-a)*100/t; else print 0}' /proc/meminfo 2>/dev/null)"; mempct="${mempct:-0}"
    wi="$(default_iface)"; wi="${wi:-}"
    driver="$(nic_driver "$wi")"
    tso="$(nic_offloads "$wi" | nic_tso)"
    qlive="$(qdisc_live "$wi")"
    tx24=-1
    if [[ "$NA_FAST" != 1 ]] && tmpv="$(kernel_events_24h)"; then tx24="${tmpv##* }"; fi
    dpkg_broken="$(dpkg_audit_packages | awk 'END {print NR+0}')" || dpkg_broken=-1
    wanrx=0; wantx=0
    if [[ -n "$wi" ]]; then
        wanrx="$(cat "/sys/class/net/$wi/statistics/rx_bytes" 2>/dev/null || echo 0)"
        wantx="$(cat "/sys/class/net/$wi/statistics/tx_bytes" 2>/dev/null || echo 0)"
    fi
    [[ "$wanrx" =~ ^[0-9]+$ ]] || wanrx=0; [[ "$wantx" =~ ^[0-9]+$ ]] || wantx=0
    [[ -n "$(ip -6 route show default 2>/dev/null)" ]] && ip6def=true || ip6def=false
    udperr="$(awk '/^Udp:/{if(!h){for(i=2;i<=NF;i++)n[i]=$i;h=1;next} for(i=2;i<=NF;i++) if(n[i]=="RcvbufErrors") print $i}' /proc/net/snmp 2>/dev/null)"
    udperr="${udperr:-0}"; [[ "$udperr" =~ ^[0-9]+$ ]] || udperr=0
    # remnanode (Remnawave node-контейнер) — статус/рестарты/SPAWN_ERROR за час. Read-only.
    rnst="no-docker"; rnrc=0; rnse=0
    if command -v docker >/dev/null 2>&1; then
        # `docker inspect -f` по несуществующему контейнеру (29.x) печатает в stdout
        # ПУСТУЮ строку и только потом падает: идиома `… || echo absent` давала
        # "\nabsent" — статус не совпадал с absent, а сырой перевод строки ломал ВЕСЬ
        # JSON-документ (issue #27). Не смешиваем stdout с кодом возврата.
        rnst="$(docker inspect -f '{{.State.Status}}' "$NA_NODE_CONTAINER" 2>/dev/null | tr -d '[:space:]')"
        [[ -n "$rnst" ]] || rnst=absent
        rnrc="$(docker inspect -f '{{.RestartCount}}' "$NA_NODE_CONTAINER" 2>/dev/null | tr -d '[:space:]')"
        [[ "$rnrc" =~ ^[0-9]+$ ]] || rnrc=0
        if [[ "$rnst" != "absent" ]]; then
            rnse="$(docker logs --since 1h "$NA_NODE_CONTAINER" 2>&1 | grep -c 'SPAWN_ERROR' || true)"; [[ "$rnse" =~ ^[0-9]+$ ]] || rnse=0
        fi
    fi
    # порт node-агента: факт (детект с ноды) vs заложенный в файрвол — рассинхрон
    # (миграция агента 2222→3000 при strict) панель видит как «нода недоступна»
    npd="$(detect_node_port || true)"
    npfw="$(awk -F= '/^node_port=/{print $2}' "$STATE_DIR/protect.installed" 2>/dev/null)"; npfw="${npfw:-}"
    # сейфти УЖЕ срабатывал (−1 = не срабатывал): значение ≥0 = таблица снята и
    # автозагрузка выключена, т.е. защиты СЕЙЧАС нет до повторного прогона protect
    sfa="$(mark_age safety-fired)" || sfa=-1
    # файл есть, а метка битая: −1 читался бы как «не срабатывал»
    [[ "$sfa" == -1 && -f "$STATE_DIR/safety-fired.last" ]] && sfa=0
    # переживут ли правила ребут (na-firewall.service в автозагрузке)
    fwboot=0
    systemctl is-enabled --quiet na-firewall.service 2>/dev/null && fwboot=1
    # свежесть последнего УСПЕШНОГО синка (−1 = штампа нет / модуль не активен)
    fsa="$(mark_age fleet-sync)" || fsa=-1
    bla="$(mark_age blocklist)" || bla=-1
    # ближайший к истечению серт. cert_min_days = −1 и cert_found=false — не нашли/нет
    # openssl; при cert_found=true значение может быть ≤0 (истёк). NA_CERT_PATHS — доп.
    # пути через пробел; используются только в [ -f ] и openssl (без eval).
    cert_scan || true
    certd="$CERT_MIN"; certf="$CERT_MIN_F"; cfound=false
    [[ "$CERT_FOUND" == 1 ]] && cfound=true || certd=-1

    # ── v4.1: метрики, которых мониторингу не хватало ──────────────────────────
    # max_conn_per_ip: по тому же срезу, что и правило `ct count` (−1 = мерить не по чему)
    mcpi=-1
    # порты — из живых правил (маркер устаревает после ручных правок), затем conf/маркер
    tcpp="$(fw_ports tcp)"
    if [[ -n "${tcpp:-}" ]]; then
        tmpv="$(conn_per_ip_max "$tcpp")" && [[ "$tmpv" =~ ^[0-9]+$ ]] && mcpi="$tmpv"
    fi
    # глубина журнала и объём лога анти-скана (−1 = не измерено)
    jsp=-1; tmpv="$(journal_span_h)" && [[ "$tmpv" =~ ^[0-9]+$ ]] && jsp="$tmpv"
    # --fast: проходы по журналу пропускаются (−1 = не измерено) — для частого опроса
    psl=-1; [[ "$NA_FAST" == 1 ]] || { tmpv="$(portscan_log_lines)" && [[ "$tmpv" =~ ^[0-9]+$ ]] && psl="$tmpv"; }
    # за сутки по всем загрузкам + доля от всех строк журнала за сутки (−1 = не измерено)
    ps24=-1; psh=-1
    if [[ "$NA_FAST" != 1 ]] && tmpv="$(portscan_24h)"; then
        read -r ps24 pst <<<"$tmpv"
        [[ "$pst" =~ ^[0-9]+$ ]] && (( pst > 0 )) && psh=$(( ps24 * 100 / pst ))
    fi
    psist="$(psi_state)"; psist="${psist:-unknown}"
    # whitelist_drift_conf: адреса живого whitelist_v4, которых НЕТ в WHITELIST= из
    # protect.conf — они не переживут ре-ран protect (−1 = conf нет, сверять не с чем)
    wdc=-1
    if [[ -f "$CONF_DIR/protect.conf" ]]; then
        wl_live="$(wl_live whitelist_v4; wl_live whitelist_v6)"
        wl_conf="$(wl_config 4; wl_config 6)"
        # покрытием, а не текстом: живой набор склеен auto-merge (см. wl_uncovered)
        wdc="$(wl_uncovered "$wl_live" "$wl_conf" | awk 'NF { n++ } END {print n+0}')"
        [[ "$wdc" =~ ^[0-9]+$ ]] || wdc=-1
    fi
    # сохранённый conf пиннит дефолты той версии, при которой ноду настраивали
    csd="$( { conf_stale_defaults "$CONF_DIR/protect.conf"; conf_stale_defaults "$CONF_DIR/optimize.conf"; } 2>/dev/null | grep -c .)"
    [[ "$csd" =~ ^[0-9]+$ ]] || csd=0

    # Диск, inodes и лог-флуд: в человекочитаемом выводе они были, а во флот-мониторинге —
    # нет, поэтому самая частая авария (диск под завязку от нертотируемого лога) была не
    # видна снаружи вообще, пока нода не замолкала.
    dsp="$(df -P / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5);print $5}')"; [[ "$dsp" =~ ^[0-9]+$ ]] || dsp=0
    din="$(df -Pi / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5);print $5}')"; [[ "$din" =~ ^[0-9]+$ ]] || din=0
    logmax="$(find /var/log -xdev -type f -printf '%s\n' 2>/dev/null | sort -rn | head -1)"; [[ "$logmax" =~ ^[0-9]+$ ]] || logmax=0
    dklogmax="$(find /var/lib/docker/containers -xdev -type f -name '*-json.log' -printf '%s\n' 2>/dev/null | sort -rn | head -1)"
    [[ "$dklogmax" =~ ^[0-9]+$ ]] || dklogmax=0
    lrt=0; systemctl is-active --quiet na-logrotate.timer 2>/dev/null && lrt=1
    # Таймер ≠ станса: маски, отданные чужим стансам, тулкит не ротирует, а таймер при
    # этом активен (issue #40). owned/ceded пишет optimize; пусто = станс/уступок нет.
    lro="$(paste -sd' ' "$STATE_DIR/logrotate.owned" 2>/dev/null || true)"; lro="${lro:-}"
    lrc="$(cut -f1 "$STATE_DIR/logrotate.ceded" 2>/dev/null | paste -sd' ' - || true)"; lrc="${lrc:-}"
    lrcn="$(awk -F'\t' '$3=="none"' "$STATE_DIR/logrotate.ceded" 2>/dev/null | grep -c .)"; [[ "$lrcn" =~ ^[0-9]+$ ]] || lrcn=0
    lro="$(json_escape "$lro")"; lrc="$(json_escape "$lrc")"
    # v4.1.3: заполненность наборов-лимитеров (−1 = таблицы нет) и сколько из них без
    # timeout (наследие ≤4.1.2: такие копят адреса до ребута и на 100% режут новых)
    dsf=-1; dsfn=""; dsnt=0
    while IFS=$'\t' read -r _dn _dc _ds _dt; do
        [[ -n "$_dn" ]] || continue
        (( _dc * 100 / _ds > dsf )) && { dsf=$(( _dc * 100 / _ds )); dsfn="$_dn"; }
        [[ "$_dt" == "0" ]] && dsnt=$((dsnt+1))
    done < <(dynset_fill 2>/dev/null)
    dsfn="$(json_escape "$dsfn")"

    # v4.2: CrowdSec по источникам решений (−1 = нет cscli / не ответил) и область действия
    csl=-1; csc=-1
    if [[ "$NA_FAST" != 1 ]] && tmpv="$(cs_decisions)"; then read -r csl csc <<<"$tmpv"; fi
    [[ "$csl" =~ ^-?[0-9]+$ ]] || csl=-1; [[ "$csc" =~ ^-?[0-9]+$ ]] || csc=-1
    csscope="$(cs_live_scope 2>/dev/null || mark_val crowdsec_scope)"
    # живой whitelist, не прикрытый ЭФФЕКТИВНЫМ allowlist CrowdSec (−1 = сверять не с чем):
    # такой адрес CrowdSec может забанить, а bouncer режет раньше na_filter
    wdcs=-1
    if [[ "$fw" == true ]] && { command -v cscli >/dev/null 2>&1 || [[ -d /etc/crowdsec ]]; }; then
        wdcs=0
        wl_all="$(wl_live whitelist_v4; wl_live whitelist_v6)"
        csal="$(cs_parser_allowlist; cs_native_allowlist)"
        wdcs="$(wl_uncovered "$wl_all" "$csal" | awk 'NF { n++ } END {print n+0}')"
        [[ "$wdcs" =~ ^[0-9]+$ ]] || wdcs=-1
    fi
    # опубликованные через DNAT порты и защищает ли их na_filter (dnat_guard: −1 = таблица недоступна)
    dnp="$(dnat_ports)"
    dng="$(dnat_guard_live)"; [[ "$dng" =~ ^(-1|0|1)$ ]] || dng=-1
    # доступное обновление XanMod (по кэшу apt; пусто = нет/не знаем)
    xmu=""; [[ "$NA_FAST" == 1 ]] || { tmpv="$(xanmod_update)" && xmu="${tmpv#* }"; }

    # Каждое строковое значение — через json_escape. Раньше каждое поле полагалось на то,
    # что источник «и так чистый», и одного сырого перевода строки из docker хватило,
    # чтобы уронить парсер на ВСЁМ документе (issue #27).
    kern="$(json_escape "$kern")";   virt="$(json_escape "$virt")"
    cc="$(json_escape "${cc:-}")";   qd="$(json_escape "${qd:-}")"
    fwm="$(json_escape "$fwm")";     ctg="$(json_escape "$ctg")"
    nav="$(json_escape "$nav")";     host="$(json_escape "$host")"
    wi="$(json_escape "$wi")";       rnst="$(json_escape "$rnst")"
    npd="$(json_escape "${npd:-}")"; npfw="$(json_escape "$npfw")"
    psist="$(json_escape "$psist")"; certf="$(json_escape "$certf")"
    dnp="$(json_escape "$dnp")";     xmu="$(json_escape "$xmu")"
    csscope="$(json_escape "$csscope")"
    # Последний рубеж: одно нечисло из сломанной утилиты делало невалидным ВЕСЬ документ, и мониторинг
    # терял ноду целиком. Не число (или с ведущим нулём — JSON их не допускает) — «не измерено», −1.
    local _v
    for _v in steal rtxpct ctmax ctcnt ctpct uln minsnd mtuprobe collapsed ab4 ab6 susp bl4 bl6 fl4 fl6 \
              sfa fwboot up load1 mempct wanrx wantx udperr rnrc rnse fsa bla certd dsp din logmax dklogmax lrt \
              mcpi jsp psl wdc csd lrcn dsf dsnt D_UDPERR D_SNDROP D_SQZ D_LOVF DW stealb csl csc wdcs dng \
              ps24 psh CERT_STALE tx24 dpkg_broken; do
        [[ "${!_v:-}" =~ ^-?(0|[1-9][0-9]*)(\.[0-9]+)?$ ]] || printf -v "$_v" '%s' -1
    done
    [[ "$tso" == on || "$tso" == off ]] || tso=""

    printf '{'
    printf '"kernel":"%s","xanmod":%s,"virt":"%s","cpu_steal_pct":%s,"tcp_retrans_pct":%s,' "$kern" "$xanmod" "$virt" "$steal" "$rtxpct"
    printf '"congestion_control":"%s","qdisc":"%s","conntrack_max":%s,"conntrack_count":%s,"conntrack_pct":%s,' "${cc:-}" "${qd:-}" "$ctmax" "$ctcnt" "$ctpct"
    printf '"ulimit_n":%s,"min_snd_mss":%s,"mtu_probing":%s,"mss_collapsed_sockets":%s,' "${uln:-0}" "$minsnd" "$mtuprobe" "${collapsed:-0}"
    printf '"firewall":%s,"fw_mode":"%s","autoban_v4":%s,"autoban_v6":%s,"suspect":%s,"blocklist_v4":%s,"blocklist_v6":%s,' "$fw" "$fwm" "$ab4" "$ab6" "$susp" "$bl4" "$bl6"
    printf '"fleet_v4":%s,"fleet_v6":%s,"crowdsec":%s,"ctguard":"%s","synproxy_degraded":%s,' "$fl4" "$fl6" "$crowd" "$ctg" "$syndeg"
    printf '"safety_armed":%s,"safety_fired_age_s":%s,"fw_boot_enabled":%s,"reboot_needed":%s,' "$safety" "$sfa" "$fwboot" "$rebootn"
    printf '"na_version":"%s","hostname":"%s","uptime_s":%s,"load1":%s,"mem_used_pct":%s,' "$nav" "$host" "$up" "$load1" "$mempct"
    printf '"wan_iface":"%s","wan_rx_bytes":%s,"wan_tx_bytes":%s,"ipv6_default":%s,"udp_rcvbuf_errors":%s,' "$wi" "$wanrx" "$wantx" "$ip6def" "$udperr"
    printf '"remnanode_status":"%s","remnanode_restarts":%s,"remnanode_spawn_errors_1h":%s,' "$rnst" "$rnrc" "$rnse"
    printf '"node_port_detected":"%s","node_port_fw":"%s",' "$npd" "$npfw"
    printf '"fleet_sync_age_s":%s,"blocklist_age_s":%s,"cert_min_days":%s,' "$fsa" "$bla" "$certd"
    printf '"disk_pct":%s,"inode_pct":%s,"log_max_bytes":%s,"docker_log_max_bytes":%s,"logrotate_timer":%s,' \
        "$dsp" "$din" "$logmax" "$dklogmax" "$lrt"
    # v4.1 (аудит флота): новые поля ТОЛЬКО в хвост — имена и порядок прежних читает
    # мониторинг. −1 везде = «не измерено», а не «ноль».
    printf '"max_conn_per_ip":%s,"journal_span_h":%s,"portscan_log_lines_boot":%s,"psi":"%s",' \
        "$mcpi" "$jsp" "$psl" "$psist"
    printf '"whitelist_drift_conf":%s,"conf_stale_defaults":%s,"cert_min_file":"%s",' \
        "$wdc" "$csd" "$certf"
    printf '"logrotate_owned_masks":"%s","logrotate_ceded_masks":"%s","logrotate_ceded_nocap":%s,' \
        "$lro" "$lrc" "$lrcn"
    printf '"dynset_fill_max_pct":%s,"dynset_fill_max_set":"%s","dynset_no_timeout":%s,' \
        "$dsf" "$dsfn" "$dsnt"
    # v4.2 (аудит флота): дельты к прошлому запуску (−1 = окна ещё нет: первый запуск,
    # ребут или прошло <30 с), steal с загрузки, CrowdSec по источникам, 4-й слой
    # whitelist, DNAT мимо na_filter, обновление XanMod, флаг «серт найден», лог анти-скана за сутки
    printf '"udp_rcvbuf_errors_delta":%s,"softnet_drops_delta":%s,"time_squeeze_delta":%s,"listen_overflows_delta":%s,"delta_window_s":%s,' \
        "$D_UDPERR" "$D_SNDROP" "$D_SQZ" "$D_LOVF" "$DW"
    printf '"cpu_steal_boot_pct":%s,"crowdsec_decisions_local":%s,"crowdsec_decisions_capi":%s,"crowdsec_scope":"%s",' \
        "$stealb" "$csl" "$csc" "$csscope"
    printf '"whitelist_drift_crowdsec":%s,"dnat_ports":"%s","dnat_guard":%s,"xanmod_update":"%s","cert_found":%s,' \
        "$wdcs" "$dnp" "$dng" "$xmu" "$cfound"
    printf '"portscan_log_lines_24h":%s,"portscan_log_share_pct":%s,"cert_stale_count":%s,"cert_stale_file":"%s",' \
        "$ps24" "$psh" "$CERT_STALE" "$(json_escape "$CERT_STALE_F")"
    printf '"nic_driver":"%s","nic_tso":"%s","tx_timeouts_24h":%s,"qdisc_live":"%s","dpkg_broken":%s}\n' \
        "$(json_escape "$driver")" "$tso" "$tx24" "$(json_escape "$qlive")" "$dpkg_broken"
}
# --json --fast (или NA_DIAG_FAST=1) — для частого опроса мониторингом: без проходов по
# журналу, без `cscli -a` (десятки тысяч решений), без apt-cache, steal окном 1 с. Поля
# остаются на местах, неизмеренные — −1/пусто. Полный --json на ноде с большим журналом
# и одним vCPU занимает десятки секунд.
# Флаги — в любом порядке: до v4.3 `--json` узнавался только первым, а `--fast` — только
# вторым, и `na-diagnose --fast --json` печатал человекочитаемый отчёт вместо JSON (опрос
# мониторинга получал невалидный документ).
NA_FAST=0; NA_JSON=0
for _a in "$@"; do case "$_a" in --json) NA_JSON=1 ;; --fast) NA_FAST=1 ;; esac; done
unset _a
[[ "${NA_DIAG_FAST:-0}" == 1 ]] && NA_FAST=1
# Ошибка арифметики внутри emit_json может прервать весь внешний if в Bash.
# Дочерняя оболочка отдаёт её код, и текстовая ветка уже не подменит документ.
if [[ "$NA_JSON" == 1 ]]; then
    ( emit_json )
    exit "$?"
fi

# ─── Глубокий разбор retrans (`--retrans [--window N]`) ───────────────────────
# Панель/`--json` показывают tcp_retrans_pct и mss_collapsed — это инструмент
# «докопаться до причины»: TX vs RX, тип retrans, хвост сокетов, CC на проводе,
# дропы qdisc/ring/softirq, accept-queue, TCP-фичи + вердикт. Read-only. Все дельты
# снимаются за ОДНО окно (а не цепочкой sleep'ов).
_snmp()    { awk -v k="$1" '/^Tcp:/{if(!h){for(i=2;i<=NF;i++)n[i]=$i;h=1;next} for(i=2;i<=NF;i++) if(n[i]==k) print $i}' /proc/net/snmp 2>/dev/null; }
_tcpext()  { awk -v k="$1" '/^TcpExt:/{if(!h){for(i=2;i<=NF;i++)n[i]=$i;h=1;next} for(i=2;i<=NF;i++) if(n[i]==k) print $i}' /proc/net/netstat 2>/dev/null; }
_tcq()     { tc -s qdisc show dev "$1" 2>/dev/null | grep -oE "$2 [0-9]+" | head -1 | awk '{print $2+0}'; }
_softirq() { awk -v k="$1" '$1==k":"{s=0;for(i=2;i<=NF;i++)s+=$i;print s}' /proc/softirqs 2>/dev/null; }

retrans_deep() {
    local win=20 IFACE k v d
    [[ "${1:-}" == "--window" && -n "${2:-}" ]] && win="$2"
    [[ "$win" =~ ^[0-9]+$ && "$win" -ge 5 && "$win" -le 300 ]] || win=20
    IFACE="$(default_iface)"; IFACE="${IFACE:-eth0}"

    na_banner "🔬" "разбор retrans"
    info "iface=$IFACE   окно семплинга=${win}s   (read-only)"

    # ── BEFORE
    local out0 rtx0 in0; out0="$(_snmp OutSegs)"; rtx0="$(_snmp RetransSegs)"; in0="$(_snmp InSegs)"
    local exts="TCPLostRetransmit TCPSlowStartRetrans TCPSynRetrans TCPTimeouts TCPSackRecovery TCPSpuriousRtxHostQueues TCPBacklogDrop TCPRcvQDrop"
    declare -A E0
    for k in $exts; do v="$(_tcpext "$k")"; E0[$k]="${v:-0}"; done
    local qd0 qo0 qr0 rx0 tx0 eth0s=""
    qd0="$(_tcq "$IFACE" dropped)"; qo0="$(_tcq "$IFACE" overlimits)"; qr0="$(_tcq "$IFACE" requeues)"
    rx0="$(_softirq NET_RX)"; tx0="$(_softirq NET_TX)"
    # снимок NIC — в переменную, а не во временный файл: diagnose пишет на диск только
    # diag-counters.last, а файл из mktemp, прерванный Ctrl-C на окне, оставался в /tmp
    command -v ethtool >/dev/null 2>&1 && eth0s="$(ethtool -S "$IFACE" 2>/dev/null)"

    sleep "$win"

    # Снимки после окна берём до тяжёлого ss. Иначе дельта очередей включала
    # секунды сортировки сокетов поверх заявленного интервала.
    local out1 rtx1 in1 dout drtx din rate ratio qd1 qo1 qr1 rx1 tx1 eth1s="" sockets=""
    declare -A E1
    out1="$(_snmp OutSegs)"; rtx1="$(_snmp RetransSegs)"; in1="$(_snmp InSegs)"
    for k in $exts; do v="$(_tcpext "$k")"; E1[$k]="${v:-0}"; done
    qd1="$(_tcq "$IFACE" dropped)"; qo1="$(_tcq "$IFACE" overlimits)"; qr1="$(_tcq "$IFACE" requeues)"
    rx1="$(_softirq NET_RX)"; tx1="$(_softirq NET_TX)"
    command -v ethtool >/dev/null 2>&1 && eth1s="$(ethtool -S "$IFACE" 2>/dev/null)"
    sockets="$(ss -tin state established 2>/dev/null)" || sockets=""
    dout=$(( ${out1:-0} - ${out0:-0} )); drtx=$(( ${rtx1:-0} - ${rtx0:-0} )); din=$(( ${in1:-0} - ${in0:-0} ))

    title "1) Retrans rate (за ${win}s)"
    if [[ "$dout" -gt 0 ]]; then
        rate="$(awk -v r="$drtx" -v o="$dout" 'BEGIN{printf "%.2f", r*100/o}')"
        status_line "$(awk -v x="$rate" 'BEGIN{print (x>=5?"FAIL":(x>=2?"WARN":"OK"))}')" "retrans = ${rate}%   (Retrans Δ=$drtx / OutSegs Δ=$dout)"
    else
        info "трафика за окно почти не было (OutSegs Δ=$dout) — увеличь --window"
    fi
    ratio="$(awk -v i="$din" -v o="$dout" 'BEGIN{if(i>0)printf "%.2f",o/i; else print "?"}')"
    info "InSegs Δ=$din  OutSegs Δ=$dout  out/in=$ratio   (>>1 = download через ноду; <1 = upload)"

    title "2) Тип retrans (Δ за ${win}s — что доминирует)"
    for k in $exts; do
        d=$(( E1[$k] - E0[$k] ))
        [[ "$d" -gt 0 ]] && printf "   %-28s +%d\n" "$k" "$d"
    done
    cat <<'I'
   ─ SackRecovery/SlowStartRetrans = реальные потери (SACK/dup-ACK)
   ─ Timeouts = RTO/stall (тяжёлые потери или залипание пути/таргета)
   ─ LostRetransmit = ретрансмит сам потерялся → плохой путь
   ─ SpuriousRtxHostQueues = буферизация в host-очередях (qdisc/ring)
   ─ BacklogDrop = переполнение accept-queue (приложение не успевает)
I

    title "3) Хвост по сокетам (top retrans)"
    if command -v ss >/dev/null 2>&1; then
        printf '%s\n' "$sockets" \
          | awk '/retrans:/{ if(match($0,/retrans:[0-9]+\/[0-9]+/)){ s=substr($0,RSTART,RLENGTH); split(s,p,"/"); if(p[2]+0>0) print p[2] } }' \
          | sort -rn | head -8 | awk '{printf "   retrans=%s\n",$1}'
        printf '%s\n' "$sockets" | grep -oE 'retrans:[0-9]+/[0-9]+' | awk -F/ '{print $2}' \
          | awk '{t++; if($1==0)b["0"]++; else if($1<5)b["1-4"]++; else if($1<20)b["5-19"]++; else if($1<100)b["20-99"]++; else b["100+"]++}
                 END{ if(t){printf "   распределение по %d сокетам → ",t; for(x in b) printf "%s:%d  ",x,b[x]; print ""} }'
    else warn "ss недоступен"; fi

    title "4) Congestion control на проводе"
    info "настройка: cc=$(val net.ipv4.tcp_congestion_control)  qdisc=$(val net.core.default_qdisc)"
    if command -v ss >/dev/null 2>&1; then
        local ccdist; ccdist="$(printf '%s\n' "$sockets" | grep -oE ' (bbr|cubic|reno|htcp|vegas|dctcp) ' | sort | uniq -c | sort -rn | awk '{printf "%s:%s  ",$2,$1}')"
        [[ -n "$ccdist" ]] && info "на сокетах: $ccdist" || info "на сокетах: (нет ESTAB или старый ss)"
        # счёт, а не grep -q: на тысячах сокетов grep -q закрывал пайп раньше ss → SIGPIPE →
        # под pipefail условие было ложным ВСЕГДА, и предупреждение не срабатывало никогда
        if [[ "$(printf '%s\n' "$sockets" | grep -cE ' cubic ')" -gt 0 ]] && [[ "$(val net.ipv4.tcp_congestion_control)" == "bbr" ]]; then
            warn "часть сокетов на cubic при cc=bbr — это коннекты ДО смены CC (или приложение задаёт своё)"
        fi
    fi

    title "5) Дропы TX-тракта (Δ за ${win}s)"
    printf "   qdisc: dropped +%s  overlimits +%s  requeues +%s\n" "$(( ${qd1:-0}-${qd0:-0} ))" "$(( ${qo1:-0}-${qo0:-0} ))" "$(( ${qr1:-0}-${qr0:-0} ))"
    printf "   softirq: NET_RX +%s  NET_TX +%s\n" "$(( ${rx1:-0}-${rx0:-0} ))" "$(( ${tx1:-0}-${tx0:-0} ))"
    if [[ -n "$eth0s" ]]; then
        awk 'NR==FNR{a[$1]=$2;next}{if($2+0>a[$1]+0 && (($1) in a)) printf "   nic: %-30s +%d\n",$1,$2-a[$1]}' \
            <(printf '%s\n' "$eth0s") <(printf '%s\n' "$eth1s") \
          | grep -iE 'drop|err|miss|fifo|nobuf|over' | head -8
    fi

    title "6) Очереди и TCP-фичи"
    if command -v ss >/dev/null 2>&1; then
        info "состояния: $(ss -tan 2>/dev/null | awk 'NR>1{c[$1]++}END{for(s in c)printf "%s:%d ",s,c[s]}')"
        local lq; lq="$(ss -tlnH 2>/dev/null | awk '$2+0>0{print $4"(rq="$2")"}' | head -5 | tr '\n' ' ')"
        [[ -n "$lq" ]] && warn "listen-очереди с backlog: $lq" || info "listen-очереди: пусто (accept успевает)"
    fi
    info "sack=$(val net.ipv4.tcp_sack) dsack=$(val net.ipv4.tcp_dsack) ts=$(val net.ipv4.tcp_timestamps) frto=$(val net.ipv4.tcp_frto) recovery=$(val net.ipv4.tcp_recovery)"
    local msnd mtup collapsed
    msnd="$(val net.ipv4.tcp_min_snd_mss)"; mtup="$(val net.ipv4.tcp_mtu_probing)"
    collapsed="$(printf '%s\n' "$sockets" | grep -oE '[[:space:]]mss:[0-9]+' | awk -F: '$2>0 && $2<256{c++}END{print c+0}')"
    info "min_snd_mss=${msnd:-?} mtu_probing=${mtup:-?} collapsed_sockets=${collapsed:-0}"

    title "Вердикт"
    local said=0
    [[ "$(( ${qd1:-0}-${qd0:-0} ))" -gt 0 ]] && { warn "qdisc дропает на TX — переполнение исходящей очереди (burst/линия медленнее ядра)"; said=1; }
    [[ "${collapsed:-0}" -gt 0 && "${msnd:-0}" -le 64 ]] && { warn "MSS-коллапс: min_snd_mss=${msnd:-?} + collapsed=${collapsed} → send-MSS схлопывается на лоссовом плече (mtu_probing=${mtup:-?}); floor 512 + mtu_probing=0 лечит"; said=1; }
    [[ "$said" -eq 0 ]] && ok "явных TX-узких мест за окно не видно — смотри тип retrans выше (Timeouts=путь/таргет, SackRecovery=потери к клиенту)"
    echo
}
if [[ "${1:-}" == "--retrans" ]]; then shift; retrans_deep "$@"; exit 0; fi

# шапка: в терминале — рамка (экран не чистится в цепочке install.sh all: NA_NO_CLEAR=1),
# в файл/пайп — одна строка без escape-кодов (`na-diagnose > report.txt`)
na_banner "🩺" "диагностика ноды"

# ─── Система ─────────────────────────────────────────────────────────────────
title "Система"
VIRT="$(detect_virt)"
CORES="$(nproc 2>/dev/null || echo '?')"
MEM="$(free -h 2>/dev/null | awk '/Mem:/{print $2}')"
info "Хост:   $(hostname 2>/dev/null || echo '?')   node-accelerator v${NA_VERSION:-?}"
info "OS:     ${PRETTY_NAME:-$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")}"
info "Kernel: $(uname -r)   Arch: $(arch)"
info "Virt:   $VIRT   CPU: ${CORES} ядер   RAM: ${MEM:-?}"
info "Uptime: $(uptime -p 2>/dev/null || uptime)"
# CPU steal: сколько CPU у нашей VPS отбирает гипервизор — главный скрытый потолок,
# не виден в load/governor. Окно 3 с (секундный семпл на флоте прыгал 0↔8%) + среднее с
# загрузки и с прошлого запуска: всплеск ≠ хронический оверселл.
delta_load
if [[ -r /proc/stat ]]; then
    read -r STEAL STEAL_BOOT <<<"$(cpu_steal_measure 3)"
    [[ "$STEAL" =~ ^[0-9]+$ ]] || STEAL=0; [[ "$STEAL_BOOT" =~ ^[0-9]+$ ]] || STEAL_BOOT=0
    STEAL_LONG="$STEAL_BOOT"; [[ "$D_STEAL" -ge 0 ]] && STEAL_LONG="$D_STEAL"
    STEAL_TXT="CPU steal = ${STEAL}% за 3 с, в среднем с загрузки ${STEAL_BOOT}%"
    [[ "$D_STEAL" -ge 0 ]] && STEAL_TXT+=", за $(dw_h) с прошлого запуска ${D_STEAL}%"
    if   [[ "$STEAL" -ge 10 && "$STEAL_LONG" -ge 5 ]]; then bad "$STEAL_TXT — гипервизор хронически отбирает CPU (оверселл/шумный сосед)"
    elif [[ "$STEAL" -ge 10 ]];  then wrn  "$STEAL_TXT — всплеск: в моменте отбирают заметно, в среднем терпимо"
    elif [[ "$STEAL" -ge 3 || "$STEAL_LONG" -ge 3 ]]; then wrn "$STEAL_TXT (заметный — под пиками может проседать)"
    else                              pass "$STEAL_TXT (CPU ноды не отбирают)"
    fi
fi
# Сохранённый conf ПИННИТ дефолты той версии, при которой ноду настраивали: идиома
# `: "${K:=v}"` из load_conf выигрывает у встроенного дефолта всегда. Когда новая
# мажорная меняет дефолт по безопасности (CROWDSEC_STRICT 0→1 в v4.0), на уже настроенных
# нодах он молча не применяется — ни ре-раном, ни апгрейдом тулкита, и узнать об этом
# можно было только чтением конфига на каждом хосте (issue #34).
CSD_N=0
for _cf in "$CONF_DIR/protect.conf" "$CONF_DIR/optimize.conf"; do
    [[ -f "$_cf" ]] || continue
    while IFS='|' read -r _k _old _new _ver _why; do
        [[ -n "$_k" ]] || continue
        CSD_N=$((CSD_N+1))
        wrn "$(basename "$_cf") пиннит устаревший дефолт: $_k=$_old (дефолт с v$_ver = $_new — $_why). Принять: NA_ADOPT_NEW_DEFAULTS=1 ре-ран $(basename "$_cf" .conf)"
    done < <(conf_stale_defaults "$_cf")
done
[[ "$CSD_N" -eq 0 ]] && pass "conf модулей не пиннит устаревших дефолтов"
unset _cf _k _old _new _ver _why

# ─── Ядро / BBR ──────────────────────────────────────────────────────────────
title "Ядро и congestion control"
KREL="$(uname -r)"
XM_EN="$(conf_val "$CONF_DIR/optimize.conf" ENABLE_XANMOD)"
if [[ "${KREL,,}" == *xanmod* ]]; then
    pass "XanMod-ядро активно ($KREL) → BBRv3 доступен"
    if XMU="$(xanmod_update)"; then
        info "доступно обновление XanMod: ${XMU#* } (пакет ${XMU%% *}, по кэшу apt) — apt-get install --only-upgrade ${XMU%% *} + ребут в окно обслуживания"
    fi
    # GRUB_DEFAULT=saved с записанным пунктом: новое ядро встанет, но после ребута нода молча вернётся в старое
    if GRUB_PIN="$(grub_pinned)"; then
        XM_NEW="$(for f in /boot/vmlinuz-*xanmod*; do [[ -f "$f" ]] && echo "${f##*/vmlinuz-}"; done | sort -V | tail -n 1)"
        if [[ -n "$XM_NEW" && "$XM_NEW" != "$KREL" && "$GRUB_PIN" != *"$XM_NEW"* ]]; then
            wrn "установлено ядро $XM_NEW, а GRUB закреплён на другом пункте ($GRUB_PIN) — ребут его не поднимет: grub-reboot на новый пункт, после проверки — grub-set-default"
        else
            info "GRUB закреплён (GRUB_DEFAULT=saved, пункт $GRUB_PIN): после обновления ядра новый пункт надо выбрать самому — grub-reboot, затем grub-set-default"
        fi
    fi
else
    if [[ "$XM_EN" == 0 ]]; then
        # осознанный выбор оператора (ENABLE_XANMOD=0 в optimize.conf), а не недоделка
        info "Стоковое ядро: XanMod выключен осознанно (ENABLE_XANMOD=0 в optimize.conf) — BBR из стокового ядра"
    elif can_install_kernel; then
        wrn "Ядро не XanMod — BBRv3 нет. Поставь оптимизатор (XanMod), будет +скорость."
    else
        [[ "$VIRT" != none && "$VIRT" != kvm && "$VIRT" != unknown ]] \
            && info "Контейнер ($VIRT): кастомное ядро невозможно, BBRv3 недоступен — это норма." \
            || info "Стоковое ядро."
    fi
fi
CC="$(val net.ipv4.tcp_congestion_control)"
AVAIL="$(val net.ipv4.tcp_available_congestion_control)"
[[ "$CC" == "bbr" ]] && pass "congestion_control = bbr$([[ "${KREL,,}" == *xanmod* ]] && echo ' (BBRv3)')" \
                     || wrn "congestion_control = ${CC:-?} (ожидалось bbr). Доступно: ${AVAIL:-?}"
NIC="$(default_iface)"
QD="$(val net.core.default_qdisc)"
QD_LIVE="$(qdisc_live "$NIC")"
# noqueue — у туннелей и интерфейсов контейнеров очереди нет вовсе, default_qdisc на них не действует
if [[ -n "$QD_LIVE" && "$QD_LIVE" != "$QD" && "$QD_LIVE" != noqueue && -n "$QD" ]]; then
    if qdisc_foreign "$NIC"; then
        info "default_qdisc = $QD, а на $NIC — свой $QD_LIVE (поставлен вручную или другой программой): optimize его не меняет"
    else
        wrn "default_qdisc = $QD, а на $NIC сейчас $QD_LIVE — встанет после ребута или ре-рана optimize"
    fi
elif [[ "$QD" == fq || "$QD" == fq_codel || "$QD" == cake ]]; then
    pass "default_qdisc = $QD${QD_LIVE:+ (на $NIC сейчас $QD_LIVE)}"
else
    wrn "default_qdisc = ${QD:-?} (для BBR-пейсинга лучше fq)${QD_LIVE:+, на $NIC сейчас $QD_LIVE}"
fi
if [[ "$(arch)" == "x86_64" ]]; then
    LVL="$(cpu_psabi_level)"
    info "CPU psABI: поддерживает до x86-64-v${LVL} (выбор сборки XanMod)"
fi
if reboot_pending; then
    wrn "optimize поставил ядро/параметры загрузки, а перезагрузки с тех пор не было — reboot (XanMod/BBRv3, psi=1 включатся после него)"
fi
# /run/reboot-required на флоте почти всегда — от стоковых ядер, которые ставит apt рядом
# с работающим XanMod: ребут ради них ничего не даст, а вечный ▲ приучает его не читать.
if RR="$(reboot_required_pkgs)"; then
    RR_PK="${RR#*$'\t'}"
    if [[ "${RR%%$'\t'*}" == stock ]]; then
        info "/run/reboot-required — от стоковых ядер ($RR_PK), а работает XanMod: ребут ради них не нужен"
    else
        wrn "система ждёт перезагрузки (/run/reboot-required${RR_PK:+: $RR_PK})"
    fi
fi
if DPKG_BROKEN="$(dpkg_audit_packages)" && [[ -n "$DPKG_BROKEN" ]]; then
    wrn "пакеты в сломанном состоянии: $(awk 'NR<=5' <<<"$DPKG_BROKEN" | paste -sd' ' -) — TERM=xterm dpkg --configure -a (не помогло — apt-get install --reinstall <пакет>)"
fi
# Реальность поверх sysctl: сколько живых TCP-сокетов реально на BBR + доля ретрансмитов.
BBRN="$(ss -tin 2>/dev/null | grep -c bbr || true)"
[[ "${BBRN:-0}" -gt 0 ]] && info "Живых TCP-сокетов на BBR сейчас: $BBRN"
eval "$(awk '
  /^Tcp:/ { if (!h){for(i=2;i<=NF;i++)nm[i]=$i; h=1; next}
            for(i=2;i<=NF;i++){ if(nm[i]=="OutSegs")print "OUT="$i; if(nm[i]=="RetransSegs")print "RTX="$i } }
  ' /proc/net/snmp 2>/dev/null)"
if [[ -n "${OUT:-}" && "${OUT:-0}" -gt 0 ]]; then
    PCT=$(( ${RTX:-0} * 100 / OUT ))
    [[ "$PCT" -ge 5 ]] && wrn  "TCP-ретрансмиты ${PCT}% (${RTX:-0}/${OUT}, с загрузки) — потери/перегруз на аплинке" \
                       || pass "TCP-ретрансмиты ${PCT}% (${RTX:-0}/${OUT}, с загрузки) — линк чистый"
fi

# ─── Sysctl-ключи ────────────────────────────────────────────────────────────
title "Sysctl"
chk() { # chk key min "human"
    local k="$1" want="$2" cur; cur="$(val "$k")"
    if [[ -z "$cur" ]]; then wrn "$k не задан"; return; fi
    # Большой file-max упирается в границу signed long, а sysctl может вернуть и
    # unsigned максимум. Пороги здесь малы, для сравнения хватает чисел awk.
    if awk -v want="$want" '/^-?[0-9]+$/ && $0+0>=want { ok=1 } END { exit !ok }' <<<"$cur"; then
        pass "$k = $cur"
    else
        wrn "$k = $cur (рекоменд. ≥ $want)"
    fi
}
# Порог буферов — от RAM-tier, как ставит optimize: tier1 (≤1.2G) получает 16M, и
# фиксированный порог 32M давал ложный ▲ на каждой маленькой ноде. rmem_default — буфер
# сокета, которому приложение размер не задавало (исходящие UDP xray): чужой sysctl.d,
# урезавший его, даёт UDP RcvbufErrors при «правильном» rmem_max.
read -r SOCK_MAX SOCK_DEF <<<"$(sock_tier)"
chk net.core.somaxconn 32768
chk net.core.rmem_max "$SOCK_MAX"
chk net.core.wmem_max "$SOCK_MAX"
chk net.core.rmem_default "$SOCK_DEF"
chk net.core.wmem_default "$SOCK_DEF"
chk net.ipv4.tcp_max_syn_backlog 16384
chk fs.file-max 1000000
chk fs.nr_open 1000000
[[ "$(val net.ipv4.tcp_syncookies)" == "1" ]] && pass "tcp_syncookies = 1 (анти-SYN-flood)" || wrn "tcp_syncookies выкл."
[[ "$(val net.ipv4.tcp_fastopen)" == "3" ]] && pass "tcp_fastopen = 3" || info "tcp_fastopen = $(val net.ipv4.tcp_fastopen)"
RPF="$(val net.ipv4.conf.all.rp_filter)"
[[ "$RPF" == "2" ]] && pass "rp_filter = 2 (loose, ок для host-network)" \
    || { [[ "$RPF" == "1" ]] && wrn "rp_filter = 1 (strict) — может рубить асимметричный трафик VPN" || info "rp_filter = ${RPF:-?}"; }
# Порт ноды внутри эфемерного диапазона и не зарезервирован: исходящее соединение может
# занять его раньше, чем xray забиндит (рестарт контейнера) — inbound/API не поднимется.
EPH_BAD="$(node_eph_unreserved)"
if [[ -n "$EPH_BAD" ]]; then
    wrn "порты ноды в эфемерном диапазоне ($(val net.ipv4.ip_local_port_range | tr -s '[:space:]' '-' | sed 's/-$//')) без резерва: $EPH_BAD — исходящие могут занять их до старта xray (bind: address in use). Ре-ран optimize (v4.2 пишет ip_local_reserved_ports)"
fi

# ─── Лимиты ──────────────────────────────────────────────────────────────────
title "Лимиты"
ULN="$(ulimit -n 2>/dev/null)"
[[ "$ULN" -ge 524288 ]] 2>/dev/null && pass "ulimit -n (текущая сессия) = $ULN" \
    || wrn "ulimit -n = $ULN — для shell-сессий применится после перелогина"
if command -v systemctl >/dev/null; then
    DLN="$(systemctl show -p DefaultLimitNOFILE --value 2>/dev/null)"
    [[ "$DLN" -ge 524288 ]] 2>/dev/null && pass "systemd DefaultLimitNOFILE = $DLN" || wrn "systemd DefaultLimitNOFILE = ${DLN:-?}"
fi

# ─── Conntrack ───────────────────────────────────────────────────────────────
title "Conntrack"
CTMAX="$(val net.netfilter.nf_conntrack_max)"
CTCNT="$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null)"
if [[ -n "$CTMAX" ]]; then
    pass "nf_conntrack_max = $CTMAX (сейчас занято: ${CTCNT:-0})"
    if [[ -n "$CTCNT" && "$CTMAX" -gt 0 ]]; then
        PCT=$(( CTCNT * 100 / CTMAX ))
        [[ "$PCT" -ge 80 ]] && wrn "conntrack заполнен на ${PCT}% — близко к потолку!"
    fi
else
    info "nf_conntrack ещё не загружен (появится при первом пакете через firewall)"
fi
# Разбивка дропов (если есть conntrack-tools): early_drop=давление по памяти,
# insert_failed=хеш-коллизии, drop=таблица переполнена. Decimal — mawk-safe.
if command -v conntrack >/dev/null 2>&1; then
    # awk выводит нули даже после отказа conntrack. Проверяем код всего пайпа,
    # иначе аудит без прав ошибочно объявлял, что дропов нет.
    if CT_STATS="$(conntrack -S 2>/dev/null | awk '
        {for(i=1;i<=NF;i++){split($i,kv,"="); if(kv[1]=="insert_failed")f+=kv[2]; else if(kv[1]=="drop")d+=kv[2]; else if(kv[1]=="early_drop")e+=kv[2]}}
        END{printf "%d %d %d", f+0, d+0, e+0}')"; then
        read -r CT_IF CT_DR CT_ED <<<"$CT_STATS"
        if (( CT_IF + CT_DR + CT_ED > 0 )); then
            wrn "conntrack дропы: insert_failed=$CT_IF drop=$CT_DR early_drop=$CT_ED (early_drop=память, insert_failed=хеш, drop=таблица полна)"
        else
            pass "conntrack без дропов (insert_failed/drop/early_drop = 0)"
        fi
    else
        info "дропы conntrack: не измерено"
    fi
else
    info "дропы conntrack: не измерено"
fi

# ─── MSS (анти-коллапс) ──────────────────────────────────────────────────────
# Ловит ровно тот прод-инцидент, что чинит v2.4: при mtu_probing=1 на лоссовом плече
# ядро ужимает send-MSS к полу (дефолт 48Б) → throughput коллапсирует. Проверяем пол
# и считаем ЖИВЫЕ сокеты с обрезанным MSS (реальность поверх sysctl).
title "MSS (анти-коллапс на туннелях)"
MINSND="$(val net.ipv4.tcp_min_snd_mss)"
MTUPROBE="$(val net.ipv4.tcp_mtu_probing)"
if [[ "${MINSND:-0}" -ge 512 ]] 2>/dev/null; then pass "tcp_min_snd_mss = $MINSND (пол против коллапса)"
else wrn "tcp_min_snd_mss = ${MINSND:-?} (при mtu_probing=1 рекоменд. ≥512 — иначе MSS-коллапс)"; fi
[[ -n "$MTUPROBE" ]] && info "tcp_mtu_probing = $MTUPROBE"
# Считаем ТОЛЬКО established. Без фильтра состояния сюда попадали отмирающие сокеты
# (TIME-WAIT, FIN-WAIT, LAST-ACK), которых на ноде сотни, и одного такого хватало, чтобы
# объявить коллапс на совершенно здоровой ноде. И смотрим долю: единичный пир с маленьким
# MSS — это его канал, а не наша беда. Настоящий коллапс — это когда пол опущен
# (min_snd_mss мал) или просели сразу многие соединения.
# Считаем ТОЛЬКО поле mss: (send-MSS — его и ужимает коллапс). В той же строке `ss -i` есть
# advmss: и rcvmss: (оценка MSS пира по входящим; у пира с мелкими сегментами без PSH — до 88),
# и голый 'mss:[0-9]+' ловил все три: сокет с send-MSS 1400 и rcvmss:120 шёл в «обрезанные».
COLLAPSED="$(ss -tin state established 2>/dev/null | grep -oE '[[:space:]]mss:[0-9]+' | awk -F: '$2>0 && $2<256{c++} END{print c+0}')"
EST_TOTAL="$(ss -tn state established 2>/dev/null | tail -n +2 | wc -l | tr -d ' ')"
[[ "${EST_TOTAL:-0}" =~ ^[0-9]+$ ]] || EST_TOTAL=0
if [[ "${COLLAPSED:-0}" -eq 0 ]]; then
    pass "сокетов с обрезанным MSS нет (коллапса не видно)"
elif [[ "${MINSND:-0}" -lt 512 ]]; then
    bad "established с обрезанным MSS (<256): $COLLAPSED из ${EST_TOTAL} при поле min_snd_mss=${MINSND:-?} — ИДЁТ MSS-коллапс (подними пол до 512)"
elif [[ "$EST_TOTAL" -gt 0 && $((COLLAPSED * 100 / EST_TOTAL)) -ge 5 && "$COLLAPSED" -ge 3 ]]; then
    bad "established с обрезанным MSS (<256): $COLLAPSED из ${EST_TOTAL} — просела заметная доля соединений (лоссовое плечо; см. tcp_mtu_probing)"
else
    info "established с обрезанным MSS (<256): $COLLAPSED из ${EST_TOTAL} — единичные пиры с узким каналом, пол 512 держит"
fi

# ─── NIC / RPS ───────────────────────────────────────────────────────────────
title "Сетевая карта"
if [[ -n "$NIC" ]]; then
    DRV="$(nic_driver "$NIC")"
    info "NIC: $NIC   driver: ${DRV:-?}   txqueuelen: $(cat /sys/class/net/$NIC/tx_queue_len 2>/dev/null || echo '?')"
    RXQ=$(ls -d /sys/class/net/"$NIC"/queues/rx-* 2>/dev/null | wc -l | tr -d " ")
    RPS_ON=0
    # маска на >32 CPU — группы по 32 бита через запятую («00000000,00000000»): '^0+$' её не
    # узнавал, и выключенный RPS шёл как ✔ «RPS включён» (а юнит — как «активен»)
    for q in /sys/class/net/"$NIC"/queues/rx-*/rps_cpus; do
        [[ -f "$q" ]] && grep -qvE '^[0,]+$' "$q" 2>/dev/null && RPS_ON=1
    done
    [[ "$RXQ" -gt 1 ]] && info "RX-очередей: $RXQ (multi-queue)" || info "RX-очередей: $RXQ (single-queue — RPS критичен)"
    # RX-очередей не меньше, чем ядер: приём уже размазан аппаратно (RSS), RPS поверх
    # только гоняет пакеты между CPU — его отсутствие здесь норма, а не ▲ (optimize v4.2
    # в этом случае RPS и не включает).
    RSS_OK=0; [[ "$CORES" =~ ^[0-9]+$ && "$RXQ" -ge "$CORES" && "$CORES" -gt 1 ]] && RSS_OK=1
    if [[ "$RPS_ON" == "1" ]]; then pass "RPS включён (приём размазан по ядрам)"
    elif [[ "$RSS_OK" == 1 ]]; then info "RPS выключен — и не нужен: RX-очередей ($RXQ) ≥ ядер ($CORES), приём размазывает RSS"
    else
        [[ "$CORES" -gt 1 ]] && wrn "RPS выключен — на $CORES ядрах приём может висеть на cpu0" || info "1 ядро — RPS не нужен"
    fi
    OFF="$(nic_offloads "$NIC")"
    [[ -z "$OFF" ]] || info "offloads: $(paste -sd' ' <<<"$OFF")"
    # С ядра 6.13 драйвер r8169 сам включает TSO на части чипов, и у некоторых передача зависает.
    # Видимый флаг важен и тогда, когда watchdog ещё не успел сработать.
    if [[ "$DRV" == r8169 && "$(nic_tso <<<"$OFF")" == on ]]; then
        wrn "Realtek r8169 с включённым TSO — известная причина зависаний; ре-ран optimize (v4.4) выключит"
    fi
    # RX/TX drops/errors (накопительно с загрузки) — индикатор качества линка/ring-буфера
    read -r RXE RXD TXE TXD < <(ip -s link show dev "$NIC" 2>/dev/null | awk '
        /RX:/{getline; e=$3; d=$4} /TX:/{getline; te=$3; td=$4} END{printf "%d %d %d %d", e+0, d+0, te+0, td+0}')
    if [[ "$(( ${RXD:-0} + ${TXD:-0} + ${RXE:-0} + ${TXE:-0} ))" -gt 0 ]]; then
        info "NIC drops/errors (с загрузки): RXdrop=${RXD:-0} RXerr=${RXE:-0} TXdrop=${TXD:-0} TXerr=${TXE:-0}"
    else
        pass "NIC без drop/error счётчиков"
    fi
    # «Юнит активен» ≠ «RPS применён»: na-rps-setup определяет NIC по default route и при
    # его отсутствии молча выходит нулём, а RemainAfterExit=yes фиксирует active (exited)
    # навсегда. На буте это гонка с появлением маршрута, и v4.0 печатал ✔ рядом с ▲ «RPS
    # выключен» — две строки в одной секции утверждали противоположное (issue #30).
    if systemctl is-active --quiet na-rps.service 2>/dev/null; then
        if [[ "$RPS_ON" == "1" ]]; then
            pass "na-rps.service активен"
        elif [[ "$RSS_OK" == 1 ]]; then
            info "na-rps.service активен, RPS сознательно не включён (RSS: очередей ≥ ядер)"
        elif [[ "$CORES" -gt 1 ]] 2>/dev/null; then
            wrn "na-rps.service active, но rps_cpus пуст — юнит отработал до появления default route (гонка на буте) и вышел нулём: systemctl restart na-rps.service; v4.1 optimize чинит юнит"
        else
            info "na-rps.service активен (1 ядро — размазывать нечего)"
        fi
    else
        info "na-rps.service не запущен (ставится оптимизатором)"
    fi
else
    wrn "Основной интерфейс не определён"
fi
while IFS= read -r FW_MISSING; do
    [[ -n "$FW_MISSING" ]] || continue
    case "$FW_MISSING" in
        *rtl_nic/*) info "не загружена прошивка $FW_MISSING (Debian: пакет firmware-realtek, компонент non-free-firmware)" ;;
        *) info "не загружена сетевая прошивка $FW_MISSING" ;;
    esac
done < <(nic_firmware_missing)
# softnet: dropped — пакет не влез в backlog (netdev_max_backlog), time_squeeze — softirq
# исчерпал бюджет и отложил приём. Оба с загрузки — смотрим прирост к прошлому запуску.
if [[ -r /proc/net/softnet_stat ]]; then
    if [[ "$DW" -ge 0 && "$D_SNDROP" -ge 0 && "$D_SQZ" -ge 0 ]]; then
        if [[ "$D_SNDROP" -gt 0 ]]; then
            wrn "softnet: +$D_SNDROP пакетов отброшено за $(dw_h) (backlog полон, netdev_max_backlog=$(val net.core.netdev_max_backlog)) — приём не успевает: RPS/ядра/CPU steal"
        elif [[ $(( D_SQZ / (DW > 0 ? DW : 1) )) -ge 1 ]]; then
            wrn "softnet: time_squeeze +$D_SQZ за $(dw_h) (≥1/с) — softirq упирается в бюджет (netdev_budget=$(val net.core.netdev_budget)); дропов нет"
        else
            pass "softnet: за $(dw_h) дропов нет, time_squeeze +$D_SQZ"
        fi
    else
        info "softnet с загрузки: dropped=$C_SNDROP time_squeeze=$C_SQZ (прирост покажет следующий запуск — снимок сохранён)"
    fi
fi

# ─── Память / прочее ─────────────────────────────────────────────────────────
title "Память, swap, THP, governor"
# MemAvailable — то, что ядро реально может отдать без свопа; «used» из free врёт из-за кэша
read -r MEM_T MEM_A SW_T SW_F <<<"$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^SwapTotal:/{st=$2} /^SwapFree:/{sf=$2}
                                     END{printf "%d %d %d %d", t, a, st, sf}' /proc/meminfo 2>/dev/null)"
if [[ "${MEM_T:-0}" -gt 0 ]]; then
    MEM_AP=$(( MEM_A * 100 / MEM_T ))
    if [[ "$MEM_AP" -lt 15 ]]; then
        wrn "MemAvailable ${MEM_AP}% ($(( MEM_A / 1024 )) из $(( MEM_T / 1024 )) МБ) — памяти впритык: OOM-killer рядом"
    else
        pass "MemAvailable ${MEM_AP}% ($(( MEM_A / 1024 )) из $(( MEM_T / 1024 )) МБ)"
    fi
fi
[[ "${SW_T:-0}" -gt 0 && $(( SW_T - SW_F )) -gt 0 ]] && info "своп занят: $(( (SW_T - SW_F) / 1024 )) из $(( SW_T / 1024 )) МБ"
# balloon: гипервизор забирает RAM у гостя «на лету» — MemTotal остаётся прежним, а памяти
# фактически меньше (на ноде флота balloon гипервизора держал 2.5 ГБ)
BALLOON=""
for _b in vmw_balloon virtio_balloon; do
    if awk -v m="$_b" '$1 == m { f = 1 } END { exit !f }' /proc/modules 2>/dev/null \
       || [[ -d "/sys/bus/virtio/drivers/$_b" || -d "/sys/bus/pci/drivers/$_b" ]]; then
        BALLOON+="${BALLOON:+, }$_b"
    fi
done
unset _b
[[ -n "$BALLOON" ]] && info "balloon-драйвер: $BALLOON — гипервизор может забирать RAM у ноды (MemTotal этого не покажет)"
if [[ -n "$(swapon --show 2>/dev/null)" ]]; then pass "swap: $(swapon --show=NAME,SIZE --noheadings 2>/dev/null | tr '\n' ' ')"; else wrn "swap отсутствует"; fi
THP="$(cat /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null | grep -oE '\[.*\]' | tr -d '[]')"
[[ "$THP" == "never" ]] && pass "THP = never" || wrn "THP = ${THP:-?} (для сетевых нагрузок лучше never)"
GOV="$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null)"
[[ -n "$GOV" ]] && { [[ "$GOV" == "performance" ]] && pass "governor = performance" || info "governor = $GOV"; } || info "cpufreq недоступен (VPS) — норма"
systemctl is-active --quiet irqbalance 2>/dev/null && pass "irqbalance активен" || info "irqbalance не запущен"

# ─── Firewall / защита ───────────────────────────────────────────────────────
title "Firewall и защита"
FW_MODE_INST="$(awk -F= '/^fw_mode=/{print $2}' "$STATE_DIR/protect.installed" 2>/dev/null)"
chain_load
FW_POLICY_NOW="$(input_policy)"
if nft -t list table inet na_filter >/dev/null 2>&1; then
    case "$FW_POLICY_NOW" in
        drop)   pass "nftables na_filter активна (policy drop на input)" ;;
        accept) pass "nftables na_filter активна (policy accept на input)" ;;
        *)      info "nftables na_filter активна, политика input: не измерено" ;;
    esac
    case "$FW_MODE_INST:$FW_POLICY_NOW" in
        strict:accept|open:drop|skip:accept|skip:drop)
            wrn "живая policy $FW_POLICY_NOW на input расходится с fw_mode=$FW_MODE_INST в protect.installed" ;;
    esac
    # Считаем АДРЕСА, а не строки вывода nft: `flags dynamic,timeout` в заголовке
    # матчился всегда (пустой набор = «1»), а на непустом `timeout\|expires` давал +2 к
    # элементу. Вечная фантомная единица приучала считать строку шумом — и настоящий
    # первый бан (в т.ч. адреса панели) терялся на её фоне (issue #32/#36).
    AB4="$(nft_set_count inet na_filter autoban_v4)"; [[ "$AB4" =~ ^[0-9]+$ ]] || AB4=0
    AB6="$(nft_set_count inet na_filter autoban_v6)"; [[ "$AB6" =~ ^[0-9]+$ ]] || AB6=0
    if [[ $((AB4+AB6)) -gt 0 ]]; then
        # оператору важно не «сколько», а «кто»: первый же бан может оказаться панелью
        AB_LIST="$( { nft_set_elems inet na_filter autoban_v4; nft_set_elems inet na_filter autoban_v6; } 2>/dev/null | head -10 | paste -sd' ' -)"
        AB_MORE=""; [[ $((AB4+AB6)) -gt 10 ]] && AB_MORE=" …ещё $((AB4+AB6-10))"
        info "autoban: v4=$AB4  v6=$AB6 — $AB_LIST$AB_MORE"
    else
        info "autoban: v4=0  v6=0 (нода никого не банила)"
    fi
    # адреса, а не строки вывода: `grep -c ':'` давал «v6=1» при трёх адресах в одной строке
    # elements = { … } (тот же класс, что #32 у autoban)
    WLN="$(nft_set_count inet na_filter whitelist_v4)"
    WL6N="$(nft_set_count inet na_filter whitelist_v6)"
    if [[ "$WLN" -gt 0 || "$WL6N" -gt 0 ]]; then pass "whitelist: v4=$WLN v6=$WL6N адрес(ов)"
    else wrn "whitelist пуст — твой IP не защищён от автобана!"; fi
    # Дрейф живого сета от файла. Адреса, добавленные на ходу через `nft add element`,
    # существуют только в памяти ядра: при загрузке правила берутся из na_filter.nft, и
    # ре-ран protect или ребут молча их выбрасывает. Отсюда классическая авария — нода
    # исправна и доступна, а после перезагрузки панель до неё не достучалась.
    # Сверяем ТРИ источника, потому что переживают они разное:
    #   live == na_filter.nft   → переживёт РЕБУТ (правила грузятся из файла);
    #   live ⊆ WHITELIST= conf  → переживёт РЕ-РАН protect (он перегенерирует .nft).
    # v4.0 сверял только первую пару и объявлял здоровым адрес, который есть в файле и в
    # памяти, но не в protect.conf: авто-whitelist SSH-IP в conf не пишется намеренно, то
    # есть «раскурили ноду из транзитной сессии → адрес осел в .nft → диагностика
    # довольна → первый ре-ран из другой сессии его молча выкинул» (issue #38).
    # Наборы na_fleet_* / na_nodeport_wl_* здесь ни при чём — у них свой жизненный цикл.
    NFT_FILE="$CONF_DIR/na_filter.nft"
    # сверки — покрытием, а не текстом: живой набор склеен auto-merge (см. wl_uncovered)
    for _fam in 4 6; do
        _set="whitelist_v$_fam"
        LIVE_WL="$(wl_live "$_set")"
        if [[ -r "$NFT_FILE" ]]; then
            FILE_WL="$(wl_file "$_set" "$NFT_FILE")"
            DRIFT_L="$(wl_uncovered "$LIVE_WL" "$FILE_WL")"
            DRIFT="$(awk 'NF { n++ } END {print n+0}' <<<"$DRIFT_L")"
            FBACK="$(wl_uncovered "$FILE_WL" "$LIVE_WL" | paste -sd' ' -)"
            if [[ "$DRIFT" -gt 0 ]]; then
                wrn "в живом $_set на $DRIFT адрес(ов) больше, чем в $NFT_FILE — они пропадут при ребуте: $(printf '%s\n' "$DRIFT_L" | paste -sd' ' -)"
            elif [[ -n "$LIVE_WL$FILE_WL" && -z "$FBACK" ]]; then
                pass "whitelist в файле и в памяти совпадают (переживёт ребут)"
            fi
            # обратная сторона: в файле есть, в памяти нет — удалён руками на ходу; вернётся
            # после ребута или перезапуска na-firewall (расхождение, а не авария)
            [[ -n "$FBACK" ]] && info "в $NFT_FILE, но не в живом $_set: $FBACK (вернутся после ребута или systemctl reload-or-restart na-firewall)"
        fi
        if [[ -f "$CONF_DIR/protect.conf" ]]; then
            # conf пишется идиомой `: "${WHITELIST:=…}"` — наивный `^WHITELIST=` не матчит
            CONF_WL="$(wl_config "$_fam")"
            CDRIFT_L="$(wl_uncovered "$LIVE_WL" "$CONF_WL")"
            CDRIFT="$(awk 'NF { n++ } END {print n+0}' <<<"$CDRIFT_L")"
            if [[ "$CDRIFT" -gt 0 ]]; then
                SSH_IP_NOW="$(ssh_client_ip || true)"
                _ssh_norm="$(v6_full "$SSH_IP_NOW")"
                CD_NOTE=""
                [[ -n "$SSH_IP_NOW" ]] && printf '%s\n' "$CDRIFT_L" | grep -qxF "$_ssh_norm" \
                    && CD_NOTE=" (среди них $SSH_IP_NOW — это IP текущей сессии)"
                wrn "whitelist НЕ переживёт ре-ран protect: в WHITELIST= из protect.conf нет $CDRIFT адрес(ов) — $(printf '%s\n' "$CDRIFT_L" | paste -sd' ' -)$CD_NOTE. Добавлены транзитно (SSH-IP при прогоне protect) или руками; при ре-ране из другой сессии исчезнут. Закрепить: WHITELIST=…,$(printf '%s\n' "$CDRIFT_L" | head -1 | sed 's/^.*-.*$/<адреса из диапазона по одному или сетью>/') ре-ран protect"
            elif [[ -n "$LIVE_WL$CONF_WL" ]]; then
                pass "whitelist ⊆ WHITELIST= в protect.conf (переживёт ре-ран protect)"
            fi
            # обратная сторона: в conf есть, в памяти нет — кто-то удалил элемент руками,
            # ре-ран protect вернёт его (не авария, но расхождение стоит знать)
            CBACK="$(wl_uncovered "$CONF_WL" "$LIVE_WL" | paste -sd' ' -)"
            [[ -n "$CBACK" ]] && info "в WHITELIST= из protect.conf, но не в живом $_set: $CBACK (вернутся ре-раном protect)"
        fi
    done
    unset _fam _set _ssh_norm
    # Bouncer CrowdSec стоит раньше na_filter (priority -10). Собственный whitelist
    # na_filter не спасает адрес, который уже попал под решение CrowdSec.
    if command -v cscli >/dev/null 2>&1 || [[ -d /etc/crowdsec/parsers ]]; then
        CS_PARSER="$(cs_parser_allowlist)"; CS_NATIVE="$(cs_native_allowlist)"
        CS_AL="$CS_PARSER"$'\n'"$CS_NATIVE"
        WL_ALL="$(wl_live whitelist_v4; wl_live whitelist_v6)"
        CS_MISS="$(wl_uncovered "$WL_ALL" "$CS_AL" | paste -sd' ' -)"
        # Парсер исключает события при локальном анализе, но CAPI приносит готовые
        # решения. При scope all это различие затрагивает и сервисные порты.
        if [[ "$(cs_live_scope || mark_val crowdsec_scope)" == all && -n "$CS_PARSER" ]]; then
            CS_NO_NATIVE="$(wl_uncovered "$WL_ALL" "$CS_NATIVE")"
            CS_PARSER_ONLY="$(comm -23 <(sort -u <<<"$CS_NO_NATIVE" | awk 'NF') \
                <(wl_uncovered "$CS_NO_NATIVE" "$CS_PARSER" | sort -u) | paste -sd' ' -)"
            [[ -z "$CS_PARSER_ONLY" ]] || info "whitelist прикрыт только парсером CrowdSec: $CS_PARSER_ONLY — решения CAPI действуют на все порты"
        fi
        CS_EXTRA=""
        while IFS= read -r _w; do
            [[ -n "$_w" ]] || continue
            # хабовый whitelists.yaml прикрывает приватные сети — это не дрейф
            case "$_w" in 127.*|0000:0000:0000:0000:0000:0000:0000:0001|10.0.0.0/8|172.16.0.0/12|192.168.0.0/16|fe80:0000:0000:0000:0000:0000:0000:0000/10|fc00:0000:0000:0000:0000:0000:0000:0000/7) continue;; esac
            CS_EXTRA+="${CS_EXTRA:+ }$_w"
        done < <(wl_uncovered "$CS_AL" "$WL_ALL")
        unset _w
        if [[ -n "$CS_MISS" ]] && nft list table ip crowdsec >/dev/null 2>&1; then
            wrn "whitelist na_filter не прикрыт в CrowdSec: $CS_MISS — CrowdSec может их забанить, а его bouncer режет раньше na_filter. Ре-ран protect перепишет na-whitelist.yaml (или добавь в /etc/crowdsec/parsers/s02-enrich/)"
        elif [[ -n "$CS_MISS" ]]; then
            # без bouncer'а решения CrowdSec ничего не режут — расхождение, но не угроза
            info "whitelist na_filter не прикрыт в CrowdSec: $CS_MISS (bouncer'а nft нет — сейчас это не режет)"
        elif [[ -n "$WL_ALL" ]]; then
            pass "whitelist na_filter целиком прикрыт allowlist CrowdSec"
        fi
        [[ -n "$CS_EXTRA" ]] && info "в allowlist CrowdSec, но не в whitelist na_filter: $CS_EXTRA (они могут попасть под autoban na_filter)"
    fi
    # Датчик per-IP потолка. Считаем ТОТ ЖЕ срез, что режет правило `ct count`: только
    # входящие established на порты из tcp_ports=, без loopback и вайтлиста. v4.0 брал
    # весь `ss state established` — loopback-пары nginx↔xray (тысячи, и каждая считалась
    # дважды), исходящие плечи и вайтлист, до которых правило не доходит вовсе, — и
    # предупреждение горело вечно, подталкивая поднять CONN_LIMIT, т.е. ослабить
    # защиту от exhaustion ради несуществующей проблемы (issue #31).
    chain_load
    CLIM="$(grep -oE 'ct count over [0-9]+' <<<"$NA_CHAIN" | head -1 | grep -oE '[0-9]+')"
    if [[ -n "$CLIM" ]]; then
        # порты — из живых правил: маркер tcp_ports= устаревает после ручной правки
        TCPP_INST="$(fw_ports tcp)"
        if [[ -z "${TCPP_INST:-}" ]]; then
            info "per-IP лимит $CLIM есть, но список портов правила неизвестен (ни в правилах, ни в protect.conf/маркере) — датчик пропущен"
        else
            if ! MAXIP="$(conn_per_ip_max "$TCPP_INST")"; then
                info "макс. входящих конн. с одного IP: не измерено"
            elif [[ "$MAXIP" -ge $((CLIM*80/100)) ]]; then
                wrn "макс. входящих конн. с одного IP = $MAXIP при CONN_LIMIT=$CLIM (≥80%, порты $TCPP_INST) — за CGNAT возможны дропы, подними CONN_LIMIT"
            else
                pass "макс. входящих конн. с одного IP = $MAXIP / CONN_LIMIT $CLIM (порты $TCPP_INST, без loopback и вайтлиста — запас есть)"
            fi
        fi
    fi
    # Наборы per-IP лимитеров. До v4.1.3 — без timeout: адреса копятся до ребута, и на
    # полном наборе новые клиенты на порт отсекаются (для ssh4 — новый IP админа в бан).
    # максимум считаем ОТДЕЛЬНО по наборам без timeout: ✘ — про них (режут клиентов),
    # заполненный набор с timeout — другой случай (флуд, лимит отключается)
    DS_MAX=-1; DS_MAXN=""; DS_NT=0; DS_N=0
    # без timeout — два разных отказа: лимитер «в лимите → accept» (SYN/UDP/SSH/ICMP/node-port)
    # на полном наборе РЕЖЕТ новых клиентов; анти-скан (ps*/psc*, «превысил → suspect/бан») —
    # СЛЕПНЕТ: новые сканеры не попадают ни в suspect, ни в бан (на ноде флота ps4 стоял на 100%)
    DS_CMAX=-1; DS_CMAXN=""; DS_PMAX=-1; DS_PMAXN=""
    while IFS=$'\t' read -r _dn _dc _ds _dt; do
        [[ -n "$_dn" ]] || continue
        DS_N=$((DS_N+1))
        (( _dc * 100 / _ds > DS_MAX )) && { DS_MAX=$(( _dc * 100 / _ds )); DS_MAXN="$_dn ($_dc из $_ds)"; }
        if [[ "$_dt" == "0" ]]; then
            DS_NT=$((DS_NT+1))
            if [[ "$_dn" =~ ^psc?[46]$ ]]; then
                (( _dc * 100 / _ds > DS_PMAX )) && { DS_PMAX=$(( _dc * 100 / _ds )); DS_PMAXN="$_dn ($_dc из $_ds)"; }
            else
                (( _dc * 100 / _ds > DS_CMAX )) && { DS_CMAX=$(( _dc * 100 / _ds )); DS_CMAXN="$_dn ($_dc из $_ds)"; }
            fi
        fi
    done < <(dynset_fill 2>/dev/null)
    if [[ "$DS_N" -gt 0 ]]; then
        if [[ "$DS_CMAX" -ge 80 ]]; then
            bad "наборы-лимитеры без timeout (правила ≤4.1.2) заполнены до ${DS_CMAX}%: $DS_CMAXN — на 100% новые клиенты на порт отсекаются. Ре-ран protect (4.1.3+); пожарно: systemctl reload-or-restart na-firewall (сбросит и баны)"
        fi
        if [[ "$DS_PMAX" -ge 80 ]]; then
            wrn "анти-скан без timeout (правила ≤4.1.2) заполнен до ${DS_PMAX}%: $DS_PMAXN — на 100% новые сканеры не попадают ни в suspect, ни в бан (клиентов не режет). Ре-ран protect (4.1.3+)"
        fi
        if [[ "$DS_NT" -gt 0 && "$DS_CMAX" -lt 80 && "$DS_PMAX" -lt 80 ]]; then
            wrn "наборы-лимитеры без timeout ($DS_NT шт., правила ≤4.1.2): адреса копятся до ребута, сейчас максимум ${DS_CMAX}% у лимитеров клиентов${DS_CMAXN:+ ($DS_CMAXN)}. На 100% новые клиенты на порт отсекаются: ре-ран protect (4.1.3+)"
        elif [[ "$DS_NT" -eq 0 && "$DS_MAX" -ge 80 ]]; then
            wrn "набор-лимитер заполнен на ${DS_MAX}%: $DS_MAXN — флуд с множества адресов; на 100% лимит перестаёт действовать для новых адресов (клиентов не режет)"
        elif [[ "$DS_NT" -eq 0 ]]; then
            pass "наборы-лимитеры с timeout, максимум заполнения ${DS_MAX}% ($DS_MAXN)"
        fi
    fi
    unset _dn _dc _ds _dt DS_CMAX DS_CMAXN DS_PMAX DS_PMAXN
    # Порты: живые правила ↔ protect.conf ↔ маркер. Живые — то, что действует; conf — то,
    # что применит ре-ран protect; маркер пишет только прогон protect. Ручная правка правил
    # (порт добавлен `nft add rule`) живёт до ре-рана — и молча исчезает (аудит флота).
    for _pr in tcp udp; do
        _K=TCP_PORTS; _mk=tcp_ports; [[ "$_pr" == udp ]] && { _K=UDP_PORTS; _mk=udp_ports; }
        _live="$(fw_live_ports "$_pr")"
        _conf="$(csv_norm "$(conf_val "$CONF_DIR/protect.conf" "$_K")")"
        _mark="$(csv_norm "$(mark_val "$_mk")")"
        if conf_has "$CONF_DIR/protect.conf" "$_K" && [[ "$_live" != "$_conf" ]]; then
            _gone="$(comm -23 <(tr ',' '\n' <<<"$_live" | grep . | sort) <(tr ',' '\n' <<<"$_conf" | grep . | sort) | paste -sd, -)"
            _new="$(comm -13 <(tr ',' '\n' <<<"$_live" | grep . | sort) <(tr ',' '\n' <<<"$_conf" | grep . | sort) | paste -sd, -)"
            wrn "${_pr^^}-порты в живых правилах (${_live:-нет}) ≠ $_K в protect.conf (${_conf:-нет}): ре-ран protect${_gone:+ закроет $_gone}${_new:+${_gone:+,} откроет $_new}. Ручная правка? Перенеси в $_K"
        elif [[ -n "$_mark" && "$_mark" != "$_live" ]]; then
            info "маркер protect.installed устарел: ${_mk}=$_mark, в правилах ${_live:-нет} — сенсоры берут порты из правил"
        fi
    done
    unset _pr _K _mk _live _conf _mark _gone _new
    # Хэш файла автозагрузки (protect v4.2 пишет nft_sha256 в маркер): несовпадение = файл
    # правили руками, а ре-ран protect его молча перезапишет.
    NFT_SHA_MARK="$(mark_val nft_sha256)"
    if [[ -n "$NFT_SHA_MARK" && -r "$NFT_FILE" ]]; then
        NFT_SHA_NOW="$(file_sha256 "$NFT_FILE")"
        if [[ -n "$NFT_SHA_NOW" && "$NFT_SHA_NOW" != "$NFT_SHA_MARK" ]]; then
            wrn "$NFT_FILE правлен руками после прогона protect (sha256 ≠ маркеру) — свои правила держи в $(mark_val include_dir | grep . || echo "$CONF_DIR/na_filter.d")/input/*.nft; ре-ран protect 4.4 остановится и покажет, что пропадёт (NA_LOCAL_RULES=keep — перенести)"
        else
            [[ -n "$NFT_SHA_NOW" ]] && pass "$NFT_FILE совпадает с записанным protect (ручных правок нет)"
        fi
    fi
    # Именованные счётчики дропов (protect v4.2): лог ограничен по скорости, счётчик — нет
    FW_CNT="$(fw_counters)"
    [[ -n "$FW_CNT" ]] && info "счётчики дропов na_filter (с загрузки правил): $FW_CNT"
    # v3.0 компоненты
    if nft list set inet na_filter suspect_v4 >/dev/null 2>&1; then
        SUSP="$(nft_set_count inet na_filter suspect_v4)"; [[ "$SUSP" =~ ^[0-9]+$ ]] || SUSP=0
        info "ban-once: suspect (наблюдение) v4=$SUSP"
    fi
    if nft list set inet na_filter blocklist_v4 >/dev/null 2>&1; then
        BL4="$(nft_set_count inet na_filter blocklist_v4)"; [[ "$BL4" =~ ^[0-9]+$ ]] || BL4=0
        [[ "$BL4" -gt 0 ]] && pass "threat-блоклисты: v4=$BL4 записей (na-blocklist-update)" \
            || wrn "blocklist_v4 пуст — фиды не подтянулись? journalctl -t na-blocklist"
        if [[ -f "$STATE_DIR/blocklist.last" ]]; then
            if _bls="$(mark_age blocklist "$(date +%s)")"; then
                info "последнее обновление блоклистов: $(( _bls/3600 ))ч назад"
            else
                info "последнее обновление блоклистов: не измерено"
            fi
        fi
    fi
    if nft list set inet na_filter mgmt_blocklist_v4 >/dev/null 2>&1; then
        ML4="$(nft_set_count inet na_filter mgmt_blocklist_v4)"; [[ "$ML4" =~ ^[0-9]+$ ]] || ML4=0
        ML6="$(nft_set_count inet na_filter mgmt_blocklist_v6)"; [[ "$ML6" =~ ^[0-9]+$ ]] || ML6=0
        [[ $(( ML4 + ML6 )) -gt 0 ]] && pass "списки MGMT_BLOCKLIST_URLS (порты управления): v4=$ML4 v6=$ML6 записей" \
            || wrn "mgmt_blocklist пуст — список не скачался? journalctl -t na-blocklist"
        if [[ -f "$STATE_DIR/mgmt_blocklist.last" ]]; then
            if _bls="$(mark_age mgmt_blocklist)"; then
                info "последнее обновление списков MGMT_BLOCKLIST_URLS: $(( _bls/3600 ))ч назад"
            else
                info "последнее обновление списков MGMT_BLOCKLIST_URLS: не измерено"
            fi
        fi
    fi
    if nft list set inet na_filter na_fleet_v4 >/dev/null 2>&1; then
        FL4="$(nft_set_count inet na_filter na_fleet_v4)"; [[ "$FL4" =~ ^[0-9]+$ ]] || FL4=0
        [[ "$FL4" -gt 0 ]] && pass "fleet-sync: $FL4 нод флота в whitelist" \
            || wrn "na_fleet пуст — панель/токен? journalctl -t na-fleet-sync"
        # свежесть: fail-safe last-known-good нем — протухший токен/сменившийся API
        # панели молча заморозил бы сет. Ругаемся, если синка не было > 3× интервала.
        if [[ -f "$STATE_DIR/fleet-sync.last" ]]; then
            if _age="$(mark_age fleet-sync)"; then
                # интервал: сперва из самого таймера (ground truth), затем из protect.conf.
                # ВАЖНО: conf пишется идиомой `: "${KEY:=value}"`, поэтому наивный
                # парс `^FLEET_SYNC_INTERVAL=` не матчил НИКОГДА — интервал молча
                # считался 5min и всякий более редкий синк выглядел «протухшим».
                _iv="$(awk -F= '/^OnUnitActiveSec=/{print $2; exit}' /etc/systemd/system/na-fleet-sync.timer 2>/dev/null)"
                [[ -n "$_iv" ]] || _iv="$(conf_val "$CONF_DIR/protect.conf" FLEET_SYNC_INTERVAL)"
                _ivs="$(systime_to_s "${_iv:-5min}")"; [[ "$_ivs" -ge 60 ]] || _ivs=300
                if [[ "$_age" -gt $((_ivs*3)) ]]; then
                    wrn "последний успешный fleet-sync $((_age/60)) мин назад (> 3× интервала) — токен протух/панель сменила API? journalctl -t na-fleet-sync"
                else
                    info "последний fleet-sync: $((_age/60)) мин назад (свежо)"
                fi
            else
                info "последний fleet-sync: не измерено"
            fi
        else
            info "штампа fleet-sync ещё нет (первый синк не завершился успешно)"
        fi
    fi
elif [[ "$FW_MODE_INST" == "skip" ]]; then
    info "na_filter не ставилась осознанно (FW_MODE=skip) — порты не блокируются; закрыть позже: FW_MODE=strict ре-ран protect"
else
    wrn "na_filter не активна — защита не стоит (запусти 🛡 protect)"
fi
# ctguard (отдельная таблица)
if nft list table inet na_ctguard >/dev/null 2>&1; then
    ENF=$(awk -F= '/^NA_CTG_ENFORCE/{print $2}' /etc/node-accelerator/ctguard.conf 2>/dev/null)
    PH4="$(nft_set_count inet na_ctguard phantom_v4)"; [[ "$PH4" =~ ^[0-9]+$ ]] || PH4=0
    PH6="$(nft_set_count inet na_ctguard phantom_v6)"; [[ "$PH6" =~ ^[0-9]+$ ]] || PH6=0
    # Правила переживают остановку таймера и переключение режима. Старый бан
    # продолжает действовать даже в observe, пока набор не очищен.
    CTG_RUN=1
    systemctl is-active --quiet na-ctguard.timer 2>/dev/null || { CTG_RUN=0; wrn "na-ctguard.timer не active — фантомы не снимаются"; }
    if [[ "${ENF:-0}" == 1 && "$CTG_RUN" == 0 ]]; then
        info "ctguard в режиме ENFORCE, но без таймера новых блокировок не будет (сейчас в блоке: $(( PH4 + PH6 )))"
    elif [[ "${ENF:-0}" == 1 ]]; then
        pass "ctguard ENFORCE активен (фантомов в блоке: $(( PH4 + PH6 )))"
    elif (( PH4 + PH6 > 0 )); then
        wrn "ctguard в observe-режиме, но остались действующие блокировки: v4=$PH4 v6=$PH6"
    else
        info "ctguard в observe-режиме (только лог; NA_CTG_ENFORCE=1 для эвикта)"
    fi
fi
# synproxy degraded-маркер
if [[ -f "$STATE_DIR/.synproxy-degraded" ]]; then
    bad "SYNPROXY DEGRADED: $(cat "$STATE_DIR/.synproxy-degraded") — защита без synproxy"
fi
# Взведённый сейфти-таймер: protect в неинтерактиве оставляет na-fw-safety активным.
# Если не снять — na_filter САМОУДАЛИТСЯ через SAFETY_DELAY. Ловим это громко.
if safety_armed; then
    bad "ВЗВЕДЁН сейфти-таймер na-fw-safety — na_filter СКОРО САМОУДАЛИТСЯ! Подтверди после проверки доступа: $(na_confirm_cmd)"
fi
# Сейфти УЖЕ сработал: таблица снята И автозагрузка правил выключена (иначе локаут-руллсет
# вернулся бы после ребута уже без подстраховки). Значит защиты сейчас нет — это не шум.
if [[ -f "$STATE_DIR/safety-fired.last" ]]; then
    if _sfd="$(mark_age safety-fired)"; then
        bad "СЕЙФТИ СРАБАТЫВАЛ $(( _sfd/60 )) мин назад: na_filter снята, автозагрузка выключена — защиты НЕТ. Проверь SSH_PORT/WHITELIST и прогони protect заново."
    else
        # когда именно — не разобрать, но сам файл уже говорит, что правила сняты
        bad "СЕЙФТИ СРАБАТЫВАЛ (время: не измерено): na_filter снята, автозагрузка выключена — защиты НЕТ. Проверь SSH_PORT/WHITELIST и прогони protect заново."
    fi
fi
# Таблица есть, а автозагрузки нет → после ребута нода останется без правил.
if nft -t list table inet na_filter >/dev/null 2>&1 \
   && [[ -f /etc/systemd/system/na-firewall.service ]] \
   && ! systemctl is-enabled --quiet na-firewall.service 2>/dev/null; then
    wrn "na_filter активна, но na-firewall.service ВЫКЛЮЧЕН — после ребута правила не поднимутся. Лечится повторным прогоном protect."
fi
# Дистрибутивный nftables.service: ExecStop/ExecReload = `flush ruleset`, и его конфиг
# обычно начинается с того же. Включённым его оставили старые версии protect (на флоте —
# enabled+active на части нод): любой restart/reload этого юнита сносит ВСЕ таблицы —
# na_filter, CrowdSec, Docker.
NFTS_ST=""
systemctl is-enabled --quiet nftables.service 2>/dev/null && NFTS_ST="enabled"
systemctl is-active --quiet nftables.service 2>/dev/null && NFTS_ST+="${NFTS_ST:++}active"
if [[ -n "$NFTS_ST" ]] && grep -qE '^[[:space:]]*flush[[:space:]]+ruleset' /etc/nftables.conf 2>/dev/null; then
    wrn "nftables.service $NFTS_ST, а /etc/nftables.conf делает flush ruleset — restart/reload этого юнита снесёт все таблицы (na_filter, CrowdSec, Docker). Если конфиг не ведёшь сам: systemctl disable nftables.service (без stop/--now)"
fi
# Порты, опубликованные через DNAT (Docker -p, ручные relay), идут хуком forward мимо
# input-цепочки na_filter: strict их не закрывает, autoban/блоклисты/лимиты не действуют.
# protect v4.2 умеет их стеречь, если в живом forward остался переход в dnat_guard.
DNAT_P="$(dnat_ports)"
if [[ -n "$DNAT_P" ]]; then
    case "$(dnat_guard_live)" in
        1) info "опубликованы через DNAT: $DNAT_P — под защитой na_filter (dnat_guard=1)" ;;
        0)  FWD_OWN="$(foreign_hook forward)"
            if [[ -n "$FWD_OWN" ]]; then info "опубликованы через DNAT мимо na_filter: $DNAT_P — но forward стерегут другие таблицы: $FWD_OWN (что именно они режут, смотри в них)"
            else wrn "опубликованы через DNAT мимо na_filter: $DNAT_P — переход в dnat_guard в живом forward не найден (protect v4.2 — dnat_guard)"; fi ;;
        *) info "опубликованы через DNAT: $DNAT_P — na_filter не стоит или не прочитана, она их не стережёт" ;;
    esac
fi
# Публичные слушатели вне разрешённых портов и разрешённые порты без слушателя. При strict
# первые отрезаны (сервис доступен только из whitelist/флота — на флоте так «молчал»
# агент мониторинга, а его опросы копились в логе как скан); вне strict — открыты миру.
FW_TCP_OK="$(fw_ports tcp)"; FW_UDP_OK="$(fw_ports udp)"
case "$FW_POLICY_NOW" in
    drop) FW_MODE_NOW=strict ;;
    accept) FW_MODE_NOW=open ;;
    *) FW_MODE_NOW=none ;;
esac
SSH_OK="$(csv_norm "$(mark_val ssh_port),$(detect_ssh_port 2>/dev/null)")"
NODE_OK="$(csv_norm "$(mark_val node_port),$(detect_node_port 2>/dev/null)")"
LST_OUT=""
while IFS=$'\t' read -r _a _p _pr; do
    [[ -n "$_p" ]] && addr_public "$_a" || continue
    [[ ",$FW_TCP_OK,$SSH_OK,$NODE_OK," == *",$_p,"* || ",$DNAT_P," == *",$_p/tcp,"* ]] && continue
    [[ " $LST_OUT " == *" tcp/$_p("* ]] || LST_OUT+="${LST_OUT:+ }tcp/$_p($_pr)"
done < <(listen_rows tcp)
while IFS=$'\t' read -r _a _p _pr; do
    [[ -n "$_p" ]] && addr_public "$_a" || continue
    # DHCP/NTP/mDNS-клиенты: ответы им проходят по conntrack, «сервисом» они не являются
    case "$_p" in 67|68|123|546|547|5353) continue;; esac
    [[ ",$FW_UDP_OK," == *",$_p,"* || ",$DNAT_P," == *",$_p/udp,"* ]] && continue
    [[ " $LST_OUT " == *" udp/$_p("* ]] || LST_OUT+="${LST_OUT:+ }udp/$_p($_pr)"
done < <(listen_rows udp)
if [[ -n "$LST_OUT" ]]; then
    case "$FW_MODE_NOW" in
        strict) info "слушают публично, но strict их режет (доступны только whitelist/флоту): $LST_OUT — если сервис нужен всем, добавь порт в TCP_PORTS/UDP_PORTS" ;;
        # open — по замыслу (динамические inbound'ы 3x-ui): открыты, но с per-IP лимитами
        open)   info "слушают вне перечисленных портов (FW_MODE=open — открыты по замыслу, с per-IP лимитами): $LST_OUT" ;;
        *)      IN_OWN="$(foreign_hook input drop)"
                if [[ -n "$IN_OWN" ]]; then info "слушают публично, na_filter не стоит, но input закрывает другой файрвол ($IN_OWN): $LST_OUT — что из них открыто, решает он"
                else wrn "слушают публично вне разрешённых портов и открыты миру (na_filter ${FW_MODE_NOW:-нет} — правил нет): $LST_OUT"; fi ;;
    esac
fi
NOL=""
for _p in ${FW_TCP_OK//,/ }; do
    [[ ",$DNAT_P," == *",$_p/tcp,"* ]] && continue
    awk -F'\t' -v p="$_p" '$2 == p && $1 !~ /^(127\.|::1$)/ { f = 1 } END { exit !f }' <<<"$(listen_rows tcp)" || NOL+="${NOL:+ }tcp/$_p"
done
for _p in ${FW_UDP_OK//,/ }; do
    [[ ",$DNAT_P," == *",$_p/udp,"* ]] && continue
    awk -F'\t' -v p="$_p" '$2 == p && $1 !~ /^(127\.|::1$)/ { f = 1 } END { exit !f }' <<<"$(listen_rows udp)" || NOL+="${NOL:+ }udp/$_p"
done
[[ -n "$NOL" && "$FW_MODE_NOW" != none ]] && info "разрешены в файрволе, но никто не слушает: $NOL (лишняя дыра — убери из TCP_PORTS/UDP_PORTS, если сервиса не будет)"
unset _a _p _pr
if command -v cscli >/dev/null 2>&1; then
    systemctl is-active --quiet crowdsec && pass "CrowdSec агент активен" || wrn "CrowdSec установлен, но не active"
    systemctl is-active --quiet crowdsec-firewall-bouncer && pass "firewall-bouncer активен" || wrn "bouncer не active"
    # `cscli decisions list -o raw` печатает CSV С ЗАГОЛОВКОМ, и он попадал в счёт: на
    # пустом списке выходило «decisions: 1» — читается как «один бан есть» (issue #32).
    # Срезаем первую строку (`-o json` + jq не годится: jq на ноде не обязателен).
    # grep -vc печатает 0 И возвращает rc=1, когда совпадений нет → наивный `|| echo 0`
    # дописывал ВТОРОЙ ноль и строка выходила битой. Берём значение, потом валидируем.
    # С `-a`: без него cscli показывает только локальные решения, а bouncer режет и
    # community-блоклист (CAPI, на флоте ~25 тыс. адресов — «1 решение» в отчёте).
    if DEC="$(cs_decisions)"; then
        read -r DEC_L DEC_C <<<"$DEC"
        info "CrowdSec decisions (активные баны): ${DEC_L:-0} локальных (crowdsec/cscli), ${DEC_C:-0} из CAPI/списков"
    else
        info "CrowdSec decisions: не измерено (cscli не ответил)"; DEC_C=0
    fi
    CS_SCOPE="$(mark_val crowdsec_scope)"
    if CS_LIVE="$(cs_live_scope)"; then
        case "$CS_LIVE" in
            ports:*)
                info "блок-листы CrowdSec действуют только на портах ${CS_LIVE#ports:} (по живым правилам$([[ -z "$CS_SCOPE" ]] && echo ', настроено вручную'))" ;;
            all)
                if [[ "$CS_SCOPE" == all ]]; then
                    info "блок-листы CrowdSec действуют на ВСЕ порты (CROWDSEC_SCOPE=all — выбор оператора)"
                elif [[ "${DEC_C:-0}" -gt 0 ]]; then
                    wrn "bouncer CrowdSec (priority -10, раньше na_filter) режет ${DEC_C} адресов CAPI/списков на ВСЕХ портах — в т.ч. мобильный CGNAT; protect v4.2 сужает до SSH (CROWDSEC_SCOPE=ssh)"
                else
                    info "таблица bouncer'а ip crowdsec присутствует (priority -10, раньше na_filter; область — все порты)"
                fi ;;
            none)
                if [[ "$(( ${DEC_L:-0} + ${DEC_C:-0} ))" -gt 0 ]]; then
                    wrn "решений CrowdSec $(( ${DEC_L:-0} + ${DEC_C:-0} )), а правил, которые их применяют, нет (bouncer в set-only без своих правил?) — блок-листы никого не режут: ре-ран protect (CROWDSEC_SCOPE=ssh|all)"
                else
                    info "таблицы bouncer'а есть, правил нет (решений тоже нет)"
                fi ;;
        esac
    fi
    # откуда CrowdSec вообще берёт события: на флоте — только journal sshd
    CS_ACQ="$(cs_acquis | paste -sd' ' -)"
    if [[ -n "$CS_ACQ" ]]; then
        if ! grep -qviE 'ssh' <<<"$(tr ' ' '\n' <<<"$CS_ACQ")"; then
            info "CrowdSec читает: $CS_ACQ — только sshd: атаки на сервисные порты он не видит (их держит na_filter)"
        else
            info "CrowdSec читает: $CS_ACQ"
        fi
    fi
else
    info "CrowdSec не установлен (ставится модулем 🛡 protect)"
fi

# ─── Слушающие порты ─────────────────────────────────────────────────────────
title "Слушающие порты"
ss -tulnH 2>/dev/null | awk '{print $1, $5}' | sort -u | sed 's/^/  /' | head -25

# ─── Сеть (быстрый тест) ─────────────────────────────────────────────────────
title "Сеть"
EXTIP="$(curl -fsS --max-time 4 https://api.ipify.org 2>/dev/null || true)"
[[ -n "$EXTIP" ]] && info "Внешний IPv4: $EXTIP"
# IPv6 default-route: на нодах где v6 включён осознанно (напр. CDN-origin) его пропажа
# после смены сети/провайдера тихо ломает v6-клиентов. Показываем факт, без warn
# (v4-only ноды — легитимный кейс).
if [[ -n "$(ip -6 route show default 2>/dev/null)" ]]; then
    info "IPv6 default-route: есть ($(ip -6 route show default 2>/dev/null | awk '{print $3; exit}'))"
else
    info "IPv6 default-route: нет (v4-only нода)"
fi
# UDP RcvbufErrors (v4 + v6) — датаграммы, отброшенные до приложения: приёмный буфер
# сокета полон. Счётчик копится с загрузки, и одна давняя вспышка горела ▲ вечно (аудит
# флота: на всех нодах при нулевом приросте). ▲ — только по росту за окно с прошлого
# запуска и по доле от принятых. Чьи это сокеты: при публичном UDP-слушателе — входящий
# QUIC/Hysteria2/TUIC; без него — исходящие UDP xray/DNS с буфером по умолчанию.
UDP_SVC=0
while IFS=$'\t' read -r _a _p _pr; do
    [[ -n "$_p" ]] && addr_public "$_a" || continue
    case "$_p" in 67|68|123|546|547|5353) continue;; esac
    UDP_SVC=1; break
done < <(listen_rows udp)
unset _a _p _pr
if [[ "$UDP_SVC" == 1 ]]; then UDP_CTX="входящий UDP (QUIC/Hysteria2/TUIC): поднять rmem_max/PPS"
else UDP_CTX="UDP-слушателей нет — это исходящие сокеты (xray/DNS) с буфером по умолчанию: net.core.rmem_default=$(val net.core.rmem_default)"; fi
if [[ "$DW" -ge 0 && "$D_UDPERR" -ge 0 ]]; then
    if [[ "$D_UDPERR" -gt 0 ]] && { [[ "$D_UDPIN" -le 0 ]] || [[ $(( D_UDPERR * 1000 / D_UDPIN )) -ge 1 ]]; }; then
        wrn "UDP RcvbufErrors +$D_UDPERR за $(dw_h) ($(awk -v e="$D_UDPERR" -v d="$D_UDPIN" 'BEGIN{ printf "%.2f", (d > 0 ? e * 100 / d : 100) }')% принятых) — $UDP_CTX"
    elif [[ "$D_UDPERR" -gt 0 ]]; then
        info "UDP RcvbufErrors +$D_UDPERR за $(dw_h) (<0.1% принятых — шум)"
    else
        pass "UDP RcvbufErrors не растут (за $(dw_h) +0; с загрузки $C_UDPERR)"
    fi
elif [[ "$C_UDPERR" -gt 0 && "$C_UDPIN" -gt 0 && $(( C_UDPERR * 100 / C_UDPIN )) -ge 1 ]]; then
    wrn "UDP RcvbufErrors = $C_UDPERR с загрузки (≥1% принятых) — $UDP_CTX; рост покажет следующий запуск"
else
    info "UDP RcvbufErrors = $C_UDPERR с загрузки (рост к следующему запуску покажет дельта — снимок сохранён)"
fi
# TCP-память ядра кончалась: соединения при этом не тормозят, а рвутся — и нигде, кроме счётчика, этого не видно
TCP_OOM="$(awk '/^TcpExt:/{ if (!h) { for (i = 2; i <= NF; i++) n[i] = $i; h = 1; next } for (i = 2; i <= NF; i++) if (n[i] == "TCPAbortOnMemory") print $i }' /proc/net/netstat 2>/dev/null)"
if [[ "$TCP_OOM" =~ ^[0-9]+$ ]] && (( TCP_OOM > 0 )); then
    TCP_OOM_T="ядро рвало TCP-соединения из-за нехватки TCP-памяти: TCPAbortOnMemory=$TCP_OOM с загрузки (tcp_mem=$(val net.ipv4.tcp_mem | tr '\t' ' '), потолок буфера $(val net.ipv4.tcp_rmem | awk '{print $3}'))"
    if (( TCP_OOM >= 100 )); then wrn "$TCP_OOM_T — на нодах до 8 ГБ его снижает ре-ран optimize 4.4"
    else info "$TCP_OOM_T"; fi
fi
unset TCP_OOM TCP_OOM_T
# Переполнение accept-очереди: SYN/ACK отброшен, клиент ждёт ретрансмита (секунды)
if [[ "$DW" -ge 0 && "$D_LOVF" -ge 0 ]]; then
    if [[ "$D_LOVF" -gt 0 ]]; then
        wrn "accept-очередь переполнялась: ListenOverflows +$D_LOVF (ListenDrops +$D_LDROP) за $(dw_h) (somaxconn=$(val net.core.somaxconn)) — приложение не успевает accept'ить"
    else
        pass "accept-очереди не переполнялись за $(dw_h)"
    fi
elif [[ "$C_LOVF" -gt 0 ]]; then
    info "ListenOverflows = $C_LOVF (ListenDrops = $C_LDROP) с загрузки (рост покажет следующий запуск)"
fi
if command -v ping >/dev/null; then
    RTT="$(ping -c2 -W2 1.1.1.1 2>/dev/null | awk -F'/' '/rtt|round-trip/{print $5" ms"}')"
    [[ -n "$RTT" ]] && info "RTT до 1.1.1.1: avg $RTT" || info "ICMP-тест не прошёл (возможно ICMP режется аптайм-провайдером)"
fi

# ─── Стек ноды (remnanode) и сертификаты ─────────────────────────────────────
title "Стек ноды и сертификаты"
if command -v docker >/dev/null 2>&1; then
    # `docker inspect -f` по несуществующему контейнеру (29.x) печатает в stdout ПУСТУЮ
    # строку и только потом падает: `… || echo absent` давал "\nabsent", ветка absent
    # была недостижима, и на панель-боксе/CDN-origin сенсор рапортовал ложный ✘
    # «node-агент лежит» (issue #27/#33). Имя контейнера — ручка NA_NODE_CONTAINER.
    RN_ST="$(docker inspect -f '{{.State.Status}}' "$NA_NODE_CONTAINER" 2>/dev/null | tr -d '[:space:]')"
    [[ -n "$RN_ST" ]] || RN_ST=absent
    if [[ "$RN_ST" == "running" ]]; then
        RN_RC="$(docker inspect -f '{{.RestartCount}}' "$NA_NODE_CONTAINER" 2>/dev/null | tr -d '[:space:]')"
        [[ "$RN_RC" =~ ^[0-9]+$ ]] || RN_RC=0
        RN_SE="$(docker logs --since 1h "$NA_NODE_CONTAINER" 2>&1 | grep -c 'SPAWN_ERROR' || true)"
        if [[ "${RN_SE:-0}" -gt 0 ]]; then
            bad "$NA_NODE_CONTAINER: running, но $RN_SE SPAWN_ERROR за час — xray не стартует (сверь node-address в панели: коллизия IP?)"
        elif [[ "${RN_RC:-0}" -gt 3 ]]; then
            wrn "$NA_NODE_CONTAINER: running, но RestartCount=$RN_RC — контейнер флапает (docker logs $NA_NODE_CONTAINER)"
        else
            pass "$NA_NODE_CONTAINER: running (рестартов $RN_RC, SPAWN_ERROR за час нет)"
        fi
    elif [[ "$RN_ST" == "absent" ]]; then
        info "$NA_NODE_CONTAINER: контейнера нет (бокс без Remnawave node-агента — панель/CDN-origin? иначе задай NA_NODE_CONTAINER=<имя>)"
    else
        bad "$NA_NODE_CONTAINER: статус '$RN_ST' (не running) — node-агент лежит"
    fi
else
    info "docker не установлен — сенсор node-контейнера пропущен"
fi
# Правила node-порта могут исчезнуть из работающей цепочки при сохранённом
# маркере. Смотрим и локальные фрагменты: имя набора cc4_* для них необязательно.
NP_DET="$(detect_node_port || true)"
if [[ -n "$NP_DET" ]]; then
    # только strict: в open правил на порт агента нет намеренно — все порты и так открыты
    if [[ -n "$NA_CHAIN" && "$FW_POLICY_NOW" != drop ]]; then
        info "node-agent порт(ы): $NP_DET (политика input — ${FW_POLICY_NOW:-не прочитана}, сверка с файрволом делается в strict)"
    elif [[ -n "$NA_CHAIN" ]]; then
        NP_FW="$(mark_val node_port)"; NP_TCPP="$(mark_val tcp_ports)"
        NP_MISS=""; NP_MARK_MISS=""
        for _np in ${NP_DET//,/ }; do
            input_has_dport "$_np" || NP_MISS+="${NP_MISS:+,}$_np"
            if [[ -f "$STATE_DIR/protect.installed" && ",$NP_FW,$NP_TCPP," != *",$_np,"* ]] \
               && ! grep -qE "^[^#]*(tcp|th) dport[^#]*[^0-9]$_np([^0-9]|\$)" "$CONF_DIR"/na_filter.d/input/*.nft 2>/dev/null; then
                NP_MARK_MISS+="${NP_MARK_MISS:+,}$_np"
            fi
        done
        # правила нет, но панель на связи — её адрес в WHITELIST, и он принят раньше любых портов
        NP_LIVE=""
        for _np in ${NP_MISS//,/ }; do
            [[ -n "$(ss -tnH state established 2>/dev/null | awk -v p="$_np" '{ l = $3; sub(/.*:/, "", l) } l == p && $4 !~ /^(127\.|\[::1\])/ { print; exit }')" ]] && NP_LIVE+="${NP_LIVE:+,}$_np"
        done
        if [[ -n "$NP_MISS" && "$NP_LIVE" == "$NP_MISS" ]]; then
            info "node-agent слушает :$NP_MISS, своего правила у порта нет, но соединение с панелью есть — она в WHITELIST. Сменится её адрес — обнови WHITELIST"
        elif [[ -n "$NP_MISS" ]]; then
            bad "node-agent слушает :$NP_MISS, но этого dport нет в живой input-цепочке — проверь правила или прогони protect (NODE_PORT=auto)"
        elif [[ -n "$NP_MARK_MISS" ]]; then
            wrn "node-agent слушает :$NP_MARK_MISS: в живых правилах порт есть, а в настройках protect (node_port=${NP_FW:-?}) — нет, ре-ран его закроет. Закрепить: NODE_PORT=…,$NP_MARK_MISS или фрагмент в na_filter.d/input"
        else
            pass "node-agent порт(ы) $NP_DET согласованы с живой цепочкой (node_port=${NP_FW:-?})"
        fi
        unset _np
    else
        info "node-agent порт(ы): $NP_DET (живая input-цепочка не прочитана)"
    fi
fi
# сертификаты: ближайший к истечению (LE / acme.sh / Caddy / nginx ssl_certificate /
# NA_CERT_PATHS). «Найден» — отдельный флаг: −1 дней раньше значил «не найдено», и
# просроченный серт терялся за следующим живым.
if command -v openssl >/dev/null 2>&1; then
    cert_scan || true
    if [[ "$CERT_FOUND" != 1 ]]; then
        # «сертов нет» и «сенсор слеп» были неотличимы и оба тихие: на selfsteal-ноде с
        # сертом в /opt/<стек>/certs это молчание означало «о протухании не предупредим
        # вообще» — ровно то, ради чего сенсор и нужен (issue #39).
        if tls_listening; then
            wrn "на :443/:8443 кто-то слушает, а TLS-сертификатов не нашёл — сенсор слеп: задай NA_CERT_PATHS='/путь/к/fullchain.pem …'"
        else
            info "TLS-сертификатов в стандартных путях не найдено (задай NA_CERT_PATHS, если selfsteal-серт лежит иначе)"
        fi
    elif [[ "$CERT_MIN" -lt 0 ]];  then bad  "TLS-серт ИСТЁК $(( -CERT_MIN )) дн назад ($CERT_MIN_F) — клиенты получают ошибку TLS; renewal сломан"
    elif [[ "$CERT_MIN" -eq 0 ]];  then bad  "TLS-серт истекает в ближайшие сутки ($CERT_MIN_F) — renewal сломан?"
    elif [[ "$CERT_MIN" -lt 7 ]];  then bad  "TLS-серт истекает через ${CERT_MIN} дн ($CERT_MIN_F) — renewal сломан?"
    elif [[ "$CERT_MIN" -lt 14 ]]; then wrn  "TLS-серт истекает через ${CERT_MIN} дн ($CERT_MIN_F) — проверь авто-renew"
    else pass "ближайший TLS-серт: ${CERT_MIN} дн до истечения ($CERT_MIN_F)"; fi
    if [[ "$CERT_STALE" -gt 0 ]]; then
        if [[ "$CERT_STALE_D" -lt 0 ]]; then _sd="истёк $(( -CERT_STALE_D )) дн назад"; else _sd="истекает через ${CERT_STALE_D} дн"; fi
        wrn "серт без обслуживающего сервиса: $CERT_STALE_F ($_sd$( [[ "$CERT_STALE" -gt 1 ]] && echo ", всего таких: $CERT_STALE")) — не нашёл ни renewal-конфига, ни контейнера/сервиса с этим путём. Брошенный — удали или NA_CERT_IGNORE='<глоб>'; если домен обслуживается — renewal сломан"
        unset _sd
    fi
else
    info "openssl не установлен — проверка сроков сертификатов пропущена"
fi

# ─── Здоровье: давление, диск, инциденты ─────────────────────────────────────
title "Здоровье: давление, диск, инциденты"
# PSI — стол ядра под нагрузкой ('some'). ▲ по avg60, а не avg10: 10-секундное окно
# ловит единичный всплеск (сборка initrd, logrotate), минутное — устойчивое давление.
if [[ -r /proc/pressure/cpu ]]; then
    for r in cpu memory io; do
        read -r A10 A60 <<<"$(awk '/^some/{ for (i = 1; i <= NF; i++) { if ($i ~ /^avg10=/) { a = $i; sub(/avg10=/, "", a) } if ($i ~ /^avg60=/) { b = $i; sub(/avg60=/, "", b) } } }
                                END { printf "%s %s", (a == "" ? 0 : a), (b == "" ? 0 : b) }' "/proc/pressure/$r" 2>/dev/null)"
        A10="${A10:-0}"; A60="${A60:-0}"
        if awk -v x="$A60" 'BEGIN{exit !(x+0>=10)}'; then wrn "PSI $r some avg60=${A60}% (avg10=${A10}%) — устойчивый стол ядра"
        else info "PSI $r some avg60=${A60}% avg10=${A10}%"; fi
    done
else
    # Три состояния вместо двух: «ядро без CONFIG_PSI» ≠ «PSI собран, но выключен по
    # умолчанию». XanMod (тот, что ставит сам тулкит) — второй случай, и v4.0 объяснял
    # его «старым ядром» на ядре 6.18: сенсор давления молчал на 100% боксов, а строка
    # выглядела как штатное «на этом железе не поддерживается» (issue #37).
    case "$(psi_state)" in
        off-by-default)
            info "PSI выключен в сборке ядра (CONFIG_PSI_DEFAULT_DISABLED=y) — включи ENABLE_PSI=1 ре-раном optimize (допишет psi=1 в GRUB) + ребут" ;;
        absent)
            info "PSI не собран в этом ядре (нет CONFIG_PSI) — давление не измеряется" ;;
        *)
            info "PSI недоступен: /proc/pressure нет, конфиг ядра не прочитать" ;;
    esac
fi
# Диск + inodes (лог-флуд жрёт inodes раньше места)
DSP="$(df -P / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5);print $5}')"
DIN="$(df -Pi / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5);print $5}')"
if [[ "${DSP:-0}" -ge 85 ]] 2>/dev/null; then wrn "/ занят на ${DSP}%"; else info "/ занят на ${DSP:-?}%"; fi
if [[ "${DIN:-0}" -ge 85 ]] 2>/dev/null; then wrn "inodes / заняты на ${DIN}% (лог-флуд?)"; else info "inodes /: ${DIN:-?}%"; fi

# Лог-флуд. Процент диска — слишком поздний сигнал: он спокоен, пока один access.log
# растёт на сотни МБ в сутки, а на маленьком диске это упирается в 100% за недели. Диск
# на 100% выглядит тише, чем есть: контейнеры перестают писать логи (нода становится
# ненаблюдаемой), а acme.sh не может обновить сертификат.
LOGBIG="$(find /var/log -xdev -type f -size +500M -printf '%s %p\n' 2>/dev/null | sort -rn | head -1)"
if [[ -n "$LOGBIG" ]]; then
    wrn "крупный лог: $(awk '{printf "%.1f ГБ  %s", $1/1073741824, $2}' <<<"$LOGBIG") — ротация не поспевает"
else
    pass "файлов >500 МБ в /var/log нет"
fi
# Логи контейнеров живут вне /var/log, и logrotate их не видит вообще: кап задаётся
# только в /etc/docker/daemon.json (log-opts max-size) и лишь для НОВЫХ контейнеров.
DKBIG="$(find /var/lib/docker/containers -xdev -type f -name '*-json.log' -size +200M -printf '%s %p\n' 2>/dev/null | sort -rn | head -1)"
[[ -n "$DKBIG" ]] && wrn "json-лог контейнера: $(awk '{printf "%.1f ГБ", $1/1073741824}' <<<"$DKBIG") — задай log-opts max-size в /etc/docker/daemon.json"
# Кап, заданный в daemon.json, получают только контейнеры, созданные ПОСЛЕ него: старый
# контейнер с json-file без max-size пишет лог без предела (на флоте — сам node-агент)
DK_NOCAP="$(docker_nocap | paste -sd' ' -)"
[[ -n "$DK_NOCAP" ]] && wrn "контейнеры с json-логом без max-size (растёт без предела): $DK_NOCAP — logging.options.max-size в compose (или daemon.json) и пересоздать контейнер"
if ! command -v logrotate >/dev/null 2>&1; then
    wrn "logrotate не установлен — стансы в /etc/logrotate.d не выполняются вообще"
elif systemctl is-active --quiet na-logrotate.timer 2>/dev/null; then
    # «Таймер активен» и «станса существует» — разные факты (issue #40): уступив все маски
    # чужим стансам, optimize свою не создаёт, а таймер включает — и на трёх нодах флота
    # диагностика светила ✔ при ротации, которую держала ручная станса weekly без maxsize.
    LR_EN="$(sed -nE 's/.*\{ENABLE_LOGROTATE:=([^}]*)\}.*/\1/p' "$CONF_DIR/optimize.conf" 2>/dev/null | tail -1)"
    if [[ -s "$STATE_DIR/logrotate.ceded" ]]; then
        LR_CEDED="$(awk -F'\t' '{printf "%s%s → %s%s", (NR>1?", ":""), $1, $2, ($3=="none"?" (БЕЗ maxsize/size!)":($3=="unknown"?" (кап неизвестен)":""))}' "$STATE_DIR/logrotate.ceded" 2>/dev/null)"
        LR_NOCAP="$(awk -F'\t' '$3=="none"' "$STATE_DIR/logrotate.ceded" 2>/dev/null | grep -c .)"
        LR_UNK="$(awk -F'\t' '$3=="unknown"' "$STATE_DIR/logrotate.ceded" 2>/dev/null | grep -c .)"
        if [[ "${LR_NOCAP:-0}" -gt 0 ]]; then
            wrn "ротация: таймер активен, но маски отданы чужим стансам, и у $LR_NOCAP из них НЕТ капа по размеру: $LR_CEDED — добавь maxsize в чужую стансу или сузь NA_LOG_PATHS (ре-ран optimize)"
        elif [[ "${LR_UNK:-0}" -gt 0 ]]; then
            wrn "ротация: таймер активен, часть масок у чужих стансы, и кап у $LR_UNK из них не проверить: $LR_CEDED"
        else
            # кап по размеру у владельцев есть — ротация работает, тревожить нечем
            pass "ротация: часовой таймер активен; часть масок держат чужие стансы с капом: $LR_CEDED"
        fi
        [[ -s "$STATE_DIR/logrotate.owned" ]] && info "наша станса держит: $(paste -sd' ' "$STATE_DIR/logrotate.owned" 2>/dev/null)"
    elif [[ "${LR_EN:-1}" == "1" && ! -s /etc/logrotate.d/na-node-logs ]]; then
        wrn "ротация: таймер активен, а стансы /etc/logrotate.d/na-node-logs нет — тулкит ничего не ротирует (ре-ран optimize)"
    else
        pass "ротация логов: часовой таймер активен, станса на месте$( [[ -s "$STATE_DIR/logrotate.owned" ]] && echo " ($(paste -sd' ' "$STATE_DIR/logrotate.owned" 2>/dev/null))")"
    fi
else
    info "часовой таймер ротации не активен — работает только суточный logrotate.timer (maxsize проверяется раз в сутки)"
fi
# grep -c, а не -q: вывод `logrotate -d` большой, grep -q закрывал пайп на первом совпадении →
# SIGPIPE → под pipefail условие ложно ровно тогда, когда дубликат ЕСТЬ
if command -v logrotate >/dev/null 2>&1 \
   && [[ "$(logrotate -d /etc/logrotate.conf 2>&1 | grep -ci 'duplicate log entry')" -gt 0 ]]; then
    wrn "logrotate: дубликат путей — часть станс пропускается целиком (logrotate -d /etc/logrotate.conf)"
fi
# Ретеншен журнала ВО ВРЕМЕНИ. Датчик по объёму (выше) спокоен, когда логи капнуты, но
# journald при SystemMaxUse=300M и логе анти-скана на 5/сек (~432 000 строк = ~50 МБ в
# сутки) вытесняет всё остальное и живёт меньше суток: разбор вчерашнего инцидента уже
# невозможен, а на Debian 13 minimal journald — единственный источник истории входов
# (issue #35). Меряем возраст самой старой записи, а не размер.
# Лог анти-скана за СУТКИ по всем загрузкам и его доля в журнале. Порог «>100000 строк за
# загрузку» рос с аптаймом (ложные ▲ на долгоживущих нодах) и молчал после ребута; доля
# за сутки — это ровно то, что вытесняет историю из журнала.
PS_N=""; PS_T=""; PS_SH=-1
if PS24="$(portscan_24h)"; then
    read -r PS_N PS_T <<<"$PS24"
    [[ "$PS_T" =~ ^[0-9]+$ ]] && (( PS_T > 0 )) && PS_SH=$(( PS_N * 100 / PS_T ))
fi
JSPAN="$(journal_span_h)" || JSPAN=""
UP_H="$(awk '{printf "%d", $1/3600}' /proc/uptime 2>/dev/null)"; [[ "$UP_H" =~ ^[0-9]+$ ]] || UP_H=-1
if journal_volatile; then
    # журнал в RAM: «мелкий» он из-за ребута, а не из-за вытеснения — PORTSCAN тут ни при чём
    wrn "журнал volatile (только /run/log/journal, нет /var/log/journal): история не переживает ребут${JSPAN:+, сейчас ${JSPAN}ч} — ре-ран optimize (v4.2 включает Storage=persistent) или mkdir -p /var/log/journal"
elif [[ "$JSPAN" =~ ^[0-9]+$ ]]; then
    # «≈» — в обе стороны. Журнал ГЛУБЖЕ аптайма помнит прошлую загрузку, и если он всё равно
    # меньше 48 ч — это вытеснение: после ребута (2 ч аптайма, 30 ч журнала) условие в одну
    # сторону выдавало «прошлых загрузок нет» и гасило ▲ ровно в те сутки, когда в отчёт смотрят
    if [[ "$JSPAN" -lt 48 && "$UP_H" -ge 0 && $(( UP_H - JSPAN )) -le 1 && $(( JSPAN - UP_H )) -le 1 ]]; then
        # самая старая запись ≈ момент загрузки: журнал держит всю текущую загрузку, а
        # прошлых в нём нет (почищен/новый каталог) — это не вытеснение
        info "глубина журнала ${JSPAN}ч ≈ аптайму: журнал держит всю текущую загрузку, прошлых загрузок в нём нет"
    elif [[ "$JSPAN" -lt 48 && -n "$(find /etc/machine-id -maxdepth 0 -mmin "-$(( (JSPAN + 2) * 60 ))" 2>/dev/null)" ]]; then
        # machine-id появляется при первой загрузке: журнал ведётся с неё, вытеснять ещё нечего.
        # Иначе ▲ горел на каждой новой ноде — сразу после установки и первого ребута
        info "глубина журнала ${JSPAN}ч: системе меньше двух суток, журнал ведётся с её первой загрузки"
    elif [[ "$JSPAN" -lt 48 ]]; then
        PS_HINT="подними SystemMaxUse (NA_JOURNAL_MAX_USE, ре-ран optimize)"
        [[ "$PS_SH" -ge 20 ]] && PS_HINT="главный источник — лог анти-скана (${PS_SH}% строк за сутки): снизь PORTSCAN_LOG_RATE (ре-ран protect) или подними SystemMaxUse"
        wrn "журнал вмещает менее 48ч (самая старая запись ${JSPAN}ч назад) — форензика вчерашнего инцидента уже недоступна: $PS_HINT"
    else
        info "глубина журнала: ${JSPAN}ч (~$((JSPAN/24)) сут)"
    fi
fi
if [[ "$PS_N" =~ ^[0-9]+$ ]]; then
    PS_TXT="строк [na portscan] за 24ч: $PS_N"
    [[ "$PS_SH" -ge 0 ]] && PS_TXT+=" (${PS_SH}% журнала за сутки)"
    if [[ "$PS_SH" -ge 50 ]] || { [[ "$PS_SH" -ge 20 && "$JSPAN" =~ ^[0-9]+$ && "$JSPAN" -lt 48 ]] && ! journal_volatile; }; then
        wrn "$PS_TXT — лог анти-скана вытесняет журнал (бан работает по наборам, а не по строкам лога): снизь PORTSCAN_LOG_RATE (ре-ран protect; v4.2 пишет только переходы в suspect/autoban)"
    else
        info "$PS_TXT"
    fi
else
    info "строк [na portscan] за 24ч: не измерено (journalctl не вернул результат)"
fi
# Инциденты ядра/сервисов — за сутки по ВСЕМ загрузкам: `-k` подразумевает `-b` (только
# текущая загрузка), и OOM, из-за которого нода перезагрузилась, был не виден ровно тогда,
# когда важнее всего. _TRANSPORT=kernel — тот же фильтр без неявного `-b`.
if KERN_EVENTS="$(kernel_events_24h)"; then
    read -r OOM TX_TIMEOUTS <<<"$KERN_EVENTS"
    if (( OOM > 0 )); then wrn "kern-лог за 24ч: $OOM строк OOM/lockup/hung — память/перегруз"
    else pass "kern-лог чист (OOM/lockup/hung за 24ч нет)"; fi
    if (( TX_TIMEOUTS > 0 )); then
        bad "сетевая карта зависает на передаче ($TX_TIMEOUTS строк за 24ч) — ethtool -K ${NIC:-<nic>} tso off, проверь прошивку; при ре-ране optimize задай NA_TSO=off"
    fi
else
    info "kern-лог за 24ч: не измерено"
fi
# При отказе systemd пустой stdout раньше выглядел как здоровые юниты.
if FAILED="$(systemctl --failed --no-legend 2>/dev/null | awk 'NF { n++ } END {print n+0}')"; then
    if (( FAILED > 0 )); then wrn "упавших systemd-юнитов: $FAILED (см. systemctl --failed)"
    else pass "упавших systemd-юнитов нет"; fi
else
    info "упавшие systemd-юниты: не измерено"
fi

# ─── Итог ────────────────────────────────────────────────────────────────────
hr
printf "  Итог:  %b✔ %d%b   %b▲ %d%b   %b✘ %d%b\n" "$GREEN" "$OKC" "$NC" "$YELLOW" "$WARNC" "$NC" "$RED" "$FAILC" "$NC"
if [[ "$FAILC" -gt 0 ]]; then
    echo "  → Есть критические пункты (✘). Запусти ⚡ оптимизатор и 🛡 защиту."
elif [[ "$WARNC" -gt 0 ]]; then
    echo "  → Базово ок, но есть, что докрутить (▲ выше)."
else
    echo "  → Нода затюнена и защищена. 🚀"
fi
hr
