#!/usr/bin/env bash
# Общие функции для node-accelerator (⚡ оптимизатор + 🛡 защита + 🩺 диагностика).
# Namespace: всё наше живёт под префиксом "na-" / "na_" чтобы не конфликтовать
# с другими тулкитами и с CrowdSec/Docker.

# Версия тулкита — ЕДИНСТВЕННЫЙ источник. Пишется в installed-маркеры и отдаётся
# в na-diagnose/na-report --json, чтобы флот-мониторинг видел version-drift по нодам.
# shellcheck disable=SC2034
NA_VERSION="4.5"

# `su` без «-» на Debian оставляет PATH обычного пользователя: nft, sysctl и ethtool «не найдены», и
# откат печатал «удалены», не тронув живую таблицу с policy drop. Дописываем sbin в конец.
for _p in /usr/local/sbin /usr/sbin /sbin; do
    [[ ":$PATH:" == *":$_p:"* ]] || PATH+=":$_p"
done
export PATH; unset _p

# Числа — только с десятичной ТОЧКОЙ, сообщения утилит — на C. На ноде с LANG/LC_ALL=
# de_DE.UTF-8 mawk читал «0.35» из /proc/loadavg как 0 (в JSON уезжал "load1":0), printf
# печатал «0,99» прямо в na-report --json, а пороги --retrans сравнивали «4,99» как 4
# (аудит флота); локализованный вывод утилит (`free`: «Speicher:» вместо «Mem:») ломал
# разбор. Явный LC_ALL=C/POSIX/C.UTF-8 уважаем — он и так даёт ровно это. Любой другой
# LC_ALL перебил бы LC_* — переносим его в LANG: кодировка и кириллица в выводе остаются
# как были (а с ними и разбор «д/Д» в подтверждениях), фиксируем числа, сообщения и порядок
# сортировки: `sort` в en_US/ru_RU ставит 10.0.0.1 раньше 5.6.7.8 и «ssh.service» после
# «sshd.service» — списки в отчётах и сравнения строк зависели от локали входа.
case "${LC_ALL:-}" in
    C|POSIX|C.UTF-8|C.utf8) ;;
    *)
        [[ -n "${LC_ALL:-}" ]] && export LANG="$LC_ALL"
        unset LC_ALL
        export LC_NUMERIC=C LC_MESSAGES=C LC_COLLATE=C ;;
esac

# Цвета — только в терминал. Под `nohup … > log` / `curl | bash > log` / `na-diagnose > f`
# коды цвета уезжали в файл так же, как курсорные до issue #28: `grep '\[+\]'` по логу
# раскатки спотыкался о `\033[0;32m[+]`. NO_COLOR (no-color.org) и TERM=dumb выключают их
# и в терминале. Решение принимается один раз, при подключении — по stdout вызывающего.
# shellcheck disable=SC2034
if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != dumb ]]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
    BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''
fi

info()  { printf "%b[*]%b %s\n" "$BLUE"   "$NC" "$*"; }
ok()    { printf "%b[+]%b %s\n" "$GREEN"  "$NC" "$*"; }
warn()  { printf "%b[!]%b %s\n" "$YELLOW" "$NC" "$*"; }
err()   { printf "%b[x]%b %s\n" "$RED"    "$NC" "$*" >&2; }
# Заголовок секции. В терминале — линейка в стиле меню; в файл/пайп — прежний `== X ==`
# (по нему грепают логи раскатки).
title() {
    if [[ -t 1 && "${TERM:-dumb}" != dumb ]]; then
        local l n=$(( 56 - ${#1} )); (( n < 4 )) && n=4
        printf -v l '%*s' "$n" ''
        printf "\n%b── %s %s%b\n" "$BOLD" "$*" "${l// /─}" "$NC"
    else
        printf "\n%b== %s ==%b\n" "$BOLD" "$*" "$NC"
    fi
}
hr()    { printf '%b%s%b\n' "$CYAN" "────────────────────────────────────────────────────" "$NC"; }

# Статус-строка для диагностики: status_line OK|WARN|FAIL "текст"
status_line() {
    local s="$1"; shift
    case "$s" in
        OK)   printf "  %b✔%b  %s\n" "$GREEN"  "$NC" "$*";;
        WARN) printf "  %b▲%b  %s\n" "$YELLOW" "$NC" "$*";;
        FAIL) printf "  %b✘%b  %s\n" "$RED"    "$NC" "$*";;
        *)    printf "  •  %s\n" "$*";;
    esac
}

# ─── Терминал ────────────────────────────────────────────────────────────────
# tput решает по TERM, а не по isatty(1): под `nohup … > log` / `curl | bash > log`
# при непустом TERM управляющие последовательности курсора уезжали в файл и ломали
# grep по логам раскатки (issue #28). Всё «курсорное» — только когда stdout терминал.
is_tty()   { [[ -t 1 ]]; }
tty_tput() { if is_tty; then tput "$@" 2>/dev/null || true; fi; return 0; }

# na_clear — «чистый экран» без потери истории: прежнее содержимое прокручивается вверх, в
# историю терминала, а не стирается. `clear`/`tput clear` (ncurses ≥ 6.1) шлют ещё ESC[3J и
# стирают прокрутку целиком — вывод модуля пропадал при возврате в меню; без описания
# терминала на сервере (TERM=xterm-kitty/ghostty без ncurses-term) tput не делал ничего, и
# копии меню копились одна под другой. Только в терминал; высота — с управляющего терминала.
na_clear() {
    is_tty && [[ "${TERM:-dumb}" != dumb ]] || return 0
    local rows
    # SIGTTOU: на Ubuntu 26.04 stty (uutils) ещё и записывает настройки терминала, а sudo-rs держит
    # команду конвейера в фоновой группе — `curl … | sudo bash` вставал на пустом экране навсегда
    rows="$(trap '' TTOU; stty size </dev/tty 2>/dev/null || true)"; rows="${rows%% *}"
    [[ "$rows" =~ ^[0-9]+$ && "$rows" -gt 0 ]] || rows=50
    printf '%*s' "$rows" '' | tr ' ' '\n'
    printf '\033[H'
}

# na_banner <эмодзи> <что за модуль> — шапка отчёта модуля. Экран чистится и рамка
# рисуется только в терминале: голый `clear` пишет ESC[3J ESC[H ESC[2J и в файл, поэтому
# `na-diagnose > report.txt` начинался с мусора. Правую границу ставит CHA (ESC[<n>G —
# «курсор в колонку n»), а не пробелы: ширину эмодзи терминалы считают по-разному, и рамка
# из пробелов до v4.3 «плыла» на колонку. Не терминал — одна строка без escape-кодов.
na_banner() {
    local t="$2" w
    t="node-accelerator ${NA_VERSION:-?} — $t"
    if ! is_tty || [[ "${TERM:-dumb}" == dumb ]]; then
        printf '%s  %s\n' "$1" "$t"; return 0
    fi
    # NA_NO_CLEAR=1 — модуль в цепочке (install.sh all): экран не чистим, чтобы отчёт не
    # стирал вывод предыдущих модулей
    [[ "${NA_NO_CLEAR:-0}" == 1 ]] || na_clear
    # ширина: ${#t} — символы в UTF-8-локали (в C — байты, рамка выйдет шире, но ровной)
    w=$(( ${#t} + 10 )); (( w > 76 )) && w=76
    local line; printf -v line '%*s' $(( w - 2 )) ''; line="${line// /─}"
    printf '%b  ╭%s╮\n  │  %s  %s\033[%dG│\n  ╰%s╯%b\n' \
        "$BOLD" "$line" "$1" "$t" $(( w + 2 )) "$line" "$NC"
}

# is_yes <ответ> — «да» в подтверждениях: y/Y/д/Д в начале. Глобом, а не `=~ ^[yYдД]`:
# в C-локали (macOS шлёт по SSH LC_CTYPE=UTF-8, которой на Linux нет) скобка — набор
# БАЙТОВ, «д» кладёт туда 0xD0, с которого начинается почти вся кириллица, — и «нет»
# или «н» (клавиша Y в русской раскладке) засчитывались как «да». Глоб сравнивает «д»
# целиком в любой локали.
is_yes() { [[ "$1" == [yY]* || "$1" == д* || "$1" == Д* ]]; }

# ─── JSON ────────────────────────────────────────────────────────────────────
# json_escape <строка> — значение для вставки внутрь JSON-строки: экранирует \ и ",
# переводит \n \r \t в escape-последовательности, остальные ASCII-контроль выкидывает.
# Один сырой перевод строки внутри значения ломал ВЕСЬ документ `--json` (issue #27):
# каждое строковое поле полагалось на то, что источник «и так чистый».
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"; s="${s//$'\t'/\\t}"
    # не-ASCII: битый байт (имя файла или строка whois в чужой кодировке) строгий парсер
    # отвергает вместе со всем документом — выкидываем только его, кириллица остаётся
    if [[ "$s" == *[![:ascii:]]* ]] && command -v iconv >/dev/null 2>&1; then
        printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037' | iconv -c -f UTF-8 -t UTF-8 2>/dev/null || true
    else
        printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037'
    fi
}

# na_int_file <файл> — целое из файла-метки (epoch) или ничего. 10#: «08» из битой метки bash
# читает как восьмеричное, и ошибка арифметики прерывала весь `--json` — вместо документа
# мониторинг получал текстовый отчёт с кодом 0.
na_int_file() {
    local v
    [[ -r "$1" ]] || return 0
    v="$(head -n1 "$1" 2>/dev/null | tr -d '[:space:]')"
    [[ "$v" =~ ^[0-9]{1,15}$ ]] && echo $(( 10#$v ))
    return 0
}

# ─── nft-наборы ──────────────────────────────────────────────────────────────
# nft_set_count <family> <table> <set> — число элементов набора. Считаем АДРЕСА внутри
# блока `elements = { … }`, а не строки вывода: в заголовке динамического набора всегда
# есть `flags dynamic,timeout` и `timeout 30m`, поэтому `grep -c timeout` давал «1» на
# пустом наборе и +1 (с 'expires' — +2) на непустом; к тому же nft переносит длинные
# списки, и «строка = адрес» не выполняется вовсе (issue #32/#36). Понимает v4, v6 и
# интервалы (CIDR). Регэксп v6 требует ≥2 двоеточий — иначе матчились бы «1d»/«608ms»
# из timeout/expires (hex-буквы).
# Соседние адреса auto-merge склеивает, и склейку, не выровненную в сеть, nft печатает как a-b:
# это ОДИН элемент (до v4.4 считались оба конца, а середина не была видна вовсе).
nft_set_count() {
    local n
    n="$(nft_set_elems "$1" "$2" "$3" | wc -l | tr -d ' ')"
    echo "${n:-0}"
}
# nft_set_elems <family> <table> <set> — сами адреса (по одному на строку), тем же срезом:
# оператору важно не «сколько», а «кто».
nft_set_elems() {
    local v4='([0-9]{1,3}\.){3}[0-9]{1,3}' v6='[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}'
    nft list set "$1" "$2" "$3" 2>/dev/null | sed -n '/elements = {/,/^[[:space:]]*}/p' \
      | grep -oE "$v4(/[0-9]+|-$v4)?|$v6(/[0-9]+|-$v6)?" | sort -u
}

# nft_set_replace <семейство таблицы> <таблица> <набор> — заменить содержимое набора целиком, список
# со stdin по элементу в строке. Одной транзакцией: набор не бывает пустым ни мгновения. Два исключения,
# оба — на Ubuntu 20.04, там замена идёт в два шага:
#   ядро 5.4 — flush интервального набора через раз молча не делает ничего: зависит от чётности поколения
#     правил, повтор не помогает, а сдвиг поколения пустой транзакцией — помогает. Одной транзакцией замена
#     рапортует успех, а прежние записи остаются: нода, убранная из панели, сохраняла бы обход файрвола
#     (с 5.10 — не воспроизводится);
#   nft 0.9.3 — сверяет новые элементы с прежними, не замечая flush в той же транзакции, и отвергает
#     список, в котором осталась хоть одна прежняя сеть («interval overlaps»).
# Ошибка nft — в stderr.
nft_set_replace() {
    local list old="" out="" i gen="na_gen_$$"
    list="$(paste -sd, -)"
    if [[ ! "$(uname -r)" =~ ^([0-4]|5\.[0-9])\. ]]; then
        out="$({ echo "flush set $1 $2 $3"; [[ -z "$list" ]] || echo "add element $1 $2 $3 { $list }"; } | nft -f - 2>&1)" && return 0
        [[ "$out" == *"interval overlaps"* ]] || { head -n 1 <<<"$out" | cut -c 1-200 >&2; return 1; }
    fi
    # без снимка не начинаем: не прочитался набор — вернуть его было бы нечем
    out="$(nft list set "$1" "$2" "$3" 2>&1)" || { head -n 1 <<<"$out" | cut -c 1-200 >&2; return 1; }
    old="$(tr '\n\t' '  ' <<<"$out" | sed -nE 's/.*elements = \{([^}]*)\}.*/\1/p')"
    for i in 1 2 3 4; do
        out="$(nft flush set "$1" "$2" "$3" 2>&1)" || break
        out="$(nft list set "$1" "$2" "$3" 2>&1)" || break
        [[ "$out" == *"elements = {"* ]] || { out=""; break; }
        out="набор $3 не очищается"
        if (( i % 2 )); then nft add table inet "$gen"; else nft delete table inet "$gen"; fi 2>/dev/null || true
    done
    nft delete table inet "$gen" 2>/dev/null || true
    if [[ -z "$out" ]]; then
        [[ -n "$list" ]] || return 0
        out="$(echo "add element $1 $2 $3 { $list }" | nft -f - 2>&1)" && return 0
        # новое не принято — вернуть прежнее, а не оставить набор пустым
        [[ -z "$old" ]] || echo "add element $1 $2 $3 { $old }" | nft -f - >/dev/null 2>&1 || out="прежние записи не вернулись, набор $3 пуст: $out"
    fi
    head -n 1 <<<"$out" | cut -c 1-200 >&2
    return 1
}

# ip4_ok / ip6_ok <адрес[/префикс]> — настоящий адрес, а не «похоже на адрес». Регэкспа из
# цифр и точек мало: `1.2.3.400` (опечатка в WHITELIST) уезжал в whitelist CrowdSec раньше,
# чем `nft -c` успевал отвергнуть прогон, — и CrowdSec не поднимался после перезапуска, хотя
# protect честно писал «ничего не применено». Октет с ведущим нулём — тоже отказ: одни
# утилиты читают 010 как 8, другие как 10.
ip4_ok() {
    local a="${1%%/*}" o IFS=' '
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$ ]] || return 1
    if [[ "$1" == */* ]]; then (( 10#${1#*/} <= 32 )) || return 1; fi
    for o in ${a//./ }; do
        [[ "$o" == 0 || "$o" != 0* ]] && (( o <= 255 )) || return 1
    done
    return 0
}
ip6_ok() {
    local a="${1%%/*}" g n=0 IFS=' '
    [[ "$1" =~ ^[0-9a-fA-F:]+(/[0-9]{1,3})?$ && "$a" == *:* ]] || return 1
    if [[ "$1" == */* ]]; then (( 10#${1#*/} <= 128 )) || return 1; fi
    # не больше одного «::», одиночное двоеточие с краю — обрывок адреса
    [[ "$a" != *:::* && "$a" != *::*::* && "$a" != :[!:]* && "$a" != *[!:]: ]] || return 1
    for g in ${a//:/ }; do (( ${#g} <= 4 )) || return 1; n=$((n+1)); done
    if [[ "$a" == *::* ]]; then (( n <= 7 )); else (( n == 8 )); fi
}

# _to <секунды> <команда…> — timeout из coreutils; на урезанном боксе без него просто зовём команду.
_to() { if command -v timeout >/dev/null 2>&1; then timeout "$@"; else shift; "$@"; fi; }

# v6_full_stream — IPv6 → полная форма (8 групп по 4 цифры, нижний регистр), построчно со
# stdin; не-IPv6 и невалидное пропускает как есть, префикс /N и диапазон a-b сохраняет. Ядро пишет SRC= в
# полной форме, `nft list set` — в сжатой, оператор — как придётся: сравнение строк без
# приведения не узнавало один и тот же адрес (na-report, сверка слоёв whitelist, na-fw del).
v6_full_stream() {
    awk '
        function pad(g) { return substr("0000" g, length(g) + 1) }
        function norm(a,   n, l, r, nl, nr, i, out, cnt, L, R, Q, sfx, t) {
            sfx = ""; if ((i = index(a, "/"))) { sfx = substr(a, i); a = substr(a, 1, i - 1) }
            a = tolower(a)
            # хвост из IPv4 (2001:db8::192.0.2.44) — те же две последние группы
            if (match(a, /:[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)) {
                split(substr(a, RSTART + 1), Q, ".")
                if (Q[1] + 0 > 255 || Q[2] + 0 > 255 || Q[3] + 0 > 255 || Q[4] + 0 > 255) return a sfx
                a = substr(a, 1, RSTART) sprintf("%02x%02x:%02x%02x", Q[1], Q[2], Q[3], Q[4])
            }
            # два «::» или одиночное двоеточие с краю — не адрес
            t = a
            if (a !~ /^[0-9a-f:]+$/ || a !~ /:/ || a ~ /:::/ || a ~ /^:[^:]/ || a ~ /[^:]:$/ || gsub(/::/, "", t) > 1) return a sfx
            n = index(a, "::")
            if (n) { l = substr(a, 1, n - 1); r = substr(a, n + 2)
                     nl = (l == "" ? 0 : split(l, L, ":")); nr = (r == "" ? 0 : split(r, R, ":")) }
            else { nl = split(a, L, ":"); nr = 0 }
            if ((!n && nl != 8) || (n && nl + nr > 7)) return a sfx
            for (i = 1; i <= nl; i++) if (length(L[i]) > 4) return a sfx
            for (i = 1; i <= nr; i++) if (length(R[i]) > 4) return a sfx
            out = ""; cnt = 0
            for (i = 1; i <= nl; i++) out = out (cnt++ ? ":" : "") pad(L[i])
            if (n) for (i = nl + nr; i < 8; i++) out = out (cnt++ ? ":" : "") "0000"
            for (i = 1; i <= nr; i++) out = out (cnt++ ? ":" : "") pad(R[i])
            return out sfx
        }
        # диапазон: так nft печатает набор после auto-merge
        (i = index($0, "-")) > 1 && index($0, ":") { print norm(substr($0, 1, i - 1)) "-" norm(substr($0, i + 1)); next }
        { print norm($0) }'
}
v6_full() { printf '%s\n' "$1" | v6_full_stream; }

# ver_ge <a> <b> — «a ≥ b» для версий вида X.Y[.Z] (без sort -V: его нет в BSD-coreutils).
ver_ge() {
    local -a a b; local i x y
    IFS=. read -r -a a <<< "$1"; IFS=. read -r -a b <<< "$2"
    for i in 0 1 2; do
        x="${a[$i]:-0}"; y="${b[$i]:-0}"
        [[ "$x" =~ ^[0-9]+$ ]] || x=0; [[ "$y" =~ ^[0-9]+$ ]] || y=0
        (( 10#$x > 10#$y )) && return 0
        (( 10#$x < 10#$y )) && return 1
    done
    return 0
}

require_root() {
    if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        # под curl|bash $0 — сам интерпретатор: «sudo bash $0» выходило «sudo bash bash»
        case "$0" in
            bash|-bash|*/bash) err "Запусти от root: curl -fsSL ${REPO_URL:-https://raw.githubusercontent.com/jestivald/node-accelerator/main}/install.sh | sudo bash" ;;
            *) err "Запусти от root: sudo bash $0" ;;
        esac
        exit 1
    fi
}

detect_os() {
    if [[ ! -f /etc/os-release ]]; then
        err "Не нашёл /etc/os-release — ОС не поддерживается"
        exit 1
    fi
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_VER="${VERSION_ID:-unknown}"
    OS_CODENAME="${VERSION_CODENAME:-}"
    case "$OS_ID" in
        ubuntu|debian) ;;
        *) err "Поддерживаются только Ubuntu/Debian. У тебя: $OS_ID"; exit 1;;
    esac
}

# Кодовое имя релиза (bookworm/noble/...) — без зависимости от lsb_release.
os_codename() {
    local c="${OS_CODENAME:-}"
    [[ -z "$c" && -f /etc/os-release ]] && c="$(. /etc/os-release; echo "${VERSION_CODENAME:-}")"
    [[ -z "$c" ]] && command -v lsb_release >/dev/null 2>&1 && c="$(lsb_release -sc 2>/dev/null)"
    echo "$c"
}

arch() { uname -m; }

# Тип виртуализации. "none" = железо/полноценная VM где можно ставить своё ядро.
# Контейнеры (openvz/lxc/docker) делят ядро хоста — кастомное ядро туда не поставить.
detect_virt() {
    # systemd-detect-virt на железе САМ печатает "none" И выходит с кодом 1 → наивный
    # `|| echo none` дописал бы ВТОРОЙ "none" (перевод строки внутри значения ломает
    # `diagnose --json` на bare-metal-дедиках). Берём вывод как есть, пустое → none.
    local v
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        v="$(systemd-detect-virt 2>/dev/null || true)"; echo "${v:-none}"
    else
        echo unknown
    fi
}
is_container() {
    case "$(detect_virt)" in
        openvz|lxc|lxc-libvirt|docker|podman|systemd-nspawn|wsl|rkt) return 0;;
        *) return 1;;
    esac
}

# Можно ли ставить кастомное ядро (XanMod): x86_64 + не контейнер.
can_install_kernel() {
    [[ "$(arch)" == "x86_64" ]] || return 1
    is_container && return 1
    return 0
}

# Уровень x86-64 psABI (1..4) по флагам CPU — для выбора сборки XanMod.
cpu_psabi_level() {
    local flags lvl=1
    flags=" $(grep -m1 '^flags' /proc/cpuinfo 2>/dev/null | cut -d: -f2) "
    _hasall() { local x; for x in $1; do [[ "$flags" == *" $x "* ]] || return 1; done; return 0; }
    _hasall "cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3"               && lvl=2
    [[ $lvl -eq 2 ]] && _hasall "avx avx2 bmi1 bmi2 f16c fma abm movbe xsave" && lvl=3
    [[ $lvl -eq 3 ]] && _hasall "avx512f avx512bw avx512cd avx512dq avx512vl" && lvl=4
    echo "$lvl"
}

# initrd_ok <версия ядра> — initrd есть и читается: недописанный файл (место в /boot кончилось) не
# пуст, а ядро с ним останавливается на поиске корня. Таймаут: на обрезанном файле lsinitramfs Ubuntu
# 26.04 (3cpio) крутится вечно — ровно в том случае, ради которого проверка и нужна.
initrd_ok() {
    [[ -s "/boot/initrd.img-$1" ]] || return 1
    command -v lsinitramfs >/dev/null 2>&1 || return 0
    # первый архив в initrd — микрокод процессора: файл из него одного читается без ошибок, а /init в нём нет
    # Код lsinitramfs — отдельно: у обрезанного архива /init в списке бывает, а читается он не до конца.
    local list
    list="$(timeout 60 lsinitramfs "/boot/initrd.img-$1" 2>/dev/null)" || return 1
    awk '$0 ~ /^(\.?\/)?init$/ { f = 1 } END { exit !f }' <<<"$list"
}

backup_dir() {
    local ts d
    ts="$(date +%Y%m%d-%H%M%S)"
    d="/var/backups/node-accelerator/${ts}-$$"
    mkdir -p "$d"
    echo "$d"
}
# ${2:?}: одноаргументный вызов обязан падать сразу и с внятным текстом — а не
# «$2: unbound variable» из глубины, и только на ре-ране, когда файл впервые
# существует и [[ -f ]] перестаёт коротить цепочку (issue #24).
backup_file() {
    local dst="${2:?backup_file: нужен каталог назначения}"
    [[ -f "$1" ]] && cp -a "$1" "$dst/"
    return 0
}

# apt по умолчанию НЕ ждёт чужой dpkg-лок, а падает сразу. На свежем боксе первые минуты
# лок держит unattended-upgrades: обе попытки ниже падали подряд, и optimize/protect
# умирали под set -e на первой же зависимости — при живом репозитории и исправном боксе.
# 120 с хватает, чтобы дождаться штатного прогона unattended-upgrades.
NA_APT_LOCK_TIMEOUT="${NA_APT_LOCK_TIMEOUT:-120}"
# na_pkg_term — TERM для maintainer-скриптов пакетов. postinst баунсера CrowdSec идёт под
# `set -e` и зовёт `tput setaf`: без TERM (cron, systemd-run, ansible, `ssh host cmd`) или с
# dumb/vt100 он падал на первой же цветной строке, пакет застревал half-configured — и ломал
# ВЕСЬ apt на ноде до ручного `dpkg --configure -a`. Терминал с цветом оставляем как есть.
na_pkg_term() {
    case "${TERM:-}" in ""|dumb|unknown|vt[0-9]*|linux-m) echo xterm; return 0 ;; esac
    if command -v tput >/dev/null 2>&1 && ! tput -T "$TERM" setaf 1 >/dev/null 2>&1; then echo xterm
    else echo "$TERM"; fi
}
# na_apt <аргументы apt-get> — неинтерактивно, с ожиданием чужого dpkg-лока и годным TERM.
na_apt() {
    DEBIAN_FRONTEND=noninteractive TERM="$(na_pkg_term)" \
        apt-get -o "DPkg::Lock::Timeout=$NA_APT_LOCK_TIMEOUT" "$@"
}
# na_dpkg_repair — докрутить то, что прошлый прогон оставил half-configured.
na_dpkg_repair() { DEBIAN_FRONTEND=noninteractive TERM="$(na_pkg_term)" dpkg --configure -a >/dev/null 2>&1 || true; }
# pkg_ok <пакет> — стоит и настроен. `dpkg -s` отвечает 0 и про half-configured, а `ii` не
# узнаёт удерживаемый пакет (`apt-mark hold` → «hi»): смотрим фактическое состояние.
pkg_ok() { [[ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null || true)" == installed ]]; }
apt_install() {
    # Всё стоит — в сеть не ходим: если хоть один репозиторий ноды не отвечает, `apt-get update` ждёт его по две
    # минуты, и так на каждом ре-ране. Заодно ре-ран не обновляет пакеты, о которых его не просили.
    local p all=1
    for p in "$@"; do pkg_ok "$p" || { all=0; break; }; done
    [[ "$all" == 0 ]] || return 0
    na_apt update -qq 2>/dev/null || true
    if ! na_apt install -y -qq --no-install-recommends "$@" >/dev/null 2>&1; then
        # Прерванный прошлый прогон / битый dpkg — частый кейс на чужих нодах:
        # dpkg --configure -a + `apt-get -f install` чинят состояние, затем один ретрай.
        warn "apt install $*: первая попытка не прошла — чиню dpkg и повторяю"
        na_dpkg_repair
        na_apt install -y -qq -f >/dev/null 2>&1 || true
        na_apt update -qq 2>/dev/null || true
        na_apt install -y -qq --no-install-recommends "$@" >/dev/null || {
            local rc=$?
            [[ "${OS_ID:-}:${OS_VER:-}" != debian:11 ]] || warn "Debian 11 снята с поддержки 31.08.2026: пакеты из её репозиториев убирают (отсюда 404). Обнови систему до Debian 12/13 или поправь источники в /etc/apt/sources.list"
            return "$rc"
        }
    fi
}

# confirm <вопрос> — да/нет из stdin. EOF (Ctrl+D, stdin не терминал) — «нет», а не
# падение под set -e посреди модуля.
confirm() {
    local prompt="${1:-Продолжить?} [y/N]: " ans=""
    read -r -p "$prompt" ans || { echo; return 1; }
    is_yes "$ans"
}

# Основной интерфейс по default route — токен ПОСЛЕ `dev`, а не пятое поле: `$5` верен
# только для `default via <gw> dev <if> …`. На OpenVZ маршрут без шлюза
# (`default dev venet0 scope link`) давал «scope», а у multipath (`default proto static
# … nexthop via … dev eth0 …`) — мусор; дальше это имя шло в RPS, NIC-tune и diagnose.
# Нода без IPv4 (default route только v6): имя берём оттуда — иначе protect оставался без
# анти-спуфа и без допуска DHCPv6-ответов, а optimize пропускал настройку карты.
default_iface() {
    local fam dev
    for fam in -4 -6; do
        # awk дочитывает вход до конца (без exit): под pipefail ранний выход дал бы SIGPIPE у ip
        dev="$(ip -o "$fam" route show default 2>/dev/null \
            | awk '!f { for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); f = 1; break } }' || true)"
        [[ -n "$dev" ]] && { echo "$dev"; return 0; }
    done
    return 0
}

# systemd-интервал ("5min"/"12h"/"90s"/"2d"/"300") → секунды. Для расчёта возраста
# последнего успешного синка (fleet/blocklist) в диагностике.
systime_to_s() {
    local v="$1" n u
    n="$(printf '%s' "$v" | grep -oE '^[0-9]+')" || true
    [[ -n "$n" ]] || { echo 0; return; }
    u="${v#"$n"}"
    n=$(( 10#$n ))   # «08min» для systemd — 8 минут, а для bash — ошибка восьмеричного числа
    case "$u" in
        ""|s|sec) echo "$n";;
        m|min)    echo $((n*60));;
        h|hr)     echo $((n*3600));;
        d|day)    echo $((n*86400));;
        *)        echo "$n";;
    esac
}

# SSH-порт. Источники по убыванию достоверности (выигрывает первый сработавший):
#   1. активный socket-юнит ssh.socket/sshd.socket — на Ubuntu 24.04+ сокет держит
#      systemd, а Port из sshd_config ИГНОРИРУЕТСЯ; в ss владельцем значится "systemd",
#      поэтому старая ss-эвристика (/sshd|"ssh"/) молча отдавала 22 — strict-файрвол
#      открывал не тот порт, а «проверь SSH в новом окне» этого не ловит (IP админа
#      целиком в whitelist: у него работает, у всех остальных — локаут);
#   2. `sshd -T` — раскрывает Include /etc/ssh/sshd_config.d/*.conf (сток bookworm/noble,
#      cloud-init пишет порт именно в drop-in), т.е. надёжнее чтения одного файла;
#   3. ss по слушателю; 4. сам sshd_config; 5. 22.
# Все источники отдают ВСЕ порты (sshd на двух портах — типичная миграция), через запятую.
# Свойство сокет-юнита называется `Listen` (формат «[::]:22 (Stream)»): до v4.2 тут читали
# несуществующее `ListenStream` — ветка ssh.socket была мёртвой, и на Ubuntu 24.04+ с портом
# в drop-in сокета детект молча отдавал 22 из `sshd -T`.
_ports_csv() { tr -c '0-9\n' '\n' | grep -xE '[0-9]{1,5}' | awk '$1>=1 && $1<=65535 && !s[$1]++' | paste -sd, -; }
detect_ssh_port() {
    local p="" u sshd_bin=""
    for u in ssh.socket sshd.socket; do
        systemctl is-active --quiet "$u" 2>/dev/null || continue
        p="$(systemctl show "$u" -p Listen --value 2>/dev/null \
             | grep -oE ':[0-9]+ \(Stream\)' | _ports_csv)"
        [[ -n "$p" ]] && break
    done
    if [[ -z "$p" ]]; then
        command -v sshd >/dev/null 2>&1 && sshd_bin=sshd
        [[ -z "$sshd_bin" && -x /usr/sbin/sshd ]] && sshd_bin=/usr/sbin/sshd
        [[ -n "$sshd_bin" ]] && p="$("$sshd_bin" -T 2>/dev/null | awk '$1=="port"{print $2}' | _ports_csv)"
    fi
    # loopback не в счёт: sshd держит там X11-форвардинг сессий (127.0.0.1:6010+)
    [[ -z "$p" ]] && p="$(ss -tnlp 2>/dev/null | awk '/sshd|"ssh"|ssh\.socket/ && $4 !~ /^(127\.|\[::1\])/ {n=split($4,a,":"); print a[n]}' | _ports_csv)"
    [[ -z "$p" ]] && p="$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/ {print $2}' /etc/ssh/sshd_config 2>/dev/null | _ports_csv)"
    [[ "$p" =~ ^[0-9]+(,[0-9]+)*$ ]] || p=""
    echo "${p:-22}"
}

# SSH_CONNECTION текущей сессии. `sudo` (env_reset) его вычищает — а README сам предлагает
# `sudo bash …`: без него не было ни авто-whitelist IP админа, ни защиты порта сессии, и
# об этом никто не узнавал. Ищем у предков процесса (root читает их environ).
ssh_conn_env() {
    local pid="$$" n=0 v
    if [[ -n "${SSH_CONNECTION:-}" ]]; then printf '%s' "$SSH_CONNECTION"; return 0; fi
    while [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 && "$n" -lt 16 ]]; do
        if [[ -r "/proc/$pid/environ" ]]; then
            v="$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p' | head -n1)"
            [[ -n "$v" ]] && { printf '%s' "$v"; return 0; }
        fi
        pid="$(awk '/^PPid:/{print $2; exit}' "/proc/$pid/status" 2>/dev/null)"
        n=$((n+1))
    done
    return 1
}

# Порт ЭТОГО сервера в текущей SSH-сессии. SSH_CONNECTION="<c-ip> <c-port> <s-ip> <s-port>" —
# сессия уже прошла через sshd, так что 4-е поле это ground truth, а не эвристика.
# Пусто, если запущено не по SSH (консоль/cron). Нужен, чтобы файрвол не отрезал порт,
# на котором ты прямо сейчас сидишь (протухший protect.conf / сменили порт / ошибка детекта).
ssh_session_port() {
    local p
    p="$(ssh_conn_env 2>/dev/null || true)"
    p="$(printf '%s' "$p" | awk '{print $4}')"
    [[ "$p" =~ ^[0-9]+$ ]] && (( p>=1 && p<=65535 )) && echo "$p"
}

# Ключи репозиториев: 5 секунд на соединение не хватало там, где резолвер теряет первый
# ответ (glibc ждёт повтора ровно 5 с) — `Resolving timed out after 5001 ms` при живом DNS, и
# ядро с CrowdSec не ставились с первого раза. Запас на повтор резолва + два повтора curl.
NA_CURL_RETRY=(-fsSL --connect-timeout 15 --max-time 45 --retry 2 --retry-delay 2)

# import_pinned_key <файл-с-ключом> <полный-fpr> <keyring-на-выходе>
# Кладёт в keyring РОВНО пиненый ключ. Почему не `gpg --dearmor` всего ответа: apt по
# signed-by=<keyring> доверяет КАЖДОМУ ключу файла, а проверка «наш отпечаток среди
# импортированных» пропускает лишние ключи, приехавшие тем же блобом. Это не теория:
# фолбэк за ключом XanMod ходит на keyserver по 64-битному keyid, а коллизию keyid
# сделать дёшево — чужой ключ лёг бы в тот же keyring и apt начал бы ему доверять.
import_pinned_key() {
    local src="$1" fp="$2" out="$3" home rc=1 got
    command -v gpg >/dev/null 2>&1 || { warn "нет gpg — не могу проверить отпечаток ключа"; return 1; }
    home="$(mktemp -d)" || return 1
    chmod 700 "$home"
    if GNUPGHOME="$home" gpg --batch --quiet --import "$src" >/dev/null 2>&1; then
        if GNUPGHOME="$home" gpg --batch --yes --export "$fp" > "$out" 2>/dev/null && [[ -s "$out" ]]; then
            # контроль: в получившемся keyring ровно один ПЕРВИЧНЫЙ ключ и это наш fpr
            got="$(gpg --show-keys --with-colons "$out" 2>/dev/null \
                   | awk -F: '$1=="pub"{p=1;next} $1=="fpr"&&p{print $10;p=0}')"
            [[ "$got" == "$fp" ]] && rc=0
        fi
    fi
    # gpg 2.x поднимает agent/dirmngr под временный GNUPGHOME — гасим, чтобы на ноде
    # не оставался процесс, смотрящий в удалённый каталог
    gpgconf --homedir "$home" --kill all >/dev/null 2>&1 || true
    rm -rf "$home"
    [[ $rc -eq 0 ]] || { rm -f "$out"; return 1; }
    chmod 0644 "$out"
    return 0
}

# IP клиента, с которого мы сейчас подключены по SSH (для авто-whitelist от самоблокировки).
# ${VAR:-} обязателен: при запуске из консоли (не по SSH) переменных нет, а вызов идёт под set -u.
ssh_client_ip() {
    local ip; ip="$(ssh_conn_env 2>/dev/null || true)"; ip="${ip%% *}"
    [[ -z "$ip" ]] && { ip="${SSH_CLIENT:-}"; ip="${ip%% *}"; }
    # отфильтруем мусор/локалхост
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ || "$ip" == *:* ]] && [[ "$ip" != "127.0.0.1" && "$ip" != "::1" ]] && echo "$ip"
}

# ─── Порт node-agent (Remnawave node) ────────────────────────────────────────
# Фактический порт node-агента этой ноды. В правила input идут только порты, которые
# слушает ХОСТ, поэтому источники по приоритету (выигрывает первый, где нашлось):
#   1. ss: listening-порт процесса rw-node (бинарь node-агента 2.x) в сети хоста — факт;
#   2. контейнеры образа remnawave/node с network_mode: host — NODE_PORT=/APP_PORT= из env
#      (ловит временно остановленный контейнер). Образ — из `.Config.Image` (inspect): при
#      закреплении по digest `docker ps` показывает ID вместо имени, и регэксп его не ловил;
#      bridge-контейнеры не в счёт — их порт внутри своего netns, на хост он опубликован
#      DNAT'ом и в цепочку input не попадает (до v4.2 детект брал NODE_PORT контейнера
#      ВТОРОГО тенанта на боксе и выдавал его за порт этой ноды);
#   3. .env compose-каталога такого контейнера, затем NA_REMNANODE_ENV (/opt/remnanode/.env).
# Несколько агентов на хосте (два тенанта с host-сетью) → все порты + warn у вызывающего.
# echo: порт(ы) через запятую; пусто = определить не удалось. Read-only, best-effort.
detect_node_port() {
    local out="" p c d f img net cands=""
    _np_add() {
        # 10#: ведущий ноль из чужого .env не должен читаться как октал (арифм. ошибка)
        [[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1>=1 && 10#$1<=65535 )) || return 0
        [[ ",$out," == *",$1,"* ]] || out+="${out:+,}$1"
    }
    while read -r p; do _np_add "$p"; done < <(
        ss -Htlnp 2>/dev/null | awk '/"rw-node"/{n=split($4,a,":"); print a[n]}' | sort -un)
    [[ -n "$out" ]] && { unset -f _np_add; echo "$out"; return 0; }
    # docker-пайпы под `|| true`: protect живёт под set -e/pipefail — лежащий docker-демон
    # не должен убивать детект раньше фолбэков на .env
    if command -v docker >/dev/null 2>&1; then
        for c in $(docker ps -a --format '{{.Names}}' 2>/dev/null || true); do
            img="$(docker inspect -f '{{.Config.Image}}' "$c" 2>/dev/null || true)"
            [[ "$img" =~ remnawave/node([:@]|$) || "$c" == "${NA_NODE_CONTAINER:-remnanode}" ]] || continue
            net="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$c" 2>/dev/null || true)"
            [[ "$net" == host ]] && cands+="${cands:+ }$c"
        done
        for c in $cands; do
            p="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$c" 2>/dev/null \
                 | awk -F= '$1=="NODE_PORT"||$1=="APP_PORT"{print $2; exit}' || true)"
            _np_add "${p:-}"
        done
        if [[ -z "$out" ]]; then
            for c in $cands; do
                d="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$c" 2>/dev/null || true)"
                [[ -n "$d" && -f "$d/.env" ]] || continue
                p="$(sed -nE 's/^[[:space:]]*(NODE_PORT|APP_PORT)=[^0-9]*([0-9]+).*/\2/p' "$d/.env" 2>/dev/null | head -1)"
                _np_add "${p:-}"
            done
        fi
    fi
    if [[ -z "$out" ]]; then
        f="${NA_REMNANODE_ENV:-/opt/remnanode/.env}"
        if [[ -f "$f" ]]; then
            p="$(sed -nE 's/^[[:space:]]*(NODE_PORT|APP_PORT)=[^0-9]*([0-9]+).*/\2/p' "$f" 2>/dev/null | head -1)"
            _np_add "${p:-}"
        fi
    fi
    unset -f _np_add
    [[ -n "$out" ]] && echo "$out"
}

STATE_DIR=/var/lib/node-accelerator
CONF_DIR=/etc/node-accelerator

# na_safety_pid <pid-файл> — PID живого запасного таймера сейфти (nohup-ветка без systemd-run)
# или ничего. Файл переживает ребут и аварийный выход, а его номер достаётся постороннему
# процессу: до v4.4 protect и rollback слали ему SIGTERM, а diagnose пугал «ВЗВЕДЁН».
# `kill -0 0` к тому же проверяет СВОЮ группу процессов, то есть всегда «жив».
na_safety_pid() {
    local p
    [[ -f "$1" && ! -L "$1" ]] || return 1
    p="$(head -n1 "$1" 2>/dev/null | tr -d '[:space:]')"
    [[ "$p" =~ ^[1-9][0-9]*$ ]] && kill -0 "$p" 2>/dev/null || return 1
    [[ "$(ps -o args= -p "$p" 2>/dev/null || true)" == *na-fw-safety-revert* ]] || return 1
    echo "$p"
}

# na_confirm_cmd — чем подтвердить доступ на ЭТОЙ ноде: `na-fw confirm` есть с v4.4, а диагностика
# и меню бывают новее поставленного protect.
na_confirm_cmd() {
    if grep -q '^    confirm)' /usr/local/sbin/na-fw 2>/dev/null; then echo "na-fw confirm"
    else echo "systemctl stop na-fw-safety.timer"; fi
}

# na_lock <optimize|protect> — один исполнитель на модуль: protect, na-fw и rollback меняют одни
# и те же файлы и таблицы. Файл лока не удаляется никогда: после удаления имени следующий
# прогон берёт замок на НОВЫЙ inode и идёт параллельно с тем, кто держит старый. rc=1 — занят.
na_lock() {
    [[ "${NA_NO_LOCK:-0}" != "1" ]] && command -v flock >/dev/null 2>&1 && mkdir -p "$STATE_DIR" 2>/dev/null || return 0
    # номер — наружу: фоновый процесс, унаследовавший его, держал бы замок и после нашего выхода
    # (закрывать: `cmd {NA_LOCK_FD}>&- &`)
    { exec {NA_LOCK_FD}>"$STATE_DIR/$1.lock"; } 2>/dev/null || return 0
    flock -n "$NA_LOCK_FD"
}
# Куда install.sh кладёт скрипты для постоянных CLI-обёрток (na-diagnose / na-report).
# curl|bash гоняет модули из временной папки → без персиста на ноде НЕ остаётся
# стабильной команды для мониторинга/повторного прогона. Снимается rollback'ом.
NA_LIB_DIR=/usr/local/lib/node-accelerator

# reboot_pending — optimize поставил ядро/параметры загрузки, а перезагрузки с тех пор не
# было. Маркер `reboot_needed=1` пишет optimize, и никто его не снимает: после ребута JSON
# продолжал отдавать true (аудит флота: 9 нод уже на XanMod, а мониторинг ждал ребута).
# Сверяем с ТЕКУЩЕЙ загрузкой: boot_id из маркера (v4.1.3+) или, для старых маркеров,
# время загрузки (btime) против installed_at. Не разобрать — как раньше, верим маркеру.
# Общий для diagnose и шапки меню install.sh.
reboot_pending() {
    local f="$STATE_DIR/optimize.installed" bid cur inst inst_s bt
    [[ -f "$f" ]] || return 1
    grep -q '^reboot_needed=1' "$f" 2>/dev/null || return 1
    bid="$(awk -F= '/^boot_id=/{print $2; exit}' "$f" 2>/dev/null)"
    cur="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
    if [[ -n "$bid" && -n "$cur" ]]; then [[ "$bid" == "$cur" ]]; return; fi
    inst="$(awk -F= '/^installed_at=/{print $2; exit}' "$f" 2>/dev/null)"
    [[ -n "$inst" ]] || return 0   # `date -d ""` = сегодняшняя полночь — не дата установки
    inst_s="$(date -d "$inst" +%s 2>/dev/null)" || return 0
    bt="$(awk '/^btime /{print $2; exit}' /proc/stat 2>/dev/null)"
    [[ "$inst_s" =~ ^[0-9]+$ && "$bt" =~ ^[0-9]+$ ]] || return 0
    (( bt < inst_s ))
}

# ─── Персист конфига ноды ─────────────────────────────────────────────────────
# Зачем: тулкит параметризуется через ENV. Без персиста ре-ран модуля БЕЗ ENV
# молча возвращал бы все ручки к встроенным дефолтам (напр. CONN_LIMIT/WHITELIST,
# поднятые под CDN/мост-ноду, слетели бы при curl|bash из main). Сохраняем
# эффективный конфиг и подхватываем на следующем прогоне. Прецеденс:
#   ENV  >  сохранённый конфиг  >  встроенный дефолт.
# Достигается идиомой `: "${KEY:=value}"` в файле: := присваивает ТОЛЬКО если
# переменная ещё не задана → ENV всегда побеждает. У optimize и protect — РАЗНЫЕ
# файлы, чтобы они не затирали ключи друг друга.

# ─── Дефолты, менявшиеся между версиями (issue #34) ──────────────────────────
# Обратная сторона идиомы `:=`: встроенный дефолт НИКОГДА не выигрывает у записанного.
# Для ручек, которые оператор задавал сам (WHITELIST, NODE_PORT, FW_MODE), так и надо;
# для ручек, которых он не касался, это заморозка — ужесточение по безопасности в новой
# версии молча не доезжает до уже настроенных нод, и никто об этом не узнаёт.
# Различаем «оператор задал» и «записан тогдашний дефолт» маркером `# explicit: KEY`,
# который save_conf пишет для ключей, пришедших из ENV. Ключ БЕЗ маркера, пиннящий
# старый дефолт, — заморозка: warn с обоими значениями, а `NA_ADOPT_NEW_DEFAULTS=1`
# принимает новые дефолты разом (persist на том же прогоне).
# Формат: KEY|старый дефолт|новый дефолт|версия смены|зачем (без символа «|»).
# Пополнять при КАЖДОЙ смене дефолта.
NA_DEFAULT_CHANGES='
CROWDSEC_STRICT|0|1|4.0|CrowdSec только из пиннингованного APT-репо: curl-bash-фоллбэк форсируется атакующим
'

# Ключи из NA_DEFAULT_CHANGES, заданные ENV в ЭТОМ прогоне. Снимается ОДИН раз — до
# подхвата первого conf (после него все ключи «заданы», и маркеры explicit врали бы).
conf_note_env_keys() {
    [[ -z "${NA_CONF_ENV_KEYS+x}" ]] || return 0
    local k _o _n _v _w
    NA_CONF_ENV_KEYS=""
    while IFS='|' read -r k _o _n _v _w; do
        [[ -n "$k" ]] || continue
        [[ -v "$k" ]] && NA_CONF_ENV_KEYS+=" $k"
    done <<< "$NA_DEFAULT_CHANGES"
    return 0
}

# conf_stale_defaults <file> — строки «KEY|старый|новый|версия|зачем» для ключей, которые
# файл пиннит на СТАРЫЙ дефолт без маркера explicit. Общий срез для load_conf и diagnose.
conf_stale_defaults() {
    local f="$1" k old new ver why
    [[ -f "$f" ]] || return 0
    while IFS='|' read -r k old new ver why; do
        [[ -n "$k" ]] || continue
        grep -qE "^: \"\\\$\\{${k}:=${old}\\}\"[[:space:]]*$" "$f" 2>/dev/null || continue
        grep -qE "^# explicit: ${k}$" "$f" 2>/dev/null && continue
        printf '%s|%s|%s|%s|%s\n' "$k" "$old" "$new" "$ver" "$why"
    done <<< "$NA_DEFAULT_CHANGES"
    return 0
}

# conf_is_explicit <file> <KEY> — ключ в файле помечен как заданный оператором
conf_is_explicit() { [[ -f "$1" ]] && grep -qE "^# explicit: ${2}$" "$1" 2>/dev/null; }

# load_conf <file> — подхватить сохранённый конфиг (no-op если файла нет), затем
# доложить о замороженных дефолтах (или принять новые при NA_ADOPT_NEW_DEFAULTS=1).
load_conf() {
    local f="$1" k old new ver why cur
    conf_note_env_keys
    [[ -n "$f" && -f "$f" && ! -L "$f" ]] || return 0
    # shellcheck disable=SC1090
    . "$f"
    while IFS='|' read -r k old new ver why; do
        [[ -n "$k" ]] || continue
        [[ " $NA_CONF_ENV_KEYS " == *" $k "* ]] && continue      # оператор задал сейчас
        cur="${!k-}"; [[ "$cur" == "$old" ]] || continue
        if [[ "${NA_ADOPT_NEW_DEFAULTS:-0}" == "1" ]]; then
            printf -v "$k" '%s' "$new"
            ok "conf: $k=$old → $new — принят дефолт v$ver ($why)"
        else
            warn "conf: $k=$old записан старой версией, а дефолт с v$ver = $new ($why). Принять: NA_ADOPT_NEW_DEFAULTS=1 (все новые дефолты) или $k=$new при ре-ране; оставить осознанно: $k=$old явно в ENV"
        fi
    done < <(conf_stale_defaults "$f")
    return 0
}

# save_conf <file> KEY1 KEY2 …  — записать эффективные значения перечисленных
# ключей. Атомарно (mktemp+mv), root-only (0600). Значения у нас валидированы и
# просты (порты/IP/CIDR/числа/duration); на всякий случай пропускаем ключ, если
# в значении есть спецсимволы, способные сломать heredoc-присваивание.
# Маркеры `# explicit: KEY` — для отслеживаемых ключей, заданных ENV сейчас или
# помеченных так в прежнем файле (осознанный выбор оператора переживает ре-раны).
save_conf() {
    local f="$1"; shift
    local dir k v tmp _o _n _v _w
    dir="$(dirname "$f")"; mkdir -p "$dir"
    # временный файл — рядом: из /tmp на другой ФС `mv` был бы копированием, а не заменой
    tmp="$(mktemp "$dir/.na-conf.XXXXXX")" || return 1
    {
        echo "# node-accelerator — сохранённый конфиг ноды @ $(date -Is)"
        echo "# na_version=${NA_VERSION:-?}"
        echo "# ENV при ре-ране ПЕРЕОПРЕДЕЛЯЕТ эти значения (идиома :=)."
        echo "# Сбросить к встроенным дефолтам: rm $f"
        for k in "$@"; do
            v="${!k-}"
            case "$v" in
                # обратный слэш в конце значения экранировал бы закрывающую кавычку — и
                # load_conf на следующем прогоне падал бы на синтаксисе всего файла
                # предупреждение — в stderr: stdout этого блока и есть файл, и до v4.4 строка
                # «[!] … (спецсимволы …)» ложилась в сам conf — следующий прогон падал на нём
                # с «syntax error near unexpected token `('», пока файл не правили руками
                *'"'*|*'`'*|*'$'*|*'}'*|*'\'*|*$'\n'*)
                    warn "$(basename "$f"): пропускаю $k (спецсимволы в значении)" >&2; continue;;
            esac
            printf ': "${%s:=%s}"\n' "$k" "$v"
        done
        while IFS='|' read -r k _o _n _v _w; do
            [[ -n "$k" ]] || continue
            if [[ " ${NA_CONF_ENV_KEYS:-} " == *" $k "* ]] \
               || { [[ -f "$f" ]] && grep -qE "^# explicit: ${k}$" "$f" 2>/dev/null; }; then
                echo "# explicit: $k"
            fi
        done <<< "$NA_DEFAULT_CHANGES"
        # NA_EXPLICIT_KEYS — ключи вне таблицы дефолтов, которые вызывающий отметил как
        # заданные оператором (напр. SSH_PORT из ENV/интерактива, а не из автодетекта)
        for k in ${NA_EXPLICIT_KEYS:-}; do
            [[ " $* " == *" $k "* ]] && echo "# explicit: $k"
        done
    } > "$tmp"
    # этот файл следующий прогон исполнит через `.` — битый не публикуем
    if ! bash -n "$tmp" 2>/dev/null; then
        rm -f "$tmp"; err "$(basename "$f"): собранный конфиг не читается bash — прежний оставлен"; return 1
    fi
    chmod 0600 "$tmp"
    mv -f "$tmp" "$f"
}
