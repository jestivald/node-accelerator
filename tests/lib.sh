#!/usr/bin/env bash
# tests/lib.sh — общее для наборов, которые исполняют хелперы, собранные protect.sh.
# Не набор: сам ничего не проверяет.

# gen_fn <скрипт> <функция> — текст функции-генератора. До `}` в первой колонке, но ВНЕ heredoc:
# внутри лежат скрипты со своими функциями, и `sed '/^f() {/,/^}/p'` обрывался на первой из них.
gen_fn() {
    awk -v fn="$2" '
        !f && $0 == fn "() {" { f = 1 }
        !f { next }
        { print }
        hd != "" { if ($0 == hd) hd = ""; next }
        match($0, /<<\047[A-Z_]+\047/) { hd = substr($0, RSTART + 3, RLENGTH - 4); next }
        $0 == "}" { exit }' "$1"
}

# gen_helper <репо> <функция-генератор> <каталог> — исполнить генератор, хелперы лягут в каталог
# вместо /usr/local/sbin. NA_PROTECT_SH=<путь> — взять protect.sh другой версии.
gen_helper() {
    local g rc=0
    mkdir -p "$3"
    g="$(mktemp)"
    # /usr/local/sbin/<имя> внутри самих хелперов не трогаем: переписываем только то, куда генератор
    # пишет (`> …`, `cat > …`) и что делает исполняемым
    gen_fn "${NA_PROTECT_SH:-$1/scripts/protect.sh}" "$2" \
        | sed -E "/^ *(\} > |cat > |chmod \+x )/s#/usr/local/sbin/#$3/#g" > "$g"
    if ! grep -q "^$2() {" "$g"; then echo "[x] в protect.sh нет $2" >&2; rm -f "$g"; return 1; fi
    bash -c "set -euo pipefail; . '$1/scripts/lib/common.sh'; . '$g'; $2" || rc=$?
    rm -f "$g"
    return "$rc"
}
