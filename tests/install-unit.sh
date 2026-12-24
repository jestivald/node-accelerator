#!/usr/bin/env bash
#
# install-unit.sh — bootstrap из файла и curl|bash с безопасными модулями-стабами.
# До v4.1.3 bash -s искал scripts/ в текущем каталоге и обходил проверку подписей.
# Проверка одних запросов curl пропускала выход до запуска любого модуля.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
unset NA_REF NA_REPO_URL NA_REQUIRE_SIG NA_MINISIGN_PUBKEY NA_SIG_FINGERPRINT
export NA_TEST_CURL_LOG="$T/curl.log" NA_TEST_REPO="$T/repo"
mkdir -p "$T/bin" "$T/repo/scripts/lib" "$T/decoy/scripts/lib"
cp "$REPO_ROOT/install.sh" "$T/repo/install.sh"
modules=(lib/common.sh optimize.sh protect.sh diagnose.sh na-report.sh rollback.sh)
for m in "${modules[@]}"; do
    printf '#!/usr/bin/env bash\necho DECOY-EXECUTED\nrequire_root(){ :; }\ndetect_os(){ :; }\n' > "$T/decoy/scripts/$m"
    printf '#!/usr/bin/env bash\nprintf "MODULE %s [%%s]\\n" "$*"\n' "$m" > "$T/repo/scripts/$m"
done
cp "$REPO_ROOT/scripts/lib/common.sh" "$T/repo/scripts/lib/common.sh"
cat >> "$T/repo/scripts/lib/common.sh" <<'STUB'
require_root(){ [[ "${NA_TEST_NO_ROOT:-0}" == 0 ]] || exit 93; }
detect_os(){ :; }
STUB
cat > "$T/repo/scripts/diagnose.sh" <<'STUB'
#!/usr/bin/env bash
[[ "$#" == 1 && "$1" == --json ]] || exit 94
printf '%s\n' '{"module":"diagnose","args":["--json"]}'
STUB
chmod -R go-w "$T/repo" "$T/decoy"

cat > "$T/bin/curl" <<'CURL'
#!/usr/bin/env bash
out=""; url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2; continue ;;
        http*://*) url="$1" ;;
    esac
    shift
done
printf '%s\n' "$url" >> "$NA_TEST_CURL_LOG"
rel="${url#*/scripts/}"
[ -f "$NA_TEST_REPO/scripts/$rel" ] || exit 22
cp "$NA_TEST_REPO/scripts/$rel" "$out"
CURL
chmod +x "$T/bin/curl"
export PATH="$T/bin:$PATH"

PASS=0; FAIL=0
check() {
    local name="$1"; shift
    if "$@"; then PASS=$((PASS+1)); echo "  ok   $name"
    else FAIL=$((FAIL+1)); echo "  FAIL $name"; fi
}
absent() { ! grep -qF "$1" "$2"; }
exact_json() { [[ "$(cat "$T/out")" == '{"module":"diagnose","args":["--json"]}' && "$(wc -l < "$T/out")" -eq 1 ]]; }

run() {
    local source="$1"; shift
    rc=0; : > "$NA_TEST_CURL_LOG"
    if [[ "$source" == stdin ]]; then
        ( cd "$T/decoy" && bash -s "$@" < "$T/repo/install.sh" ) > "$T/out" 2> "$T/err" || rc=$?
    else
        ( cd "$T/decoy" && bash "$source" "$@" ) > "$T/out" 2> "$T/err" || rc=$?
    fi
}

release="$(sed -nE 's/^NA_RELEASE="([^"]+)"$/\1/p' "$REPO_ROOT/install.sh")"
version="$(sed -nE 's/^NA_VERSION="([^"]+)"$/\1/p' "$REPO_ROOT/scripts/lib/common.sh")"
check "NA_RELEASE совпадает с NA_VERSION" test "$release" = "$version"
run stdin diagnose --json
check "curl|bash исполнил diagnose с аргументом, rc=0" test "$rc" = 0
check "curl|bash: stdout содержит ровно один JSON от модуля" exact_json
check "curl|bash не исполнил приманку" absent DECOY-EXECUTED "$T/out"
check "загрузка объявлена в stderr" grep -qF 'Скачиваю модули' "$T/err"
check "без NA_REF скачаны все шесть модулей с тега" awk -F / -v ref="v$version" '
    $6 != ref || $7 != "scripts" { wrong=1 } END { exit (wrong || NR != 6) }
' "$NA_TEST_CURL_LOG"

run "$T/repo/install.sh" diagnose --json
check "из файла: запущен соседний модуль" exact_json
check "из файла: запросов curl нет" test ! -s "$NA_TEST_CURL_LOG"
NA_TEST_NO_ROOT=1 run "$T/repo/install.sh" diagnose --json
check "диагностика не требует root через bootstrap" test "$rc" = 0

printf '#!/bin/sh\necho DECOY-HELP\n' > "$T/decoy/bash"
run stdin -- --help
check "встроенная справка" grep -qF 'install.sh rollback' "$T/out"
check "справка не взята из файла ./bash" absent DECOY-HELP "$T/out"

owner="$(id -un 2>/dev/null || id -u)"   # в контейнере у uid бывает нет имени
primary="$(id -g)"
group="$(getent group "$primary" || true)"
if [[ "$primary" == 0 || "$group" == "$owner:"*":" || "$group" == "$owner:"*":$owner" ]]; then
    chmod g+w "$T/repo/scripts" "$T/repo/scripts/lib/common.sh"
    run "$T/repo/install.sh" diagnose --json
    check "личная группа или gid 0: модули с g+w взяты рядом" test ! -s "$NA_TEST_CURL_LOG"
    check "личная группа или gid 0: модуль исполнен" exact_json
    chmod g-w "$T/repo/scripts" "$T/repo/scripts/lib/common.sh"
else
    echo "  skip (основная группа не личная и не gid 0)"
fi

mkdir -p "$T/shared"
cp "$T/repo/install.sh" "$T/shared/install.sh"
cp -R "$T/decoy/scripts" "$T/shared/scripts"
foreign=""
for gid in $(id -G); do
    [[ "$gid" != "$primary" && "$gid" != 0 ]] || continue
    entry="$(getent group "$gid" || true)"
    [[ -n "$entry" && "${entry%%:*}" != "$owner" ]] || continue
    foreign="$gid"; break
done
if [[ -n "$foreign" ]]; then
    # User namespace может показывать группу в id, но запрещать chgrp.
    # В этом случае подменяем только gid проверяемого каталога в выводе ls.
    if ! chgrp "$foreign" "$T/shared/scripts" 2>/dev/null; then
        export NA_TEST_FOREIGN="$foreign" NA_TEST_SHARED="$T/shared/scripts"
        cat > "$T/bin/ls" <<'STUB'
#!/usr/bin/env bash
if [[ "$*" == "-ldn $NA_TEST_SHARED" ]]; then
    /bin/ls "$@" | awk -v gid="$NA_TEST_FOREIGN" 'BEGIN { OFS=" " } { $4=gid; print }'
else
    exec /bin/ls "$@"
fi
STUB
        chmod +x "$T/bin/ls"
    fi
    chmod g+w "$T/shared/scripts"
    run "$T/shared/install.sh" diagnose --json
    check "чужая группа с g+w: отказ от соседних модулей" exact_json
    check "чужая группа с g+w: причина в stderr" grep -qF 'не доверенный' "$T/err"
    chmod g-w "$T/shared/scripts"
    rm -f "$T/bin/ls"
else
    echo "  skip (нет дополнительной чужой группы)"
fi
chmod o+w "$T/shared/scripts"
run "$T/shared/install.sh" diagnose --json
check "o+w: отказ от соседних модулей, stdout только JSON" exact_json
check "o+w: причина в stderr" grep -qF 'не доверенный' "$T/err"
chmod o-w "$T/shared/scripts"

if command -v minisign >/dev/null 2>&1; then
    minisign -G -W -p "$T/k.pub" -s "$T/k.key" >/dev/null 2>&1
    sign() { minisign -S -s "$T/k.key" -m "$T/repo/scripts/$1" "${@:2}" >/dev/null 2>&1; }
    PUB="$(sed -n 2p "$T/k.pub")"
    signed_run() { NA_REQUIRE_SIG=1 NA_MINISIGN_PUBKEY="$PUB" run "$@" diagnose --json; }
    for m in "${modules[@]}"; do sign "$m" -t "node-accelerator v$version scripts/$m"; done
    signed_run stdin
    check "подписанная загрузка: stdout содержит ровно один JSON" exact_json
    check "подписанная загрузка: статус подписи в stderr" grep -qF 'подпись diagnose.sh валидна' "$T/err"
    signed_run "$T/repo/install.sh"
    check "подписанный запуск из файла: stdout содержит ровно один JSON" exact_json
    check "подписанный запуск из файла: статус подписи в stderr" grep -qF 'подпись diagnose.sh валидна (локальный модуль)' "$T/err"

    cp "$T/repo/scripts/protect.sh" "$T/protect.original"
    cp "$T/repo/scripts/diagnose.sh" "$T/repo/scripts/protect.sh"
    cp "$T/repo/scripts/diagnose.sh.minisig" "$T/repo/scripts/protect.sh.minisig"
    signed_run stdin
    check "действительная подпись другого модуля отвергнута" test "$rc" = 1
    cp "$T/protect.original" "$T/repo/scripts/protect.sh"
    sign protect.sh -t 'node-accelerator v0.1.2 scripts/protect.sh'
    signed_run "$T/repo/install.sh"
    check "действительная подпись другой версии отвергнута для тега" test "$rc" = 1
    NA_REF=feature/test signed_run stdin
    check "действительная подпись принимается для ветки без сравнения версии" test "$rc" = 0
    sign protect.sh -t 'произвольный доверенный комментарий'
    signed_run stdin
    check "неизвестный формат комментария отвергнут" test "$rc" = 1

    # подпись до v4.4 доказывает только имя файла: под новым тегом целый старый комплект сошёл бы за релиз
    sign protect.sh
    signed_run "$T/repo/install.sh"
    check "старый формат подписи под тегом v4.4+ отвергнут" test "$rc" = 1
    NA_REF=v4.3 signed_run "$T/repo/install.sh"
    check "…а под своим тегом (v4.3) — новый формат чужой версии отвергнут" test "$rc" = 1
    for m in "${modules[@]}"; do sign "$m"; done
    NA_REF=v4.3 signed_run "$T/repo/install.sh"
    check "старый релиз под своим тегом проверяется по имени файла" exact_json
    NA_REF=main signed_run "$T/repo/install.sh"
    check "…и на ветке" exact_json
    sign protect.sh -t $'timestamp:123\tfile:diagnose.sh\thashed'
    NA_REF=v4.3 signed_run "$T/repo/install.sh"
    check "старый формат с чужим именем отвергнут" test "$rc" = 1
    for m in "${modules[@]}"; do sign "$m" -t "node-accelerator v$version scripts/$m"; done
    echo '# tampered' >> "$T/repo/scripts/protect.sh"
    signed_run "$T/repo/install.sh"
    check "изменённый после подписания файл отвергнут" test "$rc" = 1
else
    echo "  skip (нет minisign)"
fi

# ── кому доверять соседние модули: владелец, ссылка, ACL ──
# сами сменить владельца не можем — подменяем строку ls для scripts/ (как для чужой группы выше)
trust() {   # trust <awk-правка строки ls> — прогон из файла; взяты ли соседние модули
    cat > "$T/bin/ls" <<STUB
#!/usr/bin/env bash
if [[ "\$*" == "-ldn $T/repo/scripts" ]]; then /bin/ls "\$@" | awk '$1'; else exec /bin/ls "\$@"; fi
STUB
    chmod +x "$T/bin/ls"; run "$T/repo/install.sh" diagnose --json; rm -f "$T/bin/ls"
    if [[ -s "$NA_TEST_CURL_LOG" ]]; then echo скачаны; else echo рядом; fi
}
check "контроль: свои модули берутся рядом" test "$(trust '{print}')" = рядом
check "чужой владелец scripts/ — модули скачаны" test "$(trust '{$3=65534; print}')" = скачаны
check "scripts/ — символическая ссылка: скачаны" test "$(trust '{sub(/^./,"l"); print}')" = скачаны
check "запись остальным — скачаны" test "$(trust '{$1=substr($1,1,8) "w" substr($1,10); print}')" = скачаны
# «+» в правах — ACL: бит группы показывает маску, писать может и посторонний
check "ACL с записью — скачаны" test "$(trust '{$1=substr($1,1,5) "w" substr($1,7) "+"; $4=0; print}')" = скачаны
check "ACL без записи (метка SELinux, чтение) — рядом" test "$(trust '{$1=substr($1,1,5) "-" substr($1,7) "+"; print}')" = рядом
# scripts/ в порядке, а каталог проекта открыт на запись всем: папку можно подменить целиком
chmod 0777 "$T/repo"; run "$T/repo/install.sh" diagnose --json
check "каталог проекта открыт всем — модули скачаны" test -s "$NA_TEST_CURL_LOG"
chmod 1777 "$T/repo"; run "$T/repo/install.sh" diagnose --json
check "…со sticky-битом (как /tmp) — рядом" test ! -s "$NA_TEST_CURL_LOG"
chmod 0755 "$T/repo"
for c in optimize protect all rollback persist; do
    NA_TEST_NO_ROOT=1 run "$T/repo/install.sh" "$c"
    check "$c без root — отказ до запуска модуля" test "$rc" = 93
done

cat > "$T/bin/gpg" <<'GPG'
#!/bin/sh
printf '[GNUPG:] VALIDSIG %s 2026-01-01 1 0 4 0 1 10 00 %s\n' "$NA_TEST_SIGNER" "$NA_TEST_PRIMARY"
[ "${NA_TEST_REVOKED:-0}" = 0 ] || printf '[GNUPG:] REVKEYSIG %s\n' "$NA_TEST_SIGNER"
GPG
chmod +x "$T/bin/gpg"
export NA_TEST_SIGNER=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA NA_TEST_PRIMARY=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
for m in "${modules[@]}"; do : > "$T/repo/scripts/$m.asc"; done
NA_REQUIRE_SIG=1 NA_SIG_FINGERPRINT="$NA_TEST_PRIMARY" run stdin diagnose --json
check "GPG: пин первичного ключа принимает подпись подключа" test "$rc" = 0
NA_REQUIRE_SIG=1 NA_SIG_FINGERPRINT="$NA_TEST_SIGNER" run stdin diagnose --json
check "GPG: пин подписанта принимается" test "$rc" = 0
NA_REQUIRE_SIG=1 NA_SIG_FINGERPRINT=BBBB run stdin diagnose --json
check "GPG: частичный отпечаток не принимается" test "$rc" = 1
NA_TEST_REVOKED=1 NA_REQUIRE_SIG=1 NA_SIG_FINGERPRINT="$NA_TEST_SIGNER" run stdin diagnose --json
check "GPG: отзыв ключа отвергается даже при VALIDSIG" test "$rc" = 1

echo "INSTALL-UNIT: $PASS ok, $FAIL fail"
[[ "$FAIL" -eq 0 ]]
