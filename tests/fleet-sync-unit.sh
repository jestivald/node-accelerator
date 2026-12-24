#!/usr/bin/env bash
#
# fleet-sync-unit.sh — ИСПОЛНЯЕТ сгенерированный protect.sh хелпер `na-fleet-sync`
# против стабов curl/nft/getent/logger. До этого теста хелперы проверялись только grep'ом по
# тексту: фикс утечки X-Api-Key на редиректе (v3.9.1) не имел ни одного поведенческого
# теста, хотя это ровно тот код, что ходит в сеть с секретом каждые 5 минут.
#
# Что стережём:
#   1. секреты НЕ уходят в argv curl (виден всей системе в /proc/<pid>/cmdline) — ни токены, ни
#      URL с basic-auth и подписью в query (v4.4);
#   2. секреты РЕАЛЬНО отправляются — файлом заголовков (-H @file) и файлом конфигурации (-K);
#   3. в journald пишется URL без userinfo и query;
#   4. при заданном Caddy-токене редиректы не следуются (--max-redirs 0, без -L);
#   5. разобранные адреса доезжают до nft-транзакции и до копии на диске;
#   6. оборванный, битый, чужой или слишком длинный ответ не меняет НИЧЕГО (v4.4): кусок списка
#      раньше заменял весь whitelist нод и получал свежий штамп;
#   7. имя, которое сейчас не разрешилось, остаётся в списке с прошлыми адресами (v4.4).
#
# Не требует root/сети/systemd. Запуск: bash tests/fleet-sync-unit.sh
# без -e: проверки ниже — «команда; check $?», и под -e первый же провал обрывал набор молча
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib.sh
. "$REPO_ROOT/tests/lib.sh"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/bin" "$T/conf" "$T/state" "$T/rec"

PASSWORD='sup3rs3cret'
CADDY_TOKEN='caddy-token-xyz'
BEARER_TOKEN='panel-bearer-abc'
SIGNED='s1gn3dquery'

# ── Собираем хелпер генератором из protect.sh (без запуска всего модуля) ─────────
gen_helper "$REPO_ROOT" write_fleet_sync "$T/gen" || { echo "[x] не смог собрать na-fleet-sync из protect.sh"; exit 1; }
# системные пути → в песочницу
sed -e "s#/etc/node-accelerator#$T/conf#g" -e "s#/var/lib/node-accelerator#$T/state#g" \
    "$T/gen/na-fleet-sync" > "$T/na-fleet-sync"
chmod +x "$T/na-fleet-sync"

# ── Стабы ───────────────────────────────────────────────────────────────────────
export REC="$T/rec"

# curl: записывает argv, файлы заголовков и конфигурации; отдаёт фикстуру, код и rc — по файлам
cat > "$T/bin/curl" <<'CURL'
#!/bin/sh
printf '%s\n' "$*" >> "$REC/curl.argv"
OUT=""; HDR=""; CFG=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) OUT="$2"; shift;;
        -K) CFG="$2"; shift;;
        -H) case "$2" in @*) HDR="${2#@}";; *) printf '%s\n' "$2" >> "$REC/curl.inline-headers";; esac; shift;;
    esac
    shift
done
[ -n "$HDR" ] && [ -f "$HDR" ] && cat "$HDR" >> "$REC/curl.headers"
for f in "$HDR" "$CFG"; do [ -z "$f" ] || ls -l "$f" | cut -c1-10 >> "$REC/curl.modes"; done
ulimit -f >> "$REC/curl.fsize"
[ -n "$CFG" ] && [ -f "$CFG" ] && cat "$CFG" >> "$REC/curl.config"
[ -n "$OUT" ] && [ -f "$REC/fixture" ] && cp "$REC/fixture" "$OUT"
cat "$REC/http" 2>/dev/null || printf '200'
exit "$(cat "$REC/rc" 2>/dev/null || echo 0)"
CURL
# nft: набор «существует»; пуст он или нет — по файлу live; транзакции складываем
cat > "$T/bin/nft" <<'NFT'
#!/bin/sh
case "$1" in
    list) echo "table inet na_filter {"; [ -f "$REC/live" ] && echo "  elements = { 192.0.2.1 }"; echo "}"; exit 0;;
    -f)   [ -f "$REC/nft.refuse" ] && { echo "Error: conflicting intervals specified" >&2; exit 1; }
          cat "$2" >> "$REC/nft.applied"; exit 0;;
esac
exit 0
NFT
cat > "$T/bin/logger" <<'LOG'
#!/bin/sh
# logger [-t TAG] MESSAGE
while [ $# -gt 0 ]; do case "$1" in -t) shift;; *) printf '%s\n' "$1" >> "$REC/logger.out";; esac; shift; done
exit 0
LOG
# getent ahosts <имя>: ответы — из файла dns «имя адрес»; нет строки — не разрешилось
cat > "$T/bin/getent" <<'GETENT'
#!/bin/sh
printf '%s\n' "$2" >> "$REC/getent.calls"
awk -v n="$2" '$1 == n { print $2 "  STREAM " n; f = 1 } END { exit !f }' "$REC/dns" 2>/dev/null || exit 2
GETENT
chmod +x "$T/bin"/*
export PATH="$T/bin:$PATH"

fail=0
check()   { if [ "$1" = 0 ]; then echo "  ✔ $2"; else echo "  ✘ $2"; fail=1; fi; }
nocontain() { if grep -qF -- "$2" "$1" 2>/dev/null; then return 1; else return 0; fi; }
applied() { grep -qF -- "$1" "$REC/nft.applied" 2>/dev/null; }
# go <описание источника: строки fleet.env> — чистый прогон хелпера
go() {
    rm -f "$REC"/curl.* "$REC"/logger.out "$REC"/nft.applied "$REC"/getent.calls
    printf '%s\n' "$@" > "$T/conf/fleet.env"
    bash "$T/na-fleet-sync"
}
untouched() {   # untouched <что сломано> — ни транзакции, ни нового штампа, в журнале — fail-safe
    [ ! -f "$REC/nft.applied" ]; check $? "$1: nft-транзакции нет"
    [ "$(cat "$T/state/fleet-sync.last" 2>/dev/null)" = "$STAMP0" ]; check $? "$1: штамп успеха не обновлён"
    grep -qF 'last-known-good' "$REC/logger.out"; check $? "$1: в журнале last-known-good"
}
LIST='REMNAWAVE_NODES_URL=https://panel.example.com/fleet/nodes.json'

# ── Кейс 1: NODES_URL с basic-auth и подписью + Caddy-токен ──────────────────────
echo "== NODES_URL (basic-auth и подпись в URL) + CADDY_AUTH_API_TOKEN =="
printf '203.0.113.10\n# комментарий\n203.0.113.11\r\n2001:db8::42\n' > "$REC/fixture"
go "REMNAWAVE_NODES_URL='https://fleetuser:$PASSWORD@panel.example.com/fleet/nodes.json?sig=$SIGNED'" "CADDY_AUTH_API_TOKEN=$CADDY_TOKEN"

nocontain "$REC/curl.argv" "$CADDY_TOKEN"; check $? "Caddy-токен НЕ попал в argv curl"
nocontain "$REC/curl.argv" "$PASSWORD"; check $? "пароль из URL НЕ попал в argv curl"
nocontain "$REC/curl.argv" "$SIGNED"; check $? "подпись из query НЕ попала в argv curl"
grep -qF "url = \"https://fleetuser:$PASSWORD@panel.example.com/fleet/nodes.json?sig=$SIGNED\"" "$REC/curl.config"; check $? "URL ушёл в curl целиком — файлом конфигурации"
grep -qF "X-Api-Key: $CADDY_TOKEN" "$REC/curl.headers"; check $? "Caddy-токен отправлен через файл заголовков"
grep -qF -- '--max-redirs 0' "$REC/curl.argv"; check $? "при токене редиректы не следуются (--max-redirs 0)"
nocontain "$REC/curl.argv" "-L "; check $? "при токене нет -L"
grep -qF -- "--proto-redir =https" "$REC/curl.argv"; check $? "редирект на cleartext http запрещён"
nocontain "$REC/logger.out" "$PASSWORD"; check $? "пароль из URL НЕ попал в лог"
nocontain "$REC/logger.out" "$SIGNED"; check $? "подпись из query НЕ попала в лог"
grep -qF '***@panel.example.com' "$REC/logger.out"; check $? "в логе URL с зачищенным userinfo"
applied '203.0.113.10'; check $? "адреса доехали до nft-транзакции"
applied '203.0.113.11'; check $? "CRLF-строка распарсилась"
applied '2001:db8::42'; check $? "IPv6-адрес попал в na_fleet_v6"
nocontain "$REC/nft.applied" '# комментарий'; check $? "комментарии отфильтрованы"
[ -f "$T/state/fleet-sync.last" ]; check $? "штамп успешного синка проставлен"
cmp -s "$REC/nft.applied" "$T/state/fleet.nft"; check $? "удачный список лёг на диск (его поднимет na-firewall.service)"

# ── Кейс 2: /api/nodes по Bearer ────────────────────────────────────────────────
echo "== REMNAWAVE_URL + REMNAWAVE_TOKEN (Bearer) =="
if command -v jq >/dev/null 2>&1; then
    printf '{"response":[{"name":"a","address":"203.0.113.20"},{"name":"b","address":"2001:db8::1"},{"name":"c","address":"2001:0db8:0:0:0:0:0:1"},{"name":"d","address":7}]}' > "$REC/fixture"
    go "REMNAWAVE_URL=https://panel.example.com" "REMNAWAVE_TOKEN=$BEARER_TOKEN"
    nocontain "$REC/curl.argv" "$BEARER_TOKEN"; check $? "Bearer-токен НЕ попал в argv curl"
    grep -qF "Authorization: Bearer $BEARER_TOKEN" "$REC/curl.headers"; check $? "Bearer-токен отправлен через файл заголовков"
    nocontain "$REC/curl.argv" "-L "; check $? "ветка /api/nodes не следует редиректам"
    applied '203.0.113.20'; check $? "адрес из JSON — в наборе"
    # nft считает две записи одного IPv6 повтором и отвергает весь список
    [ "$(grep -o '2001:[0-9a-f:]*' "$REC/nft.applied" | wc -l)" -eq 1 ]; check $? "один IPv6 в двух записях — один элемент"
    STAMP0="$(cat "$T/state/fleet-sync.last")"
    printf '{"response":[{"name":"a","address":"203.0.113.20"},{"na' > "$REC/fixture"; : > "$REC/live"
    go "REMNAWAVE_URL=https://panel.example.com" "REMNAWAVE_TOKEN=$BEARER_TOKEN"
    untouched "битый JSON"
else
    echo "  • пропуск: нет jq"
fi

# ── Кейс 3: источник подвёл → last-known-good, nft не трогаем ────────────────────
echo "== источник подвёл → last-known-good =="
STAMP0=1700000000; echo "$STAMP0" > "$T/state/fleet-sync.last"
printf '203.0.113.99\n' > "$REC/fixture"; : > "$REC/live"
echo 503 > "$REC/http"; go "$LIST"; untouched "HTTP 503"
rm -f "$REC/http"
# ответ оборвался: статус 200 уже отдан, часть списка записана — раньше этот кусок становился ВСЕМ списком
echo 18 > "$REC/rc"; go "$LIST"; untouched "обрыв после HTTP 200 (curl rc=18)"
rm -f "$REC/rc"
printf '\n  <!DOCTYPE html>\n<html><body>\n203.0.113.99\n</body></html>\n' > "$REC/fixture"
go "$LIST"; untouched "HTML-страница входа вместо списка"
i=0; while [ "$i" -lt 2100 ]; do echo "198.51.$((i / 250)).$((i % 250 + 1))"; i=$((i+1)); done > "$REC/fixture"
go "$LIST"; untouched "2100 адресов (не список нод)"
printf '10.0.0.0/8\n1.2.3.400\n;id\n' > "$REC/fixture"
go "$LIST"; untouched "ни одного адреса: подсеть, опечатка, мусор"
printf '203.0.113.99\n' > "$REC/fixture"; : > "$REC/nft.refuse"
go "$LIST"; untouched "nft отверг список"
rm -f "$REC/nft.refuse" "$REC/live"
# таблицу перезагрузили руками, а панель лежит: пустые наборы поднимаются из копии
echo 503 > "$REC/http"; go "$LIST"
cmp -s "$REC/nft.applied" "$T/state/fleet.nft"; check $? "наборы пусты и источник недоступен → подняты из копии"
rm -f "$REC/http"

# ── Кейс 4: имена вместо адресов ────────────────────────────────────────────────
echo "== имена нод =="
printf 'n1.example.com 203.0.113.31\nn1.example.com 2001:db8::31\nn2.example.com 203.0.113.32\n' > "$REC/dns"
printf 'n1.example.com\nn2.example.com\n203.0.113.33\n198.51.100.0/24\n' > "$REC/fixture"
go "$LIST"
{ applied 203.0.113.31 && applied 203.0.113.32 && applied 2001:db8::31 && applied 203.0.113.33; }; check $? "имена разрешены в обе семьи, адреса на месте"
nocontain "$REC/nft.applied" '198.51.100.0'; check $? "подсеть из источника в whitelist не попала"
grep -qF 'пропущено строк не с адресами: 1' "$REC/logger.out"; check $? "…и об этом сказано"
# DNS отдал только часть: до v4.4 нода n2 молча выпадала из whitelist, а штамп был свежим
printf 'n1.example.com 203.0.113.31\n' > "$REC/dns"
printf 'n1.example.com\nn2.example.com\nnew.example.com\n' > "$REC/fixture"
go "$LIST"
applied 203.0.113.32; check $? "имя временно не разрешилось → остались его прошлые адреса"
grep -qF 'взяты прошлые адреса: n2.example.com' "$REC/logger.out"; check $? "…с записью в журнале"
grep -qF 'не разрешились: new.example.com' "$REC/logger.out"; check $? "имя, которого раньше не знали, названо"
nocontain "$REC/nft.applied" '203.0.113.33'; check $? "адрес, убранный из источника, из списка ушёл"
# резолвер лежит целиком: после трёх отказов подряд не спрашиваем (иначе таймаут на каждом имени)
: > "$REC/dns"
{ i=0; while [ "$i" -lt 30 ]; do echo "x$i.example.com"; i=$((i+1)); done; echo n1.example.com; } > "$REC/fixture"
go "$LIST"
[ "$(wc -l < "$REC/getent.calls")" -le 3 ]; check $? "лежащий DNS: не больше трёх запросов за тик"
applied 203.0.113.31; check $? "…а известное имя взято из прошлых адресов"

if [ "$fail" -ne 0 ]; then echo "FLEET-SYNC-UNIT: FAIL"; exit 1; fi
echo "FLEET-SYNC-UNIT: OK (секреты и URL не в argv, лог без userinfo и query, редиректы заблокированы, неполный ответ и сбой DNS не портят список, копия на диске)"
