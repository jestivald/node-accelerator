#!/usr/bin/env bash
#
# blocklist-unit.sh — ИСПОЛНЯЕТ сгенерированный protect.sh хелпер `na-blocklist-update` против
# стабов curl/nft/logger. Хелпер решает, кого нода не пускает ни на один порт, и до v4.4 не
# исполнялся ни одним тестом.
#
# Что стережём:
#   1. недоступный фид не вычищает из набора свои прежние записи (раньше лежащий Spamhaus при живом
#      FireHOL исчезал из набора целиком, а журнал писал «обновлён»);
#   2. v4 и v6 независимы: ошибка или пустота одного семейства не держит другое;
#   3. вложенные сети схлопнуты — nft 0.9.x отвергает весь список, если адрес одного фида лежит
#      внутри сети другого;
#   4. запись берётся целиком: ::ffff:1.2.3.4 не превращается в блок на 1.2.3.4;
#   5. 224.0.0.0/3 и приватные сети FireHOL отбрасываются молча (это не ошибка фида), а опечатка
#      `x.x.x.x/0` — с сообщением;
#   6. возраст набора — по самому старому фиду;
#   7. списки оператора (аргумент mgmt) живут отдельно: свой набор, свои копии, ссылка с паролем не
#      видна ни в argv, ни в журнале, сменённая ссылка не оставляет прежний список.
#
# Не требует root/сети/systemd. Запуск: bash tests/blocklist-unit.sh
set -uo pipefail   # без -e: проверки — «команда; check $?»

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib.sh
. "$REPO_ROOT/tests/lib.sh"
command -v jq >/dev/null 2>&1 || { echo "[x] нужен jq"; exit 1; }
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/bin" "$T/conf" "$T/state" "$T/rec/feed"
export REC="$T/rec"

gen_helper "$REPO_ROOT" write_blocklist_update "$T/gen" || { echo "[x] не смог собрать na-blocklist-update из protect.sh"; exit 1; }
sed -e "s#/etc/node-accelerator#$T/conf#g" -e "s#/var/lib/node-accelerator#$T/state#g" \
    "$T/gen/na-blocklist-update" > "$T/na-blocklist-update"

# curl: последний аргумент — URL, ответ — файл feed/<имя из URL>; нет файла — «не скачалось» (28)
cat > "$T/bin/curl" <<'CURL'
#!/bin/sh
printf '%s\n' "$*" >> "$REC/curl.argv"
OUT=""; URL=""
while [ $# -gt 0 ]; do case "$1" in -o) OUT="$2"; shift;; -K) URL="$(sed -n 's/^url = "\(.*\)"$/\1/p' "$2")"; shift;; *) URL="$1";; esac; shift; done
URL="${URL%%\?*}"
[ -f "$REC/feed/${URL##*/}" ] || exit 28
cp "$REC/feed/${URL##*/}" "$OUT"
CURL
# nft: транзакции — по семействам; refuse4/refuse6 — отказ именно этого набора
cat > "$T/bin/nft" <<'NFT'
#!/bin/sh
case "$1" in
    list) [ -f "$REC/nolist" ] && { echo "Error: Could not process rule: Operation not permitted" >&2; exit 1; }
          case "$*" in *blocklist_v4) f=4;; *) f=6;; esac
          [ -s "$REC/live$f" ] && printf 'table inet na_filter {\n\tset blocklist_v%s {\n\t\telements = { %s }\n\t}\n}\n' "$f" \
              "$(sed -n 's/^add element [^{]*{\(.*\)}$/\1/p' "$REC/live$f" | paste -sd, -)"
          exit 0 ;;
    # ядро 5.4: flush работает только в одной из двух чётностей поколения, а сдвигает её любая транзакция
    flush) case "$*" in *blocklist_v4) f=4;; *) f=6;; esac
           [ -f "$REC/k54" ] && [ ! -f "$REC/gen" ] && exit 0
           rm -f "$REC/live$f"; exit 0 ;;
    add) case "$*" in "add table inet na_gen_"*) : > "$REC/gen" ;; esac; exit 0 ;;
    delete) echo "$*" >> "$REC/deleted"; rm -f "$REC/gen"; exit 0 ;;
    -f) ;;
    *) exit 0 ;;
esac
cat "$2" > "$REC/tx"
case "$(head -n 1 "$REC/tx")" in *blocklist_v4*) f=4;; *) f=6;; esac
[ -f "$REC/refuse$f" ] && { echo "Error: syntax error, unexpected newline" >&2; exit 1; }
# …а refuse_add — отказ на добавлении, когда прежнее уже удалено (первая попытка; возврат прежнего проходит)
[ -s "$REC/refuse_n" ] && ! grep -q '^flush' "$REC/tx" && { sed -i.b 1d "$REC/refuse_n"; echo "Error: Could not process rule: No space left on device" >&2; exit 1; }
[ -f "$REC/refuse_add" ] && ! grep -q '^flush' "$REC/tx" && { rm -f "$REC/refuse_add"; echo "Error: Could not process rule: No space left on device" >&2; exit 1; }
# ядро 5.4: flush молча ничего не сделал — новое легло поверх прежнего, rc=0
[ -f "$REC/k54" ] && grep -q '^flush' "$REC/tx" && { cat "$REC/tx" >> "$REC/live$f"; exit 0; }
# nft 0.9.3: flush в той же транзакции не замечен — список с прежними сетями отвергнут
[ -f "$REC/old" ] && [ -f "$REC/live$f" ] && grep -q '^flush' "$REC/tx" && { echo "Error: interval overlaps with an existing one" >&2; exit 1; }
cp "$REC/tx" "$REC/live$f"
NFT
printf '#!/bin/sh\n[ "$*" = -r ] && [ -f "$REC/k54" ] && { echo 5.4.0-216-generic; exit 0; }\nexec "%s" "$@"\n' "$(command -v uname)" > "$T/bin/uname"
cat > "$T/bin/logger" <<'LOG'
#!/bin/sh
shift 2; printf '%s\n' "$*" >> "$REC/logger.out"
LOG
chmod +x "$T/bin"/*
export PATH="$T/bin:$PATH"

fail=0
check() { if [ "$1" = 0 ]; then echo "  ✔ $2"; else echo "  ✘ $2"; fail=1; fi; }
go() { rm -f "$REC/logger.out" "$REC/curl.argv"; bash "$T/na-blocklist-update" "${1:-0}"; }
has() { grep -oE '[0-9a-f.:]+(/[0-9]+)?' "$REC/live$1" 2>/dev/null | grep -qxF -- "$2"; }   # has <4|6> <элемент>
hasnt() { ! has "$1" "$2"; }
logged() { grep -qF -- "$1" "$REC/logger.out" 2>/dev/null; }

echo "== все фиды на месте =="
printf '{"cidr":"198.51.96.0/20","sblid":"SBL1"}\n{"cidr":"203.0.113.0/24","sblid":"SBL2"}\n{"type":"metadata","records":2}\n' > "$REC/feed/drop_v4.json"
printf '{"cidr":"2a00:1000::/32","sblid":"SBL3"}\n{"cidr":"2a00:1000:5::/48","sblid":"SBL4"}\n{"type":"metadata","records":2}\n' > "$REC/feed/drop_v6.json"
printf '# FireHOL Level 1\n0.0.0.0/8\n10.0.0.0/8\n100.64.0.0/10\n127.0.0.0/8\n169.254.0.0/16\n172.16.0.0/12\n192.168.0.0/16\n224.0.0.0/3\n198.51.100.0/24\n203.0.113.0/24\n192.0.2.77\n' > "$REC/feed/firehol_level1.netset"
printf '192.0.2.200\n198.51.100.9\n' > "$REC/feed/torbulkexitlist"
go
{ has 4 198.51.96.0/20 && has 4 203.0.113.0/24 && has 4 192.0.2.77; }; check $? "записи всех v4-фидов в наборе"
hasnt 4 198.51.100.0/24; check $? "сеть FireHOL внутри сети Spamhaus схлопнута (nft 0.9.x отверг бы весь список)"
[ "$(grep -o '203\.0\.113\.0/24' "$REC/live4" | wc -l)" -eq 1 ]; check $? "повтор между фидами — один элемент"
{ has 6 2a00:1000:0000:0000:0000:0000:0000:0000/32 && ! grep -q '0005' "$REC/live6"; }; check $? "v6: вложенная сеть схлопнута"
! grep -qE '(^|[ {,])(10\.|127\.|100\.64|169\.254|172\.16|192\.168|224\.|0\.0)' "$REC/live4"; check $? "приватные, CGNAT и 224.0.0.0/3 в набор не попали"
! logged 'отброшено'; check $? "…и не названы ошибкой фида (FireHOL L1 перечисляет их намеренно)"
hasnt 4 192.0.2.200; check $? "Tor без флага не подмешивается"
grep -q -- '--proto =https --proto-redir =https' "$REC/curl.argv"; check $? "только https, в том числе на редиректах"
cat "$REC/live4" "$REC/live6" | cmp -s - "$T/state/blocklist.nft"; check $? "удачный набор лёг на диск (его поднимет na-firewall.service)"
[ $(( $(date +%s) - $(cat "$T/state/blocklist.last") )) -lt 60 ]; check $? "штамп свежий"

echo "== Tor по флагу =="
go 1
has 4 192.0.2.200; check $? "BLOCK_TOR=1: выходные узлы в наборе"
hasnt 4 198.51.100.9; check $? "…а узел внутри сети Spamhaus не задвоен"
go 0
hasnt 4 192.0.2.200; check $? "BLOCK_TOR=0: копия Tor убрана, узлы из набора ушли"

echo "== Spamhaus лежит, FireHOL жив =="
rm -f "$REC/feed/drop_v4.json" "$REC/feed/drop_v6.json"
touch -d '3 days ago' "$T/state/blocklist.d/spamhaus.v4"
printf '192.0.2.78\n' > "$REC/feed/firehol_level1.netset"
go
{ has 4 198.51.96.0/20 && has 4 203.0.113.0/24; }; check $? "записи недоступного фида остались"
{ has 4 192.0.2.78 && hasnt 4 192.0.2.77; }; check $? "живой фид при этом обновился"
has 6 2a00:1000:0000:0000:0000:0000:0000:0000/32; check $? "v6 на месте"
logged 'фид spamhaus (v4) не обновился: 28'; check $? "в журнале — какой фид и почему"
[ $(( $(date +%s) - $(cat "$T/state/blocklist.last") )) -gt 200000 ]; check $? "возраст набора — по самому старому фиду, а не «сейчас»"

echo "== оборванный JSON =="
printf '{"cidr":"198.18.0.0/24"}\n{"cid' > "$REC/feed/drop_v4.json"
go
{ has 4 198.51.96.0/20 && hasnt 4 198.18.0.0/24; }; check $? "кусок фида не заменил прошлую копию"

echo "== локальные дополнения =="
printf '::ffff:192.0.2.150\n2a01:0db8::7   # сосед\n2a01:db8:0:0::7\n192.0.2.151/32 ; хост\n8.8.8.8/0\n1.2.3.400\nfe80::1\n::/0\n192.0.2.160/29\n' > "$T/conf/custom-blocklist.txt"
go
hasnt 4 192.0.2.150; check $? "::ffff:192.0.2.150 не превратился в блок на 192.0.2.150"
{ has 4 192.0.2.151 && has 4 192.0.2.160/29; }; check $? "адрес и сеть с комментарием в строке — в наборе"
[ "$(grep -o '2a01:0db8:[0-9a-f:]*' "$REC/live6" | wc -l)" -eq 1 ]; check $? "один IPv6 в двух записях — один элемент"
! grep -qE '8\.8\.8\.8|8\.0\.0\.0|0\.0\.0\.0/0|fe80|400' "$REC/live4" "$REC/live6"; check $? "опечатки /0, 1.2.3.400 и link-local в набор не попали"
{ logged 'custom-blocklist.txt (v4): отброшено 1' && logged 'custom-blocklist.txt (v6): отброшено 1' && logged 'custom-blocklist.txt (v4): не разобрано строк: 1'; }; check $? "…и названы в журнале"

echo "== nft 0.9.3: замена набора в два шага =="
: > "$REC/old"; printf '192.0.2.90\n' > "$REC/feed/firehol_level1.netset"
go
{ has 4 192.0.2.90 && has 4 198.51.96.0/20; }; check $? "набор обновился (до v4.4 — «last-known-good» на каждом прогоне)"
! logged 'nft не принял'; check $? "…и без отказа в журнале"
: > "$REC/refuse_add"; printf '192.0.2.95\n' > "$REC/feed/firehol_level1.netset"
go
{ has 4 192.0.2.90 && hasnt 4 192.0.2.95; }; check $? "новое не принято вторым шагом — возвращено прежнее, набор не пуст"
printf 'раз\nдва\n' > "$REC/refuse_n"; printf '192.0.2.96\n' > "$REC/feed/firehol_level1.netset"
go
{ has 4 192.0.2.90 && hasnt 4 192.0.2.96; }; check $? "не принято ни новое, ни возврат прежнего — набор поднят из удачной копии на диске"
rm -f "$REC/old" "$REC/refuse_add" "$REC"/refuse_n*

echo "== ядро 5.4: flush молча не срабатывает, а замена рапортует успех =="
: > "$REC/k54"; printf '192.0.2.91\n' > "$REC/feed/firehol_level1.netset"
go
has 4 192.0.2.91; check $? "новая запись в наборе"
hasnt 4 192.0.2.90; check $? "убранная из фида — не осталась (до v4.4 набор только рос, а нода, убранная из панели, сохраняла доступ)"
! logged 'nft не принял'; check $? "…и без отказа в журнале"
[ ! -f "$REC/gen" ]; check $? "…служебная таблица не оставлена"
! grep -qx 'delete table inet na_gen' "$REC/deleted"; check $? "…и чужая таблица с похожим именем не тронута"
: > "$REC/nolist"; printf '192.0.2.99\n' > "$REC/feed/firehol_level1.netset"; go; rm -f "$REC/nolist"
{ has 4 192.0.2.91 && hasnt 4 192.0.2.99; }; check $? "набор не читается — замену не начинаем: вернуть прежнее было бы нечем"
rm -f "$REC/k54"

echo "== семейства независимы =="
: > "$REC/refuse6"; rm -f "$REC/live4"; printf '192.0.2.79\n' > "$REC/feed/firehol_level1.netset"
go
has 4 192.0.2.79; check $? "nft отверг v6 → v4 всё равно обновлён"
logged 'blocklist_v6: nft не принял список'; check $? "отказ nft — в журнале"
grep -q 'blocklist_v4' "$T/state/blocklist.nft" && grep -q 'blocklist_v6' "$T/state/blocklist.nft"; check $? "на диске — новый v4 и прошлый удачный v6"
rm -f "$REC/refuse6" "$REC"/feed/* "$REC"/live?; rm -rf "${T:?}/state"; mkdir -p "$T/state"
printf '2a02:1::/48\n' > "$T/conf/custom-blocklist.txt"
go
has 6 2a02:0001:0000:0000:0000:0000:0000:0000/48; check $? "все фиды лежат, есть только своя v6-запись → она применена"
[ ! -f "$REC/live4" ]; check $? "…а v4 не тронут (нечем заменить)"
rm -f "$T/conf/custom-blocklist.txt" "$REC"/live?; rm -rf "${T:?}/state"; mkdir -p "$T/state"
go
{ [ ! -f "$REC/live4" ] && [ ! -f "$REC/live6" ] && [ ! -f "$T/state/blocklist.last" ]; }; check $? "нет ни фидов, ни копий → ничего не тронуто и штампа нет"

echo "== списки оператора для портов управления (mgmt) =="
rm -f "$REC"/live?; rm -rf "${T:?}/state"; mkdir -p "$T/state"
printf '# комментарий\n198.51.100.7\n198.51.100.7\n192.0.2.0/28 ; сеть\n10.1.1.1\n0.0.0.0/0\n' > "$REC/feed/one.txt"
printf '203.0.113.5\n2a02:5::7\n' > "$REC/feed/two.txt"
printf '203.0.113.99\n' > "$REC/feed/firehol_level1.netset"
printf 'https://lists.example.com/one.txt\nhttps://user:S3CRET@two.example.com/two.txt?sig=S1GN\n' > "$T/conf/mgmt-blocklist.urls"
printf '192.0.2.250\n' > "$T/conf/custom-blocklist.txt"
go mgmt
{ has 4 198.51.100.7 && has 4 192.0.2.0/28 && has 4 203.0.113.5; }; check $? "адреса обоих списков в наборе"
[ "$(sed -n '1p' "$REC/live4")" = "flush set inet na_filter mgmt_blocklist_v4" ]; check $? "набор — mgmt_blocklist, а не общий blocklist"
has 6 2a02:0005:0000:0000:0000:0000:0000:0007; check $? "v6 из того же файла — тоже"
{ hasnt 4 203.0.113.99 && hasnt 4 192.0.2.250; }; check $? "публичные фиды и custom-blocklist.txt сюда не подмешиваются"
! grep -qE '(^|[ {,])(10\.|0\.0)' "$REC/live4"; check $? "приватные адреса и опечатка /0 в набор не попали"
{ logged 'список lists.example.com (v4): отброшено 1' && ! logged 'не скачался'; }; check $? "опечатка названа в журнале, список без v6 — не ошибка"
! grep -qE 'S3CRET|S1GN' "$REC/curl.argv" "$REC/logger.out"; check $? "пароль и подпись из ссылки не видны ни в argv, ни в журнале"
cat "$REC/live4" "$REC/live6" | cmp -s - "$T/state/mgmt_blocklist.nft"; check $? "удачный набор лёг на диск в свой файл"
{ [ -s "$T/state/mgmt_blocklist.last" ] && [ ! -e "$T/state/blocklist.last" ] && [ ! -e "$T/state/blocklist.d" ]; }; check $? "копии и штамп общих блок-листов не тронуты"
rm -f "$REC/feed/one.txt"; go mgmt
{ has 4 198.51.100.7 && has 4 203.0.113.5; }; check $? "список не скачался — действует прошлая копия"
logged 'список lists.example.com не обновился: 28'; check $? "…и это сказано в журнале"
printf '<html>404</html>\n' > "$REC/feed/one.txt"; go mgmt
has 4 198.51.100.7; check $? "вместо списка пришла страница — прошлая копия на месте"
printf 'https://lists.example.com/three.txt\n' > "$T/conf/mgmt-blocklist.urls"; printf '203.0.113.6\n' > "$REC/feed/three.txt"; go mgmt
{ has 4 203.0.113.6 && hasnt 4 198.51.100.7 && hasnt 4 203.0.113.5; }; check $? "ссылку сменили — записи прежних списков ушли"
! grep -q '2a02:0005' "$REC/live6"; check $? "…и v6, которого в новом списке нет, тоже"
rm -f "$REC"/live? "$REC/feed/three.txt"; rm -rf "${T:?}/state"; mkdir -p "$T/state"; go mgmt
{ [ ! -f "$REC/live4" ] && [ ! -f "$T/state/mgmt_blocklist.last" ] && logged 'прошлой копии нет'; }; check $? "ни списка, ни копии → набор не тронут, штампа нет"
rm -f "$T/conf/custom-blocklist.txt"

if [ "$fail" -ne 0 ]; then echo "BLOCKLIST-UNIT: FAIL"; exit 1; fi
echo "BLOCKLIST-UNIT: OK (фиды независимы, вложенные сети схлопнуты, семейства порознь, мусор и опечатки не доходят до nft)"
