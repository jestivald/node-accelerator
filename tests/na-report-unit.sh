#!/usr/bin/env bash
#
# na-report-unit.sh — ИСПОЛНЯЕТ scripts/na-report.sh (--json и человекочитаемый отчёт) против
# стабов journalctl/nft/cscli/whois/dig. Что стережём (v4.2, аудит флота):
#   1. CrowdSec считается по строкам `decisions list -o raw` с числовым id: заголовок CSV
#      и запятая в имени AS не в счёт, а `"value"` из `-o json` (×33 на ноде флота) — тем
#      более; отдельно `-a` (с CAPI/списками) → crowdsec_decisions_all;
#   2. ban_rate_5m сохранён (совместимость), рядом честные events_5m и unique_src_5m;
#   3. asn_enrichment: ok | partial | unavailable — «ASN пуст» отличим от «не спросили»;
#   4. строки JSON экранируются через json_escape: управляющий символ в имени AS из whois
#      не ломает документ; новые поля — только в хвосте.
#
# Не требует root/сети/nft/CrowdSec. Запуск: bash tests/na-report-unit.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
BIN="$T/bin"; mkdir -p "$BIN"
export NA_T="$T"

pick_bash() {
    local c
    for c in bash /opt/homebrew/bin/bash /usr/local/bin/bash; do
        command -v "$c" >/dev/null 2>&1 || continue
        if "$c" -c 'set -u; a=(); : "${a[@]}"; [[ -v HOME ]]' 2>/dev/null; then command -v "$c"; return 0; fi
    done
    return 1
}
WBASH="$(pick_bash)" || { echo "[x] не нашёл bash ≥ 4.4"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "[x] нужен python3 для валидации JSON"; exit 1; }

NOW="$(date +%s)"
# drop-лог: 3 события за последние 5 минут от 2 адресов + 2 старых (час назад) от третьего
{
  printf '%s.000001 node kernel: [na portscan] IN=eth0 OUT= SRC=203.0.113.10 DST=192.0.2.1 PROTO=TCP DPT=22\n' "$(( NOW - 100 ))"
  printf '%s.000001 node kernel: [na portscan] IN=eth0 OUT= SRC=203.0.113.10 DST=192.0.2.1 PROTO=TCP DPT=23\n' "$(( NOW - 90 ))"
  printf '%s.000001 node kernel: [na synflood] IN=eth0 OUT= SRC=203.0.113.20 DST=192.0.2.1 PROTO=TCP DPT=443\n' "$(( NOW - 80 ))"
  printf '%s.000001 node kernel: [na portscan] IN=eth0 OUT= SRC=198.51.100.30 DST=192.0.2.1 PROTO=TCP DPT=25\n' "$(( NOW - 3000 ))"
  printf '%s.000001 node kernel: [na portscan] IN=eth0 OUT= SRC=198.51.100.30 DST=192.0.2.1 PROTO=TCP DPT=26\n' "$(( NOW - 3100 ))"
} > "$T/klog"
# v6: ядро печатает SRC= через %pI6 — ПОЛНАЯ форма с ведущими нулями, nft list — сжатую
{
  printf '%s.000001 node kernel: [na portscan] IN=eth0 OUT= SRC=2001:0db8:0000:0000:0000:0000:0000:0005 DST=2001:0db8::1 PROTO=TCP DPT=22\n' "$(( NOW - 100 ))"
  printf '%s.000001 node kernel: [na portscan] IN=eth0 OUT= SRC=2001:0db8:0000:0000:0000:0000:0000:0005 DST=2001:0db8::1 PROTO=TCP DPT=23\n' "$(( NOW - 90 ))"
  printf '%s.000001 node kernel: [na portscan] IN=eth0 OUT= SRC=2001:0db8:0000:0000:0000:0000:0000:0009 DST=2001:0db8::1 PROTO=TCP DPT=25\n' "$(( NOW - 80 ))"
} > "$T/klog6"

cat > "$BIN/journalctl" <<'JC'
#!/bin/sh
printf '%s\n' "$*" >> "$NA_T/journal.calls"
[ "${NA_TEST_REPORT_JFAIL:-0}" = 1 ] && exit 1
case "$*" in
  *"-u ssh "*|--since*)
      [ "${NA_TEST_REPORT_SSH:-0}" = 1 ] || exit 0
      # `-o cat` — только текст сообщения, без «host sshd[…]: »
      case "$*" in *"-o cat"*) strip='s/^[^]]*\]: //' ;; *) strip='' ;; esac
      sed "$strip" <<'SSH'
Aug 01 00:01:00 host sshd-session[5]: Invalid user guest from 192.0.2.6 port 45000
Aug 01 00:01:01 host sshd-session[5]: Failed password for invalid user guest from 192.0.2.6 port 45000 ssh2
Aug 01 00:01:02 host sshd-session[6]: Failed password for root from 2001:db8::1 port 45001 ssh2
Aug 01 00:01:03 host sshd-session[7]: Invalid user a from 8.8.8.8 from 192.0.2.66 port 45002
Aug 01 00:01:04 host sshd-session[8]: Invalid user bob sshd[12]: x from 192.0.2.67 port 45003
SSH
      ;;
  *"-k -b all"*) cat "${NA_TEST_KLOG:-$NA_T/klog}" ;;
  *short-unix*)  printf '%s.000000 node kernel: Linux version\n' "$(( $(date +%s) - 72*3600 ))" ;;
esac
exit 0
JC
cat > "$BIN/nft" <<'NF'
#!/bin/sh
case "$*" in
  "list set inet na_filter autoban_v4")
      printf 'table inet na_filter {\n\tset autoban_v4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\telements = { 203.0.113.10 timeout 1d expires 23h }\n\t}\n}\n' ;;
  "list set inet na_filter autoban_v6")
      printf 'table inet na_filter {\n\tset autoban_v6 {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t\telements = { 2001:db8::5 timeout 1d expires 23h59m }\n\t}\n}\n' ;;
esac
exit 0
NF
# 2 локальных решения (имя AS с запятой — внутри кавычек CSV), с -a ещё 33 CAPI. В -o json
# у каждого решения несколько полей "value" — по ним v4.1 и насчитывал ×N.
cat > "$BIN/cscli" <<'CS'
#!/bin/sh
case "$*" in
  "decisions list -o raw"|"decisions list -a -o raw"|"decisions list --limit 0 -o raw"|"decisions list -a --limit 0 -o raw")
    echo "id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id"
    echo '1,crowdsec,Ip:203.0.113.10,crowdsecurity/ssh-bf,ban,ZZ,"64500 EXAMPLE, Inc",5,3h,false,1'
    echo '2,cscli,Ip:203.0.113.20,manual,ban,ZZ,,0,24h,false,2'
    if [ "$*" = "decisions list -a -o raw" ] || [ "$*" = "decisions list -a --limit 0 -o raw" ]; then
        i=0; while [ "$i" -lt 33 ]; do i=$((i+1)); echo "$((100+i)),CAPI,Ip:198.18.0.$i,crowdsecurity/http-probing,ban,,,0,160h,false,0"; done
    fi
    [ "${NA_TEST_REPORT_CFAIL:-0}" = 1 ] && exit 1
    ;;
  "alerts list "*)
    echo 'id,source,ip,reason'
    i=1
    while [ "$i" -le 50 ]; do printf '%s,cs,198.51.100.1,fixture/%s\n' "$i" "$i"; i=$((i+1)); done
    case "$*" in *"--limit 0"*) printf '51,cs,198.51.100.1,fixture/tail\n52,cs,198.51.100.1,fixture/tail\n' ;; esac ;;
  "decisions list -o json")
    i=0; while [ "$i" -lt 2 ]; do i=$((i+1)); printf '{"decisions":[{"value":"x","scope":"Ip"}],"source":{"value":"y"},"meta":[{"value":"z"}]}\n'; done ;;
esac
exit 0
CS
# whois (bulk-режим Cymru): NA_TEST_WHOIS = all | first | none. В имени AS — управляющий
# символ (\001) и таб: сырой он ломал JSON.
cat > "$BIN/whois" <<'WH'
#!/bin/sh
in="$(cat)"
mode="${NA_TEST_WHOIS:-all}"
[ "$mode" = none ] && exit 0
echo "Bulk mode; whois.cymru.com [2026-10-03 00:00:00 +0000]"
n=0
for ip in $(printf '%s\n' "$in" | grep -E '^[0-9]+\.'); do
    n=$((n+1))
    [ "$mode" = first ] && [ "$n" -gt 1 ] && break
    if [ "$mode" = nocc ]; then
        # страна пустая — поле между разделителями пустое (так бывает у Cymru)
        printf '64500   | %s | 203.0.113.0/24 |  | arin | 2000-01-01 | EXAMPLE-NET\n' "$ip"
    else
        printf '64500   | %s | 203.0.113.0/24 | ZZ | arin | 2000-01-01 | EXAMPLE\001NET\tSUB, ZZ\n' "$ip"
    fi
done
WH
printf '#!/bin/sh\nexit 1\n' > "$BIN/dig"
for tool in systemctl getent crontab docker find; do
    printf '#!/bin/sh\nexit 1\n' > "$BIN/$tool"
done
chmod +x "$BIN"/*
export PATH="$BIN:$PATH"

PASS=0; FAIL=0
check() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1: ожидалось [$2], получено [$3]"; fi; }
jget() {
    python3 - "$1" "$2" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("<НЕВАЛИДНЫЙ JSON: %s>" % e); sys.exit(0)
v = d
for k in sys.argv[2].split("."):
    v = v.get(k, "<НЕТ ПОЛЯ>") if isinstance(v, dict) else "<НЕТ ПОЛЯ>"
print(v)
PY
}
R="$REPO_ROOT/scripts/na-report.sh"

echo "== 1. --json: CrowdSec, честные метрики 5 мин, ASN (v4.2) =="
NA_TEST_WHOIS=all TERM=dumb "$WBASH" "$R" --json > "$T/o1.json" 2>"$T/e1" || true
check "одна строка"                                     1 "$(wc -l < "$T/o1.json" | tr -d ' ')"
check "JSON валиден (управляющий символ в имени AS экранирован)" ok \
      "$(python3 -c 'import json,sys; json.load(open(sys.argv[1])); print("ok")' "$T/o1.json" 2>&1 | tail -1)"
check "drops_by_reason.crowdsec = 2 локальных (не ×N по \"value\")" 2 "$(jget "$T/o1.json" drops_by_reason.crowdsec)"
check "crowdsec_decisions_all = 35 (с CAPI)"            35 "$(jget "$T/o1.json" crowdsec_decisions_all)"
check "ban_rate_5m сохранён (совместимость) = 3"         3 "$(jget "$T/o1.json" ban_rate_5m)"
check "events_5m = 3"                                    3 "$(jget "$T/o1.json" events_5m)"
check "unique_src_5m = 2"                                2 "$(jget "$T/o1.json" unique_src_5m)"
check "asn_enrichment = ok"                              ok "$(jget "$T/o1.json" asn_enrichment)"
check "top_asn: имя без управляющего символа, таб не рвёт строку" "EXAMPLE" \
      "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["top_asn"][0]["name"].split("\t")[0][:7])' "$T/o1.json")"
# пустая страна: имя AS не должно уехать в country (`IFS=$'\t' read` склеивал пустые поля)
NA_TEST_WHOIS=nocc TERM=dumb "$WBASH" "$R" --json > "$T/o1n.json" 2>/dev/null || true
check "top_asn: при пустой стране country пуст, имя на месте" "|EXAMPLE-NET" \
      "$(python3 -c 'import json,sys; a=json.load(open(sys.argv[1]))["top_asn"][0]; print(a["country"]+"|"+a["name"])' "$T/o1n.json" 2>&1)"
check "новые поля — строго в хвосте, после top_ips" ok "$(python3 - "$T/o1.json" <<'PY'
import json, sys
k = list(json.load(open(sys.argv[1])))
i = k.index("top_ips")
print("ok" if k[i+1:] == ["events_5m", "unique_src_5m", "crowdsec_decisions_all", "asn_enrichment"] else k[i+1:])
PY
)"

echo "== 2. asn_enrichment: partial и unavailable =="
NA_TEST_WHOIS=first TERM=dumb "$WBASH" "$R" --json > "$T/o2.json" 2>/dev/null || true
check "обогащён 1 из 3 адресов → partial" partial "$(jget "$T/o2.json" asn_enrichment)"
NA_TEST_WHOIS=none TERM=dumb "$WBASH" "$R" --json > "$T/o3.json" 2>/dev/null || true
check "Cymru не ответил → unavailable" unavailable "$(jget "$T/o3.json" asn_enrichment)"

echo "== 3. человекочитаемый отчёт =="
NA_TEST_WHOIS=none TERM=dumb "$WBASH" "$R" > "$T/o4.txt" 2>/dev/null || true
txt="$(sed $'s/\033\\[[0-9;]*m//g' "$T/o4.txt")"
if grep -qF 'за 5 мин: 3 от 2 адрес(ов)' <<<"$txt"; then PASS=$((PASS+1)); echo "  ok   шапка: события и уникальные адреса за 5 мин"
else FAIL=$((FAIL+1)); echo "  FAIL шапка без уникальных адресов за 5 мин"; fi
if grep -qF '2 активных локальных решений (с CAPI/списками: 35)' <<<"$txt"; then PASS=$((PASS+1)); echo "  ok   crowdsec: локальные и с CAPI раздельно"
else FAIL=$((FAIL+1)); echo "  FAIL crowdsec: нет строки «2 активных локальных решений (с CAPI/списками: 35)»"; fi
if grep -qF 'ASN не обогащён: Team Cymru не ответил' <<<"$txt"; then PASS=$((PASS+1)); echo "  ok   ASN: «не ответил» отличим от «нет dig/whois»"
else FAIL=$((FAIL+1)); echo "  FAIL ASN: нет пояснения про неответивший Cymru"; fi

echo "== 4. IPv6: полная форма в логе против сжатой в nft-наборе (v4.3) =="
NA_TEST_KLOG="$T/klog6" NA_TEST_WHOIS=none TERM=dumb "$WBASH" "$R" --json > "$T/o5.json" 2>/dev/null || true
check "забаненный v6 (в наборе сжато) → attacker" attacker \
      "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["top_ips"]; print([x["verdict"].split(" ")[0] for x in d if x["ip"].endswith(":0005")][0])' "$T/o5.json" 2>&1 | tail -1)"
check "незабаненный v6 → suspect" suspect \
      "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["top_ips"]; print([x["verdict"].split(" ")[0] for x in d if x["ip"].endswith(":0009")][0])' "$T/o5.json" 2>&1 | tail -1)"
ipout="$(NA_TEST_KLOG="$T/klog6" NA_TEST_WHOIS=none TERM=dumb "$WBASH" "$R" --ip 2001:db8::5 2>/dev/null | sed $'s/\033\\[[0-9;]*m//g')"
if grep -qF 'попаданий в drop-лог (за 24ч): 2' <<<"$ipout"; then PASS=$((PASS+1)); echo "  ok   --ip в сжатой форме находит события из лога (2)"
else FAIL=$((FAIL+1)); echo "  FAIL --ip 2001:db8::5: нет «попаданий … 2»"; fi
if grep -qF 'Вердикт: attacker' <<<"$ipout"; then PASS=$((PASS+1)); echo "  ok   --ip: вердикт attacker для забаненного v6"
else FAIL=$((FAIL+1)); echo "  FAIL --ip: вердикт не attacker"; fi

echo "== 5. разбор аргументов =="
argrc() { local rc=0; TERM=dumb "$WBASH" "$R" "$@" >"$T/a.out" 2>"$T/a.err" </dev/null || rc=$?; echo "$rc"; }
check "--ip без значения → rc 1"             1 "$(argrc --ip)"
check "--ip '' → rc 1"                       1 "$(argrc --ip '')"
check "--hours без значения → rc 1"          1 "$(argrc --hours)"
check "--top --json (флаг вместо значения) → rc 1" 1 "$(argrc --top --json)"
check "--ip не адрес → rc 1"                 1 "$(argrc --ip 'foo;bar')"
check "--hours 08 → принят (не «octal»)"     0 "$(NA_TEST_WHOIS=none argrc --hours 08 --json)"
check "--hours 08: без шума bash в stderr"   0 "$(grep -c 'value too great' "$T/a.err" || true)"
check "--hours 0 → rc 1"                     1 "$(argrc --hours 0)"
check "--hours 721 → rc 1"                   1 "$(argrc --hours 721)"
check "--hours 010 → окно 10 ч, не 8"        10 "$(NA_TEST_WHOIS=none TERM=dumb "$WBASH" "$R" --json --hours 010 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["window_hours"])')"
check "неизвестный флаг → rc 1"              1 "$(argrc --bogus)"

echo "== 6. v4.4: десятичные аргументы и режимы выборки =="
zeros="$(printf '%080d' 0)"
check "--hours: длинный нулевой префикс даёт целое JSON" 720 \
    "$(NA_TEST_WHOIS=none argrc --hours "${zeros}720" --json >/dev/null; jget "$T/a.out" window_hours)"
check "--top: 0000008 нормализуется" 0 "$(NA_TEST_WHOIS=none argrc --top "${zeros}8" --json)"
for option in --hours --top --port; do
    check "$option: переполнение не обходит диапазон" 1 "$(argrc "$option" 18446744073709551617)"
done
for pivot in '--ip 203.0.113.10' '--port 443'; do
    read -r option value <<<"$pivot"
    check "--json $option: код 1" 1 "$(argrc --json "$option" "$value")"
    check "$option --json: код 1" 1 "$(argrc "$option" "$value" --json)"
    check "$option --json: явная ошибка" 'не поддерживается' "$(grep -oF 'не поддерживается' "$T/a.err")"
done

echo "== 7. v4.4: ошибки источников и временного файла =="
: > "$T/journal.calls"
check "mktemp: отказ до сбора, код 1" 1 "$(TMPDIR="$T/missing" argrc --json)"
check "mktemp: журнал не запрошен" 0 "$(awk 'END {print NR+0}' "$T/journal.calls")"
check "mktemp: явная причина" 'не удалось создать временный файл' "$(grep -oF 'не удалось создать временный файл' "$T/a.err")"
NA_TEST_REPORT_JFAIL=1 NA_TEST_REPORT_CFAIL=1 argrc --json >/dev/null
check "CS: частичный CSV с ошибкой → crowdsec_decisions_all=-1" -1 "$(jget "$T/a.out" crowdsec_decisions_all)"
check "журнал недоступен → journal_span_h=-1" -1 "$(jget "$T/a.out" journal_span_h)"
NA_TEST_REPORT_JFAIL=1 NA_TEST_REPORT_CFAIL=1 argrc >/dev/null
check "журнал: предупреждение в тексте" 'журнал не читается — пустой отчёт не значит, что атак нет' \
    "$(grep -oF 'журнал не читается — пустой отчёт не значит, что атак нет' "$T/a.out")"
check "CS: текст отмечает отказ LAPI" 'с CAPI/списками: не измерено' "$(grep -oF 'с CAPI/списками: не измерено' "$T/a.out")"

# LAPI лежит: cscli повторяет запросы минутами. Секунды таймаута в стабе — сотые доли.
cp "$BIN/cscli" "$T/cscli.keep"; printf '#!/bin/sh\nexec sleep 30\n' > "$BIN/cscli"
printf '#!/bin/sh\ncase "$1" in [0-9]*) n="$1"; shift; exec "%s" "0.0$n" "$@" ;; esac\nexec "%s" "$@"\n' "$(command -v timeout)" "$(command -v timeout)" > "$T/timeout.stub"
cp "$T/timeout.stub" "$BIN/timeout"; chmod +x "$BIN/timeout"; s0=$SECONDS
argrc --json >/dev/null
check "CS: LAPI лежит — отчёт не ждёт cscli, счёт −1" "-1 -1 быстро" \
    "$(jget "$T/a.out" drops_by_reason.crowdsec) $(jget "$T/a.out" crowdsec_decisions_all) $( (( SECONDS - s0 < 20 )) && echo быстро || echo "$((SECONDS - s0)) с")"
rm -f "${BIN:?}/timeout"; cp "$T/cscli.keep" "$BIN/cscli"

echo "== 8. v4.4: пивоты по адресу и порту =="
cat > "$BIN/conntrack" <<'CT'
#!/bin/sh
printf '%s\n' "$*" >> "$NA_T/conntrack.calls"
cat <<'ROWS'
tcp src=203.0.113.11 dst=203.0.113.1 src=203.0.113.1 dst=192.0.2.9
tcp src=203.0.113.11 dst=192.0.2.9
tcp src=2001:0DB8:0:0:0:0:0:5 dst=2001:db8::55 src=2001:db8::55 dst=2001:db8::5
tcp src=2001:db8::55 dst=2001:db8::555
ROWS
CT
cat > "$BIN/ss" <<'SS'
#!/bin/sh
case "$*" in
  "-tulnpH") cat <<'ROWS'
tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:(("web",pid=10,fd=3))
udp UNCONN 0 0 [::]:443 [::]:* users:(("quic",pid=20,fd=4))
udp UNCONN 0 0 [::]:1443 [::]:* users:(("other",pid=30,fd=5))
ROWS
    ;;
  "-tlnH") echo 'LISTEN 0 128 0.0.0.0:443 0.0.0.0:*' ;;
  "-tlnHp") cat <<'ROWS'
LISTEN 0 128 127.0.0.2:443 0.0.0.0:* users:(("internal",pid=10,fd=3))
LISTEN 0 128 [::1]:443 [::]:* users:(("internal",pid=10,fd=3))
LISTEN 0 128 203.0.113.5:443 0.0.0.0:* users:(("web",pid=10,fd=3))
LISTEN 0 128 [2001:db8::8]:443 [::]:* users:(("web",pid=10,fd=3))
ROWS
    ;;
esac
SS
chmod +x "$BIN/conntrack" "$BIN/ss"
for target in 203.0.113.1 2001:db8::5; do
    NA_TEST_WHOIS=none argrc --ip "$target" >/dev/null
    check "conntrack: ровно одна сессия для $target" 'активных conntrack-сессий: 1' \
        "$(grep -oE 'активных conntrack-сессий: [0-9]+' "$T/a.out")"
done
check "conntrack: при IPv4 — ipv4" '-L -f ipv4' "$(head -1 "$T/conntrack.calls")"
check "conntrack: при IPv6 запрошено семейство ipv6" '-L -f ipv6' "$(tail -1 "$T/conntrack.calls")"
cp "$T/klog" "$T/klog-port"
printf '%s.000001 node kernel: [na portscan] SRC=192.0.2.9 DPT=443 ACK
' "$NOW" >> "$T/klog-port"
printf '%s.000001 node kernel: [na portscan] SRC=192.0.2.9 XDPT=443 DPT=1443 ACK
' "$NOW" >> "$T/klog-port"
NA_TEST_KLOG="$T/klog-port" argrc --port 00443 >/dev/null
check "--port 00443: только целый DPT, в том числе в конце" 'drop-событий на DPT=443: 2' \
    "$(grep -oE 'drop-событий на DPT=[0-9]+: [0-9]+' "$T/a.out")"
check "--port: TCP с владельцем" 'pid=10' "$(grep -oF 'pid=10' "$T/a.out")"
check "--port: UDP с владельцем" 'pid=20' "$(grep -oF 'pid=20' "$T/a.out")"
check "--port: соседний UDP-порт исключён" '' "$(grep -oF 'pid=30' "$T/a.out")"
argrc --port 443 >/dev/null
check "DPT в конце записи считается" 'drop-событий на DPT=443: 1' \
    "$(grep -oE 'drop-событий на DPT=[0-9]+: [0-9]+' "$T/a.out")"
printf '%s.000001 node kernel: [na portscan] SRC=192.0.2.9 XDPT=443 DPT=1443 ACK\n' "$NOW" > "$T/klog-dpt-alias"
NA_TEST_KLOG="$T/klog-dpt-alias" argrc --port 443 >/dev/null
check "XDPT и соседний DPT не считаются" 'drop-событий на DPT=443: 0' \
    "$(grep -oE 'drop-событий на DPT=[0-9]+: [0-9]+' "$T/a.out")"
check "--port 0: код 1" 1 "$(argrc --port 0)"
check "--port 65536: код 1" 1 "$(argrc --port 65536)"

echo "== 9. v4.4: SSH и полное окно алертов =="
printf '#!/bin/sh\nexit 0\n' > "$BIN/systemctl"; chmod +x "$BIN/systemctl"
: > "$T/journal.calls"
NA_TEST_REPORT_SSH=1 argrc >/dev/null
check "SSH: sshd-session, дубль invalid user исключён" 'всего попыток: 4' "$(grep -oE 'всего попыток: [0-9]+' "$T/a.out")"
check "SSH: один запрос с четырьмя фильтрами unit" 1 \
    "$(awk '/-u ssh -u sshd -u ssh@\* -u sshd@\*/{n++} END{print n+0}' "$T/journal.calls")"
check "SSH: нет полных выгрузок журнала для разбора SSH" 0 \
    "$(awk '/^--since / && !/-u ssh /{n++} END{print n+0}' "$T/journal.calls")"
check "SSH: логин «a from 8.8.8.8» не переводит стрелки на чужой адрес" '1 0' \
    "$(grep -cE '^ +1 192\.0\.2\.66$' "$T/a.out") $(grep -cF '8.8.8.8' "$T/a.out")"
check "SSH: логин с «sshd[12]: » внутри не теряет попытку" 1 "$(grep -cE '^ +1 192\.0\.2\.67$' "$T/a.out")"
cp "$BIN/cscli" "$T/cscli.keep2"; printf '#!/bin/sh\ncase "$*" in "alerts list "*) echo "id,source,ip,reason"; echo "1,cs,198.51.100.1,fixture/one"; exit 124 ;; esac\nexit 0\n' > "$BIN/cscli"
argrc >/dev/null
check "CrowdSec: ответ оборвался — «не измерено», а не топ по куску" "1 0" "$(grep -c 'не измерено: cscli не ответил' "$T/a.out") $(grep -c 'fixture/one' "$T/a.out")"
cp "$T/cscli.keep2" "$BIN/cscli"; NA_TEST_REPORT_SSH=1 argrc >/dev/null
check "CrowdSec: виден сценарий после 50-го алерта" 'fixture/tail' "$(grep -oF 'fixture/tail' "$T/a.out")"

echo "== 10. v4.4: отчёт proxyware =="
mkdir -p "$T/scripts/lib" "$T/unit-etc" "$T/unit-lib" "$T/unit-run"
cp "$REPO_ROOT/scripts/lib/common.sh" "$T/scripts/lib/"
sed -e "s#/etc/systemd/system#$T/unit-etc#g" -e "s#/lib/systemd/system#$T/unit-lib#g" \
    -e "s#/run/systemd/system#$T/unit-run#g" -e "s#/proc/#$T/proc/#g" "$R" > "$T/scripts/na-report.sh"
R="$T/scripts/na-report.sh"
printf '[Service]\nExecStart=/opt/honeygain/agent\n' > "$T/unit-etc/bandwidth.service"
cat > "$BIN/ps" <<'PS'
#!/bin/sh
case "$*" in
  *comm=*) echo '123 agent /opt/honeygain/agent --token TEST_ONLY' ;;
  *) echo '123 /opt/honeygain/agent --token TEST_ONLY' ;;
esac
PS
printf '#!/bin/sh\n[ "$*" = -l ] && echo "0 3 * * * curl -H \"X-Key: TEST_ONLY\" https://example.com/EarnApp/run"\nexit 0\n' > "$BIN/crontab"
chmod +x "$BIN/ps" "$BIN/crontab"
argrc --proxyware --json >/dev/null
cp "$T/a.out" "$T/proxy.json"
argrc --proxyware >/dev/null
check "proxyware: PID, имя исполняемого файла, сигнатура" "['123 agent honeygain']" "$(jget "$T/proxy.json" hits.processes)"
check "proxyware: cron — где и какая сигнатура, без самой команды" "['crontab: earnapp']" "$(jget "$T/proxy.json" hits.cron)"
check "proxyware: аргументы не попали в JSON и текст" '' "$(grep -hFo TEST_ONLY "$T/proxy.json" "$T/a.out")"
check "proxyware: юнит с нейтральным именем найден по содержимому" "['$T/unit-etc/bandwidth.service']" \
    "$(jget "$T/proxy.json" hits.services)"
check "proxyware: внешний bind IPv4, IPv6 и исключение loopback" \
    "['203.0.113.5:443  [web]', '[2001:db8::8]:443  [web]']" "$(jget "$T/proxy.json" external_listeners)"
check "общий IPv6-хелпер: локального определения в na-report нет" '' "$(grep -E '^v6_full(_stream)?\(\)' "$R")"


echo
echo "  прогон: $PASS ok, $FAIL fail"
if [[ "$FAIL" -ne 0 ]]; then echo "NA-REPORT-UNIT: FAIL"; exit 1; fi
echo "NA-REPORT-UNIT: OK (CrowdSec по строкам raw, честные метрики 5 мин, asn_enrichment, JSON экранирован)"
