#!/usr/bin/env bash
#
# optimize-unit.sh — ИСПОЛНЯЕТ секции optimize.sh (sysctl, journald, снимки RPS/THP,
# проверки ядра XanMod), блок отката runtime из rollback.sh и хелперы common.sh
# (default_iface, apt_install) в песочнице против стабов sysctl/ss/systemctl/mokutil/df.
# Секции — top-level код, целиком optimize в CI не гоняется: тот же приём, что в
# logrotate-unit.sh / psi-unit.sh.
#
# Что стережём (v4.2, аудит флота):
#   1. sysctl: чужой файл, сортирующийся позже нашего (99-tuning.conf), перебивает ключ —
#      optimize называет виновника, а не печатает «применено»; ключ, который ядро не дало
#      записать, — отдельное предупреждение; работает и через `systemd-analyze cat-config`;
#   2. ip_local_reserved_ports: LISTEN-порты xray (включая 127.0.0.1:10085) внутри
#      эфемерного диапазона резервируются, резерв оператора не затирается, а порт, с которого
#      xray ушёл, на ре-ране снимается;
#   3. net.ipv6.conf.all.forwarding больше не ставится (RA на ядерном SLAAC);
#   4. снимок исходных значений sysctl — только при ПЕРВОМ применении, ре-ран его не портит;
#      откат возвращает runtime (sysctl, маски RPS/XPS, THP) без ребута;
#   5. journald: drop-in 10-na-size.conf (операторский 99-* главнее), старый na-size.conf
#      снимается; volatile-журнал → Storage=persistent, но явный Storage= оператора не трогаем;
#   6. XanMod: Secure Boot и тесный /boot — отказ от ядра; после установки — initrd и драйвер
#      текущего NIC в /lib/modules/<версия> до рапорта «нужна перезагрузка»;
#   7. common: default_iface берёт токен после `dev` (OpenVZ venet0, multipath);
#      apt_install ждёт чужой dpkg-лок (DPkg::Lock::Timeout), а не падает сразу.
#
# Не требует root/сети/systemd. Запуск: bash tests/optimize-unit.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap '[ -n "${KEEP:-}" ] || rm -rf "$T"' EXIT
export NA_T="$T"
OPT="$REPO_ROOT/scripts/optimize.sh"

pick_bash() {
    local c
    for c in bash /opt/homebrew/bin/bash /usr/local/bin/bash; do
        command -v "$c" >/dev/null 2>&1 || continue
        if "$c" -c 'set -u; a=(); : "${a[@]}"; [[ -v HOME ]]' 2>/dev/null; then command -v "$c"; return 0; fi
    done
    return 1
}
WBASH="$(pick_bash)" || { echo "[x] не нашёл bash ≥ 4.4"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "[x] нужен python3 (стаб sysctl)"; exit 1; }

fail=0
# tsv_has <файл> <ключ> <значение> — строка «ключ<TAB>значение» (grep -P есть не везде)
tsv_has() { awk -F'\t' -v k="$2" -v v="$3" '$1 == k && substr($0, length(k) + 2) == v { f = 1 } END { exit !f }' "$1"; }
expect()     { local d="$1"; shift; if "$@" >/dev/null 2>&1; then echo "  ✔ $d"; else echo "  ✘ $d"; fail=1; fi; }
expect_not() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then echo "  ✘ $d"; fail=1; else echo "  ✔ $d"; fi; }

BIN="$T/bin"; REC="$T/rec"; export REC
mkdir -p "$BIN" "$REC" "$T/state" "$T/backup" "$T/etc/sysctl.d" "$T/etc/modules-load.d" \
         "$T/usr/lib/sysctl.d" "$T/proc/sys" "$T/conf"

# ── Стабы ───────────────────────────────────────────────────────────────────────
# sysctl: `-n` читает песочный /proc/sys; `--system` применяет файлы в порядке procps/
# systemd-sysctl (по ИМЕНИ через каталоги, /etc главнее, /etc/sysctl.conf последним).
# NA_TEST_RO — ключи, которые «ядро» записать не даёт (контейнер).
cat > "$BIN/sysctl" <<'SY'
#!/usr/bin/env python3
import glob, os, sys
T = os.environ["NA_T"]
def path(k): return os.path.join(T, "proc/sys", k.replace(".", "/"))
a = sys.argv[1:]
if a[:1] == ["-n"]:
    p = path(a[1])
    if not os.path.exists(p): sys.exit(1)
    print(open(p).read().rstrip("\n")); sys.exit(0)
if a[:1] == ["--system"]:
    ro = set(filter(None, os.environ.get("NA_TEST_RO", "").split(",")))
    seen = {}
    for d in ["etc/sysctl.d", "run/sysctl.d", "usr/local/lib/sysctl.d", "usr/lib/sysctl.d", "lib/sysctl.d"]:
        for f in glob.glob(os.path.join(T, d, "*.conf")):
            seen.setdefault(os.path.basename(f), f)
    files = [seen[b] for b in sorted(seen)]
    if os.path.exists(os.path.join(T, "etc/sysctl.conf")): files.append(os.path.join(T, "etc/sysctl.conf"))
    with open(os.path.join(T, "rec/sysctl-order"), "w") as o: o.write("\n".join(files) + "\n")
    for f in files:
        for line in open(f):
            line = line.strip()
            if not line or line[0] in "#;" or "=" not in line: continue
            k, v = line.split("=", 1)
            k = k.strip().lstrip("-").replace("/", "."); v = " ".join(v.split())
            p = path(k)
            if k in ro or not os.path.exists(p): continue
            # как ядро: хэш conntrack — целыми страницами (4K / 8 Б на корзину = 512),
            # и nf_conntrack_buckets при чтении отдаёт уже округлённый вверх размер
            if k == "net.netfilter.nf_conntrack_buckets" and v.isdigit(): v = str(-(-int(v) // 512) * 512)
            open(p, "w").write(v.replace(" ", "\t") + "\n")
    sys.exit(0)
sys.exit(1)
SY
# systemd-analyze: по умолчанию «нет» (фолбэк на перебор каталогов); NA_TEST_SA=1 —
# печатает cat-config как настоящий: заголовок «# <путь>» + содержимое, в порядке применения
cat > "$BIN/systemd-analyze" <<'SA'
#!/bin/sh
[ "${NA_TEST_SA:-0}" = 1 ] || exit 1
[ "$1 $2" = "cat-config sysctl.d" ] || exit 1
for f in $(cat "$NA_T/rec/sa-order"); do printf '# %s\n' "$f"; cat "$f"; echo; done
SA
cat > "$BIN/ss" <<'SS'
#!/bin/sh
case "$*" in
  "-Htlnp") [ -f "$NA_T/ss-t" ] && cat "$NA_T/ss-t" ;;
  "-Hulnp") [ -f "$NA_T/ss-u" ] && cat "$NA_T/ss-u" ;;
esac
exit 0
SS
printf '#!/bin/sh\nexit 1\n' > "$BIN/docker"
printf '#!/bin/sh\nexit 0\n' > "$BIN/modprobe"
cat > "$BIN/systemctl" <<'SC'
#!/bin/sh
echo "systemctl $*" >> "$REC/calls"
exit 0
SC
cat > "$BIN/journalctl" <<'JC'
#!/bin/sh
echo "journalctl $*" >> "$REC/calls"
exit 0
JC
printf '#!/bin/sh\nexit 0\n' > "$BIN/systemd-tmpfiles"
# страница 4K, как на x86_64 (на macOS у getconf 16K — песочница не должна от этого зависеть)
printf '#!/bin/sh\n[ "$1" = LONG_BIT ] && { echo 64; exit 0; }\necho 4096\n' > "$BIN/getconf"
# date -Is (GNU) — для маркеров; на BSD date его нет
cat > "$BIN/date" <<'DT'
#!/bin/sh
[ "$1" = "-Is" ] && { /bin/date -u +%Y-%m-%dT%H:%M:%S+00:00; exit 0; }
exec /bin/date "$@"
DT
chmod +x "$BIN"/*
export PATH="$BIN:$PATH"

# GNU/BSD sed: секции пишут `sed -i` без суффикса — на macOS заворачиваем
REAL_SED="$(command -v sed)"

# ════════════════════════════════════════════════════════════════════════════
echo "== 1. sysctl: снимок, резерв портов, сверка с перебивающим файлом =="
# ════════════════════════════════════════════════════════════════════════════
awk '/^# ─── 3\. Sysctl/{f=1} /^# ─── 4\. Лимиты/{f=0} f' "$OPT" \
  | "$REAL_SED" -e "s#/etc/sysctl\.d#$T/etc/sysctl.d#g" \
                -e "s#/etc/sysctl\.conf#$T/etc/sysctl.conf#g" \
                -e "s#/run/sysctl\.d#$T/run/sysctl.d#g" \
                -e "s#/usr/local/lib/sysctl\.d#$T/usr/local/lib/sysctl.d#g" \
                -e "s#/usr/lib/sysctl\.d#$T/usr/lib/sysctl.d#g" \
                -e "s# /lib/sysctl\.d# $T/lib/sysctl.d#g" \
                -e "s#/etc/modules-load\.d#$T/etc/modules-load.d#g" \
                -e "s#/proc/sys/#$T/proc/sys/#g" \
                -e "s#/proc/meminfo#$T/proc/meminfo#g" \
                -e "s#/proc/net/snmp6#$T/proc/net/snmp6#g" > "$T/sysctl-section.sh"
[ -s "$T/sysctl-section.sh" ] || { echo "[x] не смог извлечь секцию 3 из optimize.sh"; exit 1; }
cat > "$T/wrap-sysctl.sh" <<WRAP
#!/usr/bin/env bash
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
STATE_DIR="$T/state"; CONF_DIR="$T/conf"; BACKUP="$T/backup"
NA_REMNANODE_ENV="$T/no-such.env"
. "$T/sysctl-section.sh"
WRAP
printf 'MemTotal:  2048000 kB\n' > "$T/proc/meminfo"
# «ядро»: ключи, которые есть в этом ядре, со стоковыми значениями
kset() { mkdir -p "$T/proc/sys/$(dirname "${1//.//}")"; printf '%s\n' "$2" > "$T/proc/sys/${1//.//}"; }
kget() { cat "$T/proc/sys/${1//.//}" 2>/dev/null; }
kset net.core.rmem_max 212992
kset net.core.wmem_max 212992
kset net.core.rmem_default 212992
kset net.ipv4.tcp_congestion_control cubic
kset net.ipv4.tcp_rmem $'4096\t131072\t6291456'
kset net.ipv4.ip_local_port_range $'32768\t60999'
kset net.ipv4.ip_local_reserved_ports "20000-20010"
kset net.ipv6.conf.all.forwarding 0
kset vm.swappiness 60
kset net.netfilter.nf_conntrack_max 65536
# потолки Debian 13: systemd поднимает fs.*, 50-default.conf — max_map_count, ядро — optmem_max
kset fs.file-max 9223372036854775807
kset fs.nr_open 1073741816
kset vm.max_map_count 1048576
kset net.core.optmem_max 131072
kset fs.inotify.max_user_watches 157776
kset fs.inotify.max_user_instances 128
kset kernel.panic 0
printf 'vm.max_map_count = 1048576\n' > "$T/usr/lib/sysctl.d/50-default.conf"
# xray слушает 0.0.0.0:443 и API на 127.0.0.1:10085, node-агент — 2222 (ниже диапазона)
cat > "$T/ss-t" <<'L'
LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("xray",pid=10,fd=7))
LISTEN 0 4096 127.0.0.1:10085 0.0.0.0:* users:(("xray",pid=10,fd=8))
LISTEN 0 511 0.0.0.0:2222 0.0.0.0:* users:(("rw-node",pid=11,fd=3))
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
L
# + исходящие UDP-сокеты xray на эфемерных портах — резервировать их нельзя
{ printf 'UNCONN 0 0 0.0.0.0:443 0.0.0.0:* users:(("xray",pid=10,fd=9))\n'
  printf 'UNCONN 0 0 *:40404 *:* users:(("rw-core",pid=10,fd=31))\n'; } > "$T/ss-u"
# чужой файл сортируется ПОЗЖЕ нашего (t > n) и урезает буфер
printf 'net.core.rmem_max = 16777216\n' > "$T/etc/sysctl.d/99-tuning.conf"
run_sysctl() { rc=0; "$WBASH" "$T/wrap-sysctl.sh" > "$T/out" 2>&1 || rc=$?; return 0; }
NA_TEST_RO=vm.swappiness run_sysctl
F="$T/etc/sysctl.d/99-node-accelerator.conf"
expect "секция отработала (rc=0)" test "$rc" -eq 0
expect "файл записан" test -s "$F"
expect_not "временный кандидат не остался" compgen -G "$T/etc/sysctl.d/.na-sysctl*"
expect_not "net.ipv6.conf.all.forwarding больше не ставится" grep -qE '^[[:space:]]*net\.ipv6\.conf\.all\.forwarding' "$F"
expect "net.ipv4.ip_forward на месте" grep -qE '^net.ipv4.ip_forward[[:space:]]+= 1' "$F"
expect "резерв: порт xray 10085 (127.0.0.1) + резерв оператора" grep -qE '^net.ipv4.ip_local_reserved_ports = 10085,20000-20010$' "$F"
expect_not "резерв: 443 и 2222 ниже диапазона — не резервируются" grep -qE 'reserved_ports = .*(443|2222)' "$F"
expect_not "резерв: исходящий UDP-сокет xray (40404) не резервируется" grep -qE 'reserved_ports = .*40404' "$F"
expect "состояние: наши порты = 10085" grep -qx 10085 "$T/state/reserved-ports.na"
expect "снимок исходных значений создан" test -s "$T/state/sysctl.orig"
expect "снимок: rmem_max = сток 212992" tsv_has "$T/state/sysctl.orig" net.core.rmem_max 212992
expect "снимок: cc = cubic" tsv_has "$T/state/sysctl.orig" net.ipv4.tcp_congestion_control cubic
expect "снимок: многозначный tcp_rmem целиком" tsv_has "$T/state/sysctl.orig" net.ipv4.tcp_rmem $'4096\t131072\t6291456'
expect "снимок: резерв оператора" tsv_has "$T/state/sysctl.orig" net.ipv4.ip_local_reserved_ports 20000-20010
expect_not "снимок: ключа, которого нет в ядре, нет" grep -q 'tcp_notsent_lowat' "$T/state/sysctl.orig"
expect "сверка: виновник назван (99-tuning.conf)" grep -q 'net.core.rmem_max = 16777216, а .*99-node-accelerator.conf ставит 33554432 — перебивает .*99-tuning.conf' "$T/out"
expect "сверка: незаписанный ключ — отдельный warn" grep -q 'не применились (ядро/контейнер не дал записать?): vm.swappiness=60' "$T/out"
expect_not "сверка: «действуют» не печатается при расхождении" grep -q 'значения наших файлов действуют' "$T/out"
expect "в ядре наш резерв" test "$(kget net.ipv4.ip_local_reserved_ports)" = "10085,20000-20010"

echo "== 1a2. потолки — только вверх (v4.4: «оптимизатор» занижал свежие дефолты) =="
sv() { awk -v k="$1" '$1 == k { sub(/^[^=]*= */, ""); print }' "$F"; }
expect "fs.file-max — максимум, как ставит systemd" test "$(sv fs.file-max)" = 9223372036854775807
expect "fs.nr_open не ниже, чем было" test "$(sv fs.nr_open)" = 1073741816
expect "vm.max_map_count не ниже дистрибутивного" test "$(sv vm.max_map_count)" = 1048576
expect "optmem_max не ниже дефолта ядра" test "$(sv net.core.optmem_max)" -ge 131072
expect "inotify: меньшее исходное поднимается до нашего минимума" test "$(sv fs.inotify.max_user_watches)" = 524288
expect "tcp_rmem: стартовый буфер не ниже дефолта ядра (131072)" test "$(sv net.ipv4.tcp_rmem)" = "4096 131072 16777216"
# порты в резерв: xray — на любом адресе, остальные — только на внешних (haproxy-хоп терял порт при перезапуске)
awk '/^na_node_listen_ports\(\) \{/ { f = 1 } f { print } f && /^}$/ { ok = 1; exit } END { exit !ok }' "$OPT" > "$T/nlp.sh" || { echo "  ✘ нет na_node_listen_ports"; fail=1; }
mkdir -p "$T/nlp"; cat > "$T/nlp/ss" <<'NLP'
#!/bin/sh
cat <<'R'
LISTEN 0 4096 127.0.0.1:10085 0.0.0.0:* users:(("xray",pid=1,fd=1))
LISTEN 0 4096 192.0.2.5:21004 0.0.0.0:* users:(("haproxy",pid=2,fd=1))
LISTEN 0 4096 *:21005 *:* users:(("haproxy",pid=2,fd=2))
LISTEN 0 4096 127.0.0.1:12345 0.0.0.0:* users:(("other",pid=3,fd=1))
LISTEN 0 4096 [::1]:12346 [::]:* users:(("other",pid=3,fd=2))
LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=4,fd=1))
R
NLP
chmod +x "$T/nlp/ss"
expect "резерв: haproxy на внешнем адресе — да, чужое на 127.0.0.1 — нет" test "$(PATH="$T/nlp:$PATH"; CONF_DIR=/nonexistent; TCP_PORTS=""; UDP_PORTS=""; detect_node_port() { :; }; . "$T/nlp.sh"; na_node_listen_ports | sort -n | paste -sd, -)" = "10085,21004,21005"
# вся TCP-память ядра — около 9% RAM: с потолком 64 МБ пять соединений выбирали её на 4 ГБ, и ядро рвало остальные
# исполняем РОВНО этот блок: от _mem_kb до строки с TCP_MAX, и только если он нашёлся целиком
awk '/^_mem_kb=/ { f = 1 } f { print } f && /^if \[\[ \$_mem_mb -le 4500/ { ok = 1; exit } END { exit !ok }' "$OPT" > "$T/tiers.sh" && [ "$(grep -c '' "$T/tiers.sh")" -le 20 ] \
    || { echo "  ✘ не смог извлечь расчёт потолков"; fail=1; echo 'TCP_MAX=0; SOCK_MAX=0' > "$T/tiers.sh"; }
"$REAL_SED" -i.bak "s#/proc/meminfo#$T/mem1#" "$T/tiers.sh"
tcpmax() { printf 'MemTotal: %s kB\n' "$1" > "$T/mem1"; ( . "$T/tiers.sh"; echo "$TCP_MAX/$SOCK_MAX" ); }
expect "потолок TCP-буфера: 1, 4, 8 и 16 ГБ" test "$(tcpmax 1000000) $(tcpmax 4015000) $(tcpmax 8048000) $(tcpmax 16280000)" = "16777216/16777216 16777216/67108864 33554432/67108864 134217728/134217728"
expect "kernel.panic = 10 (авторебут после паники)" test "$(sv kernel.panic)" = 10
# общий сторож: ни один одночисловой «потолок» не опущен ниже исходного
LOW=""
while IFS=$'\t' read -r k was; do
    case "$k" in fs.*|vm.max_map_count|net.core.*max*|net.core.somaxconn|net.ipv4.tcp_max_*|net.netfilter.nf_conntrack_max) ;; *) continue ;; esac
    now="$(sv "$k")"; [[ "$now" =~ ^[0-9]+$ && "$was" =~ ^[0-9]+$ ]] || continue
    (( now < was )) && LOW+=" $k:$was→$now"
done < "$T/state/sysctl.orig"
expect "ни один потолок не ниже исходного (${LOW:-нет})" test -z "$LOW"

echo "== 1b. ре-ран: снимок не портится, ушедший порт xray снимается =="
cp "$T/state/sysctl.orig" "$T/orig.first" 2>/dev/null || : > "$T/orig.first"
"$REAL_SED" -e 's/:10085 /:10086 /' "$T/ss-t" > "$T/ss-t.new" && mv "$T/ss-t.new" "$T/ss-t"
rm -f "$T/etc/sysctl.d/99-tuning.conf"
run_sysctl
expect "rc=0" test "$rc" -eq 0
expect "снимок не перезаписан ре-раном" cmp -s "$T/orig.first" "$T/state/sysctl.orig"
expect "резерв: 10085 снят, 10086 добавлен, оператор сохранён" grep -qE '^net.ipv4.ip_local_reserved_ports = 10086,20000-20010$' "$F"
expect "без перебивающего файла и RO-ключей — «действуют»" grep -q 'значения наших файлов действуют' "$T/out"

echo "== 1b1. апгрейд: в ядре уже НАШИ заниженные значения, снимка нового ключа нет =="
# нода после v4.3: max_map_count опущен нашим же файлом, kernel.panic прежние версии не ставили
kset vm.max_map_count 262144; kset fs.nr_open 2097152; kset kernel.panic 0
"$REAL_SED" -i.b -e '/^kernel\.panic/d' "$F" "$T/state/sysctl.orig"; rm -f "$F.b" "$T/state/sysctl.orig.b"
run_sysctl
expect "rc=0" test "$rc" -eq 0
expect "max_map_count возвращается к исходному (снимок и дистрибутивный файл)" test "$(kget vm.max_map_count)" = 1048576
expect "nr_open — к исходному (снимок)" test "$(kget fs.nr_open)" = 1073741816
expect "новый ключ дописан в снимок — откат вернёт и его" tsv_has "$T/state/sysctl.orig" kernel.panic 0
expect "прежние записи снимка целы" tsv_has "$T/state/sysctl.orig" net.core.rmem_max 212992
run_sysctl
expect "ре-ран: наше 10 в снимок не попало" test "$(grep -c '^kernel.panic' "$T/state/sysctl.orig")" = 1
# операторское значение (panic=15 в cmdline или свой sysctl.d) сильнее нашего
printf 'kernel.panic = 15\n' > "$T/etc/sysctl.d/20-ops.conf"; run_sysctl
expect "чужой kernel.panic не перебиваем" test "$(sv kernel.panic)" = 15
printf 'kernel.panic = 0\n' > "$T/etc/sysctl.d/20-ops.conf"; run_sysctl
expect "…и явный 0 (kdump, разбор с консоли) — тоже" test "$(sv kernel.panic)" = 0
printf 'kernel.panic = 15\n' > "$T/etc/sysctl.d/20-ops.conf"
rm -f "$T/etc/sysctl.d/20-ops.conf"; cp "$T/state/sysctl.orig" "$T/orig.first"

echo "== 1b2. ядро склеило наш порт с операторским в диапазон — наш не застревает =="
# прошлый прогон резервировал 10086 (state), оператор — 10087; ядро печатает «10086-10087».
# xray ушёл на 10090: 10086 должен уйти, 10087 (оператор) — остаться.
printf '10086\n' > "$T/state/reserved-ports.na"
kset net.ipv4.ip_local_reserved_ports "10086-10087,20000-20010"
"$REAL_SED" -e 's/:10086 /:10090 /' "$T/ss-t" > "$T/ss-t.new" && mv "$T/ss-t.new" "$T/ss-t"
run_sysctl
expect "rc=0" test "$rc" -eq 0
expect "резерв: 10086 снят из склейки, операторский 10087 и наш 10090" grep -qE '^net.ipv4.ip_local_reserved_ports = 10087,10090,20000-20010$' "$F"
expect "состояние: наши порты = 10090" grep -qx 10090 "$T/state/reserved-ports.na"
# склейка внутри широкого диапазона оператора: наш порт вырезается, края остаются
printf '10090\n' > "$T/state/reserved-ports.na"
kset net.ipv4.ip_local_reserved_ports "10087,10089-10095,20000-20010"
run_sysctl
expect "резерв: из 10089-10095 вырезан только наш 10090 (и снова добавлен — xray там)" \
    grep -qE '^net.ipv4.ip_local_reserved_ports = 10087,10089,10090,10091-10095,20000-20010$' "$F"
"$REAL_SED" -e 's/:10090 /:10086 /' "$T/ss-t" > "$T/ss-t.new" && mv "$T/ss-t.new" "$T/ss-t"
printf '10086\n' > "$T/state/reserved-ports.na"
kset net.ipv4.ip_local_reserved_ports "10086,20000-20010"

echo "== 1b3. IPv6-форвардинг: оставляем, если нода уже маршрутизирует v6 (апгрейд с ≤4.1) =="
mkdir -p "$T/proc/net"
# прошлая версия ставила форвардинг нашим файлом; через ноду шли v6-пакеты (WireGuard)
printf 'net.ipv6.conf.all.forwarding      = 1\n' >> "$F"
kset net.ipv6.conf.all.forwarding 1
printf 'Ip6InReceives                   	1000\nIp6OutForwDatagrams             	42\n' > "$T/proc/net/snmp6"
run_sysctl
expect "rc=0" test "$rc" -eq 0
expect "v6 маршрутизируется → форвардинг остаётся в файле" grep -qE '^net\.ipv6\.conf\.all\.forwarding[[:space:]]+= 1$' "$F"
expect "…и сказано, почему (NA_IPV6_FORWARD=1)" grep -q 'через ноду уже прошло 42 v6-пакетов' "$T/out"
# пакетов не было, а форвардинг включал наш старый файл — не ставим, но предупреждаем
printf 'Ip6InReceives                   	1000\nIp6OutForwDatagrams             	0\n' > "$T/proc/net/snmp6"
run_sysctl
expect_not "без v6-трафика через ноду — не ставим" grep -qE '^net\.ipv6\.conf\.all\.forwarding' "$F"
expect "…и предупреждаем: после ребута будет 0" grep -q 'После ребута будет 0' "$T/out"
# явный выбор оператора сильнее авто
printf 'Ip6InReceives                   	1000\nIp6OutForwDatagrams             	42\n' > "$T/proc/net/snmp6"
NA_IPV6_FORWARD=0 run_sysctl
expect_not "NA_IPV6_FORWARD=0 — не ставим даже при трафике" grep -qE '^net\.ipv6\.conf\.all\.forwarding' "$F"
kset net.ipv6.conf.all.forwarding 0; rm -f "$T/proc/net/snmp6"

echo "== 1b4. порты сервиса — из ENV этого прогона, conntrack — не ниже занятого =="
UDP_PORTS=36712,443 TCP_PORTS=none run_sysctl
expect "install.sh all на новой ноде: UDP_PORTS из ENV зарезервирован" grep -qE '^net.ipv4.ip_local_reserved_ports = .*36712' "$F"
printf ': "${UDP_PORTS:=15678}"\n: "${TCP_PORTS:=443,20443}"\n' > "$T/conf/protect.conf"; run_sysctl
expect "без ENV — из protect.conf, TCP и UDP" grep -qE '^net.ipv4.ip_local_reserved_ports = .*15678.*20443' "$F"
UDP_PORTS=36712 run_sysctl
expect_not "ENV сильнее conf" grep -qE 'reserved_ports = .*15678' "$F"
rm -f "$T/conf/protect.conf"; kset net.ipv4.ip_local_reserved_ports "10086,20000-20010"; echo 10086 > "$T/state/reserved-ports.na"
ctm() { awk '$1 == "net.netfilter.nf_conntrack_max" { print $3 }' "$T/etc/sysctl.d/99-node-accelerator-conntrack.conf"; }
printf 'MemTotal:  8048000 kB\n' > "$T/proc/meminfo"
kset net.netfilter.nf_conntrack_count 1200000; run_sysctl
expect "потолок conntrack не опущен ниже двойного занятого" test "$(ctm)" = 2400000
expect "…и сказано почему" grep -q 'conntrack: занято 1200000 записей' "$T/out"
# под флудом каждый ре-ран удваивал таблицу — до OOM: не больше четверти RAM (2 ГБ → 1638400)…
printf 'MemTotal:  2048000 kB\n' > "$T/proc/meminfo"
kset net.netfilter.nf_conntrack_count 1200000; run_sysctl
expect "флуд: потолок — четверть RAM, а не двойное занятое" test "$(ctm)" = 1638400
# …но и не ниже уже занятого: иначе «table full» на ходу
kset net.netfilter.nf_conntrack_count 1600000; run_sysctl
expect "…и с запасом над занятым" test "$(ctm)" = 1800000
rm -f "$T/proc/sys/net/netfilter/nf_conntrack_count"
# наш последний порт ушёл, а оператор только что добавил свой резерв файлом
cp "$T/ss-t" "$T/ss-t.keep"; : > "$T/ss-t"; kset net.ipv4.ip_local_reserved_ports 10086; echo 10086 > "$T/state/reserved-ports.na"
printf 'net.ipv4.ip_local_reserved_ports = 15000\n' > "$T/etc/sysctl.d/99-zz-ops.conf"; run_sysctl
expect "свой порт снят, резерв оператора из его файла цел" test "$(kget net.ipv4.ip_local_reserved_ports)" = 15000
rm -f "$T/etc/sysctl.d/99-zz-ops.conf"; mv "$T/ss-t.keep" "$T/ss-t"; kset net.ipv4.ip_local_reserved_ports "10086,20000-20010"; echo 10086 > "$T/state/reserved-ports.na"

echo "== 1c. сверка через systemd-analyze cat-config =="
printf 'net.core.wmem_max = 4194304\n' > "$T/etc/sysctl.d/99-zz-ops.conf"
printf '#\n# /etc/sysctl.conf - Configuration file for setting system variables\n' > "$T/etc/sysctl.conf"
printf '%s\n' "$T/etc/sysctl.d/99-node-accelerator-conntrack.conf" "$T/etc/sysctl.d/99-node-accelerator.conf" \
              "$T/etc/sysctl.d/99-zz-ops.conf" "$T/etc/sysctl.conf" > "$REC/sa-order"
NA_TEST_SA=1 run_sysctl
expect "виновник найден по cat-config" grep -q 'net.core.wmem_max = 4194304, а .* — перебивает .*99-zz-ops.conf' "$T/out"
expect_not "шапка /etc/sysctl.conf не принята за файл" grep -q 'Configuration file for' "$T/out"
rm -f "$T/etc/sysctl.d/99-zz-ops.conf" "$T/etc/sysctl.conf"

echo "== 1d. снимок НЕ снимается, если наш файл уже стоял (апгрейд с ≤4.1) =="
rm -f "$T/state/sysctl.orig"
run_sysctl
expect_not "наш файл есть, снимка не было → не создаём (в ядре уже наши значения)" test -e "$T/state/sysctl.orig"

echo "== 1e. nf_conntrack_buckets: ядро округляет хэш до страницы — это не «не применилось» =="
# 1 ГБ-нода: MemTotal 1004852 kB → max 401940, четверть (100485) не кратна 512
printf 'MemTotal:  1004852 kB\n' > "$T/proc/meminfo"
kset net.netfilter.nf_conntrack_buckets 16384
run_sysctl
CTF="$T/etc/sysctl.d/99-node-accelerator-conntrack.conf"
expect "rc=0" test "$rc" -eq 0
expect_not "округлённый ядром buckets не объявлен «не применившимся»" grep -q 'не применились.*nf_conntrack_buckets' "$T/out"
expect "в файле — размер, который ядро и применит (кратен 512)" \
    test "$(awk '$1 == "net.netfilter.nf_conntrack_buckets" { print $3 % 512 }' "$CTF")" = 0
expect "в ядре — значение из файла" test "$(kget net.netfilter.nf_conntrack_buckets)" = "$(awk '$1 == "net.netfilter.nf_conntrack_buckets" { print $3 }' "$CTF")"
expect "сверка: «значения наших файлов действуют»" grep -q 'значения наших файлов действуют' "$T/out"
printf 'MemTotal:  2048000 kB\n' > "$T/proc/meminfo"

# ════════════════════════════════════════════════════════════════════════════
echo "== 2. journald: 10-na-size.conf, volatile → persistent, явный Storage оператора =="
# ════════════════════════════════════════════════════════════════════════════
JD="$T/etc/systemd/journald.conf.d"
awk '/^# ─── 8\. journald cap/{f=1} /^# ─── 8b\./{f=0} f' "$OPT" \
  | "$REAL_SED" -e "s#/etc/systemd/journald\.conf#$T/etc/systemd/journald.conf#g" \
                -e "s#/run/systemd/journald\.conf\.d#$T/run/systemd/journald.conf.d#g" \
                -e "s#/usr/local/lib/systemd/journald\.conf\.d#$T/usr/local/lib/systemd/journald.conf.d#g" \
                -e "s#/usr/lib/systemd/journald\.conf\.d#$T/usr/lib/systemd/journald.conf.d#g" \
                -e "s#/run/log/journal#$T/run/log/journal#g" \
                -e "s#/var/log/journal#$T/var/log/journal#g" > "$T/jd-section.sh"
[ -s "$T/jd-section.sh" ] || { echo "[x] не смог извлечь секцию 8 из optimize.sh"; exit 1; }
cat > "$T/wrap-jd.sh" <<WRAP
#!/usr/bin/env bash
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
STATE_DIR="$T/state"; BACKUP="$T/backup"
. "$T/jd-section.sh"
WRAP
run_jd() { rc=0; : > "$REC/calls"; "$WBASH" "$T/wrap-jd.sh" > "$T/out" 2>&1 || rc=$?; return 0; }
mkdir -p "$JD" "$T/run/log/journal"
printf '[Journal]\nSystemMaxUse=300M\n' > "$JD/na-size.conf"
printf '[Journal]\nSystemMaxUse=2G\n' > "$JD/99-ops.conf"
run_jd
expect "rc=0" test "$rc" -eq 0
expect "новый drop-in 10-na-size.conf" test -s "$JD/10-na-size.conf"
expect "старый na-size.conf снят" test ! -e "$JD/na-size.conf"
expect "старый — в бэкапе" test -f "$T/backup/na-size.conf"
expect "операторский 99-ops.conf сортируется ПОСЛЕ нашего (он главнее)" \
    test "$(printf '%s\n' "$JD"/*.conf | LC_ALL=C sort | tail -1)" = "$JD/99-ops.conf"
expect "volatile → Storage=persistent" grep -qx 'Storage=persistent' "$JD/10-na-size.conf"
expect "каталог /var/log/journal создан" test -d "$T/var/log/journal"
expect "накопленное в RAM перенесено (journalctl --flush)" grep -q 'journalctl --flush' "$REC/calls"
expect "маркер «persistent включили мы»" test -f "$T/state/journald.persistent"
run_jd
expect "ре-ран: Storage=persistent сохраняется (маркер)" grep -qx 'Storage=persistent' "$JD/10-na-size.conf"
rm -rf "$T/var/log/journal" "$T/state/journald.persistent"
mkdir -p "$T/etc/systemd"; printf '[Journal]\nStorage=volatile\n' > "$T/etc/systemd/journald.conf"
run_jd
expect "явный Storage=volatile оператора — не трогаем" test ! -d "$T/var/log/journal"
expect_not "…и Storage в нашем drop-in нет" grep -q '^Storage=' "$JD/10-na-size.conf"
expect "…с пояснением" grep -q 'Storage= задан явно' "$T/out"
# явный Storage= оператора при уже постоянном журнале — тоже не трогаем и не падаем
mkdir -p "$T/var/log/journal"
run_jd
expect "явный Storage + persistent-журнал: rc=0" test "$rc" -eq 0
rm -f "$T/etc/systemd/journald.conf"; rm -rf "$T/run/log/journal"
run_jd
expect_not "журнал уже persistent — Storage не пишем" grep -q '^Storage=' "$JD/10-na-size.conf"

# ════════════════════════════════════════════════════════════════════════════
echo "== 3. снимки RPS/XPS и THP при первом применении =="
# ════════════════════════════════════════════════════════════════════════════
SYSN="$T/sys/class/net"
for n in ens18 lo veth1 zz0; do
    mkdir -p "$SYSN/$n/queues/rx-0" "$SYSN/$n/queues/tx-0"
    echo 0 > "$SYSN/$n/queues/rx-0/rps_cpus"; echo 0 > "$SYSN/$n/queues/rx-0/rps_flow_cnt"
    echo 3 > "$SYSN/$n/queues/tx-0/xps_cpus"
done
# у последнего по глобу интерфейса xps_cpus пустой (так бывает у одноочередных драйверов)
: > "$SYSN/zz0/queues/tx-0/xps_cpus"
mkdir -p "$T/sys/kernel/mm/transparent_hugepage" "$T/sbin"
echo 'always [madvise] never' > "$T/sys/kernel/mm/transparent_hugepage/enabled"
echo 'always defer [defer+madvise] madvise never' > "$T/sys/kernel/mm/transparent_hugepage/defrag"
{ awk '/^RPS_ORIG=/{f=1} f{print} f && /^fi$/{exit}' "$OPT"
  awk '/^THP_ORIG=/{f=1} f{print} f && /^fi$/{exit}' "$OPT"; } \
  | "$REAL_SED" -e "s#/sys/class/net#$SYSN#g" -e "s#/sys/kernel/mm#$T/sys/kernel/mm#g" \
                -e "s#/usr/local/sbin/na-rps-setup#$T/sbin/na-rps-setup#g" \
                -e "s#/etc/systemd/system/#$T/sbin/#g" > "$T/snap-section.sh"
cat > "$T/wrap-snap.sh" <<WRAP
#!/usr/bin/env bash
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
STATE_DIR="$T/state"
. "$T/snap-section.sh"
WRAP
rc=0; "$WBASH" "$T/wrap-snap.sh" > "$T/out" 2>&1 || rc=$?
expect "rc=0" test "$rc" -eq 0
expect "снимок масок: ens18 rx/tx" tsv_has "$T/state/rps-orig.tsv" "$SYSN/ens18/queues/tx-0/xps_cpus" 3
expect_not "снимок масок: lo/veth мимо" grep -qE '/(lo|veth1)/' "$T/state/rps-orig.tsv"
expect "снимок не выброшен из-за пустой маски последней очереди" tsv_has "$T/state/rps-orig.tsv" "$SYSN/zz0/queues/rx-0/rps_cpus" 0
expect "снимок THP: enabled=madvise" tsv_has "$T/state/thp.orig" enabled madvise
expect "снимок THP: defrag=defer+madvise" tsv_has "$T/state/thp.orig" defrag defer+madvise
{ cp "$T/state/rps-orig.tsv" "$T/rps.first" 2>/dev/null || : > "$T/rps.first"; }; echo 7 > "$SYSN/ens18/queues/tx-0/xps_cpus"
: > "$T/sbin/na-rps-setup"; rm -f "$T/state/rps-orig.tsv"
"$WBASH" "$T/wrap-snap.sh" > "$T/out" 2>&1 || true
expect_not "хелпер уже стоял (ре-ран/апгрейд) — снимок не снимаем" test -e "$T/state/rps-orig.tsv"

# ════════════════════════════════════════════════════════════════════════════
echo "== 4. rollback optimize: runtime возвращается без ребута =="
# ════════════════════════════════════════════════════════════════════════════
# конец блока — строка, которой заканчивается `rm -f` снимков (с v4.3 в нём ещё учёт logrotate)
awk '/^    # ── Runtime без ребута/{f=1} f{print} f && /"\$STATE_DIR\/logrotate\.owned"$/{exit}' \
    "$REPO_ROOT/scripts/rollback.sh" \
  | "$REAL_SED" -e "s#/proc/sys/#$T/proc/sys/#g" -e "s#/sys/class/net#$SYSN#g" \
                -e "s#/sys/kernel/mm#$T/sys/kernel/mm#g" > "$T/rb-section.sh"
[ -s "$T/rb-section.sh" ] || { echo "  ✘ не смог извлечь блок runtime из rollback.sh"; fail=1; }
cat > "$T/wrap-rb.sh" <<WRAP
#!/usr/bin/env bash
set -uo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
STATE_DIR="$T/state"
rb() {
. "$T/rb-section.sh"
echo "RT=\$rt"
}
rb
WRAP
# rollback сначала удаляет наши файлы (как в rollback_optimize), в ядре — наши значения,
# в снимках — исходные
rm -f "$T/etc/sysctl.d/99-node-accelerator.conf" "$T/etc/sysctl.d/99-node-accelerator-conntrack.conf"
kset net.ipv4.tcp_congestion_control bbr
kset net.ipv4.tcp_rmem $'4096\t87380\t33554432'
cp "$T/orig.first" "$T/state/sysctl.orig"
cp "$T/rps.first" "$T/state/rps-orig.tsv"
echo never > "$T/sys/kernel/mm/transparent_hugepage/enabled"
printf 'nic=ens18\n' > "$T/state/optimize.installed"
"$WBASH" "$T/wrap-rb.sh" > "$T/out" 2>&1 || true
expect "sysctl: cc вернулся к cubic" test "$(kget net.ipv4.tcp_congestion_control)" = cubic
expect "sysctl: многозначный tcp_rmem вернулся" test "$(kget net.ipv4.tcp_rmem | tr '\t' ' ')" = "4096 131072 6291456"
expect "sysctl: резерв оператора вернулся" test "$(kget net.ipv4.ip_local_reserved_ports)" = "20000-20010"
expect "XPS: маска из снимка (3)" test "$(cat "$SYSN/ens18/queues/tx-0/xps_cpus")" = 3
expect "THP: madvise из снимка" grep -qx madvise "$T/sys/kernel/mm/transparent_hugepage/enabled"
expect "честное сообщение: ключи из снимка" grep -q 'RT=sysctl — .* ключ(ей) возвращены к значениям до первого прогона' "$T/out"
expect "снимки убраны" test ! -e "$T/state/sysctl.orig" -a ! -e "$T/state/rps-orig.tsv" -a ! -e "$T/state/thp.orig"
# без снимков (optimize ставился до v4.2): RPS — в 0 по nic из маркера, честно про остальное
echo f > "$SYSN/ens18/queues/rx-0/rps_cpus"
"$WBASH" "$T/wrap-rb.sh" > "$T/out" 2>&1 || true
expect "без снимка: rps_cpus в 0 (дефолт ядра)" test "$(cat "$SYSN/ens18/queues/rx-0/rps_cpus")" = 0
expect "без снимка: сказано, что sysctl держит наши значения до ребута" grep -q 'снимка нет (optimize ставился до v4.2)' "$T/out"
expect "без снимка: про THP — до ребута" grep -q 'THP — never до ребута' "$T/out"
expect "rollback снимает оба имени journald drop-in" \
    grep -q 'rm -f /etc/systemd/journald.conf.d/10-na-size.conf /etc/systemd/journald.conf.d/na-size.conf' "$REPO_ROOT/scripts/rollback.sh"

# ════════════════════════════════════════════════════════════════════════════
echo "== 5. XanMod: Secure Boot, место в /boot, готовность нового ядра =="
# ════════════════════════════════════════════════════════════════════════════
fn_initrd() { awk '/^initrd_ok\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$REPO_ROOT/scripts/lib/common.sh"; }
{ fn_initrd; awk '/^NA_SB_EFIVAR=/{f=1} /^install_xanmod\(\) \{/{f=0} f' "$OPT"; } \
  | "$REAL_SED" -e "s#/sys/firmware#$T/sys/firmware#g" -e "s#/boot/#$T/boot/#g" \
                -e "s#/lib/modules#$T/lib/modules#g" -e "s#/sys/class/net#$SYSN#g" > "$T/xm-section.sh"
[ -s "$T/xm-section.sh" ] || { echo "  ✘ не смог извлечь проверки XanMod из optimize.sh"; fail=1; }
cat > "$BIN/df" <<'DF'
#!/bin/sh
echo "Filesystem 1M-blocks Used Available Capacity Mounted on"
echo "/dev/vda1 1000 100 ${NA_TEST_BOOT_FREE:-900} 10% /boot"
DF
cat > "$BIN/dpkg-query" <<'DQ'
#!/bin/sh
echo "linux-image-6.18.52-x64v3-xanmod1, linux-headers-6.18.52-x64v3-xanmod1"
DQ
# lsinitramfs: недописанный архив (содержимое TRUNC) не читается, как у настоящего
cat > "$BIN/lsinitramfs" <<'LI'
#!/bin/sh
grep -q TRUNC "$1" && { echo "cpio: premature end of archive" >&2; exit 1; }
echo init
LI
printf '#!/bin/sh\necho "update-grub" >> "$REC/calls"\n' > "$BIN/update-grub"
chmod +x "$BIN/lsinitramfs" "$BIN/update-grub"
cat > "$BIN/update-initramfs" <<'UI'
#!/bin/sh
echo "update-initramfs $*" >> "$REC/calls"
[ "${NA_TEST_INITRD_FIX:-0}" = 1 ] && echo x > "$NA_T/boot/initrd.img-$3"
exit 0
UI
chmod +x "$BIN/df" "$BIN/dpkg-query" "$BIN/update-initramfs"
cat > "$T/wrap-xm.sh" <<WRAP
#!/usr/bin/env bash
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
. "$T/xm-section.sh"
case "\$1" in
  pre)  xanmod_preflight ;;
  post) v="\$(xanmod_kver linux-xanmod-x64v3)"; echo "KVER=\$v"; why="\$(xanmod_postcheck "\$v" "\${2:-ens18}")" && echo READY || echo "RISK=\$why" ;;
esac
WRAP
xm() { rc=0; : > "$REC/calls"; "$WBASH" "$T/wrap-xm.sh" "$@" > "$T/out" 2>&1 || rc=$?; return 0; }
mkdir -p "$T/sys/firmware/efi/efivars" "$T/boot"
printf '#!/bin/sh\necho "SecureBoot enabled"\n' > "$BIN/mokutil"; chmod +x "$BIN/mokutil"
xm pre
expect "Secure Boot (mokutil) → отказ от ядра" test "$rc" -ne 0
expect "…с причиной" grep -q 'UEFI Secure Boot включён' "$T/out"
# mokutil «не знает» (как на BIOS/без efivars) — решает efivar. Не удаляем стаб: на
# CI-раннере может стоять настоящий mokutil со своим ответом про Secure Boot.
printf '#!/bin/sh\necho "EFI variables are not supported on this system"\nexit 1\n' > "$BIN/mokutil"
EV="$T/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
printf '\007\000\000\000\001' > "$EV"
xm pre
expect "Secure Boot (efivar, без mokutil) → отказ" test "$rc" -ne 0
printf '\007\000\000\000\000' > "$EV"
xm pre
expect "Secure Boot выключен, места хватает → можно" test "$rc" -eq 0
NA_TEST_BOOT_FREE=150 xm pre
expect "/boot: 150 МБ → отказ" test "$rc" -ne 0
expect "…с причиной и подсказкой" grep -q 'свободно 150 МБ (нужно ≥ 200)' "$T/out"
# новое ядро: initrd + драйвер NIC текущего интерфейса
KV=6.18.52-x64v3-xanmod1
mkdir -p "$SYSN/ens18/device" "$T/lib/modules/$KV/kernel/drivers/net"
ln -sfn ../../../bus/virtio/drivers/virtio_net "$SYSN/ens18/device/driver"
echo x > "$T/boot/initrd.img-$KV"
: > "$T/lib/modules/$KV/kernel/drivers/net/virtio_net.ko.zst"
xm post
expect "версия ядра из Depends мета-пакета" grep -qx "KVER=$KV" "$T/out"
expect "initrd + virtio_net на месте → READY" grep -qx READY "$T/out"
rm -f "$T/lib/modules/$KV/kernel/drivers/net/virtio_net.ko.zst"
xm post
expect "драйвера NIC нет → риск назван" grep -q 'RISK=драйвера NIC ens18 (virtio_net) нет' "$T/out"
printf 'kernel/drivers/net/virtio_net.ko\n' > "$T/lib/modules/$KV/modules.builtin"
xm post
expect "драйвер встроен (modules.builtin) → READY" grep -qx READY "$T/out"
rm -f "$T/boot/initrd.img-$KV"
xm post
expect "нет initrd → пробуем пересобрать (update-initramfs -c -k)" grep -q "update-initramfs -c -k $KV" "$REC/calls"
expect "…не вышло → риск назван" grep -q "RISK=нет годного $T/boot/initrd.img-$KV" "$T/out"
NA_TEST_INITRD_FIX=1 xm post
expect "пересборка initrd удалась → READY" grep -qx READY "$T/out"
expect "…и меню GRUB собрано ПОСЛЕ неё (иначе пункт без initrd)" test "$(tail -n1 "$REC/calls")" = update-grub
echo TRUNC > "$T/boot/initrd.img-$KV"
xm post
expect "initrd есть, но оборван → пересобираем, не вышло — риск" grep -q "RISK=нет годного $T/boot/initrd.img-$KV" "$T/out"
echo TRUNC > "$T/boot/initrd.img-$KV"; NA_TEST_INITRD_FIX=1 xm post
expect "оборванный initrd пересобран → READY" grep -qx READY "$T/out"
# Xen netfront (AWS t2/m4, Xen-VPS): драйвер в sysfs зовётся «vif», модуль — xen-netfront.ko.
# Сверять надо модуль (…/device/driver/module), а не имя драйвера.
mkdir -p "$SYSN/eth0/device" "$T/sys/bus/xen/drivers/vif" "$T/sys/module/xen_netfront"
ln -sfn "$T/sys/module/xen_netfront" "$T/sys/bus/xen/drivers/vif/module"
ln -sfn "$T/sys/bus/xen/drivers/vif" "$SYSN/eth0/device/driver"
: > "$T/lib/modules/$KV/kernel/drivers/net/xen-netfront.ko.xz"
xm post eth0
expect "Xen netfront: драйвер «vif» найден как модуль xen-netfront → READY" grep -qx READY "$T/out"
rm -f "$T/lib/modules/$KV/kernel/drivers/net/xen-netfront.ko.xz"
xm post eth0
expect "…модуля в новом ядре нет → риск назван по модулю" grep -q 'RISK=драйвера NIC eth0 (xen_netfront) нет' "$T/out"
expect "установка ядра идёт только после предполётной проверки" grep -q 'elif xanmod_preflight; then' "$OPT"
expect "риск печатается до рапорта «нужна перезагрузка»" grep -q 'НЕ ПЕРЕЗАГРУЖАЙСЯ, пока не исправлено' "$OPT"

echo "== 5b. XanMod: сбой репо на ре-ране не сносит рабочий list и проверенный ключ =="
# Ре-ран на ноде, где ядро XanMod уже стоит («обновляю только репозиторий»): временный
# отказ deb.xanmod.org или ответ-заглушка вместо ключа не должны выключать обновления ядра.
awk '/^xanmod_import_key\(\) \{/{f=1} /^# Список пакетов-кандидатов/{f=0} f' "$OPT" \
  | "$REAL_SED" -e "s#/etc/apt/keyrings#$T/etc/apt/keyrings#g" \
                -e "s#/etc/apt/sources\.list\.d#$T/etc/apt/sources.list.d#g" > "$T/xm-repo.sh"
[ -s "$T/xm-repo.sh" ] || { echo "  ✘ не смог извлечь функции репо XanMod из optimize.sh"; fail=1; }
cat > "$BIN/curl" <<'CU'
#!/bin/sh
out=""
while [ $# -gt 0 ]; do [ "$1" = -o ] && { out="$2"; shift; }; shift; done
[ "${NA_TEST_CURL:-ok}" = ok ] || exit 22
echo KEY > "$out"
CU
# apt-get: скоупленный update по list'у XanMod падает при NA_TEST_XM_UPD=fail
cat > "$BIN/apt-get" <<'AG'
#!/bin/sh
echo "apt-get $*" >> "$REC/apt-xm"
case "$*" in *" update "*"Dir::Etc::sourcelist="*) [ "${NA_TEST_XM_UPD:-ok}" = fail ] && exit 100 ;; esac
exit 0
AG
chmod +x "$BIN/curl" "$BIN/apt-get"
cat > "$T/wrap-xmrepo.sh" <<WRAP
#!/usr/bin/env bash
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
APT_LOCK=(-o DPkg::Lock::Timeout=300)
XANMOD_FP="D38D7D1DA1349567ADED882D86F7D09EE734E623"
XANMOD_FLAVOR="\${XANMOD_FLAVOR:-lts}"
OS_CODENAME=trixie
# как настоящий import_pinned_key: при ЛЮБОМ отказе удаляет файл назначения
import_pinned_key() { if [ "\${NA_TEST_KEY_OK:-1}" = 1 ]; then echo pinned > "\$3"; return 0; fi; rm -f "\$3"; return 1; }
. "$T/xm-repo.sh"
rc=0; setup_xanmod_repo \${1:-} || rc=\$?
echo "RC=\$rc FLAVOR=\$XANMOD_FLAVOR"
WRAP
xmrepo() { rc=0; "$WBASH" "$T/wrap-xmrepo.sh" "$@" > "$T/out" 2>&1 || rc=$?; return 0; }
XKR="$T/etc/apt/keyrings/xanmod-archive-keyring.gpg"; XL="$T/etc/apt/sources.list.d/xanmod-release.list"
mkdir -p "$T/etc/apt/keyrings" "$T/etc/apt/sources.list.d"
printf 'deb [signed-by=/etc/apt/keyrings/xanmod-archive-keyring.gpg] https://deb.xanmod.org trixie main\n' > "$XL"
cp "$XL" "$T/xl.first"; echo old-pinned > "$XKR"
XANMOD_FLAVOR=main NA_TEST_XM_UPD=fail xmrepo
expect "сбой репо: rc=1 (вызывающий скажет «не обновлён»)" grep -q '^RC=1 ' "$T/out"
expect "рабочий list не удалён и не переписан на bookworm" cmp -s "$T/xl.first" "$XL"
expect "сборка не подменена на lts провалившимся фолбэком (иначе save_conf её закрепит)" grep -q 'FLAVOR=main$' "$T/out"
echo old-pinned > "$XKR"
NA_TEST_KEY_OK=0 xmrepo
expect "ключ не сошёлся с отпечатком: rc=1" grep -q '^RC=1 ' "$T/out"
expect "…прежний проверенный keyring не удалён" grep -qx old-pinned "$XKR"
expect "…list не тронут" cmp -s "$T/xl.first" "$XL"
expect_not "…временный файл ключа не остался" compgen -G "$T/etc/apt/keyrings/*.na-*"
# первая установка: list'а не было — при отказе битый источник не оставляем (как раньше)
rm -f "$XL"
NA_TEST_XM_UPD=fail xmrepo
expect "первая установка + сбой репо: list не оставлен" test ! -e "$XL"
xmrepo
expect "первая установка: list записан" grep -q 'deb.xanmod.org trixie main' "$XL"
expect "…и ключ из проверки на месте" grep -qx pinned "$XKR"
# общий update ждёт все репозитории ноды: один не отвечает — две минуты на каждом ре-ране
gen_upd() { grep ' update ' "$REC/apt-xm" | grep -vc 'Dir::Etc::sourcelist=' || true; }
: > "$REC/apt-xm"; xmrepo
expect "установка ядра: общий список пакетов обновлён" test "$(gen_upd)" -eq 1
: > "$REC/apt-xm"; xmrepo own
expect "ядро уже стоит: обновлён только список XanMod" test "$(gen_upd)|$(grep -c 'Dir::Etc::sourcelist=' "$REC/apt-xm")" = "0|1"
expect "…и ре-ран зовёт именно так" grep -q 'setup_xanmod_repo own || warn' "$OPT"

echo "== 5c. ре-ран до перезагрузки: ядро XanMod прошлого прогона всё ещё ждёт ребута =="
# Исполняем сам блок выбора ядра (секция 2) поверх его хелперов. Прошлый прогон поставил
# XanMod (reboot_needed=1 в маркере, та же загрузка), ре-ран ядро сам не ставит.
{ fn_initrd; awk '/^NA_SB_EFIVAR=/{f=1} /^install_xanmod\(\) \{/{f=0} f' "$OPT"
  awk '/^if .*ENABLE_XANMOD" == "1"/{f=1} /^# ─── 2b\./{f=0} f' "$OPT"; } \
  | "$REAL_SED" -e "s#/sys/firmware#$T/sys/firmware#g" -e "s#/boot/#$T/boot/#g" \
                -e "s#/lib/modules#$T/lib/modules#g" -e "s#/sys/class/net#$SYSN#g" \
                -e "s#/proc/sys/kernel/random/boot_id#$T/proc/boot_id#g" > "$T/xm-pend.sh"
grep -q 'ENABLE_XANMOD=0 — установка ядра пропущена' "$T/xm-pend.sh" \
    || { echo "  ✘ не смог извлечь блок выбора ядра из optimize.sh"; fail=1; }
printf '#!/bin/sh\ncase "$1" in -m) echo x86_64 ;; -r) echo "${NA_TEST_UNAME_R:-6.12.48+deb13-amd64}" ;; *) echo Linux ;; esac\n' > "$BIN/uname"
printf '#!/bin/sh\necho kvm\n' > "$BIN/systemd-detect-virt"
printf '#!/bin/sh\necho "default via 10.0.0.1 dev ens18 proto static"\n' > "$BIN/ip"
cat > "$BIN/dpkg-query" <<'DQ'
#!/bin/sh
# список пакетов (xanmod_drop) — из файла, если тест его положил
case "$*" in *"{Package} "*) cat "$REC/pkgs" 2>/dev/null; exit 0 ;; esac
case "$*" in *Status-Status*) printf '%s' "${NA_TEST_DPKG_STATUS:-installed}"; exit 0 ;; esac
echo "linux-image-6.18.52-x64v3-xanmod1, linux-headers-6.18.52-x64v3-xanmod1"
DQ
chmod +x "$BIN/uname" "$BIN/systemd-detect-virt" "$BIN/ip" "$BIN/dpkg-query"
cat > "$T/wrap-pend.sh" <<WRAP
#!/usr/bin/env bash
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
STATE_DIR="$T/state5c"
ENABLE_XANMOD="\${ENABLE_XANMOD:-1}"
REBOOT_NEEDED=0; REBOOT_WHY=""; XANMOD_RISK=""
setup_xanmod_repo() { return 0; }
# установка в этом прогоне: fail — репо не поднялось; ok — поставили (как install_xanmod)
install_xanmod() {
    [ "\${NA_TEST_INSTALL:-fail}" = ok ] || { echo "INSTALL-FAILED"; return 1; }
    REBOOT_NEEDED=1; REBOOT_WHY="\${REBOOT_WHY:+\$REBOOT_WHY; }новое ядро XanMod (linux-xanmod-x64v3)"
}
. "$T/xm-pend.sh"
printf 'REBOOT_NEEDED=%s\nREBOOT_WHY=%s\nXANMOD_RISK=%s\n' "\$REBOOT_NEEDED" "\$REBOOT_WHY" "\$XANMOD_RISK"
WRAP
pend() { rc=0; : > "$REC/calls"; "$WBASH" "$T/wrap-pend.sh" > "$T/out" 2>&1 || rc=$?; return 0; }
mkdir -p "$T/state5c" "$T/proc"
echo 5c1e1d0a-0000-4000-8000-000000000001 > "$T/proc/boot_id"
echo linux-xanmod-x64v3 > "$T/state5c/xanmod.pkg"
printf '%s\n' "installed_at=2026-11-23T10:00:00+00:00" "na_version=4.2" "xanmod=linux-xanmod-x64v3" \
    "reboot_needed=1" "boot_id=5c1e1d0a-0000-4000-8000-000000000001" > "$T/state5c/optimize.installed"
echo x > "$T/boot/initrd.img-$KV"
ENABLE_XANMOD=0 pend
expect "ENABLE_XANMOD=0: rc=0" test "$rc" -eq 0
expect "ENABLE_XANMOD=0: ребут по-прежнему нужен (reboot_needed=1 в маркер)" grep -qx 'REBOOT_NEEDED=1' "$T/out"
expect "…причина — ядро XanMod прошлого прогона" grep -q '^REBOOT_WHY=.*XanMod (linux-xanmod-x64v3, поставлено прошлым прогоном)' "$T/out"
expect "…готовность ядра перепроверена: initrd и драйвер на месте" grep -qx 'XANMOD_RISK=' "$T/out"
NA_TEST_BOOT_FREE=150 pend
expect "/boot после установки ядра стал теснее порога: ядро не ставим…" grep -q 'свободно 150 МБ' "$T/out"
expect "…но ребут, которого ждёт уже стоящее ядро, не забыт" grep -qx 'REBOOT_NEEDED=1' "$T/out"
pend
expect "репо недоступно (установка не прошла) — ребут не забыт" grep -qx 'REBOOT_NEEDED=1' "$T/out"
rm -f "$T/boot/initrd.img-$KV"
ENABLE_XANMOD=0 pend
expect "initrd нового ядра пропал — «НЕ ПЕРЕЗАГРУЖАЙСЯ» снова с причиной" grep -q "^XANMOD_RISK=нет годного $T/boot/initrd.img-$KV" "$T/out"
# v4.4: GRUB уже выбрал это ядро — обрыв питания увёл бы ноду в него без оператора. Снимаем сразу.
printf '%s\n' "linux-xanmod-x64v3 installed" "linux-image-$KV installed" "linux-headers-$KV installed" \
    "linux-image-6.12.48+deb13-amd64 installed" "linux-image-6.18.40-x64v3-xanmod1 config-files" > "$REC/pkgs"
cat > "$BIN/apt-get" <<'AGP'
#!/bin/sh
echo "apt-get $*" >> "$REC/calls"
case "$*" in *purge*) [ "${NA_TEST_PURGE_FAIL:-0}" = 1 ] && exit 100; : > "$REC/pkgs"; rm -f "$NA_T"/boot/vmlinuz-*xanmod* ;; esac
AGP
printf '#!/bin/sh\nexit 0\n' > "$BIN/dpkg"; printf '#!/bin/sh\necho update-grub >> "$REC/calls"\n' > "$BIN/update-grub"
chmod +x "$BIN/apt-get" "$BIN/dpkg" "$BIN/update-grub"
cp "$REC/pkgs" "$REC/pkgs.full"; : > "$T/boot/vmlinuz-$KV"
ENABLE_XANMOD=0 NA_TEST_PURGE_FAIL=1 pend
expect "негодное ядро снять не вышло — «НЕ ПЕРЕЗАГРУЖАЙСЯ» остаётся" grep -q "^XANMOD_RISK=нет годного" "$T/out"
expect "…метка пакета на месте" test -e "$T/state5c/xanmod.pkg"
ENABLE_XANMOD=0 pend
expect "негодное ядро снято: образ, заголовки и метапакет — и только они" \
    grep -qE "purge -y -qq linux-xanmod-x64v3 linux-image-$KV linux-headers-$KV\$" "$REC/calls"
expect "…ребут не нужен, риска нет" test "$(grep -cE '^(REBOOT_NEEDED=0|XANMOD_RISK=)$' "$T/out")" = 2
expect "…причина названа" grep -q 'к загрузке не годен (нет годного' "$T/out"
expect "…метка пакета убрана" test ! -e "$T/state5c/xanmod.pkg"
echo linux-xanmod-x64v3 > "$T/state5c/xanmod.pkg"; cp "$REC/pkgs.full" "$REC/pkgs"
rm -f "$BIN/apt-get" "$BIN/dpkg" "$BIN/update-grub"
echo x > "$T/boot/initrd.img-$KV"
NA_TEST_INSTALL=ok pend
expect "установка в этом прогоне: причина не задвоена" test "$(grep -o 'XanMod' "$T/out" | wc -l | tr -d ' ')" -le 2
expect_not "…и без пометки «прошлым прогоном»" grep -q 'поставлено прошлым прогоном' "$T/out"
echo 5c1e1d0a-0000-4000-8000-000000000002 > "$T/proc/boot_id"
ENABLE_XANMOD=0 pend
expect "после перезагрузки (другой boot_id) прошлый флаг не переносится" grep -qx 'REBOOT_NEEDED=0' "$T/out"
echo 5c1e1d0a-0000-4000-8000-000000000001 > "$T/proc/boot_id"
ENABLE_XANMOD=0 NA_TEST_UNAME_R=6.18.52-x64v3-xanmod1 pend
expect "уже загружены с XanMod — ребут не нужен" grep -qx 'REBOOT_NEEDED=0' "$T/out"
ENABLE_XANMOD=0 NA_TEST_DPKG_STATUS=not-installed pend
expect "пакет XanMod снят (dpkg: не установлен) — ребут не нужен" grep -qx 'REBOOT_NEEDED=0' "$T/out"
rm -f "$BIN/uname" "$BIN/systemd-detect-virt" "$BIN/ip"

echo "== 5d. GRUB: штатное ядро старше по номеру (Ubuntu 26.04: 7.0 против XanMod LTS 6.18) =="
# v4.3 обещал «активируется после перезагрузки», а GRUB ставит первым СТАРШИЙ номер
{ awk '/^grub_eff\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$OPT"
  awk '/^grub_first_kernel\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$OPT"
  awk '/^XANMOD_GRUB_CFG=/{f=1} f{print} f && /^}$/{exit}' "$OPT"; } \
  | "$REAL_SED" -e "s#/etc/default/grub#$T/etc/default/grub#g" -e "s#/boot/#$T/boot/#g" > "$T/grub-sec.sh"
grep -q 'GRUB_TOP_LEVEL' "$T/grub-sec.sh" || { echo "  ✘ не смог извлечь функции GRUB"; fail=1; }
mkdir -p "$T/etc/default/grub.d" "$T/boot/grub"
# update-grub как настоящий: конфиги по порядку, ядра по убыванию номера, GRUB_TOP_LEVEL — вперёд
cat > "$BIN/update-grub" <<'UG'
#!/usr/bin/env bash
echo update-grub >> "$REC/calls"
unset GRUB_TOP_LEVEL; . "$NA_T/etc/default/grub"
for x in "$NA_T"/etc/default/grub.d/*.cfg; do [ -e "$x" ] && . "$x"; done
l="$(ls "$NA_T"/boot/vmlinuz-* | sort -rV)"
if [ -n "${GRUB_TOP_LEVEL:-}" ] && [ "${NA_TEST_OLD_GRUB:-0}" != 1 ]; then l="$(printf '%s\n' "$GRUB_TOP_LEVEL"; grep -vxF "$GRUB_TOP_LEVEL" <<<"$l")"; fi
while read -r k; do printf 'menuentry x {\n\tlinux\t%s root=UUID=1 ro\n\tinitrd\tx\n}\n' "$k"; done <<<"$l" > "$NA_T/boot/grub/grub.cfg"
UG
chmod +x "$BIN/update-grub"
cat > "$T/wrap-grub.sh" <<WRAP
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
. "$T/grub-sec.sh"
xanmod_grub_first
echo "FIRST=\$(grub_first_kernel)"
WRAP
gr() { rc=0; : > "$REC/calls"; update-grub; "$WBASH" "$T/wrap-grub.sh" > "$T/out" 2>&1 || rc=$?; return 0; }
echo 'GRUB_DEFAULT=0' > "$T/etc/default/grub"; : > "$T/boot/vmlinuz-7.0.0-56-generic"; : > "$T/boot/vmlinuz-6.18.69-x64v3-xanmod2"
gr
expect "rc=0" test "$rc" -eq 0
expect "первым стал XanMod, а не 7.0" grep -qx 'FIRST=6.18.69-x64v3-xanmod2' "$T/out"
expect "сказано, вместо чего" grep -q 'штатное 7.0.0-56-generic старше по номеру' "$T/out"
: > "$T/boot/vmlinuz-6.18.70-x64v3-xanmod1"; : > "$T/boot/vmlinuz-7.0.0-60-generic"; update-grub
expect "обновились оба ядра — первым новый XanMod (drop-in считает на лету)" grep -qm1 'vmlinuz-6.18.70-x64v3-xanmod1' <(sed -n 2p "$T/boot/grub/grub.cfg")
rm -f "$T/etc/default/grub.d/98-na-xanmod.cfg"; NA_TEST_OLD_GRUB=1 gr
expect "GRUB без GRUB_TOP_LEVEL (< 2.12): честный warn" grep -q 'GRUB по умолчанию загрузит 7.0.0-60-generic' "$T/out"
expect "…и бесполезный drop-in не оставлен" test ! -e "$T/etc/default/grub.d/98-na-xanmod.cfg"
rm -f "$T/boot"/vmlinuz-7.*; gr
expect "XanMod и так старший (Debian 13) — ничего не пишем" test ! -e "$T/etc/default/grub.d/98-na-xanmod.cfg"
: > "$T/boot/vmlinuz-7.0.0-60-generic"; echo 'GRUB_DEFAULT=saved' > "$T/etc/default/grub.d/50-ops.cfg"; gr
expect "GRUB_DEFAULT=saved (закреплён оператором) — не трогаем, но говорим" grep -q 'GRUB закреплён на своём пункте (GRUB_DEFAULT=saved)' "$T/out"
expect "…drop-in не создан" test ! -e "$T/etc/default/grub.d/98-na-xanmod.cfg"
echo "GRUB_TOP_LEVEL=$T/boot/vmlinuz-7.0.0-60-generic" > "$T/etc/default/grub.d/50-ops.cfg"; : > "$T/boot/vmlinuz-6.18.70-x64v3-xanmod1"; gr
expect "свой GRUB_TOP_LEVEL оператора не перебиваем" grep -q 'GRUB_TOP_LEVEL уже задан оператором' "$T/out"
expect "…drop-in не создан" test ! -e "$T/etc/default/grub.d/98-na-xanmod.cfg"
rm -f "$T/boot"/vmlinuz-* "$T/etc/default/grub" "$T/etc/default/grub.d"/*.cfg "$T/boot/grub/grub.cfg"

echo "== 5e. оборванная установка ядра: причина видна, следующую сборку поверх не ставим =="
awk '/^xanmod_drop\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$OPT" | "$REAL_SED" "s#/boot/#$T/boot/#g" > "$T/inst-sec.sh"
awk '/^install_xanmod\(\) \{/{f=1} f{print} f && /^}$/{exit}' "$OPT" >> "$T/inst-sec.sh"
cat > "$BIN/apt-get" <<'AG'
#!/bin/sh
echo "apt-get $*" >> "$REC/calls"
case "$*" in *install*)
    echo "pmstatus:linux-image:50.2500:Unpacking"
    echo "update-initramfs: failed: No space left on device"
    echo "E: Sub-process /usr/bin/dpkg returned an error code (1)" >&2; exit 100 ;;
  *purge*) : > "$REC/pkgs"; : > "$REC/clean" ;;
esac
AG
printf '#!/bin/sh\nexit 0\n' > "$BIN/apt-cache"
printf '#!/bin/sh\necho "dpkg $*" >> "$REC/calls"\n[ "$1" = --audit ] && [ ! -e "$REC/clean" ] && [ "${NA_TEST_AUDIT:-1}" = 1 ] && echo "The following packages are only half configured"\nexit 0\n' > "$BIN/dpkg"
printf '#!/bin/sh\necho 6.12.48+deb13-amd64\n' > "$BIN/uname"   # тесты гоняют и на машинах с XanMod
chmod +x "$BIN/apt-get" "$BIN/apt-cache" "$BIN/dpkg" "$BIN/uname"
cat > "$T/wrap-inst.sh" <<WRAP
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
APT_LOCK=(); STATE_DIR="$T/state5e"; REBOOT_NEEDED=0; REBOOT_WHY=""; XANMOD_RISK=""; XANMOD_FLAVOR=lts
setup_xanmod_repo() { :; }; xanmod_candidates() { echo "linux-xanmod-lts-x64v3 linux-xanmod-lts-x64v2"; }
draw_progress_bar() { :; }; progress_end() { :; }; pkg_ok() { [ "\${NA_TEST_REPAIRED:-0}" = 1 ]; }
xanmod_kver() { echo 6.18.69; }; xanmod_postcheck() { :; }; xanmod_grub_first() { echo GRUB-FIRST; }
. "$T/inst-sec.sh"
r=0; install_xanmod || r=\$?
echo "RC=\$r RISK=\$XANMOD_RISK NEED=\$REBOOT_NEEDED"
WRAP
ins() { rc=0; rm -f "$REC/clean"; : > "$REC/calls"; "$WBASH" "$T/wrap-inst.sh" > "$T/out" 2>&1 || rc=$?; return 0; }
: > "$REC/pkgs"
ins
expect "причина из stdout dpkg показана (No space left)" grep -q 'No space left on device' "$T/out"
expect "вторую сборку поверх недонастроенной не ставим" test "$(grep -c 'install -y' "$REC/calls")" = 1
expect "риск записан — меню скажет «НЕ перезагружайся»" grep -q 'RC=1 RISK=установка linux-xanmod-lts-x64v3 оборвалась' "$T/out"
# недоставленный пакет снимается (настроенные ядра — нет): нода остаётся на прежнем без «НЕ ПЕРЕЗАГРУЖАЙСЯ»
printf '%s\n' "linux-xanmod-lts-x64v3 unpacked" "linux-image-6.18.69 half-configured" "linux-image-6.18.69-x64v3-xanmod2 half-configured" "linux-image-6.18.40-x64v3-xanmod1 installed" > "$REC/pkgs"
ins
expect "оборванная установка: недонастроенное ядро снято, риска нет" grep -q 'RC=1 RISK= NEED=0' "$T/out"
expect "…снято только оно" grep -qE 'purge -y -qq linux-xanmod-lts-x64v3 linux-image-6.18.69-x64v3-xanmod2$' "$REC/calls"
expect "…и сказано, что нода грузится в прежнее" grep -q 'недоставленное ядро снято, нода грузится в прежнее' "$T/out"
: > "$REC/pkgs"
NA_TEST_REPAIRED=1 ins
expect "dpkg --configure -a докрутил — ядро считается установленным" grep -q 'RC=0 RISK= NEED=1' "$T/out"
expect "…и порядок GRUB проверен" grep -qx 'GRUB-FIRST' "$T/out"
NA_TEST_AUDIT=0 ins
expect "отказ ДО распаковки (нет зависимостей) — пробуем следующую, как раньше" test "$(grep -c 'install -y' "$REC/calls")" = 2
rm -f "$BIN/apt-get" "$BIN/apt-cache" "$BIN/dpkg" "$BIN/update-grub" "$BIN/uname"

# ════════════════════════════════════════════════════════════════════════════
echo "== 6. common: default_iface и apt_install =="
# ════════════════════════════════════════════════════════════════════════════
cat > "$T/wrap-common.sh" <<WRAP
#!/usr/bin/env bash
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
ip() { printf '%s\n' "\$NA_ROUTE"; }
case "\$1" in
  iface) default_iface ;;
  apt)   apt_install foo bar ;;
esac
WRAP
iface() { NA_ROUTE="$1" "$WBASH" "$T/wrap-common.sh" iface 2>/dev/null; }
expect "обычный маршрут → eth0"      test "$(iface 'default via 10.0.0.1 dev eth0 proto static metric 100')" = eth0
expect "OpenVZ: default dev venet0 scope link → venet0" test "$(iface 'default dev venet0 scope link')" = venet0
expect "multipath → первый nexthop dev" \
    test "$(iface 'default proto static metric 100 nexthop via 10.0.0.1 dev ens3 weight 1 nexthop via 10.0.1.1 dev ens4 weight 1')" = ens3
expect "маршрута нет → пусто" test -z "$(iface '')"
cat > "$BIN/apt-get" <<'AG'
#!/bin/sh
echo "apt-get $*" >> "$REC/apt"
case "$*" in *" install "*) [ "${NA_TEST_APT_FAIL_ONCE:-0}" = 1 ] && [ ! -e "$REC/apt.failed" ] && { : > "$REC/apt.failed"; exit 100; } ;; esac
exit 0
AG
printf '#!/bin/sh\nexit 0\n' > "$BIN/dpkg"; chmod +x "$BIN/apt-get" "$BIN/dpkg"
# dpkg-query: пакеты из NA_TEST_HAVE стоят, остальных нет
printf '#!/bin/sh\nfor p in $NA_TEST_HAVE; do [ "$p" = "$3" ] && { printf installed; exit 0; }; done\nexit 1\n' > "$BIN/dpkg-query"; chmod +x "$BIN/dpkg-query"
: > "$REC/apt"
rc=0; NA_TEST_HAVE="foo bar" "$WBASH" "$T/wrap-common.sh" apt > "$T/out" 2>&1 || rc=$?
expect "всё стоит — apt-get не зовём (мёртвый репозиторий не держит ре-ран)" test "$rc|$(wc -l < "$REC/apt" | tr -d ' ')" = "0|0"
rc=0; NA_TEST_HAVE="foo" "$WBASH" "$T/wrap-common.sh" apt > "$T/out" 2>&1 || rc=$?
expect "не хватает одного — ставим" test "$rc|$(grep -c ' install -y -qq --no-install-recommends foo bar' "$REC/apt")" = "0|1"
: > "$REC/apt"
rc=0; "$WBASH" "$T/wrap-common.sh" apt > "$T/out" 2>&1 || rc=$?
expect "apt_install rc=0" test "$rc" -eq 0
expect "install ждёт чужой dpkg-лок (DPkg::Lock::Timeout=120)" grep -q 'apt-get -o DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends foo bar' "$REC/apt"
expect "update — тоже с таймаутом лока" grep -q 'apt-get -o DPkg::Lock::Timeout=120 update' "$REC/apt"
: > "$REC/apt"; rm -f "$REC/apt.failed"
rc=0; NA_TEST_APT_FAIL_ONCE=1 "$WBASH" "$T/wrap-common.sh" apt > "$T/out" 2>&1 || rc=$?
expect "ретрай после неудачи тоже с таймаутом лока" test "$(grep -c 'DPkg::Lock::Timeout=120 install -y -qq --no-install-recommends foo bar' "$REC/apt")" -eq 2
expect_not "ни одного вызова apt-get без таймаута лока" grep -qv 'DPkg::Lock::Timeout=120' "$REC/apt"

# ════════════════════════════════════════════════════════════════════════════
echo "== 7. итог THP и irqbalance: ✔ только по факту (1 vCPU, контейнер) =="
# ════════════════════════════════════════════════════════════════════════════
{ awk '/^# ─── 9\. THP off/{f=1} /^# ─── 10\./{f=0} f' "$OPT"
  awk '/^# ─── 11\. irqbalance/{f=1} /^# ─── 12\./{f=0} f' "$OPT"; } \
  | "$REAL_SED" -e "s#/sys/kernel/mm#$T/sys7/kernel/mm#g" -e "s#/etc/systemd/system/#$T/units7/#g" > "$T/fin-section.sh"
grep -q 'title "irqbalance"' "$T/fin-section.sh" || { echo "  ✘ не смог извлечь секции 9/11 из optimize.sh"; fail=1; }
THP7="$T/sys7/kernel/mm/transparent_hugepage"
# systemctl: `enable --now na-thp-off` исполняет ExecStart (sysfs только на чтение — запись
# молча не проходит, как в контейнере); `is-active irqbalance` — по NA_TEST_IRQ
cat > "$BIN/systemctl" <<'SC'
#!/bin/sh
echo "systemctl $*" >> "$REC/calls"
case "$*" in
  "enable --now na-thp-off.service")
    [ "${NA_TEST_THP_RO:-0}" = 1 ] || [ ! -d "$NA_T/sys7/kernel/mm/transparent_hugepage" ] \
      || echo 'always madvise [never]' > "$NA_T/sys7/kernel/mm/transparent_hugepage/enabled" ;;
  "is-active --quiet irqbalance") [ "${NA_TEST_IRQ:-active}" = active ] || exit 3 ;;
esac
exit 0
SC
printf '#!/bin/sh\necho "${NA_TEST_NCPU:-4}"\n' > "$BIN/nproc"
printf '#!/bin/sh\necho "${NA_TEST_VIRT:-kvm}"\n' > "$BIN/systemd-detect-virt"
chmod +x "$BIN/systemctl" "$BIN/nproc" "$BIN/systemd-detect-virt"
cat > "$T/wrap-fin.sh" <<WRAP
#!/usr/bin/env bash
set -euo pipefail
. "$REPO_ROOT/scripts/lib/common.sh"
STATE_DIR="$T/state7"
. "$T/fin-section.sh"
WRAP
fin() { rc=0; : > "$REC/calls"; rm -rf "$T/state7" "$T/units7"; mkdir -p "$T/state7" "$T/units7"
        "$WBASH" "$T/wrap-fin.sh" > "$T/out" 2>&1 || rc=$?; return 0; }
mkdir -p "$THP7"; echo 'always [madvise] never' > "$THP7/enabled"
fin
expect "VM: rc=0" test "$rc" -eq 0
expect "VM: THP реально never → ✔ «THP отключён»" grep -q '\[+\].*THP отключён' "$T/out"
expect "4 vCPU, демон работает → ✔ «irqbalance запущен»" grep -q '\[+\].*irqbalance запущен' "$T/out"
echo 'always [madvise] never' > "$THP7/enabled"
NA_TEST_VIRT=lxc NA_TEST_THP_RO=1 NA_TEST_IRQ=inactive fin
expect "контейнер: rc=0" test "$rc" -eq 0
expect_not "контейнер: sysfs только на чтение — ✔ «THP отключён» не печатается" grep -q 'THP отключён' "$T/out"
expect "…сказано, что THP задаёт хост" grep -q 'THP: madvise — контейнер' "$T/out"
expect_not "контейнер: ConditionVirtualization — ✔ «irqbalance запущен» не печатается" grep -q 'irqbalance запущен' "$T/out"
NA_TEST_THP_RO=1 NA_TEST_IRQ=inactive fin
expect "VM: THP не переключился — warn с текущим режимом" grep -q '\[!\].*THP не отключился (сейчас: madvise)' "$T/out"
expect "VM 4 vCPU: демон не поднялся — warn" grep -q '\[!\].*irqbalance не запустился' "$T/out"
NA_TEST_NCPU=1 NA_TEST_IRQ=inactive fin
expect_not "1 vCPU: ✔ «irqbalance запущен» не печатается" grep -q 'irqbalance запущен' "$T/out"
expect "…сказано, что на 1 vCPU он не нужен" grep -q 'irqbalance: 1 vCPU' "$T/out"
rm -rf "$THP7"
fin
expect "THP в ядре нет: rc=0" test "$rc" -eq 0
expect_not "THP в ядре нет — ✔ не печатается" grep -q 'THP отключён' "$T/out"
expect "…сказано, что отключать нечего" grep -q 'THP в этом ядре нет' "$T/out"

# ════════════════════════════════════════════════════════════════════════════
echo "== 8. swapfile: размер без единицы — МБ; чужой неактивный /swapfile не трогаем (v4.3) =="
# ════════════════════════════════════════════════════════════════════════════
SW="$T/sw8"; mkdir -p "$SW/state" "$SW/bin"; : > "$SW/fstab"
{ awk '/^swap_size_mb\(\) \{/,/^\}/' "$OPT"; awk '/^fstab_swapfile\(\) \{/,/^\}/' "$OPT"; awk '/^make_swapfile\(\) \{/,/^\}/' "$OPT"; } \
  | "$REAL_SED" -e "s#\([^R/]\)/swapfile#\1$SW/swapfile#g" -e "s#/etc/fstab#$SW/fstab#g" > "$SW/fn.sh"   # не $STATE_DIR/swapfile.created
grep -q '^make_swapfile() {' "$SW/fn.sh" || { echo "  ✘ не смог извлечь make_swapfile из optimize.sh"; fail=1; }
# стабы: каждый вызов — в журнал; fallocate создаёт файл, swapon «включает» (STUB_SWAPON=0 — отказ)
for c in fallocate dd mkswap swapon chmod; do
    printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\n' "$c" "$SW" > "$SW/bin/$c"
done
printf 'case "$1" in -l) : > "$3";; esac\n' >> "$SW/bin/fallocate"
printf '[ "$1" = --show=NAME ] && exit 0\n[ "${STUB_SWAPON:-1}" = 1 ]\n' >> "$SW/bin/swapon"
printf '#!/bin/sh\necho 2026-11-23T00:00:00+00:00\n' > "$SW/bin/date"   # GNU `date -Is`; на macOS BSD date
chmod +x "$SW/bin/"*
sw_run() {   # sw_run <REMNAWAVE_SWAP_SIZE> — вывод make_swapfile в $SW/out
    : > "$SW/calls"
    PATH="$SW/bin:$PATH" REMNAWAVE_SWAP_SIZE="$1" "$WBASH" -c "set -euo pipefail
. '$REPO_ROOT/scripts/lib/common.sh'
STATE_DIR='$SW/state'
. '$SW/fn.sh'
make_swapfile" > "$SW/out" 2>&1 || true
}
sw_run 2048
expect "REMNAWAVE_SWAP_SIZE=2048 → fallocate -l 2048M (а не 2048 байт)" grep -q "fallocate -l 2048M $SW/swapfile" "$SW/calls"
expect "…и это наш файл (метка)" test -f "$SW/state/swapfile.created"
expect "…запись в fstab есть" grep -qx "$SW/swapfile none swap sw 0 0" "$SW/fstab"
# до v4.4 по префиксу «/swapfile» своей считалась строка /swapfile.old — swap жил до ребута
rm -f "$SW/swapfile" "$SW/state/swapfile.created"; echo "$SW/swapfile.old none swap sw 0 0" > "$SW/fstab"
sw_run 1G
expect "чужая строка /swapfile.old в fstab — свою всё равно дописали" grep -qx "$SW/swapfile none swap sw 0 0" "$SW/fstab"
rm -f "$SW/swapfile" "$SW/state/swapfile.created"
sw_run 2G
expect "REMNAWAVE_SWAP_SIZE=2G — как было" grep -q "fallocate -l 2G $SW/swapfile" "$SW/calls"
rm -f "$SW/state/swapfile.created"
# чужой неактивный /swapfile (файл есть, метки нет)
echo "operator-swap" > "$SW/swapfile"
sw_run 2G
expect_not "чужой /swapfile: fallocate не зовётся" grep -q '^fallocate' "$SW/calls"
expect_not "чужой /swapfile: mkswap не переформатирует" grep -q '^mkswap' "$SW/calls"
expect "чужой /swapfile: содержимое на месте" grep -qx operator-swap "$SW/swapfile"
expect_not "чужой /swapfile: метки «наш» нет (rollback его не удалит)" test -f "$SW/state/swapfile.created"
expect "чужой /swapfile: сказано, как включить" grep -q 'чужой файл не трогаю' "$SW/out"
# наш (метка есть), но неактивен — только swapon
date -Is > "$SW/state/swapfile.created"
sw_run 2G
expect "наш неактивный /swapfile: swapon без mkswap" grep -q "^swapon $SW/swapfile" "$SW/calls"
expect_not "наш неактивный /swapfile: не переформатируется" grep -q '^mkswap' "$SW/calls"

# ════════════════════════════════════════════════════════════════════════════
echo "== 9. zram: снимаем только своё устройство, отказ — честный (v4.4) =="
# ════════════════════════════════════════════════════════════════════════════
ZT="$T/z9"; mkdir -p "$ZT/bin"
awk "/^    cat > \/usr\/local\/sbin\/na-zram-setup <<'ZR'\$/{f=1;next} /^ZR\$/{f=0} f" "$OPT" \
  | "$REAL_SED" -e "s#/run/na-zram.dev#$ZT/own#g" -e "s#/proc/swaps#$ZT/swaps#g" -e "s#/proc/meminfo#$T/proc/meminfo#g" > "$ZT/na-zram-setup"
[ -s "$ZT/na-zram-setup" ] || { echo "  ✘ не смог извлечь na-zram-setup"; fail=1; }
printf '#!/bin/sh\n[ "$1" = --show=NAME ] && { cat "%s/active" 2>/dev/null; exit 0; }\necho "swapon $*" >> "%s/calls"; exit "${STUB_SWAPON_RC:-0}"\n' "$ZT" "$ZT" > "$ZT/bin/swapon"
printf '#!/bin/sh\necho "swapoff $*" >> "%s/calls"; exit "${STUB_SWAPOFF_RC:-0}"\n' "$ZT" > "$ZT/bin/swapoff"
printf '#!/bin/sh\necho "zramctl $*" >> "%s/calls"; [ "$1" = --find ] && echo /dev/zram1; exit 0\n' "$ZT" > "$ZT/bin/zramctl"
printf '#!/bin/sh\nexit 0\n' > "$ZT/bin/mkswap"; chmod +x "$ZT/bin"/*
z9() { rc=0; : > "$ZT/calls"; PATH="$ZT/bin:$PATH" "$WBASH" "$ZT/na-zram-setup" "$@" > "$ZT/out" 2>&1 || rc=$?; }
z9
expect "включение: своё устройство записано" grep -qx /dev/zram1 "$ZT/own"
# udev держит только что созданное устройство: первые попытки — «Device or resource busy»
cp "$ZT/bin/zramctl" "$ZT/zramctl.ok"; rm -f "$ZT/own"
cat > "$ZT/bin/zramctl" <<ZC
#!/bin/sh
echo "zramctl \$*" >> "$ZT/calls"; [ "\$1" = --find ] || exit 0
n=\$(grep -c -- --find "$ZT/calls"); [ "\$n" -gt "\${STUB_ZRAM_BUSY:-3}" ] || { echo "zramctl: /dev/zram1: failed to reset: Device or resource busy" >&2; exit 1; }
echo /dev/zram1
ZC
printf '#!/bin/sh\nexit 0\n' > "$ZT/bin/sleep"; cp "$ZT/bin/sleep" "$ZT/bin/udevadm"; chmod +x "$ZT/bin"/*
z9
expect "устройство занято udev — ждём и берём его" test "$rc $(cat "$ZT/own" 2>/dev/null)" = "0 /dev/zram1"
expect "…с lz4, а не с алгоритмом по умолчанию" test "$(grep -- --find "$ZT/calls" | tail -1 | grep -c lz4)" = 1
rm -f "$ZT/own"; STUB_ZRAM_BUSY=99 z9
expect "так и не освободилось — код 1, а не зелёный юнит без swap'а" test "$rc" = 1
cp "$ZT/zramctl.ok" "$ZT/bin/zramctl"; z9
printf 'Filename Type Size Used Priority\n/dev/zram0 partition 1 0 100\n/dev/zram1 partition 1 0 100\n' > "$ZT/swaps"
z9 stop
expect "stop: снят только свой zram1" test "$(grep '^swapoff' "$ZT/calls")" = "swapoff /dev/zram1"
expect "…и освобождён" grep -qx 'zramctl --reset /dev/zram1' "$ZT/calls"
z9 stop
expect "повторный stop: чужой zram0 не тронут" test ! -s "$ZT/calls"
STUB_SWAPON_RC=1 z9
expect "swapon не прошёл → юнит failed, а не зелёный без swap'а" test "$rc" -ne 0
expect "…устройство освобождено" grep -qx 'zramctl --reset /dev/zram1' "$ZT/calls"
echo /dev/zram1 > "$ZT/own"; STUB_SWAPOFF_RC=1 z9 stop
expect "занятый swap не снялся → rc≠0, учёт на месте" test "$rc" -ne 0 -a -s "$ZT/own"
expect "в юните остановка — через хелпер, без перебора /dev/zram*" grep -q '^ExecStop=/usr/local/sbin/na-zram-setup stop$' "$OPT"

if [ "$fail" -ne 0 ]; then echo "OPTIMIZE-UNIT: FAIL"; exit 1; fi
echo "OPTIMIZE-UNIT: OK (sysctl: виновник назван, резерв портов, снимок только при первом прогоне; journald 10-*, persistent; откат runtime; XanMod: Secure Boot//boot/initrd/драйвер NIC; default_iface после dev; apt ждёт лок)"
