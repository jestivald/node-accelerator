#!/usr/bin/env bash
#
# rollback-unit.sh — ИСПОЛНЯЕТ scripts/rollback.sh целиком в песочнице: системные пути
# (/etc, /usr/local, /var, /sys, /proc, /swapfile) подменяются sed'ом на каталог песочницы,
# systemctl/nft/sysctl/apt-get/... — стабы, пишущие журнал вызовов. Что стережём (v4.3):
#   1. после `rollback all` не остаётся наших артефактов: юниты/таймеры, хелперы, маркеры
#      и снимки состояния (в т.ч. logrotate.ceded / logrotate.owned), а чужое — на месте;
#   2. таймеры снимаются раньше сервисов и раньше удаления таблиц (иначе таймер успевает
#      перезапустить сервис, который вернёт правила/наборы в уже удаляемую таблицу);
#   3. повторный откат и откат на пустом хосте — rc 0 и ничего не ломают;
#   4. частичный откат (protect при живом optimize) не снимает CLI; после успешного
#      удаления XanMod метка xanmod.pkg снимается (иначе повторный откат врёт «оставлен»).
#
# Не требует root/сети/systemd. Запуск: bash tests/rollback-unit.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
S="$T/root"                # «корень» песочницы
BIN="$T/bin"; mkdir -p "$BIN" "$T/scripts/lib"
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

# sed: на BSD (macOS) у -i суффикс обязателен — заворачиваем `-i` в `-i ''`
REAL_SED="$(command -v sed)"
if "$REAL_SED" --version 2>/dev/null | grep -q GNU; then
    printf '#!/bin/sh\nexec %s "$@"\n' "$REAL_SED" > "$BIN/sed"
else
    cat > "$BIN/sed" <<SEDW
#!/usr/bin/env bash
args=()
for a in "\$@"; do
    if [ "\$a" = "-i" ]; then args+=( -i '' ); else args+=( "\$a" ); fi
done
exec "$REAL_SED" "${args[@]}"
SEDW
fi

# Стабы журналируют вызовы. Ответы чтения зависят от состояния песочницы,
# чтобы проверки отличали запрошенное удаление от фактически выполненного.
for c in systemctl nft sysctl apt-get dpkg-query update-grub swapoff logger ethtool ip; do
    cat > "$BIN/$c" <<'STUB'
#!/usr/bin/env bash
tool="$(basename "$0")"
[[ "$tool" == dpkg-query ]] || echo "$tool $*" >> "$NA_T/calls"
root="$NA_T/root"
case "$tool:$1" in
    systemctl:is-enabled) exit 1 ;;
    update-grub:*) exit "${NA_T_GRUB_RC:-0}" ;;
    systemctl:restart) [[ "${NA_T_LEGACY_FAIL:-0}" == 0 || "$2" != crowdsec-nft-scope.service ]]; exit ;;
    systemctl:daemon-reload) [[ "${NA_T_KILL:-0}" == 0 ]] || kill -9 "$PPID" ;;   # откат оборвался на середине
    systemctl:cat) [[ "${NA_T_LEGACY:-0}" == 1 ]]; exit ;;
    nft:delete) [[ "${NA_T_NFT_STUCK:-}" != "$3 $4" ]]; exit ;;
    nft:list)
        [[ "${NA_T_NFT_STUCK:-}" != "$3 $4" ]] || exit 0
        if [[ "${NA_T_NFT_DENIED:-0}" == 1 ]]; then echo "Operation not permitted" >&2
        else echo "No such file or directory" >&2; fi
        exit 1 ;;
    sysctl:--system)
        if [[ "${NA_T_SYSCTL_RESET:-0}" == 1 ]]; then
            echo 0 > "$root/proc/sys/net/ipv4/ip_forward"
            [[ ! -d "$root/proc/sys/net/ipv6/conf/all" ]] || echo 0 > "$root/proc/sys/net/ipv6/conf/all/forwarding"
            echo 32 > "$root/proc/sys/net/netfilter/nf_conntrack_max"
        fi ;;
    sysctl:-n) cat "$root/proc/sys/${2//.//}"; exit ;;
    sysctl:-q)
        if [[ "$2" == -w ]]; then
            k="${3%%=*}"; printf '%s\n' "${3#*=}" > "$root/proc/sys/${k//.//}"
        fi ;;
    apt-get:*)
        if [[ " $* " == *" purge "* ]]; then
            [[ "${NA_T_PURGE_FAIL:-0}" == 0 ]] || exit 100
            : > "$root/packages"
            [[ "${NA_T_PURGE_KEEP:-0}" == 1 ]] || for f in "$root"/boot/vmlinuz-*xanmod*; do [[ ! -f "$f" ]] || rm -f "$f"; done
        fi ;;
    dpkg-query:*)
        if [[ "$#" == 2 ]]; then cat "$root/packages"
        else awk -v pkg="$3" '$1 == pkg { print $2 }' "$root/packages"; fi ;;
    swapoff:*) exit "${NA_T_SWAPOFF_RC:-1}" ;;
esac
STUB
done
# lsinitramfs: содержимое TRUNC — обрезанный архив, UCODE — один микрокод без /init
cat > "$BIN/lsinitramfs" <<'LSI'
#!/bin/sh
grep -q TRUNC "$1" && { echo init; exit 1; }   # /init в начале архива виден, а дальше он оборван
grep -q UCODE "$1" && { echo kernel/x86/microcode/GenuineIntel.bin; exit 0; }
printf 'bin\ninit\nlib/modules\n'
LSI
printf '#!/bin/sh\nif [ "$1" = -r ]; then echo "${NA_T_UNAME:-6.1.0-stock}"; else echo "${NA_T_UNAME:-6.1.0-stock}"; fi\n' > "$BIN/uname"
chmod +x "$BIN"/*
export PATH="$BIN:$PATH"

# ── Копия скриптов с подменой системных путей ──────────────────────────────────
sandbox() {   # двухшаговая подмена: $S сам лежит под /var/…, повторная подмена его бы испортила
    "$REAL_SED" -e 's#/etc/#@S@/etc/#g' -e 's#/usr/local/#@S@/usr/local/#g' \
                -e 's#/var/#@S@/var/#g' -e 's#/tmp/na-#@S@/tmp/na-#g' \
                -e 's#/swapfile#@S@/swapfile#g' -e 's#@S@/swapfile.created#/swapfile.created#g' \
                -e 's#/boot/#@S@/boot/#g' -e 's#/sys/#@S@/sys/#g' -e 's#/proc/#@S@/proc/#g' -e 's#/proc@S@/sys/#@S@/proc/sys/#g' \
        | "$REAL_SED" -e "s#@S@#$S#g"
}
sandbox < "$REPO_ROOT/scripts/lib/common.sh" \
    | "$REAL_SED" 's/-ne 0 /-lt 0 /' > "$T/scripts/lib/common.sh"
sandbox < "$REPO_ROOT/scripts/rollback.sh" > "$T/scripts/rollback.sh"
if [[ -n "${NA_DEBUG:-}" ]]; then cp "$T/scripts/rollback.sh" /tmp/rb-dbg.sh; fi
grep -q "$S/var/lib/node-accelerator" "$T/scripts/lib/common.sh" || { echo "[x] подмена STATE_DIR не сработала"; exit 1; }
STATE="$S/var/lib/node-accelerator"; CONF="$S/etc/node-accelerator"
RB() { rc=0; : > "$T/calls"; "$WBASH" "$T/scripts/rollback.sh" "$@" > "$T/out" 2>&1 < /dev/null || rc=$?; [[ -z "${NA_DEBUG:-}" ]] || cp "$T/out" /tmp/rb-out.txt; }

PASS=0; FAIL=0
check() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1: ожидалось [$2], получено [$3]"; fi; }
gone() { if [[ ! -e "$2" ]]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1: остался $2"; fi; }
kept() { if [[ -e "$2" ]]; then PASS=$((PASS+1)); echo "  ok   $1"; else FAIL=$((FAIL+1)); echo "  FAIL $1: пропал $2"; fi; }
line_of() { awk -v needle="$1" 'index($0, needle) { print NR; exit }' "$T/calls"; }
seen() { grep -qF -- "$1" "${2:-$T/calls}" && echo yes || echo no; }

# ── «Полная установка» ─────────────────────────────────────────────────────────
install_all() {
    rm -rf "${S:?}"
    mkdir -p "$S/etc/systemd/system" "$S/etc/systemd/system.conf.d" "$S/etc/systemd/user.conf.d" \
             "$S/etc/systemd/journald.conf.d" "$S/etc/sysctl.d" "$S/etc/modules-load.d" "$S/etc/logrotate.d" \
             "$S/etc/security" "$S/etc/pam.d" "$S/usr/local/sbin" "$S/usr/local/lib/node-accelerator/lib" \
             "$STATE" "$CONF/na_filter.d" "$S/tmp" "$S/boot" "$S/etc/default/grub.d" \
             "$S/etc/apt/sources.list.d" "$S/etc/apt/keyrings" "$S/etc/crowdsec/bouncers" \
             "$S/proc/sys/net/ipv4" "$S/proc/sys/net/netfilter"
    : > "$S/packages"
    printf 'Filename Type Size Used Priority\n' > "$S/proc/swaps"
    local f u
    for f in 99-node-accelerator.conf 99-node-accelerator-conntrack.conf 99-na-synproxy.conf; do : > "$S/etc/sysctl.d/$f"; done
    for f in na-bbr.conf na-conntrack.conf na-synproxy.conf; do : > "$S/etc/modules-load.d/$f"; done
    : > "$S/etc/systemd/system.conf.d/na-limits.conf"; : > "$S/etc/systemd/user.conf.d/na-limits.conf"
    : > "$S/etc/systemd/journald.conf.d/10-na-size.conf"; : > "$S/etc/logrotate.d/na-node-logs"
    mkdir -p "$S/etc/systemd/system/logrotate.service.d"; : > "$S/etc/systemd/system/logrotate.service.d/50-na-node-logs.conf"
    for u in na-rps na-nic-tune na-cpu-perf na-thp-off na-zram na-mss-clamp na-logrotate na-firewall na-fleet-sync na-blocklist na-ctguard; do
        : > "$S/etc/systemd/system/$u.service"
    done
    for u in na-logrotate na-fleet-sync na-blocklist na-ctguard na-fw-safety; do : > "$S/etc/systemd/system/$u.timer"; done
    : > "$S/etc/systemd/system/na-fw-safety.service"; : > "$S/etc/systemd/system/na-fw-safety-guard.service"
    for f in na-rps-setup na-zram-setup na-fw-status na-fw-top-talkers na-fw na-fleet-sync na-blocklist-update \
             na-ctguard na-fw-safety-revert na-fw-safety-guard na-nic-setup na-diagnose na-report; do : > "$S/usr/local/sbin/$f"; done
    : > "$S/usr/local/lib/node-accelerator/na-report.sh"
    : > "$CONF/na_filter.nft"; : > "$CONF/na_mss.nft"; : > "$CONF/optimize.conf"; : > "$CONF/protect.conf"
    : > "$CONF/ctguard.conf"; : > "$CONF/fleet.env"
    for f in optimize.installed protect.installed sysctl.orig rps-orig.tsv thp.orig reserved-ports.na journald.persistent \
             logrotate.ceded logrotate.owned na-fw-safety.pid safety-fired.last protect.lock fleet-sync.last blocklist.last \
             safety.pending safety.confirmed safety.firing fleet.nft fleet-names blocklist.nft mgmt_blocklist.nft mgmt_blocklist.last; do
        : > "$STATE/$f"
    done
    mkdir -p "$STATE/blocklist.d" "$STATE/mgmt_blocklist.d" "$S/etc/crowdsec/parsers/s02-enrich" "$S/etc/crowdsec/acquis.d"; : > "$STATE/blocklist.d/firehol.v4"
    : > "$S/etc/crowdsec/parsers/s02-enrich/na-whitelist.yaml"; : > "$S/etc/crowdsec/acquis.d/na-sshd.yaml"
    : > "$S/etc/default/grub.d/98-na-xanmod.cfg"; : > "$S/etc/default/grub.d/50-cloudimg-settings.cfg"
    printf 'nic=none\n' > "$STATE/optimize.installed"
    : > "$S/etc/fstab"
    printf '# stock\n* soft core 0\n# === node-accelerator ===\n* soft nofile 1048576\n# === /node-accelerator ===\n# tail\n' > "$S/etc/security/limits.conf"
    printf 'session required pam_unix.so\nsession required pam_limits.so\n' > "$S/etc/pam.d/common-session"
    # чужое — должно пережить откат
    echo "198.51.100.1" > "$CONF/custom-blocklist.txt"; : > "$CONF/na_filter.d/local.nft"
    : > "$S/etc/logrotate.d/nginx"; : > "$S/etc/sysctl.d/99-operator.conf"
}

echo "== 1. полный откат: артефакты сняты, чужое на месте =="
install_all
RB all
check "rc 0" 0 "$rc"
for f in etc/sysctl.d/99-node-accelerator.conf etc/sysctl.d/99-na-synproxy.conf etc/logrotate.d/na-node-logs \
         etc/systemd/system/na-zram.service etc/systemd/system/na-fleet-sync.timer etc/systemd/system/na-ctguard.timer \
         usr/local/sbin/na-fw usr/local/sbin/na-rps-setup usr/local/sbin/na-report usr/local/sbin/na-diagnose \
         usr/local/lib/node-accelerator etc/node-accelerator/na_filter.nft etc/node-accelerator/protect.conf \
         var/lib/node-accelerator/optimize.installed var/lib/node-accelerator/protect.installed; do
    gone "снято: $f" "$S/$f"
done
gone "снято: logrotate.ceded (снимок чужих станс)" "$STATE/logrotate.ceded"
gone "снято: logrotate.owned"                       "$STATE/logrotate.owned"
kept "protect.lock сохранён" "$STATE/protect.lock"
kept "optimize.lock сохранён" "$STATE/optimize.lock"
for f in na-fw-safety.pid safety-fired.last fleet-sync.last blocklist.last sysctl.orig rps-orig.tsv thp.orig \
         safety.pending safety.confirmed safety.firing fleet.nft fleet-names blocklist.nft blocklist.d \
         mgmt_blocklist.nft mgmt_blocklist.last mgmt_blocklist.d; do
    gone "снят маркер: $f" "$STATE/$f"
done
gone "снят drop-in logrotate вместе с пустым каталогом" "$S/etc/systemd/system/logrotate.service.d"
gone "снят сторож сейфти" "$S/usr/local/sbin/na-fw-safety-guard"
for f in na-fw-safety.timer na-fw-safety.service na-fw-safety-guard.service; do gone "снят юнит $f" "$S/etc/systemd/system/$f"; done
gone "GRUB: «XanMod первым» снят" "$S/etc/default/grub.d/98-na-xanmod.cfg"
kept "GRUB: чужой drop-in облачного образа на месте" "$S/etc/default/grub.d/50-cloudimg-settings.cfg"
check "GRUB: меню пересобрано один раз" 1 "$(grep -c '^update-grub' "$T/calls")"
# до v4.4 «CrowdSec оставлен работать» — но без источника журнала sshd и без whitelist: слепой и
# способный забанить адрес самого админа
kept "оставленному CrowdSec оставлен whitelist" "$S/etc/crowdsec/parsers/s02-enrich/na-whitelist.yaml"
kept "оставленному CrowdSec оставлен журнал sshd" "$S/etc/crowdsec/acquis.d/na-sshd.yaml"
kept "оставлен custom-blocklist.txt"       "$CONF/custom-blocklist.txt"
kept "оставлен na_filter.d/local.nft"      "$CONF/na_filter.d/local.nft"
kept "оставлен чужой logrotate nginx"      "$S/etc/logrotate.d/nginx"
kept "оставлен чужой sysctl оператора"     "$S/etc/sysctl.d/99-operator.conf"
check "limits.conf: наш блок вырезан, остальное цело" "# stock|* soft core 0|# tail" "$(paste -sd'|' "$S/etc/security/limits.conf")"
# установка до v4.4 учёта не вела: чья строка, неизвестно — остаётся, и об этом сказано
check "pam: без учёта строка pam_limits оставлена" "session required pam_unix.so|session required pam_limits.so" "$(paste -sd'|' "$S/etc/pam.d/common-session")"
check "…и сказано почему" yes "$(seen 'оставлена: установка до v4.4, чья она — неизвестно' "$T/out")"

echo "== 2. порядок: таймеры раньше сервисов, всё — раньше удаления таблиц =="
t_safety="$(line_of 'stop na-fw-safety.timer')"; t_tab="$(line_of 'delete table inet na_filter')"
check "сейфти-таймер остановлен до удаления na_filter" yes "$([[ -n "$t_safety" && -n "$t_tab" && "$t_safety" -lt "$t_tab" ]] && echo yes || echo no)"
for u in na-fleet-sync na-blocklist na-ctguard; do
    a="$(line_of "disable --now $u.timer")"; b="$(line_of "disable --now $u.service")"
    check "$u: таймер снят раньше сервиса" yes "$([[ -n "$a" && -n "$b" && "$a" -lt "$b" ]] && echo yes || echo no)"
    check "$u: таймер снят до удаления таблиц" yes "$([[ -n "$a" && "$a" -lt "$t_tab" ]] && echo yes || echo no)"
done

echo "== 3. повторный откат и откат на пустом хосте =="
RB all
check "повторный откат: rc 0" 0 "$rc"
kept "повторный откат не тронул чужое" "$CONF/custom-blocklist.txt"
rm -rf "${S:?}"; mkdir -p "$S/etc" "$S/var/lib"
for w in all optimize protect; do RB "$w"; check "пустой хост, $w: rc 0" 0 "$rc"; done
RB bogus; check "неизвестный режим: rc 1" 1 "$rc"

echo "== 4. частичный откат: protect при живом optimize =="
install_all
RB protect
check "rc 0" 0 "$rc"
kept "CLI na-diagnose остался (optimize жив)" "$S/usr/local/sbin/na-diagnose"
kept "маркер optimize.installed остался"      "$STATE/optimize.installed"
gone "маркер protect.installed снят"          "$STATE/protect.installed"

echo "== 5. XanMod: безопасная загрузка, все пакеты, очистка после purge =="
xanmod_fixture() {
    install_all
    echo "linux-xanmod-x64v3" > "$STATE/xanmod.pkg"
    : > "$S/etc/apt/sources.list.d/xanmod.list"; : > "$S/etc/apt/keyrings/xanmod-archive-keyring.gpg"
    cat > "$S/packages" <<'PKGS'
linux-xanmod-x64v3 installed
linux-image-6.1-xanmod1 installed
linux-headers-6.1-xanmod1 installed
linux-image-6.0-xanmod1 config-files
linux-image-6.1-stock installed
PKGS
}
xanmod_fixture
touch "$S/boot/vmlinuz-6.1-xanmod1" "$S/boot/vmlinuz-6.1-stock"; echo x > "$S/boot/initrd.img-6.1-xanmod1"
NA_REMOVE_XANMOD=1 RB optimize
check "без стокового initrd purge не вызывается" no "$(seen ' purge ')"
check "отказ объяснён отсутствием стокового initrd" yes "$(seen 'нет стокового ядра с годным initrd' "$T/out")"
check "…и код 1" 1 "$rc"
kept "без стокового initrd сохранена метка" "$STATE/xanmod.pkg"
: > "$S/boot/initrd.img-6.1-stock"; NA_REMOVE_XANMOD=1 RB optimize
check "пустой стоковый initrd — тоже не ядро" no "$(seen ' purge ')"
echo UCODE > "$S/boot/initrd.img-6.1-stock"; NA_REMOVE_XANMOD=1 RB optimize
check "initrd из одного микрокода — тоже" no "$(seen ' purge ')"
echo TRUNC > "$S/boot/initrd.img-6.1-stock"; NA_T_UNAME=6.1-stock NA_REMOVE_XANMOD=1 RB optimize
check "штатное ядро работает, но его initrd на диске негодный — XanMod не снимаем" no "$(seen ' purge ')"
# годный initrd у старого ядра, а загрузится старшее — с обрезанным
echo x > "$S/boot/initrd.img-6.1-stock"; touch "$S/boot/vmlinuz-6.9-stock"; echo TRUNC > "$S/boot/initrd.img-6.9-stock"
NA_REMOVE_XANMOD=1 RB optimize
check "судим по старшему стоковому ядру: его и загрузит GRUB" no "$(seen ' purge ')"
check "…оно названо" yes "$(seen 'старшее — 6.9-stock' "$T/out")"
rm -f "$S/boot/vmlinuz-6.9-stock" "$S/boot/initrd.img-6.9-stock"

NA_T_UNAME=6.1.0-xanmod1 NA_REMOVE_XANMOD=1 RB optimize
check "с XanMod-ядра purge не вызывается" no "$(seen ' purge ')"
kept "с XanMod-ядра метка остаётся" "$STATE/xanmod.pkg"
RB optimize
check "без NA_REMOVE_XANMOD purge не вызывается" no "$(seen ' purge ')"
NA_T_PURGE_FAIL=1 NA_REMOVE_XANMOD=1 RB optimize
check "purge включает установленные образ, заголовки и метапакет" yes \
    "$(seen 'purge -y -qq linux-image-6.1-xanmod1 linux-headers-6.1-xanmod1 linux-xanmod-x64v3')"
check "purge обходит стоковое ядро" no "$(seen 'linux-image-6.1-stock')"
check "purge обходит неустановленный образ" no "$(seen 'linux-image-6.0-xanmod1')"
kept "после сбоя purge остаётся метка" "$STATE/xanmod.pkg"
kept "после сбоя purge остаётся список APT" "$S/etc/apt/sources.list.d/xanmod.list"
kept "после сбоя purge остаётся ключ APT" "$S/etc/apt/keyrings/xanmod-archive-keyring.gpg"
sed -i.bak '/^linux-xanmod-x64v3 /d' "$S/packages"; rm -f "$S/packages.bak"
NA_REMOVE_XANMOD=1 RB optimize
check "метапакета уже нет — в список не попал (apt отверг бы весь)" no "$(seen 'linux-headers-6.1-xanmod1 linux-xanmod-x64v3')"
gone "метка снята после удаления пакетов" "$STATE/xanmod.pkg"
gone "список APT снят после удаления пакетов" "$S/etc/apt/sources.list.d/xanmod.list"
gone "ключ APT снят после удаления пакетов" "$S/etc/apt/keyrings/xanmod-archive-keyring.gpg"

echo "== 5b. «XanMod первым» снимается, только если штатное ядро поднимется =="
install_all
touch "$S/boot/vmlinuz-6.18-xanmod1" "$S/boot/vmlinuz-7.0-generic"; echo TRUNC > "$S/boot/initrd.img-7.0-generic"
NA_T_UNAME=6.18-xanmod1 RB optimize
kept "штатное ядро с битым initrd: порядок в GRUB не меняем" "$S/etc/default/grub.d/98-na-xanmod.cfg"
check "…сказано и код 1" "yes 1" "$(seen 'загрузится штатное 7.0-generic' "$T/out") $rc"
echo x > "$S/boot/initrd.img-7.0-generic"; NA_T_UNAME=6.18-xanmod1 RB optimize
gone "initrd починили — drop-in снят" "$S/etc/default/grub.d/98-na-xanmod.cfg"
install_all; printf 'nic=none\nreboot_risk=нет initrd\n' > "$STATE/optimize.installed"; touch "$S/boot/vmlinuz-6.18-xanmod1"
RB optimize
check "негодное ядро осталось: «НЕ ПЕРЕЗАГРУЖАЙСЯ» не теряется вместе с маркером" "yes 1" "$(seen 'НЕ ПЕРЕЗАГРУЖАЙСЯ' "$T/out") $rc"

install_all; touch "$S/boot/vmlinuz-6.18-xanmod1" "$S/boot/vmlinuz-6.1-stock"; echo x > "$S/boot/initrd.img-6.1-stock"
rm -f "$S/boot/vmlinuz-7.0-generic" "$S/boot/initrd.img-7.0-generic"; NA_T_GRUB_RC=1 RB optimize
check "update-grub не отработал: код 1" 1 "$rc"
kept "…и отметка для повтора" "$STATE/grub.dirty"
RB optimize
check "повтор пересобирает меню, хотя drop-in уже снят" yes "$(seen 'update-grub')"
gone "…отметка снята" "$STATE/grub.dirty"
printf 'reboot_risk=нет initrd\n' > "$STATE/optimize.installed"; RB optimize; RB optimize
check "второй откат тоже говорит «НЕ ПЕРЕЗАГРУЖАЙСЯ»" "yes 1" "$(seen 'НЕ ПЕРЕЗАГРУЖАЙСЯ' "$T/out") $rc"
rm -f "$S"/boot/vmlinuz-*xanmod*; RB optimize
check "образа XanMod больше нет — риск забыт" "no 0" "$(seen 'НЕ ПЕРЕЗАГРУЖАЙСЯ' "$T/out") $rc"
xanmod_fixture; touch "$S/boot/vmlinuz-6.1-xanmod1" "$S/boot/vmlinuz-6.1-stock"; echo x > "$S/boot/initrd.img-6.1-stock"
printf 'linux-image-6.1-xanmod1 half-configured\nlinux-image-6.1-stock installed\n' > "$S/packages"
NA_REMOVE_XANMOD=1 RB optimize
check "недонастроенный образ XanMod тоже снимается" yes "$(seen 'linux-image-6.1-xanmod1')"
xanmod_fixture; touch "$S/boot/vmlinuz-6.1-xanmod1"; NA_T_PURGE_KEEP=1 NA_REMOVE_XANMOD=1 RB optimize
check "пакеты сняты, а образ остался — код 1, метка на месте" "1 yes" "$rc $([[ -f "$STATE/xanmod.pkg" ]] && echo yes || echo no)"
rm -f "$S"/boot/vmlinuz-*xanmod*

echo "== 5c. \`su\` без «-»: sbin нет в PATH =="
install_all
rc=0; : > "$T/calls"; mkdir -p "$T/usrbin" "$T/sbinonly"; cp "$BIN/nft" "$T/sbinonly/nft"
for c in "$BIN"/*; do [[ "${c##*/}" == nft ]] || ln -sf "$c" "$T/usrbin/${c##*/}"; done
sed "s#for _p in /usr/local/sbin #for _p in $T/sbinonly /usr/local/sbin #; s#for _p in $S/usr/local/sbin #for _p in $T/sbinonly $S/usr/local/sbin #" "$T/scripts/lib/common.sh" > "$T/c" && cp "$T/scripts/lib/common.sh" "$T/c.keep" && cp "$T/c" "$T/scripts/lib/common.sh"
PATH="$T/usrbin:/usr/bin:/bin" "$WBASH" "$T/scripts/rollback.sh" protect > "$T/out" 2>&1 < /dev/null || rc=$?
cp "$T/c.keep" "$T/scripts/lib/common.sh"
check "nft найден в sbin и таблица удалена" yes "$(seen 'nft delete table inet na_filter')"

echo "== 6. локи: занятость до мутаций, порядок для all и тот же inode =="
for pair in 'protect protect' 'optimize optimize' 'all protect' 'all optimize'; do
    install_all
    read -r mode lock <<<"$pair"
    exec {held}>"$STATE/$lock.lock"
    flock -n "$held"
    inode="$(ls -id "$STATE/$lock.lock" | awk '{print $1}')"
    RB "$mode"
    check "$mode при занятом $lock: rc 1" 1 "$rc"
    check "$mode при занятом $lock: команд мутации нет" "" "$(cat "$T/calls")"
    check "$mode при занятом $lock: ошибка объясняет занятость" yes "$(seen "$lock занят" "$T/out")"
    kept "$mode при занятом $lock: protect.installed сохранён" "$STATE/protect.installed"
    kept "$mode при занятом $lock: optimize.installed сохранён" "$STATE/optimize.installed"
    if [[ "$mode $lock" == 'all protect' ]]; then
        gone "all: lock protect берётся прежде optimize" "$STATE/optimize.lock"
    fi
    if [[ "$mode $lock" == 'all optimize' ]]; then
        kept "all: protect.lock взят до отказа из-за optimize" "$STATE/protect.lock"
    fi
    exec {held}>&-
    RB "$mode"
    check "$mode после освобождения $lock: inode сохранён" "$inode" "$(ls -id "$STATE/$lock.lock" 2>/dev/null | awk '{print $1}' || true)"
done

# запасной таймер сейфти v4.0–v4.2 наследовал замок: `sleep` держал его весь SAFETY_DELAY
install_all
"$WBASH" -c 'exec 9>"$1"; flock -n 9; exec -a "sh -c sleep 60; na-fw-safety-revert" bash -c "sleep 60; :" 9>&9' _ "$STATE/protect.lock" & old=$!
sleep 0.5; echo "$old" > "$STATE/na-fw-safety.pid"
RB protect
check "замок держит старый сейфти-таймер — он снят, откат прошёл" 0 "$rc"
kill "$old" 2>/dev/null || true; wait "$old" 2>/dev/null || true

# …но если optimize занят, откат не начнётся — и сейфти гасить нельзя: правила остались бы неподтверждёнными навсегда
install_all
"$WBASH" -c 'exec 9>"$1"; flock -n 9; exec -a "sh -c sleep 60; na-fw-safety-revert" bash -c "sleep 60; :" 9>&9' _ "$STATE/protect.lock" & old=$!
sleep 0.5; echo "$old" > "$STATE/na-fw-safety.pid"; exec {held}>"$STATE/optimize.lock"; flock -n "$held"
RB all; exec {held}>&-
check "all при занятом optimize: отказ, а сейфти-таймер жив" "1 жив" "$rc $(kill -0 "$old" 2>/dev/null && echo жив || echo погашен)"
kill "$old" 2>/dev/null || true; wait "$old" 2>/dev/null || true

echo "== 7. сейфти: живой таймер, чужой PID и старый /tmp =="
install_all
sleep 30 & unrelated=$!
( exec -a na-fw-safety-revert sleep 30 ) & old_timer=$!
printf '%s\n' "$unrelated" > "$STATE/na-fw-safety.pid"
printf '%s\n' "$old_timer" > "$S/tmp/na-fw-safety.pid"
: > "$S/tmp/na-fw-safety.log"
RB protect
check "чужой PID в состоянии не получил сигнал" yes "$(kill -0 "$unrelated" 2>/dev/null && echo yes || echo no)"
check "живой таймер по PID из /tmp не получил сигнал" yes "$(kill -0 "$old_timer" 2>/dev/null && echo yes || echo no)"
kept "старый /tmp PID-файл не используется и остаётся" "$S/tmp/na-fw-safety.pid"
kept "старый /tmp лог остаётся" "$S/tmp/na-fw-safety.log"
gone "протухший PID-файл из состояния удалён" "$STATE/na-fw-safety.pid"
kill "$unrelated" "$old_timer" 2>/dev/null || true
wait "$unrelated" "$old_timer" 2>/dev/null || true
( exec -a na-fw-safety-revert sleep 30 ) & timer=$!
printf '%s\n' "$timer" > "$STATE/na-fw-safety.pid"
RB protect
check "проверенный PID живого таймера остановлен" no "$(kill -0 "$timer" 2>/dev/null && echo yes || echo no)"
kill "$timer" 2>/dev/null || true
wait "$timer" 2>/dev/null || true

echo "== 8. sysctl --system не оставляет форвардинг и conntrack заниженными =="
install_all
echo 1 > "$S/proc/sys/net/ipv4/ip_forward"
echo 400 > "$S/proc/sys/net/netfilter/nf_conntrack_max"
echo 100 > "$S/proc/sys/net/netfilter/nf_conntrack_count"
NA_T_SYSCTL_RESET=1 RB optimize
check "ip_forward восстановлен после --system" 1 "$(cat "$S/proc/sys/net/ipv4/ip_forward")"
check "предупреждение называет ip_forward и причину" yes "$(seen 'net.ipv4.ip_forward возвращён в 1: sysctl --system' "$T/out")"
check "nf_conntrack_max доведён до 2× счётчика после --system" 200 "$(cat "$S/proc/sys/net/netfilter/nf_conntrack_max")"
echo 0 > "$S/proc/sys/net/ipv4/ip_forward"
RB optimize
check "исходный ip_forward=0 сохраняется" 0 "$(cat "$S/proc/sys/net/ipv4/ip_forward")"
mkdir -p "$S/proc/sys/net/ipv6/conf/all"; echo 1 > "$S/proc/sys/net/ipv6/conf/all/forwarding"
NA_T_SYSCTL_RESET=1 RB optimize
check "форвардинг IPv6 — тоже" 1 "$(cat "$S/proc/sys/net/ipv6/conf/all/forwarding")"

echo "== 9. CrowdSec scope: оставить SSH, вернуть ручной или снять при purge =="
scope_fixture() {
    install_all
    : > "$S/etc/systemd/system/na-crowdsec-scope.service"
    : > "$CONF/na-crowdsec-scope.nft"
    printf 'nftables:\n  ipv4:\n    set-only: true\n    table: crowdsec\n  ipv6:\n    set-only: true\n    table: crowdsec6\n' \
        > "$S/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
}
scope_fixture
RB protect
kept "при сохранении CrowdSec наш scope-юнит остаётся" "$S/etc/systemd/system/na-crowdsec-scope.service"
kept "при сохранении CrowdSec его nft-файл остаётся" "$CONF/na-crowdsec-scope.nft"
check "при сохранении scope set-only остаётся true" yes "$(seen 'set-only: true' "$S/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml")"
check "при сохранении scope bouncer не останавливают" no "$(seen 'stop crowdsec-firewall-bouncer')"
check "команда возврата на все порты напечатана" yes "$(seen 'CROWDSEC_SCOPE=all' "$T/out")"
scope_fixture
: > "$STATE/crowdsec-legacy-scope.disabled"
NA_T_LEGACY=1 RB protect
gone "при возврате ручного scope наш юнит снят" "$S/etc/systemd/system/na-crowdsec-scope.service"
check "ручной scope включён" yes "$(seen 'enable crowdsec-nft-scope.service')"
check "ручной scope перезапущен" yes "$(seen 'restart crowdsec-nft-scope.service')"
# возврат ручного scope оборвался: нашего юнита уже нет, флаг остался, баунсер остановлен
install_all; : > "$STATE/crowdsec-legacy-scope.disabled"
NA_T_LEGACY=1 RB protect
check "повтор после обрыва: ручной scope и баунсер подняты" "yes yes" "$(seen 'restart crowdsec-nft-scope.service') $(seen 'start crowdsec-firewall-bouncer')"
gone "…флаг снят" "$STATE/crowdsec-legacy-scope.disabled"
install_all; : > "$STATE/crowdsec-legacy-scope.disabled"; NA_T_LEGACY=1 NA_T_LEGACY_FAIL=1 RB protect
check "ручной scope не поднялся: код 1, флаг остаётся для повтора" "1 yes" "$rc $([[ -f "$STATE/crowdsec-legacy-scope.disabled" ]] && echo yes || echo no)"
rm -f "$STATE/crowdsec-legacy-scope.disabled"
scope_fixture
printf 'table ip cs_custom {}\ntable ip6 cs_custom6 {}\n' > "$CONF/na-crowdsec-scope.nft"
NA_PURGE_CROWDSEC=1 RB protect
check "purge: удалены обе таблицы из scope-файла" yes/yes "$(seen 'nft delete table ip cs_custom')/$(seen 'nft delete table ip6 cs_custom6')"
gone "при purge наш scope-юнит снят" "$S/etc/systemd/system/na-crowdsec-scope.service"
gone "при purge наш scope-файл снят" "$CONF/na-crowdsec-scope.nft"
check "при purge bouncer не запускается заново" no "$(seen 'start crowdsec-firewall-bouncer')"
gone "при purge снят наш whitelist CrowdSec" "$S/etc/crowdsec/parsers/s02-enrich/na-whitelist.yaml"
gone "при purge снят наш источник журнала" "$S/etc/crowdsec/acquis.d/na-sshd.yaml"

echo "== 10. сводный код частичного отката при ошибках nft и APT =="
install_all; NA_T_NFT_STUCK="inet na_mss" RB optimize
kept "na_mss не удалилась — файл остаётся, повтор попробует снова" "$CONF/na_mss.nft"
for table in na_filter na_ctguard na_mss; do
    install_all
    NA_T_NFT_STUCK="inet $table" RB all
    check "$table осталась: код 1" 1 "$rc"
    check "$table осталась: ошибка напечатана" yes "$(seen "Таблица inet $table осталась" "$T/out")"
    gone "$table осталась: очистка всё равно дошла до CLI" "$S/usr/local/sbin/na-diagnose"
done
install_all
NA_T_NFT_DENIED=1 RB protect
check "нет доступа к nft: проверка не объявлена успехом" 1 "$rc"
check "нет доступа к nft: причина видна" yes "$(seen 'Не удалось проверить удаление таблицы inet na_filter' "$T/out")"
install_all
printf 'crowdsec installed\ncrowdsec-firewall-bouncer-nftables installed\n' > "$S/packages"
NA_PURGE_CROWDSEC=1 NA_T_PURGE_FAIL=1 RB all
check "CrowdSec остался после неудачного purge: код 1" 1 "$rc"
check "CrowdSec остался: нет сообщения об успешном удалении" no "$(seen 'CrowdSec удалён' "$T/out")"
gone "CrowdSec остался: очистка всё равно дошла до CLI" "$S/usr/local/sbin/na-diagnose"
NA_PURGE_CROWDSEC=1 RB protect
check "при фактически пустой базе CrowdSec удалён" yes "$(seen 'CrowdSec удалён' "$T/out")"
NA_PURGE_CROWDSEC=1 NA_T_PURGE_FAIL=1 RB protect
check "при ошибке purge уже отсутствующих пакетов rc 0" 0 "$rc"

echo "== 11. zram: старый ExecStop и несколько активных устройств =="
install_all
printf '%s\n' '/dev/zram0 partition 200 1 100' '/dev/zram1 partition 200 1 100' >> "$S/proc/swaps"
RB optimize
check "старый zram с двумя устройствами: disable без --now" yes "$(seen 'systemctl disable na-zram.service')"
check "старый zram с двумя устройствами: stop не вызывается" no "$(seen 'systemctl disable --now na-zram.service')"
check "старый zram: предупреждение о свопе до ребута" yes "$(seen 'своп остаётся до ребута' "$T/out")"
install_all; echo '/dev/zram0 partition 200 1 100' >> "$S/proc/swaps"
RB optimize
check "старый юнит и единственный zram (может быть чужим) — тоже без остановки" no "$(seen 'systemctl disable --now na-zram.service')"
install_all; printf '%s\n' '/dev/zram0 partition 200 1 100' '/dev/zram1 partition 200 1 100' >> "$S/proc/swaps"
# юнит — такой, как его пишет optimize 4.4
sed -n "/^ExecSt.*na-zram-setup/p" "$REPO_ROOT/scripts/optimize.sh" > "$S/etc/systemd/system/na-zram.service"
RB optimize
check "новый zram с двумя устройствами: disable --now" yes "$(seen 'systemctl disable --now na-zram.service')"

echo "== 12. PAM: по метке владения и без установленного optimize =="
install_all
line='session required pam_limits.so'
printf '%s\n' "$line" > "$S/etc/pam.d/common-session-noninteractive"
printf '%s\n' "$S/etc/pam.d/common-session-noninteractive" > "$STATE/pam-limits.added"
NA_T_KILL=1 RB optimize
check "контроль: откат оборван на середине, маркер ещё на месте" "137 yes" "$rc $([[ -f "$STATE/optimize.installed" ]] && echo yes || echo no)"
RB optimize
check "PAM: чужая строка сохраняется — и при повторе оборванного отката" yes "$(seen "$line" "$S/etc/pam.d/common-session")"
check "PAM: своя строка убрана" no "$(seen "$line" "$S/etc/pam.d/common-session-noninteractive")"
RB optimize
check "PAM: без optimize и учёта чужая строка сохраняется" yes "$(seen "$line" "$S/etc/pam.d/common-session")"
install_all; : > "$STATE/pam-limits.added"   # строка стояла в обоих файлах до нас — учёт пуст
RB optimize
check "PAM: пустой учёт — ни одной строки не трогаем" yes "$(seen "$line" "$S/etc/pam.d/common-session")"
gone "PAM: учёт снят вместе с маркером" "$STATE/pam-limits.added"

echo "== 13. NIC, governor: восстановление из снимков =="
install_all
mkdir -p "$S/sys/class/net/eth-example"
for cpu in cpu0 cpu1; do
    mkdir -p "$S/sys/devices/system/cpu/$cpu/cpufreq"
    echo performance > "$S/sys/devices/system/cpu/$cpu/cpufreq/scaling_governor"
done
printf 'nic\teth-example\ntxqueuelen\t1000\ntcp-segmentation-offload\toff\ngeneric-segmentation-offload\ton\ngeneric-receive-offload\toff\nlarge-receive-offload\ton\nscatter-gather\ton\n' \
    > "$STATE/nic-orig.tsv"
echo schedutil > "$STATE/governor.orig"
: > "$S/usr/local/sbin/na-nic-setup"
RB optimize
check "txqueuelen возвращён из снимка" yes "$(seen 'ip link set dev eth-example txqueuelen 1000')"
# LRO «on» из снимка не навязываем: при форвардинге ядро держит его выключенным само
check "sg восстановлен перед tso/gso/gro, lro on не трогаем" $'ethtool -K eth-example sg on\nethtool -K eth-example tso off\nethtool -K eth-example gso on\nethtool -K eth-example gro off' "$(awk '/^ethtool -K/' "$T/calls")"
check "команды изменения колец нет" no "$(seen 'ethtool -G')"
check "кольца остаются до ребута" yes "$(seen 'кольца — до ребута' "$T/out")"
for cpu in cpu0 cpu1; do
    check "$cpu: governor восстановлен" schedutil "$(cat "$S/sys/devices/system/cpu/$cpu/cpufreq/scaling_governor")"
done
gone "снят na-nic-setup" "$S/usr/local/sbin/na-nic-setup"
gone "снят снимок NIC" "$STATE/nic-orig.tsv"
gone "снят снимок governor" "$STATE/governor.orig"
RB optimize
check "без снимка NIC: до ребута" yes "$(seen 'NIC — до ребута (снимка нет)' "$T/out")"
check "без снимка governor: до ребута" yes "$(seen 'governor — до ребута (снимка нет)' "$T/out")"

# Realtek: TSO/SG «on» в снимке — выбор ядра 6.13+, с ними карта и зависает. Правило udev остаётся,
# пока стоит XanMod: без него первый же ребут после отката вернул бы TSO.
install_all
mkdir -p "$S/sys/class/net/eth-example/device" "$S/etc/udev/rules.d"
ln -sfn ../../bus/pci/drivers/r8169 "$S/sys/class/net/eth-example/device/driver"
printf 'nic\teth-example\ntcp-segmentation-offload\ton\ngeneric-receive-offload\toff\nscatter-gather\ton\n' > "$STATE/nic-orig.tsv"
: > "$S/etc/udev/rules.d/95-na-r8169.rules"; touch "$S/boot/vmlinuz-6.18.69-x64v3-xanmod2"
RB optimize
check "r8169: TSO/SG из снимка не включаются, остальное возвращается" "ethtool -K eth-example gro off" "$(awk '/^ethtool -K/' "$T/calls")"
kept "r8169: правило udev оставлено вместе с ядром XanMod" "$S/etc/udev/rules.d/95-na-r8169.rules"
check "…и сказано почему" yes "$(seen 'пока стоит ядро XanMod' "$T/out")"
rm -f "$S/boot/vmlinuz-6.18.69-x64v3-xanmod2"; RB optimize
gone "ядра XanMod нет — правило снято" "$S/etc/udev/rules.d/95-na-r8169.rules"

echo "== 14. swapfile: активный, неактивный и чужой =="
swap_fixture() {
    install_all
    : > "$S/swapfile"; : > "$STATE/swapfile.created"
    printf '  %s none swap sw 0 0\n%s.other none swap sw 0 0\n' "$S/swapfile" "$S/swapfile" > "$S/etc/fstab"
}
swap_fixture
RB optimize
gone "свой выключенный swapfile удалён" "$S/swapfile"
gone "метка выключенного swapfile снята" "$STATE/swapfile.created"
check "fstab: удалено только совпадающее первое поле" "$S/swapfile.other none swap sw 0 0" "$(cat "$S/etc/fstab")"
check "для выключенного swapfile swapoff не нужен" no "$(seen 'swapoff ')"
swap_fixture
printf '%s file 100 1 -2\n' "$S/swapfile" >> "$S/proc/swaps"
RB optimize
kept "при отказе swapoff активный файл остаётся" "$S/swapfile"
kept "при отказе swapoff метка остаётся" "$STATE/swapfile.created"
NA_T_SWAPOFF_RC=0 RB optimize
gone "свой активный swapfile удалён после swapoff" "$S/swapfile"
swap_fixture
rm -f "$STATE/swapfile.created"
RB optimize
kept "чужой swapfile остаётся" "$S/swapfile"

echo "== 15. PSI: drop-in и отдельный токен старой установки =="
install_all
: > "$S/etc/default/grub.d/99-na-psi.cfg"
printf 'GRUB_CMDLINE_LINUX_DEFAULT="other=psi=1 quiet"\n' > "$S/etc/default/grub"
RB optimize
gone "PSI: drop-in снят" "$S/etc/default/grub.d/99-na-psi.cfg"
check "PSI: update-grub после drop-in" yes "$(seen update-grub)"
printf 'psi=1\n' > "$STATE/optimize.installed"
printf 'GRUB_CMDLINE_LINUX_DEFAULT="psi=1 other=psi=1 quiet psi=1" # keep\n' > "$S/etc/default/grub"
RB optimize
check "PSI: удалены только отдельные токены psi=1" \
    'GRUB_CMDLINE_LINUX_DEFAULT="other=psi=1 quiet" # keep' "$(cat "$S/etc/default/grub")"
check "PSI: update-grub после удаления токена" yes "$(seen update-grub)"

echo
echo "  прогон: $PASS ok, $FAIL fail"
if [[ "$FAIL" -ne 0 ]]; then echo "ROLLBACK-UNIT: FAIL"; exit 1; fi
echo "ROLLBACK-UNIT: OK (полнота, порядок, идемпотентность, чужое не тронуто)"
