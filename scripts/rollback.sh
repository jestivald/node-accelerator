#!/usr/bin/env bash
#
# rollback.sh — откат optimize / protect.
# Бэкапы оригиналов остаются в /var/backups/node-accelerator/.
#
# ENV:
#   NA_REMOVE_XANMOD=1   попытаться удалить пакет XanMod (только если сейчас грузимся НЕ с него)
#   NA_PURGE_CROWDSEC=1  удалить CrowdSec и bouncer (по умолчанию оставляем — это отдельный IPS)

set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"

require_root
WHAT="${1:-all}"

# Удаление могло завершиться ошибкой и оставить живые правила. Запоминаем
# отказ для итогового кода, чтобы всё равно снять остальные артефакты.
rollback_rc=0
remove_nft_table() {
    local listed
    command -v nft >/dev/null 2>&1 || return 0
    nft delete table "$1" "$2" 2>/dev/null || true
    if listed="$(LC_ALL=C nft list table "$1" "$2" 2>&1)"; then
        err "Таблица $1 $2 осталась после отката"
    elif [[ "$listed" != *"No such file or directory"* ]]; then
        err "Не удалось проверить удаление таблицы $1 $2"
    else
        return 0
    fi
    rollback_rc=1
    return 1
}

# stock_kernel — старшее штатное ядро в /boot: его выберет GRUB, когда уйдёт «XanMod первым» или сам
# XanMod. stock_ready — оно поднимется: initrd на диске есть и цел (раньше хватало любого ядра с любым файлом
# initrd — даже пустым, а грузилось старшее). То, что это ядро работает сейчас, о файле на диске не говорит.
stock_kernel() {
    local f
    for f in /boot/vmlinuz-*; do
        [[ -f "$f" && "$f" != *xanmod* && "$f" != *.old ]] && echo "${f##*/vmlinuz-}"
    done | sort -V | tail -n 1
}
stock_ready() { [[ -n "$1" ]] && initrd_ok "$1"; }
# regrub <зачем> — пересобрать меню. Не вышло — код 1 и отметка: повторный откат попробует снова, а не решит, что
# пересобирать нечего (наш drop-in уже удалён, а в grub.cfg — прежнее)
regrub() {
    if update-grub >/dev/null 2>&1; then rm -f "$STATE_DIR/grub.dirty"; return 0; fi
    mkdir -p "$STATE_DIR"; echo "$1" > "$STATE_DIR/grub.dirty"
    err "меню GRUB не пересобралось ($1) — загрузится прежний пункт: разберись с update-grub и повтори откат"
    rollback_rc=1
}

rollback_xanmod() {
    local pkg running stock installed
    local -a packages=()
    pkg="$(cat "$STATE_DIR/xanmod.pkg")"
    running="$(uname -r)"
    if [[ "${NA_REMOVE_XANMOD:-0}" != 1 ]]; then
        warn "XanMod ($pkg) оставлен. Для удаления со стокового ядра запусти NA_REMOVE_XANMOD=1 rollback optimize."
        return 0
    fi
    # Purge метапакета оставлял само ядро. Перед снятием всех образов проверяем,
    # что текущее ядро стоковое и после ребута останется ядро с initrd.
    if [[ "$running" == *xanmod* ]]; then
        err "XanMod оставлен: сейчас загружено ядро $running. Сначала загрузись со стокового ядра."
        rollback_rc=1
        return
    fi
    stock="$(stock_kernel)"
    if ! stock_ready "$stock"; then
        err "XanMod оставлен: в /boot нет стокового ядра с годным initrd${stock:+ (старшее — $stock, загрузилось бы оно; update-initramfs -c -k $stock)}."
        rollback_rc=1
        return
    fi
    if ! installed="$(dpkg-query -W -f='${binary:Package} ${db:Status-Status}\n' 2>/dev/null)"; then
        err "XanMod оставлен: не удалось прочитать список установленных пакетов."
        rollback_rc=1
        return
    fi
    # и недонастроенные: образ от оборванной установки лежит в /boot и первым в меню
    mapfile -t packages < <(awk '$2 != "not-installed" && $2 != "config-files" && $1 ~ /^linux-(image|headers)-.*xanmod/ { print $1 }' <<<"$installed")
    # метапакета уже нет — apt отверг бы весь список, и ядро осталось бы
    [[ "$pkg" =~ ^linux-xanmod[-a-z0-9.+]+$ ]] && pkg_ok "$pkg" && packages+=("$pkg")
    if (( ${#packages[@]} )); then
        info "Удаляю XanMod: ${packages[*]}"
        if ! na_apt purge -y -qq "${packages[@]}" >/dev/null 2>&1; then
            err "Не удалось удалить XanMod, источник обновлений и метка сохранены."
            rollback_rc=1
            return
        fi
        regrub "после удаления XanMod"
    fi
    if compgen -G '/boot/vmlinuz-*xanmod*' >/dev/null; then
        err "пакеты XanMod сняты, а образ в /boot остался ($(ls /boot/vmlinuz-*xanmod* | paste -sd' ' -)) — он может загрузиться первым: удали его и сделай update-grub"
        rollback_rc=1
        return
    fi
    rm -f /etc/apt/sources.list.d/xanmod*.list /etc/apt/keyrings/xanmod-archive-keyring.gpg "$STATE_DIR/xanmod.pkg"
    na_apt update -qq 2>/dev/null || true
}

rollback_optimize() {
    title "Откат: ⚡ optimize"
    rm -f /etc/sysctl.d/99-node-accelerator.conf /etc/sysctl.d/99-node-accelerator-conntrack.conf
    rm -f /etc/modules-load.d/na-bbr.conf /etc/modules-load.d/na-conntrack.conf
    rm -f /etc/systemd/system.conf.d/na-limits.conf /etc/systemd/user.conf.d/na-limits.conf
    # journald: имя drop-in'а до v4.2 — na-size.conf, с v4.2 — 10-na-size.conf
    rm -f /etc/systemd/journald.conf.d/10-na-size.conf /etc/systemd/journald.conf.d/na-size.conf
    sed -i '/# === node-accelerator ===/,/# === \/node-accelerator ===/d' /etc/security/limits.conf 2>/dev/null || true

    # Старый откат вырезал и строки оператора. Берём только файлы, в которые строку добавил optimize по учёту
    # (v4.4+). Учёта нет — установка старая, и чья строка, неизвестно: оставляем, вреда от неё нет.
    local pam
    local -a pam_files=()
    if [[ -f "$STATE_DIR/pam-limits.added" ]]; then
        mapfile -t pam_files < "$STATE_DIR/pam-limits.added"
    elif [[ -f "$STATE_DIR/optimize.installed" ]] && grep -qs '^session required pam_limits.so$' /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive; then
        info "строка «session required pam_limits.so» в /etc/pam.d/common-session* оставлена: установка до v4.4, чья она — неизвестно"
    fi
    for pam in "${pam_files[@]}"; do
        case "$pam" in /etc/pam.d/common-session|/etc/pam.d/common-session-noninteractive) ;; *) continue ;; esac
        [[ -f "$pam" ]] && sed -i '/^session required pam_limits.so$/d' "$pam" 2>/dev/null || true
    done

    # ExecStop старого na-zram (до v4.4) снимал все zram, включая своп оператора, а чей он, старый
    # юнит не знает: при любом активном zram только убираем его из автозагрузки.
    local svc
    for svc in na-rps na-nic-tune na-cpu-perf na-thp-off na-zram na-mss-clamp; do
        if [[ "$svc" == na-zram && -f /etc/systemd/system/na-zram.service ]] \
           && ! grep -qF 'na-zram-setup stop' /etc/systemd/system/na-zram.service \
           && awk '$1 ~ /^\/dev\/zram[0-9]+$/ { n++ } END { exit !(n > 0) }' /proc/swaps 2>/dev/null; then
            systemctl disable "$svc.service" >/dev/null 2>&1 || true
            warn "Старый na-zram: его остановка сняла бы любой zram, в том числе чужой, — своп остаётся до ребута."
        else
            systemctl disable --now "$svc.service" >/dev/null 2>&1 || true
        fi
        rm -f "/etc/systemd/system/$svc.service"
    done
    rm -f /usr/local/sbin/na-rps-setup /usr/local/sbin/na-zram-setup /usr/local/sbin/na-nic-setup

    # Ротация логов: свой таймер и своя станса. Уже сжатые/повёрнутые файлы не трогаем —
    # это данные оператора, а не наш артефакт.
    systemctl disable --now na-logrotate.timer   >/dev/null 2>&1 || true
    systemctl disable --now na-logrotate.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/na-logrotate.timer /etc/systemd/system/na-logrotate.service \
          /etc/systemd/system/logrotate.service.d/50-na-node-logs.conf
    rmdir /etc/systemd/system/logrotate.service.d 2>/dev/null || true
    rm -f /etc/logrotate.d/na-node-logs

    # swapoff возвращает ошибку для уже выключенного файла, хотя его можно
    # удалить. Сохраняем метку при сбое, чтобы следующий откат мог повторить шаг.
    if [[ -f "$STATE_DIR/swapfile.created" ]]; then
        local swaps
        if ! swaps="$(cat /proc/swaps 2>/dev/null)" || { awk '$1 == "/swapfile" { found=1 } END { exit !found }' <<<"$swaps" \
             && ! swapoff /swapfile 2>/dev/null; }; then
            warn "/swapfile не снят. Проверь /proc/swaps и освободи память перед swapoff."
        elif { [[ ! -e /etc/fstab ]] || sed -i '\#^[[:blank:]]*/swapfile\([[:space:]]\|$\)#d' /etc/fstab; } \
             && rm -f /swapfile; then
            rm -f "$STATE_DIR/swapfile.created"
            ok "/swapfile снят и удалён (запись из fstab убрана)"
        else
            err "Не удалось убрать /swapfile или его запись из /etc/fstab"
            rollback_rc=1
        fi
    fi
    # MSS clamp ставился не всем: проверка на хосте, где nft не разрешён, краснила бы любой откат
    if [[ -f "$CONF_DIR/na_mss.nft" ]] || nft list table inet na_mss >/dev/null 2>&1; then
        if remove_nft_table inet na_mss; then rm -f "$CONF_DIR/na_mss.nft"; fi
    fi

    systemctl daemon-reload

    # ── Runtime без ребута ───────────────────────────────────────────────────
    # Удалить файлы мало: `sysctl --system` вернёт только ключи, которые задаёт другой
    # файл, а остальные держат наши значения до перезагрузки; маски очередей и THP тоже.
    # Возвращаем то, что было ДО первого применения (снимки optimize v4.2+), затем
    # `sysctl --system` — чужие файлы по-прежнему главнее снимка.
    local rt="" n line k v p forward4 forward6 ct_max ct_count
    forward4="$(sysctl -n net.ipv4.ip_forward 2>/dev/null)"
    forward6="$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null)"
    if [[ -s "$STATE_DIR/sysctl.orig" ]]; then
        n=0
        while IFS= read -r line; do
            k="${line%%$'\t'*}"; v="${line#*$'\t'}"
            [[ "$k" =~ ^[a-z0-9_.-]+$ ]] || continue
            # Форвардинг НЕ возвращаем: снимок снят до Docker (штатный порядок раскатки), там
            # 0, а `conf.all.forwarding=0` выключил бы его на всех интерфейсах — bridge-
            # контейнеры (Caddy панели, второй тенант) потеряли бы сеть до рестарта Docker.
            case "$k" in
                net.ipv4.ip_forward|net.ipv4.conf.*.forwarding|net.ipv6.conf.*.forwarding) continue ;;
            esac
            # потолок conntrack ниже текущего числа записей — «table full», дроп новых соединений
            if [[ "$k" == net.netfilter.nf_conntrack_max && "$v" =~ ^[0-9]+$ ]]; then
                local cnt; cnt="$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)"
                [[ "$cnt" =~ ^[0-9]+$ ]] && (( v < cnt * 2 )) && v=$(( cnt * 2 ))
            fi
            p="/proc/sys/${k//.//}"
            [[ -w "$p" ]] || continue
            printf '%s\n' "$v" > "$p" 2>/dev/null && n=$((n+1))
        done < "$STATE_DIR/sysctl.orig"
        rt+="sysctl — $n ключ(ей) возвращены к значениям до первого прогона; "
    else
        rt+="sysctl — снимка нет (optimize ставился до v4.2): ключи, которых не задаёт другой файл, держат наши значения до ребута; "
    fi
    sysctl --system >/dev/null 2>&1 || true
    # Чужие drop-in действуют уже после снимка: они могли выключить транзит
    # Docker/relay или поставить потолок conntrack ниже рабочего объёма.
    for k in net.ipv4.ip_forward net.ipv6.conf.all.forwarding; do
        v="$forward4"; [[ "$k" == net.ipv6.* ]] && v="$forward6"
        [[ "$v" == 1 && "$(sysctl -n "$k" 2>/dev/null)" == 0 ]] || continue
        if sysctl -q -w "$k=1" 2>/dev/null; then
            warn "$k возвращён в 1: sysctl --system отключил форвардинг под живым трафиком."
        else
            err "Не удалось восстановить $k=1"
            rollback_rc=1
        fi
    done
    ct_count="$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null)"
    ct_max="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null)"
    if [[ "$ct_count" =~ ^[0-9]+$ && "$ct_max" =~ ^[0-9]+$ ]] && (( ct_max < ct_count * 2 )); then
        if ! sysctl -q -w "net.netfilter.nf_conntrack_max=$(( ct_count * 2 ))" 2>/dev/null; then
            err "Не удалось поднять net.netfilter.nf_conntrack_max до 2× текущего счётчика"
            rollback_rc=1
        fi
    fi
    systemctl restart systemd-journald 2>/dev/null || true

    if [[ -s "$STATE_DIR/rps-orig.tsv" ]]; then
        while IFS=$'\t' read -r p v; do
            [[ "$p" == /sys/class/net/*/queues/* && -e "$p" ]] || continue
            printf '%s\n' "$v" > "$p" 2>/dev/null || true
        done < "$STATE_DIR/rps-orig.tsv"
        rt+="маски RPS/XPS — из снимка; "
    else
        # RPS включал тулкит, дефолт ядра — 0; раскладку XPS драйвер восстановит на ребуте
        local nic; nic="$(awk -F= '/^nic=/{print $2; exit}' "$STATE_DIR/optimize.installed" 2>/dev/null)"
        if [[ -n "$nic" && "$nic" != none && -d "/sys/class/net/$nic" ]]; then
            for p in /sys/class/net/"$nic"/queues/rx-*/rps_cpus; do
                [[ -e "$p" ]] && { printf '0\n' > "$p" 2>/dev/null || true; }
            done
        fi
        rt+="RPS выключен (снимка масок нет), XPS — к раскладке драйвера после ребута; "
    fi
    if [[ -s "$STATE_DIR/thp.orig" ]]; then
        while IFS=$'\t' read -r k v; do
            [[ "$k" == enabled || "$k" == defrag ]] || continue
            printf '%s\n' "$v" > "/sys/kernel/mm/transparent_hugepage/$k" 2>/dev/null || true
        done < "$STATE_DIR/thp.orig"
        rt+="THP — из снимка; "
    else
        rt+="THP — never до ребута (снимка нет); "
    fi
    if [[ -f "$STATE_DIR/journald.persistent" ]]; then
        info "журнал остаётся постоянным: /var/log/journal создал optimize, в нём история (удалить: rm -rf /var/log/journal — история пропадёт)"
    fi
    # logrotate.ceded/owned — учёт «какие маски чьи» для diagnose; без нашей станцы и
    # таймера он описывает то, чего уже нет, и diagnose после отката рапортует чужие стансы
    # как «отданные тулкиту».
    rm -f "$STATE_DIR/sysctl.orig" "$STATE_DIR/rps-orig.tsv" "$STATE_DIR/thp.orig" \
          "$STATE_DIR/reserved-ports.na" "$STATE_DIR/journald.persistent" \
          "$STATE_DIR/logrotate.ceded" "$STATE_DIR/logrotate.owned"

    # Без восстановления снимка старые offload и governor жили до ребута,
    # хотя юниты уже сняты. Изменение колец сбрасывает линк, их оставляем.
    local nic_snap="$STATE_DIR/nic-orig.tsv" nic_restore nic_drv feature flag
    if [[ -s "$nic_snap" ]]; then
        nic_restore="$(awk -F '\t' '$1 == "nic" { print $2; exit }' "$nic_snap")"
        if [[ -n "$nic_restore" && -d "/sys/class/net/$nic_restore" ]]; then
            nic_drv="$(readlink "/sys/class/net/$nic_restore/device/driver" 2>/dev/null)"; nic_drv="${nic_drv##*/}"
            v="$(awk -F '\t' '$1 == "txqueuelen" { print $2; exit }' "$nic_snap")"
            if [[ "$v" =~ ^[0-9]+$ ]]; then
                ip link set dev "$nic_restore" txqueuelen "$v" 2>/dev/null || warn "$nic_restore: не восстановлен txqueuelen — до ребута"
            fi
            for feature in scatter-gather tcp-segmentation-offload generic-segmentation-offload generic-receive-offload large-receive-offload; do
                case "$feature" in
                    scatter-gather) flag=sg ;;
                    tcp-segmentation-offload) flag=tso ;;
                    generic-segmentation-offload) flag=gso ;;
                    generic-receive-offload) flag=gro ;;
                    large-receive-offload) flag=lro ;;
                esac
                v="$(awk -F '\t' -v k="$feature" '$1 == k { print $2; exit }' "$nic_snap")"
                [[ "$v" == on || "$v" == off ]] || continue
                # r8169: включённые TSO/SG в снимке — выбор ядра 6.13+, с ними карта и зависает
                [[ "$nic_drv" == r8169 && "$v" == on && ( "$flag" == tso || "$flag" == sg ) ]] && continue
                # LRO при форвардинге ядро держит выключенным само — не навязываем до ребута
                [[ "$flag" == lro && "$v" == on ]] && continue
                ethtool -K "$nic_restore" "$flag" "$v" 2>/dev/null || warn "$nic_restore: не восстановлен $flag — до ребута"
            done
        else
            warn "NIC из снимка не найден — настройки до ребута."
        fi
        rt+="кольца — до ребута; "
    else
        rt+="NIC — до ребута (снимка нет); "
    fi
    if [[ -s "$STATE_DIR/governor.orig" ]]; then
        v="$(cat "$STATE_DIR/governor.orig")"
        for p in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
            [[ -f "$p" ]] || continue
            { printf '%s\n' "$v" > "$p"; } 2>/dev/null || warn "Не восстановлен $p — до ребута"
        done
    else
        rt+="governor — до ребута (снимка нет); "
    fi
    rm -f "$nic_snap" "$STATE_DIR/governor.orig"

    # «XanMod первым» — наш drop-in: без него первым в меню снова ядро со старшим номером. Меню
    # пересобираем один раз: если ниже снимается ещё и psi, это сделает он.
    # Оно должно подняться: штатное ядро без годного initrd увело бы ноду в никуда на первом же ребуте.
    local stock; stock="$(stock_kernel)"
    if [[ -f /etc/default/grub.d/98-na-xanmod.cfg ]]; then
        if [[ -n "$stock" ]] && ! stock_ready "$stock"; then
            err "Оставлен /etc/default/grub.d/98-na-xanmod.cfg: без него загрузится штатное $stock, а годного initrd у него нет (update-initramfs -c -k $stock и повторить откат)"
            rollback_rc=1
        else
            rm -f /etc/default/grub.d/98-na-xanmod.cfg
            [[ -f /etc/default/grub.d/99-na-psi.cfg ]] || regrub "после снятия 98-na-xanmod.cfg"
            rt+="порядок ядер в GRUB — снова по номеру версии${stock:+ (штатное — $stock)}; "
        fi
    fi

    # psi=1 в GRUB_CMDLINE_LINUX_DEFAULT принадлежит нам только по старой метке, а после обновления с
    # v4.3 на облачном образе есть и он, и drop-in — снимаем оба.
    # Замена подстроки ломала соседний параметр вроде other=psi=1.
    if [[ -f /etc/default/grub.d/99-na-psi.cfg ]]; then
        if rm -f /etc/default/grub.d/99-na-psi.cfg; then
            regrub "после снятия 99-na-psi.cfg"
        fi
    fi
    if [[ -f /etc/default/grub ]] \
       && grep -qx 'psi=1' "$STATE_DIR/optimize.installed" 2>/dev/null \
       && grep -qE "^[[:blank:]]*GRUB_CMDLINE_LINUX_DEFAULT=[\"']([^\"']*[[:blank:]])?psi=1([[:blank:]]|[\"'])" /etc/default/grub; then
        if sed -i -E "/^[[:blank:]]*GRUB_CMDLINE_LINUX_DEFAULT=[\"']/{
            :psi
            s/^([[:blank:]]*GRUB_CMDLINE_LINUX_DEFAULT=[\"'])psi=1[[:blank:]]+/\1/
            t psi
            s/^([[:blank:]]*GRUB_CMDLINE_LINUX_DEFAULT=[\"'])psi=1([\"'])/\1\2/
            s/^([[:blank:]]*GRUB_CMDLINE_LINUX_DEFAULT=[\"'][^\"']*)[[:blank:]]+psi=1([[:blank:]]|[\"'])/\1\2/
            t psi
        }" /etc/default/grub 2>/dev/null; then
            regrub "после удаления psi=1"
            info "psi=1 убран из GRUB_CMDLINE_LINUX_DEFAULT (/proc/pressure исчезнет после reboot)"
        else
            warn "не смог убрать psi=1 из /etc/default/grub — проверь вручную"
        fi
    fi

    if [[ -f "$STATE_DIR/xanmod.pkg" ]]; then rollback_xanmod; fi
    # Realtek: ядро XanMod само включает TSO/SG, и без правила карта зависла бы после первого же ребута.
    # Уходит вместе с ядром.
    local r8169_rule=/etc/udev/rules.d/95-na-r8169.rules
    if [[ -f "$r8169_rule" ]]; then
        if compgen -G '/boot/vmlinuz-*xanmod*' >/dev/null; then
            info "оставлено $r8169_rule: пока стоит ядро XanMod, без него карта Realtek r8169 может зависнуть (снимется вместе с ядром)"
        else
            rm -f "$r8169_rule"
            [[ -n "$stock" ]] && ver_ge "${stock%%[!0-9.]*}" 6.13 \
                && warn "Realtek r8169: штатное $stock тоже включает TSO само. Начнёт зависать передача (NETDEV WATCHDOG) — ethtool -K <карта> tso off sg off"
        fi
    fi
    # «НЕ ПЕРЕЗАГРУЖАЙСЯ» жило в маркере, который сейчас уйдёт, а негодное ядро остаётся первым в меню
    local risk; risk="$(sed -n 's/^reboot_risk=//p' "$STATE_DIR/optimize.installed" 2>/dev/null | head -n 1)"
    [[ -n "$risk" ]] || risk="$(cat "$STATE_DIR/xanmod.risk" 2>/dev/null)"
    if [[ -n "$risk" && "$(uname -r)" != *xanmod* ]] && compgen -G '/boot/vmlinuz-*xanmod*' >/dev/null; then
        echo "$risk" > "$STATE_DIR/xanmod.risk"   # маркер уходит, а повторный откат обязан сказать то же
        err "НЕ ПЕРЕЗАГРУЖАЙСЯ: ядро XanMod осталось и к загрузке не готово ($risk). Снять его: NA_REMOVE_XANMOD=1 rollback optimize"
        rollback_rc=1
    else rm -f "$STATE_DIR/xanmod.risk"; fi
    [[ ! -f "$STATE_DIR/grub.dirty" ]] || regrub "$(cat "$STATE_DIR/grub.dirty")"
    # учёт PAM — вместе с маркером: прерванный откат без него принял бы установку за старую
    rm -f "$STATE_DIR/optimize.installed" "$STATE_DIR/pam-limits.added" "$CONF_DIR/optimize.conf"
    info "Runtime после отката optimize: ${rt%; }. Лимиты nofile для сервисов, qdisc на карте и ip_forward — после ребута; XanMod — по флагу; доустановленные пакеты (irqbalance, ethtool, logrotate) остаются"
}

rollback_protect() {
    title "Откат: 🛡 protect"
    systemctl stop na-fw-safety.timer na-fw-safety-guard.service 2>/dev/null || true
    systemctl disable na-fw-safety.timer na-fw-safety-guard.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/na-fw-safety.timer /etc/systemd/system/na-fw-safety.service \
          /etc/systemd/system/na-fw-safety-guard.service
    rm -rf /run/systemd/system/na-fw-safety.timer.d
    systemctl reset-failed na-fw-safety.service na-fw-safety-guard.service 2>/dev/null || true
    local safety_pid
    if safety_pid="$(na_safety_pid "$STATE_DIR/na-fw-safety.pid")"; then
        kill "$safety_pid" 2>/dev/null || true
    fi
    rm -f "$STATE_DIR/na-fw-safety.pid" "$STATE_DIR/na-fw-safety.log" "$STATE_DIR/safety.pending" \
          "$STATE_DIR/safety.confirmed" "$STATE_DIR/safety.firing"

    # v3.0 модули: fleet-sync / blocklists / ctguard — снимаем таймеры/сервисы
    # Таймер — ПЕРВЫМ: снятый раньше сервис он успевает запустить заново (OnUnitActiveSec),
    # и свежий прогон fleet-sync/blocklist/ctguard вернёт наборы в таблицу, которую мы
    # удаляем строкой ниже, а юнит-файл удалится из-под только что стартовавшего сервиса.
    for unit in na-firewall na-fleet-sync na-blocklist na-ctguard; do
        systemctl disable --now "$unit.timer"   >/dev/null 2>&1 || true
        systemctl disable --now "$unit.service" >/dev/null 2>&1 || true
        rm -f "/etc/systemd/system/$unit.service" "/etc/systemd/system/$unit.timer"
    done
    systemctl daemon-reload

    # удаляем ТОЛЬКО свои таблицы — CrowdSec/Docker не трогаем
    local tables_removed=1
    remove_nft_table inet na_filter || tables_removed=0
    remove_nft_table inet na_ctguard || tables_removed=0
    # + отвергнутый ruleset и недописанные кандидаты (protect v4.1.3+ генерирует рядом и
    # переименовывает в na_filter.nft только после успешного nft -f)
    rm -f "$CONF_DIR/na_filter.nft" "$CONF_DIR/na_filter.nft.rejected" "$CONF_DIR"/.na_filter.nft.*
    rm -f /usr/local/sbin/na-fw-status /usr/local/sbin/na-fw-top-talkers /usr/local/sbin/na-fw \
          /usr/local/sbin/na-fleet-sync /usr/local/sbin/na-blocklist-update /usr/local/sbin/na-ctguard \
          /usr/local/sbin/na-fw-safety-revert /usr/local/sbin/na-fw-safety-guard
    rm -f "$STATE_DIR"/.bans.* 2>/dev/null || true
    [[ -d "$CONF_DIR/na_filter.d" ]] && info "оставлен $CONF_DIR/na_filter.d (локальные правила оператора)"
    # SYNPROXY: свой sysctl снимаем и возвращаем дефолт ядра
    if [[ -f /etc/sysctl.d/99-na-synproxy.conf ]]; then
        rm -f /etc/sysctl.d/99-na-synproxy.conf
        sysctl -q -w net.netfilter.nf_conntrack_tcp_loose=1 2>/dev/null || true
    fi
    # Снятие scope при живом CrowdSec расширяло баны с SSH на клиентские порты.
    # Оставляем наш scope или возвращаем прежний ручной; при purge снимаем наш.
    local cs_legacy=crowdsec-nft-scope.service restore_legacy=0
    local scope_nft="$CONF_DIR/na-crowdsec-scope.nft" cs_v4="" cs_v6=""
    # флаг — тоже повод: оборванный возврат ручного scope оставлял баунсер остановленным, а повтор этот
    # блок пропускал, потому что нашего юнита уже нет
    if [[ -f /etc/systemd/system/na-crowdsec-scope.service || -f "$STATE_DIR/crowdsec-legacy-scope.disabled" ]]; then
        if [[ "${NA_PURGE_CROWDSEC:-0}" == 1 && -r "$scope_nft" ]]; then
            cs_v4="$(awk '$1 == "table" && $2 == "ip" { print $3; exit }' "$scope_nft")"
            cs_v6="$(awk '$1 == "table" && $2 == "ip6" { print $3; exit }' "$scope_nft")"
        fi
        if [[ -f "$STATE_DIR/crowdsec-legacy-scope.disabled" ]] && systemctl cat "$cs_legacy" >/dev/null 2>&1; then
            restore_legacy=1
        fi
        if [[ "${NA_PURGE_CROWDSEC:-0}" == 1 || "$restore_legacy" == 1 ]]; then
            systemctl stop crowdsec-firewall-bouncer >/dev/null 2>&1 || true
            systemctl disable na-crowdsec-scope.service >/dev/null 2>&1 || true
            rm -f /etc/systemd/system/na-crowdsec-scope.service "$CONF_DIR/na-crowdsec-scope.nft"
            systemctl daemon-reload 2>/dev/null || true
            if (( restore_legacy )); then
                systemctl enable "$cs_legacy" >/dev/null 2>&1 || true
                if [[ "${NA_PURGE_CROWDSEC:-0}" != 1 ]]; then
                    if systemctl restart "$cs_legacy" >/dev/null 2>&1 && systemctl start crowdsec-firewall-bouncer >/dev/null 2>&1; then
                        info "CrowdSec scope: возвращён ручной $cs_legacy (как было до protect)"
                        rm -f "$STATE_DIR/crowdsec-legacy-scope.disabled"
                    else   # метка остаётся: повтор попробует снова, а не оставит баунсер остановленным
                        err "Не удалось вернуть ручной CrowdSec scope: $cs_legacy"
                        rollback_rc=1
                    fi
                else rm -f "$STATE_DIR/crowdsec-legacy-scope.disabled"; fi
            fi
        else
            info "CrowdSec scope оставлен на SSH ($CONF_DIR/na-crowdsec-scope.nft). Для всех портов: sudo env CROWDSEC_SCOPE=all ENABLE_CROWDSEC=1 FW_MODE=skip bash install.sh protect"
        fi
    fi
    rm -f "$STATE_DIR/safety-fired.last"
    # nftables.service до v4.1.2 включал сам protect (boot-persist), но выключать не будем: он
    # лишь грузит /etc/nftables.conf, который тулкит никогда не писал — трогать чужой конфиг нельзя.
    systemctl is-enabled --quiet nftables 2>/dev/null && info "nftables.service оставлен включённым (грузит ваш /etc/nftables.conf, наших правил там нет)"
    rm -f /etc/modules-load.d/na-synproxy.conf "$STATE_DIR/.synproxy-degraded"
    # конфиги: persisted protect.conf, ctguard.conf, токен панели fleet.env (custom-blocklist.txt — данные оператора, оставляем)
    rm -f "$STATE_DIR/protect.installed" "$CONF_DIR/protect.conf" "$CONF_DIR/ctguard.conf" "$CONF_DIR/fleet.env"
    rm -f "$STATE_DIR/fleet-sync.last" "$STATE_DIR/fleet.nft" "$STATE_DIR/fleet-names" \
          "$STATE_DIR/blocklist.last" "$STATE_DIR/blocklist.nft" \
          "$STATE_DIR/mgmt_blocklist.last" "$STATE_DIR/mgmt_blocklist.nft" "$CONF_DIR/mgmt-blocklist.urls"
    rm -rf "${STATE_DIR:?}/blocklist.d" "${STATE_DIR:?}/mgmt_blocklist.d"
    [[ -f "$CONF_DIR/custom-blocklist.txt" ]] && info "оставлен $CONF_DIR/custom-blocklist.txt (данные оператора)"
    if (( tables_removed )); then ok "na_filter/na_ctguard удалены, сервисы и таймеры сняты"; fi

    if [[ "${NA_PURGE_CROWDSEC:-0}" == "1" ]]; then
        warn "Удаляю CrowdSec и bouncer..."
        systemctl disable --now crowdsec-firewall-bouncer crowdsec >/dev/null 2>&1 || true
        na_apt purge -y -qq crowdsec-firewall-bouncer-nftables crowdsec >/dev/null 2>&1 || true
        remove_nft_table ip "${cs_v4:-crowdsec}"
        remove_nft_table ip6 "${cs_v6:-crowdsec6}"
        rm -f /etc/crowdsec/parsers/s02-enrich/na-whitelist.yaml /etc/crowdsec/acquis.d/na-sshd.yaml
        # пиннингованный APT-репо CrowdSec (создаёт setup_crowdsec_repo в protect.sh)
        rm -f /etc/apt/sources.list.d/crowdsec.list /etc/apt/keyrings/crowdsec-archive-keyring.gpg
        na_apt update -qq 2>/dev/null || true
        if pkg_ok crowdsec || pkg_ok crowdsec-firewall-bouncer-nftables; then
            err "Пакеты CrowdSec остались после отката"
            rollback_rc=1
        else
            ok "CrowdSec удалён"
        fi
    else
        # Остаётся — значит, с тем, без чего он бесполезен или опасен. До v4.4 откат забирал его
        # источник журнала sshd (на Debian 12+ без rsyslog другого нет — CrowdSec «работал» вслепую) и
        # whitelist, после чего мог забанить адрес самого админа.
        info "CrowdSec оставлен работать вместе со своим whitelist (na-whitelist.yaml, allowlist node-accelerator) и чтением журнала sshd (NA_PURGE_CROWDSEC=1 — удалить всё)."
    fi
}

# CLI-обёртки (na-diagnose/na-report) и персист скриптов снимаем ТОЛЬКО когда не
# осталось ни одного установленного модуля — иначе частичный откат (напр. protect
# при живом optimize) убил бы команду, которая ещё нужна для мониторинга.
remove_cli_if_orphaned() {
    [[ -f "$STATE_DIR/optimize.installed" || -f "$STATE_DIR/protect.installed" ]] && return 0
    rm -f /usr/local/sbin/na-diagnose /usr/local/sbin/na-report
    rm -rf "$NA_LIB_DIR"
    ok "CLI na-diagnose/na-report сняты (модулей не осталось)"
}

# Для all нужны оба лока до первого изменения: иначе занятый optimize
# обнаружится после частичного отката protect. Порядок един для всех запусков.
case "$WHAT" in
    protect|all)
        if ! na_lock protect; then
            # Запасной таймер сейфти (nohup) версий до v4.3 наследовал замок и держал его весь
            # SAFETY_DELAY: `sleep` — его потомок. Мы и так снимаем файрвол — гасим и пробуем снова.
            # Но сначала — свободен ли второй замок: погасить сейфти и отказаться от отката значило бы оставить
            # неподтверждённые правила навсегда.
            if [[ "$WHAT" == all && -e "$STATE_DIR/optimize.lock" ]] && ! ( exec 8<"$STATE_DIR/optimize.lock"; flock -n 8 ); then
                err "optimize занят, откат не начат"; exit 1
            fi
            if _sp="$(na_safety_pid "$STATE_DIR/na-fw-safety.pid")"; then
                pkill -P "$_sp" 2>/dev/null || true; kill "$_sp" 2>/dev/null || true; sleep 1
            fi
            na_lock protect || { err "protect занят (идёт прогон protect или na-fw), откат не начат"; exit 1; }
        fi ;;
esac
case "$WHAT" in
    optimize|all) na_lock optimize || { err "optimize занят, откат не начат"; exit 1; } ;;
esac

case "$WHAT" in
    optimize) rollback_optimize ;;
    protect)  rollback_protect ;;
    all)      rollback_protect; rollback_optimize ;;
    *) err "Использование: $0 [optimize|protect|all]"; exit 1 ;;
esac
remove_cli_if_orphaned
ok "Бэкапы остаются в /var/backups/node-accelerator/"
exit "$rollback_rc"
