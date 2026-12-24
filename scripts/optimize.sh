#!/usr/bin/env bash
#
# optimize.sh — ⚡ Оптимизатор ноды.
#   • XanMod-ядро (BBRv3) — авто-выбор сборки по psABI, пропуск на контейнерах/ARM
#   • sysctl: BBR + fq, большие буферы, conntrack, anti-spoof, syncookies
#   • RPS/RFS/XPS — размазывает обработку пакетов по всем ядрам (главное на virtio-VPS)
#   • лимиты nofile/nproc, swap, journald cap, THP off, CPU governor=performance
#   • сетевая карта: кольца до максимума карты, GRO; TSO решает драйвер
#
# Идемпотентно. Откат: scripts/rollback.sh optimize
#
# ENV-флаги:
#   ENABLE_XANMOD=1   поставить XanMod-ядро (по умолч. 1; авто-skip на контейнере/не-x86_64)
#   XANMOD_FLAVOR=lts сборка: lts (стабильная, по умолч.) | main | edge | rt
#   XANMOD_PKG=...     полностью переопределить имя пакета
#   REMNAWAVE_SWAP_SIZE=2G
#   ENABLE_LOGROTATE=1 ротация файловых логов ноды + часовой таймер (0 = не трогать)
#   NA_LOG_PATHS="/var/log/nginx/*.log /var/log/remnanode/*.log"   что ротировать
#   NA_LOG_MAXSIZE=200M  NA_LOG_ROTATE=4  NA_LOG_INTERVAL=hourly
#   NA_JOURNAL_MAX_USE=300M  потолок journald (публичную ноду 300M держат <суток)
#   ENABLE_PSI=0      дописать psi=1 в cmdline → /proc/pressure (нужен reboot; 1 = вкл)
#   NA_XPS=0          XPS (раскладка TX-очередей по CPU): 0 — не трогать, её задаёт драйвер
#   NA_TSO=           TSO сетевой карты: пусто — как решил драйвер (на Realtek r8169 — выкл.,
#                     там он роняет карту), off/on — явно (off лечит «Hardware Unit Hang» e1000e)
#   NA_IPV6_FORWARD=  net.ipv6.conf.all.forwarding: пусто — авто (оставить, если нода уже
#                     маршрутизирует v6: WireGuard/relay), 1 — ставить, 0 — не ставить
#   NA_BOOT_MIN_MB=200  минимум свободного места в /boot для установки ядра XanMod

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$SCRIPT_DIR/lib/common.sh"

# Прячем курсор для прогресс-бара установки ядра ниже; гарантированно возвращаем его
# при любом выходе, включая Ctrl-C, чтобы не оставить терминал с невидимым курсором.
# tty_tput, а не голый tput: tput решает по TERM, а не по isatty(1), и под
# `nohup … > log` управляющие последовательности уезжали в лог раскатки (issue #28).
# Заодно убираем недописанные кандидаты sysctl-файлов (секция 3), если прогон оборвался.
trap 'tty_tput cnorm; rm -f "${SYSCTL_NEW:-}" "${SYSCTL_CT_NEW:-}" 2>/dev/null || true' EXIT
trap 'tty_tput cnorm; exit 130' INT

require_root
detect_os

# Один прогон optimize за раз: параллельные запуски дерутся за apt-lock и sysctl-файлы.
if [[ "${NA_NO_LOCK:-0}" != "1" ]] && command -v flock >/dev/null 2>&1 && mkdir -p "$STATE_DIR" 2>/dev/null; then
    exec 9>"$STATE_DIR/optimize.lock"
    flock -n 9 || { err "уже идёт другой прогон optimize.sh (лок $STATE_DIR/optimize.lock) — не мешаю"; exit 1; }
fi

NA_FLAVOR_ENV="${XANMOD_FLAVOR:-}"; NA_PKG_ENV="${XANMOD_PKG:-}"
# Подхватываем сохранённый конфиг оптимизатора (ENV по-прежнему переопределяет).
load_conf "$CONF_DIR/optimize.conf"
# Флейвор задан сейчас, а точная сборка — когда-то раньше: она молча перевешивала, и
# `XANMOD_FLAVOR=main` ставил прежнюю lts
if [[ -n "$NA_FLAVOR_ENV" && -z "$NA_PKG_ENV" && -n "${XANMOD_PKG:-}" ]]; then
    info "XANMOD_FLAVOR=$NA_FLAVOR_ENV задан сейчас — сохранённая сборка $XANMOD_PKG сброшена"
    XANMOD_PKG=""
fi

# apt по умолчанию НЕ ждёт чужой dpkg-лок, а падает сразу. На свежем боксе первые минуты
# лок держит unattended-upgrades, и без этого таймаута установка ядра обрывалась с
# «Could not get lock … held by unattended-upgr» — при живом репозитории и исправном боксе.
APT_LOCK=(-o DPkg::Lock::Timeout=300)

# DRY_RUN: protect.sh поддерживает полноценный dry-run (генерит ruleset, не применяет),
# и пользователь по аналогии может ждать того же от `DRY_RUN=1 install.sh optimize|all`.
# Оптимизатор же мутирует НЕОБРАТИМО (ставит ядро, свап, sysctl) — тихо отработать
# «как будто dry-run» здесь опаснее, чем честно отказать. Выходим ДО любых мутаций.
if [[ "${DRY_RUN:-0}" == "1" ]]; then
    info "DRY_RUN=1: детальный dry-run для оптимизатора НЕ поддержан (мутации ядро/свап/sysctl необратимы)."
    info "Было бы сделано: XanMod (ENABLE_XANMOD=${ENABLE_XANMOD:-1}), sysctl (BBR/буферы/conntrack),"
    info "  лимиты 1M, RPS/RFS/XPS, NIC-tune, swap/zram, journald-cap, ротация логов + часовой таймер,"
    info "  THP=never, governor=performance."
    info "Проверить XanMod-репо без установки: XANMOD_PROBE=1. Dry-run фаервола: DRY_RUN=1 protect.sh."
    exit 0
fi

# Без systemd (docker-контейнер, chroot) настраивать нечего: юниты не поднимутся, а первый же
# `systemctl daemon-reload` под set -e обрывал прогон посередине — sysctl и лимиты уже
# записаны, swap, journald и маркера ещё нет. Отказываем до изменений. XANMOD_PROBE только
# проверяет репозиторий и работает в CI-контейнерах.
if [[ "${XANMOD_PROBE:-0}" != "1" && ! -d /run/systemd/system ]]; then
    err "systemd не запущен (контейнер без init?) — оптимизатору нечем применить настройки, ничего не менял"
    exit 1
fi

# Подчищаем ТОЛЬКО XanMod-репозитории с мёртвыми suite (focal/jammy/releases выпилены
# из репо) — их 404 роняет 'apt-get update' на повторном прогоне через set -e. Рабочий
# list НЕ трогаем: иначе на уже настроенной ноде молча отключатся обновления ядра.
for _l in /etc/apt/sources.list.d/xanmod*.list; do
    [[ -e "$_l" ]] || continue
    if grep -qE 'deb\.xanmod\.org[[:space:]]+(focal|jammy|releases)([[:space:]]|$)' "$_l" 2>/dev/null; then
        rm -f "$_l"
    fi
done
unset _l

ENABLE_XANMOD="${ENABLE_XANMOD:-1}"
XANMOD_FLAVOR="${XANMOD_FLAVOR:-lts}"
[[ "$XANMOD_FLAVOR" =~ ^(lts|main|edge|rt)$ ]] || { warn "XANMOD_FLAVOR='$XANMOD_FLAVOR' не из lts|main|edge|rt — беру lts"; XANMOD_FLAVOR=lts; }
# XANMOD_PKG запоминается в conf (auto — снова подбирать по CPU): ре-ран до ребута без ENV
# иначе ставил поверх выбранной сборки ту, что подобрал сам
XANMOD_PKG="${XANMOD_PKG:-}"; [[ "$XANMOD_PKG" == auto ]] && XANMOD_PKG=""
[[ -z "$XANMOD_PKG" || "$XANMOD_PKG" =~ ^linux-[a-z0-9.+-]+$ ]] || { err "XANMOD_PKG='$XANMOD_PKG' — ожидается имя пакета вида linux-xanmod-…"; exit 1; }
BACKUP="$(backup_dir)"
REBOOT_NEEDED=0
# Непусто = ядро поставлено, но проверка готовности к загрузке не прошла (причина).
XANMOD_RISK=""
# Причин ребута теперь может быть две (ядро и psi=1 в cmdline) — копим текстом,
# чтобы в финале не обещать «установлено новое ядро» там, где его не ставили.
REBOOT_WHY=""
info "Бэкап изменяемых файлов: $BACKUP"

# Прогресс-бар установки ядра (рисуется по APT::Status-Fd в install_xanmod).
# Вне терминала не рисуем ВООБЩЕ: перерисовка живёт на \r и \033[K, а в файле это
# мусор поверх строк лога (issue #28). Прогресс шага там несёт "Ставлю $p…" + итог.
draw_progress_bar() {
    is_tty || return 0
    local percent=$1 desc=$2 width=30 i bar=""
    local filled=$((percent * width / 100))
    local empty=$((width - filled))
    for ((i=0; i<filled; i++)); do bar+="#"; done
    for ((i=0; i<empty;  i++)); do bar+="-"; done
    local maxlen=35
    [[ ${#desc} -gt $maxlen ]] && desc="${desc:0:$((maxlen-3))}..."
    printf "\r[*] [%s] %3d%% (%s)\033[K" "$bar" "$percent" "$desc"
}

# Снять строку прогресс-бара и вернуть курсор. Всё «курсорное» — только в терминале.
progress_end() {
    if is_tty; then printf "\r\033[K"; fi
    tty_tput cnorm
}

# ─── 1. Зависимости ──────────────────────────────────────────────────────────
title "Зависимости"
apt_install ca-certificates curl gnupg irqbalance ethtool
ok "ok"

# ─── 2. XanMod-ядро (BBRv3) ──────────────────────────────────────────────────
title "XanMod-ядро (BBRv3)"
# Полный отпечаток ключа подписи XanMod (keyid 86F7D09EE734E623 — последние 16 hex).
# Проверяем именно его: 64-битный keyid подделать дёшево, полный fingerprint — нет.
XANMOD_FP="D38D7D1DA1349567ADED882D86F7D09EE734E623"

# Импорт ключа: 1) напрямую с XanMod; 2) при блокировке (CF-403 типичен для Hetzner/GCP)
# — с Ubuntu keyserver. Что бы ни сработало — сверяем полный отпечаток.
xanmod_import_key() {
    local keyring="$1" tmpkey
    mkdir -p /etc/apt/keyrings
    tmpkey="$(mktemp)" || return 1
    if ! curl "${NA_CURL_RETRY[@]}" https://dl.xanmod.org/archive.key -o "$tmpkey"; then
        warn "dl.xanmod.org недоступен (обычно CF-403 на хостингах) — пробую Ubuntu keyserver…"
        if ! curl "${NA_CURL_RETRY[@]}" \
                "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x${XANMOD_FP: -16}" -o "$tmpkey"; then
            warn "Ключ XanMod недоступен ни напрямую, ни с keyserver"; rm -f "$tmpkey"; return 1
        fi
    fi
    # keyserver ищется ПО 64-битному keyid, а его коллизию сделать дёшево → в ответе
    # рядом с настоящим ключом может приехать чужой. apt по signed-by= доверяет КАЖДОМУ
    # ключу keyring'а, поэтому кладём туда ровно наш отпечаток (import_pinned_key),
    # а не «всё, что прислали».
    # В keyring — только прошедший проверку: import_pinned_key при отказе удаляет файл
    # назначения, и на ре-ране ответ-заглушка вместо ключа (прокси, страница-капча с 200)
    # сносил уже проверенный keyring — apt переставал верить репо, обновления ядра вставали.
    if ! import_pinned_key "$tmpkey" "$XANMOD_FP" "$keyring.na-new"; then
        warn "Ключ XanMod не сошёлся с отпечатком $XANMOD_FP — отказываюсь использовать"
        rm -f "$tmpkey"; return 1
    fi
    mv -f "$keyring.na-new" "$keyring"
    rm -f "$tmpkey"
    return 0
}

# Готовим репозиторий XanMod (ключ + sources.list + apt update). Идемпотентно;
# вызывается и при установке, и для уже стоящего ядра (чтобы не заморозить обновления).
# setup_xanmod_repo own — обновить только свой список: ставить ничего не будем, а общий `apt-get update` ждал бы
# чужие репозитории, которые не отвечают.
setup_xanmod_repo() {
    local keyring=/etc/apt/keyrings/xanmod-archive-keyring.gpg
    local list=/etc/apt/sources.list.d/xanmod-release.list
    local codename; codename="$(os_codename)"

    # focal/jammy выпилены из XanMod-репо → совместимый Debian 'bookworm' (LTS-ветка ядра).
    case "$codename" in
        focal|jammy)
            info "Ubuntu $codename: suite выпилен из XanMod-репо → беру 'bookworm' + lts-сборку"
            codename="bookworm"; XANMOD_FLAVOR="lts" ;;
        "") codename="bookworm" ;;   # релиз не определён — берём универсальный LTS-suite
    esac
    # Для oldstable (bookworm) XanMod оставил в репо ТОЛЬКО LTS-ветку — main/edge/rt
    # оттуда убраны, и запрос такой сборки просто не нашёл бы пакет.
    if [[ "$codename" == "bookworm" && "$XANMOD_FLAVOR" != "lts" ]]; then
        info "Debian bookworm: в репо XanMod осталась только LTS-ветка → беру lts вместо '$XANMOD_FLAVOR'"
        XANMOD_FLAVOR="lts"
    fi

    xanmod_import_key "$keyring" || return 1

    # Обновляем ТОЛЬКО свой list (как в setup_crowdsec_repo): глобальный apt-get update
    # возвращает rc≠0 из-за ЛЮБОГО чужого битого источника на боксе — а это типовая
    # ситуация на съёмных VPS. Без скоупа живой XanMod-репо ложно объявлялся мёртвым,
    # фоллбэк на bookworm падал так же, и ядро молча не ставилось «репо недоступен».
    # Error-Mode=any: на обрыв сети `apt-get update` отвечает кодом 0 («some index files failed
    # to download… old ones used instead») — неподнявшийся репо сходил за рабочий.
    local -a UPDSC=(-o "Dir::Etc::sourcelist=$list" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 -o APT::Update::Error-Mode=any)
    # Прежний list (ре-ран на ноде, где ядро уже стоит): если репо не поднялось, возвращаем
    # его и сборку, а не удаляем. Временный отказ deb.xanmod.org иначе молча выключал
    # обновления уже стоящего ядра до следующего ре-рана (итог: «репозиторий не обновлён
    # (само ядро не тронуто)»), а lts от провалившегося фолбэка закреплял save_conf.
    # list'а не было (первая установка) — битый источник не оставляем, как раньше.
    local prev_list="" prev_flv="$XANMOD_FLAVOR" up=0
    [[ -s "$list" ]] && prev_list="$(cat "$list")"
    echo "deb [signed-by=$keyring] https://deb.xanmod.org $codename main" > "$list"
    if ! apt-get "${APT_LOCK[@]}" update -qq "${UPDSC[@]}" 2>/dev/null; then
        if [[ "$codename" != "bookworm" ]]; then
            warn "Suite '$codename' не поднялся — откатываюсь на 'bookworm' (LTS)"
            codename="bookworm"; XANMOD_FLAVOR="lts"
            echo "deb [signed-by=$keyring] https://deb.xanmod.org $codename main" > "$list"
            apt-get "${APT_LOCK[@]}" update -qq "${UPDSC[@]}" 2>/dev/null && up=1
        fi
        if [[ "$up" != 1 ]]; then
            warn "XanMod-репо ('$codename') недоступен"
            XANMOD_FLAVOR="$prev_flv"
            if [[ -n "$prev_list" ]]; then
                printf '%s\n' "$prev_list" > "$list"
                warn "прежний $list оставлен как был — обновления уже стоящего ядра не выключаю"
            else
                rm -f "$list"
            fi
            return 1
        fi
    fi
    # общий кэш (чтобы apt-cache/install видели пакеты); чужие битые источники не фатальны
    [[ "${1:-}" == own ]] || apt-get "${APT_LOCK[@]}" update -qq 2>/dev/null || true
    return 0
}

# Список пакетов-кандидатов по psABI-уровню (деградация v3→v2→v1). Вынесено отдельно,
# чтобы install_xanmod и XANMOD_PROBE брали кандидатов из одного источника.
xanmod_candidates() {
    local flv="$XANMOD_FLAVOR" pref="" lvl
    case "$flv" in lts) pref="lts-";; edge) pref="edge-";; rt) pref="rt-";; *) pref="";; esac
    lvl="$(cpu_psabi_level)"; [[ "$lvl" =~ ^[1-4]$ ]] || lvl=2
    if [[ -n "${XANMOD_PKG:-}" ]]; then echo "$XANMOD_PKG"; return; fi
    case "$lvl" in
        4|3) echo "linux-xanmod-${pref}x64v3 linux-xanmod-${pref}x64v2 linux-xanmod-lts-x64v2";;
        2)   echo "linux-xanmod-${pref}x64v2 linux-xanmod-lts-x64v2";;
        *)   echo "linux-xanmod-lts-x64v1";;
    esac
}

# ─── Предполётные проверки ядра ──────────────────────────────────────────────
# XanMod не подписан ключом дистрибутива: при включённом UEFI Secure Boot shim откажется
# его грузить, и после ребута нода не поднимется (на облаке без консоли — до тикета
# хостеру). Тесный /boot — та же беда тише: postinst не дописывает initrd, а GRUB уже
# выбрал новое ядро. В обоих случаях ядро пропускаем: остальной тюнинг от него не зависит.
NA_SB_EFIVAR=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
NA_BOOT_MIN_MB="${NA_BOOT_MIN_MB:-200}"
[[ "$NA_BOOT_MIN_MB" =~ ^[0-9]+$ ]] || NA_BOOT_MIN_MB=200
secure_boot_on() {
    local st b
    if command -v mokutil >/dev/null 2>&1; then
        st="$(mokutil --sb-state 2>/dev/null || true)"
        case "$st" in
            *"SecureBoot enabled"*)  return 0 ;;
            *"SecureBoot disabled"*) return 1 ;;
        esac
    fi
    # efivar без mokutil: 4 байта атрибутов, затем байт значения (1 = включён)
    [[ -r "$NA_SB_EFIVAR" ]] || return 1
    b="$(od -An -t u1 -j4 -N1 "$NA_SB_EFIVAR" 2>/dev/null | tr -d '[:space:]')"
    [[ "$b" == 1 ]]
}
# Свободно в /boot, МБ (/boot не отдельным разделом — df покажет корень). Пусто = не измерить.
boot_free_mb() { df -Pm /boot 2>/dev/null | awk 'NR==2 && $4 ~ /^[0-9]+$/ {print $4}'; }
xanmod_preflight() {
    local fr
    if secure_boot_on; then
        warn "UEFI Secure Boot включён: ядро XanMod не подписано ключом дистрибутива, shim его не загрузит — после ребута нода не поднимется. Ядро пропускаю, остальной тюнинг продолжается (нужен XanMod — выключи Secure Boot в прошивке/панели хостера)"
        return 1
    fi
    fr="$(boot_free_mb)"
    if [[ "$fr" =~ ^[0-9]+$ ]] && (( fr < NA_BOOT_MIN_MB )); then
        warn "/boot: свободно ${fr} МБ (нужно ≥ ${NA_BOOT_MIN_MB}): ядро и initrd XanMod могут не поместиться, а недописанный initrd — незагружаемая нода. Ядро пропускаю, остальной тюнинг продолжается (освободить: apt-get autoremove --purge — старые ядра)"
        return 1
    fi
    return 0
}

# Версия ядра, которую принёс мета-пакет XanMod: Depends → linux-image-<версия>.
# Фоллбэк — самый свежий по времени vmlinuz XanMod в /boot.
xanmod_kver() {
    local v
    v="$(dpkg-query -W -f='${Depends}' "$1" 2>/dev/null | grep -oE 'linux-image-[^ ,()|]+' | head -1 || true)"
    v="${v#linux-image-}"
    if [[ -z "$v" ]]; then
        # shellcheck disable=SC2012  # имена ядер без пробелов; нужна сортировка по mtime
        v="$(ls -1t /boot/vmlinuz-*xanmod* 2>/dev/null | head -1 || true)"
        v="${v#/boot/vmlinuz-}"
    fi
    [[ -n "$v" ]] && echo "$v"
}
# Драйвер NIC по sysfs: модуль драйвера (…/device/driver/module → …/module/xen_netfront),
# без него — имя драйвера (…/device/driver → ../../bus/virtio/drivers/virtio_net). Имя
# драйвера с модулем совпадает не всегда: у Xen netfront (AWS t2/m4, Xen-VPS) драйвер —
# «vif», а модуль — xen-netfront.ko, и проверка нового ядра не находила vif.ko —
# ложное «НЕ ПЕРЕЗАГРУЖАЙСЯ» с советом снести исправное ядро.
nic_driver() {
    local d
    d="$(readlink "/sys/class/net/$1/device/driver/module" 2>/dev/null || true)"
    [[ -n "$d" ]] || d="$(readlink "/sys/class/net/$1/device/driver" 2>/dev/null || true)"
    [[ -n "$d" ]] && basename "$d"
}
# xanmod_postcheck <версия> <NIC> — поднимется ли новое ядро с сетью: initrd собран, а
# драйвер текущего NIC есть в /lib/modules/<версия> модулем или встроенным. Ядро без
# драйвера сетевой карты загрузится — и оставит ноду без сети. stdout — причины, rc=1.
xanmod_postcheck() {
    local v="$1" nic="${2:-}" drv alt found why=""
    if ! initrd_ok "$v"; then
        # оборванный postinst (место, kill) — одна попытка собрать initrd заново. Затем меню
        # GRUB ещё раз: собранное без initrd, оно грузило бы ядро без него и дальше.
        if command -v update-initramfs >/dev/null 2>&1; then
            [[ ! -e "/boot/initrd.img-$v" ]] || mv -f "/boot/initrd.img-$v" "/boot/initrd.img-$v.na-old" 2>/dev/null || true
            update-initramfs -c -k "$v" >/dev/null 2>&1 || true
            if initrd_ok "$v"; then rm -f "/boot/initrd.img-$v.na-old"; update-grub >/dev/null 2>&1 || true
            elif [[ -e "/boot/initrd.img-$v.na-old" ]]; then mv -f "/boot/initrd.img-$v.na-old" "/boot/initrd.img-$v" 2>/dev/null || true; fi
        fi
        initrd_ok "$v" || why+="нет годного /boot/initrd.img-$v; "
    fi
    if [[ ! -d "/lib/modules/$v" ]]; then
        why+="нет /lib/modules/$v; "
    elif [[ -n "$nic" ]]; then
        drv="$(nic_driver "$nic" || true)"
        if [[ -n "$drv" ]]; then
            found=0
            for alt in "$drv" "${drv//_/-}" "${drv//-/_}"; do
                # модулем (любое сжатие: .ko/.ko.xz/.ko.zst) или встроенным в ядро
                if [[ -n "$(find "/lib/modules/$v" -name "$alt.ko*" -print -quit 2>/dev/null)" ]]; then found=1; break; fi
                if grep -qE "/${alt}\.ko(\.[a-z]+)?\$" "/lib/modules/$v/modules.builtin" 2>/dev/null; then found=1; break; fi
            done
            [[ "$found" == 1 ]] || why+="драйвера NIC $nic ($drv) нет в /lib/modules/$v ни модулем, ни встроенным; "
        fi
    fi
    [[ -z "$why" ]] && return 0
    printf '%s' "${why%; }"
    return 1
}

# xanmod_drop <метапакет> <версия|""> — снять ядро, с которым нода не поднимется (нет initrd, нет
# драйвера карты, пакет недонастроен). GRUB уже выбрал его по умолчанию, и любая перезагрузка — обрыв
# питания, паника, рестарт у хостера — увела бы ноду в него без оператора; до v4.4 мы только просили
# «НЕ ПЕРЕЗАГРУЖАЙСЯ». Без версии — только недонастроенные пакеты. rc=1 — снять не вышло.
xanmod_drop() {
    local -a pkgs=()
    [[ "$(uname -r)" != *xanmod* ]] || return 1
    mapfile -t pkgs < <(dpkg-query -W -f='${Package} ${db:Status-Status}\n' 2>/dev/null | awk -v m="$1" -v kv="$2" '
        $2 == "not-installed" || $2 == "config-files" { next }
        $1 == m || (kv != "" && ($1 == "linux-image-" kv || $1 == "linux-headers-" kv)) \
            || (kv == "" && $1 ~ /^linux-(image|headers)-.*xanmod/ && $2 != "installed") { print $1 }')
    (( ${#pkgs[@]} )) || return 1
    na_apt purge -y -qq "${pkgs[@]}" >/dev/null 2>&1 || return 1
    update-grub >/dev/null 2>&1 || return 1   # в меню остался бы пункт на снятое ядро
    [[ -z "$2" || ! -e "/boot/vmlinuz-$2" ]] && [[ -z "$(dpkg --audit 2>/dev/null || true)" ]] || return 1
    rm -f "$STATE_DIR/xanmod.pkg"
}

# ─── Что загрузит GRUB ───────────────────────────────────────────────────────
# grub_eff <ПЕРЕМЕННАЯ> — значение, которое увидит grub-mkconfig: /etc/default/grub, поверх него
# /etc/default/grub.d/*.cfg. Облачные образы Ubuntu держат свою cmdline именно там, и правка
# основного файла на них ни на что не влияла.
grub_eff() {
    # shellcheck disable=SC1090,SC1091
    ( set +eu
      [ -r /etc/default/grub ] && . /etc/default/grub
      for _g in /etc/default/grub.d/*.cfg; do [ -r "$_g" ] && . "$_g"; done
      eval "printf '%s' \"\${$1}\"" ) 2>/dev/null || true
}
# grub_first_kernel — версия ядра первого пункта меню (он и грузится при GRUB_DEFAULT=0)
grub_first_kernel() {
    awk '$1 ~ /^linux(16|efi)?$/ { n = split($2, a, "/"); v = a[n]; sub(/^vmlinuz-/, "", v); print v; exit }' /boot/grub/grub.cfg 2>/dev/null || true
}
# xanmod_grub_first — чтобы после ребута загрузился именно XanMod. GRUB ставит первым ядро со
# СТАРШИМ номером, а не последнее установленное: на Ubuntu 26.04 (и 24.04 с HWE) штатное 7.0
# старше XanMod LTS 6.18, нода грузилась бы в него, и «нужна перезагрузка ради XanMod» горело
# бы вечно. GRUB 2.12+ понимает GRUB_TOP_LEVEL; drop-in вычисляет его при каждом update-grub,
# поэтому обновление любого из ядер порядок не ломает. Выбор оператора (GRUB_DEFAULT не 0) —
# не трогаем, только говорим.
XANMOD_GRUB_CFG=/etc/default/grub.d/98-na-xanmod.cfg
xanmod_grub_first() {
    local def first was
    [[ -r /boot/grub/grub.cfg ]] || return 0
    def="$(grub_eff GRUB_DEFAULT)"
    if [[ -n "$def" && "$def" != 0 ]]; then
        warn "GRUB закреплён на своём пункте (GRUB_DEFAULT=$def): XanMod загрузится, только если выбран он (grub-reboot / grub-set-default)"
        return 0
    fi
    was="$(grub_first_kernel)"
    [[ -n "$was" && "$was" != *xanmod* ]] || return 0
    if [[ ! -f "$XANMOD_GRUB_CFG" && -n "$(grub_eff GRUB_TOP_LEVEL)" ]]; then
        warn "GRUB_TOP_LEVEL уже задан оператором ($(grub_eff GRUB_TOP_LEVEL)) — первым грузится $was, а не XanMod; не трогаю"
        return 0
    fi
    mkdir -p "${XANMOD_GRUB_CFG%/*}"
    cat > "$XANMOD_GRUB_CFG" <<'GTL'
# node-accelerator: XanMod — первым пунктом меню, даже если штатное ядро старше по номеру.
# Вычисляется при каждом update-grub. Снять: удалить файл и выполнить update-grub.
GRUB_TOP_LEVEL="$(ls -1 /boot/vmlinuz-*xanmod* 2>/dev/null | sort -V | tail -n 1)"
[ -n "$GRUB_TOP_LEVEL" ] || unset GRUB_TOP_LEVEL
GTL
    update-grub >/dev/null 2>&1 || true
    first="$(grub_first_kernel)"
    if [[ "$first" == *xanmod* ]]; then
        ok "GRUB: первым поставлен XanMod ($first) — штатное $was старше по номеру и загрузилось бы вместо него"
    else
        rm -f "$XANMOD_GRUB_CFG"; update-grub >/dev/null 2>&1 || true
        warn "GRUB по умолчанию загрузит ${was}, а не XanMod: у штатного ядра номер старше, а этот GRUB не знает GRUB_TOP_LEVEL (нужен 2.12+). Выбери XanMod сам: GRUB_DEFAULT=saved, update-grub, grub-set-default '<пункт XanMod>' — или XANMOD_FLAVOR=main"
    fi
    return 0
}

# xanmod_pending_reboot — ядро XanMod, поставленное ПРОШЛЫМ прогоном, всё ещё ждёт ребута:
# маркер прошлого прогона с reboot_needed=1 и ТЕМ ЖЕ boot_id (как reboot_pending в
# diagnose), пакет из xanmod.pkg стоит, а загружены мы не с XanMod. Ре-ран до ребута,
# который ядро сам не ставит (ENABLE_XANMOD=0; /boot после установки ядра стал теснее
# NA_BOOT_MIN_MB; репо недоступно), писал reboot_needed=0: diagnose и меню переставали
# ждать ребута, а «НЕ ПЕРЕЗАГРУЖАЙСЯ» прошлого прогона пропадало без проверки. Готовность
# ядра проверяем заново. Меняет REBOOT_NEEDED / REBOOT_WHY / XANMOD_RISK.
xanmod_pending_reboot() {
    local m="$STATE_DIR/optimize.installed" pkg bid cur kv why
    [[ "$REBOOT_WHY" != *XanMod* && "$(uname -r)" != *xanmod* && -s "$STATE_DIR/xanmod.pkg" ]] || return 0
    grep -qx 'reboot_needed=1' "$m" 2>/dev/null || return 0
    bid="$(awk -F= '$1 == "boot_id" { print $2; exit }' "$m" 2>/dev/null || true)"
    cur="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
    [[ -n "$bid" && "$bid" == "$cur" ]] || return 0
    pkg="$(cat "$STATE_DIR/xanmod.pkg")"
    pkg_ok "$pkg" || return 0
    kv="$(xanmod_kver "$pkg" || true)"
    if [[ -z "$kv" ]]; then
        XANMOD_RISK="версия ядра пакета $pkg не определена — initrd и драйвер NIC не проверены (ls /boot/initrd.img-*xanmod* /lib/modules)"
    elif ! why="$(xanmod_postcheck "$kv" "$(default_iface || true)")"; then
        if xanmod_drop "$pkg" "$kv"; then
            warn "XanMod $kv, поставленный прошлым прогоном, к загрузке не годен (${why}) — снят, нода грузится в прежнее ядро. Исправь причину и повтори optimize"
            return 0
        fi
        XANMOD_RISK="$why"
    fi
    REBOOT_NEEDED=1
    REBOOT_WHY="${REBOOT_WHY:+$REBOOT_WHY; }новое ядро XanMod ($pkg, поставлено прошлым прогоном)"
    warn "XanMod $pkg${kv:+ (ядро $kv)} поставлен прошлым прогоном и ждёт перезагрузки${XANMOD_RISK:+ — но к загрузке НЕ готов: $XANMOD_RISK}"
    return 0
}

install_xanmod() {
    setup_xanmod_repo || return 1
    info "psABI уровень CPU: x86-64-v$(cpu_psabi_level), сборка: $XANMOD_FLAVOR"

    local p pkg="" err_log out_log candidates
    read -ra candidates <<< "$(xanmod_candidates)"
    for p in "${candidates[@]}"; do
        apt-cache show "$p" >/dev/null 2>&1 || continue
        info "Ставлю $p (это надолго — компилит initramfs)…"
        err_log="$(mktemp)"; out_log="$(mktemp)"
        tty_tput civis
        # APT::Status-Fd=1 → машинный прогресс в stdout; stdbuf -oL снимает буферизацию пайпа.
        # pkg НЕ трогаем в subshell справа от пайпа (там только отрисовка) — ставим в родителе.
        if DEBIAN_FRONTEND=noninteractive TERM="$(na_pkg_term)" stdbuf -oL \
                apt-get -o APT::Status-Fd=1 "${APT_LOCK[@]}" install -y "$p" 2>"$err_log" \
                | while IFS=: read -r f1 f2 f3 f4 _r; do
                    case "$f1" in
                        pmstatus|dlstatus)
                            pct="$f3"; dsc="$f4"
                            if ! [[ "$pct" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
                                if [[ "$f2" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then pct="$f2"; dsc="$f3"; else continue; fi
                            fi
                            pct="${pct%%.*}"
                            [[ "$pct" =~ ^[0-9]+$ ]] || continue
                            [[ "$pct" -gt 100 ]] && pct=100
                            [[ "$f1" == "dlstatus" ]] && act="Загрузка" || act="Установка"
                            draw_progress_bar "$pct" "$act: $dsc"
                            ;;
                        # причина отказа postinst («No space left on device») идёт сюда, в stdout
                        # dpkg, а в stderr остаётся лишь «Sub-process /usr/bin/dpkg returned 1»
                        *) printf '%s\n' "$f1${f2:+:$f2}${f3:+:$f3}${f4:+:$f4}${_r:+:$_r}" >> "$out_log" ;;
                    esac
                done
        then
            progress_end
            rm -f "$err_log" "$out_log"; pkg="$p"; break
        fi
        progress_end
        warn "Сборка $p не установилась. Хвост вывода:"
        { tail -n 4 "$out_log"; tail -n 3 "$err_log"; } >&2; rm -f "$err_log" "$out_log"
        # Отказ ПОСЛЕ распаковки (кончилось место в /boot, упал update-initramfs): ставить
        # поверх следующую сборку — забить /boot окончательно и оставить apt сломанным.
        if [[ -n "$(dpkg --audit 2>/dev/null || true)" ]]; then
            na_dpkg_repair
            if pkg_ok "$p"; then pkg="$p"; break; fi
            if xanmod_drop "$p" ""; then
                warn "установка $p оборвалась (место в /boot? df -h /boot) — недоставленное ядро снято, нода грузится в прежнее"
                return 1
            fi
            XANMOD_RISK="установка $p оборвалась, пакеты ядра недонастроены (dpkg --audit; df -h /boot; затем dpkg --configure -a)"
            REBOOT_NEEDED=1; REBOOT_WHY="${REBOOT_WHY:+$REBOOT_WHY; }недоустановленное ядро XanMod ($p)"
            return 1
        fi
        warn "пробую следующую сборку"
    done
    [[ -z "$pkg" ]] && { warn "Ни одна сборка XanMod не поставилась"; return 1; }

    mkdir -p "$STATE_DIR"; echo "$pkg" > "$STATE_DIR/xanmod.pkg"
    # «Нужна перезагрузка» обещаем, только убедившись, что новое ядро поднимет ноду:
    # GRUB уже выбрал его по умолчанию, и ошибку увидят только после ребута.
    local kv why
    kv="$(xanmod_kver "$pkg" || true)"
    if [[ -z "$kv" ]]; then
        XANMOD_RISK="версия ядра пакета $pkg не определена — initrd и драйвер NIC не проверены (ls /boot/initrd.img-*xanmod* /lib/modules)"
        warn "XanMod установлен: $pkg, но $XANMOD_RISK"
    elif why="$(xanmod_postcheck "$kv" "$(default_iface || true)")"; then
        ok "XanMod установлен: $pkg (ядро $kv: initrd и драйвер NIC на месте; активируется ПОСЛЕ перезагрузки)"
    elif xanmod_drop "$pkg" "$kv"; then
        warn "XanMod $kv к загрузке не годен (${why}) — снят, нода грузится в прежнее ядро $(uname -r). Исправь причину и повтори optimize"
        return 1
    else
        XANMOD_RISK="$why"
        warn "XanMod установлен: $pkg ($kv), но к загрузке НЕ готов: $why"
    fi
    # меню — только для ядра, которое поднимется: пересборка сделала бы негодное загрузочным
    if [[ -z "$XANMOD_RISK" ]]; then
        if ! command -v update-grub >/dev/null 2>&1; then
            warn "update-grub нет — загрузчик не GRUB? Проверь сам, что новое ядро станет загрузочным"
        elif ! update-grub >/dev/null 2>&1; then
            warn "update-grub завершился с ошибкой — нового ядра может не быть в меню загрузки (запусти руками и посмотри вывод)"
        fi
        xanmod_grub_first
    fi
    REBOOT_NEEDED=1
    REBOOT_WHY="${REBOOT_WHY:+$REBOOT_WHY; }новое ядро XanMod ($pkg)"
    return 0
}

# PROBE: проверить, что репозиторий+ключ+кандидат резолвятся на этой ОС, БЕЗ установки.
# Используется в CI (матрица дистрибутивов) и как ops-проба. Обходит гейт «контейнер».
if [[ "${XANMOD_PROBE:-0}" == "1" ]]; then
    setup_xanmod_repo || { err "XANMOD_PROBE: репозиторий не поднялся"; exit 1; }
    cand="$(xanmod_candidates)"; info "кандидаты: $cand"
    for p in $cand; do
        if apt-cache show "$p" >/dev/null 2>&1; then
            ok "XANMOD_PROBE: '$p' доступен в репозитории"
            DEBIAN_FRONTEND=noninteractive apt-get "${APT_LOCK[@]}" install --download-only -y "$p" >/dev/null 2>&1 \
                && ok "XANMOD_PROBE: '$p' скачивается" \
                || warn "XANMOD_PROBE: '$p' в индексе есть, но download-only не прошёл (зависимости дистрибутива)"
            exit 0
        fi
    done
    err "XANMOD_PROBE: ни один кандидат не доступен"; exit 1
fi

if [[ "$ENABLE_XANMOD" == "1" ]]; then
    if ! can_install_kernel; then
        if is_container; then
            warn "Виртуализация: $(detect_virt) — это контейнер, делит ядро хоста."
            warn "XanMod поставить нельзя. BBR возьмётся из стокового ядра (если поддерживается)."
        else
            warn "Архитектура $(arch) — XanMod только под x86_64. Пропускаю ядро."
        fi
    elif [[ "$(uname -r)" == *xanmod* ]]; then
        ok "XanMod уже стоит ($(uname -r)) — обновляю только репозиторий (чтобы шли апдейты ядра)"
        setup_xanmod_repo own || warn "репозиторий XanMod не обновлён (само ядро не тронуто)"
        xanmod_grub_first   # штатное ядро могло обновиться до старшего номера
    elif xanmod_preflight; then
        install_xanmod || warn "XanMod не установлен — продолжаю с текущим ядром"
    fi
else
    info "ENABLE_XANMOD=0 — установка ядра пропущена"
fi
xanmod_pending_reboot

# ─── 2b. PSI: учёт давления CPU/памяти/IO (opt-in) ───────────────────────────
# XanMod и стоковые ядра Debian собраны с CONFIG_PSI_DEFAULT_DISABLED=y: PSI в ядре
# ЕСТЬ, но /proc/pressure не появляется без psi=1 в командной строке. То есть тулкит
# сам ставит ядро, на котором его же сенсор давления слеп на 100% нод (issue #37).
# Ручка opt-in и по умолчанию 0: учёт PSI не бесплатен для планировщика, а параметр
# требует ребута. Идемпотентно: второй прогон psi=1 не дублирует.
title "PSI (учёт давления, psi=1 в cmdline)"
ENABLE_PSI="${ENABLE_PSI:-0}"
[[ "$ENABLE_PSI" =~ ^[01]$ ]] || { warn "ENABLE_PSI='$ENABLE_PSI' — ожидается 0|1, беру 0"; ENABLE_PSI=0; }
# Маркер «psi=1 в /etc/default/grub прописали МЫ» (так делали версии до 4.4) — только по нему
# rollback имеет право править этот файл. Переносим с прошлого прогона: ре-ран не должен
# превратить нашу запись в «чужую». Новый способ — отдельный drop-in, ему маркер не нужен.
PSI_MARK=0
if grep -qx 'psi=1' "$STATE_DIR/optimize.installed" 2>/dev/null; then PSI_MARK=1; fi

# has_psi — psi=1 отдельным параметром в ЭФФЕКТИВНОЙ cmdline (а не подстрокой в файле)
has_psi() { [[ " $(grub_eff GRUB_CMDLINE_LINUX) $(grub_eff GRUB_CMDLINE_LINUX_DEFAULT) " == *" psi=1 "* ]]; }
psi_reboot() { [[ -r /proc/pressure/cpu ]] || { REBOOT_NEEDED=1; REBOOT_WHY="${REBOOT_WHY:+$REBOOT_WHY; }psi=1 в cmdline (сенсор давления)"; }; return 0; }
# Свой drop-in, а не правка /etc/default/grub: образ с заданной в grub.d cmdline (облачная
# Ubuntu) основной файл перебивает, и psi=1 не доезжал до ядра никогда — optimize писал
# «уже в GRUB» и просил ребут на каждом прогоне. Файл оператора при этом не трогаем вовсе, а
# откат — удалить свой.
PSI_CFG=/etc/default/grub.d/99-na-psi.cfg
# psi_grub — пересобрать меню. Стоит негодное ядро, снять которое не вышло, — не пересобираем: меню,
# собранное заново, поставило бы его первым.
psi_grub() {
    if [[ -n "$XANMOD_RISK" ]]; then warn "меню GRUB не пересобираю: новое ядро к загрузке не готово — psi=1 доедет со следующим update-grub"; return 0; fi
    update-grub >/dev/null 2>&1
}

if [[ "$ENABLE_PSI" != "1" ]]; then
    # Осознанно НЕ снимаем уже стоящий psi=1: оператор мог включить его сам. Свой drop-in — снимаем.
    if [[ -f "$PSI_CFG" ]]; then
        rm -f "$PSI_CFG"; psi_grub || true
        info "psi=1 снят из cmdline (ENABLE_PSI=0) — /proc/pressure исчезнет после reboot"
    else
        info "psi=1 не трогаю (ENABLE_PSI=1 — включить /proc/pressure, применится после reboot)"
    fi
elif [[ ! -f /etc/default/grub ]]; then
    info "нет /etc/default/grub (контейнер или загрузчик не GRUB) — psi=1 прописать некуда"
else
    # Конфиг ТЕКУЩЕГО ядра. Если ядро только что поставили — грузимся ещё на старом,
    # и проверять нечего: лишний параметр загрузки безвреден, дописываем.
    _kcfg="/boot/config-$(uname -r)"
    if [[ "$REBOOT_NEEDED" != "1" && -r "$_kcfg" ]] && ! grep -q '^CONFIG_PSI=y' "$_kcfg" 2>/dev/null; then
        info "в ядре нет CONFIG_PSI ($_kcfg) — psi=1 ничего не включит, пропускаю"
    elif has_psi; then
        ok "psi=1 уже в cmdline GRUB"
        psi_reboot
    else
        mkdir -p "${PSI_CFG%/*}"
        printf '%s\n' '# node-accelerator (ENABLE_PSI=1): учёт давления CPU/памяти/IO — /proc/pressure' \
            'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT psi=1"' > "$PSI_CFG" 2>/dev/null || true
        if has_psi; then
            psi_grub || warn "update-grub не отработал — psi=1 доедет только после ручного update-grub"
            ok "psi=1 добавлен в cmdline GRUB ($PSI_CFG; /proc/pressure — после reboot)"
            psi_reboot
        else
            rm -f "$PSI_CFG"
            warn "psi=1 не попал в cmdline: /etc/default/grub(.d) собирает её по-своему — допиши вручную + update-grub"
        fi
    fi
    unset _kcfg
fi

# ─── 3. Sysctl ───────────────────────────────────────────────────────────────
title "Sysctl: BBR, буферы (tier-aware), conntrack, anti-spoof, syncookies"
# Tier-aware буферы: масштабируем ПОТОЛКИ сокетов по RAM. На мелкой VPS 64MB-буфер на
# сокет × сотни сокетов уводит ядро в OOM; на крупной — даём полный размер. Ёмкость
# conntrack масштабируется отдельным drop-in ниже (тоже от RAM).
_mem_kb="$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 1048576)"
_mem_mb=$(( _mem_kb / 1024 ))
if   [[ $_mem_mb -le 1200 ]]; then TIER=1; SOCK_MAX=16777216;  SOCK_DEF=524288
elif [[ $_mem_mb -le 2500 ]]; then TIER=2; SOCK_MAX=33554432;  SOCK_DEF=1048576
elif [[ $_mem_mb -le 8500 ]]; then TIER=3; SOCK_MAX=67108864;  SOCK_DEF=2097152
else                               TIER=4; SOCK_MAX=134217728; SOCK_DEF=2097152
fi
# Потолок АВТОтюнинга TCP — отдельно и ниже: вся TCP-память ядра (tcp_mem) — около 9% RAM, и на 4 ГБ пять
# соединений по 64 МБ выбирали её целиком. Аудит флота: 44 тысячи обрывов TCPAbortOnMemory на одной такой ноде.
# 16 МБ — это ещё ~1 Гбит/с на соединение при RTT 60 мс. SOCK_MAX остаётся сокетам с явным размером (UDP, QUIC).
TCP_MAX=$SOCK_MAX
if [[ $_mem_mb -le 4500 ]]; then TCP_MAX=16777216; elif [[ $_mem_mb -le 8500 ]]; then TCP_MAX=33554432; fi
# tcp_ecn: 2 (пассивный — принимаем ECN от клиента, но НЕ инициируем на исходящих)
# безопаснее 1 на путях с битыми middlebox (исходящие коннекты ноды к апстримам).
TCP_ECN_MODE="${TCP_ECN_MODE:-2}"; [[ "$TCP_ECN_MODE" =~ ^[012]$ ]] || TCP_ECN_MODE=2
# TFO можно выключить (DISABLE_TFO=1): часть сетей режет SYN с TFO-payload.
DISABLE_TFO="${DISABLE_TFO:-0}"; [[ "$DISABLE_TFO" =~ ^[01]$ ]] || DISABLE_TFO=0
TFO_VAL=3; [[ "$DISABLE_TFO" == "1" ]] && TFO_VAL=0
# nf_conntrack_tcp_timeout_established: за сколько «established» без трафика реклеймится.
# Дефолт 7440с (124 мин) — выше keepalive живого VLESS-мультиплекса, но много короче
# стокового 5-суточного потолка ядра: брошенные / connect-and-hold сессии не раздувают
# таблицу. idle-туннели/мосты без частого keepalive могут поднять (напр. 14400=4ч).
CT_EST_TIMEOUT="${CT_EST_TIMEOUT:-7440}"
[[ "$CT_EST_TIMEOUT" =~ ^[0-9]+$ ]] && [[ "$CT_EST_TIMEOUT" -ge 120 && "$CT_EST_TIMEOUT" -le 432000 ]] || CT_EST_TIMEOUT=7440
# qdisc: fq (дефолт, BBR-классика) | fq_codel | cake. BBR пейсит внутренне (ядро 4.20+),
# так что cake — легальная альтернатива для bufferbloat-аплинков дешёвых VPS; включать
# осознанно и сравнивать A/B (cake добавляет свой шейпинг-оверхед на PPS).
QDISC="${QDISC:-fq}"
[[ "$QDISC" =~ ^(fq|fq_codel|cake)$ ]] || { warn "QDISC='$QDISC' не из fq|fq_codel|cake — беру fq"; QDISC=fq; }
# overcommit: на tier1 (≤1.2G) heuristic (0) безопаснее агрессивного always-overcommit (1).
OVERCOMMIT=1; [[ "$TIER" -le 1 ]] && OVERCOMMIT=0
info "RAM-tier $TIER (~${_mem_mb} MB): sock_max=$SOCK_MAX tcp_max=$TCP_MAX def=$SOCK_DEF ecn=$TCP_ECN_MODE tfo=$TFO_VAL overcommit=$OVERCOMMIT qdisc=$QDISC"

SYSCTL_FILE=/etc/sysctl.d/99-node-accelerator.conf
SYSCTL_CT_FILE=/etc/sysctl.d/99-node-accelerator-conntrack.conf
# Снимок исходных runtime-значений наших ключей — для отката без ребута. Только при
# ПЕРВОМ применении: на ре-ране в ядре уже наши значения, и «исходными» записались бы они.
SYSCTL_ORIG="$STATE_DIR/sysctl.orig"
SYSCTL_FIRST=0
[[ ! -f "$SYSCTL_FILE" && ! -f "$SYSCTL_ORIG" ]] && SYSCTL_FIRST=1

# sysctl_keys <файл…> — «ключ<TAB>значение» по строкам sysctl-файла (комментарии мимо).
sysctl_keys() {
    awk '
        /^[[:space:]]*([#;]|$)/ { next }
        { line = $0; sub(/^[[:space:]]*-/, "", line); i = index(line, "="); if (!i) next
          k = substr(line, 1, i - 1); gsub(/[[:space:]]/, "", k); gsub(/\//, ".", k)
          v = substr(line, i + 1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
          print k "\t" v }' "$@" 2>/dev/null
}

# ─── Потолки — только вверх ──────────────────────────────────────────────────
# Наши константы писались под ядра и дистрибутивы, где эти пределы были тесными. С тех пор
# их подняли: systemd сам ставит fs.file-max в максимум, Debian 13 и Ubuntu 24.04+ держат
# vm.max_map_count = 1048576, ядро — optmem_max = 128К. До v4.4 «оптимизатор» такие значения
# ОПУСКАЛ (max_map_count вчетверо, fs.nr_open в 512 раз). Теперь берём большее из нашего
# минимума и того, что было на хосте до нас.
# sysctl_known <ключ> — все известные значения ключа помимо наших файлов: снимок первого
# применения, чужие файлы sysctl.d, текущее значение ядра.
sysctl_known() {
    awk -F'\t' -v k="$1" '$1 == k { print $2 }' "$SYSCTL_ORIG" 2>/dev/null || true
    sysctl_foreign "$1"
    sysctl -n "$1" 2>/dev/null || true
}
# sysctl_foreign <ключ> — значения из чужих файлов sysctl.d
sysctl_foreign() {
    local k="$1" f
    for f in /etc/sysctl.conf /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf; do
        [[ -f "$f" && "$f" != "$SYSCTL_FILE" && "$f" != "$SYSCTL_CT_FILE" ]] || continue
        sysctl_keys "$f" | awk -F'\t' -v k="$k" '$1 == k { print $2 }' || true
    done
}
# sysctl_ceil <ключ> <наш минимум> → большее из минимума и известных значений
sysctl_ceil() {
    local best="$2" v
    while IFS= read -r v; do
        # {1,19}: больше 2^63−1 арифметика bash не держит (fs.file-max старых ядер)
        [[ "$v" =~ ^[0-9]{1,19}$ ]] || continue
        (( v > best )) && best="$v"
    done < <(sysctl_known "$1")
    echo "$best"
}
# fs.file-max: systemd (240+, то есть все поддерживаемые ОС) при старте ставит 2^63−1 — счёт
# файлов всей системы больше не предел, работает RLIMIT_NOFILE процесса. Пишем то же самое:
# наше прежнее 2097152 было понижением и к тому же слетало при `systemctl daemon-reexec`.
FILE_MAX=2097152
[[ "$(getconf LONG_BIT 2>/dev/null || true)" == 64 ]] && FILE_MAX=9223372036854775807
NR_OPEN="$(sysctl_ceil fs.nr_open 2097152)"
MAP_COUNT="$(sysctl_ceil vm.max_map_count 262144)"
OPTMEM_MAX="$(sysctl_ceil net.core.optmem_max 131072)"
INOTIFY_WATCHES="$(sysctl_ceil fs.inotify.max_user_watches 524288)"
INOTIFY_INST="$(sysctl_ceil fs.inotify.max_user_instances 8192)"
# kernel.panic: 0 (дефолт ядра) — после паники висеть вечно. У ноды без консоли это простой до
# тикета хостеру, поэтому перезагрузка через 10 с. Значение, уже заданное кем-то (sysctl.d,
# `panic=15` в cmdline), не трогаем — в том числе явный 0 в sysctl.d: висеть на паники просят
# нарочно (kdump, разбор с консоли).
KPANIC=10
while IFS= read -r _v; do
    [[ "$_v" =~ ^-?[0-9]+$ && "$_v" != 0 ]] && { KPANIC="$_v"; break; }
done < <(sysctl_known kernel.panic)
_v="$(sysctl_foreign kernel.panic | tail -n1 || true)"
[[ "$_v" =~ ^-?[0-9]+$ ]] && KPANIC="$_v"
unset _v

# ─── Порты ноды в эфемерном диапазоне ────────────────────────────────────────
# ip_local_port_range ниже = 10000-65535, и в него попадают порты самой ноды: API xray
# на 127.0.0.1:10085, inbound'ы на высоких портах. Исходящее соединение может занять такой
# порт раньше, чем xray его забиндит (рестарт контейнера под нагрузкой) — «address already
# in use», нода без inbound'а. На флоте порты резервировали руками. Собираем LISTEN-порты
# процессов ноды (ВКЛЮЧАЯ loopback) и порт node-агента и резервируем, не затирая того, что
# оператор зарезервировал сам.
NA_EPH_LO=10000; NA_EPH_HI=65535   # = net.ipv4.ip_local_port_range в файле ниже
NA_RESV_STATE="$STATE_DIR/reserved-ports.na"
# port_in_list <порт> <список «a,b-c»> — порт покрыт списком (числом или диапазоном)?
port_in_list() {
    local p="$1" t
    for t in ${2//,/ }; do
        [[ "$t" =~ ^[0-9]+(-[0-9]+)?$ ]] || continue
        if [[ "$t" == *-* ]]; then
            (( p >= ${t%-*} && p <= ${t#*-} )) && return 0
        elif (( p == t )); then
            return 0
        fi
    done
    return 1
}
# TCP-LISTEN процессов ноды (xray / rw-core / rw-node) + сервисные порты protect + порт
# node-агента. По строке на порт. UDP из `ss -ul` НЕ берём: там же висят исходящие UDP-сокеты
# xray на случайных эфемерных портах (десятки на ноде флота) — зарезервировать их значит
# засорить ip_local_reserved_ports и менять его каждый прогон.
# TCP_PORTS/UDP_PORTS — из ENV, затем из protect.conf: в `install.sh all` optimize идёт раньше
# protect, и на новой ноде порт Hysteria вида 36712 оставался без резерва до ре-рана.
na_node_listen_ports() {
    local k u x
    # xray — на любом адресе (nginx ходит к нему по 127.0.0.1 с тех же эфемерных портов), остальные
    # (haproxy, nginx, контейнеры) — на внешних: такой порт исходящее соединение тоже могло занять
    ss -Htlnp 2>/dev/null \
        | awk '{ p = $4; sub(/.*:/, "", p); if (p !~ /^[0-9]+$/) next
                 if ($0 ~ /users:\(\("(xray|rw-core|rw-node)"/ || $4 !~ /^(127\.|\[::1\]|\[::ffff:127\.)/) print p }' || true
    for k in TCP_PORTS UDP_PORTS; do
        u="${!k:-}"
        [[ -n "$u" ]] || u="$(sed -nE 's/^: "\$\{'"$k"':?=([^}]*)\}".*/\1/p' "$CONF_DIR/protect.conf" 2>/dev/null | tail -1)"
        for x in ${u//,/ }; do [[ "$x" =~ ^[0-9]{1,5}$ ]] && echo $(( 10#$x )); done
    done
    detect_node_port 2>/dev/null | tr ',' '\n' || true
}
# Итоговый ip_local_reserved_ports (NA_RESV_LIST): резерв оператора (текущее значение
# минус то, что ставили мы прошлым прогоном — иначе порт, с которого xray давно ушёл, жил
# бы вечно) + порты ноды в эфемерном диапазоне. В NA_RESV_OURS — только наши. Зовётся
# БЕЗ $(…): обе переменные — результат, подоболочка их бы потеряла.
NA_RESV_OURS=""; NA_RESV_LIST=""
# _resv_minus <a|a-b> <наши порты через запятую> — токен без наших портов (по токену на
# строку). Ядро склеивает соседние порты в диапазон: наш 10085 и операторский 10086 читаются
# как «10085-10086», и сравнение токенов целиком записывало наш порт в операторские навсегда.
_resv_minus() {
    local t="$1" a b q
    a="${t%-*}"; b="${t#*-}"
    for q in $(tr ',' '\n' <<<"$2" | grep -E '^[0-9]+$' | sort -un || true); do
        (( q < a || q > b )) && continue
        (( q > a )) && { if (( q - 1 > a )); then echo "$a-$((q - 1))"; else echo "$a"; fi; }
        a=$(( q + 1 ))
    done
    (( a > b )) && return 0
    if (( b > a )); then echo "$a-$b"; else echo "$a"; fi
}
na_reserved_ports() {
    local prev="" cur t r p list=""
    prev="$(cat "$NA_RESV_STATE" 2>/dev/null || true)"
    cur="$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)"
    for t in ${cur//,/ }; do
        [[ "$t" =~ ^[0-9]+(-[0-9]+)?$ ]] || continue
        for r in $(_resv_minus "$t" "$prev"); do list+="${list:+,}$r"; done
    done
    NA_RESV_OURS=""
    for p in $(na_node_listen_ports | sort -un); do
        [[ "$p" =~ ^[0-9]+$ ]] || continue
        (( p >= NA_EPH_LO && p <= NA_EPH_HI )) || continue
        port_in_list "$p" "$list" && continue
        list+="${list:+,}$p"; NA_RESV_OURS+="${NA_RESV_OURS:+,}$p"
    done
    # ядро печатает список отсортированным — пишем так же, чтобы сверка ниже не спотыкалась
    NA_RESV_LIST=""
    [[ -n "$list" ]] && NA_RESV_LIST="$(printf '%s\n' "${list//,/$'\n'}" | sort -t- -k1,1n | paste -sd, -)"
    return 0
}
na_reserved_ports

# IPv6-форвардинг. С v4.2 по умолчанию не ставим (см. комментарий в файле ниже), но до v4.2
# его ставил наш же файл — нода, которая маршрутизирует v6 (WireGuard, v6-relay), после
# апгрейда и ребута молча теряла бы маршрутизацию. Авто: форвардинг включён и через ноду
# уже прошли v6-пакеты → оставляем и закрепляем 1 в optimize.conf (после ребута счётчик
# с нуля — без закрепления решение скакало бы). Не было пакетов, а включал его наш старый
# файл — предупреждаем: после ребута будет 0.
NA_IPV6_FORWARD="${NA_IPV6_FORWARD:-}"
[[ "$NA_IPV6_FORWARD" == auto ]] && NA_IPV6_FORWARD=""   # снять закреплённое в conf 0/1
if [[ -z "$NA_IPV6_FORWARD" && "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || echo 0)" == 1 ]]; then
    _v6n="$(awk '$1=="Ip6OutForwDatagrams"{print $2}' /proc/net/snmp6 2>/dev/null || true)"
    if [[ "$_v6n" =~ ^[0-9]+$ ]] && (( _v6n > 0 )); then
        NA_IPV6_FORWARD=1
        info "IPv6-форвардинг включён, через ноду уже прошло $_v6n v6-пакетов (WireGuard/relay?) — оставляю net.ipv6.conf.all.forwarding=1 (NA_IPV6_FORWARD=1 в optimize.conf; 0 — снять)"
    elif grep -sqE '^[[:space:]]*net\.ipv6\.conf\.all\.forwarding[[:space:]]*=[[:space:]]*1' "$SYSCTL_FILE"; then
        warn "IPv6-форвардинг включён — его ставила прошлая версия node-accelerator; с v4.2 не ставим (режим роутера глушит RA, на SLAAC-хостах уходит v6 default route). После ребута будет 0. Нода маршрутизирует IPv6? — NA_IPV6_FORWARD=1 ре-ран"
    fi
    unset _v6n
fi
[[ -z "$NA_IPV6_FORWARD" || "$NA_IPV6_FORWARD" =~ ^[01]$ ]] || { warn "NA_IPV6_FORWARD='$NA_IPV6_FORWARD' — ожидается 0|1|auto, беру авто"; NA_IPV6_FORWARD=""; }
NA_V6FWD_LINE="# net.ipv6.conf.all.forwarding — не ставим (NA_IPV6_FORWARD=${NA_IPV6_FORWARD:-авто})"
# sysctl не понимает комментарий в строке значения — пометка отдельной строкой
[[ "$NA_IPV6_FORWARD" == 1 ]] && NA_V6FWD_LINE="# NA_IPV6_FORWARD=1: нода маршрутизирует IPv6
net.ipv6.conf.all.forwarding      = 1"

backup_file "$SYSCTL_FILE" "$BACKUP"
backup_file "$SYSCTL_CT_FILE" "$BACKUP"
# Пишем во временный файл рядом (не *.conf — sysctl --system его не прочтёт): снимок
# исходных значений нужно снять ДО того, как наш файл начнёт действовать.
SYSCTL_NEW="$(mktemp /etc/sysctl.d/.na-sysctl.XXXXXX)"
SYSCTL_CT_NEW="$(mktemp /etc/sysctl.d/.na-sysctl-ct.XXXXXX)"
cat > "$SYSCTL_NEW" <<SYSCTL
# === node-accelerator / optimize (RAM-tier $TIER, ~${_mem_mb} MB) ===

# --- Network core ---
net.core.default_qdisc            = $QDISC
net.core.netdev_max_backlog       = 250000
net.core.somaxconn                = 65535
net.core.rmem_default             = $SOCK_DEF
net.core.wmem_default             = $SOCK_DEF
net.core.rmem_max                 = $SOCK_MAX
net.core.wmem_max                 = $SOCK_MAX
net.core.optmem_max               = $OPTMEM_MAX
# netdev_budget: сколько пакетов softirq дренирует за цикл (дефолт 300) — поднимаем под высокий PPS
net.core.netdev_budget            = 600
net.core.netdev_budget_usecs      = 8000
# RPS: глобальная таблица flow-привязок (дополняет per-queue настройку из na-rps)
net.core.rps_sock_flow_entries    = 32768

# --- TCP (под XanMod congestion=bbr == BBRv3) ---
net.ipv4.tcp_congestion_control   = bbr
net.ipv4.tcp_fastopen             = $TFO_VAL
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_tw_reuse             = 1
net.ipv4.tcp_fin_timeout          = 15
# keepalive 1200с: 300с резало клиентов за NAT/мобилой раньше, чем доходила проба.
net.ipv4.tcp_keepalive_time       = 1200
net.ipv4.tcp_keepalive_intvl      = 30
net.ipv4.tcp_keepalive_probes     = 5
net.ipv4.tcp_max_syn_backlog      = 65535
net.ipv4.tcp_max_tw_buckets       = 2000000
net.ipv4.tcp_mtu_probing          = 1
# Floor the probe MSS well above the kernel default of 48: with mtu_probing on,
# repeated RTOs on a lossy link make the kernel suspect a PMTU black hole and
# ratchet the send MSS down toward this floor. At 48B a segment is ~97% header
# overhead and throughput collapses with no recovery. 512 keeps probing useful
# for genuine black holes while never destroying goodput (and stays above the
# CVE-2019-11479 mitigation minimum).
net.ipv4.tcp_min_snd_mss          = 512
net.ipv4.tcp_no_metrics_save      = 1
net.ipv4.tcp_rfc1337              = 1
net.ipv4.tcp_sack                 = 1
net.ipv4.tcp_window_scaling       = 1
# 131072 — дефолт ядра с 4.20 (первое окно 64К). Прежнее 87380 из старых гайдов сужало
# стартовое окно приёма на каждом соединении.
net.ipv4.tcp_rmem                 = 4096 131072 $TCP_MAX
net.ipv4.tcp_wmem                 = 4096 65536 $TCP_MAX
net.ipv4.tcp_notsent_lowat        = 131072
net.ipv4.tcp_ecn                  = $TCP_ECN_MODE
net.ipv4.ip_local_port_range      = 10000 65535

# --- UDP (QUIC/Hysteria2/TUIC). Потолок буфера берётся из rmem_max выше. ---
net.ipv4.udp_rmem_min             = 16384
net.ipv4.udp_wmem_min             = 16384

# --- IP forwarding (Docker bridge-сети) ---
# Только IPv4. net.ipv6.conf.all.forwarding=1 переводит ядро в режим роутера: при
# accept_ra=1 оно перестаёт принимать RA, и на хостах с ядерным SLAAC v6 default route
# истекает через router lifetime — нода молча теряет IPv6. xray в host-network форвардинг
# не нужен вовсе, а Docker с IPv6 включает v6-форвардинг сам при старте демона.
net.ipv4.ip_forward               = 1
net.ipv4.conf.all.forwarding      = 1
$NA_V6FWD_LINE

# --- Conntrack: timeout здесь (tunable CT_EST_TIMEOUT); ёмкость (max/buckets) —
# отдельным drop-in ниже, масштабируется от RAM (99-node-accelerator-conntrack.conf),
# чтобы мелкая VPS под флудом не словила OOM в ядре ---
net.netfilter.nf_conntrack_tcp_timeout_established = $CT_EST_TIMEOUT

# --- SYN flood (ядро) ---
net.ipv4.tcp_syncookies           = 1
net.ipv4.tcp_synack_retries       = 2
net.ipv4.tcp_syn_retries          = 2

# --- Anti-spoof / ICMP ---
# rp_filter=2 (loose): на VPN-нодах с host-network часто асимметричный роутинг,
# strict (1) рубит легитимные пакеты.
net.ipv4.conf.all.rp_filter                = 2
net.ipv4.conf.default.rp_filter            = 2
net.ipv4.conf.all.accept_source_route      = 0
net.ipv4.conf.default.accept_source_route  = 0
net.ipv4.conf.all.send_redirects           = 0
net.ipv4.conf.default.send_redirects       = 0
net.ipv4.conf.all.accept_redirects         = 0
net.ipv4.conf.default.accept_redirects     = 0
net.ipv4.conf.all.secure_redirects         = 0
net.ipv4.icmp_echo_ignore_broadcasts       = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv6.conf.all.accept_redirects         = 0
net.ipv6.conf.all.accept_source_route      = 0

# --- Память ---
vm.swappiness                = 10
vm.dirty_ratio               = 10
vm.dirty_background_ratio    = 5
vm.overcommit_memory         = $OVERCOMMIT
vm.max_map_count             = $MAP_COUNT

# --- Файловые дескрипторы (потолки — не ниже, чем было на хосте) ---
fs.file-max                   = $FILE_MAX
fs.nr_open                    = $NR_OPEN
fs.inotify.max_user_watches   = $INOTIFY_WATCHES
fs.inotify.max_user_instances = $INOTIFY_INST

# --- Паника ядра: перезагрузиться самой, а не висеть до тикета хостеру ---
kernel.panic                  = $KPANIC
SYSCTL
if [[ -n "$NA_RESV_LIST" ]]; then
    cat >> "$SYSCTL_NEW" <<SYSCTL

# --- Порты ноды внутри ip_local_port_range: эфемерные исходящие их не займут ---
# (резерв оператора сохранён; наши — ${NA_RESV_OURS:-нет})
net.ipv4.ip_local_reserved_ports = $NA_RESV_LIST
SYSCTL
fi

# Ёмкость conntrack под RAM ноды: ~320 B на запись, держим таблицу ≤ ~1/8 RAM, чтобы
# под флудом мелкая VPS не упёрлась в OOM ядра. Потолок 2M, пол 262144 (как было).
_mem_kb="$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 1048576)"
CT_MAX=$(( _mem_kb * 1024 / 8 / 320 ))
[[ "$CT_MAX" -gt 2000000 ]] && CT_MAX=2000000
[[ "$CT_MAX" -lt 262144  ]] && CT_MAX=262144
# Не ниже двойного текущего числа записей: потолок, поднятый руками под нагрузку (или расчёт
# после уменьшения RAM), опустился бы на ходу — «table full» и дроп новых соединений.
# Но не больше четверти RAM: под флудом каждый ре-ран удваивал бы таблицу до OOM (ниже уже занятого
# с запасом в восьмую часть не опускаем и тогда).
_ct_now="$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || true)"
if [[ "$_ct_now" =~ ^[0-9]+$ ]]; then
    _ct_want=$(( _ct_now * 2 )); _ct_cap=$(( _mem_kb * 1024 / 4 / 320 ))
    (( _ct_cap < _ct_now + _ct_now / 8 )) && _ct_cap=$(( _ct_now + _ct_now / 8 ))
    (( _ct_want > _ct_cap )) && _ct_want="$_ct_cap"
    if (( _ct_want > CT_MAX )); then
        warn "conntrack: занято $_ct_now записей — потолок по RAM ($CT_MAX) мал, ставлю $_ct_want (проверь, кто держит соединения: na-diagnose)"
        CT_MAX="$_ct_want"
    fi
fi
unset _ct_now _ct_want _ct_cap
# Хэш conntrack ядро выделяет целыми страницами (nf_ct_alloc_hashtable: roundup до
# PAGE_SIZE/8 корзин — 512 на 4K) и nf_conntrack_buckets при чтении отдаёт уже
# округлённый размер. Пишем сразу его: иначе сверка ниже почти на любой ноде ≥ 1 ГБ
# (четверть max не кратна 512) печатала «не применились (ядро/контейнер не дал
# записать?)» вместо ✔ — ложная тревога в каждом прогоне.
_pg="$(getconf PAGESIZE 2>/dev/null || true)"; [[ "$_pg" =~ ^[0-9]+$ ]] && (( _pg >= 4096 )) || _pg=4096
CT_BUCKETS=$(( (CT_MAX / 4 + _pg / 8 - 1) / (_pg / 8) * (_pg / 8) ))
cat > "$SYSCTL_CT_NEW" <<CT
# node-accelerator: ёмкость conntrack под RAM этой ноды (~$(( _mem_kb / 1024 )) MB)
net.netfilter.nf_conntrack_max     = $CT_MAX
net.netfilter.nf_conntrack_buckets = $CT_BUCKETS
CT
info "conntrack: max=$CT_MAX buckets=$CT_BUCKETS (под ~$(( _mem_kb / 1024 )) MB RAM)"

modprobe tcp_bbr 2>/dev/null || true
modprobe nf_conntrack 2>/dev/null || true

# sysctl_snapshot — «ключ<TAB>текущее значение» для ключей со stdin
sysctl_snapshot() {
    local k v
    while IFS= read -r k; do
        [[ -n "$k" && -e "/proc/sys/${k//.//}" ]] || continue
        v="$(sysctl -n "$k" 2>/dev/null)" || continue
        printf '%s\t%s\n' "$k" "$v"
    done
}
if [[ "$SYSCTL_FIRST" == 1 ]]; then
    mkdir -p "$STATE_DIR"
    {
        # ip_local_reserved_ports — всегда: даже если сейчас нечего резервировать, ре-ран
        # может начать его писать, а откат должен вернуть значение оператора
        { sysctl_keys "$SYSCTL_NEW" "$SYSCTL_CT_NEW" | cut -f1; echo net.ipv4.ip_local_reserved_ports; } \
            | sort -u | sysctl_snapshot
    } > "$SYSCTL_ORIG.tmp" 2>/dev/null && mv -f "$SYSCTL_ORIG.tmp" "$SYSCTL_ORIG" || rm -f "$SYSCTL_ORIG.tmp"
    [[ -s "$SYSCTL_ORIG" ]] && info "снимок исходных значений sysctl: $SYSCTL_ORIG (для отката без ребута)"
elif [[ -s "$SYSCTL_ORIG" ]]; then
    # Новая версия начала ставить ключ, которого не было ни в снимке, ни в прежних наших
    # файлах: в ядре ещё исходное значение — дописываем, иначе откат вернул бы всё, кроме него.
    comm -23 <(sysctl_keys "$SYSCTL_NEW" "$SYSCTL_CT_NEW" | cut -f1 | sort -u) \
             <({ cut -f1 "$SYSCTL_ORIG"; sysctl_keys "$SYSCTL_FILE" "$SYSCTL_CT_FILE" | cut -f1; } | sort -u) \
        | sysctl_snapshot > "$SYSCTL_ORIG.add" 2>/dev/null || true
    [[ -s "$SYSCTL_ORIG.add" ]] && cat "$SYSCTL_ORIG.add" >> "$SYSCTL_ORIG"
    rm -f "$SYSCTL_ORIG.add"
fi
chmod 0644 "$SYSCTL_NEW" "$SYSCTL_CT_NEW"
mv -f "$SYSCTL_NEW" "$SYSCTL_FILE"
mv -f "$SYSCTL_CT_NEW" "$SYSCTL_CT_FILE"
echo "tcp_bbr"      > /etc/modules-load.d/na-bbr.conf
echo "nf_conntrack" > /etc/modules-load.d/na-conntrack.conf
sysctl --system >/dev/null 2>&1 || true
# Своих портов больше нет, а прошлым прогоном мы их резервировали — `sysctl --system`
# ключ, который никто не задаёт, не сбрасывает: возвращаем значение оператора руками.
if [[ -z "$NA_RESV_LIST" && -s "$NA_RESV_STATE" && -w /proc/sys/net/ipv4/ip_local_reserved_ports ]]; then
    # вычитаем только свои: `sysctl --system` выше мог только что применить резерв, который
    # оператор добавил своим файлом, — пустая запись стирала и его
    _keep=""
    for _t in $(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null | tr ',' ' '); do
        [[ "$_t" =~ ^[0-9]+(-[0-9]+)?$ ]] || continue
        for _r in $(_resv_minus "$_t" "$(cat "$NA_RESV_STATE")"); do _keep+="${_keep:+,}$_r"; done
    done
    printf '%s\n' "$_keep" > /proc/sys/net/ipv4/ip_local_reserved_ports 2>/dev/null || true
    unset _keep _t _r
fi
if [[ -n "$NA_RESV_OURS" ]]; then
    mkdir -p "$STATE_DIR"; printf '%s\n' "$NA_RESV_OURS" > "$NA_RESV_STATE"
    ok "ip_local_reserved_ports: порты ноды $NA_RESV_OURS вынесены из эфемерного диапазона (итог: $NA_RESV_LIST)"
else
    rm -f "$NA_RESV_STATE"
    info "ip_local_reserved_ports: портов ноды в эфемерном диапазоне не нашёл (xray ещё не запущен? ре-ран optimize после старта ноды)"
fi

# ─── Сверка: действуют ли НАШИ значения ──────────────────────────────────────
# Файл, который сортируется позже нашего (99-tuning.conf > 99-node-accelerator.conf),
# молча перебивает ключи — на ноде флота так буферы урезались до 16M, а optimize печатал
# «применено». Сверяем ядро с нашими файлами и называем виновника.
# sysctl_conf_order — файлы в порядке применения (последний, задавший ключ, побеждает):
# как у systemd-sysctl и `sysctl --system` — по ИМЕНИ через все каталоги, одноимённый в
# /etc перекрывает /run и /usr/lib; /etc/sysctl.conf procps дочитывает последним.
sysctl_conf_order() {
    local out="" d f b
    if command -v systemd-analyze >/dev/null 2>&1; then
        out="$(systemd-analyze cat-config sysctl.d 2>/dev/null | sed -nE 's|^# (/[^ ]+\.conf)$|\1|p' || true)"
    fi
    if [[ -z "$out" ]]; then
        local -A seen=()
        for d in /etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d; do
            for f in "$d"/*.conf; do
                [[ -f "$f" ]] || continue
                b="${f##*/}"; [[ -n "${seen[$b]:-}" ]] || seen[$b]="$f"
            done
        done
        out="$(for b in "${!seen[@]}"; do printf '%s\t%s\n' "$b" "${seen[$b]}"; done | LC_ALL=C sort | cut -f2-)"
    fi
    printf '%s\n' "$out"
    [[ -f /etc/sysctl.conf ]] && echo /etc/sysctl.conf
    return 0
}
# sysctl_winner <ключ> — «файл<TAB>значение» последнего файла, задающего ключ.
sysctl_winner() {
    local k="$1" f kv w="" wv=""
    while IFS= read -r f; do
        [[ -n "$f" && -f "$f" ]] || continue
        kv="$(sysctl_keys "$f" | awk -F'\t' -v k="$k" '$1 == k { v = $2; n = 1 } END { if (n) print v; else exit 1 }')" || continue
        w="$f"; wv="$kv"
    done < <(sysctl_conf_order)
    [[ -n "$w" ]] && printf '%s\t%s\n' "$w" "$wv"
    return 0
}
_sy_norm() { tr -s '[:space:]' ' ' <<<"$1" | sed -E 's/^ //; s/ $//'; }
sysctl_verify() {
    local f k want have win wf wv nb="" p ok_all=1 miss
    for f in "$@"; do
        [[ -f "$f" ]] || continue
        while IFS=$'\t' read -r k want; do
            # BBR — своё сообщение ниже; ключа нет в этом ядре — сверять нечего
            [[ "$k" == net.ipv4.tcp_congestion_control ]] && continue
            [[ -e "/proc/sys/${k//.//}" ]] || continue
            have="$(_sy_norm "$(sysctl -n "$k" 2>/dev/null || true)")"; want="$(_sy_norm "$want")"
            [[ "$have" == "$want" ]] && continue
            if [[ "$k" == net.ipv4.ip_local_reserved_ports ]]; then
                # ядро сливает соседние порты в диапазон — сверяем покрытие, а не строку
                miss=""
                for p in ${want//,/ }; do port_in_list "${p%-*}" "$have" && port_in_list "${p#*-}" "$have" || miss+=" $p"; done
                [[ -z "$miss" ]] && continue
            fi
            ok_all=0
            win="$(sysctl_winner "$k")"; wf="${win%%$'\t'*}"; wv="${win#*$'\t'}"
            if [[ -n "$wf" && "$wf" != "$f" ]]; then
                warn "sysctl $k = ${have:-?}, а $f ставит $want — перебивает $wf (применяется позже${wv:+: $wv}). Осознанно — оставь; иначе убери ключ оттуда"
            else
                nb+="${nb:+, }$k=${have:-?} (ждали $want)"
            fi
        done < <(sysctl_keys "$f")
    done
    [[ -n "$nb" ]] && warn "sysctl: не применились (ядро/контейнер не дал записать?): $nb"
    [[ "$ok_all" == 1 ]] && ok "sysctl: значения наших файлов действуют (перебивающих файлов нет)"
    return 0
}
sysctl_verify "$SYSCTL_FILE" "$SYSCTL_CT_FILE"

if [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" == "bbr" ]]; then
    ok "BBR активен (под XanMod это BBRv3)"
else
    warn "BBR пока не активен — модуль/ядро подхватятся после reboot"
fi

# ─── 4. Лимиты ───────────────────────────────────────────────────────────────
title "Лимиты nofile/nproc"
backup_file /etc/security/limits.conf "$BACKUP"
sed -i '/# === node-accelerator ===/,/# === \/node-accelerator ===/d' /etc/security/limits.conf
cat >> /etc/security/limits.conf <<'LIMITS'
# === node-accelerator ===
*       soft    nofile  1048576
*       hard    nofile  1048576
*       soft    nproc   1048576
*       hard    nproc   1048576
root    soft    nofile  1048576
root    hard    nofile  1048576
# === /node-accelerator ===
LIMITS

mkdir -p /etc/systemd/system.conf.d /etc/systemd/user.conf.d
cat > /etc/systemd/system.conf.d/na-limits.conf <<'L'
[Manager]
DefaultLimitNOFILE=1048576
DefaultLimitNPROC=1048576
L
cp /etc/systemd/system.conf.d/na-limits.conf /etc/systemd/user.conf.d/na-limits.conf

# Учёт — чтобы откат снял только НАШУ строку, а не такую же, стоявшую до нас. При первой установке
# заводим его и пустым: без файла откат принимает установку за старую (до v4.4) и снимает обе.
if [[ ! -f "$STATE_DIR/optimize.installed" && ! -f "$STATE_DIR/pam-limits.added" ]]; then
    mkdir -p "$STATE_DIR"; : > "$STATE_DIR/pam-limits.added"
fi
for pam in common-session common-session-noninteractive; do
    f="/etc/pam.d/$pam"
    if [[ -f "$f" ]] && ! grep -q '^session.*pam_limits.so' "$f"; then
        echo "session required pam_limits.so" >> "$f"
        mkdir -p "$STATE_DIR"; echo "$f" >> "$STATE_DIR/pam-limits.added"
    fi
done
ok "nofile/nproc → 1048576 (shell-сессии подхватят после перелогина)"

# ─── 5. RPS/RFS/XPS — раскидываем softirq по ядрам ───────────────────────────
title "RPS/RFS/XPS (масштабирование приёма пакетов по ядрам)"
# Интерфейс детектим ЗДЕСЬ (раньше это делала секция 6 «NIC tuning»): имя нужно вшить
# в ExecStart юнита RPS — на буте default route появляется ПОЗЖЕ network-online.target,
# и автодетект в этот момент пуст (issue #30). Секция 6 берёт уже готовое значение.
NIC="$(default_iface || true)"
NA_XPS="${NA_XPS:-0}"
[[ "$NA_XPS" =~ ^[01]$ ]] || { warn "NA_XPS='$NA_XPS' — ожидается 0|1, беру 0"; NA_XPS=0; }
# Снимок исходных масок очередей — при ПЕРВОМ применении (хелпера ещё нет): откат
# возвращает их без ребута, а хелпер — когда RPS на этой ноде не нужен. На ре-ране в
# sysfs уже наши маски, и «исходными» записались бы они.
RPS_ORIG="$STATE_DIR/rps-orig.tsv"
if [[ ! -e /usr/local/sbin/na-rps-setup && ! -f "$RPS_ORIG" ]]; then
    mkdir -p "$STATE_DIR"
    for _q in /sys/class/net/*/queues/rx-*/rps_cpus /sys/class/net/*/queues/rx-*/rps_flow_cnt \
              /sys/class/net/*/queues/tx-*/xps_cpus; do
        [[ -r "$_q" ]] || continue
        case "$_q" in /sys/class/net/lo/*|/sys/class/net/veth*|/sys/class/net/docker*|/sys/class/net/br-*) continue;; esac
        _v="$(cat "$_q" 2>/dev/null)" || continue
        # `[[ -z ]] ||`, а не `[[ -n ]] &&`: пустое значение у последней очереди дало бы
        # циклу rc=1, и снимок молча выбросился бы вместо записи
        [[ -z "$_v" ]] || printf '%s\t%s\n' "$_q" "$_v"
    done > "$RPS_ORIG.tmp" 2>/dev/null && mv -f "$RPS_ORIG.tmp" "$RPS_ORIG" || rm -f "$RPS_ORIG.tmp"
    unset _q _v
fi
cat > /usr/local/sbin/na-rps-setup <<'RPS'
#!/usr/bin/env bash
# Включает Receive Packet Steering на основном интерфейсе (XPS — только с NA_XPS=1).
# На virtio/single-queue VPS весь RX-softirq иначе висит на cpu0 — это потолок PPS.
#
# RPS нужен не везде. На 1 vCPU размазывать нечего, а когда RX-очередей не меньше, чем
# ядер, приём уже раскидан аппаратно (RSS): программный RPS поверх него только гоняет
# пакеты между CPU (на ноде флота — NIC с 12 аппаратными очередями). Там RPS не
# включаем, а маски прошлых версий возвращаем к исходным (снимок optimize) или к 0.
# XPS по умолчанию не трогаем вовсе: раскладку TX-очередей по CPU задаёт драйвер
# (virtio/ena — очередь на ядро), а маска «все CPU» её затирала.
#
# Почему тут ожидание маршрута и два фолбэка: network-online.target на буте
# достигается РАНЬШЕ, чем в таблице появляется default route (гонка с dhcpcd, та же,
# что известна по /etc/resolv.conf). Прежняя версия в этот момент молча делала exit 0,
# и юнит с RemainAfterExit навсегда оставался active (exited) с НЕприменённым RPS —
# отказ был полностью бесшумным (issue #30). Теперь: имя NIC с момента optimize →
# ожидание маршрута → все физические интерфейсы → отказ с ненулевым кодом.
set -u
want="${1:-}"
sysdir=/sys/class/net
orig=/var/lib/node-accelerator/rps-orig.tsv
# orig_val <путь sysfs> — значение из снимка optimize (rc=1 — снимка/записи нет)
orig_val() { [ -r "$orig" ] && awk -F'\t' -v p="$1" '$1 == p { v = $2; n = 1 } END { if (n) print v; else exit 1 }' "$orig"; }

nics=""
# 1) Интерфейс, определённый при установке. После смены ядра он мог переименоваться
#    (eth0→ens18) — тогда имени в /sys нет, и полагаться на него нельзя.
if [ -n "$want" ] && [ -d "$sysdir/$want" ]; then
    nics="$want"
else
    [ -n "$want" ] && echo "na-rps: интерфейс '$want' не найден — автодетект" >&2
    # 2) Ждём default route до ~20 с: сеть на буте поднимается позже юнита.
    i=0
    while [ "$i" -lt 20 ]; do
        # токен после `dev`, а не $5: `default dev venet0 scope link` (OpenVZ) и multipath
        # (нода без IPv4 — default route только v6)
        for fam in -4 -6; do
            nics="$(ip -o "$fam" route show default 2>/dev/null \
                    | awk '!f { for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); f = 1; break } }')"
            [ -n "$nics" ] && break 2
        done
        i=$((i + 1))
        sleep 1
    done
    # 3) Маршрута нет и через 20 с (IPv6-only, бридж без default) — берём ВСЕ
    #    физические интерфейсы: RPS на лишнем NIC безвреден, отсутствующий — потолок PPS.
    if [ -z "$nics" ]; then
        for d in "$sysdir"/*/device; do
            [ -e "$d" ] || continue
            n="${d%/device}"; n="${n##*/}"
            case "$n" in lo|veth*|docker*|br-*) continue;; esac
            nics="${nics:+$nics }$n"
        done
        [ -n "$nics" ] && echo "na-rps: default route не появился за 20с — беру физические: $nics" >&2
    fi
fi

ncpu="$(nproc)"
# Битовая маска всех CPU в формате rps_cpus (группы по 32 бита, старшая первой).
mask="$(awk -v n="$ncpu" 'BEGIN{
    s=""; while(n>0){ b=(n>=32?32:n); n-=32;
        v=(b>=32?4294967295:(2^b)-1);
        s=(s==""?sprintf("%x",v):sprintf("%x,%s",v,s)); } print (s==""?"0":s) }')"
# размер таблицы задаёт наш sysctl-файл; здесь — только если она пуста (0 выключает RFS):
# безусловная запись перебивала значение оператора из более позднего sysctl.d на каждом буте
[ "$(cat /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null || echo 0)" = 0 ] \
    && echo 32768 > /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null || true

applied=0
for NIC in $nics; do
    [ -d "$sysdir/$NIC" ] || continue
    rxq=0
    for q in "$sysdir/$NIC"/queues/rx-*; do [ -e "$q" ] && rxq=$((rxq + 1)); done
    if [ "$ncpu" -le 1 ] || [ "$rxq" -ge "$ncpu" ]; then
        for q in "$sysdir/$NIC"/queues/rx-*; do
            [ -e "$q/rps_cpus" ] && { orig_val "$q/rps_cpus" || echo 0; } > "$q/rps_cpus" 2>/dev/null || true
            [ -e "$q/rps_flow_cnt" ] && { orig_val "$q/rps_flow_cnt" || echo 0; } > "$q/rps_flow_cnt" 2>/dev/null || true
        done
        # Маркер успеха: RPS сознательно не включён (а не «не применился»).
        echo "na-rps: NIC=$NIC rps=off rxq=$rxq cpus=$ncpu (RSS/1 CPU — RPS не нужен)"
    else
        # RFS: таблица потоков делится между очередями (Documentation/networking/scaling.rst:
        # rps_flow_cnt = rps_sock_flow_entries / N, при одной очереди — вся). Прежние 4096 на
        # одну очередь virtio давали восьмую часть таблицы: на тысячах соединений записи
        # вытесняли друг друга, и пакеты уезжали не на то ядро. Степень двойки — вниз.
        cnt=32768; while [ "$cnt" -gt 256 ] && [ $((cnt * rxq)) -gt 32768 ]; do cnt=$((cnt / 2)); done
        for q in "$sysdir/$NIC"/queues/rx-*; do
            [ -e "$q/rps_cpus" ] && echo "$mask" > "$q/rps_cpus" 2>/dev/null || true
            [ -e "$q/rps_flow_cnt" ] && echo "$cnt" > "$q/rps_flow_cnt" 2>/dev/null || true
        done
        # sysfs только на чтение (LXC): запись молча не проходит — говорим об этом, а не «маска 7»
        if [ -e "$sysdir/$NIC/queues/rx-0/rps_cpus" ] && ! grep -q '[1-9a-f]' "$sysdir/$NIC/queues/rx-0/rps_cpus" 2>/dev/null; then
            echo "na-rps: NIC=$NIC rps=ro cpus=$ncpu (маска не записалась)"; applied=1; continue
        fi
        # Эта строка — маркер успеха в журнале: её отсутствие в `journalctl -u na-rps`
        # означает, что RPS не применён, чем бы ни рапортовал статус юнита.
        echo "na-rps: NIC=$NIC mask=$mask cpus=$ncpu rxq=$rxq flow_cnt=$cnt"
    fi
    if [ "${NA_XPS:-0}" = 1 ]; then
        for q in "$sysdir/$NIC"/queues/tx-*; do
            [ -e "$q/xps_cpus" ] && echo "$mask" > "$q/xps_cpus" 2>/dev/null || true
        done
        echo "na-rps: NIC=$NIC xps=$mask"
    else
        # XPS не наш: возвращаем только то, что записали прошлые версии (есть в снимке)
        for q in "$sysdir/$NIC"/queues/tx-*; do
            [ -e "$q/xps_cpus" ] || continue
            v="$(orig_val "$q/xps_cpus")" && echo "$v" > "$q/xps_cpus" 2>/dev/null || true
        done
    fi
    applied=1
done

# Молчаливый exit 0 здесь и делал «зелёный юнит при выключенном RPS» — падаем честно,
# юнит перезапустится (Restart=on-failure) и отказ будет виден в статусе.
if [ "$applied" -ne 1 ]; then
    echo "na-rps: no usable interface (default route not found, no physical NIC) — giving up" >&2
    exit 1
fi
RPS
chmod +x /usr/local/sbin/na-rps-setup

# Restart= для Type=oneshot systemd принимает с v244 (в матрице поддержки минимум —
# Debian 11 с 247 и Ubuntu 20.04 с 245, так что версию не гейтим). StartLimit* — чтобы
# нода без сети не перезапускала юнит вечно: после 5 неудач он остаётся failed и виден.
cat > /etc/systemd/system/na-rps.service <<EOF
[Unit]
Description=node-accelerator RPS/RFS/XPS tuning
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=NA_XPS=${NA_XPS}
ExecStart=/usr/local/sbin/na-rps-setup ${NIC:-}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
# Уже активный oneshot с RemainAfterExit=yes `enable --now` повторно НЕ запускает —
# ре-ран переписывал хелпер, а rps_cpus оставался старым (после гонки с маршрутом на
# буте — нулём), при этом печатался ok. Поэтому: enable + явный restart на каждом прогоне.
systemctl enable na-rps.service >/dev/null 2>&1 || true
if systemctl restart na-rps.service >/dev/null 2>&1; then
    # строка хелпера — что вышло на деле: «mask=…», «rps=off» (RSS/1 CPU) или «rps=ro»
    # (sysfs только на чтение, контейнер). Раньше ✔ «применён» печатался и там.
    _rl="$(NA_XPS="$NA_XPS" /usr/local/sbin/na-rps-setup ${NIC:+"$NIC"} 2>/dev/null | grep -m1 '^na-rps: NIC=' || true)"
    if [[ "$_rl" == *"rps=ro"* ]]; then info "${_rl#na-rps: } — ядро не даёт менять очереди (контейнер)"
    else ok "RPS: ${_rl:-применён} — $(nproc) ядер; XPS — $([[ "$NA_XPS" == 1 ]] && echo 'все CPU (NA_XPS=1)' || echo 'раскладка драйвера')"; fi
    unset _rl
else
    warn "na-rps.service: не удалось применить RPS — проверь journalctl -u na-rps.service"
fi

# ─── 6. NIC tuning ───────────────────────────────────────────────────────────
title "Сетевая карта (кольца, offload'ы, qdisc)"
NA_TSO="${NA_TSO:-}"
[[ "$NA_TSO" == auto ]] && NA_TSO=""   # вернуть «решает драйвер»: пустой ENV значит «как в conf»
[[ -z "$NA_TSO" || "$NA_TSO" =~ ^(on|off)$ ]] || { warn "NA_TSO='$NA_TSO' — ожидается on|off|auto, беру auto (решает драйвер)"; NA_TSO=""; }
# Снимок исходных настроек карты — при ПЕРВОМ применении (юнита ещё нет), для отката.
NIC_ORIG="$STATE_DIR/nic-orig.tsv"
if [[ -n "$NIC" && ! -f "$NIC_ORIG" && ! -f /etc/systemd/system/na-nic-tune.service ]]; then
    mkdir -p "$STATE_DIR"
    {
        printf 'nic\t%s\n' "$NIC"
        printf 'txqueuelen\t%s\n' "$(cat "/sys/class/net/$NIC/tx_queue_len" 2>/dev/null || true)"
        ethtool -k "$NIC" 2>/dev/null \
            | awk '$1 ~ /^(tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload|large-receive-offload|scatter-gather):$/ && $0 !~ /\[fixed\]/ { sub(/:$/, "", $1); print $1 "\t" $2 }' || true
    } > "$NIC_ORIG.tmp" 2>/dev/null && mv -f "$NIC_ORIG.tmp" "$NIC_ORIG" || rm -f "$NIC_ORIG.tmp"
fi
cat > /usr/local/sbin/na-nic-setup <<'NICS'
#!/usr/bin/env bash
# na-nic-setup [<NIC>] — кольца, offload'ы и txqueuelen основного интерфейса (ставит
# optimize.sh, снимает rollback). Идемпотентно: уже настроенную карту не трогает — смена
# размера колец на многих драйверах роняет линк на пару секунд.
#
# TSO/GSO/SG НЕ включаем: по умолчанию их уже включил драйвер — везде, где они работают (до v4.4
# тут стояло безусловное `ethtool -K … gso on tso on`). Исключение — Realtek r8169: у части чипов
# с SG/TSO зависает передача («NETDEV WATCHDOG: transmit queue timed out»), о чём сказано в самом
# исходнике драйвера, — и всё же с ядра 6.13 он включает их сам на RTL8168h, RTL8125B и новее. Наш
# XanMod — как раз такое ядро: боевой дедик ловил 20–45 сбросов передачи в сутки, пока карта не
# зависла совсем и нода не пропала из сети до жёсткой перезагрузки. Поэтому на r8169 выключаем, и
# на КАЖДОЙ карте машины: под мостом, бондом или VLAN основной интерфейс — виртуальный.
# NA_TSO=off|on — явный выбор оператора для основного интерфейса (off лечит «Detected Hardware
# Unit Hang» у части Intel e1000e; on на r8169 — на свой риск).
set -u
want="${1:-}"
sysdir=/sys/class/net

nics=""
if [ -n "$want" ] && [ -d "$sysdir/$want" ]; then
    nics="$want"
else
    # имя с момента optimize могло измениться вместе с ядром (eth0→ens18); default route на
    # буте появляется позже network-online.target — та же гонка, что у na-rps-setup
    [ -n "$want" ] && echo "na-nic: интерфейс '$want' не найден — автодетект" >&2
    i=0
    while [ "$i" -lt 20 ]; do
        for fam in -4 -6; do
            nics="$(ip -o "$fam" route show default 2>/dev/null \
                    | awk '!f { for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); f = 1; break } }')"
            [ -n "$nics" ] && break 2
        done
        i=$((i + 1)); sleep 1
    done
fi

# ring_vals <NIC> <rx|tx> → «сейчас максимум» (пусто — драйвер кольца не отдаёт)
ring_vals() {
    ethtool -g "$1" 2>/dev/null | awk -v w="$2:" '
        /^Pre-set maximums/          { s = 1; next }
        /^Current hardware settings/ { s = 2; next }
        tolower($1) == w && $2 ~ /^[0-9]+$/ { if (s == 1) m = $2; else if (s == 2) c = $2 }
        END { if (c != "" && m != "") print c, m }'
}
# feat <NIC> <имя> → on|off|«on [fixed]»|«off [fixed]»
feat() { ethtool -k "$1" 2>/dev/null | awk -v f="$2:" '$1 == f { sub(/^[^:]*:[[:space:]]*/, ""); print; exit }'; }
# set_feat <NIC> <короткое имя> <полное имя> <on|off> — только если отличается и не [fixed]
set_feat() {
    local cur; cur="$(feat "$1" "$3")"
    case "$cur" in "$4"|"$4 "*|*"[fixed]"*|"") return 0 ;; esac
    ethtool -K "$1" "$2" "$4" >/dev/null 2>&1 || echo "na-nic: NIC=$1 $2 $4 — драйвер отказал" >&2
}

if [ "${NA_TSO:-}" != on ]; then
    for p in "$sysdir"/*; do
        drv="$(readlink "$p/device/driver" 2>/dev/null)"
        [ "${drv##*/}" = r8169 ] || continue
        set_feat "${p##*/}" tso tcp-segmentation-offload off
        set_feat "${p##*/}" sg scatter-gather off
        echo "na-nic: r8169 ${p##*/} tso=$(feat "${p##*/}" tcp-segmentation-offload) sg=$(feat "${p##*/}" scatter-gather)"
    done
fi

RING=4096
applied=0
for NIC in $nics; do
    [ -d "$sysdir/$NIC" ] || continue
    drv="$(readlink "$sysdir/$NIC/device/driver" 2>/dev/null)"; drv="${drv##*/}"
    # Кольца: до 4096, но не выше максимума карты и никогда не вниз. `-G rx 4096 tx 4096`
    # одной командой карта с меньшим максимумом (virtio 256/1024, ena tx 1024, tg3 2047/511)
    # отвергала ЦЕЛИКОМ, и кольца оставались дефолтными.
    # hv_netvsc не трогаем: там это не кольца карты, а буферы обмена с гипервизором, и их
    # смена пересоздаёт канал целиком.
    args=""
    for w in rx tx; do
        [ "$drv" = hv_netvsc ] && break
        set -- $(ring_vals "$NIC" "$w")
        [ $# -eq 2 ] || continue
        t="$RING"; [ "$2" -lt "$t" ] && t="$2"
        [ "$1" -lt "$t" ] && args="$args $w $t"
    done
    # shellcheck disable=SC2086  # список аргументов — нарочно словами
    [ -n "$args" ] && { ethtool -G "$NIC" $args >/dev/null 2>&1 || echo "na-nic: NIC=$NIC ethtool -G$args — драйвер отказал" >&2; }
    set_feat "$NIC" gro generic-receive-offload on
    set_feat "$NIC" lro large-receive-offload off
    case "${NA_TSO:-}" in
        # без SG ядро молча оставляет TSO выключенным
        on)  set_feat "$NIC" sg scatter-gather on; set_feat "$NIC" tso tcp-segmentation-offload on ;;
        off) set_feat "$NIC" tso tcp-segmentation-offload off ;;
    esac
    [ "$(cat "$sysdir/$NIC/tx_queue_len" 2>/dev/null || echo 0)" = 10000 ] || ip link set dev "$NIC" txqueuelen 10000 2>/dev/null || true
    r=""
    for w in rx tx; do set -- $(ring_vals "$NIC" "$w"); [ $# -eq 2 ] && r="$r $w=$1/$2"; done
    # строка-маркер: факты ПОСЛЕ настройки, а не то, что собирались сделать
    echo "na-nic: NIC=$NIC driver=${drv:-?}${r:- ring=н/д} gro=$(feat "$NIC" generic-receive-offload) tso=$(feat "$NIC" tcp-segmentation-offload) lro=$(feat "$NIC" large-receive-offload) txqueuelen=$(cat "$sysdir/$NIC/tx_queue_len" 2>/dev/null)"
    applied=1
done
if [ "$applied" -ne 1 ]; then
    echo "na-nic: основной интерфейс не найден (default route нет) — карта не настроена" >&2
    exit 1
fi
NICS
chmod +x /usr/local/sbin/na-nic-setup

# r8169: то же — правилом udev, с появления карты, а не после network-online. Правило не зависит от
# наших юнитов и остаётся после отката, пока на ноде стоит XanMod (rollback.sh): иначе откат вернул
# бы TSO, и карта снова зависла бы. Номер 95 — после 80-net-setup-link.rules: до него $name ещё
# старое имя (eth0), и ethtool промахивался бы.
R8169_RULE=/etc/udev/rules.d/95-na-r8169.rules
_r8169=""
for _d in /sys/class/net/*; do
    _l="$(readlink "$_d/device/driver" 2>/dev/null || true)"
    if [[ "${_l##*/}" == r8169 ]]; then _r8169+="${_r8169:+ }${_d##*/}"; fi
done
unset _d _l
if [[ -n "$_r8169" && "$NA_TSO" != on ]]; then
    mkdir -p "${R8169_RULE%/*}"
    cat > "$R8169_RULE" <<'UDEV'
# node-accelerator: Realtek r8169 — TSO и SG выключены: у части чипов с ними зависает передача
# («NETDEV WATCHDOG: transmit queue timed out»), а с ядра 6.13 драйвер включает их сам.
# Снять: ре-ран optimize с NA_TSO=on — или удалить этот файл и перезагрузиться.
ACTION=="add", SUBSYSTEM=="net", DRIVERS=="r8169", RUN+="/usr/sbin/ethtool -K $name tso off sg off"
UDEV
else
    rm -f "$R8169_RULE"
fi
# TSO, включённый прежней версией, живёт до ребута, а снимок «как решил драйвер» взять уже негде
if [[ -z "$NA_TSO" && -n "${NIC:-}" ]] && grep -q 'tso on' /etc/systemd/system/na-nic-tune.service 2>/dev/null \
   && [[ "$(nic_driver "$NIC" || true)" == e1000e ]]; then
    info "$NIC (e1000e): TSO мог включить na-nic-tune прежней версии — до перезагрузки остаётся как есть, выключить сейчас: NA_TSO=off"
fi

if [[ -n "${NIC:-}" ]]; then
    cat > /etc/systemd/system/na-nic-tune.service <<EOF
[Unit]
Description=node-accelerator NIC tuning
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=NA_TSO=${NA_TSO}
ExecStart=/usr/local/sbin/na-nic-setup $NIC
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    # restart, а не `enable --now`: уже активный oneshot он повторно не запускает, и на
    # ре-ране новые настройки карты доезжали бы только с ребутом. Хелпер меняет лишь то, что
    # отличается, — на настроенной ноде линк не мигает.
    systemctl enable na-nic-tune.service >/dev/null 2>&1 || true
    if systemctl restart na-nic-tune.service >/dev/null 2>&1; then
        # второй прогон ничего не меняет — берём у него строку с фактами
        _nl="$(NA_TSO="$NA_TSO" /usr/local/sbin/na-nic-setup "$NIC" 2>/dev/null | tail -n1 || true)"
        ok "${_nl:-NIC=$NIC: настройка применена}"
        [[ -n "$_r8169" && "$NA_TSO" != on ]] \
            && info "Realtek r8169 ($_r8169): TSO/SG выключены — у части чипов с ними зависает передача (NETDEV WATCHDOG), а ядро 6.13+ включает их само; закреплено правилом $R8169_RULE"
        unset _nl
    else
        warn "na-nic-tune.service: карта не настроена — journalctl -u na-nic-tune.service"
    fi
else
    warn "Основной интерфейс не определён — NIC tuning пропущен"
fi

# net.core.default_qdisc действует только на НОВЫЕ qdisc: на уже поднятом интерфейсе до ребута
# остаётся прежний (fq_codel/pfifo_fast), а отчёт показывает «default_qdisc = fq ✔». Меняем на
# ходу — линк при этом не падает. Только qdisc, который повесило само ядро (handle «0:»):
# заданный руками шейпер (cake с полосой, htb) имеет свой handle, и его не трогаем.
# nic_root_qdisc <NIC> → «вид handle [вид дочерних через запятую]»
nic_root_qdisc() {
    tc qdisc show dev "$1" 2>/dev/null | awk '
        $1 == "qdisc" && / root/       { k = $2; h = $3 }
        # ingress/clsact — точки для фильтров, а не очереди карты
        $1 == "qdisc" && $2 != "ingress" && $2 != "clsact" && / parent [0-9a-f]*:/ && !s[$2]++ { c = c (c == "" ? "" : ",") $2 }
        END { if (k != "") print k, h, c }'
}
if [[ -n "${NIC:-}" ]] && command -v tc >/dev/null 2>&1; then
    read -r _qk _qh _qc <<<"$(nic_root_qdisc "$NIC")" || true
    _qnow="$_qk"; [[ "$_qk" == mq ]] && _qnow="${_qc:-?}"
    if [[ -z "$_qk" || "$_qk" == noqueue ]]; then
        : # виртуальный интерфейс без очереди — менять нечего
    elif [[ "$_qnow" == "$QDISC" ]]; then
        ok "qdisc на $NIC: $_qk${_qc:+ ($_qc)}"
    elif [[ "$_qh" != "0:" ]]; then
        info "qdisc на $NIC: $_qk ($_qh) задан вручную — не трогаю (default_qdisc = $QDISC)"
    else
        # свой корень → удалить его: ядро само вешает дефолтные qdisc'и, уже с новым
        # default_qdisc, — ровно то состояние, которое было бы после ребута
        _qn="$QDISC"; [[ "$_qk" == mq ]] && _qn=mq
        if tc qdisc replace dev "$NIC" root handle 1: "$_qn" 2>/dev/null; then tc qdisc del dev "$NIC" root 2>/dev/null || true; fi
        read -r _qk _qh _qc <<<"$(nic_root_qdisc "$NIC")" || true
        _qnow="$_qk"; [[ "$_qk" == mq ]] && _qnow="${_qc:-?}"
        if [[ "$_qnow" == "$QDISC" ]]; then ok "qdisc на $NIC: $_qk${_qc:+ ($_qc)} — применён на ходу"
        else warn "qdisc на $NIC сейчас ${_qnow:-?} — $QDISC встанет после ребута"; fi
        unset _qn
    fi
    unset _qk _qh _qc _qnow
fi

# ─── 6b. MSS clamp к PMTU (opt-in, для routed/WireGuard-VPN) ──────────────────
# Для xray/VLESS форвард не задействован (proxy терминирует TCP), поэтому opt-in.
# Дополняет, не заменяет tcp_min_snd_mss-пол выше (тот — для собственных сокетов ноды).
title "MSS clamp (PMTU)"
ENABLE_MSS_CLAMP="${ENABLE_MSS_CLAMP:-0}"
if [[ "$ENABLE_MSS_CLAMP" == "1" ]]; then
    apt_install nftables || warn "nftables не доустановился"
    mkdir -p "$CONF_DIR"
    cat > "$CONF_DIR/na_mss.nft" <<'EOF'
#!/usr/sbin/nft -f
# MSS clamp к PMTU на форварде — против PMTU-блэкхолов на туннелях (WireGuard/routed).
# Своя таблица (НЕ flush ruleset). На прокси-нодах правило просто не матчится.
table inet na_mss {
    chain forward {
        type filter hook forward priority mangle; policy accept;
        tcp flags syn tcp option maxseg size set rt mtu
    }
}
EOF
    if nft -c -f "$CONF_DIR/na_mss.nft" 2>/dev/null; then
        cat > /etc/systemd/system/na-mss-clamp.service <<EOF
[Unit]
Description=node-accelerator MSS clamp to PMTU (forward)
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $CONF_DIR/na_mss.nft
ExecStop=/usr/sbin/nft delete table inet na_mss

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable --now na-mss-clamp.service >/dev/null 2>&1 || true
        ok "MSS clamp к PMTU включён (forward)"
    else
        warn "MSS-clamp ruleset не прошёл nft -c (нет nft/ядро?) — пропускаю"
        rm -f "$CONF_DIR/na_mss.nft"
    fi
else
    info "MSS clamp выкл (ENABLE_MSS_CLAMP=1 — для routed/WireGuard-нод)"
fi

# ─── 7. Swap ─────────────────────────────────────────────────────────────────
# На мелких нодах (tier 1/2) zram-swap (компрессированный swap в RAM) лучше дискового:
# меньше IO-просадок под анти-OOM. На крупных — обычный /swapfile. SETUP_NO_ZRAM=1 форсит swapfile.
title "Swap"
SETUP_NO_ZRAM="${SETUP_NO_ZRAM:-0}"

swap_size_mb() {   # "2G" / "512M" / "2048" → мегабайты (для dd-фоллбэка)
    local v="${1:-2G}" n u
    n="${v%[GgMmKk]}"; u="${v#"$n"}"
    [[ "$n" =~ ^[0-9]+$ ]] || { echo 2048; return; }
    case "$u" in
        G|g) echo $((n*1024));;
        K|k) echo $((n/1024));;
        *)   echo "$n";;      # M/m или без единицы — уже мегабайты
    esac
}

# fstab_swapfile — запись /swapfile в fstab. Точное первое поле: по префиксу «/swapfile» за свою
# сходила строка /swapfile.old — swap работал до первого ребута.
fstab_swapfile() {
    awk '$1 == "/swapfile" && $3 == "swap" { f = 1 } END { exit !f }' /etc/fstab 2>/dev/null && return 0
    # последняя строка без перевода: наша запись приклеилась бы к ней — обычно к строке корня
    if [[ -s /etc/fstab && -n "$(tail -c1 /etc/fstab)" ]]; then echo >> /etc/fstab || true; fi
    echo '/swapfile none swap sw 0 0' >> /etc/fstab || warn "не записал /swapfile в /etc/fstab — после ребута swap не включится"
}

# Создание /swapfile — с полной обработкой ошибок. Под `set -e` падение swapon (btrfs/CoW:
# «swapfile has holes», запрет свапа у хостера) роняло ВЕСЬ optimize посреди прогона:
# sysctl/лимиты уже применены, а journald-cap, THP, governor, маркер и save_conf — ещё
# нет, и бокс оставался в полу-настроенном состоянии, про которое сам тулкит не знал.
# Swap не стоит того, чтобы бросать тюнинг на полпути — не вышло, предупредили, поехали.
make_swapfile() {
    local size="${REMNAWAVE_SWAP_SIZE:-2G}" mb
    mb="$(swap_size_mb "$size")"
    # голое число — мегабайты (так его читает swap_size_mb и dd-фоллбэк), а fallocate счёл бы
    # его байтами: `REMNAWAVE_SWAP_SIZE=2048` давал файл в 2 КБ, mkswap падал, swap не создавался
    [[ "$size" =~ ^[0-9]+$ ]] && size="${size}M"
    if [[ $'\n'"$(swapon --show=NAME --noheadings 2>/dev/null)"$'\n' == *$'\n'/swapfile$'\n'* ]]; then
        info "/swapfile уже активен — пропускаю"; return 0
    fi
    # Неактивный /swapfile уже лежит. Наш (метка прошлого прогона) — просто включаем. Чужой не
    # трогаем: до v4.3 fallocate+mkswap переформатировали его, метка объявляла его нашим, и
    # `rollback optimize` потом удалял чужой swap вместе с его строкой в fstab.
    if [[ -e /swapfile ]]; then
        if [[ -f "$STATE_DIR/swapfile.created" ]]; then
            if swapon /swapfile 2>/dev/null; then
                fstab_swapfile
                ok "/swapfile (создан прошлым прогоном) включён"; return 0
            fi
            warn "/swapfile (создан прошлым прогоном) не включился — swapon /swapfile, проверь dmesg"; return 1
        fi
        info "/swapfile уже есть, но не активен — чужой файл не трогаю (включить: swapon /swapfile)"
        return 0
    fi
    if ! fallocate -l "$size" /swapfile 2>/dev/null; then
        rm -f /swapfile
        # dd-фоллбэк уважает запрошенный размер (раньше был хардкод 2048 МБ)
        dd if=/dev/zero of=/swapfile bs=1M count="$mb" status=none 2>/dev/null || {
            warn "не смог создать /swapfile (нет места?) — swap пропущен"; rm -f /swapfile; return 1; }
    fi
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null 2>&1 || { warn "mkswap не прошёл — swap пропущен"; rm -f /swapfile; return 1; }
    if ! swapon /swapfile 2>/dev/null; then
        warn "swapon не прошёл (btrfs/CoW «swapfile has holes» или запрет хостера) — swap пропущен"
        rm -f /swapfile; return 1
    fi
    fstab_swapfile
    # метка «свап наш» — только по ней rollback имеет право его снимать
    mkdir -p "$STATE_DIR" && date -Is > "$STATE_DIR/swapfile.created"
    ok "Создан /swapfile $size"
}
# na_zram_unit — хелпер и юнит zram-swap. Своё устройство записано в /run/na-zram.dev, и
# останавливается только оно: до v4.4 ExecStop снимал ВСЕ /dev/zram*, включая чужие (zram-tools,
# systemd-zram-generator) — откат или рестарт юнита забирал у нагруженной ноды весь swap.
na_zram_unit() {
    cat > /usr/local/sbin/na-zram-setup <<'ZR'
#!/usr/bin/env bash
# zram-swap ~50% RAM (lz4). `na-zram-setup` — включить (любой zram-swap уже есть — выходим),
# `na-zram-setup stop` — выключить своё устройство.
set -u
own=/run/na-zram.dev
if [ "${1:-}" = stop ]; then
    d="$(cat "$own" 2>/dev/null)"
    case "$d" in /dev/zram[0-9]*) ;; *) exit 0 ;; esac
    swapoff "$d" 2>/dev/null || { grep -q "^$d " /proc/swaps && { echo "na-zram: $d занят — не снят" >&2; exit 1; }; }
    zramctl --reset "$d" 2>/dev/null
    rm -f "$own"; exit 0
fi
# Отказ — код 1: с exit 0 юнит на буте был «зелёным», а нода — без swap'а.
modprobe zram 2>/dev/null || { echo "na-zram: модуль zram не загрузился" >&2; exit 1; }
case "$(swapon --show=NAME --noheadings 2>/dev/null)" in *"/dev/zram"*) exit 0;; esac
SIZE="$(awk '/^MemTotal:/{printf "%d", $2*1024/2}' /proc/meminfo 2>/dev/null)"
[ -n "$SIZE" ] || { echo "na-zram: не прочитан MemTotal" >&2; exit 1; }
# Только что созданное устройство ещё держит udev (blkid), и zramctl отвечает «Device or resource busy»:
# до v4.4 lz4 из-за этого почти никогда не ставился, а загруженный бут изредка оставался без swap'а вовсе.
DEV=""
for i in 1 2 3 4 5 6 7 8 9 10; do
    udevadm settle --timeout=5 >/dev/null 2>&1
    DEV="$(zramctl --find --size "$SIZE" --algorithm lz4 2>/dev/null)" && [ -n "$DEV" ] && break
    # lz4 в ядре нет — алгоритм по умолчанию
    DEV=""; [ "$i" -lt 6 ] || DEV="$(zramctl --find --size "$SIZE" 2>/dev/null)" || DEV=""
    [ -z "$DEV" ] || break
    sleep 0.3
done
[ -n "$DEV" ] || { echo "na-zram: zramctl не дал устройство" >&2; exit 1; }
if ! mkswap "$DEV" >/dev/null 2>&1 || ! swapon -p 100 "$DEV" 2>/dev/null; then
    zramctl --reset "$DEV" 2>/dev/null
    echo "na-zram: $DEV — mkswap/swapon не прошёл" >&2; exit 1
fi
if ! echo "$DEV" > "$own"; then   # без записи остановка не знает, какой swap снимать
    swapoff "$DEV" 2>/dev/null; zramctl --reset "$DEV" 2>/dev/null
    echo "na-zram: не записан $own" >&2; exit 1
fi
echo "na-zram: $DEV size=$SIZE"
ZR
    chmod +x /usr/local/sbin/na-zram-setup
    cat > /etc/systemd/system/na-zram.service <<'EOF'
[Unit]
Description=node-accelerator zram-swap
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/na-zram-setup
ExecStop=/usr/local/sbin/na-zram-setup stop
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}
if [[ -n "$(swapon --show 2>/dev/null)" ]]; then
    info "Swap уже есть — пропускаю"
    # апгрейд с ≤4.3: юнит переписываем, а устройство, которое он включил, признаём своим —
    # но только если оно единственное (иначе не отличить от чужого)
    if [[ -f /etc/systemd/system/na-zram.service ]] && ! grep -q 'na-zram-setup stop' /etc/systemd/system/na-zram.service; then
        _z="$(swapon --show=NAME --noheadings 2>/dev/null | grep -E '^/dev/zram[0-9]+$' || true)"
        na_zram_unit
        [[ "$_z" == /dev/zram* && "$_z" != *$'\n'* ]] && echo "$_z" > /run/na-zram.dev
        unset _z
    fi
elif [[ "$TIER" -le 2 && "$SETUP_NO_ZRAM" != "1" ]] && modprobe zram 2>/dev/null; then
    na_zram_unit
    systemctl enable --now na-zram.service >/dev/null 2>&1 || true
    if [[ "$(swapon --show 2>/dev/null)" == *zram* ]]; then
        ok "zram-swap включён ($(swapon --show=NAME,SIZE --noheadings 2>/dev/null | grep zram | tr '\n' ' '))"
    else
        warn "zram не поднялся — fallback на /swapfile"
        make_swapfile || true
    fi
else
    make_swapfile || true
fi

# ─── 8. journald cap ─────────────────────────────────────────────────────────
# Кап — ручка, а не константа: на публичной ноде поток логов фаервола (анти-скан)
# съедает 300M меньше чем за сутки, и журнал перестаёт хранить историю, по которой
# вообще разбирают инцидент — на minimal-образах он ЕДИНСТВЕННЫЙ её источник
# (issue #35). Ноде, которую активно сканируют, ставь NA_JOURNAL_MAX_USE=1G.
title "journald (ограничение логов)"
NA_JOURNAL_MAX_USE="${NA_JOURNAL_MAX_USE:-300M}"
[[ "$NA_JOURNAL_MAX_USE" =~ ^[0-9]+[KMG]?$ ]] \
    || { warn "NA_JOURNAL_MAX_USE='$NA_JOURNAL_MAX_USE' — ожидается размер вида 300M/1G; беру 300M"; NA_JOURNAL_MAX_USE=300M; }
# Имя с префиксом 10-: drop-in'ы journald применяются по имени, последний выигрывает.
# Прежний na-size.conf сортировался ПОСЛЕ операторских 99-*.conf и молча перебивал их
# SystemMaxUse — теперь операторский файл с любым «поздним» именем сильнее нашего.
JD_DIR=/etc/systemd/journald.conf.d
JD_FILE="$JD_DIR/10-na-size.conf"
JD_PERSIST_MARK="$STATE_DIR/journald.persistent"
mkdir -p "$JD_DIR"
if [[ -f "$JD_DIR/na-size.conf" ]]; then
    backup_file "$JD_DIR/na-size.conf" "$BACKUP"
    rm -f "$JD_DIR/na-size.conf"
fi
# Журнал в RAM (volatile: есть /run/log/journal, нет /var/log/journal) не переживает
# ребут: история входов и инцидентов до перезагрузки пропадает, а на minimal-образах
# journald — единственный её источник. Чиним, только если Storage= никто не задал явно:
# осознанный volatile оператора — его решение.
jd_storage_explicit() {
    local f
    for f in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf \
             /run/systemd/journald.conf.d/*.conf /usr/local/lib/systemd/journald.conf.d/*.conf \
             /usr/lib/systemd/journald.conf.d/*.conf; do
        [[ -f "$f" && "$f" != "$JD_FILE" ]] || continue
        if grep -qE '^[[:space:]]*Storage[[:space:]]*=' "$f" 2>/dev/null; then echo "$f"; return 0; fi
    done
    return 1
}
JD_STORAGE=""
if _jd_by="$(jd_storage_explicit)"; then
    if [[ -d /run/log/journal && ! -d /var/log/journal ]]; then
        info "журнал volatile, но Storage= задан явно ($_jd_by) — не трогаю"
    fi
elif [[ -f "$JD_PERSIST_MARK" ]] || [[ -d /run/log/journal && ! -d /var/log/journal ]]; then
    JD_STORAGE="Storage=persistent"
    if [[ ! -d /var/log/journal ]]; then
        mkdir -p /var/log/journal
        systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
    fi
    mkdir -p "$STATE_DIR"; [[ -f "$JD_PERSIST_MARK" ]] || date -Is > "$JD_PERSIST_MARK"
fi
unset _jd_by
backup_file "$JD_FILE" "$BACKUP"
cat > "$JD_FILE" <<J
[Journal]
${JD_STORAGE:+$JD_STORAGE
}SystemMaxUse=$NA_JOURNAL_MAX_USE
SystemKeepFree=500M
SystemMaxFileSize=50M
Compress=yes
J
systemctl restart systemd-journald
if [[ -n "$JD_STORAGE" ]]; then
    # перенести накопленное в RAM в /var/log/journal сейчас, а не на следующем ребуте
    journalctl --flush >/dev/null 2>&1 || true
    ok "journald ≤ $NA_JOURNAL_MAX_USE, Storage=persistent (журнал переживает ребут: /var/log/journal)"
else
    ok "journald ≤ $NA_JOURNAL_MAX_USE ($JD_FILE — операторский drop-in с именем позже 10- главнее)"
fi

# ─── 8b. Ротация файловых логов ноды ─────────────────────────────────────────
# journald-cap выше держит только журнал systemd. Логи, которые пишут nginx и ядро ноды
# (xray) в /var/log, к нему отношения не имеют и растут без предела: на боевой ноде это
# сотни МБ в сутки, и диск уходит в 100% за недели. Диск на 100% тише, чем кажется:
# контейнеры перестают писать логи (нода становится ненаблюдаемой), а acme.sh не может
# обновить сертификат.
#
# Почему свой таймер, а не штатной ротации достаточно: `maxsize` проверяется ТОЛЬКО в
# момент запуска logrotate, а системный logrotate.timer суточный. При росте в сотни МБ
# в сутки файл спокойно проскакивает лимит между прогонами — наблюдалось превышение
# заявленного капа в девять раз. Часовой прогон гоняет ВЕСЬ /etc/logrotate.conf с тем же
# системным state-файлом: стансы со своим периодом (daily/weekly) от этого чаще не
# ротируются — только те, что реально переросли размер.
title "ротация логов ноды"
ENABLE_LOGROTATE="${ENABLE_LOGROTATE:-1}"
NA_LOG_PATHS="${NA_LOG_PATHS:-/var/log/nginx/*.log /var/log/remnanode/*.log}"
NA_LOG_MAXSIZE="${NA_LOG_MAXSIZE:-200M}"
NA_LOG_ROTATE="${NA_LOG_ROTATE:-4}"
NA_LOG_INTERVAL="${NA_LOG_INTERVAL:-hourly}"
LR_CONF=/etc/logrotate.d/na-node-logs

LR_CEDED_N=0
if [[ "$ENABLE_LOGROTATE" != "1" ]]; then
    info "ротация логов выключена (ENABLE_LOGROTATE=0)"
    # своё от прошлого прогона снимаем: до v4.4 таймер и станса продолжали крутить логи, а учёт
    # для диагностики удалялся — она рапортовала о ротации, про которую сама уже не знала
    if [[ -f /etc/systemd/system/na-logrotate.timer || -f "$LR_CONF" ]]; then
        systemctl disable --now na-logrotate.timer >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/na-logrotate.timer /etc/systemd/system/na-logrotate.service "$LR_CONF" \
              /etc/systemd/system/logrotate.service.d/50-na-node-logs.conf
        systemctl daemon-reload >/dev/null 2>&1 || true
        ok "часовой таймер и станса $LR_CONF сняты"
    fi
    rm -f "$STATE_DIR/logrotate.ceded" "$STATE_DIR/logrotate.owned" 2>/dev/null || true
else
    [[ "$NA_LOG_MAXSIZE" =~ ^[0-9]+[kKMG]$ ]] || { err "NA_LOG_MAXSIZE='$NA_LOG_MAXSIZE' — ожидается размер вида 200M"; exit 1; }
    [[ "$NA_LOG_ROTATE"  =~ ^[0-9]+$ ]]       || { err "NA_LOG_ROTATE='$NA_LOG_ROTATE' — ожидается целое число"; exit 1; }
    # Пути уходят в конфиг logrotate, который исполняется root'ом: пускаем только
    # безопасный набор символов, без подстановок и разделителей команд.
    [[ "$NA_LOG_PATHS" =~ ^[A-Za-z0-9_/*.\ -]+$ ]] || { err "NA_LOG_PATHS: недопустимые символы"; exit 1; }

    # Сам бинарь может отсутствовать: на минимальных образах его нет, и тогда конфиг
    # лежит мёртвым грузом — ротации не происходит вообще, а выглядит как настроенная.
    if ! command -v logrotate >/dev/null 2>&1; then
        apt_install logrotate || warn "logrotate не доустановился — ротация работать не будет"
    fi

    # Маски, уже покрытые ЧУЖОЙ стансой, забирать себе нельзя: logrotate на дубликат пути
    # отвечает «duplicate log entry», целиком пропускает ту стансу, которой файл достался
    # вторым, и выходит с ошибкой — na-logrotate.service уходит в failed при внешне
    # здоровом таймере. Сверять маски СТРОКАМИ бесполезно: logrotate дедуплицирует по
    # РАСКРЫТЫМ файлам, и чужая станса с явными путями или другим глобом проходит мимо
    # текстового сравнения. Единственный честный арбитр — сам logrotate (`-d` по ВСЕМУ
    # набору): пишем стансу целиком, спрашиваем его и конфликтные маски отдаём чужим
    # стансам — у них может быть сигнальный reload вместо copytruncate, им и владеть.
    # read -a, а не голый word-split: иначе шелл сам раскроет глобы по живым файлам,
    # и в стансу лягут ЯВНЫЕ пути — лог нового vhost'а никогда не начнёт ротироваться.
    _want=(); _dup=(); _dup_paths=""
    read -r -a _want <<<"$NA_LOG_PATHS"

    _na_lr_write() {
        if [[ "${#_want[@]}" -eq 0 ]]; then
            rm -f "$LR_CONF"
            return 0
        fi
        {
            printf '%s ' "${_want[@]}"
            cat <<LRC
{
    su root root
    daily
    rotate $NA_LOG_ROTATE
    maxsize $NA_LOG_MAXSIZE
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
LRC
        } > "$LR_CONF"
        chmod 0644 "$LR_CONF"
    }

    # copytruncate, а не reopen-сигнал: nginx и ядро ноды живут в контейнерах, послать им
    # USR1 из хостовой ротации некому.
    backup_file "$LR_CONF" "$BACKUP"
    _na_lr_write

    if command -v logrotate >/dev/null 2>&1; then
        while [[ "${#_want[@]}" -gt 0 ]]; do
            _dupf="$({ logrotate -d /etc/logrotate.conf 2>&1 || true; } \
                     | sed -n 's/.*duplicate log entry for //p' | sort -u)"
            [[ -n "$_dupf" ]] || break
            _keep=()
            for _m in "${_want[@]}"; do
                _hit=0
                while IFS= read -r _f; do
                    [[ -n "$_f" ]] || continue
                    # shellcheck disable=SC2053  # маска без кавычек — намеренный glob-матч
                    if [[ "$_f" == $_m ]]; then _hit=1; _dup_paths+="${_dup_paths:+$'\n'}$_f"; fi
                done <<<"$_dupf"
                if [[ "$_hit" -eq 1 ]]; then _dup+=("$_m"); else _keep+=("$_m"); fi
            done
            if [[ "${#_keep[@]}" -eq "${#_want[@]}" ]]; then
                # наших масок дубликаты не задевают — это конфликт между чужими
                # стансами, чинить его не нам
                warn "дубликаты путей вне наших масок — часть чужих станс пропускается: logrotate -d /etc/logrotate.conf"
                break
            fi
            _want=("${_keep[@]}")
            _na_lr_write
        done
    fi

    # Уступка — не конец истории (issue #40). Раньше модуль печатал «проверь, что там
    # задан maxsize» и рапортовал зелёным, а na-diagnose видел только активный таймер:
    # на трёх нодах флота ротацию держала ручная станса `weekly` без maxsize — то есть
    # никакого капа не было, а всё выглядело настроенным. Теперь: ищем стансу-владельца,
    # САМИ смотрим в ней maxsize/size, и пишем факт уступки в состояние —
    # его показывает na-diagnose (текст и --json), а не только лог этого прогона.
    #
    # _na_lr_owner <путь> — файл в /etc/logrotate.d (кроме нашего), чья маска покрывает
    # путь. Шапка стансы — строки, начинающиеся с «/», до «{»; кавычки снимаем.
    _na_lr_owner() {
        local f pat
        for f in /etc/logrotate.d/*; do
            [[ -f "$f" && "$f" != "$LR_CONF" ]] || continue
            while IFS= read -r pat; do
                [[ -n "$pat" ]] || continue
                # shellcheck disable=SC2053  # маска без кавычек — намеренный glob-матч
                if [[ "$1" == $pat ]]; then echo "$f"; return 0; fi
            done < <(sed -nE 's/^[[:space:]]*(\/[^{]*).*/\1/p' "$f" 2>/dev/null | tr -d '"' | tr ' \t' '\n\n')
        done
        return 1
    }
    # _na_lr_cap <файл-стансы> — есть ли в стансе ограничение по размеру: maxsize (по
    # размеру ИЛИ периоду) либо size (только по размеру). minsize капом НЕ является —
    # он лишь запрещает ротировать мелкие файлы.
    _na_lr_cap() { grep -qE '^[[:space:]]*(maxsize|size)[[:space:]]+[0-9]' "$1" 2>/dev/null; }

    mkdir -p "$STATE_DIR"
    : > "$STATE_DIR/logrotate.ceded.tmp"
    for _m in "${_dup[@]}"; do
        # владельца ищем по РЕАЛЬНЫМ путям, которые logrotate назвал дубликатами и
        # которые покрыты этой маской: у чужой стансы маска может быть другой
        _owner=""
        while IFS= read -r _f; do
            [[ -n "$_f" ]] || continue
            # shellcheck disable=SC2053
            [[ "$_f" == $_m ]] || continue
            _owner="$(_na_lr_owner "$_f" || true)"; [[ -n "$_owner" ]] && break
        done <<<"${_dup_paths:-}"
        if [[ -z "$_owner" ]]; then
            warn "маска $_m отдана чужой стансе, но владелец в /etc/logrotate.d не найден (станса в /etc/logrotate.conf?) — проверь, что там задан maxsize"
            printf '%s\t%s\t%s\n' "$_m" "?" "unknown" >> "$STATE_DIR/logrotate.ceded.tmp"
        elif _na_lr_cap "$_owner"; then
            info "маска $_m уже покрыта чужой стансой $_owner — отдана ей (там есть maxsize/size — кап на размер работает)"
            printf '%s\t%s\t%s\n' "$_m" "$_owner" "capped" >> "$STATE_DIR/logrotate.ceded.tmp"
        else
            # `|| true` обязателен: под set -e -o pipefail пустой grep ронял бы весь прогон
            _period="$(grep -owE '(hourly|daily|weekly|monthly|yearly)' "$_owner" 2>/dev/null | head -1 || true)"
            warn "маска $_m отдана чужой стансе $_owner: там ${_period:-период не задан} БЕЗ maxsize/size — размер логов ничем не ограничен; добавь в неё 'maxsize $NA_LOG_MAXSIZE' или сузь NA_LOG_PATHS"
            printf '%s\t%s\t%s\n' "$_m" "$_owner" "none" >> "$STATE_DIR/logrotate.ceded.tmp"
        fi
        # Чужая станса может держать лишь ЧАСТЬ файлов маски (один access.log), а отдали мы её
        # целиком: остальные не ротирует никто — называем их, иначе диск кончится молча.
        _bare=""
        while IFS= read -r _f; do
            [[ -n "$_f" ]] && ! _na_lr_owner "$_f" >/dev/null && _bare+=" $_f"
        done < <(compgen -G "$_m" 2>/dev/null || true)
        [[ -n "$_bare" ]] && warn "под маской $_m есть логи, которые не ротирует никто:$_bare — добавь их в чужую стансу или задай NA_LOG_PATHS явными путями"
    done
    unset _owner _period _bare
    if [[ -s "$STATE_DIR/logrotate.ceded.tmp" ]]; then
        mv -f "$STATE_DIR/logrotate.ceded.tmp" "$STATE_DIR/logrotate.ceded"
    else
        rm -f "$STATE_DIR/logrotate.ceded.tmp" "$STATE_DIR/logrotate.ceded"
    fi
    LR_CEDED_N="${#_dup[@]}"
    if [[ "${#_want[@]}" -gt 0 ]]; then
        printf '%s\n' "${_want[@]}" > "$STATE_DIR/logrotate.owned"
        ok "стансa $LR_CONF: ${_want[*]} (maxsize $NA_LOG_MAXSIZE, rotate $NA_LOG_ROTATE)"
    else
        rm -f "$STATE_DIR/logrotate.owned"
        warn "все заданные пути уже покрыты чужими стансами — свою НЕ создаю: ротацию логов ноды держат они (см. выше, есть ли там maxsize); таймер ниже гоняет весь /etc/logrotate.conf, т.е. и их"
    fi

    # Один исполнитель на оба таймера. До v4.4 у нашего таймера был свой сервис с тем же
    # `logrotate /etc/logrotate.conf`, что и у системного logrotate.service, — а logrotate
    # берёт замок на state-файл и второй экземпляр выходит с ошибкой («state file … is already
    # locked»). В полночь срабатывают оба таймера, и один из сервисов оставался failed (на
    # флоте — системный logrotate.service). Теперь наш таймер запускает САМ системный сервис:
    # одновременный запуск одного юнита systemd склеивает. Нет его (cron.daily, образ без
    # юнитов) или замаскирован — свой сервис, как раньше.
    LR_UNIT=logrotate.service
    if ! systemctl cat "$LR_UNIT" >/dev/null 2>&1 || [[ "$(systemctl is-enabled "$LR_UNIT" 2>/dev/null || true)" == masked* ]]; then
        LR_UNIT=na-logrotate.service
        cat > /etc/systemd/system/na-logrotate.service <<'EOF'
[Unit]
Description=node-accelerator hourly log rotation
Documentation=https://github.com/jestivald/node-accelerator
[Service]
Type=oneshot
Nice=10
IOSchedulingClass=idle
ExecStart=/usr/sbin/logrotate /etc/logrotate.conf
EOF
    elif [[ -f /etc/systemd/system/na-logrotate.service ]]; then
        rm -f /etc/systemd/system/na-logrotate.service
        systemctl reset-failed na-logrotate.service >/dev/null 2>&1 || true
    fi
    # У системного сервиса стоит ProtectSystem=full: /usr, /etc и /boot ему закрыты на запись, и логи
    # вроде /usr/local/x-ui/*.log перестали бы ротироваться («Read-only file system»). Открываем
    # каталоги своих масок — и только их.
    LR_RW=/etc/systemd/system/logrotate.service.d/50-na-node-logs.conf
    _rw=""
    for _m in ${_want[@]+"${_want[@]}"}; do
        case "$_m" in /usr/*|/etc/*|/boot/*|/efi/*) ;; *) continue ;; esac
        _d="${_m%/*}"; while [[ "$_d" == *'*'* ]]; do _d="${_d%/*}"; done
        [[ $'\n'"$_rw" == *$'\n'"ReadWritePaths=-$_d"$'\n'* ]] || _rw+="ReadWritePaths=-$_d"$'\n'
    done
    if [[ -n "$_rw" && "$LR_UNIT" == logrotate.service ]]; then
        mkdir -p "${LR_RW%/*}"
        printf '# node-accelerator: каталоги NA_LOG_PATHS вне /var — ProtectSystem=full закрывает их на запись\n[Service]\n%s' "$_rw" > "$LR_RW"
    else
        rm -f "$LR_RW"; rmdir "${LR_RW%/*}" 2>/dev/null || true
    fi
    unset _rw _d
    cat > /etc/systemd/system/na-logrotate.timer <<EOF
[Unit]
Description=node-accelerator log rotation timer
[Timer]
Unit=$LR_UNIT
OnCalendar=$NA_LOG_INTERVAL
# Ноды флота не должны просыпаться в одну и ту же секунду.
RandomizedDelaySec=300
Persistent=true
[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    # restart: `enable --now` активный таймер не перечитывает, и Unit= остался бы прежним
    systemctl enable na-logrotate.timer >/dev/null 2>&1 || true
    systemctl restart na-logrotate.timer >/dev/null 2>&1 \
        && ok "na-logrotate.timer: прогон $NA_LOG_INTERVAL ($LR_UNIT)" \
        || warn "na-logrotate.timer не включился"
    # след гонки прежних версий: failed держался бы до полуночи и светился в диагностике
    systemctl reset-failed "$LR_UNIT" >/dev/null 2>&1 || true
fi

# ─── 9. THP off ──────────────────────────────────────────────────────────────
title "Transparent Huge Pages → never"
# Исходный режим THP — для отката без ребута; снимаем один раз, пока юнита ещё нет.
THP_ORIG="$STATE_DIR/thp.orig"
if [[ ! -f "$THP_ORIG" && ! -f /etc/systemd/system/na-thp-off.service ]]; then
    mkdir -p "$STATE_DIR"
    for _k in enabled defrag; do
        _v="$(grep -oE '\[[a-z+]+\]' "/sys/kernel/mm/transparent_hugepage/$_k" 2>/dev/null | tr -d '[]' || true)"
        [[ -z "$_v" ]] || printf '%s\t%s\n' "$_k" "$_v"
    done > "$THP_ORIG.tmp" 2>/dev/null && mv -f "$THP_ORIG.tmp" "$THP_ORIG" || rm -f "$THP_ORIG.tmp"
    [[ -s "$THP_ORIG" ]] || rm -f "$THP_ORIG"
    unset _k _v
fi
cat > /etc/systemd/system/na-thp-off.service <<'EOF'
[Unit]
Description=node-accelerator disable THP
After=multi-user.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'echo never > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || true; echo never > /sys/kernel/mm/transparent_hugepage/defrag 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now na-thp-off.service >/dev/null 2>&1 || true
# ✔ — по факту, а не по тому, что юнит записан: в контейнере (LXC/OpenVZ) sysfs только на
# чтение и режим THP задаёт хост, ExecStart молча глотает отказ записи, а итог печатал
# «THP отключён» при живом [madvise]/[always].
_thp="$(grep -oE '\[[a-z+]+\]' /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null | tr -d '[]' || true)"
if [[ "$_thp" == never ]]; then
    ok "THP отключён"
elif [[ -z "$_thp" ]]; then
    info "THP в этом ядре нет — отключать нечего"
elif is_container; then
    info "THP: $_thp — контейнер, режим THP задаёт хост (наш юнит его не меняет)"
else
    warn "THP не отключился (сейчас: $_thp) — systemctl status na-thp-off.service"
fi
unset _thp

# ─── 10. CPU governor ────────────────────────────────────────────────────────
title "CPU governor → performance"
if [[ -d /sys/devices/system/cpu/cpu0/cpufreq ]]; then
    if [[ ! -f "$STATE_DIR/governor.orig" && ! -f /etc/systemd/system/na-cpu-perf.service ]]; then
        mkdir -p "$STATE_DIR"; cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor > "$STATE_DIR/governor.orig" 2>/dev/null || rm -f "$STATE_DIR/governor.orig"
    fi
    cat > /etc/systemd/system/na-cpu-perf.service <<'EOF'
[Unit]
Description=node-accelerator CPU governor performance
After=multi-user.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'for c in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance > "$c" 2>/dev/null || true; done'

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now na-cpu-perf.service >/dev/null 2>&1 || true
    # ✔ — по факту: на части VPS cpufreq виден, но governor задаёт гипервизор
    _gov="$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || true)"
    if [[ "$_gov" == performance ]]; then ok "governor → performance"
    else warn "governor не переключился (сейчас: ${_gov:-?}) — systemctl status na-cpu-perf.service"; fi
    unset _gov
else
    info "cpufreq недоступен (обычная VPS) — пропуск"
fi

# ─── 11. irqbalance ──────────────────────────────────────────────────────────
title "irqbalance"
systemctl enable --now irqbalance >/dev/null 2>&1 || true
# ✔ — только если демон реально работает. На 1 vCPU он не нужен и не держится (юнит с
# ConditionCPUs=>1 не стартует, сам irqbalance на одном CPU завершается), в контейнере
# юнит отсекает ConditionVirtualization=!container — а `enable --now` при этом успешен,
# и итог печатал «irqbalance запущен» про остановленный демон.
if [[ "$(nproc 2>/dev/null || echo 2)" -le 1 ]]; then
    info "irqbalance: 1 vCPU — распределять прерывания не по чему, демон не нужен"
elif systemctl is-active --quiet irqbalance 2>/dev/null; then
    ok "irqbalance запущен"
elif is_container; then
    info "irqbalance не запущен: контейнер — прерываниями управляет хост"
else
    warn "irqbalance не запустился — systemctl status irqbalance"
fi

# ─── 12. Маркер ──────────────────────────────────────────────────────────────
# reboot_risk — почему новое ядро НЕ готово к загрузке (нет initrd, драйвера NIC): шапка меню
# install.sh показывает «✘ НЕ перезагружайся», а не просто «нужна перезагрузка» — иначе
# оператор, не видевший вывода этого прогона, перезагрузил бы ноду в ядро без сети.
# Одной строкой, в хвосте маркера (читатели ищут ключи, порядок полей им не важен).
_risk="${XANMOD_RISK//$'\n'/ }"
mkdir -p "$STATE_DIR"
cat > "$STATE_DIR/optimize.installed" <<EOF
installed_at=$(date -Is)
na_version=$NA_VERSION
backup=$BACKUP
nic=${NIC:-none}
xanmod=$([[ -f "$STATE_DIR/xanmod.pkg" ]] && cat "$STATE_DIR/xanmod.pkg" || echo none)
reboot_needed=$REBOOT_NEEDED
boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
psi=$PSI_MARK
tier=$TIER
sock_max=$SOCK_MAX
sock_def=$SOCK_DEF
reboot_risk=$_risk
EOF
unset _risk

# Персист конфига оптимизатора → ре-ран без ENV не сбрасывает выбор сборки/флейвора.
save_conf "$CONF_DIR/optimize.conf" \
    ENABLE_XANMOD XANMOD_FLAVOR XANMOD_PKG REMNAWAVE_SWAP_SIZE \
    DISABLE_TFO TCP_ECN_MODE ENABLE_MSS_CLAMP SETUP_NO_ZRAM CT_EST_TIMEOUT QDISC \
    ENABLE_LOGROTATE NA_LOG_PATHS NA_LOG_MAXSIZE NA_LOG_ROTATE NA_LOG_INTERVAL \
    ENABLE_PSI NA_JOURNAL_MAX_USE NA_XPS NA_TSO NA_IPV6_FORWARD

title "ГОТОВО"
ok "Оптимизатор применён."
echo
printf "    %-32s %s\n" "congestion_control:" "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo n/a)"
printf "    %-32s %s\n" "default_qdisc:"      "$(sysctl -n net.core.default_qdisc 2>/dev/null || echo n/a)"
printf "    %-32s %s\n" "somaxconn:"          "$(sysctl -n net.core.somaxconn 2>/dev/null || echo n/a)"
printf "    %-32s %s\n" "nf_conntrack_max:"   "$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo n/a)"
printf "    %-32s %s\n" "file-max:"           "$(sysctl -n fs.file-max 2>/dev/null || echo n/a)"
echo
if [[ -n "$XANMOD_RISK" ]]; then
    err "НЕ ПЕРЕЗАГРУЖАЙСЯ, пока не исправлено: $XANMOD_RISK"
    err "  GRUB уже выбрал новое ядро. Исправить (update-initramfs -c -k <версия>) или снять ядро XanMod: apt-get purge 'linux-image-*xanmod*' && update-grub"
fi
if [[ "$REBOOT_NEEDED" == "1" ]]; then
    warn "НУЖНА ПЕРЕЗАГРУЗКА (reboot): ${REBOOT_WHY:-изменения в параметрах загрузки}"
    if [[ "$REBOOT_WHY" == *XanMod* ]]; then
        warn "После reboot проверь: uname -r  (должно содержать 'xanmod') — тогда работает BBRv3."
    fi
    if [[ "$REBOOT_WHY" == *psi=1* ]]; then
        warn "После reboot проверь: ls /proc/pressure  (сенсор давления в na-diagnose оживёт)."
    fi
fi
warn "Часть лимитов применится после перелогина/reboot (DefaultLimit* для systemd-сервисов)."
if [[ "${LR_CEDED_N:-0}" -gt 0 ]]; then
    warn "РОТАЦИЯ ЛОГОВ: $LR_CEDED_N маск(и) отданы чужим стансам logrotate — тулкит их НЕ ротирует; кто и с каким капом: cat $STATE_DIR/logrotate.ceded (см. предупреждения секции «ротация логов ноды»)"
fi
