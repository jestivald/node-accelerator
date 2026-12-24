#!/usr/bin/env bash
#
# xanmod-probe.sh — в этом дистрибутиве поднимаются репозиторий и ключ XanMod, и наша сборка в нём есть.
#
# Проба нужна, чтобы заметить пропавший suite, ключ или пакет (так из репо выпали focal и jammy). Но репозиторий
# чужой и стоит за Cloudflare: изредка он отказывает отдельному раннеру, и рабочий код получал красный крест.
# Поэтому — повтор, а если сервер так и не ответил, предупреждение вместо провала. Ответил, а suite, ключа или
# пакета нет — провал. Запуск: в CI-контейнере (пишет в /etc/apt).
set -uo pipefail   # без -e: разбираем коды сами

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
PAUSE="${NA_PROBE_PAUSE:-15}"

# suite, на который optimize.sh откатывается с любого другого; ответ apt — в журнал задания
repo_answers() {
    local list out rc=0
    list="$(mktemp)" || return 0
    # trusted: подпись проверила сама проба, здесь вопрос один — отвечает ли сервер
    echo "deb [trusted=yes] https://deb.xanmod.org bookworm main" > "$list"
    out="$(apt-get update -o "Dir::Etc::sourcelist=$list" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 \
        -o APT::Update::Error-Mode=any 2>&1)" || rc=1
    rm -f "$list"; [[ "$rc" -eq 0 ]] && return 0
    printf '%s\n' "$out"
    ! grep -qE ' (403|429|5[0-9][0-9]) |Could not (resolve|connect|handshake|wait)|Connection (timed out|failed|refused)|Temporary failure' <<<"$out"
}

for i in 1 2 3; do
    out="$(XANMOD_PROBE=1 ENABLE_XANMOD=1 bash scripts/optimize.sh 2>&1)"; rc=$?
    printf '%s\n' "$out"
    [[ "$rc" -eq 0 ]] && exit 0
    [[ "$i" -eq 3 ]] || { echo "проба $i не прошла — повтор через $((PAUSE * i)) с"; sleep "$((PAUSE * i))"; }
done
if [[ "$out" == *"Ключ XanMod недоступен"* ]]; then why="keyserver.ubuntu.com не отдал ключ"
elif ! repo_answers; then why="deb.xanmod.org не отвечает этому раннеру"
else echo "::error::репозиторий XanMod отвечает, а проба не проходит: пропал suite, ключ или пакет"; exit 1; fi
echo "::warning::XanMod не проверен: $why (сбой сети, не кода)"
