#!/usr/bin/env bash
#
# Перед тегом сверяем финальные файлы. Подпись одного модуля и номер прошлого
# тега в неподписанном комментарии не подтверждали комплектность нового релиза.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
fail=0
error() { printf '  FAIL %s\n' "$*" >&2; fail=1; }
version="$(sed -nE 's/^NA_VERSION="([^"]+)"$/\1/p' scripts/lib/common.sh)"
release="$(sed -nE 's/^NA_RELEASE="([^"]+)"$/\1/p' install.sh)"
changelog="$(awk '/^## / { print $2; exit }' CHANGELOG.md)"
readme_refs="$(awk '
    {
        line=$0
        while (match(line, /NA_REF=["\047]?v[0-9]+\.[0-9]+(\.[0-9]+)?/)) {
            ref=substr(line, RSTART, RLENGTH)
            line=substr(line, RSTART+RLENGTH)
            sub(/^NA_REF=["\047]?/, "", ref)
            if (line == "" || line ~ /^[[:space:]"\047\140;]/) print ref
        }
    }
' README.md | sort -u)"
key="$(sed -nE 's/.*NA_MINISIGN_PUBKEY="([A-Za-z0-9+/=]+)".*/\1/p' README.md | sort -u)"

[[ "$version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || error "не найден NA_VERSION в scripts/lib/common.sh"
[[ "$release" == "$version" ]] || error "NA_RELEASE=$release, ожидается $version"
[[ "$changelog" == "v$version" ]] || error "верхняя секция CHANGELOG.md — $changelog, ожидается v$version"
[[ "$readme_refs" == "v$version" ]] || error "примеры NA_REF в README.md должны указывать v$version"
if [[ "${GITHUB_REF_TYPE:-}" == tag && "${GITHUB_REF_NAME:-}" != "v$version" ]]; then
    error "тег ${GITHUB_REF_NAME:-} не совпадает с v$version"
fi
[[ "$key" =~ ^[A-Za-z0-9+/=]+$ ]] || { error "в README.md нужен один публичный ключ minisign"; exit 1; }
command -v minisign >/dev/null 2>&1 || { error "для проверки нужен minisign"; exit 1; }

for f in scripts/lib/common.sh scripts/optimize.sh scripts/protect.sh \
         scripts/diagnose.sh scripts/na-report.sh scripts/rollback.sh; do
    if ! comment="$(minisign -V -Q -P "$key" -m "$f" 2>/dev/null)"; then
        error "$f.minisig отсутствует или не подтверждает файл"
    elif [[ "$comment" != "node-accelerator v$version $f" ]]; then
        error "$f.minisig: ожидается доверенный комментарий «node-accelerator v$version $f»"
    else
        printf '  ok   %s\n' "$f"
    fi
done
(( fail == 0 )) || exit 1
printf 'RELEASE-CHECK: v%s OK\n' "$version"
