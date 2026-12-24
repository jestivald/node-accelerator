# Релиз node-accelerator (чеклист)

1. **Версия и changelog.** Поднять `NA_VERSION` в `scripts/lib/common.sh`, добавить секцию
   в `CHANGELOG.md`, поднять `NA_RELEASE` в `install.sh` и обновить примеры `NA_REF=vX.Y`
   в `README.md` и `install.sh`.
2. **PR → CI зелёный.** Все правки кода едут веткой через PR (shellcheck + smoke-матрица).
3. **Подписать модули** (ПОСЛЕДНИМ коммитом ветки — любая правка после подписи её ломает):

   ```bash
   V="$(sed -nE 's/^NA_RELEASE="([^"]+)"$/\1/p' install.sh)"
   for f in scripts/lib/common.sh scripts/optimize.sh scripts/protect.sh \
            scripts/diagnose.sh scripts/na-report.sh scripts/rollback.sh; do
       minisign -S -s ~/.config/minisign/node-accelerator.key \
                -t "node-accelerator v$V $f" \
                -m "$f" || exit 1
   done
   bash tests/release-check.sh || exit 1
   git add scripts/*.minisig scripts/lib/*.minisig && git commit -m "release: sign modules"
   ```

4. **Merge** (`--no-ff`) — локально, без push.
5. **Проверка merge-коммита, тег и push — вместе.** Запустить `bash tests/release-check.sh` на финальном
   merge-коммите. `install.sh` из main берёт модули с тега своей версии: ветка и тег должны появиться
   одновременно, иначе между двумя push установка из main падает с «Не скачал». Push тега `v*` запускает
   эту же проверку в CI.

   ```bash
   git tag -a vX.Y <merge-sha> -m "vX.Y — <однострочник>" && git push --atomic origin main vX.Y
   # релиз с выдержкой из CHANGELOG — через GitHub API/UI, vX.Y пометить latest
   ```

Заметки:
- `install.sh` сам себя подписью не проверяет (bootstrap) — его целостность обеспечивает
  пиннинг тега `NA_REF`. Подписи защищают 6 модулей, которые он докачивает.
- Приватный ключ: `~/.config/minisign/node-accelerator.key` (0600, вне репозитория).
  Публичный: `RWQrJghT9nkdBC3ntiEXF29zrS8o429WhObHKq6I7CKoftVDhQBrBscu` (в README).
- Подписи в дереве валидны только для тегов, где их коммитили: пиньте теги, не main.
