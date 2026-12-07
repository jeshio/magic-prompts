# Make Safe

`make-safe` — плагин для Codex и Claude Code. Он открывает меню проверки. Агент сам подбирает глубину аудита приложения и показывает план перед изменениями.

## Установка плагина

Команды ниже регистрируют локальную копию каталога. Выполните их из корня этого репозитория.

**Codex**

```sh
codex plugin marketplace add "$PWD"
codex plugin add make-safe@jeshio-make-safe
```

**Claude Code**

```sh
claude plugin marketplace add "$PWD"
claude plugin install make-safe@jeshio-make-safe
```

Чтобы установить из GitHub, укажите `jeshio/magic-prompts` вместо `"$PWD"` в команде добавления каталога. На GitHub должна быть версия с плагином `make-safe`.

## Начало работы

Откройте сессию в папке проекта. В Codex через `/skills` выберите [`start`](skills/start/SKILL.md) из Make Safe и отправьте его как есть. В Claude Code запустите `/make-safe:start`.

Выберите **Проверить приложение**, **Проверить сервер** или **Разобраться со сбоем**. Если меню отображается текстом, достаточно номера. Для приложения агент сам решит, хватит ли локального аудита. Если потребуются изменения, он покажет план и предложит его подтвердить.

<details>
<summary>Прямые команды для отдельных сценариев</summary>

| Сценарий | Навык в Codex | Команда плагина в Claude Code |
| --- | --- | --- |
| Локальная проверка небольшого проекта | [`audit`](skills/audit/SKILL.md) | `/make-safe:audit` |
| Полная защита приложения, включая GitHub и выпуск по согласованному плану | [`app`](skills/app/SKILL.md) | `/make-safe:app` |
| Защита и настройка собственного Linux VPS | [`vps`](skills/vps/SKILL.md) | `/make-safe:vps` |
| Сдерживание инцидента и восстановление сервиса | [`incident`](skills/incident/SKILL.md) | `/make-safe:incident` |

Для VPS и восстановления используйте доступ к согласованным системам. Начните с чтения и плана, затем подтвердите выполнение.

</details>

## Установка навыков напрямую

Для работы меню скопируйте все пять папок одним набором. Для прямого запуска одного сценария можно скопировать только его папку. Выполните команды из корня репозитория.

**Codex**

```sh
mkdir -p "$HOME/.agents/skills"
cp -R skills/start skills/audit skills/app skills/vps skills/incident "$HOME/.agents/skills/"
```

**Claude Code**

```sh
mkdir -p "$HOME/.claude/skills"
cp -R skills/start skills/audit skills/app skills/vps skills/incident "$HOME/.claude/skills/"
```

Для запуска меню в Codex выберите `start` через `/skills`, в Claude Code запустите `/start`.

[Все три промпта и руководство по ручному запуску](safe/README.md).
