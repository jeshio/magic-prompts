# Magic Prompts

`Magic Prompts` — плагин для Codex и Claude Code с общим навыком `project-audit`. Навык составляет короткий план аудита безопасности приложения, исправляет подтверждённые проблемы в согласованных границах и проверяет результат. Для малого проекта по умолчанию достаточно локальных изменений и итога в чате.

## Установка плагина

Команды ниже регистрируют локальную копию каталога. Выполните их из корня этого репозитория.

**Codex**

```sh
codex plugin marketplace add "$PWD"
codex plugin add magic-prompts@jeshio-magic-prompts
```

Откройте новую сессию в папке приложения и выберите `project-audit` через `/skills`.

**Claude Code**

```sh
claude plugin marketplace add "$PWD"
claude plugin install magic-prompts@jeshio-magic-prompts
```

Откройте новую сессию в папке приложения и запустите `/magic-prompts:project-audit`.

Чтобы установить из GitHub, укажите `jeshio/magic-prompts` вместо `"$PWD"` в команде добавления каталога. На GitHub должна быть версия с манифестами плагина.

## Установка навыка напрямую

Выберите этот способ, если хотите установить сам навык без каталога. Для каждого клиента достаточно одного способа установки. Скопируйте папку навыка из корня этого репозитория.

**Codex**

```sh
mkdir -p "$HOME/.agents/skills"
cp -R skills/project-audit "$HOME/.agents/skills/"
```

**Claude Code**

```sh
mkdir -p "$HOME/.claude/skills"
cp -R skills/project-audit "$HOME/.claude/skills/"
```

Откройте новую сессию в папке приложения. В Codex CLI выберите `$project-audit` и опишите задачу. В Claude Code запустите `/project-audit`. Например, попросите найти существенные проблемы в локальном проекте и сначала показать план.

## Что входит в репозиторий

- [Исходник общего навыка](skills/project-audit/SKILL.md)
- [Подробные промпты для приложения, Linux VPS и восстановления после инцидента](safe/README.md)
