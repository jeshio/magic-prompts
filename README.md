# Make Safe

Make Safe помогает проверить сайт, приложение или сервер в Codex и Claude Code. Откройте меню и выберите, что вас беспокоит. Make Safe изучит проект, объяснит, что нашёл, и попросит подтверждение перед правками.

Уже установили Make Safe? [Перейдите к запуску](#2-запустите-make-safe).

## 1. Установите Make Safe

Откройте Codex или Claude Code в папке на своём компьютере. Скопируйте текст ниже и отправьте его как сообщение.

```text
Установи мне Make Safe (make-safe@jeshio-make-safe) из репозитория jeshio/magic-prompts для клиента, в котором мы сейчас общаемся. Выполни установку сам и проверь, что Make Safe появился в списке установленных плагинов.
```

Если приложение попросит разрешить установку, подтвердите её. После успешной установки [перейдите к запуску](#2-запустите-make-safe). Установку достаточно выполнить один раз для каждого клиента.

<details>
<summary>Установить вручную</summary>

**Codex.** Откройте терминал на компьютере, где установлен Codex. Вставьте команды по очереди и нажимайте Enter после каждой.

```sh
codex plugin marketplace add jeshio/magic-prompts
codex plugin add make-safe@jeshio-make-safe
```

**Claude Code.** Отправьте эту команду в чате Claude Code.

```text
/plugin marketplace add jeshio/magic-prompts
```

Затем отправьте команду установки.

```text
/plugin install make-safe@jeshio-make-safe
```

Справка по установке [в Codex](https://learn.chatgpt.com/docs/developer-commands#codex-plugin) и [в Claude Code](https://code.claude.com/docs/en/plugins/install#add-a-marketplace).

</details>

Оба способа берут опубликованную версию с GitHub. Если Make Safe уже скачан на компьютер, можно [установить его из этой папки](#дополнительные-способы-запуска).

## 2. Запустите Make Safe

1. Откройте **новый чат** в папке сайта или приложения.
2. **В Codex** введите `@`, выберите `start` из Make Safe и отправьте его. В терминале Codex список открывается через `/skills`. **В Claude Code** отправьте `/make-safe:start`.
3. Выберите нужный пункт. Если меню пришло обычным сообщением, отправьте номер пункта.

| Что вы хотите сделать | Что выбрать |
| --- | --- |
| Проверить свой сайт или приложение | **Проверить приложение** |
| Проверить настройки сервера и резервные копии | **Проверить сервер** |
| Понять, почему сайт перестал работать, пропали данные или есть подозрение на взлом | **Разобраться со сбоем** |
| Узнавать о новых проблемах безопасности в библиотеках проекта | **Уязвимости в библиотеках** |

Для первого знакомства с Make Safe выберите **Проверить приложение**. Агент сам определит глубину проверки. Если нужны исправления, он покажет план и предложит его подтвердить. Изменения на сервере, публикация и подключение расписания требуют отдельного согласия.

[Запуск плагинов в Codex](https://learn.chatgpt.com/docs/plugins#choose-a-specific-plugin).

## Как получать уведомления после проверки

В macOS или Windows с установленным Python 3.11 или новее выберите **Уязвимости в библиотеках** → **Включить проверку**. Make Safe отправит пробное уведомление и настроит ежедневную проверку на 10:00 по времени компьютера. Проверка работает, когда компьютер включён и вы вошли в систему. Сканер использует расписание компьютера без расходов на GitHub Actions и нейросеть.

Если пришло уведомление, откройте Make Safe в папке проекта, указанного в нём. Выберите **Уязвимости в библиотеках** → **Исправить**. Агент подберёт исправление, запустит тесты и повторит проверку.

Для каждого проекта достаточно подтвердить подключение один раз. Codex и Claude Code под одной учётной записью компьютера пользуются общим списком. [Настройка, пауза и несколько проектов](skills/dependency-monitor/references/setup.md#запуск-вне-github-actions).

## Дополнительные способы запуска

<details>
<summary>Установка из локальной копии репозитория</summary>

Команды из первого раздела устанавливают версию с GitHub. Чтобы использовать файлы из локальной копии, откройте терминал в папке этой копии.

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

</details>

<details>
<summary>Прямые команды для отдельных сценариев</summary>

| Сценарий | Навык в Codex | Команда плагина в Claude Code |
| --- | --- | --- |
| Локальная проверка небольшого проекта | [`audit`](skills/audit/SKILL.md) | `/make-safe:audit` |
| Полная защита приложения, включая GitHub и выпуск по согласованному плану | [`app`](skills/app/SKILL.md) | `/make-safe:app` |
| Защита и настройка собственного Linux VPS | [`vps`](skills/vps/SKILL.md) | `/make-safe:vps` |
| Сдерживание инцидента и восстановление сервиса | [`incident`](skills/incident/SKILL.md) | `/make-safe:incident` |
| Проверка библиотек по расписанию и исправление по уведомлению | [`dependency-monitor`](skills/dependency-monitor/SKILL.md) | `/make-safe:dependency-monitor` |

Для VPS и восстановления используйте доступ к согласованным системам. Начните с чтения и плана, затем подтвердите выполнение.

</details>

<details>
<summary>Установка навыков без плагина</summary>

Для работы меню скопируйте все шесть папок одним набором. Для прямого запуска одного сценария можно скопировать только его папку. Команды для терминала macOS или Linux выполняются из корня репозитория.

**Codex**

```sh
mkdir -p "$HOME/.agents/skills"
cp -R skills/start skills/audit skills/app skills/vps skills/incident skills/dependency-monitor "$HOME/.agents/skills/"
```

**Claude Code**

```sh
mkdir -p "$HOME/.claude/skills"
cp -R skills/start skills/audit skills/app skills/vps skills/incident skills/dependency-monitor "$HOME/.claude/skills/"
```

Для запуска меню в Codex выберите `start` через `/skills`, в Claude Code запустите `/start`.

</details>

[Все три промпта и руководство по ручному запуску](safe/README.md).
