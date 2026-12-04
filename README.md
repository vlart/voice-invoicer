# VoiceInvoice

Учебный и портфолио-проект: владелец сервисного бизнеса создаёт клиента и счёт,
проверяет результат и передаёт PDF заказчику. Позже голосовое сообщение будет создавать
проверяемый черновик. Онлайн-оплата для продукта не требуется.

**Реализовано:** Fastify API, локальная PostgreSQL, миграции User/Session/Customer,
регистрация с Argon2id, вход, проверка сессии, logout, CSRF-защита, создание и список своих клиентов.
Счета, интерфейс, PDF, Telegram и AI ещё не реализованы.

## Требования

macOS/Linux (arm64/x64), sh, curl, tar, awk, shasum и работающий Docker engine с Compose.
Setup устанавливает Node.js 26.14.0 и npm 11.21.3 внутрь проекта.
PostgreSQL 18.7-bookworm закреплена по digest в compose.yaml.
Фактически проверено на macOS arm64; остальные платформы пока не проверялись.

## Запуск

Все команды выполнять из корня репозитория:

```sh
cd voice-invoicer
./scripts/setup.sh
./scripts/npm.sh run db:setup
./scripts/npm.sh run db:up
./scripts/npm.sh run db:deploy
./scripts/npm.sh run dev
```

API: `http://127.0.0.1:3000`; остановка — Ctrl+C.
`curl -i http://127.0.0.1:3000/health` → 200, `{"status":"ok"}`.
Health проверяет HTTP-процесс, а не подключение к БД.

`db:setup` создаёт `.env` с новым случайным паролем (права 0600), не печатает его
и не перезаписывает существующий файл. Образец — `.env.example`.
`dev`/`start` загружают `.env`; переменные окружения имеют приоритет.

- БД: `127.0.0.1:5433`, база/локальный bootstrap-пользователь `voiceinvoice`.
- `DATABASE_URL` — подключение API/Prisma, содержит пароль.
- `APP_ORIGIN=http://127.0.0.1:3000` — доверенный origin без завершающего `/`.
- При конфликте порта БД изменить POSTGRES_PORT и порт в DATABASE_URL, затем db:up.
- При изменении PORT API обновить APP_ORIGIN соответственно; в production нужны HTTPS и Secure-cookie.

## Проверки и сборка

```sh
./scripts/npm.sh run check:env
./scripts/npm.sh run typecheck
./scripts/npm.sh test
./scripts/npm.sh run test:db
./scripts/npm.sh run build
./scripts/npm.sh start
```

`npm test` проверяет HTTP/CSRF без БД. `test:db` создаёт отдельную временную базу,
применяет миграции с нуля, проверяет auth и удаляет только свою базу; рабочая база
не сбрасывается. Для этого локальному bootstrap-пользователю доступны CREATE/DROP DATABASE.
Не запускать dev/start одновременно на одном порту.

## API

| Запрос | Результат |
| --- | --- |
| GET /health | Состояние HTTP-процесса |
| POST /api/v1/auth/register | 201 с публичным user; 400 при неверных полях; 409 при дубликате email |
| POST /api/v1/auth/login | 200 с публичным user и HttpOnly cookie; неверные credentials — 401 |
| GET /api/v1/auth/me | Пользователь по cookie; отсутствие/истечение/отзыв сессии — 401 |
| POST /api/v1/auth/logout | Отзыв текущей сессии и очистка cookie; идемпотентный 204 |
| POST /api/v1/customers | Создание своего клиента; нужна сессия и доверенный Origin |
| GET /api/v1/customers | Свои клиенты по сессии, limit 1–100 и необязательный UUID cursor |

Email нормализуется trim/lowercase. При регистрации пароль — 15–128 Unicode-символов,
без обрезания/нормализации; хранится Argon2id-хеш со случайной солью.
Сессия — случайный 256-битный токен, в БД только SHA-256; срок 7 дней проверяется сервером.
Cookie: HttpOnly, SameSite=Lax, host-only, Path=/; Secure в production.
Ответы не содержат пароль/хеш/токен; auth-сессии не теряются при перезапуске API.

Все методы кроме GET/HEAD/OPTIONS требуют Origin, точно равный APP_ORIGIN.
Отсутствующий/чужой/null Origin или cross-site Fetch Metadata → 403 без изменения БД.
Браузер задаёт Origin сам; в HTTP-клиенте передавать его явно:

```sh
curl -i -X POST http://127.0.0.1:3000/api/v1/auth/logout \
  -H 'Origin: http://127.0.0.1:3000' \
  --cookie .cache/cookies.txt --cookie-jar .cache/cookies.txt
```

Cookie jar должен быть получен при login и храниться в игнорируемой .cache.
API рассчитан на один веб-origin без CORS; для будущего UI предусмотрен dev proxy.
Ошибки возвращаются как `{ "error": { "code": "...", "message": "...", "details": [] } }`.
CSRF-отказ — 403, неверный JSON/поля — 400; внутренний сбой — 500 без подробностей.

Клиент создаётся JSON-объектом с обязательным name (trim, 1–200 символов),
опциональными email (trim/lowercase, email-формат, до 254) и phone (trim, 1–40).
Переданные контакты не могут быть пустыми. ownerId и другие лишние поля запрещены:
владелец определяется только по сессии. Ответ 201 содержит customer с id, name,
email/phone (null, если не указаны) и createdAt, без ownerId.
Без действующей сессии — 401, неверные поля — 400.

Список: `GET /api/v1/customers?limit=20&cursor=<uuid>`; cursor необязателен,
limit по умолчанию 20, максимум 100. Ответ — `{ "customers": [...], "nextCursor": null }`;
если есть следующая страница, nextCursor содержит UUID последней записи текущей.
Порядок UUID по возрастанию; это не сортировка по дате. Каждая страница отфильтрована
по владельцу из сессии; ownerId и прочие неизвестные параметры запроса запрещены.
Любой корректный UUID может служить границей курсора, не предоставляя доступ к чужим данным.
Список не является snapshot: при добавлении записей для полного обновления начните с первой страницы.
Чтение отдельного клиента по id пока не реализовано.

## База и миграции

```sh
./scripts/npm.sh run db:status
./scripts/npm.sh run db:check
./scripts/npm.sh run db:migrations
./scripts/npm.sh run db:sql -- -c 'SELECT current_database(), current_user;'
./scripts/npm.sh run db:down
```

`db:down` удаляет контейнер/сеть, сохраняя данные. Повторный запуск — db:up.
Данные — bind mount `.data/postgres` → `/var/lib/postgresql` (кластер 18/docker).
Не менять пароль только в .env у уже созданного кластера: POSTGRES_* инициализируют
лишь пустую БД. Для переноса использовать dump/restore, а не копирование работающих файлов.

При изменении схемы: `db:migrate -- --name describe_change --create-only`, прочитать SQL,
затем `db:deploy` и `db:generate`. Применённые миграции не редактировать.
`setup.sh` выполняет npm ci и генерацию клиента без подключения к БД.
При ручном npm ci выполнить db:generate отдельно.

## Состав репозитория

Исходники и миграции — apps/api; установка и локальные команды — scripts/.
В git включаются package.json/lockfile, схема/SQL, тесты, конфигурация и .env.example.
`.env`, `.data`, `.tools`, `.cache`, node_modules, dist и generated Prisma Client исключены.
Runtime, cache, зависимости и постоянные данные находятся внутри корня проекта;
образы и служебное состояние Docker управляются внешним Docker engine.

Узкий override @prisma/config → effect 3.22.1 исправляет известную уязвимость CLI;
обоснование — [GHSA-7589-6fvf-x4pw](https://github.com/advisories/GHSA-7589-6fvf-x4pw).
До публичной регистрации остаются rate limiting и восстановление доступа.
Публикация исходников не означает готовность публичного сервиса.

## Работа с репозиторием

Инструкции агенту находятся в [AGENTS.md](AGENTS.md).
Локальные внутренние документы не требуются для установки, запуска и тестирования проекта.
