# VoiceInvoice

Учебный и портфолио-проект: владелец сервисного бизнеса создаёт клиента и счёт,
проверяет результат и передаёт PDF заказчику. Позже голосовое сообщение будет создавать
проверяемый черновик. Онлайн-оплата для продукта не требуется.

**Реализовано:** Fastify API, локальная PostgreSQL, миграции User/Session/Customer/Invoice,
регистрация с Argon2id, вход, проверка сессии, logout, CSRF-защита, создание/список своих клиентов и создание/чтение/редактирование своего черновика счёта с точным расчётом, финализация с номером и ручные отметки отправки и оплаты, ограниченный список своих счетов.
Интерфейс, PDF, Telegram и AI ещё не реализованы.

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
| POST /api/v1/invoices | Создание черновика своего клиента и серверный расчёт итогов |
| PATCH /api/v1/invoices/:id | Замена содержимого своего черновика с пересчётом и атомарным сохранением |
| POST /api/v1/invoices/:id/finalize | Финализация своего черновика: номер и запрет редактирования |
| POST /api/v1/invoices/:id/mark-sent | Отметка ручной отправки своего финализированного draft → sent |
| POST /api/v1/invoices/:id/mark-paid | Ручная отметка оплаты своего sent-счёта; повтор paid — 200 без изменения |
| GET /api/v1/invoices | Свои счета: краткие записи без строк, limit 1–100 и UUID cursor |
| GET /api/v1/invoices/:id | Свой сохранённый счёт со строками; чужой/отсутствующий счёт — 404 |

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

## Черновик счёта и деньги

MDL/EUR/USD поддерживаются с двумя дробными знаками. Все цены и суммы хранятся
как целые minor units: PostgreSQL BIGINT, TypeScript bigint, **строки в JSON**.
Цена 12.34 передаётся как `"1234"`; дробные JSON-числа для денег не принимаются.
Количество — JSON integer. Один счёт содержит одну валюту, конвертации нет.

`POST /api/v1/invoices` с cookie и Origin принимает:

```json
{
  "customerId": "<UUID своего клиента>",
  "currency": "EUR",
  "lines": [
    { "description": "Работа", "quantity": 3, "unitPriceMinor": "1234" },
    { "description": "Материал", "quantity": 2, "unitPriceMinor": "250" }
  ]
}
```

Ответ 201 содержит invoice: id, customerId, currency, status=draft, createdAt,
number=null, finalizedAt=null,
`totalMinor: "4202"` и строки с id/position/description/quantity/unitPriceMinor/lineTotalMinor.
Итоги строк — `"3702"` и `"500"`. Денежные поля ответа тоже строки; ownerId не выдаётся.
Порядок строк задаётся сервером, позиции начинаются с 0. Клиент и счёт должны иметь одного
владельца — это проверяется API и составным FK в PostgreSQL.

Лимиты: 1–100 строк, описание после trim 1–500 символов, quantity 1–1000000,
цена/итог строки/счёта 0..9223372036854775807 minor units. Цена — строка цифр без
знака, дроби, пробелов и ведущих нулей (кроме `"0"`), до 19 символов; тело до 256 KiB.
Сервер сам считает и сохраняет всё одной транзакцией. Передавать итог, статус или ownerId нельзя.
Чужой/отсутствующий клиент — одинаковый 404; неверные поля — 400; переполнение — 422;
без сессии — 401, неверный Origin — 403. При ошибке сохранения откатываются счёт и все строки.
`GET /api/v1/invoices/:id` с действующей cookie возвращает сохранённый счёт:
тот же invoice, что при создании, позиции по position ASC и деньги строками без потери
точности. Поиск ограничен id и владельцем из сессии. Чужой и отсутствующий счёт дают
одинаковый 404 INVOICE_NOT_FOUND; неверный UUID/лишние query-поля — 400, без сессии — 401.
Ответы авторизованного запроса имеют Cache-Control: no-store. Origin для GET не требуется.
`PATCH /api/v1/invoices/:id` с cookie и Origin принимает **все** customerId, currency,
lines в формате POST и с теми же лимитами; неизвестные query-поля запрещены.
Он полностью заменяет строки (их id меняются) и пересчитывает итог на сервере.
При смене валюты переданные цены считаются ценами в новой валюте, конвертации нет.
Успех — 200 с тем же публичным invoice, что GET; id счёта/createdAt/владелец сохраняются.
Чужой/отсутствующий счёт — одинаковый 404 INVOICE_NOT_FOUND; чужой/отсутствующий клиент —
404 CUSTOMER_NOT_FOUND; status != draft или finalizedAt != null — 409 INVOICE_NOT_EDITABLE.
Неверный ввод — 400, переполнение — 422, нет сессии — 401, неверный Origin — 403.
При любой ошибке сохраняются прежние строки и итог. Замена идёт в транзакции с блокировкой
счёта: параллельные сохранения выполняются последовательно, последнее успешное заменяет
содержимое целиком. Проверки версии пока нет.

`POST /api/v1/invoices/:id/finalize` с cookie и Origin, без тела либо с `{}`,
финализирует свой непустой черновик. Поля тела и query запрещены, id — UUID.
Успех — 200 с invoice: номер вида `INV-000001` и finalizedAt (UTC ISO 8601).
До финализации number/finalizedAt равны null во всех ответах; после доступны через GET.
Содержимое, суммы и status=draft сохраняются: отправка будет отдельным действием.
Номер уникален в пределах владельца, счётчик начинается с 1 без годового сброса.
Его увеличение и фиксация счёта выполняются одной транзакцией. Уникальный индекс
защищает от дубликатов; непрерывность нумерации не является внешней гарантией.
Повтор — 409 INVOICE_ALREADY_FINALIZED; status != draft или пустой счёт —
409 INVOICE_NOT_FINALIZABLE; PATCH после финализации — 409 INVOICE_NOT_EDITABLE.
Чужой/отсутствующий счёт — одинаковый 404 INVOICE_NOT_FOUND; сессия/Origin/поля —
401/403/400. При сбое записи откатываются и финализация, и увеличение счётчика.
Общая блокировка Invoice сериализует PATCH/finalize; обновление счётчика владельца
сериализует номера разных счетов. Срок оплаты и PDF пока не добавлены.

`POST /api/v1/invoices/:id/mark-sent` с cookie и Origin, без тела либо с `{}`,
отмечает ручную отправку только своего финализированного `draft` (`finalizedAt != null`).
UUID обязателен; любые поля body/query запрещены. Успех — 200 с публичным invoice,
где изменён только status=sent; номер, finalizedAt, клиент, валюта, строки и суммы сохранены.
GET возвращает тот же счёт со статусом sent, деньги остаются строками minor units.
Повтор для sent — 409 INVOICE_ALREADY_SENT; нефинализированный draft и paid —
409 INVOICE_NOT_SENDABLE. Чужой/отсутствующий — одинаковый 404 INVOICE_NOT_FOUND;
сессия/CSRF/поля — 401/403/400. Проверка и переход атомарны под общей блокировкой Invoice
с PATCH/finalize: два параллельных mark-sent дают один 200 и один 409.
Это отметка владельца без отправки документа и гарантии доставки.

`POST /api/v1/invoices/:id/mark-paid` с cookie и Origin, без тела либо с `{}`,
меняет свой sent → paid. Повтор для paid — 200 с текущим invoice без UPDATE;
любой draft, включая финализированный, — 409 INVOICE_NOT_PAYABLE.
Это ручная отметка оплаты, в том числе наличными, без подтверждения банковской транзакции.
Меняется только status: номер, finalizedAt, клиент, валюта, createdAt, строки и суммы
сохраняются; GET возвращает paid. Деньги остаются JSON-строками minor units.
Чужой/отсутствующий — одинаковый 404 INVOICE_NOT_FOUND; сессия/CSRF/поля — 401/403/400.
UUID обязателен; любые body/query-поля запрещены; тело ограничено 1 KiB (413).
Проверка и переход в одной транзакции под общей блокировкой Invoice с PATCH/finalize/mark-sent.
Два параллельных mark-paid для sent дают два 200 с одним переходом и одинаковым ответом.
paidAt пока не добавлен.

`GET /api/v1/invoices?limit=20&cursor=<uuid>` с cookie, без обязательного Origin.
Ответ 200: `{ "invoices": [...], "nextCursor": null }`, Cache-Control: no-store.
Каждая запись содержит id, customerId, currency, status, totalMinor, createdAt, number,
finalizedAt; строки доступны через GET :id. Номер/дата до финализации null,
сумма — JSON-строка minor units. В списке все свои draft/sent/paid, без пересчёта сумм.
limit — 1–100 (default 20), cursor необязателен; порядок UUID ASC, не по дате создания.
Если есть следующая страница, nextCursor — UUID последней выданной записи; иначе null.
Пустой результат — invoices=[], nextCursor=null. На каждой странице ownerId берётся
из сессии, cursor задаёт только границу id > cursor. Чужой или отсутствующий UUID
не даёт доступа к чужим данным. Без действующей сессии — 401; неверные limit/cursor,
неизвестные query-поля (включая ownerId, status, customerId, sort) — 400.
Пагинация не snapshot: после добавлений для полного обновления начните с первой страницы.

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
затем `db:deploy` и `db:generate`. Применённые миграции не редактировать. В неинтерактивной среде при отказе migrate dev
можно получить SQL через `prisma migrate diff --from-config-datasource --to-schema
apps/api/prisma/schema.prisma --script`, сохранить его новой миграцией, проверить и применить
через db:deploy. CHECK-ограничения сумм/строк заданы в SQL-миграции и должны сохраняться.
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
