# Интеграция с REST API

Перед началом прочитайте [контракт API](API.md). Полная машиночитаемая спецификация — [OpenAPI](openapi-v1.json). Примеры используют условное имя сервера; замените его на разрешённый внутренний адрес. Все запросы требуют HTTPS с проверкой сертификата. API должен быть включён как в конфигурации сервера, так и в административном разделе.

## Проверка доступности

```bash
curl --silent --show-error --fail-with-body \
    https://servicedesk.example.local/api/v1/capabilities
```

Если используется собственный центр сертификации, добавьте его доверенный сертификат в системное хранилище либо задайте curl параметр `--cacert /путь/к/ca.pem`. Не используйте `-k`. HTTP 404 означает, в частности, что API закрыт для указанного имени или сети. Сверьте объявленные методы авторизации и ограничения вложений.

## Пример на Python 3

Пример использует только стандартную библиотеку, не записывает пароль и токен на диск, не следует перенаправлениям и обращается только к заданному серверу. Он проверяет профиль и очереди; по отдельному подтверждению создаёт одну заявку. Запускайте изменение данных только в согласованной очереди. Сохраните пример как отдельный файл, например через `mcedit integration.py`.

```python
import getpass
import http.client
import json
import secrets
import ssl

HOST = "servicedesk.example.local"
CA_FILE = None  # При необходимости: "/etc/ssl/my-org-ca.pem"
context = ssl.create_default_context(cafile=CA_FILE)
token = None

def request(method, path, body=None, bearer=None, content_type="application/json"):
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = content_type
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    if isinstance(body, dict):
        body = json.dumps(body, ensure_ascii=False).encode("utf-8")
    conn = http.client.HTTPSConnection(HOST, timeout=30, context=context)
    try:
        conn.request(method, "/api/v1" + path, body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise RuntimeError("Ответ слишком велик")
        if response.getheader("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            raise RuntimeError(f"HTTP {response.status}: получен не JSON")
        data = json.loads(raw.decode("utf-8"))
        if response.status not in (200, 202):
            error = data.get("error", {})
            raise RuntimeError(
                f"HTTP {response.status}: {error.get('code', 'unknown')}; "
                f"request_id={error.get('request_id', '')}; "
                f"Retry-After={response.getheader('Retry-After', '')}"
            )
        return response.status, data["data"]
    finally:
        conn.close()

try:
    _, capabilities = request("GET", "/capabilities")
    print("Версия:", capabilities["service_version"])
    print("Способы входа:", capabilities["auth_methods"])
    login = input("Логин: ")
    status, auth = request("POST", "/auth/login", {
        "login": login, "password": getpass.getpass("Пароль: ")
    })
    if status == 202:
        status, auth = request("POST", "/auth/totp", {
            "challenge_token": auth["challenge_token"],
            "code": getpass.getpass("Одноразовый или резервный код: ")
        })
    if status != 200:
        raise RuntimeError("Авторизация не завершена")
    token = auth["access_token"]
    del auth
    _, profile = request("GET", "/me", bearer=token)
    print("Вход:", profile["login"])
    _, queues = request("GET", "/queues", bearer=token)
    print(json.dumps(queues, ensure_ascii=False, indent=2))
    if input("Создать заявку? [да/нет]: ").strip().lower() == "да":
        pending = {
            "queue_id": input("ID очереди: ").strip(),
            "subject": "Пример интеграции",
            "body": "Заявка через REST API",
            "create_key": secrets.token_hex(32),
            "metadata": {"Источник": "Система учёта"}
        }
        prepared = json.dumps(pending, ensure_ascii=False).encode("utf-8")
        try:
            _, created = request("POST", "/tickets", prepared, bearer=token)
            print("Номер заявки:", created["id"])
            _, card = request("GET", "/tickets/" + created["id"], bearer=token)
            print("Карточка получена")
        except (OSError, http.client.HTTPException):
            # В рабочей интеграции сохраните pending в защищённом
            # хранилище ДО отправки, чтобы повторить тот же запрос.
            print("Результат не подтверждён: не создавайте новую заявку вслепую.")
            raise
finally:
    if token is not None:
        try:
            request("POST", "/auth/logout", {}, bearer=token)
        except (RuntimeError, OSError, http.client.HTTPException):
            print("Выход на сервере не подтверждён; токен локально отброшен.")
        finally:
            token = None
```

Если требуется обязательная регистрация TOTP или смена пароля, выполните её через веб-интерфейс. Пример не предназначен для фоновой авторизации без участия человека. Сервисные ключи и OAuth не предусмотрены. В рабочем приложении храните подготовленный запрос и ключ повтора до подтверждения результата, защищая содержимое как рабочие данные. Токены храните только в памяти.

## Примеры остальных операций

После входа передавайте заголовок `Authorization: Bearer <токен>` только доверенному серверу. Следующие примеры показывают HTTP-метод, путь и тело, а не команды с реальным токеном в истории оболочки.

| Операция | Метод и путь | Тело |
|---|---|---|
| Список открытых заявок | GET /api/v1/tickets?open=1&page=1 | Нет |
| Карточка | GET /api/v1/tickets/42 | Нет |
| Следующие сообщения после ID 80 | GET /api/v1/tickets/42/messages?after=80 | Нет |
| Ответ | POST /api/v1/tickets/42/messages | `{"body":"Уточните время сбоя","reply_key":"<64 строчных hex-символа>"}` |
| Отметка чтения | POST /api/v1/tickets/42/read | `{"message_id":"80","event_id":"21"}` |
| Закрытие | POST /api/v1/tickets/42/close | `{"revision":"3","comment":"Устранено"}` |
| Повторное открытие | POST /api/v1/tickets/42/reopen | `{"revision":"4"}` |
| Вложение | GET /api/v1/attachments/15 | Нет |

Все номера и версии условные; берите их из ответа сервера. Для ответа создайте независимый случайный ключ (`secrets.token_hex(32)`). При повторе исходного ответа используйте тот же ключ и исходное содержимое. После конфликта версии перечитайте карточку. Отмечайте прочитанным только то, что действительно было показано пользователю.

### Передача файла

Для создания заявки с одним вложением отправьте POST /api/v1/tickets с Content-Type multipart/form-data и уникальной границей. Передайте части:

- queue_id, subject, body, create_key — как при обычном создании;
- metadata — при необходимости JSON-строка объекта;
- upload_count — строка "1";
- files[] — двоичные данные файла с исходным именем.

Пример структуры (двоичные данные условно пропущены; настоящий HTTP-запрос библиотека должна сформировать с CRLF и корректной границей):

```text
--example-boundary
Content-Disposition: form-data; name="queue_id"

1
--example-boundary
Content-Disposition: form-data; name="subject"

Проверка вложения
--example-boundary
Content-Disposition: form-data; name="body"

Приложен документ
--example-boundary
Content-Disposition: form-data; name="create_key"

<случайный ключ из 64 hex-символов>
--example-boundary
Content-Disposition: form-data; name="upload_count"

1
--example-boundary
Content-Disposition: form-data; name="files[]"; filename="report.pdf"
Content-Type: application/pdf

<байты PDF>
--example-boundary--
```

Для нескольких файлов повторите files[] и укажите фактическое количество. Для загрузки в существующую заявку см. POST /tickets/{id}/attachments, использующий reply_key вместо create_key. Не используйте фиктивный MIME для обхода проверки содержимого. При неопределённом результате повтор сохраняет исходные байты, поля, имена файлов и ключ. Загруженные файлы при скачивании не исполняйте и не используйте полученное имя без проверки как путь на диске.

## Обработка ошибок

| Ответ | Действие |
|---|---|
| 401 | Сеанс недействителен; получить новое подтверждение личности. Не повторять пароль автоматически много раз. |
| 403 | Проверить разрешения или обязательные действия учётной записи в браузере. |
| 404 | Проверить доступность API, адрес, видимость объекта. Не считать, что объект обязательно существует. |
| 409 | При конфликте версии перечитать карточку; при изменении запроса с прежним ключом не повторять его. |
| 413, 415, 422 | Исправить размер, формат или поля запроса. |
| 429, 503 | Уважать Retry-After, ограничивать повторы, при обслуживании дождаться восстановления. |
| 507 | Проверить доступную квоту вложений. |
| Нет ответа | Для создания и ответа не менять ключ или содержимое до выяснения результата. Для других операций перечитать состояние. |

При использовании Kerberos требуется библиотека SSPI/GSSAPI, которая поддерживает TLS channel binding и проверяет окончательный ответ взаимной аутентификации. Простой HTTP-запрос с заголовком Negotiate без проверки AP-REP недостаточен. Подробный обмен описан в [контракте API](API.md). Не передавайте токены и пароль в URL и не записывайте их в журналы.
