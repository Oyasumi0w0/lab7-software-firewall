# Структура правил

Правила зберігаються у файлі `rules.json` і змінюються через Admin API або CLI `fwctl.py`.
Формальна схема: [`rules.schema.json`](rules.schema.json).

```json
{
  "default_action": "allow",
  "rules": [
    {"id": 1, "action": "deny", "src_ip_cidr": "0.0.0.0/0", "dst_ip_cidr": "0.0.0.0/0",
     "src_port": "any", "dst_port": "8082", "proto": "TCP", "direction": "in",
     "priority": 50, "enabled": true, "comment": "закрити доступ до БД"}
  ]
}
```

| Поле | Тип | За замовч. | Опис |
|---|---|---|---|
| `id` | int | авто | Унікальний номер, присвоюється при додаванні |
| `action` | `allow` / `deny` | — | Дія при збігу |
| `src_ip_cidr` | CIDR | `0.0.0.0/0` | Адреса або мережа джерела (`10.0.0.0/24`, `127.0.0.66/32`) |
| `dst_ip_cidr` | CIDR | `0.0.0.0/0` | Адреса або мережа призначення |
| `src_port` | int / рядок | `any` | `0`/`any` — будь-який, `80`, або діапазон `1000-2000` |
| `dst_port` | int / рядок | `any` | Те саме для порту призначення |
| `proto` | `TCP`/`UDP`/`ANY` | `TCP` | Протокол |
| `direction` | `in`/`out`/`any` | `any` | Етап перевірки (див. нижче) |
| `priority` | int | `100` | Менше число — правило перевіряється раніше |
| `enabled` | bool | `true` | Вимкнене правило не бере участі у фільтрації |
| `comment` | рядок | `""` | Опис для адміністратора |

## Напрямки

Кожне з'єднання (або UDP-датаграма) проходить дві перевірки:

1. **`in`** — клієнт → сервіс брандмауера: `src` = адреса клієнта, `dst` = адреса й порт, на якому слухає проксі (8080, 8082, 5353).
2. **`out`** — сервіс → реальна ціль: `src` = адреса клієнта, `dst` = адреса й порт цілі (9001, 9002, 9003).

Трафік проходить лише тоді, коли обидві перевірки дали `allow`. Так можна окремо фільтрувати вхідний трафік на брандмауер і вихідний трафік до внутрішніх серверів.

## Алгоритм рішення

1. Правила сортуються за `(priority, id)`.
2. Перше **ввімкнене** правило, під яке підпадає пакет, визначає дію.
3. Якщо збігів немає — застосовується `default_action` (`allow` або `deny`).

## Керування без перезапуску

| Операція | API | CLI |
|---|---|---|
| Список | `GET /rules` | `python fwctl.py list` |
| Додати | `POST /rules` (`?force=1` — ігнорувати конфлікти) | `python fwctl.py add deny --dport 8082 --dir in --prio 50` |
| Змінити | `PATCH /rules/{id}` | `python fwctl.py set 3 priority=5` |
| Увімкнути/вимкнути | `POST /rules/{id}/enable`, `/disable` | `python fwctl.py disable 3` |
| Видалити | `DELETE /rules/{id}` | `python fwctl.py delete 3` |
| Конфлікти | `GET /conflicts` | `python fwctl.py conflicts` |
| Перечитати файл | `POST /reload` | `python fwctl.py reload` |
| Пошук у журналі | `GET /logs?action=deny&proto=TCP&src=…&dst_port=…&since=…` | `python fwctl.py logs --action deny` |
| Статистика | `GET /stats` | `python fwctl.py stats` |

Усі запити до API потребують заголовка `X-Admin-Token` (значення в `config.json`).
Ручне редагування `rules.json` теж підхоплюється автоматично: окремий потік перевіряє час зміни файлу щосекунди.
