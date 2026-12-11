# ЛР №7. Програмний брандмауер

**Дисципліна:** Прикладні аспекти програмування в системах інформаційної та кібербезпеки
**Виконала:** Коваль Анастасія Петрівна, група БІКСб2234.0д

Користувацький (user-space) брандмауер у вигляді L3/L4-проксі. Він фільтрує TCP- і UDP-трафік за IP-адресою (CIDR),
портом (або діапазоном), протоколом і напрямком, веде журнал подій і дозволяє змінювати правила під час роботи — без перезапуску.
Працює без прав root, лише на стандартній бібліотеці Python 3.9+.

## Можливості

- **Фільтрація** за `src/dst CIDR`, `src/dst port` (одиночний, діапазон, any), `TCP/UDP/ANY`, напрямком `in/out/any`.
- **Пріоритети:** менше число — вищий пріоритет; далі спрацьовує перше збіжне правило; політика за замовчуванням `allow`/`deny`.
- **Динамічне керування:** REST API та CLI `fwctl.py` — додати, змінити, увімкнути/вимкнути, видалити, перечитати.
  Ручна зміна `rules.json` підхоплюється автоматично.
- **Розрив активних сесій**, якщо нове правило їх забороняє.
- **Журнал:** кожне рішення — у `logs/events.jsonl` і SQLite `logs/events.db` (час, дія, протокол, джерело, призначення, правило, причина).
- **Пошук і аналіз:** `GET /logs` з фільтрами, `fwctl.py logs`, `analyze_logs.py` (статистика, сканування портів, сплески блокувань, CSV).
- **Конфлікти:** duplicate, contradiction, shadowed, ambiguous, redundant, overlap — під час додавання і на вимогу.
- **Захист API:** лише `127.0.0.1`, токен у заголовку `X-Admin-Token`.

## Структура

```
firewall.py          точка входу: запускає проксі, API, спостерігач файлу правил
fwctl.py             консольний клієнт API
analyze_logs.py      офлайн-аналізатор журналу і файлу правил
config.json          сервіси, порт API, токен, шляхи журналу
rules.json           таблиця правил (змінюється на льоту)
firewall/
  rules.py           Rule, RuleSet — модель і рушій правил
  conflicts.py       виявлення конфліктів
  proxy.py           TCPProxy, UDPProxy, Inspector
  admin_api.py       REST API
  manager.py         збереження, перезавантаження, спостерігач
  eventlog.py        журнал JSONL + SQLite
demo/                тестові цілі (echo), клієнт, демо розриву сесії
tests/               24 модульні та інтеграційні тести
docs/                схема правил, конфлікти, архітектура, сценарії, скріншоти
```

## Швидкий старт

```bash
# 1. тестові сервери-цілі (web :9001, db :9002, dns/UDP :9003)
python demo/echo_servers.py &

# 2. брандмауер
python firewall.py --config config.json

# 3. в іншому терміналі
python fwctl.py list
python fwctl.py add deny --proto TCP --dport 8082 --dir in --prio 50 --comment "закрити БД"
python demo/client.py tcp 8082                # ВІДХИЛЕНО
python fwctl.py add allow --proto TCP --src 127.0.0.1/32 --dport 8082 --dir in --prio 10
python demo/client.py tcp 8082                # OK, без перезапуску
python fwctl.py disable 2 && python fwctl.py enable 2
python fwctl.py conflicts
python fwctl.py logs --action deny
python analyze_logs.py --stats --anomalies
```

> Windows: адреси `127.0.0.66` / `127.0.0.77` у демо-клієнті (`--src`) працюють на Linux. На Windows використовуйте сценарії без `--src`
> або реальні адреси іншого хоста.

Те саме через `curl`:

```bash
H='X-Admin-Token: lab7-secret'
curl -H "$H" http://127.0.0.1:8081/rules
curl -H "$H" -X POST http://127.0.0.1:8081/rules -d '{"action":"deny","proto":"UDP","dst_port":9003,"direction":"out"}'
curl -H "$H" -X PATCH http://127.0.0.1:8081/rules/3 -d '{"priority":15}'
curl -H "$H" -X POST http://127.0.0.1:8081/rules/3/disable
curl -H "$H" -X DELETE http://127.0.0.1:8081/rules/3
curl -H "$H" "http://127.0.0.1:8081/logs?action=deny&proto=TCP&src=127.0.0.66&limit=20"
curl -H "$H" http://127.0.0.1:8081/conflicts
curl -H "$H" http://127.0.0.1:8081/stats
curl -H "$H" -X POST http://127.0.0.1:8081/reload
```

## Тести

```bash
python -m unittest discover -s tests -v
```

## Документація

- [Структура правил і API](docs/RULES.md), [JSON-схема](docs/rules.schema.json)
- [Виявлення та вирішення конфліктів](docs/CONFLICTS.md)
- [Архітектура](docs/ARCHITECTURE.md)
- [Сценарії тестів і скріншоти](docs/TESTS.md)

## Обмеження user-space підходу

- Фільтруються лише з'єднання, що йдуть **через проксі**; трафік в обхід (напряму на 9001) брандмауер не бачить.
- Рішення приймається на рівні з'єднання/датаграми, а не кожного IP-пакета; немає контролю TCP-прапорів, фрагментації, ICMP.
- Ціль бачить адресу проксі, а не клієнта (немає прозорого режиму).
- Продуктивність нижча, ніж у фільтрів ядра: потік на TCP-з'єднання, Python GIL.

**Шлях до prod-рівня:** nftables/iptables (Linux), WFP (Windows), PF (BSD/macOS) або eBPF/XDP чи NFQUEUE з правами адміністратора;
асинхронний ввід-вивід або C/Rust для швидкості; TLS termination перед проксі; mTLS і RBAC для API; відправка журналу в SIEM (ELK);
rate limiting і автоблокування джерел, які виявив аналізатор.
