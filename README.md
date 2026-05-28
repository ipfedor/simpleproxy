# proxywin: простой локальный прокси с upstream (HTTP/SOCKS5)

`simple_chain_proxy.py` поднимает **локальный HTTP-прокси без пароля** (для Windows/браузеров/приложений) и отправляет трафик через **внешний upstream-прокси**:

- upstream **HTTP proxy** (c `user:password` через `Proxy-Authorization: Basic ...`)
- upstream **SOCKS5** (c `user:password`, RFC 1929)
- режим **auto**: предпочитает SOCKS5, иначе использует HTTP

Поддерживается:

- **HTTPS через `CONNECT`**
- обычные **HTTP-запросы** (включая streaming тела запроса)

## Требования

- Python 3.x (проверено на Windows)

## Быстрый старт (Windows)

1) Скопируй `start.cmd.example` → `start.cmd`

2) В `start.cmd` выставь свои upstream адреса/пароли:

- `UPSTREAM_HTTP=...` (например, sing-box HTTP proxy на `:8080`)
- `UPSTREAM_SOCKS5=...` (например, sing-box SOCKS5 proxy на `:1080`)
- `UPSTREAM_HTTP_AUTH=user:password` (логин/пароль upstream)

3) Запусти:

```bat
start.cmd
```

По умолчанию батник запускает прокси на `127.0.0.1:3128` и **автоматически включает системный прокси Windows** на время работы (см. `--win-system-proxy`).

## Использование (CLI)

### Универсально (предпочесть SOCKS5, иначе HTTP)

```bat
python simple_chain_proxy.py ^
  --listen 127.0.0.1:3128 ^
  --upstream-type auto ^
  --upstream-http 127.0.0.1:8080 ^
  --upstream-socks5 127.0.0.1:1080 ^
  --upstream-auth user:password ^
  --win-system-proxy ^
  --verbose
```

### Только upstream HTTP

```bat
python simple_chain_proxy.py --listen 127.0.0.1:3128 --upstream-type http --upstream-http 127.0.0.1:8080 --upstream-auth user:password --verbose
```

### Только upstream SOCKS5

```bat
python simple_chain_proxy.py --listen 127.0.0.1:3128 --upstream-type socks5 --upstream-socks5 127.0.0.1:1080 --upstream-auth user:password --verbose
```

### Авто-включение/выключение системного прокси Windows

Флаг `--win-system-proxy`:

- включает системный прокси на `http=LISTEN;https=LISTEN`
- выставляет `ProxyOverride` (исключения)
- при завершении (включая `Ctrl+C`) **восстанавливает прошлые значения** `ProxyEnable/ProxyServer/ProxyOverride`

Можно задать свои исключения:

```bat
python simple_chain_proxy.py ... --win-system-proxy --win-proxy-bypass "localhost;127.*;<local>"
```

## Параметры

- `--listen HOST:PORT` — где слушать локально (по умолчанию `127.0.0.1:3128`)
- `--upstream-type auto|http|socks5` — выбор upstream (по умолчанию `auto`)
- `--upstream-http HOST:PORT` — адрес upstream HTTP proxy (опционально)
- `--upstream-socks5 HOST:PORT` — адрес upstream SOCKS5 proxy (опционально)
- `--upstream-auth USER:PASS` — логин/пароль upstream (опционально)
- `--timeout SECONDS` — таймаут сокетов (по умолчанию `30`)
- `--verbose` — подробные логи
- `--win-system-proxy` — авто настройка системного прокси Windows (HKCU)
- `--win-proxy-bypass ...` — значение `ProxyOverride` при `--win-system-proxy`

## Важные ограничения/заметки

- Это **HTTP-прокси** для приложений, которые умеют HTTP proxy. Он не делает прозрачный прокси на уровне сети.
- **UDP/QUIC/HTTP3** через такой прокси не проходит. Некоторые приложения могут жаловаться на “нестабильно”, если пытаются использовать QUIC.
- Upstream SOCKS5 используется для более “прямого” соединения к целевым хостам, что иногда стабильнее, чем цепочка через HTTP-прокси.

