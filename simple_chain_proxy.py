import argparse
import atexit
import base64
import ctypes
import select
import socket
import sys
import threading
import urllib.parse
from dataclasses import dataclass
from typing import Optional, Tuple
from contextlib import suppress


BUFFER_SIZE = 65536


def _is_windows() -> bool:
    return sys.platform.startswith("win")


@dataclass(frozen=True)
class WindowsProxyState:
    enabled: Optional[int]
    server: Optional[str]
    override: Optional[str]


def _win_internet_set_option_refresh() -> None:
    # Notify WinINet that settings changed (best-effort).
    INTERNET_OPTION_SETTINGS_CHANGED = 39
    INTERNET_OPTION_REFRESH = 37
    with suppress(Exception):
        ctypes.windll.wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        ctypes.windll.wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)


def win_get_system_proxy_state() -> WindowsProxyState:
    if not _is_windows():
        raise RuntimeError("Windows-only")
    import winreg

    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as k:
        def _q(name: str):
            try:
                v, _t = winreg.QueryValueEx(k, name)
                return v
            except FileNotFoundError:
                return None

        enabled = _q("ProxyEnable")
        server = _q("ProxyServer")
        override = _q("ProxyOverride")
        return WindowsProxyState(enabled=enabled, server=server, override=override)


def win_set_system_proxy(enabled: bool, server: Optional[str], override: Optional[str]) -> None:
    if not _is_windows():
        return
    import winreg

    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1 if enabled else 0)
        if server is not None:
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, server)
        if override is not None:
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, override)
    _win_internet_set_option_refresh()


@dataclass(frozen=True)
class UpstreamProxy:
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None

    def proxy_authorization_header_value(self) -> Optional[str]:
        if self.username is None or self.password is None:
            return None
        token = f"{self.username}:{self.password}".encode("utf-8")
        return "Basic " + base64.b64encode(token).decode("ascii")


def parse_host_port(value: str) -> Tuple[str, int]:
    if value.count(":") != 1:
        raise argparse.ArgumentTypeError("Expected HOST:PORT")
    host, port_s = value.rsplit(":", 1)
    try:
        port = int(port_s)
    except ValueError as e:
        raise argparse.ArgumentTypeError("PORT must be an integer") from e
    if not host:
        raise argparse.ArgumentTypeError("HOST is empty")
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError("PORT must be 1..65535")
    return host, port


def parse_user_pass(value: str) -> Tuple[str, str]:
    if ":" not in value:
        raise argparse.ArgumentTypeError("Expected USER:PASS")
    user, pwd = value.split(":", 1)
    if not user:
        raise argparse.ArgumentTypeError("USER is empty")
    return user, pwd


def recv_until(sock: socket.socket, marker: bytes, max_bytes: int = 1024 * 1024) -> bytes:
    data = b""
    while marker not in data:
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, ConnectionResetError, OSError):
            return data
        if not chunk:
            break
        data += chunk
        if len(data) > max_bytes:
            raise ValueError("Header too large")
    return data


def split_headers(raw: bytes) -> Tuple[bytes, bytes]:
    i = raw.find(b"\r\n\r\n")
    if i == -1:
        return raw, b""
    return raw[: i + 4], raw[i + 4 :]


def parse_request_line(headers: bytes) -> Tuple[str, str, str]:
    first_line = headers.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
    parts = first_line.split(" ")
    if len(parts) < 3:
        raise ValueError("Bad request line")
    return parts[0], parts[1], parts[2]


def get_header_value(headers: bytes, name_lower: bytes) -> Optional[bytes]:
    for line in headers.split(b"\r\n")[1:]:
        if not line:
            break
        if line.lower().startswith(name_lower + b":"):
            return line.split(b":", 1)[1].strip()
    return None


def ensure_absolute_form(headers: bytes) -> bytes:
    method, target, version = parse_request_line(headers)
    # If already absolute-form, keep as-is.
    t = target.encode("iso-8859-1", errors="replace")
    if t.startswith(b"http://") or t.startswith(b"https://") or method.upper() == "CONNECT":
        return headers

    # Convert origin-form (/path...) into absolute-form for upstream proxy.
    if not t.startswith(b"/") and t != b"*":
        return headers

    host = get_header_value(headers, b"host")
    if not host:
        raise ValueError("Missing Host header")
    absolute = b"http://" + host + (t if t.startswith(b"/") else b"/")
    first = f"{method} {absolute.decode('iso-8859-1', errors='replace')} {version}".encode("iso-8859-1")
    rest = headers.split(b"\r\n", 1)[1]
    return first + b"\r\n" + rest


def parse_http_target(headers: bytes) -> Tuple[str, int, bytes, str, str]:
    """
    Returns (host, port, request_headers_bytes, method, version) for a *direct* server connection.
    Ensures request-line is origin-form (path/query), not absolute-form.
    """
    method, target, version = parse_request_line(headers)
    t = target.encode("iso-8859-1", errors="replace")

    host: Optional[str] = None
    port: int = 80
    path: bytes = b"/"

    if t.startswith(b"http://") or t.startswith(b"https://"):
        u = urllib.parse.urlsplit(target)
        if not u.hostname:
            raise ValueError("Bad absolute URL")
        host = u.hostname
        port = u.port or (443 if u.scheme.lower() == "https" else 80)
        path_s = (u.path or "/") + (("?" + u.query) if u.query else "")
        path = path_s.encode("iso-8859-1", errors="replace")
    else:
        host_b = get_header_value(headers, b"host")
        if not host_b:
            raise ValueError("Missing Host header")
        host_s = host_b.decode("iso-8859-1", errors="replace")
        if ":" in host_s:
            h, p = host_s.rsplit(":", 1)
            host = h
            port = int(p)
        else:
            host = host_s
            port = 80
        path = t if t.startswith(b"/") else b"/"

    first = f"{method} {path.decode('iso-8859-1', errors='replace')} {version}".encode("iso-8859-1")
    rest = headers.split(b"\r\n", 1)[1]
    out_headers = first + b"\r\n" + rest
    return host, port, out_headers, method, version


def normalize_headers_for_forward(headers: bytes, upstream: UpstreamProxy) -> bytes:
    headers = ensure_absolute_form(headers)
    lines = headers.split(b"\r\n")
    out = []
    proxy_auth_value = upstream.proxy_authorization_header_value()
    saw_proxy_auth = False

    for line in lines:
        if not line:
            continue
        lower = line.lower()
        if lower.startswith(b"proxy-connection:"):
            continue
        if lower.startswith(b"connection:"):
            continue
        if lower.startswith(b"proxy-authorization:"):
            saw_proxy_auth = True
            if proxy_auth_value is None:
                continue
            out.append(b"Proxy-Authorization: " + proxy_auth_value.encode("ascii"))
            continue
        out.append(line)

    out.append(b"Connection: close")
    if proxy_auth_value is not None and not saw_proxy_auth:
        out.append(b"Proxy-Authorization: " + proxy_auth_value.encode("ascii"))
    return b"\r\n".join(out) + b"\r\n\r\n"


def connect_upstream(upstream: UpstreamProxy, timeout: float) -> socket.socket:
    s = socket.create_connection((upstream.host, upstream.port), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def choose_upstream(
    upstream_http: Optional[UpstreamProxy],
    upstream_socks5: Optional[UpstreamProxy],
    prefer: str,
) -> Tuple[str, UpstreamProxy]:
    if prefer not in ("auto", "http", "socks5"):
        raise ValueError("Bad prefer value")

    candidates: list[tuple[str, Optional[UpstreamProxy]]] = []
    if prefer == "http":
        candidates = [("http", upstream_http), ("socks5", upstream_socks5)]
    elif prefer == "socks5":
        candidates = [("socks5", upstream_socks5), ("http", upstream_http)]
    else:
        candidates = [("socks5", upstream_socks5), ("http", upstream_http)]

    for t, up in candidates:
        if up is None:
            continue
        return t, up
    raise ValueError("No upstream configured")


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF")
        buf += chunk
    return buf


def connect_via_socks5(
    socks_host: str,
    socks_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float,
    username: Optional[str],
    password: Optional[str],
) -> socket.socket:
    s = socket.create_connection((socks_host, socks_port), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    # greeting
    methods = [0x00]  # no-auth
    if username is not None and password is not None:
        methods.append(0x02)  # username/password
    s.sendall(bytes([0x05, len(methods), *methods]))
    ver, method = recv_exact(s, 2)
    if ver != 0x05 or method == 0xFF:
        s.close()
        raise ConnectionError("SOCKS5: no acceptable auth method")

    # username/password auth (RFC 1929)
    if method == 0x02:
        u = (username or "").encode("utf-8")
        p = (password or "").encode("utf-8")
        if len(u) > 255 or len(p) > 255:
            s.close()
            raise ValueError("SOCKS5: username/password too long")
        s.sendall(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
        v, status = recv_exact(s, 2)
        if v != 0x01 or status != 0x00:
            s.close()
            raise ConnectionError("SOCKS5: auth failed")

    # CONNECT request (domain name)
    host_bytes = dest_host.encode("idna")
    if len(host_bytes) > 255:
        s.close()
        raise ValueError("SOCKS5: host too long")
    req = bytes([0x05, 0x01, 0x00, 0x03, len(host_bytes)]) + host_bytes + dest_port.to_bytes(2, "big")
    s.sendall(req)

    # reply: VER REP RSV ATYP ...
    rep_hdr = recv_exact(s, 4)
    if rep_hdr[0] != 0x05:
        s.close()
        raise ConnectionError("SOCKS5: bad reply version")
    rep = rep_hdr[1]
    atyp = rep_hdr[3]
    if atyp == 0x01:
        recv_exact(s, 4 + 2)
    elif atyp == 0x03:
        ln = recv_exact(s, 1)[0]
        recv_exact(s, ln + 2)
    elif atyp == 0x04:
        recv_exact(s, 16 + 2)
    else:
        s.close()
        raise ConnectionError("SOCKS5: unknown ATYP")

    if rep != 0x00:
        s.close()
        raise ConnectionError(f"SOCKS5: connect failed (REP={rep})")
    return s


def relay_bidi(a: socket.socket, b: socket.socket) -> None:
    sockets = [a, b]
    while True:
        r, _, _ = select.select(sockets, [], [], 60.0)
        if not r:
            continue
        for s in r:
            try:
                data = s.recv(BUFFER_SIZE)
            except OSError:
                return
            if not data:
                return
            other = b if s is a else a
            try:
                other.sendall(data)
            except OSError:
                return


def handle_client(
    client: socket.socket,
    upstream_http: Optional[UpstreamProxy],
    upstream_socks5: Optional[UpstreamProxy],
    upstream_type: str,
    timeout: float,
    verbose: bool,
) -> None:
    with client:
        client.settimeout(timeout)
        try:
            raw = recv_until(client, b"\r\n\r\n")
        except Exception:
            return
        if not raw:
            return
        headers, rest = split_headers(raw)

        try:
            method, target, version = parse_request_line(headers)
        except Exception:
            try:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            return

        if method.upper() == "CONNECT":
            # CONNECT: if socks5 available/preferred -> use it, else fallback to http CONNECT.
            try:
                chosen_type, chosen_up = choose_upstream(
                    upstream_http=upstream_http,
                    upstream_socks5=upstream_socks5,
                    prefer=upstream_type,
                )
            except Exception:
                try:
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return

            if chosen_type == "http":
                try:
                    up_sock = connect_upstream(chosen_up, timeout=timeout)
                except OSError:
                    try:
                        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    except OSError:
                        pass
                    return
                with up_sock:
                    auth = chosen_up.proxy_authorization_header_value()
                    req = f"CONNECT {target} {version}\r\nHost: {target}\r\n"
                    if auth is not None:
                        req += f"Proxy-Authorization: {auth}\r\n"
                    req += "Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\n"
                    try:
                        up_sock.sendall(req.encode("iso-8859-1"))
                    except OSError:
                        return

                    resp = recv_until(up_sock, b"\r\n\r\n", max_bytes=256 * 1024)
                    status_line = resp.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
                    if verbose:
                        print(f"CONNECT {target} -> upstream(http): {status_line}", file=sys.stderr)
                    if b" 200 " not in resp.split(b"\r\n", 1)[0]:
                        try:
                            client.sendall(resp if resp else b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        except OSError:
                            pass
                        return

                    try:
                        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    except OSError:
                        return
                    if rest:
                        try:
                            up_sock.sendall(rest)
                        except OSError:
                            return
                    relay_bidi(client, up_sock)
                return

            # SOCKS5: connect directly to target via SOCKS and then tunnel
            try:
                host, port = parse_host_port(target)
            except Exception:
                try:
                    client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return
            try:
                up = connect_via_socks5(
                    chosen_up.host,
                    chosen_up.port,
                    host,
                    port,
                    timeout=timeout,
                    username=chosen_up.username,
                    password=chosen_up.password,
                )
            except Exception:
                try:
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return
            with up:
                try:
                    client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                except OSError:
                    return
                if rest:
                    try:
                        up.sendall(rest)
                    except OSError:
                        return
                relay_bidi(client, up)
            return

        # Regular HTTP requests:
        # - if upstream socks5 available/preferred: connect to destination via socks5
        # - else: forward via upstream http proxy
        use_socks = upstream_socks5 is not None and upstream_type in ("auto", "socks5")
        if use_socks:
            try:
                dest_host, dest_port, direct_headers, _, _ = parse_http_target(headers)
            except Exception:
                try:
                    client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return
            try:
                up = connect_via_socks5(
                    upstream_socks5.host,
                    upstream_socks5.port,
                    dest_host,
                    dest_port,
                    timeout=timeout,
                    username=upstream_socks5.username,
                    password=upstream_socks5.password,
                )
            except Exception:
                # fallback to http proxy if configured
                use_socks = False
            else:
                with up:
                    try:
                        up.sendall(direct_headers)
                        if rest:
                            up.sendall(rest)
                    except OSError:
                        return
                    relay_bidi(client, up)
                return

        if upstream_http is None:
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            return

        try:
            up = connect_upstream(upstream_http, timeout=timeout)
        except OSError:
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            return

        with up:
            forwarded_headers = normalize_headers_for_forward(headers, upstream_http)
            try:
                up.sendall(forwarded_headers)
                if rest:
                    up.sendall(rest)
            except OSError:
                try:
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return
            relay_bidi(client, up)


def serve(
    listen_host: str,
    listen_port: int,
    upstream_http: Optional[UpstreamProxy],
    upstream_socks5: Optional[UpstreamProxy],
    upstream_type: str,
    timeout: float,
    verbose: bool,
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((listen_host, listen_port))
        s.listen(256)
        print(
            f"Listening on {listen_host}:{listen_port} -> upstream({upstream_type}) "
            f"http={upstream_http.host + ':' + str(upstream_http.port) if upstream_http else '-'} "
            f"socks5={upstream_socks5.host + ':' + str(upstream_socks5.port) if upstream_socks5 else '-'}",
            file=sys.stderr,
        )
        while True:
            try:
                client, addr = s.accept()
            except KeyboardInterrupt:
                print("Stopping (Ctrl+C).", file=sys.stderr)
                return
            if verbose:
                print(f"Accepted {addr[0]}:{addr[1]}", file=sys.stderr)
            t = threading.Thread(
                target=handle_client,
                args=(client, upstream_http, upstream_socks5, upstream_type, timeout, verbose),
                daemon=True,
            )
            t.start()


def main() -> int:
    ap = argparse.ArgumentParser(description="Local no-auth HTTP proxy chaining to an upstream HTTP proxy (with optional Basic auth).")
    ap.add_argument("--listen", default="127.0.0.1:3128", help="Listen address in HOST:PORT format (default: 127.0.0.1:3128)")
    ap.add_argument("--upstream-type", choices=["auto", "http", "socks5"], default="auto", help="Upstream selection (default: auto)")
    ap.add_argument("--upstream-http", default=None, help="Upstream HTTP proxy in HOST:PORT format (optional)")
    ap.add_argument("--upstream-socks5", default=None, help="Upstream SOCKS5 proxy in HOST:PORT format (optional)")
    ap.add_argument("--upstream-auth", default=None, help="Upstream auth in USER:PASS format (optional)")
    ap.add_argument("--timeout", type=float, default=30.0, help="Socket timeout seconds (default: 30)")
    ap.add_argument("--verbose", action="store_true", help="Verbose logging to stderr")
    ap.add_argument(
        "--win-system-proxy",
        action="store_true",
        help="(Windows) Enable system proxy to this local proxy while running; restore previous values on exit.",
    )
    ap.add_argument(
        "--win-proxy-bypass",
        default="localhost;127.*;10.*;192.168.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;<local>",
        help="(Windows) ProxyOverride value when --win-system-proxy is used.",
    )
    args = ap.parse_args()

    listen_host, listen_port = parse_host_port(args.listen)
    username = password = None
    if args.upstream_auth:
        username, password = parse_user_pass(args.upstream_auth)

    upstream_http = None
    upstream_socks5 = None
    if args.upstream_http:
        h, p = parse_host_port(args.upstream_http)
        upstream_http = UpstreamProxy(host=h, port=p, username=username, password=password)
    if args.upstream_socks5:
        h, p = parse_host_port(args.upstream_socks5)
        upstream_socks5 = UpstreamProxy(host=h, port=p, username=username, password=password)
    if upstream_http is None and upstream_socks5 is None:
        ap.error("At least one of --upstream-http or --upstream-socks5 must be provided")

    if args.win_system_proxy and _is_windows():
        prev = win_get_system_proxy_state()

        def _restore_prev() -> None:
            try:
                win_set_system_proxy(
                    enabled=bool(prev.enabled) if prev.enabled is not None else False,
                    server=prev.server,
                    override=prev.override,
                )
            except Exception:
                pass

        atexit.register(_restore_prev)
        win_set_system_proxy(
            enabled=True,
            server=f"http={listen_host}:{listen_port};https={listen_host}:{listen_port}",
            override=args.win_proxy_bypass,
        )

    serve(
        listen_host,
        listen_port,
        upstream_http=upstream_http,
        upstream_socks5=upstream_socks5,
        upstream_type=args.upstream_type,
        timeout=args.timeout,
        verbose=args.verbose,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
