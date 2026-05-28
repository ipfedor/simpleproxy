import argparse
import base64
import select
import socket
import sys
import threading
from dataclasses import dataclass
from typing import Optional, Tuple


BUFFER_SIZE = 65536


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


def normalize_headers_for_forward(headers: bytes, upstream: UpstreamProxy) -> bytes:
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


def handle_client(client: socket.socket, upstream: UpstreamProxy, timeout: float, verbose: bool) -> None:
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
            try:
                up = connect_upstream(upstream, timeout=timeout)
            except OSError:
                try:
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                return

            with up:
                auth = upstream.proxy_authorization_header_value()
                req = f"CONNECT {target} {version}\r\nHost: {target}\r\n"
                if auth is not None:
                    req += f"Proxy-Authorization: {auth}\r\n"
                req += "Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\n"
                up.sendall(req.encode("iso-8859-1"))

                resp = recv_until(up, b"\r\n\r\n", max_bytes=256 * 1024)
                status_line = resp.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
                if verbose:
                    print(f"CONNECT {target} -> upstream: {status_line}", file=sys.stderr)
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
                        up.sendall(rest)
                    except OSError:
                        return

                relay_bidi(client, up)
            return

        # Forward regular HTTP requests via upstream proxy (absolute-form expected).
        try:
            up = connect_upstream(upstream, timeout=timeout)
        except OSError:
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            return

        with up:
            forwarded_headers = normalize_headers_for_forward(headers, upstream)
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

            while True:
                try:
                    data = up.recv(BUFFER_SIZE)
                except OSError:
                    return
                if not data:
                    return
                try:
                    client.sendall(data)
                except OSError:
                    return


def serve(listen_host: str, listen_port: int, upstream: UpstreamProxy, timeout: float, verbose: bool) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((listen_host, listen_port))
        s.listen(256)
        print(f"Listening on {listen_host}:{listen_port} -> upstream {upstream.host}:{upstream.port}", file=sys.stderr)
        while True:
            client, addr = s.accept()
            if verbose:
                print(f"Accepted {addr[0]}:{addr[1]}", file=sys.stderr)
            t = threading.Thread(
                target=handle_client,
                args=(client, upstream, timeout, verbose),
                daemon=True,
            )
            t.start()


def main() -> int:
    ap = argparse.ArgumentParser(description="Local no-auth HTTP proxy chaining to an upstream HTTP proxy (with optional Basic auth).")
    ap.add_argument("--listen", default="127.0.0.1:3128", help="Listen address in HOST:PORT format (default: 127.0.0.1:3128)")
    ap.add_argument("--upstream", required=True, help="Upstream proxy in HOST:PORT format")
    ap.add_argument("--upstream-auth", default=None, help="Upstream auth in USER:PASS format (optional)")
    ap.add_argument("--timeout", type=float, default=30.0, help="Socket timeout seconds (default: 30)")
    ap.add_argument("--verbose", action="store_true", help="Verbose logging to stderr")
    args = ap.parse_args()

    listen_host, listen_port = parse_host_port(args.listen)
    up_host, up_port = parse_host_port(args.upstream)
    username = password = None
    if args.upstream_auth:
        username, password = parse_user_pass(args.upstream_auth)

    upstream = UpstreamProxy(host=up_host, port=up_port, username=username, password=password)
    serve(listen_host, listen_port, upstream, timeout=args.timeout, verbose=args.verbose)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
