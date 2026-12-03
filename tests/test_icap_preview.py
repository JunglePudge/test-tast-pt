import os
import socket
import threading

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ключ нужен на этапе импорта модуля (KEY = load_key() на верхнем уровне)
os.environ.setdefault("ICAP_AES_KEY_HEX", "11" * 32)

import icap_server  # noqa: E402


@pytest.fixture(scope="module")
def server():
    """Реальный TCP-сервер в фоновом потоке на случайном порту."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    thread = threading.Thread(target=icap_server.serve, args=(sock,), daemon=True)
    thread.start()
    yield sock.getsockname()
    sock.close()
    thread.join(timeout=1)


@pytest.fixture
def conn(server):
    with socket.create_connection(server, timeout=5) as connection:
        connection.settimeout(5)
        yield connection


def encrypt(plaintext):
    nonce = os.urandom(12)
    return b"ENC1" + nonce + AESGCM(icap_server.KEY).encrypt(nonce, plaintext, None)


def http_head(length):
    return (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/octet-stream\r\n"
        f"Content-Length: {length}\r\n"
        "X-Keep-Me: yes\r\n"
        "\r\n"
    ).encode("ascii")


def chunk(data):
    return format(len(data), "x").encode("ascii") + b"\r\n" + data + b"\r\n"


def icap_request(head, preview=None):
    lines = [
        "RESPMOD icap://127.0.0.1:1344/decrypt ICAP/1.0",
        "Host: 127.0.0.1:1344",
        f"Encapsulated: res-hdr=0, res-body={len(head)}",
    ]
    if preview is not None:
        lines.append(f"Preview: {preview}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + head


def send_fragmented(sock, data):
    for byte in data:  # каждый байт — отдельный send: жёсткая TCP-фрагментация
        sock.sendall(bytes([byte]))


def recv_until(sock, marker):
    data = b""
    while marker not in data:
        part = sock.recv(65536)
        if not part:
            raise AssertionError(f"соединение закрыто, {marker!r} не получен: {data!r}")
        data += part
    return data


def recv_all(sock):
    parts = []
    while True:
        part = sock.recv(65536)
        if not part:
            return b"".join(parts)
        parts.append(part)


def dechunk(data):
    out = b""
    while True:
        line, sep, data = data.partition(b"\r\n")
        assert sep
        size = int(line.split(b";")[0], 16)
        if size == 0:
            return out
        out += data[:size]
        assert data[size:size + 2] == b"\r\n"
        data = data[size + 2:]


def parse_response(raw):
    icap_head, sep, payload = raw.partition(b"\r\n\r\n")
    assert sep
    lines = icap_head.split(b"\r\n")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        headers[name.strip().lower().decode("ascii")] = value.strip().decode("ascii")
    offsets = dict(
        (name.strip(), int(value))
        for name, value in (part.split("=") for part in headers["encapsulated"].split(","))
    )
    assert offsets["res-hdr"] == 0
    head = payload[:offsets["res-body"]]
    return lines[0], head, dechunk(payload[offsets["res-body"]:])


def assert_adapted(status, head, body, plaintext):
    assert status == b"ICAP/1.0 200 OK"
    assert body == plaintext
    assert head.startswith(b"HTTP/1.1 200 OK\r\n")
    assert b"Content-Type: application/octet-stream\r\n" in head
    assert b"X-Keep-Me: yes\r\n" in head
    assert f"Content-Length: {len(plaintext)}\r\n".encode("ascii") in head
    assert head.endswith(b"\r\n\r\n")


def test_preview_100_continue_flow(conn):
    """Обязательный сценарий: preview = ENC1 + nonce, остаток — после 100 Continue."""
    plaintext = b"Hello, ICAP preview!"
    container = encrypt(plaintext)
    head = http_head(len(container))
    preview, rest = container[:16], container[16:]  # 4 magic + 12 nonce

    conn.sendall(
        icap_request(head, preview=len(preview))
        + chunk(preview[:4])          # границы chunk'ов ≠ границы envelope
        + chunk(preview[4:])
        + b"0\r\n\r\n"                # preview без ieof
    )

    # остаток тела ещё НЕ отправлен: сервер обязан ответить сам
    assert recv_until(conn, b"\r\n\r\n") == b"ICAP/1.0 100 Continue\r\n\r\n"

    for piece in (rest[:7], rest[7:8], rest[8:]):
        send_fragmented(conn, chunk(piece))
    conn.sendall(b"0\r\n\r\n")
    conn.shutdown(socket.SHUT_WR)

    assert_adapted(*parse_response(recv_all(conn)), plaintext)


def test_preview_ieof_without_continue(conn):
    """Дополнительное задание: всё тело в preview, последний chunk '0; ieof'."""
    plaintext = b"fits entirely into preview"
    container = encrypt(plaintext)
    conn.sendall(
        icap_request(http_head(len(container)), preview=len(container))
        + chunk(container[:5])
        + chunk(container[5:])
        + b"0; ieof\r\n\r\n"
    )
    conn.shutdown(socket.SHUT_WR)

    raw = recv_all(conn)
    assert b"100 Continue" not in raw
    assert_adapted(*parse_response(raw), plaintext)


def test_without_preview_still_works(conn):
    """Регресс: старый путь без Preview, побайтовая отправка всего запроса."""
    plaintext = b"no preview here"
    container = encrypt(plaintext)
    request = icap_request(http_head(len(container))) + chunk(container) + b"0\r\n\r\n"
    send_fragmented(conn, request)
    conn.shutdown(socket.SHUT_WR)

    raw = recv_all(conn)
    assert b"100 Continue" not in raw
    assert_adapted(*parse_response(raw), plaintext)