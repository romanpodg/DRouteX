"""Local TLS peers for the manual preview gateway denial checks."""

import concurrent.futures
import select
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path


HOST = "127.0.0.1"
NAME = "service.test"
DISCONNECTED = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, ssl.SSLEOFError)


def contexts(directory):
    cert = Path(directory) / "cert.pem"
    key = Path(directory) / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", f"/CN={NAME}", "-addext", f"subjectAltName=DNS:{NAME}",
            "-keyout", key, "-out", cert,
        ],
        check=True,
        timeout=4,
        capture_output=True,
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    client = ssl.create_default_context(cafile=cert)
    return server, client


def start_client(context, port, name):
    with socket.create_connection((HOST, port), timeout=4) as stream:
        return context.wrap_socket(stream, server_hostname=name)


def transfer(origin, server, client, port):
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        result = executor.submit(start_client, client, port, NAME)
        stream, _ = origin.accept()
        with stream, server.wrap_socket(stream, server_side=True) as peer, result.result(timeout=4) as user:
            user.sendall(b"client-before")
            assert peer.recv(len(b"client-before")) == b"client-before"
            peer.sendall(b"origin-before")
            assert user.recv(len(b"origin-before")) == b"origin-before"
            print("verified-both-directions")
            assert input() == "changed"
            for endpoint, payload in ((user, b"client-after"), (peer, b"origin-after")):
                try:
                    endpoint.sendall(payload)
                except DISCONNECTED:
                    pass
            for endpoint in (user, peer):
                try:
                    assert endpoint.recv(1024) == b"", "late TLS data was relayed"
                except DISCONNECTED:
                    pass
            print("closed-without-late-data")


def refuse(origin, client, port, mode):
    name = "wrong.test" if mode == "wrong-sni" else NAME
    try:
        with start_client(client, port, name):
            raise AssertionError("TLS unexpectedly connected")
    except DISCONNECTED:
        pass
    if mode != "unavailable":
        assert not select.select([origin], [], [], 0.2)[0], "origin got an unexpected connection"
    print("handshake-refused")


def main():
    mode = sys.argv[1]
    with tempfile.TemporaryDirectory() as directory, socket.socket() as origin:
        server, client = contexts(directory)
        origin.bind((HOST, 0))
        origin.settimeout(4)
        if mode != "unavailable":
            origin.listen(1)
        print(origin.getsockname()[1])
        port = int(input())
        if mode == "transfer":
            transfer(origin, server, client, port)
        else:
            refuse(origin, client, port, mode)


if __name__ == "__main__":
    main()
