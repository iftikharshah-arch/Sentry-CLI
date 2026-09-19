"""Executable stdlib smoke runner for all three Round 5 fixture families."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from tests.fixtures.common import ManagedServer
from tests.fixtures.round5.graphql_fixture import make_handler as graphql_handler
from tests.fixtures.round5.session_fixture import make_handler as session_handler
from tests.fixtures.round5.upload_fixture import make_handler as upload_handler


def request(url: str, *, data: bytes | None = None, headers: dict | None = None, opener=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        return opener.open(req, timeout=5) if opener else urllib.request.urlopen(req, timeout=5)
    except urllib.error.HTTPError as exc:
        return exc


def multipart(filename: str) -> tuple[bytes, str]:
    boundary = "vscan-round5-boundary"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\nfixture\r\n"
        f"--{boundary}--\r\n"
    ).encode()
    return body, f"multipart/form-data; boundary={boundary}"


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"PASS: {message}")


def main() -> int:
    with ManagedServer(upload_handler("vulnerable", True, "127.0.0.1", 18920), port=18920) as server:
        body, content_type = multipart("probe.php")
        response = request(server.base_url + "/upload", data=body, headers={"Content-Type": content_type})
        check(response.status == 200 and "/uploads/probe.php" in response.read().decode(), "vulnerable upload preserves dangerous extension")
    with ManagedServer(upload_handler("hardened", False, "127.0.0.1", 18921), port=18921) as server:
        body, content_type = multipart("probe.php")
        response = request(server.base_url + "/upload", data=body, headers={"Content-Type": content_type})
        text = response.read().decode().lower()
        check(response.status in {200, 400} and "/uploads/probe.php" not in text, "hardened upload does not retain dangerous name")

    jar = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    with ManagedServer(session_handler("weak"), port=18922) as server:
        request(server.base_url + "/", opener=opener).read()
        before = next(iter(jar)).value
        request(server.base_url + "/login", data=b"username=a&password=b", opener=opener).read()
        after = next(iter(jar)).value
        check(before == after and before.isdigit(), "weak session fixture preserves predictable token after login")

    query = json.dumps({"query": "{ __schema { types { name } } }"}).encode()
    with ManagedServer(graphql_handler(True, False), port=18923) as server:
        response = request(server.base_url + "/graphql", data=query, headers={"Content-Type": "application/json"})
        check(response.status == 200 and "__schema" in response.read().decode(), "GraphQL introspection fixture exposes schema")
    print("4/4 Round 5 fixture checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
