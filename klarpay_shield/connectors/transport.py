from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Optional


@dataclass
class HttpResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


TransportCallable = Callable[[str, str, dict[str, str], Optional[bytes], int], HttpResponse]


def default_urllib_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: Optional[bytes] = None,
    timeout_seconds: int = 15,
) -> HttpResponse:
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return HttpResponse(status_code=resp.status, headers=resp_headers, body=resp.read())
    except urllib.error.HTTPError as err:
        err_body = err.read() if err.fp else b""
        resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        return HttpResponse(status_code=err.code, headers=resp_headers, body=err_body)


def encode_multipart_formdata(
    fields: dict[str, str],
    files: list[tuple[str, str, bytes, str]],
    boundary: str = "----KlarPayShieldBoundary2026V4",
) -> tuple[bytes, str]:
    """RFC 7578 compliant multipart/form-data encoder without third-party dependencies."""
    chunks: list[bytes] = []
    for name, val in fields.items():
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"))
        chunks.append(f"{val}\r\n".encode("utf-8"))

    for field_name, filename, content, mime_type in files:
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode("utf-8")
        )
        chunks.append(f"Content-Type: {mime_type}\r\n\r\n".encode("utf-8"))
        chunks.append(content)
        chunks.append(b"\r\n")

    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    content_type = f"multipart/form-data; boundary={boundary}"
    return b"".join(chunks), content_type
