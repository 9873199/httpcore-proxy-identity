from __future__ import annotations

import base64

import hpack
import hyperframe.frame
import pytest

import httpcore
from httpcore._backends.base import AsyncNetworkBackend, AsyncNetworkStream
from httpcore._backends.mock import MockSSLObject


def basic(username: str, password: str) -> bytes:
    token = base64.b64encode(f"{username}:{password}".encode())
    return b"Basic " + token


def h1_response(body: bytes = b"hello", status: bytes = b"200 OK") -> list[bytes]:
    return [
        b"HTTP/1.1 " + status + b"\r\n",
        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n",
        body,
    ]


def h2_response(stream_id: int, body: bytes) -> list[bytes]:
    headers = hpack.Encoder().encode(
        [(b":status", b"200"), (b"content-type", b"text/plain")]
    )
    return [
        hyperframe.frame.HeadersFrame(
            stream_id=stream_id, data=headers, flags=["END_HEADERS"]
        ).serialize(),
        hyperframe.frame.DataFrame(
            stream_id=stream_id, data=body, flags=["END_STREAM"]
        ).serialize(),
    ]


def h2_settings() -> bytes:
    return hyperframe.frame.SettingsFrame(
        settings={hyperframe.frame.SettingsFrame.MAX_CONCURRENT_STREAMS: 100}
    ).serialize()


class RecordingStream(AsyncNetworkStream):
    def __init__(self, buffer: list[bytes], http2_after_tls: bool = False) -> None:
        self._buffer = list(buffer)
        self._http2 = False
        self._http2_after_tls = http2_after_tls
        self.writes: list[bytes] = []
        self.closed = False

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        if not self._buffer:
            return b""
        return self._buffer.pop(0)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.writes.append(bytes(buffer))

    async def aclose(self) -> None:
        self.closed = True

    async def start_tls(
        self,
        ssl_context: object,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> "RecordingStream":
        self._http2 = self._http2_after_tls
        return self

    def get_extra_info(self, info: str) -> object:
        if info == "ssl_object":
            return MockSSLObject(http2=self._http2)
        return None

    @property
    def raw(self) -> bytes:
        return b"".join(self.writes)


class RecordingBackend(AsyncNetworkBackend):
    def __init__(
        self,
        buffers: list[list[bytes]],
        http2_after_tls: bool = False,
    ) -> None:
        self.buffers = buffers
        self.http2_after_tls = http2_after_tls
        self.streams: list[RecordingStream] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object = None,
    ) -> RecordingStream:
        stream = RecordingStream(
            self.buffers[len(self.streams)],
            http2_after_tls=self.http2_after_tls,
        )
        self.streams.append(stream)
        return stream

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: object = None
    ) -> RecordingStream:
        raise NotImplementedError

    async def sleep(self, seconds: float) -> None:
        return None


def decode_h2_headers(data: bytes) -> list[tuple[int, list[tuple[str, str]]]]:
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    data = data[data.index(preface) + len(preface) :]
    decoder = hpack.Decoder()
    result = []
    while len(data) >= 9:
        length = int.from_bytes(data[:3], "big")
        frame_type = data[3]
        flags = data[4]
        stream_id = int.from_bytes(data[5:9], "big") & 0x7FFFFFFF
        payload = data[9 : 9 + length]
        data = data[9 + length :]
        if frame_type != 1:
            continue
        position = 0
        padding = 0
        if flags & 0x8:
            padding = payload[position]
            position += 1
        if flags & 0x20:
            position += 5
        block = payload[position : len(payload) - padding]
        result.append((stream_id, decoder.decode(block)))
    return result


@pytest.mark.anyio
async def test_forward_proxy_identities_are_pool_partitions() -> None:
    backend = RecordingBackend(
        [
            [*h1_response(b"tenant-a"), *h1_response(b"tenant-a-again")],
            h1_response(b"tenant-b"),
        ]
    )
    identities = {
        "a": httpcore.ProxyIdentity(
            "tenant-a", ("user-a", "secret-a"), expires_at=4_102_444_800.0
        ),
        "b": httpcore.ProxyIdentity(
            "tenant-b", ("user-b", "secret-b"), expires_at=4_102_444_800.0
        ),
    }

    async def identity_for(request: httpcore.Request) -> httpcore.ProxyIdentity:
        return identities[request.extensions["tenant"]]

    async with httpcore.AsyncConnectionPool(
        proxy=httpcore.Proxy("http://proxy.example:8080"),
        network_backend=backend,
        proxy_identity_callback=identity_for,
    ) as pool:
        async with pool.stream(
            "GET", "http://target.example/", extensions={"tenant": "a"}
        ) as response_a:
            response_b = await pool.request(
                "GET", "http://target.example/", extensions={"tenant": "b"}
            )
            await response_a.aread()

        assert response_a.content == b"tenant-a"
        assert response_b.content == b"tenant-b"
        assert len(backend.streams) == 2

        await pool.request("GET", "http://target.example/", extensions={"tenant": "a"})
        assert len(backend.streams) == 2

        raw_a = backend.streams[0].raw
        raw_b = backend.streams[1].raw
        assert basic("user-a", "secret-a") in raw_a
        assert basic("user-b", "secret-b") in raw_b
        assert b"secret-a" not in raw_b
        assert b"secret-b" not in raw_a

        key = pool.connections[0].proxy_connection_key
        assert key.proxy_origin == httpcore.Origin(b"http", b"proxy.example", 8080)
        assert key.target_origin == httpcore.Origin(b"http", b"target.example", 80)
        assert key.scope_id == "tenant-a"


@pytest.mark.anyio
async def test_forward_request_proxy_authorization_cannot_override_identity() -> None:
    backend = RecordingBackend([h1_response()])
    input_headers = [("Proxy-Authorization", basic("evil", "wrong"))]

    async with httpcore.AsyncConnectionPool(
        proxy=httpcore.Proxy("http://proxy.example:8080"),
        network_backend=backend,
        proxy_identity_callback=lambda request: httpcore.ProxyIdentity(
            "tenant-a", ("user-a", "secret-a")
        ),
    ) as pool:
        response = await pool.request(
            "GET",
            "http://target.example/",
            headers=input_headers,
            extensions={"tenant": "a"},
        )

    assert response.status == 200
    assert input_headers == [("Proxy-Authorization", basic("evil", "wrong"))]
    raw = backend.streams[0].raw
    assert basic("user-a", "secret-a") in raw
    assert basic("evil", "wrong") not in raw


@pytest.mark.anyio
async def test_tunnel_strips_proxy_authorization_from_inner_request() -> None:
    backend = RecordingBackend(
        [
            [b"HTTP/1.1 200 Connection established\r\n\r\n", *h1_response(b"A")],
            [b"HTTP/1.1 200 Connection established\r\n\r\n", *h1_response(b"B")],
        ]
    )

    def identity_for(request: httpcore.Request) -> httpcore.ProxyIdentity:
        tenant = request.extensions["tenant"]
        return httpcore.ProxyIdentity(
            tenant, proxy_authorization=basic(f"user-{tenant}", f"pass-{tenant}")
        )

    async with httpcore.AsyncConnectionPool(
        proxy=httpcore.Proxy("http://proxy.example:8080"),
        network_backend=backend,
        proxy_identity_callback=identity_for,
    ) as pool:
        async with pool.stream(
            "GET",
            "https://target.example/",
            headers={"Authorization": "Bearer origin-a"},
            extensions={"tenant": "a"},
        ) as response_a:
            response_b = await pool.request(
                "GET",
                "https://target.example/",
                headers={"Authorization": "Bearer origin-b"},
                extensions={"tenant": "b"},
            )
            await response_a.aread()

        assert response_a.content == b"A"
        assert response_b.content == b"B"

    for index, tenant in [(0, "a"), (1, "b")]:
        raw = backend.streams[index].raw
        connect, inner = raw.split(b"GET / HTTP/1.1", 1)
        assert b"CONNECT target.example:443 HTTP/1.1" in connect
        assert basic(f"user-{tenant}", f"pass-{tenant}") in connect
        assert f"pass-{tenant}".encode() not in inner
        inner_lower = inner.lower()
        assert b"proxy-authorization" not in inner_lower
        assert f"authorization: bearer origin-{tenant}".encode() in inner_lower


@pytest.mark.anyio
async def test_forward_407_retires_bound_connection_without_replay() -> None:
    backend = RecordingBackend(
        [h1_response(status=b"407 Proxy Authentication Required"), h1_response(b"B")]
    )

    def identity_for(request: httpcore.Request) -> httpcore.ProxyIdentity:
        tenant = request.extensions["tenant"]
        return httpcore.ProxyIdentity(tenant, ("user", f"pass-{tenant}"))

    async with httpcore.AsyncConnectionPool(
        proxy=httpcore.Proxy("http://proxy.example:8080"),
        network_backend=backend,
        proxy_identity_callback=identity_for,
    ) as pool:
        response = await pool.request(
            "GET", "http://target.example/", extensions={"tenant": "a"}
        )
        assert response.status == 407
        assert pool.connections == []

        response_b = await pool.request(
            "GET", "http://target.example/", extensions={"tenant": "b"}
        )
        assert response_b.status == 200

    assert len(backend.streams) == 2
    raw_a = backend.streams[0].raw
    assert raw_a.count(b"GET http://target.example/ HTTP/1.1") == 1
    assert basic("user", "pass-a") in raw_a
    assert basic("user", "pass-a") not in backend.streams[1].raw


@pytest.mark.anyio
async def test_tunnel_407_raises_proxy_auth_error() -> None:
    backend = RecordingBackend(
        [h1_response(status=b"407 Proxy Authentication Required")]
    )

    async with httpcore.AsyncConnectionPool(
        proxy=httpcore.Proxy("http://proxy.example:8080"),
        network_backend=backend,
        proxy_identity_callback=lambda request: httpcore.ProxyIdentity(
            "tenant-a", ("user-a", "pass-a")
        ),
    ) as pool:
        with pytest.raises(httpcore.ProxyAuthError, match="407"):
            await pool.request("GET", "https://target.example/")
        assert pool.connections == []


@pytest.mark.anyio
async def test_expired_identity_is_not_lent_old_connection() -> None:
    backend = RecordingBackend([h1_response(b"old"), h1_response(b"new")])
    old_identity = httpcore.ProxyIdentity(
        "tenant-a", ("user-a", "old-secret"), expires_at=4_102_444_800.0
    )
    new_identity = httpcore.ProxyIdentity(
        "tenant-a", ("user-a2", "new-secret"), expires_at=4_102_444_800.0
    )
    current = {"identity": old_identity}

    async with httpcore.AsyncConnectionPool(
        proxy=httpcore.Proxy("http://proxy.example:8080"),
        network_backend=backend,
        proxy_identity_callback=lambda request: current["identity"],
    ) as pool:
        first = await pool.request("GET", "http://target.example/")
        assert first.content == b"old"
        old_identity.expires_at = 0.0
        current["identity"] = new_identity

        second = await pool.request("GET", "http://target.example/")
        assert second.content == b"new"
        assert len(backend.streams) == 2
        assert backend.streams[0].closed
        assert basic("user-a2", "new-secret") in backend.streams[1].raw
        assert basic("user-a", "old-secret") not in backend.streams[1].raw


def test_connection_key_distinguishes_tls_configuration() -> None:
    origin = httpcore.Origin(b"https", b"target.example", 443)
    proxy_origin = httpcore.Origin(b"http", b"proxy.example", 8080)
    context_one = object()
    context_two = object()
    identity_a = httpcore.ProxyIdentity("a", ("u", "p"))
    identity_b = httpcore.ProxyIdentity("b", ("u", "p"))

    key_one = httpcore.ProxyConnectionKey(proxy_origin, origin, "a", context_one)
    key_two = httpcore.ProxyConnectionKey(proxy_origin, origin, "a", context_two)
    key_b = httpcore.ProxyConnectionKey(proxy_origin, origin, "b", context_one)

    assert key_one != key_two
    assert key_one != key_b
    assert {key_one, key_b} == {key_one, key_b}
    assert identity_a.scope_id != identity_b.scope_id


@pytest.mark.anyio
async def test_identity_repr_and_trace_do_not_expose_proxy_secret() -> None:
    identity = httpcore.ProxyIdentity("tenant-a", ("user-a", "super-secret"))
    assert "super-secret" not in repr(identity)

    events = []

    async def trace(name: str, info: dict[str, object]) -> None:
        events.append((name, info))
        request = info.get("request")
        if isinstance(request, httpcore.Request):
            assert all(
                name.lower() != b"proxy-authorization" for name, _ in request.headers
            )

    backend = RecordingBackend(
        [[b"HTTP/1.1 200 Connection established\r\n\r\n", *h1_response()]]
    )

    async with httpcore.AsyncConnectionPool(
        proxy=httpcore.Proxy("http://proxy.example:8080"),
        network_backend=backend,
        proxy_identity_callback=lambda request: identity,
    ) as pool:
        response = await pool.request(
            "GET",
            "https://target.example/",
            extensions={"trace": trace},
        )
        assert response.status == 200
    rendered = repr(events)
    assert "super-secret" not in rendered


@pytest.mark.anyio
async def test_tunneled_http2_reuses_same_scope_and_isolates_other_tenant() -> None:
    backend = RecordingBackend(
        [
            [
                b"HTTP/1.1 200 Connection established\r\n\r\n",
                h2_settings(),
                *h2_response(1, b"a-one"),
                *h2_response(3, b"a-two"),
            ],
            [
                b"HTTP/1.1 200 Connection established\r\n\r\n",
                h2_settings(),
                *h2_response(1, b"b-one"),
            ],
        ],
        http2_after_tls=True,
    )

    def identity_for(request: httpcore.Request) -> httpcore.ProxyIdentity:
        tenant = request.extensions["tenant"]
        return httpcore.ProxyIdentity(
            f"scope-{tenant}", proxy_authorization=basic(f"u-{tenant}", f"p-{tenant}")
        )

    async with httpcore.AsyncConnectionPool(
        proxy=httpcore.Proxy("http://proxy.example:8080"),
        http2=True,
        network_backend=backend,
        proxy_identity_callback=identity_for,
    ) as pool:
        async with pool.stream(
            "GET",
            "https://target.example/",
            headers={"Authorization": "Bearer one"},
            extensions={"tenant": "a"},
        ) as first:
            second = await pool.request(
                "GET",
                "https://target.example/",
                headers={"Authorization": "Bearer two"},
                extensions={"tenant": "a"},
            )
            other = await pool.request(
                "GET",
                "https://target.example/",
                headers={"Authorization": "Bearer b"},
                extensions={"tenant": "b"},
            )
            await first.aread()

        assert first.content == b"a-one"
        assert second.content == b"a-two"
        assert other.content == b"b-one"
        assert len(backend.streams) == 2

    blocks = decode_h2_headers(backend.streams[0].raw)
    assert {stream_id for stream_id, _ in blocks} == {1, 3}
    for _stream_id, headers in blocks:
        lowered = {name.lower(): value for name, value in headers}
        assert "proxy-authorization" not in lowered
        assert lowered["authorization"] in {"Bearer one", "Bearer two"}

    blocks_b = decode_h2_headers(backend.streams[1].raw)
    assert blocks_b[0][1]
    lowered_b = {name.lower(): value for name, value in blocks_b[0][1]}
    assert lowered_b["authorization"] == "Bearer b"
    assert "proxy-authorization" not in lowered_b
