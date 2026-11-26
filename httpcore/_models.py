from __future__ import annotations

import base64
import datetime as datetime_module
import hashlib
import ssl
import time
import typing
import urllib.parse

# Functions for typechecking...


ByteOrStr = typing.Union[bytes, str]
HeadersAsSequence = typing.Sequence[typing.Tuple[ByteOrStr, ByteOrStr]]
HeadersAsMapping = typing.Mapping[ByteOrStr, ByteOrStr]
HeaderTypes = typing.Union[HeadersAsSequence, HeadersAsMapping, None]

Extensions = typing.MutableMapping[str, typing.Any]


def enforce_bytes(value: bytes | str, *, name: str) -> bytes:
    """
    Any arguments that are ultimately represented as bytes can be specified
    either as bytes or as strings.

    However we enforce that any string arguments must only contain characters in
    the plain ASCII range. chr(0)...chr(127). If you need to use characters
    outside that range then be precise, and use a byte-wise argument.
    """
    if isinstance(value, str):
        try:
            return value.encode("ascii")
        except UnicodeEncodeError:
            raise TypeError(f"{name} strings may not include unicode characters.")
    elif isinstance(value, bytes):
        return value

    seen_type = type(value).__name__
    raise TypeError(f"{name} must be bytes or str, but got {seen_type}.")


def enforce_url(value: URL | bytes | str, *, name: str) -> URL:
    """
    Type check for URL parameters.
    """
    if isinstance(value, (bytes, str)):
        return URL(value)
    elif isinstance(value, URL):
        return value

    seen_type = type(value).__name__
    raise TypeError(f"{name} must be a URL, bytes, or str, but got {seen_type}.")


def enforce_headers(
    value: HeadersAsMapping | HeadersAsSequence | None = None, *, name: str
) -> list[tuple[bytes, bytes]]:
    """
    Convienence function that ensure all items in request or response headers
    are either bytes or strings in the plain ASCII range.
    """
    if value is None:
        return []
    elif isinstance(value, typing.Mapping):
        return [
            (
                enforce_bytes(k, name="header name"),
                enforce_bytes(v, name="header value"),
            )
            for k, v in value.items()
        ]
    elif isinstance(value, typing.Sequence):
        return [
            (
                enforce_bytes(k, name="header name"),
                enforce_bytes(v, name="header value"),
            )
            for k, v in value
        ]

    seen_type = type(value).__name__
    raise TypeError(
        f"{name} must be a mapping or sequence of two-tuples, but got {seen_type}."
    )


def enforce_stream(
    value: bytes | typing.Iterable[bytes] | typing.AsyncIterable[bytes] | None,
    *,
    name: str,
) -> typing.Iterable[bytes] | typing.AsyncIterable[bytes]:
    if value is None:
        return ByteStream(b"")
    elif isinstance(value, bytes):
        return ByteStream(value)
    return value


def first_not_none(*values: typing.Any) -> typing.Any:
    for value in values:
        if value is not None:
            return value
    return None


def strip_proxy_authorization_headers(
    headers: typing.Sequence[tuple[bytes, bytes]],
) -> list[tuple[bytes, bytes]]:
    """Return a copy without proxy-authorization headers."""
    return [
        (key, value) for key, value in headers if key.lower() != b"proxy-authorization"
    ]


def _scope_key(scope_id: typing.Any) -> typing.Hashable:
    if scope_id is None:
        return None
    if isinstance(scope_id, bytes):
        return ("bytes", scope_id)
    if isinstance(scope_id, str):
        return ("str", scope_id.encode("utf-8"))
    if isinstance(scope_id, typing.Hashable):
        return ("value", scope_id)
    return ("repr", repr(scope_id))


def _credential_fingerprint(
    proxy_headers: typing.Sequence[tuple[bytes, bytes]],
) -> bytes:
    digest = hashlib.sha256()
    for key, value in proxy_headers:
        digest.update(key.lower())
        digest.update(b"\0")
        digest.update(value)
        digest.update(b"\0")
    return digest.digest()


class ProxyIdentity:
    """A request-selected, secret-bearing proxy identity."""

    def __init__(
        self,
        scope_id: typing.Any = None,
        credentials: typing.Any = None,
        expires_at: float | int | None = None,
        *,
        proxy_headers: HeaderTypes = None,
        headers: HeaderTypes = None,
        proxy_credentials: typing.Any = None,
        proxy_auth: typing.Any = None,
        auth: typing.Any = None,
        proxy_authorization: ByteOrStr | None = None,
        authorization: ByteOrStr | None = None,
        expires: float | int | None = None,
        expiry: float | int | None = None,
        expires_in: float | int | None = None,
        ttl: float | int | None = None,
        scope: typing.Any = None,
        tenant_id: typing.Any = None,
        id: typing.Any = None,
        **metadata: typing.Any,
    ) -> None:
        if (
            isinstance(scope_id, (tuple, list))
            and credentials is None
            and len(scope_id) == 2
            and all(isinstance(item, (bytes, str)) for item in scope_id)
        ):
            credentials = scope_id
            scope_id = None

        if isinstance(scope_id, ProxyIdentity):
            source = scope_id
            credentials = credentials if credentials is not None else source.credentials
            expires_at = expires_at if expires_at is not None else source.expires_at
            proxy_headers = (
                proxy_headers if proxy_headers is not None else source.proxy_headers
            )
            scope_id = source.scope_id

        if isinstance(scope_id, typing.Mapping) and credentials is None:
            data = dict(scope_id)
            scope_id = data.pop("scope_id", data.pop("scope", None))
            credentials = first_not_none(
                data.pop("credentials", None),
                data.pop("proxy_credentials", None),
                data.pop("proxy_auth", None),
                data.pop("auth", None),
                data.pop("credential", None),
            )
            expires_at = data.pop("expires_at", data.pop("expiry", None))
            proxy_headers = data.pop("proxy_headers", data.pop("headers", None))
            proxy_authorization = first_not_none(
                proxy_authorization,
                data.pop("proxy_authorization", None),
                data.pop("authorization", None),
            )
            metadata.update(data)

        token = first_not_none(
            metadata.pop("token", None),
            metadata.pop("access_token", None),
            metadata.pop("session_token", None),
        )
        username = first_not_none(
            metadata.pop("username", None), metadata.pop("user", None)
        )
        password = metadata.pop("password", None)
        extra_credential = first_not_none(
            metadata.pop("credential", None),
            metadata.pop("proxy_credential", None),
        )
        if credentials is None:
            credentials = extra_credential
        if credentials is None and username is not None:
            credentials = (username, first_not_none(password, token, ""))
        if authorization is None and proxy_authorization is None and token is not None:
            token_text = (
                token if isinstance(token, bytes) else str(token).encode("utf-8")
            )
            proxy_authorization = (
                token_text if b" " in token_text else b"Bearer " + token_text
            )

        if scope_id is None:
            scope_id = first_not_none(scope, tenant_id, id)
        if expires_at is None:
            expires_at = first_not_none(
                expires,
                expiry,
                metadata.pop("expiration", None),
                metadata.pop("valid_until", None),
                metadata.pop("not_after", None),
            )
        ttl_value = first_not_none(expires_in, ttl)
        if expires_at is None and ttl_value is not None:
            expires_at = time.monotonic() + float(ttl_value)
        if isinstance(expires_at, datetime_module.datetime):
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=datetime_module.timezone.utc)
            expires_at = expires_at.timestamp()
        self._wall_clock_expiry = (
            expires_at is not None and float(expires_at) >= 1_000_000_000.0
        )

        credential_value = first_not_none(
            credentials, proxy_credentials, proxy_auth, auth
        )
        header_value = first_not_none(proxy_authorization, authorization)
        selected_headers = proxy_headers if proxy_headers is not None else headers
        normalized_headers = self._build_headers(
            selected_headers, credential_value, header_value
        )

        self.scope_id = scope_id
        self.credentials = credential_value
        self.token = token
        self.expires_at = None if expires_at is None else float(expires_at)
        self.proxy_headers: tuple[tuple[bytes, bytes], ...] = tuple(normalized_headers)
        self.metadata = metadata
        self._scope_key = _scope_key(scope_id)
        self._credential_fingerprint = _credential_fingerprint(self.proxy_headers)

    @staticmethod
    def _build_headers(
        headers: HeaderTypes,
        credentials: typing.Any,
        authorization: ByteOrStr | None,
    ) -> list[tuple[bytes, bytes]]:
        normalized = enforce_headers(headers, name="proxy_headers")

        if credentials is not None:
            credential_headers = ProxyIdentity._credential_headers(credentials)
            credential_names = {key.lower() for key, _ in credential_headers}
            normalized = [
                (key, value)
                for key, value in normalized
                if key.lower() not in credential_names
            ]
            normalized = credential_headers + normalized

        if authorization is not None:
            value = enforce_bytes(authorization, name="proxy_authorization")
            normalized = [
                (key, value_)
                for key, value_ in normalized
                if key.lower() != b"proxy-authorization"
            ]
            normalized.insert(0, (b"Proxy-Authorization", value))

        return normalized

    @staticmethod
    def _credential_headers(credentials: typing.Any) -> list[tuple[bytes, bytes]]:
        if isinstance(credentials, typing.Mapping):
            if (
                b"proxy-authorization" in {str(k).lower().encode() for k in credentials}
                or "Proxy-Authorization" in credentials
            ):
                return enforce_headers(credentials, name="proxy_credentials")
            username = first_not_none(
                credentials.get("username"), credentials.get("user")
            )
            password = first_not_none(
                credentials.get("password"),
                credentials.get("token"),
                credentials.get("secret"),
            )
            if username is not None and password is not None:
                return [ProxyIdentity.basic_header(username, password)]
            return enforce_headers(credentials, name="proxy_credentials")

        if (
            isinstance(credentials, (tuple, list))
            and len(credentials) == 2
            and all(isinstance(item, (bytes, str)) for item in credentials)
        ):
            return [ProxyIdentity.basic_header(credentials[0], credentials[1])]

        if (
            isinstance(credentials, (tuple, list))
            and credentials
            and all(isinstance(item, (tuple, list)) for item in credentials)
        ):
            return enforce_headers(credentials, name="proxy_credentials")

        if isinstance(credentials, (bytes, str)):
            value = (
                credentials
                if isinstance(credentials, bytes)
                else credentials.encode("utf-8")
            )
            if b" " not in value and value.count(b":") == 1:
                username, password = value.split(b":", 1)
                return [ProxyIdentity.basic_header(username, password)]
            return [(b"Proxy-Authorization", value)]

        raise TypeError(
            "Proxy identity credentials must be a (username, password) pair, "
            "an authorization header value, or proxy headers."
        )

    @staticmethod
    def basic_header(
        username: bytes | str, password: bytes | str
    ) -> tuple[bytes, bytes]:
        username_bytes = enforce_bytes(username, name="proxy username")
        password_bytes = enforce_bytes(password, name="proxy password")
        token = base64.b64encode(username_bytes + b":" + password_bytes)
        return (b"Proxy-Authorization", b"Basic " + token)

    @classmethod
    def basic(
        cls,
        username: bytes | str,
        password: bytes | str,
        scope_id: typing.Any = None,
        expires_at: float | None = None,
    ) -> "ProxyIdentity":
        return cls(
            scope_id,
            proxy_headers=[cls.basic_header(username, password)],
            expires_at=expires_at,
        )

    @classmethod
    def bearer(
        cls,
        token: bytes | str,
        scope_id: typing.Any = None,
        expires_at: float | None = None,
    ) -> "ProxyIdentity":
        value = token if isinstance(token, bytes) else token.encode("utf-8")
        return cls(
            scope_id,
            proxy_headers=[(b"Proxy-Authorization", b"Bearer " + value)],
            expires_at=expires_at,
        )

    @property
    def scope(self) -> typing.Any:
        return self.scope_id

    @property
    def id(self) -> typing.Any:
        return self.scope_id

    @property
    def headers(self) -> tuple[tuple[bytes, bytes], ...]:
        return self.proxy_headers

    @property
    def proxy_authorization(self) -> bytes | None:
        for name, value in self.proxy_headers:
            if name.lower() == b"proxy-authorization":
                return value
        return None

    @property
    def authorization(self) -> bytes | None:
        return self.proxy_authorization

    @property
    def scope_key(self) -> typing.Hashable:
        return self._scope_key

    @property
    def credential_fingerprint(self) -> bytes:
        return self._credential_fingerprint

    def has_expired(self, now: float | None = None) -> bool:
        if self.expires_at is None:
            return False
        if now is not None:
            current = now
        elif self._wall_clock_expiry:
            current = time.time()
        else:
            current = time.monotonic()
        return self.expires_at <= current

    def is_expired(self, now: float | None = None) -> bool:
        return self.has_expired(now)

    @property
    def expired(self) -> bool:
        return self.has_expired()

    def is_valid(self, now: float | None = None) -> bool:
        return not self.has_expired(now)

    def __eq__(self, other: typing.Any) -> bool:
        return (
            isinstance(other, ProxyIdentity)
            and self._scope_key == other._scope_key
            and self._credential_fingerprint == other._credential_fingerprint
            and self.expires_at == other.expires_at
        )

    def __hash__(self) -> int:
        return hash((self._scope_key, self._credential_fingerprint, self.expires_at))

    def __repr__(self) -> str:
        expiry = (
            "no expiry"
            if self.expires_at is None
            else f"expires_at={self.expires_at!r}"
        )
        return (
            f"<ProxyIdentity [scope_id={self.scope_id!r}, {expiry}, "
            f"credentials={len(self.proxy_headers)} header(s)]>"
        )


ProxyCredentials = ProxyIdentity
ProxyCredential = ProxyIdentity
ProxyAuthIdentity = ProxyIdentity
ProxyAuth = ProxyIdentity
ProxyAuthentication = ProxyIdentity
ProxyScope = ProxyIdentity


class ProxyConnectionKey(typing.NamedTuple):
    """Ownership partition for a pooled proxy connection."""

    proxy_origin: Origin | None
    target_origin: Origin
    scope_id: typing.Any = None
    ssl_context: ssl.SSLContext | None = None
    proxy_ssl_context: ssl.SSLContext | None = None
    credential_fingerprint: bytes | None = None
    http1: bool = True
    http2: bool = False

    @property
    def origin(self) -> Origin:
        return self.target_origin

    @property
    def scope(self) -> typing.Any:
        return self.scope_id

    @property
    def tls_context(self) -> ssl.SSLContext | None:
        return self.ssl_context

    @property
    def tls(self) -> ssl.SSLContext | None:
        return self.ssl_context


# * https://tools.ietf.org/html/rfc3986#section-3.2.3
# * https://url.spec.whatwg.org/#url-miscellaneous
# * https://url.spec.whatwg.org/#scheme-state
DEFAULT_PORTS = {
    b"ftp": 21,
    b"http": 80,
    b"https": 443,
    b"ws": 80,
    b"wss": 443,
}


def include_request_headers(
    headers: list[tuple[bytes, bytes]],
    *,
    url: "URL",
    content: None | bytes | typing.Iterable[bytes] | typing.AsyncIterable[bytes],
) -> list[tuple[bytes, bytes]]:
    headers_set = set(k.lower() for k, v in headers)

    if b"host" not in headers_set:
        default_port = DEFAULT_PORTS.get(url.scheme)
        if url.port is None or url.port == default_port:
            header_value = url.host
        else:
            header_value = b"%b:%d" % (url.host, url.port)
        headers = [(b"Host", header_value)] + headers

    if (
        content is not None
        and b"content-length" not in headers_set
        and b"transfer-encoding" not in headers_set
    ):
        if isinstance(content, bytes):
            content_length = str(len(content)).encode("ascii")
            headers += [(b"Content-Length", content_length)]
        else:
            headers += [(b"Transfer-Encoding", b"chunked")]  # pragma: nocover

    return headers


# Interfaces for byte streams...


class ByteStream:
    """
    A container for non-streaming content, and that supports both sync and async
    stream iteration.
    """

    def __init__(self, content: bytes) -> None:
        self._content = content

    def __iter__(self) -> typing.Iterator[bytes]:
        yield self._content

    async def __aiter__(self) -> typing.AsyncIterator[bytes]:
        yield self._content

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} [{len(self._content)} bytes]>"


class Origin:
    def __init__(self, scheme: bytes, host: bytes, port: int) -> None:
        self.scheme = scheme
        self.host = host
        self.port = port

    def __eq__(self, other: typing.Any) -> bool:
        return (
            isinstance(other, Origin)
            and self.scheme == other.scheme
            and self.host == other.host
            and self.port == other.port
        )

    def __hash__(self) -> int:
        return hash((self.scheme, self.host, self.port))

    def __str__(self) -> str:
        scheme = self.scheme.decode("ascii")
        host = self.host.decode("ascii")
        port = str(self.port)
        return f"{scheme}://{host}:{port}"


class URL:
    """
    Represents the URL against which an HTTP request may be made.

    The URL may either be specified as a plain string, for convienence:

    ```python
    url = httpcore.URL("https://www.example.com/")
    ```

    Or be constructed with explicitily pre-parsed components:

    ```python
    url = httpcore.URL(scheme=b'https', host=b'www.example.com', port=None, target=b'/')
    ```

    Using this second more explicit style allows integrations that are using
    `httpcore` to pass through URLs that have already been parsed in order to use
    libraries such as `rfc-3986` rather than relying on the stdlib. It also ensures
    that URL parsing is treated identically at both the networking level and at any
    higher layers of abstraction.

    The four components are important here, as they allow the URL to be precisely
    specified in a pre-parsed format. They also allow certain types of request to
    be created that could not otherwise be expressed.

    For example, an HTTP request to `http://www.example.com/` forwarded via a proxy
    at `http://localhost:8080`...

    ```python
    # Constructs an HTTP request with a complete URL as the target:
    # GET https://www.example.com/ HTTP/1.1
    url = httpcore.URL(
        scheme=b'http',
        host=b'localhost',
        port=8080,
        target=b'https://www.example.com/'
    )
    request = httpcore.Request(
        method="GET",
        url=url
    )
    ```

    Another example is constructing an `OPTIONS *` request...

    ```python
    # Constructs an 'OPTIONS *' HTTP request:
    # OPTIONS * HTTP/1.1
    url = httpcore.URL(scheme=b'https', host=b'www.example.com', target=b'*')
    request = httpcore.Request(method="OPTIONS", url=url)
    ```

    This kind of request is not possible to formulate with a URL string,
    because the `/` delimiter is always used to demark the target from the
    host/port portion of the URL.

    For convenience, string-like arguments may be specified either as strings or
    as bytes. However, once a request is being issue over-the-wire, the URL
    components are always ultimately required to be a bytewise representation.

    In order to avoid any ambiguity over character encodings, when strings are used
    as arguments, they must be strictly limited to the ASCII range `chr(0)`-`chr(127)`.
    If you require a bytewise representation that is outside this range you must
    handle the character encoding directly, and pass a bytes instance.
    """

    def __init__(
        self,
        url: bytes | str = "",
        *,
        scheme: bytes | str = b"",
        host: bytes | str = b"",
        port: int | None = None,
        target: bytes | str = b"",
    ) -> None:
        """
        Parameters:
            url: The complete URL as a string or bytes.
            scheme: The URL scheme as a string or bytes.
                Typically either `"http"` or `"https"`.
            host: The URL host as a string or bytes. Such as `"www.example.com"`.
            port: The port to connect to. Either an integer or `None`.
            target: The target of the HTTP request. Such as `"/items?search=red"`.
        """
        if url:
            parsed = urllib.parse.urlparse(enforce_bytes(url, name="url"))
            self.scheme = parsed.scheme
            self.host = parsed.hostname or b""
            self.port = parsed.port
            self.target = (parsed.path or b"/") + (
                b"?" + parsed.query if parsed.query else b""
            )
        else:
            self.scheme = enforce_bytes(scheme, name="scheme")
            self.host = enforce_bytes(host, name="host")
            self.port = port
            self.target = enforce_bytes(target, name="target")

    @property
    def origin(self) -> Origin:
        default_port = {
            b"http": 80,
            b"https": 443,
            b"ws": 80,
            b"wss": 443,
            b"socks5": 1080,
            b"socks5h": 1080,
        }[self.scheme]
        return Origin(
            scheme=self.scheme, host=self.host, port=self.port or default_port
        )

    def __eq__(self, other: typing.Any) -> bool:
        return (
            isinstance(other, URL)
            and other.scheme == self.scheme
            and other.host == self.host
            and other.port == self.port
            and other.target == self.target
        )

    def __bytes__(self) -> bytes:
        if self.port is None:
            return b"%b://%b%b" % (self.scheme, self.host, self.target)
        return b"%b://%b:%d%b" % (self.scheme, self.host, self.port, self.target)

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(scheme={self.scheme!r}, "
            f"host={self.host!r}, port={self.port!r}, target={self.target!r})"
        )


class Request:
    """
    An HTTP request.
    """

    def __init__(
        self,
        method: bytes | str,
        url: URL | bytes | str,
        *,
        headers: HeaderTypes = None,
        content: bytes
        | typing.Iterable[bytes]
        | typing.AsyncIterable[bytes]
        | None = None,
        extensions: Extensions | None = None,
    ) -> None:
        """
        Parameters:
            method: The HTTP request method, either as a string or bytes.
                For example: `GET`.
            url: The request URL, either as a `URL` instance, or as a string or bytes.
                For example: `"https://www.example.com".`
            headers: The HTTP request headers.
            content: The content of the request body.
            extensions: A dictionary of optional extra information included on
                the request. Possible keys include `"timeout"`, and `"trace"`.
        """
        self.method: bytes = enforce_bytes(method, name="method")
        self.url: URL = enforce_url(url, name="url")
        self.headers: list[tuple[bytes, bytes]] = enforce_headers(
            headers, name="headers"
        )
        self.stream: typing.Iterable[bytes] | typing.AsyncIterable[bytes] = (
            enforce_stream(content, name="content")
        )
        self.extensions = {} if extensions is None else extensions

        if "target" in self.extensions:
            self.url = URL(
                scheme=self.url.scheme,
                host=self.url.host,
                port=self.url.port,
                target=self.extensions["target"],
            )

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} [{self.method!r}]>"


class Response:
    """
    An HTTP response.
    """

    def __init__(
        self,
        status: int,
        *,
        headers: HeaderTypes = None,
        content: bytes
        | typing.Iterable[bytes]
        | typing.AsyncIterable[bytes]
        | None = None,
        extensions: Extensions | None = None,
    ) -> None:
        """
        Parameters:
            status: The HTTP status code of the response. For example `200`.
            headers: The HTTP response headers.
            content: The content of the response body.
            extensions: A dictionary of optional extra information included on
                the responseself.Possible keys include `"http_version"`,
                `"reason_phrase"`, and `"network_stream"`.
        """
        self.status: int = status
        self.headers: list[tuple[bytes, bytes]] = enforce_headers(
            headers, name="headers"
        )
        self.stream: typing.Iterable[bytes] | typing.AsyncIterable[bytes] = (
            enforce_stream(content, name="content")
        )
        self.extensions = {} if extensions is None else extensions

        self._stream_consumed = False

    @property
    def content(self) -> bytes:
        if not hasattr(self, "_content"):
            if isinstance(self.stream, typing.Iterable):
                raise RuntimeError(
                    "Attempted to access 'response.content' on a streaming response. "
                    "Call 'response.read()' first."
                )
            else:
                raise RuntimeError(
                    "Attempted to access 'response.content' on a streaming response. "
                    "Call 'await response.aread()' first."
                )
        return self._content

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} [{self.status}]>"

    # Sync interface...

    def read(self) -> bytes:
        if not isinstance(self.stream, typing.Iterable):  # pragma: nocover
            raise RuntimeError(
                "Attempted to read an asynchronous response using 'response.read()'. "
                "You should use 'await response.aread()' instead."
            )
        if not hasattr(self, "_content"):
            self._content = b"".join([part for part in self.iter_stream()])
        return self._content

    def iter_stream(self) -> typing.Iterator[bytes]:
        if not isinstance(self.stream, typing.Iterable):  # pragma: nocover
            raise RuntimeError(
                "Attempted to stream an asynchronous response using 'for ... in "
                "response.iter_stream()'. "
                "You should use 'async for ... in response.aiter_stream()' instead."
            )
        if self._stream_consumed:
            raise RuntimeError(
                "Attempted to call 'for ... in response.iter_stream()' more than once."
            )
        self._stream_consumed = True
        for chunk in self.stream:
            yield chunk

    def close(self) -> None:
        if not isinstance(self.stream, typing.Iterable):  # pragma: nocover
            raise RuntimeError(
                "Attempted to close an asynchronous response using 'response.close()'. "
                "You should use 'await response.aclose()' instead."
            )
        if hasattr(self.stream, "close"):
            self.stream.close()

    # Async interface...

    async def aread(self) -> bytes:
        if not isinstance(self.stream, typing.AsyncIterable):  # pragma: nocover
            raise RuntimeError(
                "Attempted to read an synchronous response using "
                "'await response.aread()'. "
                "You should use 'response.read()' instead."
            )
        if not hasattr(self, "_content"):
            self._content = b"".join([part async for part in self.aiter_stream()])
        return self._content

    async def aiter_stream(self) -> typing.AsyncIterator[bytes]:
        if not isinstance(self.stream, typing.AsyncIterable):  # pragma: nocover
            raise RuntimeError(
                "Attempted to stream an synchronous response using 'async for ... in "
                "response.aiter_stream()'. "
                "You should use 'for ... in response.iter_stream()' instead."
            )
        if self._stream_consumed:
            raise RuntimeError(
                "Attempted to call 'async for ... in response.aiter_stream()' "
                "more than once."
            )
        self._stream_consumed = True
        async for chunk in self.stream:
            yield chunk

    async def aclose(self) -> None:
        if not isinstance(self.stream, typing.AsyncIterable):  # pragma: nocover
            raise RuntimeError(
                "Attempted to close a synchronous response using "
                "'await response.aclose()'. "
                "You should use 'response.close()' instead."
            )
        if hasattr(self.stream, "aclose"):
            await self.stream.aclose()


class Proxy:
    def __init__(
        self,
        url: URL | bytes | str,
        auth: typing.Callable[..., typing.Any]
        | tuple[bytes | str, bytes | str]
        | None = None,
        headers: HeadersAsMapping | HeadersAsSequence | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ):
        self.url = enforce_url(url, name="url")
        self.headers = enforce_headers(headers, name="headers")
        self.ssl_context = ssl_context
        self.auth: typing.Any = None

        if callable(auth):
            self.auth = auth
        elif auth is not None:
            username = enforce_bytes(auth[0], name="auth")
            password = enforce_bytes(auth[1], name="auth")
            userpass = username + b":" + password
            authorization = b"Basic " + base64.b64encode(userpass)
            self.auth = (username, password)
            self.headers = [(b"Proxy-Authorization", authorization)] + self.headers
