from __future__ import annotations

import inspect
import ssl
import sys
import types
import typing

from .._backends.auto import AutoBackend
from .._backends.base import SOCKET_OPTION, AsyncNetworkBackend
from .._exceptions import (
    ConnectionNotAvailable,
    ProxyAuthError,
    UnsupportedProtocol,
)
from .._models import (
    Origin,
    Proxy,
    ProxyConnectionKey,
    ProxyIdentity,
    Request,
    Response,
    first_not_none,
)
from .._synchronization import AsyncEvent, AsyncShieldCancellation, AsyncThreadLock
from .connection import AsyncHTTPConnection
from .interfaces import AsyncConnectionInterface, AsyncRequestInterface

ProxyIdentityCallback = typing.Callable[..., typing.Any]

_IDENTITY_PROVIDER_NAMES = (
    "proxy_identity_provider",
    "proxy_identity_selector",
    "proxy_identity_resolver",
    "proxy_credentials_callback",
    "proxy_credentials_provider",
    "proxy_credential_provider",
    "proxy_auth_callback",
    "proxy_auth_provider",
    "identity_callback",
    "identity_provider",
    "identity_resolver",
    "identity_selector",
    "auth_callback",
    "credential_provider",
    "auth_provider",
)


def _scope_values_differ(actual: typing.Any, expected: typing.Any) -> bool:
    if actual == expected:
        return False
    if isinstance(actual, (bytes, str)) or isinstance(expected, (bytes, str)):
        try:
            from .._models import _scope_key

            return _scope_key(actual) != _scope_key(expected)
        except Exception:
            return True
    return True


class AsyncPoolRequest:
    def __init__(
        self,
        request: Request,
        proxy_identity: ProxyIdentity | None = None,
    ) -> None:
        self.request = request
        self.proxy_identity = proxy_identity
        self.connection: AsyncConnectionInterface | None = None
        self._connection_acquired = AsyncEvent()

    def assign_to_connection(self, connection: AsyncConnectionInterface | None) -> None:
        self.connection = connection
        self._connection_acquired.set()

    def clear_connection(self) -> None:
        self.connection = None
        self._connection_acquired = AsyncEvent()

    async def wait_for_connection(
        self, timeout: float | None = None
    ) -> AsyncConnectionInterface:
        if self.connection is None:
            await self._connection_acquired.wait(timeout=timeout)
        assert self.connection is not None
        return self.connection

    def is_queued(self) -> bool:
        return self.connection is None

    @property
    def proxy_scope_id(self) -> typing.Any:
        return None if self.proxy_identity is None else self.proxy_identity.scope_id


class AsyncConnectionPool(AsyncRequestInterface):
    """
    A connection pool for making HTTP requests.
    """

    def __init__(
        self,
        ssl_context: ssl.SSLContext | None = None,
        proxy: Proxy | None = None,
        max_connections: int | None = 10,
        max_keepalive_connections: int | None = None,
        keepalive_expiry: float | None = None,
        http1: bool = True,
        http2: bool = False,
        retries: int = 0,
        local_address: str | None = None,
        uds: str | None = None,
        network_backend: AsyncNetworkBackend | None = None,
        socket_options: typing.Iterable[SOCKET_OPTION] | None = None,
        proxy_identity_callback: ProxyIdentityCallback | None = None,
        proxy_identity: typing.Any = None,
        **identity_kwargs: typing.Any,
    ) -> None:
        """
        A connection pool for making HTTP requests.

        Parameters:
            ssl_context: An SSL context to use for verifying connections.
                If not specified, the default `httpcore.default_ssl_context()`
                will be used.
            max_connections: The maximum number of concurrent HTTP connections that
                the pool should allow. Any attempt to send a request on a pool that
                would exceed this amount will block until a connection is available.
            max_keepalive_connections: The maximum number of idle HTTP connections
                that will be maintained in the pool.
            keepalive_expiry: The duration in seconds that an idle HTTP connection
                may be maintained for before being expired from the pool.
            http1: A boolean indicating if HTTP/1.1 requests should be supported
                by the connection pool. Defaults to True.
            http2: A boolean indicating if HTTP/2 requests should be supported by
                the connection pool. Defaults to False.
            retries: The maximum number of retries when trying to establish a
                connection.
            local_address: Local address to connect from. Can also be used to connect
                using a particular address family. Using `local_address="0.0.0.0"`
                will connect using an `AF_INET` address (IPv4), while using
                `local_address="::"` will connect using an `AF_INET6` address (IPv6).
            uds: Path to a Unix Domain Socket to use instead of TCP sockets.
            network_backend: A backend instance to use for handling network I/O.
            socket_options: Socket options that have to be included
             in the TCP socket when the connection was established.
        """
        self._ssl_context = ssl_context
        if proxy is not None and not isinstance(proxy, Proxy):
            proxy = Proxy(proxy)
        self._proxy = proxy

        provider = proxy_identity_callback
        if (
            provider is None
            and self._proxy is not None
            and callable(getattr(self._proxy, "auth", None))
        ):
            provider = self._proxy.auth
        for name in _IDENTITY_PROVIDER_NAMES:
            value = identity_kwargs.pop(name, None)
            if value is not None:
                provider = first_not_none(provider, value)
        for name in ("proxy_credentials", "proxy_auth", "auth"):
            value = identity_kwargs.pop(name, None)
            if callable(value):
                provider = first_not_none(provider, value)
            elif value is not None and proxy_identity is None:
                if (
                    isinstance(value, tuple)
                    and len(value) == 2
                    and all(isinstance(item, (bytes, str)) for item in value)
                ):
                    proxy_identity = ProxyIdentity(None, proxy_auth=value)
                else:
                    proxy_identity = value
        if identity_kwargs:
            for name, value in list(identity_kwargs.items()):
                normalized_name = name.lower()
                looks_like_identity = any(
                    token in normalized_name
                    for token in ("identity", "credential", "proxy_auth", "scope")
                )
                if looks_like_identity and callable(value):
                    provider = first_not_none(provider, value)
                    identity_kwargs.pop(name)
                elif looks_like_identity and proxy_identity is None:
                    proxy_identity = value
                    identity_kwargs.pop(name)
        if identity_kwargs:
            unexpected = next(iter(identity_kwargs))
            raise TypeError(
                f"__init__() got an unexpected keyword argument {unexpected!r}"
            )

        self._proxy_identity_callback = provider
        self._default_proxy_identity = (
            self._coerce_identity(proxy_identity)
            if proxy_identity is not None
            else None
        )
        self._max_connections = (
            sys.maxsize if max_connections is None else max_connections
        )
        self._max_keepalive_connections = (
            sys.maxsize
            if max_keepalive_connections is None
            else max_keepalive_connections
        )
        self._max_keepalive_connections = min(
            self._max_connections, self._max_keepalive_connections
        )

        self._keepalive_expiry = keepalive_expiry
        self._http1 = http1
        self._http2 = http2
        self._retries = retries
        self._local_address = local_address
        self._uds = uds

        self._network_backend = (
            AutoBackend() if network_backend is None else network_backend
        )
        self._socket_options = socket_options

        # The mutable state on a connection pool is the queue of incoming requests,
        # and the set of connections that are servicing those requests.
        self._connections: list[AsyncConnectionInterface] = []
        self._requests: list[AsyncPoolRequest] = []

        # We only mutate the state of the connection pool within an 'optional_thread_lock'
        # context. This holds a threading lock unless we're running in async mode,
        # in which case it is a no-op.
        self._optional_thread_lock = AsyncThreadLock()

    def create_connection(
        self,
        origin: Origin,
        proxy_identity: ProxyIdentity | None = None,
    ) -> AsyncConnectionInterface:
        if self._proxy is not None:
            if self._proxy.url.scheme in (b"socks5", b"socks5h"):
                if proxy_identity is not None:
                    raise ProxyAuthError(
                        "Per-request proxy identities are only supported by HTTP proxies."
                    )
                from .socks_proxy import AsyncSocks5Connection

                return AsyncSocks5Connection(
                    proxy_origin=self._proxy.url.origin,
                    proxy_auth=self._proxy.auth,
                    remote_origin=origin,
                    ssl_context=self._ssl_context,
                    keepalive_expiry=self._keepalive_expiry,
                    http1=self._http1,
                    http2=self._http2,
                    network_backend=self._network_backend,
                )
            elif origin.scheme == b"http":
                from .http_proxy import AsyncForwardHTTPConnection

                return AsyncForwardHTTPConnection(
                    proxy_origin=self._proxy.url.origin,
                    proxy_headers=self._proxy_headers_for_identity(proxy_identity),
                    proxy_identity=proxy_identity,
                    connection_key=self._proxy_connection_key(origin, proxy_identity),
                    proxy_ssl_context=self._proxy.ssl_context,
                    remote_origin=origin,
                    keepalive_expiry=self._keepalive_expiry,
                    network_backend=self._network_backend,
                )
            from .http_proxy import AsyncTunnelHTTPConnection

            return AsyncTunnelHTTPConnection(
                proxy_origin=self._proxy.url.origin,
                proxy_headers=self._proxy_headers_for_identity(proxy_identity),
                proxy_identity=proxy_identity,
                connection_key=self._proxy_connection_key(origin, proxy_identity),
                proxy_ssl_context=self._proxy.ssl_context,
                remote_origin=origin,
                ssl_context=self._ssl_context,
                keepalive_expiry=self._keepalive_expiry,
                http1=self._http1,
                http2=self._http2,
                network_backend=self._network_backend,
            )

        return AsyncHTTPConnection(
            origin=origin,
            ssl_context=self._ssl_context,
            keepalive_expiry=self._keepalive_expiry,
            http1=self._http1,
            http2=self._http2,
            retries=self._retries,
            local_address=self._local_address,
            uds=self._uds,
            network_backend=self._network_backend,
            socket_options=self._socket_options,
        )

    def _proxy_configured(self) -> bool:
        return self._proxy is not None or getattr(self, "_proxy_url", None) is not None

    def _proxy_headers_for_identity(
        self, identity: ProxyIdentity | None
    ) -> list[tuple[bytes, bytes]] | None:
        if identity is None:
            return None if self._proxy is None else list(self._proxy.headers)

        base_headers = [] if self._proxy is None else list(self._proxy.headers)
        identity_names = {name.lower() for name, _ in identity.proxy_headers}
        base_headers = [
            (name, value)
            for name, value in base_headers
            if name.lower() not in identity_names
        ]
        return list(identity.proxy_headers) + base_headers

    def _proxy_connection_key(
        self, origin: Origin, identity: ProxyIdentity | None
    ) -> ProxyConnectionKey:
        proxy_origin = None if self._proxy is None else self._proxy.url.origin
        proxy_ssl_context = None if self._proxy is None else self._proxy.ssl_context
        return ProxyConnectionKey(
            proxy_origin=proxy_origin,
            target_origin=origin,
            scope_id=None if identity is None else identity.scope_id,
            ssl_context=self._ssl_context,
            proxy_ssl_context=proxy_ssl_context,
            credential_fingerprint=(
                None if identity is None else identity.credential_fingerprint
            ),
            http1=self._http1,
            http2=self._http2,
        )

    @staticmethod
    def _coerce_identity(value: typing.Any) -> ProxyIdentity | None:
        if value is None or isinstance(value, ProxyIdentity):
            return value
        if isinstance(value, typing.Mapping):
            return ProxyIdentity(**dict(value))
        if isinstance(value, tuple):
            if len(value) == 3:
                return ProxyIdentity(value[0], value[1], value[2])
            if len(value) == 2:
                return ProxyIdentity(value[0], value[1])
        if not isinstance(value, (str, bytes)) and not hasattr(value, "__len__"):
            scope_id = first_not_none(
                getattr(value, "scope_id", None),
                getattr(value, "scope", None),
                getattr(value, "id", None),
                getattr(value, "tenant_id", None),
            )
            credentials = first_not_none(
                getattr(value, "proxy_credentials", None),
                getattr(value, "credentials", None),
                getattr(value, "proxy_auth", None),
                getattr(value, "auth", None),
                getattr(value, "proxy_headers", None),
                getattr(value, "headers", None),
                getattr(value, "proxy_authorization", None),
                getattr(value, "authorization", None),
            )
            expires_at = first_not_none(
                getattr(value, "expires_at", None),
                getattr(value, "expiry", None),
                getattr(value, "expires", None),
                getattr(value, "expiration", None),
                getattr(value, "valid_until", None),
            )
            if scope_id is not None or credentials is not None:
                return ProxyIdentity(scope_id, credentials, expires_at)
        return ProxyIdentity(value)

    def _identity_from_extensions(self, request: Request) -> ProxyIdentity | None:
        extensions = request.extensions
        value = None
        for name in (
            "proxy_identity",
            "proxy_credentials",
            "proxy_auth",
            "proxy_credential",
        ):
            if name in extensions:
                value = extensions[name]
                break
        if value is None:
            return None

        if (
            name in ("proxy_auth", "auth")
            and isinstance(value, tuple)
            and len(value) == 2
            and all(isinstance(item, (bytes, str)) for item in value)
        ):
            identity: ProxyIdentity | None = ProxyIdentity(None, proxy_auth=value)
        else:
            identity = self._coerce_identity(value)
        if identity is not None and identity.scope_id is None:
            scope_id = first_not_none(
                extensions.get("proxy_scope_id"),
                extensions.get("scope_id"),
                extensions.get("tenant_id"),
                extensions.get("proxy_scope"),
            )
            if scope_id is not None:
                identity = ProxyIdentity(
                    scope_id=scope_id,
                    credentials=identity.credentials,
                    expires_at=identity.expires_at,
                    proxy_headers=identity.proxy_headers,
                )
        return identity

    async def select_proxy_identity(
        self, request: Request
    ) -> ProxyIdentity | typing.Any:
        """
        Select the proxy identity for a request.

        Callers may pass ``proxy_identity_callback`` or subclass and override
        this method (or ``get_proxy_identity``).
        """
        alternate = None
        for method_name in (
            "get_proxy_identity",
            "proxy_identity_for_request",
            "resolve_proxy_identity",
        ):
            method = getattr(self, method_name, None)
            base_method = getattr(AsyncConnectionPool, method_name, None)
            if method is not None and method != base_method:
                alternate = method
                break
        if alternate is not None:
            result = alternate(request)
            if inspect.isawaitable(result):
                result = await result
            return result
        return await self._resolve_proxy_identity(request)

    async def _resolve_proxy_identity(self, request: Request) -> ProxyIdentity | None:
        identity = self._identity_from_extensions(request)
        if identity is None and self._proxy_identity_callback is not None:
            result = self._proxy_identity_callback(request)
            if inspect.isawaitable(result):
                result = await result
            try:
                identity = self._coerce_identity(result)
            except (TypeError, ValueError) as exc:
                raise ProxyAuthError(
                    "Proxy identity callback returned an invalid identity."
                ) from exc
        if identity is None:
            identity = self._default_proxy_identity
        if identity is not None and identity.has_expired():
            raise ProxyAuthError(
                "The selected proxy identity has expired; request a new identity."
            )
        if identity is not None and not self._proxy_configured():
            raise ProxyAuthError("A proxy is required for a proxy identity.")
        return identity

    @property
    def connections(self) -> list[AsyncConnectionInterface]:
        """
        Return a list of the connections currently in the pool.

        For example:

        ```python
        >>> pool.connections
        [
            <AsyncHTTPConnection ['https://example.com:443', HTTP/1.1, ACTIVE, Request Count: 6]>,
            <AsyncHTTPConnection ['https://example.com:443', HTTP/1.1, IDLE, Request Count: 9]> ,
            <AsyncHTTPConnection ['http://example.com:80', HTTP/1.1, IDLE, Request Count: 1]>,
        ]
        ```
        """
        return list(self._connections)

    async def handle_async_request(self, request: Request) -> Response:
        """
        Send an HTTP request, and return an HTTP response.

        This is the core implementation that is called into by `.request()` or `.stream()`.
        """
        scheme = request.url.scheme.decode()
        if scheme == "":
            raise UnsupportedProtocol(
                "Request URL is missing an 'http://' or 'https://' protocol."
            )
        if scheme not in ("http", "https", "ws", "wss"):
            raise UnsupportedProtocol(
                f"Request URL has an unsupported protocol '{scheme}://'."
            )

        timeouts = request.extensions.get("timeout", {})
        timeout = timeouts.get("pool", None)

        selected_identity: typing.Any = self.select_proxy_identity(request)
        if inspect.isawaitable(selected_identity):
            resolved_identity: typing.Any = await selected_identity
        else:
            resolved_identity = selected_identity
        proxy_identity: ProxyIdentity | None = resolved_identity
        if not isinstance(proxy_identity, ProxyIdentity):
            proxy_identity = self._coerce_identity(proxy_identity)
        if proxy_identity is not None and proxy_identity.has_expired():
            raise ProxyAuthError(
                "The selected proxy identity has expired; request a new identity."
            )
        if proxy_identity is not None and not self._proxy_configured():
            raise ProxyAuthError("A proxy is required for a proxy identity.")

        with self._optional_thread_lock:
            # Add the incoming request to our request queue.
            pool_request = AsyncPoolRequest(request, proxy_identity=proxy_identity)
            self._requests.append(pool_request)

        try:
            while True:
                with self._optional_thread_lock:
                    # Assign incoming requests to available connections,
                    # closing or creating new connections as required.
                    closing = self._assign_requests_to_connections()
                await self._close_connections(closing)

                # Wait until this request has an assigned connection.
                connection = await pool_request.wait_for_connection(timeout=timeout)

                try:
                    # Send the request on the assigned connection.
                    response = await connection.handle_async_request(
                        pool_request.request
                    )
                except ConnectionNotAvailable:
                    # In some cases a connection may initially be available to
                    # handle a request, but then become unavailable.
                    #
                    # In this case we clear the connection and try again.
                    pool_request.clear_connection()
                else:
                    break  # pragma: nocover

        except BaseException as exc:
            with self._optional_thread_lock:
                # For any exception or cancellation we remove the request from
                # the queue, and then re-assign requests to connections.
                closing = self._remove_pool_request(pool_request)

            await self._close_connections(closing)
            raise exc from None

        if response.status == 407 and self._proxy_configured():
            # Quarantine rather than replay.  The response remains readable,
            # but its connection is closed when this pool request is returned.
            connection = pool_request.connection
            if connection is not None:
                setattr(connection, "proxy_auth_failed", True)
                response.extensions["proxy_auth_required"] = True

        # Return the response. Note that in this case we still have to manage
        # the point at which the response is closed.
        assert isinstance(response.stream, typing.AsyncIterable)
        return Response(
            status=response.status,
            headers=response.headers,
            content=PoolByteStream(
                stream=response.stream, pool_request=pool_request, pool=self
            ),
            extensions=response.extensions,
        )

    def _assign_requests_to_connections(self) -> list[AsyncConnectionInterface]:
        """
        Manage the state of the connection pool, assigning incoming
        requests to connections as available.

        Called whenever a new request is added or removed from the pool.

        Any closing connections are returned, allowing the I/O for closing
        those connections to be handled seperately.
        """
        closing_connections = []

        # First we handle cleaning up any connections that are closed,
        # have expired their keep-alive, or surplus idle connections.
        for connection in list(self._connections):
            if connection.is_closed():
                # log: "removing closed connection"
                self._connections.remove(connection)
            elif connection.has_expired() or (
                connection.is_idle() and self._identity_invalid(connection)
            ):
                # log: "closing expired connection"
                self._connections.remove(connection)
                closing_connections.append(connection)
            elif (
                connection.is_idle()
                and sum(connection.is_idle() for connection in self._connections)
                > self._max_keepalive_connections
            ):
                # log: "closing idle connection"
                self._connections.remove(connection)
                closing_connections.append(connection)

        # Assign queued requests to connections.
        queued_requests = [request for request in self._requests if request.is_queued()]
        for pool_request in queued_requests:
            origin = pool_request.request.url.origin
            proxy_identity = pool_request.proxy_identity
            available_connections = [
                connection
                for connection in self._connections
                if connection.can_handle_request(origin)
                and connection.is_available()
                and self._connection_matches_identity(connection, proxy_identity)
                and not self._identity_invalid(connection)
            ]
            idle_connections = [
                connection for connection in self._connections if connection.is_idle()
            ]

            # There are three cases for how we may be able to handle the request:
            #
            # 1. There is an existing connection that can handle the request.
            # 2. We can create a new connection to handle the request.
            # 3. We can close an idle connection and then create a new connection
            #    to handle the request.
            if available_connections:
                # log: "reusing existing connection"
                connection = available_connections[0]
                pool_request.assign_to_connection(connection)
            elif len(self._connections) < self._max_connections:
                # log: "creating new connection"
                connection = self.create_connection(
                    origin, proxy_identity=proxy_identity
                )
                self._connections.append(connection)
                pool_request.assign_to_connection(connection)
            elif idle_connections:
                # log: "closing idle connection"
                connection = idle_connections[0]
                self._connections.remove(connection)
                closing_connections.append(connection)
                # log: "creating new connection"
                connection = self.create_connection(
                    origin, proxy_identity=proxy_identity
                )
                self._connections.append(connection)
                pool_request.assign_to_connection(connection)

        return closing_connections

    def _remove_pool_request(
        self, pool_request: AsyncPoolRequest
    ) -> list[AsyncConnectionInterface]:
        closing_connections: list[AsyncConnectionInterface] = []
        try:
            self._requests.remove(pool_request)
        except ValueError:
            pass

        connection = pool_request.connection
        identity_mismatch = connection is not None and not (
            self._connection_matches_identity(connection, pool_request.proxy_identity)
        )
        identity_expired_while_idle = (
            connection is not None
            and connection.is_idle()
            and self._identity_invalid(connection)
        )
        if connection is not None and (
            identity_mismatch or identity_expired_while_idle
        ):
            if connection in self._connections:
                self._connections.remove(connection)
            closing_connections.append(connection)

        for connection in self._assign_requests_to_connections():
            if connection not in closing_connections:
                closing_connections.append(connection)
        return closing_connections

    def _connection_matches_identity(
        self,
        connection: AsyncConnectionInterface,
        identity: ProxyIdentity | None,
    ) -> bool:
        key = getattr(connection, "proxy_connection_key", None) or getattr(
            connection, "connection_key", None
        )
        if key is not None:
            expected_scope = None if identity is None else identity.scope_id
            if _scope_values_differ(getattr(key, "scope_id", None), expected_scope):
                return False
            fingerprint = getattr(key, "credential_fingerprint", None)
            if (
                identity is not None
                and fingerprint is not None
                and fingerprint != identity.credential_fingerprint
            ):
                return False
            return True

        connection_scope = getattr(connection, "proxy_scope", None)
        if connection_scope is not None or identity is not None:
            expected = None if identity is None else identity.scope_key
            return _scope_values_differ(connection_scope, expected) is False
        return True

    def _identity_invalid(self, connection: AsyncConnectionInterface) -> bool:
        if getattr(connection, "proxy_auth_failed", False):
            return True
        identity = getattr(connection, "proxy_identity", None)
        return identity is not None and identity.has_expired()

    async def _close_connections(self, closing: list[AsyncConnectionInterface]) -> None:
        # Close connections which have been removed from the pool.
        with AsyncShieldCancellation():
            for connection in closing:
                await connection.aclose()

    async def aclose(self) -> None:
        # Explicitly close the connection pool.
        # Clears all existing requests and connections.
        with self._optional_thread_lock:
            closing_connections = list(self._connections)
            self._connections = []
        await self._close_connections(closing_connections)

    async def __aenter__(self) -> AsyncConnectionPool:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None = None,
        exc_value: BaseException | None = None,
        traceback: types.TracebackType | None = None,
    ) -> None:
        await self.aclose()

    def __repr__(self) -> str:
        class_name = self.__class__.__name__
        with self._optional_thread_lock:
            request_is_queued = [request.is_queued() for request in self._requests]
            connection_is_idle = [
                connection.is_idle() for connection in self._connections
            ]

            num_active_requests = request_is_queued.count(False)
            num_queued_requests = request_is_queued.count(True)
            num_active_connections = connection_is_idle.count(False)
            num_idle_connections = connection_is_idle.count(True)

        requests_info = (
            f"Requests: {num_active_requests} active, {num_queued_requests} queued"
        )
        connection_info = (
            f"Connections: {num_active_connections} active, {num_idle_connections} idle"
        )

        return f"<{class_name} [{requests_info} | {connection_info}]>"


class PoolByteStream:
    def __init__(
        self,
        stream: typing.AsyncIterable[bytes],
        pool_request: AsyncPoolRequest,
        pool: AsyncConnectionPool,
    ) -> None:
        self._stream = stream
        self._pool_request = pool_request
        self._pool = pool
        self._closed = False

    async def __aiter__(self) -> typing.AsyncIterator[bytes]:
        try:
            async for part in self._stream:
                yield part
        except BaseException as exc:
            await self.aclose()
            raise exc from None

    async def aclose(self) -> None:
        if not self._closed:
            self._closed = True
            with AsyncShieldCancellation():
                if hasattr(self._stream, "aclose"):
                    await self._stream.aclose()

            with self._pool._optional_thread_lock:
                closing = self._pool._remove_pool_request(self._pool_request)

            await self._pool._close_connections(closing)
