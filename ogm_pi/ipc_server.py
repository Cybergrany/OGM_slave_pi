"""IPC server exposing register/GPIO access over a Unix domain socket (NDJSON)."""

from __future__ import annotations

import json
import logging
import os
import queue
import select
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, Iterable, Optional, Set

from .gpio import GpioAdapter
from .gpio_claims import GpioClaimRegistry
from .pin_resolver import HandleInfo, PinResolver
from .pinmap import PinMap, PinRecord
from .store import RegisterStore

LOGGER = logging.getLogger(__name__)

DEFAULT_SUBSCRIBE_TYPES = {"coils", "holding_regs"}
SUPPORTED_TYPES = {"coils", "holding_regs"}

DEFAULT_SUBSCRIBE_EVENTS = {"change"}
SUPPORTED_EVENTS = {"change", "board_reset"}
DEFAULT_EVENT_LOG_MAX = 4096
DEFAULT_SUBSCRIBER_QUEUE_MAX = 256
PEER_APP_REQUEST_KEY = "_peer_app_name"


@dataclass(frozen=True)
class AppAccess:
    """Allowed IPC handles for one supervised app."""

    read_handles: Set[int]
    write_handles: Set[int]
    gpio_handles: Set[int]


class AppAccessPolicy:
    """Per-app IPC access map derived from app pin/gpio bindings."""

    def __init__(self, access_by_app: Dict[str, AppAccess]) -> None:
        self._access_by_app = dict(access_by_app)

    @classmethod
    def from_app_metas(cls, app_metas: Iterable[Dict[str, Any]]) -> "AppAccessPolicy":
        access_by_app: Dict[str, AppAccess] = {}
        for meta in app_metas:
            name = str(meta.get("name") or "").strip()
            if not name:
                continue
            read_handles: Set[int] = set()
            write_handles: Set[int] = set()
            for item in meta.get("pin_bindings") or []:
                if not isinstance(item, dict):
                    continue
                try:
                    handle = int(item.get("handle"))
                except (TypeError, ValueError):
                    continue
                access = str(item.get("access") or "read_write").strip().lower()
                if access in {"read", "read_write"}:
                    read_handles.add(handle)
                if access in {"write", "read_write"}:
                    write_handles.add(handle)
            gpio_handles: Set[int] = set()
            for item in meta.get("gpio_bindings") or []:
                if not isinstance(item, dict):
                    continue
                try:
                    gpio_handles.add(int(item.get("handle")))
                except (TypeError, ValueError):
                    continue
            access_by_app[name] = AppAccess(
                read_handles=read_handles,
                write_handles=write_handles,
                gpio_handles=gpio_handles,
            )
        return cls(access_by_app)

    def ensure_pin_access(self, app_name: str, handle: int, *, write: bool) -> None:
        access = self._access_by_app.get(app_name)
        if access is None:
            raise ValueError(f"App '{app_name}' has no IPC access policy")
        allowed = access.write_handles if write else access.read_handles
        action = "write" if write else "read"
        if int(handle) not in allowed:
            raise ValueError(f"App '{app_name}' is not allowed to {action} pin handle {handle}")

    def ensure_gpio_access(self, app_name: str, handle: int) -> None:
        access = self._access_by_app.get(app_name)
        if access is None:
            raise ValueError(f"App '{app_name}' has no IPC access policy")
        if int(handle) not in access.gpio_handles:
            raise ValueError(f"App '{app_name}' is not allowed to access GPIO handle {handle}")


@dataclass
class Subscriber:
    """Subscription state for a single client connection."""

    conn: socket.socket
    events: Set[str]
    types: Set[str]
    names: Optional[Set[str]]
    queue: "queue.Queue[Dict[str, Any]]"
    dropped: int = 0
    closed: bool = False

    def matches(self, event: Dict[str, Any]) -> bool:
        """Return True if this subscriber should receive the event."""
        event_name = str(event.get("event") or "")
        if event_name not in self.events:
            return False

        if event_name == "board_reset":
            return True

        if event_name != "change":
            return False

        event_types = set(event.get("types") or [])
        if not event_types.intersection(self.types):
            return False

        name = event.get("name")
        if self.names is not None and name not in self.names:
            return False
        return True

    def enqueue(self, event: Dict[str, Any]) -> bool:
        """Queue an event for delivery; return False when overflow closes it."""
        if self.closed:
            return False
        try:
            self.queue.put_nowait(event)
            return True
        except queue.Full:
            try:
                self.queue.get_nowait()
                self.dropped += 1
            except queue.Empty:
                pass
            self.closed = True
            overflow = {
                "event": "subscription_error",
                "error": "queue_overflow",
                "message": "subscriber queue overflow; event stream is no longer lossless",
                "dropped": self.dropped,
                "overflow_at_ipc_seq": event.get("ipc_seq"),
                "overflow_event": event.get("event"),
                "overflow_name": event.get("name"),
            }
            try:
                self.queue.put_nowait(overflow)
            except queue.Full:
                pass
            return False


class IPCServer:
    """Line-delimited JSON IPC server for local clients."""

    def __init__(
        self,
        store: RegisterStore,
        pinmap: PinMap,
        socket_path: str,
        *,
        resolver: Optional[PinResolver] = None,
        gpio: Optional[GpioAdapter] = None,
        gpio_claims: Optional[GpioClaimRegistry] = None,
        app_reload_cb: Optional[Callable[[Optional[str]], Dict[str, Any]]] = None,
        app_identity_cb: Optional[Callable[[int], Optional[str]]] = None,
        app_access_policy: Optional[AppAccessPolicy] = None,
        event_log_max: int = DEFAULT_EVENT_LOG_MAX,
        subscriber_queue_max: int = DEFAULT_SUBSCRIBER_QUEUE_MAX,
    ) -> None:
        self._store = store
        self._pinmap = pinmap
        self._socket_path = socket_path
        self._resolver = resolver or PinResolver(pinmap)
        self._gpio = gpio
        self._gpio_claims = gpio_claims
        self._local_input_reader: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None
        self._app_reload_cb = app_reload_cb
        self._app_identity_cb = app_identity_cb
        self._app_access_policy = app_access_policy
        self._event_log_max = max(int(event_log_max), 1)
        self._subscriber_queue_max = max(int(subscriber_queue_max), 1)

        self._sock: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self._subscribers: list[Subscriber] = []
        self._sub_lock = threading.Lock()
        self._last_seq_by_pin: Dict[str, int] = {}
        self._last_ipc_seq_by_pin: Dict[str, int] = {}
        self._ipc_seq = 0
        self._event_log: Deque[Dict[str, Any]] = deque(maxlen=self._event_log_max)
        self._evicted_reset_seq = 0
        self._evicted_changes: Dict[tuple[Optional[str], str], int] = {}
        self._startup_error: Optional[str] = None
        self._startup_error_lock = threading.Lock()

    def set_local_input_reader(self, reader: Callable[[str], Optional[Dict[str, Any]]]) -> None:
        self._local_input_reader = reader

    def set_app_reload_handler(self, callback: Optional[Callable[[Optional[str]], Dict[str, Any]]]) -> None:
        self._app_reload_cb = callback

    def set_app_identity_resolver(self, callback: Optional[Callable[[int], Optional[str]]]) -> None:
        self._app_identity_cb = callback

    def set_app_access_policy(self, policy: Optional[AppAccessPolicy]) -> None:
        self._app_access_policy = policy

    def consume_startup_error(self) -> Optional[str]:
        """Return and clear the last fatal startup error, if present."""
        with self._startup_error_lock:
            error = self._startup_error
            self._startup_error = None
            return error

    def serve_forever(self) -> None:
        """Start accepting connections and processing JSON requests."""
        self._stop_event.clear()
        try:
            self._sock = self._get_listening_socket()
        except Exception as exc:
            with self._startup_error_lock:
                self._startup_error = str(exc)
            LOGGER.exception("IPC startup failed")
            return
        with self._startup_error_lock:
            self._startup_error = None
        self._sock.settimeout(1.0)
        LOGGER.info("IPC listening on %s", self._socket_path)

        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except BlockingIOError:
                time.sleep(0.05)
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                LOGGER.exception("IPC accept failed; retrying")
                time.sleep(0.1)
                continue
            thread = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            thread.start()

    def stop(self) -> None:
        """Stop accepting new connections and close the listening socket."""
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass

    def publish_events(self, events: Iterable[Dict[str, Any]]) -> None:
        """Publish events to any matching subscribers."""
        # Always acquire the store transaction before the subscriber lock.
        with self._store.transaction, self._sub_lock:
            for raw_event in events:
                event = dict(raw_event)
                self._ipc_seq += 1
                event["ipc_seq"] = self._ipc_seq
                event.setdefault("ts_ms", int(time.time() * 1000))
                name = event.get("name")
                if name in self._pinmap.pins_by_name and event.get("event") == "change":
                    pin_name = str(name)
                    self._last_ipc_seq_by_pin[pin_name] = self._ipc_seq
                    source_seq = event.get("seq")
                    if isinstance(source_seq, int):
                        self._last_seq_by_pin[pin_name] = source_seq
                    else:
                        self._last_seq_by_pin[pin_name] = max(
                            self._last_seq_by_pin.get(pin_name, 0),
                            self._ipc_seq,
                        )
                if len(self._event_log) == self._event_log_max:
                    self._record_eviction(self._event_log[0])
                self._event_log.append(event)

                overflowed: list[Subscriber] = []
                for sub in list(self._subscribers):
                    if not sub.matches(event):
                        continue
                    if not sub.enqueue(event):
                        overflowed.append(sub)
                for sub in overflowed:
                    if sub in self._subscribers:
                        self._subscribers.remove(sub)
                    LOGGER.error(
                        "IPC subscriber queue overflow; closing subscription "
                        "events=%s types=%s names=%s at ipc_seq=%s event=%s name=%s dropped=%s",
                        sorted(sub.events),
                        sorted(sub.types),
                        sorted(sub.names) if sub.names else None,
                        event.get("ipc_seq"),
                        event.get("event"),
                        event.get("name"),
                        sub.dropped,
                    )

    def _record_eviction(self, event: Dict[str, Any]) -> None:
        seq = event["ipc_seq"]
        if event.get("event") == "board_reset":
            self._evicted_reset_seq = seq
        elif event.get("event") == "change":
            name = event.get("name")
            # Production changes name a configured pin. One fallback bucket per
            # type bounds the index even if an event source supplies other names.
            pin = name if name in self._pinmap.pins_by_name else None
            for kind in event.get("types") or ():
                if kind in SUPPORTED_TYPES:
                    self._evicted_changes[(pin, kind)] = seq

    def _lost_matching_event(self, subscriber: Subscriber, since: int) -> bool:
        if "board_reset" in subscriber.events and self._evicted_reset_seq > since:
            return True
        if "change" not in subscriber.events:
            return False
        names = None if subscriber.names is None else {
            name if name in self._pinmap.pins_by_name else None for name in subscriber.names
        }
        return any(seq > since and kind in subscriber.types and (names is None or pin in names)
                   for (pin, kind), seq in self._evicted_changes.items())

    def _handle_client(self, conn: socket.socket) -> None:
        """Handle a single client connection (one request per line)."""
        peer_app_name = self._peer_app_name(conn)
        with conn, conn.makefile("rb") as fileobj:
            for raw in fileobj:
                line = raw.strip()
                if not line:
                    continue
                request = self._decode_request(line)
                if request is None:
                    conn.sendall(json.dumps({"ok": False, "error": "Invalid JSON"}).encode("utf-8") + b"\n")
                    continue
                if peer_app_name:
                    request[PEER_APP_REQUEST_KEY] = peer_app_name
                if request.get("cmd") == "subscribe":
                    self._handle_subscribe(conn, request)
                    return
                response = self._handle_request(request)
                conn.sendall(json.dumps(response).encode("utf-8") + b"\n")

    def _handle_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Dispatch request/response commands."""
        request_id = request.get("id")
        cmd = request.get("cmd")
        if not cmd:
            return self._error("Missing cmd", request_id)

        try:
            if cmd == "list":
                return self._ok(self._list_pins(), request_id)
            if cmd == "schema":
                return self._ok(self._pinmap.raw, request_id)
            if cmd == "get":
                return self._ok(self._get_pin(request.get("name"), request.get("since"), request=request), request_id)
            if cmd == "set":
                return self._ok(self._set_pin(request.get("name"), request.get("values"), request=request), request_id)
            if cmd == "resolve":
                return self._ok(self._resolve_handles(request.get("names"), request=request), request_id)
            if cmd == "get_many":
                return self._ok(self._get_many(request.get("handles"), request=request), request_id)
            if cmd == "set_many":
                return self._ok(self._set_many(request.get("writes"), request=request), request_id)
            if cmd == "gpio_read":
                return self._ok(self._gpio_read(request.get("handles"), request=request), request_id)
            if cmd == "gpio_write":
                return self._ok(self._gpio_write(request.get("writes"), request=request), request_id)
            if cmd == "app_reload":
                return self._ok(self._app_reload(request), request_id)
        except Exception as exc:
            LOGGER.exception("IPC request failed")
            return self._error(str(exc), request_id)

        return self._error(f"Unknown cmd {cmd}", request_id)

    def _handle_subscribe(self, conn: socket.socket, request: Dict[str, Any]) -> None:
        """Register a subscription and stream events until disconnect."""
        request_id = request.get("id")
        try:
            events = self._parse_events(request.get("events"))
            types = self._parse_types(request.get("types"))
            names = self._parse_names(request.get("names"))
            since_ipc_seq = self._parse_since_ipc_seq(request.get("since_ipc_seq"))
            self._ensure_app_subscribe_access(request, names)
        except ValueError as exc:
            conn.sendall(json.dumps(self._error(str(exc), request_id)).encode("utf-8") + b"\n")
            return

        subscriber = Subscriber(
            conn=conn,
            events=events,
            types=types,
            names=names,
            queue=queue.Queue(maxsize=self._subscriber_queue_max),
        )
        response = self._register_subscriber(subscriber, since_ipc_seq, request_id)
        try:
            conn.sendall(json.dumps(response).encode("utf-8") + b"\n")
            if not response["ok"]:
                return
            # A subscriber may half-close its request side and keep reading.
            # poll always reports a full hangup or error, even with no events requested.
            peer = select.poll()
            peer.register(conn, 0)
            while not self._stop_event.is_set():
                try:
                    event = subscriber.queue.get(timeout=1.0)
                except queue.Empty:
                    if subscriber.closed or peer.poll(0):
                        break
                    continue
                conn.sendall(json.dumps(event).encode("utf-8") + b"\n")
                if subscriber.closed:
                    break
        except OSError:
            pass
        finally:
            with self._sub_lock:
                if subscriber in self._subscribers:
                    self._subscribers.remove(subscriber)

    def _register_subscriber(self, subscriber: Subscriber, since_ipc_seq: Optional[int],
                             request_id: Any) -> Dict[str, Any]:
        """Check replay and attach to live events under one lock, before socket I/O."""
        with self._sub_lock:
            current_ipc_seq = self._ipc_seq
            replay_events: list[Dict[str, Any]] = []
            if since_ipc_seq is not None:
                oldest_ipc_seq = int(self._event_log[0]["ipc_seq"]) if self._event_log else current_ipc_seq + 1
                if since_ipc_seq > current_ipc_seq:
                    return self._error(
                        f"since_ipc_seq {since_ipc_seq} is ahead of current ipc_seq {current_ipc_seq}", request_id)
                if since_ipc_seq < oldest_ipc_seq - 1 and self._lost_matching_event(subscriber, since_ipc_seq):
                    response = self._error("replay_unavailable", request_id)
                    response.update(
                        {
                            "current_ipc_seq": current_ipc_seq,
                            "oldest_ipc_seq": oldest_ipc_seq,
                            "since_ipc_seq": since_ipc_seq,
                        }
                    )
                    return response
                replay_events = [
                    event
                    for event in self._event_log
                    if int(event.get("ipc_seq", 0)) > since_ipc_seq and subscriber.matches(event)
                ]
                if len(replay_events) > self._subscriber_queue_max:
                    response = self._error("replay_too_large", request_id)
                    response.update(
                        {
                            "current_ipc_seq": current_ipc_seq,
                            "since_ipc_seq": since_ipc_seq,
                            "replay_count": len(replay_events),
                            "queue_max": self._subscriber_queue_max,
                        }
                    )
                    return response

            self._subscribers.append(subscriber)
            for event in replay_events:
                subscriber.enqueue(event)

        ack = {
            "ok": True,
            "subscribed": True,
            "events": sorted(subscriber.events),
            "types": sorted(subscriber.types),
            "names": sorted(subscriber.names) if subscriber.names else None,
            "ipc_seq": current_ipc_seq,
            "since_ipc_seq": since_ipc_seq,
            "replayed": len(replay_events),
            "event_log_max": self._event_log_max,
            "queue_max": self._subscriber_queue_max,
            "overflow_policy": "disconnect",
        }
        if request_id is not None:
            ack["id"] = request_id
        return ack

    def _parse_events(self, raw: Any) -> Set[str]:
        """Parse subscribe event names."""
        if raw is None:
            return set(DEFAULT_SUBSCRIBE_EVENTS)
        if not isinstance(raw, list):
            raise ValueError("events must be a list")
        events = {str(e) for e in raw}
        invalid = events.difference(SUPPORTED_EVENTS)
        if invalid:
            raise ValueError(f"Unsupported events: {sorted(invalid)}")
        if not events:
            raise ValueError("events list cannot be empty")
        return events

    def _parse_types(self, raw: Any) -> Set[str]:
        """Parse subscription register types, defaulting to master-writable regs."""
        if raw is None:
            return set(DEFAULT_SUBSCRIBE_TYPES)
        if not isinstance(raw, list):
            raise ValueError("types must be a list")
        types = {str(t) for t in raw}
        invalid = types.difference(SUPPORTED_TYPES)
        if invalid:
            raise ValueError(f"Unsupported types: {sorted(invalid)}")
        return types

    @staticmethod
    def _parse_since_ipc_seq(raw: Any) -> Optional[int]:
        """Parse optional replay lower bound for the central IPC event stream."""
        if raw is None:
            return None
        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise ValueError("since_ipc_seq must be an integer")
        if value < 0:
            raise ValueError("since_ipc_seq must be >= 0")
        return value

    @staticmethod
    def _parse_names(raw: Any) -> Optional[Set[str]]:
        """Parse an optional list of pin names to filter on."""
        if raw is None:
            return None
        if not isinstance(raw, list):
            raise ValueError("names must be a list")
        return {str(n) for n in raw}

    def _list_pins(self) -> Dict[str, Any]:
        """Return a listing of all pins with metadata."""
        pins = []
        for pin in self._pinmap.pins:
            handle = self._resolver.handle_for_name(pin.name)
            pins.append(
                {
                    "handle": handle,
                    "name": pin.name,
                    "type": pin.type,
                    "pin": pin.pin,
                    "gpio_line": self._resolver.gpio_line_for_handle(handle),
                    "args": pin.args,
                    "coils": [pin.coils.start, pin.coils.count],
                    "discretes": [pin.discretes.start, pin.discretes.count],
                    "input_regs": [pin.input_regs.start, pin.input_regs.count],
                    "holding_regs": [pin.holding_regs.start, pin.holding_regs.count],
                }
            )
        return {"pins": pins}

    def _resolve_handles(self, raw_names: Any, *, request: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not isinstance(raw_names, list):
            raise ValueError("names must be a list")
        infos = self._resolver.resolve_names(raw_names)
        for info in infos:
            self._ensure_app_pin_access(request, info.handle, write=False)
        return {"handles": [self._handle_info_to_dict(info) for info in infos]}

    def _get_many(self, raw_handles: Any, *, request: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not isinstance(raw_handles, list):
            raise ValueError("handles must be a list")
        read_input = self._local_input_reader if request and request.get("include_local_inputs") is True else None
        with self._store.transaction:
            items = []
            for raw in raw_handles:
                handle = self._coerce_handle(raw)
                self._ensure_app_pin_access(request, handle, write=False)
                pin = self._resolver.pin_for_handle(handle)
                item = {"handle": handle, "name": pin.name, "values": self._store.get_pin(pin)}
                if read_input is not None and pin.type == "INPUT_DIGITAL":
                    sample = read_input(pin.name)
                    if sample is not None:
                        item["local_input"] = sample
                items.append(item)
            return {"items": items, "ipc_seq": self._ipc_seq}

    def _set_many(self, raw_writes: Any, *, request: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not isinstance(raw_writes, list):
            raise ValueError("writes must be a list")
        with self._store.event_writer, self._store.transaction:
            items = []
            for entry in raw_writes:
                if not isinstance(entry, dict):
                    raise ValueError("each write entry must be an object")
                handle = self._coerce_handle(entry.get("handle"))
                self._ensure_app_pin_access(request, handle, write=True)
                values = entry.get("values")
                if not isinstance(values, dict):
                    raise ValueError("write values must be an object of register arrays")
                pin = self._resolver.pin_for_handle(handle)
                updated = self._write_pin(pin, values)
                items.append({"handle": handle, "name": pin.name, "values": updated})
            return {"items": items, "ipc_seq": self._ipc_seq}

    def _gpio_read(self, raw_handles: Any, *, request: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self._gpio is None:
            raise ValueError("GPIO is not available")
        if not isinstance(raw_handles, list):
            raise ValueError("handles must be a list")
        items = []
        for raw in raw_handles:
            handle = self._coerce_handle(raw)
            pin = self._resolver.pin_for_handle(handle)
            line = self._resolver.gpio_line_for_handle(handle)
            if line is None:
                raise ValueError(f"Pin {pin.name} does not map to a GPIO line")
            self._ensure_app_gpio_access(request, handle, line)
            items.append({"handle": handle, "name": pin.name, "line": line, "value": int(self._gpio.read(line))})
        return {"items": items}

    def _gpio_write(self, raw_writes: Any, *, request: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self._gpio is None:
            raise ValueError("GPIO is not available")
        if not isinstance(raw_writes, list):
            raise ValueError("writes must be a list")

        items = []
        for entry in raw_writes:
            if not isinstance(entry, dict):
                raise ValueError("each write entry must be an object")
            handle = self._coerce_handle(entry.get("handle"))
            value = self._coerce_gpio_value(entry.get("value"))
            pin = self._resolver.pin_for_handle(handle)
            line = self._resolver.gpio_line_for_handle(handle)
            if line is None:
                raise ValueError(f"Pin {pin.name} does not map to a GPIO line")
            self._ensure_app_gpio_access(request, handle, line)
            self._gpio.write(line, value)
            items.append({"handle": handle, "name": pin.name, "line": line, "value": 1 if value else 0})
        return {"items": items}

    def _app_reload(self, request: Dict[str, Any]) -> Dict[str, Any]:
        if self._app_reload_cb is None:
            raise ValueError("App reload is not configured")
        app_name = request.get("name")
        if app_name is None:
            app_name = request.get("app_name")
        result = self._app_reload_cb(str(app_name) if app_name is not None else None)
        if isinstance(result, dict):
            return {"app": result}
        return {"app": {"result": result}}

    def _peer_app_name(self, conn: socket.socket) -> Optional[str]:
        if self._app_identity_cb is None:
            return None
        pid = self._peer_pid(conn)
        if pid is None:
            return None
        try:
            return self._app_identity_cb(pid)
        except Exception as exc:
            LOGGER.debug("IPC peer app identity lookup failed for pid=%s: %s", pid, exc)
            return None

    @staticmethod
    def _peer_pid(conn: socket.socket) -> Optional[int]:
        try:
            raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, _uid, _gid = struct.unpack("3i", raw)
            return int(pid)
        except Exception:
            return None

    @staticmethod
    def _request_app_name(request: Optional[Dict[str, Any]]) -> Optional[str]:
        if not isinstance(request, dict):
            return None
        raw = request.get(PEER_APP_REQUEST_KEY)
        if raw is None:
            return None
        value = str(raw).strip()
        return value or None

    def _ensure_app_pin_access(
        self,
        request: Optional[Dict[str, Any]],
        handle: int,
        *,
        write: bool,
    ) -> None:
        app_name = self._request_app_name(request)
        if app_name is None:
            return
        if self._app_access_policy is None:
            raise ValueError(f"App '{app_name}' has no IPC access policy")
        self._app_access_policy.ensure_pin_access(app_name, int(handle), write=write)

    def _ensure_app_subscribe_access(self, request: Dict[str, Any], names: Optional[Set[str]]) -> None:
        app_name = self._request_app_name(request)
        if app_name is None:
            return
        if names is None:
            raise ValueError(f"App '{app_name}' subscriptions must specify bound pin names")
        for name in names:
            handle = self._resolver.handle_for_name(name)
            self._ensure_app_pin_access(request, handle, write=False)

    def _ensure_app_gpio_access(
        self,
        request: Optional[Dict[str, Any]],
        handle: int,
        line: int,
    ) -> None:
        app_name = self._request_app_name(request)
        if app_name is not None:
            if self._app_access_policy is None:
                raise ValueError(f"App '{app_name}' has no IPC access policy")
            self._app_access_policy.ensure_gpio_access(app_name, int(handle))
            if self._gpio_claims is not None:
                owner = self._gpio_claims.owner_for_line(line)
                expected_owner = f"app:{app_name}"
                if owner != expected_owner:
                    raise ValueError(f"GPIO line {line} is claimed by {owner or 'nobody'}, not {expected_owner}")
            return
        self._ensure_any_app_claimed(line)

    def _ensure_any_app_claimed(self, line: int) -> None:
        if self._gpio_claims is None:
            return
        owner = self._gpio_claims.owner_for_line(line)
        if owner is None or not owner.startswith("app:"):
            raise ValueError(f"GPIO line {line} is not app-claimed")

    def _get_pin(self, name: Any, since: Any = None, *, request: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Return register values for a named pin."""
        if not name:
            raise ValueError("Missing pin name")
        with self._store.transaction:
            pin = self._pinmap.find_pin(str(name))
            self._ensure_app_pin_access(request, self._resolver.handle_for_name(pin.name), write=False)
            payload = {"name": pin.name, "values": self._store.get_pin(pin), "ipc_seq": self._ipc_seq}
            if since is not None:
                try:
                    since_val = int(since)
                except (TypeError, ValueError):
                    raise ValueError("since must be an integer")
                last_seq = self._last_seq_by_pin.get(pin.name, 0)
                last_ipc_seq = self._last_ipc_seq_by_pin.get(pin.name, 0)
                payload["changed"] = last_seq > since_val
                payload["last_seq"] = last_seq
                payload["last_ipc_seq"] = last_ipc_seq
            return payload

    def _set_pin(self, name: Any, values: Any, *, request: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Set register values for a named pin."""
        if not name:
            raise ValueError("Missing pin name")
        if not isinstance(values, dict):
            raise ValueError("values must be an object of register arrays")
        with self._store.event_writer, self._store.transaction:
            pin = self._pinmap.find_pin(str(name))
            self._ensure_app_pin_access(request, self._resolver.handle_for_name(pin.name), write=True)
            updated = self._write_pin(pin, values)
            return {"name": pin.name, "values": updated, "ipc_seq": self._ipc_seq}

    def _write_pin(self, pin: PinRecord, values: Dict[str, Any]) -> Dict[str, list[int]]:
        """Publish every applied change while the caller owns the write transaction."""
        before = self._store.get_pin(pin)
        updated = None
        try:
            updated = self._store.set_pin(pin, values)
            return updated
        finally:
            # Existing writes can partially apply before a later span or batch
            # entry fails validation. Those changes still belong in the stream.
            if updated is None:
                updated = self._store.get_pin(pin)
            events = self._change_events_from_pin_delta(pin.name, before, updated, source="ipc")
            if events:
                self.publish_events(events)

    def _change_events_from_pin_delta(
        self,
        name: str,
        before: Dict[str, list[int]],
        after: Dict[str, list[int]],
        *,
        source: str,
    ) -> list[Dict[str, Any]]:
        """Build IPC change events from before/after pin values."""
        changed_offsets: Dict[str, list[int]] = {}
        event_values: Dict[str, list[int]] = {}
        for reg_name in sorted(SUPPORTED_TYPES):
            old_values = before.get(reg_name)
            new_values = after.get(reg_name)
            if not isinstance(old_values, list) or not isinstance(new_values, list):
                continue
            offsets = [
                idx
                for idx, (old_value, new_value) in enumerate(zip(old_values, new_values))
                if int(old_value) != int(new_value)
            ]
            if not offsets:
                continue
            changed_offsets[reg_name] = offsets
            event_values[reg_name] = list(new_values)
        if not changed_offsets:
            return []
        return [
            {
                "event": "change",
                "source": source,
                "name": name,
                "types": sorted(changed_offsets),
                "changed_offsets": changed_offsets,
                "values": event_values,
            }
        ]

    @staticmethod
    def _handle_info_to_dict(info: HandleInfo) -> Dict[str, Any]:
        return {
            "handle": info.handle,
            "name": info.name,
            "type": info.type,
            "pin": info.pin,
            "gpio_line": info.gpio_line,
            "args": info.args,
            "coils": info.coils,
            "discretes": info.discretes,
            "input_regs": info.input_regs,
            "holding_regs": info.holding_regs,
        }

    @staticmethod
    def _coerce_handle(raw: Any) -> int:
        try:
            handle = int(raw)
        except (TypeError, ValueError):
            raise ValueError(f"Invalid handle {raw}")
        if handle <= 0:
            raise ValueError("handle must be > 0")
        return handle

    @staticmethod
    def _coerce_gpio_value(raw: Any) -> bool:
        if isinstance(raw, bool):
            return raw
        if isinstance(raw, (int, float)):
            return bool(int(raw))
        if isinstance(raw, str):
            normalized = raw.strip().lower()
            if normalized in {"1", "true", "on", "yes", "y"}:
                return True
            if normalized in {"0", "false", "off", "no", "n"}:
                return False
        raise ValueError(f"Invalid GPIO value {raw}")

    @staticmethod
    def _ok(payload: Dict[str, Any], request_id: Any) -> Dict[str, Any]:
        """Wrap a success payload with ok/id metadata."""
        resp = {"ok": True}
        if request_id is not None:
            resp["id"] = request_id
        resp.update(payload)
        return resp

    @staticmethod
    def _error(message: str, request_id: Any) -> Dict[str, Any]:
        """Wrap an error payload with ok/id metadata."""
        resp = {"ok": False, "error": message}
        if request_id is not None:
            resp["id"] = request_id
        return resp

    @staticmethod
    def _decode_request(line: bytes) -> Optional[Dict[str, Any]]:
        """Decode a request line into JSON (returns None on failure)."""
        try:
            return json.loads(line.decode("utf-8"))
        except json.JSONDecodeError:
            return None

    def _get_listening_socket(self) -> socket.socket:
        """Create or reuse a listening socket (systemd socket activation supported)."""
        sock = systemd_listen_socket()
        if sock is not None:
            LOGGER.info("IPC using systemd socket activation")
            return sock

        if os.path.exists(self._socket_path):
            os.unlink(self._socket_path)

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(self._socket_path)
        sock.listen(5)
        LOGGER.info("IPC bound local socket path %s", self._socket_path)
        return sock


def systemd_listen_socket() -> Optional[socket.socket]:
    """Return a socket from systemd activation if present, else None."""
    listen_pid = os.environ.get("LISTEN_PID")
    listen_fds = int(os.environ.get("LISTEN_FDS", "0"))
    if not listen_pid or int(listen_pid) != os.getpid() or listen_fds < 1:
        return None
    return socket.socket(fileno=3)
