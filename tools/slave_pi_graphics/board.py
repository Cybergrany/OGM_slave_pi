"""In-process scalar app bindings backed by the Pi register store."""

from pathlib import Path

from ogm_pi.pin_resolver import PinResolver
from ogm_pi.pinmap import PinMap, PinRecord, RegSpan
from ogm_pi.store import RegisterStore


TABLES = ("coils", "discretes", "holding_regs", "input_regs")


def manifest_layout(names, tables):
    """Allocate local slots when a deployment pinmap was not supplied."""
    totals = dict.fromkeys(TABLES, 0)
    pins = []
    for name in names:
        if name not in tables:
            raise ValueError(f"Unknown preview pin {name!r}. Supply an exported --pinmap.")
        table = tables[name]
        spans = dict.fromkeys(TABLES, RegSpan(0, 0))
        spans[table] = RegSpan(totals[table], 1)
        totals[table] += 1
        pins.append(PinRecord(name=name, type="preview", pin=None, args=[], **spans))
    return PinMap({"totals": totals}, pins, {pin.name: pin for pin in pins})


class PreviewBoard:
    def __init__(self, manifest, tables, pinmap_path: Path | None):
        entries = manifest["pin_bindings"]
        names = [e if isinstance(e, str) else e["name"] for e in entries]
        layout = PinMap.load(pinmap_path) if pinmap_path else manifest_layout(names, tables)
        unavailable = {e["optional_group"] for e in entries if isinstance(e, dict)
                       and "optional_group" in e and e["name"] not in layout.pins_by_name}
        names = [name for name, entry in zip(names, entries)
                 if not (isinstance(entry, dict) and entry.get("optional_group") in unavailable)]
        self.label = str(layout.raw.get("label") or pinmap_path or "app manifest")
        self.resolver = PinResolver(layout)
        self.totals = layout.totals
        self.reset()
        self.handles = {}
        self.slots = {}
        for name in names:
            pin = layout.pins_by_name.get(name)
            if pin is None:
                raise ValueError(f"{self.label}: missing app binding {name!r}")
            table = tables.get(name)
            if table is None:
                occupied = [t for t in TABLES if getattr(pin, t).count]
                if len(occupied) != 1:
                    raise ValueError(f"{self.label}: expected a scalar binding for {name!r}")
                table = occupied[0]
            span = getattr(pin, table)
            if span.count != 1 or not 0 <= span.start < layout.totals.get(table, 0):
                raise ValueError(f"{self.label}: {name!r} requires one {table} register")
            self.handles[name] = self.resolver.handle_for_name(name)
            self.slots[name] = (table, span.start)

    def reset(self):
        self.store = RegisterStore(self.totals)

    def read(self, name):
        return self.store.read_register_index(*self.slots[name])

    def write(self, name, value):
        table, index = self.slots[name]
        self.store.write_register_index(table, index, value)

    def snapshot(self):
        return {name: self.read(name) for name in self.slots}

    def request(self, request, timeout_s=None):
        """The pizza app publishes its register defaults and telemetry with set_many."""
        if request["cmd"] != "set_many":
            raise ValueError(f"Unsupported preview IPC command: {request['cmd']}")
        updates = []
        for write in request["writes"]:
            pin = self.resolver.pin_for_handle(write["handle"])
            table, _ = self.slots[pin.name]
            values = write["values"]
            if set(values) != {table} or len(values[table]) != 1:
                raise ValueError(f"Unexpected write to {pin.name!r}: {values!r}")
            updates.append((pin.name, int(values[table][0])))
        for name, value in updates:
            self.write(name, value)
        return {"ok": True, "id": request["id"]}
