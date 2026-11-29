#!/usr/bin/env python3 -I
"""tests/real/production/_torch_writer.py -- writes synthetic PyTorch checkpoints without PyTorch (TEST TOOLING).

Purpose: the S2 sandbox converter tests (mock audit MA-10) need checkpoints with known values, sharded checkpoints,
strided (transposed) tensors and hostile pickles. PyTorch is not installed in the test machines, so this module writes
both `torch.save` layouts by hand with the standard library:
  * zip (PyTorch >= 1.6): `archive/data.pkl` + `archive/data/<key>` raw storages + `archive/version`.
  * legacy (< 1.6): magic / protocol / sys-info pickles, the state-dict pickle, the storage-key list, then each
    storage as an 8-byte little-endian element count followed by its raw bytes.
Inputs: tensors given as (name, fmt, values, size, stride, offset, key) tuples by the caller. Output: bytes on disk.
Trust boundary: none crossed. NOTHING is ever unpickled here (CWE-502): `pickle` is used only to WRITE, and the
`torch` names it records are placeholder objects registered under `torch` / `torch._utils` in `sys.modules` for the
duration of one dump, then removed. The hostile entries (`os.system`) are serialised as references only; the test
asserts that the converter never runs them.
Dependencies: Python standard library (pickle, struct, zipfile).
"""
import collections, io, os, pickle, struct, sys, types, zipfile

LEGACY_MAGIC = 0x1950a86a20f9469cfc6c
STORAGE = {"f": "FloatStorage", "e": "HalfStorage", "q": "LongStorage", "B": "ByteStorage", "d": "DoubleStorage"}


class _Fakes:
    """Registers placeholder `torch` modules so pickle can record `torch._utils._rebuild_tensor_v2` and the storage
    classes by name. They are never called; pickle only checks that the names resolve."""

    def __enter__(self):
        self.saved = {k: sys.modules.get(k) for k in ("torch", "torch._utils")}
        torch, utils = types.ModuleType("torch"), types.ModuleType("torch._utils")

        def _rebuild_tensor_v2(*_a):  # pragma: no cover - placeholder, never called
            raise RuntimeError("placeholder")

        _rebuild_tensor_v2.__module__, _rebuild_tensor_v2.__qualname__ = "torch._utils", "_rebuild_tensor_v2"
        utils._rebuild_tensor_v2 = _rebuild_tensor_v2
        torch._utils = utils
        self.cls = {}
        for code, name in STORAGE.items():
            c = type(name, (), {"__module__": "torch"})
            setattr(torch, name, c)
            self.cls[code] = c
        sys.modules["torch"], sys.modules["torch._utils"] = torch, utils
        self.rebuild = _rebuild_tensor_v2
        return self

    def __exit__(self, *a):
        for k, v in self.saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


class _StorageRef:
    def __init__(self, key, cls, numel):
        self.key, self.cls, self.numel = key, cls, numel


class _Tensor:
    def __init__(self, fk, ref, offset, size, stride):
        self.fk, self.ref, self.offset, self.size, self.stride = fk, ref, offset, size, stride

    def __reduce__(self):
        return (self.fk.rebuild, (self.ref, self.offset, tuple(self.size), tuple(self.stride), False,
                                  collections.OrderedDict()))


class Evil:
    """A hostile entry: `os.system(cmd)` recorded as a pickle REDUCE. Never unpickled by this module."""

    def __init__(self, cmd):
        self.cmd = cmd

    def __reduce__(self):
        return (os.system, (self.cmd,))


def contiguous_stride(size):
    out, acc = [], 1
    for d in reversed(size):
        out.append(acc)
        acc *= d
    return list(reversed(out))


def _build(tensors, extra):
    """tensors: list of dicts {name, fmt, values (storage), size, stride?, offset?, key?}. Returns (state, storages)."""
    fk = _Fakes().__enter__()
    try:
        storages, state, refs = {}, collections.OrderedDict(), {}
        for i, t in enumerate(tensors):
            key = t.get("key", str(i))
            if key not in storages:
                storages[key] = (t["fmt"], struct.pack("<%d%s" % (len(t["values"]), t["fmt"]), *t["values"]))
                refs[key] = _StorageRef(key, fk.cls[t["fmt"]], len(t["values"]))
            size = t["size"]
            state[t["name"]] = _Tensor(fk, refs[key], t.get("offset", 0), size, t.get("stride", contiguous_stride(size)))
        for k, v in (extra or {}).items():
            state[k] = v
        return fk, state, storages
    except Exception:
        fk.__exit__()
        raise


class _P(pickle.Pickler):
    def persistent_id(self, obj):
        if isinstance(obj, _StorageRef):
            return ("storage", obj.cls, obj.key, "cpu", obj.numel)
        return None


def _dump(obj):
    b = io.BytesIO()
    _P(b, protocol=2).dump(obj)
    return b.getvalue()


def write_zip(path, tensors, extra=None, wrap=None):
    """Writes a zip-layout checkpoint. `wrap` puts the state dict under that key (training checkpoints)."""
    fk, state, storages = _build(tensors, extra)
    try:
        data = _dump({wrap: state} if wrap else state)
    finally:
        fk.__exit__()
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        z.writestr("archive/data.pkl", data)
        z.writestr("archive/version", "3\n")
        for key, (_fmt, raw) in storages.items():
            z.writestr(f"archive/data/{key}", raw)


def write_legacy(path, tensors, extra=None, little_endian=True, truncate=0):
    """Writes a legacy-layout checkpoint. `truncate` drops that many bytes from the end (a damaged file)."""
    fk, state, storages = _build(tensors, extra)
    try:
        main = _dump(state)
    finally:
        fk.__exit__()
    out = io.BytesIO()
    out.write(pickle.dumps(LEGACY_MAGIC, protocol=2))
    out.write(pickle.dumps(1001, protocol=2))
    out.write(pickle.dumps({"protocol_version": 1001, "little_endian": little_endian,
                            "type_sizes": {"short": 2, "int": 4, "long": 4}}, protocol=2))
    out.write(main)
    keys = sorted(storages)
    out.write(pickle.dumps(keys, protocol=2))
    for k in keys:
        fmt, raw = storages[k]
        out.write(struct.pack("<q", len(raw) // struct.calcsize(fmt)))
        out.write(raw)
    data = out.getvalue()
    with open(path, "wb") as f:
        f.write(data[: len(data) - truncate] if truncate else data)
