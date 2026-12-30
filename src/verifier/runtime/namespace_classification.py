"""Reasoned applicability without label-based escapes.

Terminology: Unicode Transformation Format, 8-bit (UTF-8).

Verifier Standard (VSTD) classification is an evidence ledger, not an oracle.
Source declarations impose requirements; source heuristics open questions.
Repository-authored refutations bind a documented interpretation to exact bytes,
but do not prove arbitrary program semantics or independent decision authority.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import hashlib
import sys
import os
import re
import stat
from typing import Any, Callable, Sequence

# ---------------------------------------------------------------------------
# Saved results (the fact store).  Agent update (Claude, 2026-12-27), not yet read by
# Tyler.  Kept in this module rather than a module of its own so that the source
# census and its reviewed ownership stay as they are; it is reached as ``fact_store``
# (this module).
#
# Saved results of pure verifier computations, reused only over byte-identical inputs.
#
# Agent update (Claude, 2026-12-27), not yet read by Tyler.  Speed only: nothing here
# decides a verdict.  A computation's saved result is handed back only when every input
# it depended on is unchanged now:
#
# - its explicit key, a JSON value the caller names;
# - the bytes of every source file whose code ran while it was computed (verifier code
#   and installed packages; the interpreter's own library is fixed by its version);
# - the value of every module-level or class-level datum that code could have read: each
#   global or class attribute of a module that ran, or of a module bound in one, whose
#   name the code that ran mentions;
# - the bytes of every file under the selected root it opened, and the names in every
#   directory there it listed;
# - every input an in-process cache handed it, as that cache noted it with ``note``.
#
# A value is compared by its content when it is plain data (strings, numbers, tuples,
# lists, sets, dicts, patterns, enum members, dataclass instances of these) and by its
# type otherwise.  A module's in-process cache is declared with ``cache_global`` and not
# compared: what it hands out is noted as an input instead.
#
# A computation that wrote a file, started a process, opened a socket, read a file
# outside the root that is not interpreter or package code, or ran while the code
# tracking was unavailable, is not saved.  Without ``VSTD_FACT_STORE`` nothing is saved
# or read.  The store must lie outside the selected root.
#
# An in-process cache that hands one computed value to many saved computations keeps,
# beside the value, what computing it depended on (``recording``), and hands that on
# with every later use (``replay``): a value computed for one object and reused for
# another still counts as an input of the second.
# ---------------------------------------------------------------------------

from contextlib import contextmanager
import dataclasses
import enum
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import sysconfig
import tempfile
import threading
from types import CodeType, ModuleType
from typing import Any, Callable, Iterator

STORE_ENVIRONMENT = "VSTD_FACT_STORE"
SCHEMA = "verifier-fact-store-4"
_TOOL = 4                          # a sys.monitoring tool id no standard tool claims
_PACKAGE = Path(__file__).resolve().parents[1]          # .../src/verifier
_RUNTIME = frozenset(Path(p).resolve() for p in {sys.prefix, sys.base_prefix, sys.exec_prefix})
_STDLIB = frozenset(Path(sysconfig.get_paths()[k]).resolve() for k in ("stdlib", "platstdlib"))
_IMPURE_EVENTS = frozenset({
    "os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.truncate", "os.chmod", "os.chown",
    "os.link", "os.symlink", "os.utime", "shutil.rmtree", "shutil.copyfile", "shutil.move",
    "subprocess.Popen", "os.system", "os.posix_spawn", "os.fork", "os.forkpty",
    "socket.connect", "socket.bind", "socket.sendto", "urllib.Request",
})
_CACHE_GLOBALS: set[tuple[str, str]] = set()
# namespace -> [reused, computed, saved]: how this process used the store (diagnostics only).
STATS: dict[str, list[int]] = {}


def cache_global(module: str, *names: str) -> None:
    """Declare module globals that are in-process caches, so their contents are not compared."""
    _CACHE_GLOBALS.update((module, name) for name in names)


class _Frame:
    """What one running computation has depended on so far.

    Only the innermost running frame records; a frame that ends hands its record to the
    one around it as a whole (``links``), so a value kept by an in-process cache passes its
    inputs on in constant time.  Paths are absolute; a frame with no root records for an
    in-process cache and is placed under a root only when a saved result is written.
    """
    __slots__ = ("root", "reads", "listings", "notes", "code", "inherited", "impure", "links", "unsaved",
                 "refs")

    def __init__(self, root: Path | None) -> None:
        self.root = root
        self.unsaved = False          # this result alone is not saved (see skip_save)
        self.reads: set[str] = set()
        self.listings: set[str] = set()
        self.notes: set[tuple[str, ...]] = set()
        self.code: set[CodeType] = set()
        self.inherited: dict[str, dict[str, str]] = {"files": {}, "data": {}}
        self.impure: str | None = None
        self.links: set["_Held"] = set()
        self.refs: set[tuple[str, str]] = set()      # saved results used whole: (root, entry path)


class _Held:
    """What computing one value depended on, kept beside the value."""
    __slots__ = ("reads", "listings", "notes", "code", "inherited", "impure", "links", "ref", "__weakref__")

    def __init__(self, frame: _Frame, ref: tuple[str, str] | None = None) -> None:
        self.ref = ref           # (root, saved entry): stands for that entry's inputs when saving
        self.reads = frozenset(frame.reads)
        self.listings = frozenset(frame.listings)
        self.notes = frozenset(frame.notes)
        self.code = frozenset(frame.code)
        self.inherited = {"files": dict(frame.inherited["files"]), "data": dict(frame.inherited["data"])}
        self.impure = frame.impure
        self.links = frozenset(frame.links)
        if ref is not None:
            self.reads = self.listings = self.notes = self.code = frozenset()
            self.inherited = {"files": {}, "data": {}}


_LOCAL = threading.local()
_HOOKED = False
_MONITORING = False


def _frames() -> list[_Frame]:
    frames = getattr(_LOCAL, "frames", None)
    if frames is None:
        frames = _LOCAL.frames = []
    return frames


def _top() -> _Frame | None:
    frames = getattr(_LOCAL, "frames", None)
    return frames[-1] if frames else None


def _outside(target: Path) -> bool:
    return not (target.is_relative_to(_PACKAGE) or any(target.is_relative_to(r) for r in _RUNTIME))


LABEL_PREFIX = "/<vstd-fact-store-label>/"


def label(name: str) -> str:
    """A file name for ``compile``/``ast.parse`` that names no file.

    A syntax error makes the interpreter open the file name it was given to quote the
    line, relative to the working folder when the name is relative.  A source parsed from
    bytes already read has no file to quote, so it is given this label instead, and the
    store does not count opening it as a read: the parse never depends on it.
    """
    return LABEL_PREFIX + name


_RESOLVED: dict[str, Path] = {}


def _runtime(target: Path) -> bool:
    return any(target.is_relative_to(r) for r in _RUNTIME)


def _audit(event: str, args: tuple[Any, ...]) -> None:
    if _top is None:                   # interpreter shutdown has cleared this module
        return
    frame = _top()
    if frame is None:
        return
    if event == "open":
        path, mode, flags = args[0], args[1], args[2]
        if isinstance(path, int) or path is None:
            return
        spelled = os.fsdecode(path)
        if spelled.startswith(LABEL_PREFIX):
            return
        try:
            target = _RESOLVED.get(spelled) if spelled.startswith("/") else None
            if target is None:
                target = Path(spelled).resolve()
                if spelled.startswith("/"):
                    _RESOLVED[spelled] = target
        except (OSError, ValueError, TypeError):
            frame.impure = frame.impure or "OPEN_UNRESOLVED"
            return
        if isinstance(mode, str):
            writes = any(flag in mode for flag in "wax+")
        else:
            writes = isinstance(flags, int) and bool(
                flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC))
        if writes:
            frame.impure = frame.impure or "WRITE:" + str(target)
        elif not _runtime(target):
            frame.reads.add(str(target))
    elif event in ("os.listdir", "os.scandir"):
        path = args[0] if args else None
        try:
            target = Path(os.fsdecode(path if path is not None else ".")).resolve()
        except (OSError, ValueError, TypeError):
            frame.impure = frame.impure or "LISTING_UNRESOLVED"
            return
        if not _runtime(target):
            frame.listings.add(str(target))
    elif event in _IMPURE_EVENTS or event.startswith(("os.exec", "os.spawn", "socket.")):
        frame.impure = frame.impure or "EFFECT:" + event


def _flattened(frame: _Frame) -> _Frame:
    """One frame holding everything ``frame`` and every record linked from it depended on."""
    out = _Frame(frame.root)
    pending: list[Any] = [frame]
    seen: set[int] = set()
    while pending:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        ref = getattr(item, "ref", None)
        if ref is not None and frame.root is not None and ref[0] == str(frame.root):
            out.refs.add(ref)
            out.impure = out.impure or item.impure
            continue
        out.refs |= getattr(item, "refs", set())
        out.reads |= item.reads
        out.listings |= item.listings
        out.notes |= item.notes
        out.code |= item.code
        out.inherited["files"].update(item.inherited["files"])
        out.inherited["data"].update(item.inherited["data"])
        out.impure = out.impure or item.impure
        pending.extend(item.links)
    return out


def _placed(frame: _Frame) -> tuple[list[str], list[str]] | None:
    """The flattened frame's reads and listings relative to its root, or None if one lies
    outside it.  A path in the verifier package or the interpreter is code, counted by the
    code key instead."""
    root = frame.root
    assert root is not None
    placed: list[set[str]] = [set(), set()]
    for slot, paths in enumerate((frame.reads, frame.listings)):
        for spelled in paths:
            target = Path(spelled)
            if target.is_relative_to(root):
                placed[slot].add(target.relative_to(root).as_posix())
            elif _outside(target):
                return None
    return sorted(placed[0]), sorted(placed[1])


def _started(code: CodeType, offset: int) -> Any:
    if _top is None:                   # interpreter shutdown has cleared this module
        return None
    frame = _top()
    if frame is not None:
        frame.code.add(code)
        if code.co_filename not in _SPACES:
            # The frame now starting runs ``code``: its globals are the namespace whose
            # data that code can name.  Read here once, so no module has to be looked up.
            started = sys._getframe(1)
            if started.f_code is code:
                _SPACES[code.co_filename] = started.f_globals
    # Each code object reports once; entering or resuming a frame re-arms every one of them.
    return sys.monitoring.DISABLE


def _install() -> bool:
    global _HOOKED, _MONITORING
    if threading.current_thread() is not threading.main_thread():
        return False
    if not _HOOKED:
        sys.addaudithook(_audit)
        _HOOKED = True
    if not _MONITORING:
        monitoring = getattr(sys, "monitoring", None)
        if monitoring is None or monitoring.get_tool(_TOOL) not in (None, "vstd-fact-store"):
            return False
        if monitoring.get_tool(_TOOL) is None:
            monitoring.use_tool_id(_TOOL, "vstd-fact-store")
        for event in (monitoring.events.PY_START, monitoring.events.PY_RESUME):
            monitoring.register_callback(_TOOL, event, _started)
        monitoring.set_events(_TOOL, monitoring.events.PY_START | monitoring.events.PY_RESUME)
        _MONITORING = True
    return True


def _push(frame: _Frame) -> None:
    _frames().append(frame)
    sys.monitoring.restart_events()


def _pop() -> _Held:
    frames = _frames()
    frame = frames.pop()
    held = _Held(frame)
    if frames:
        frames[-1].links.add(held)     # code the ended frame saw counts for the outer one through it
    return held


def skip_save() -> None:
    """Keep the result being computed now from being saved; its inputs still count for any
    enclosing computation."""
    frame = _top()
    if frame is not None and frame.root is not None:
        frame.unsaved = True


def note(*fact: str) -> None:
    """Record an input an in-process cache handed the running computation."""
    frame = _top()
    if frame is not None:
        frame.notes.add(tuple(fact))


def noted_reads(root: str | Path, paths: Iterator[str] | list[str] | set[str] | tuple[str, ...]) -> None:
    """Record files read earlier, whose content an in-process cache now hands out."""
    frame = _top()
    if frame is None:
        return
    root = Path(root).resolve()
    frame.reads.update(str(root / p) for p in paths)


class Recording:
    """``with recording() as record:`` records what the enclosed computation of an in-process
    value depends on; ``record.held`` is the record afterwards (None when the store is not
    in use).  Hand it to ``replay`` whenever the value is used again.  The enclosing
    computation counts the inputs as its own, as for any other code it runs."""
    __slots__ = ("held", "_active")

    def __init__(self) -> None:
        self.held: _Held | None = None
        self._active = False

    def __enter__(self) -> "Recording":
        if enabled():
            self._active = True
            _push(_Frame(None))
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._active:
            self._active = False
            self.held = _pop()


_ENABLED: tuple[str | None, bool] = (None, False)


def enabled() -> bool:
    """Whether saved results are in use in this process now."""
    global _ENABLED
    selected = os.environ.get(STORE_ENVIRONMENT)
    if _ENABLED[0] != selected or selected is None:
        _ENABLED = (selected, _store() is not None and _install())
    return _ENABLED[1]


def recording() -> Recording:
    return Recording()


def replay(held: _Held | None) -> None:
    """Count a recorded value's inputs as inputs of the computation running now."""
    if held is not None:
        frame = _top()
        if frame is not None:
            frame.links.add(held)


def _store() -> Path | None:
    selected = os.environ.get(STORE_ENVIRONMENT)
    if not selected:
        return None
    return Path(selected).resolve()


def _fs_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


class _Opaque(Exception):
    pass


def _plain(value: Any, depth: int = 0) -> Any:
    """A comparable form of plain data; _Opaque for anything else."""
    if depth > 60:
        raise _Opaque("deep")
    kind = type(value)
    if value is None or kind in (bool, int, str):
        return [kind.__name__, value]
    if kind is float:
        return ["float", value.hex()]
    if kind is bytes:
        return ["bytes", value.hex()]
    if kind in (tuple, list):
        return [kind.__name__, [_plain(item, depth + 1) for item in value]]
    if kind in (set, frozenset):
        return [kind.__name__, sorted((_plain(item, depth + 1) for item in value), key=_canonical)]
    if kind is dict:
        return ["dict", sorted(([_plain(k, depth + 1), _plain(v, depth + 1)] for k, v in value.items()),
                               key=_canonical)]
    if isinstance(value, re.Pattern):
        pattern = value.pattern
        return ["pattern", pattern if isinstance(pattern, str) else pattern.hex(), value.flags]
    if isinstance(value, enum.Enum):
        return ["enum", kind.__module__ + "." + kind.__qualname__, value.name, _plain(value.value, depth + 1)]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return ["dataclass", kind.__module__ + "." + kind.__qualname__,
                [[f.name, _plain(getattr(value, f.name), depth + 1)] for f in dataclasses.fields(value)]]
    raise _Opaque(kind.__module__ + "." + kind.__qualname__)


def _value_digest(value: Any) -> str:
    try:
        return _fs_digest(_canonical(_plain(value)))
    except (_Opaque, TypeError, ValueError, RecursionError) as exc:
        return "opaque:" + str(exc)


_FILE_DIGESTS: dict[str, str] = {}
# code file (as its code objects spell it) -> the globals of the module that file defines,
# captured from the first frame of its code seen running.
_SPACES: dict[str, dict[str, Any]] = {}
# module name -> its globals, for reading a recorded datum.
_HOLDERS: dict[str, Any] = {}
_PRIMED = [-1]
_MISSING = object()


def _source_digest(path: str) -> str:
    """Digest of a code file, read once per process: code does not change under a run."""
    found = _FILE_DIGESTS.get(path)
    if found is None:
        found = _FILE_DIGESTS[path] = _fs_digest(Path(path).read_bytes())
    return found


def _lookup(space: dict[str, Any], key: str) -> Any:
    """A name's value in a module's globals, read without running any module ``__getattr__``."""
    return space.get(key, _MISSING)


def _own(cls: type, attr: str) -> Any:
    """A class's own attribute, as its read-only class mapping holds it."""
    return cls.__dict__.get(attr, _MISSING)


def _prime_holders() -> None:
    """Know every loaded verifier module, and every module those modules bind by name.

    Loaded submodules are attributes of their packages, so walking attributes from the
    top package reaches them all without a module registry or a loader.  A module that
    is not loaded is not found, and a datum it holds then reads as absent: a miss."""
    import verifier
    runtime = verifier.__dict__.get("runtime")
    generation = len(runtime.__dict__) if isinstance(runtime, ModuleType) else 0
    if _PRIMED[0] == generation:
        return
    _PRIMED[0] = generation
    stack: list[ModuleType] = [verifier]
    seen: set[str] = set()
    while stack:
        module = stack.pop()
        if module.__name__ in seen:
            continue
        seen.add(module.__name__)
        _HOLDERS.setdefault(module.__name__, module.__dict__)
        for value in list(module.__dict__.values()):
            if isinstance(value, ModuleType):
                _HOLDERS.setdefault(value.__name__, value.__dict__)
                if value.__name__ == "verifier" or value.__name__.startswith("verifier."):
                    stack.append(value)


def _holder(name: str) -> Any:
    found = _HOLDERS.get(name)
    if found is None:
        _prime_holders()
        found = _HOLDERS.get(name)
    return found


def _code_key(executed: set[CodeType]) -> dict[str, dict[str, str]]:
    """Every code file that ran, and every datum it could read, each with its digest."""
    files: set[str] = set()
    names: set[str] = set()
    spaces: dict[str, dict[str, Any]] = {}
    for code in executed:
        path = code.co_filename
        if not path or path.startswith("<") or not path.endswith(".py"):
            continue
        resolved = Path(path).resolve()
        if any(resolved.is_relative_to(r) for r in _STDLIB):
            continue
        files.add(str(resolved))
        names.update(code.co_names)
        space = _SPACES.get(path)
        if space is not None:
            spaces[str(resolved)] = space
    data: dict[str, str] = {}
    for path in sorted(files):
        space = spaces.get(path)
        name = space.get("__name__") if space is not None else None
        if type(name) is not str:
            continue
        holders: list[tuple[str, dict[str, Any]]] = [(name, space)]
        holders += [(value.__name__, value.__dict__) for value in list(space.values())
                    if isinstance(value, ModuleType)]
        for holder_name, holder in holders:
            _HOLDERS.setdefault(holder_name, holder)
            for key in sorted(names):
                if (holder_name, key) in _CACHE_GLOBALS:
                    continue
                value = _lookup(holder, key)
                if value is _MISSING:
                    continue
                if isinstance(value, type):
                    for attr in sorted(names):
                        item = _own(value, attr)
                        if item is not _MISSING and not callable(item) and not isinstance(
                                item, (staticmethod, classmethod, property)):
                            data[f"{holder_name}:{key}.{attr}"] = _value_digest(item)
                elif not callable(value) and not isinstance(value, ModuleType):
                    data[f"{holder_name}:{key}"] = _value_digest(value)
    return {"files": {p: _source_digest(p) for p in sorted(files)}, "data": data}


_DATA_DIGESTS: dict[str, tuple[Any, str | None]] = {}


def _current_datum(spelled: str) -> str | None:
    """The digest of a module datum now.  A hashable value (a string, a number, a tuple or
    frozenset of such) cannot change in place, so its digest is kept while the name stays
    bound to it; any other value is digested again each time."""
    holder_name, _, path = spelled.partition(":")
    holder = _holder(holder_name)
    value: Any = None
    if holder is not None:
        head, _, attr = path.partition(".")
        value = _lookup(holder, head)
        if attr and isinstance(value, type):
            value = _own(value, attr)
    try:
        hash(value)
    except TypeError:
        return _current_datum_uncached(spelled)
    if holder is None or isinstance(value, type) or value is _MISSING:
        return _current_datum_uncached(spelled)
    held = _DATA_DIGESTS.get(spelled)
    if held is None or held[0] is not value:
        held = _DATA_DIGESTS[spelled] = (value, _current_datum_uncached(spelled))
    return held[1]


def _current_datum_uncached(spelled: str) -> str | None:
    holder_name, _, path = spelled.partition(":")
    holder = _holder(holder_name)
    if holder is None:
        return None                       # not loaded here: absent, so a miss
    head, _, attr = path.partition(".")
    value = _lookup(holder, head)
    if value is _MISSING:
        return None
    if attr:
        if not isinstance(value, type):
            return None
        value = _own(value, attr)
        if value is _MISSING:
            return None
    return _value_digest(value)


def _listing(root: Path, relative: str) -> str | None:
    try:
        return _fs_digest(_canonical(sorted(os.listdir(root / relative))))
    except OSError:
        return None


_READ_DIGESTS: dict[str, tuple[tuple[int, int, int, int], str]] = {}


def _file(root: Path, relative: str) -> str | None:
    """The digest of a file now; reread only when its size, times or inode changed."""
    target = root / relative
    try:
        found = os.stat(target)
        stamp = (found.st_size, found.st_mtime_ns, found.st_ctime_ns, found.st_ino)
        spelled = str(target)
        held = _READ_DIGESTS.get(spelled)
        if held is not None and held[0] == stamp:
            return held[1]
        digest = _fs_digest(target.read_bytes())
        _READ_DIGESTS[spelled] = (stamp, digest)
        return digest
    except OSError:
        return None


_VARIANTS = 4                       # saved results kept per key, newest first


def _entry_dir(store: Path, namespace: str, key: Any) -> Path:
    digest = _fs_digest(_canonical([SCHEMA, namespace, key, sys.implementation.name, sys.version]))[7:]
    return store / namespace / digest[:2] / digest


_REF_VALID: dict[tuple[str, str, int], tuple[Any, bool]] = {}
_REF_READS: dict[str, tuple[int, int, int, int] | None] = {}   # every file a kept check read, as stat'ed


def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None


def _stamp(spelled: str) -> tuple[int, int, int, int] | None:
    try:
        found = os.stat(spelled)
    except OSError:
        return None
    return (found.st_size, found.st_mtime_ns, found.st_ctime_ns, found.st_ino)


def _kept_checks_hold() -> None:
    """Forget every kept check once a file one of them read has changed since."""
    if any(_stamp(spelled) != stamp for spelled, stamp in _REF_READS.items()):
        _REF_VALID.clear()
        _REF_READS.clear()


def forget() -> None:
    """Drop what this process remembers of checks it made (for a caller that changes files
    or code between two uses of the store in one process)."""
    _REF_VALID.clear()
    _REF_READS.clear()
    _FILE_DIGESTS.clear()
    _READ_DIGESTS.clear()
    _DATA_DIGESTS.clear()


_RECOMPUTING: set[tuple[str, str]] = set()


def _ref_valid(store: Path, root: Path, relative: str, verify_note: Any) -> bool:
    """Whether the saved entry a result used whole still holds over ``root`` now.

    When the entry itself no longer holds, its result may still be the same: the object
    that checks notes may offer ``recompute(namespace, key)``, which computes that result
    afresh now (saving it as usual).  A result that comes out byte-identical to the one the
    entry saved holds, since the result that used it depended on it only through it.
    """
    checker = getattr(verify_note, "__self__", verify_note)
    memo_key = (relative, str(root), id(checker))
    held = _REF_VALID.get(memo_key)
    if held is not None and held[0] is checker:
        return held[1]
    entry = _load(store / relative)
    valid = type(entry) is dict and entry.get("schema_version") == SCHEMA \
        and _valid(entry, root, verify_note, store)
    recompute = getattr(checker, "recompute", None)
    if (not valid and type(entry) is dict and entry.get("schema_version") == SCHEMA
            and callable(recompute) and type(entry.get("result_digest")) is str
            and (relative, str(root)) not in _RECOMPUTING):
        _RECOMPUTING.add((relative, str(root)))
        try:
            with suspended():
                fresh = recompute(entry["namespace"], entry["key"])
            valid = fresh is not None and _fs_digest(_canonical(fresh)) == entry["result_digest"]
            STATS.setdefault("cutoff:" + entry["namespace"], [0, 0, 0])[0 if valid else 1] += 1
        except Exception:                               # noqa: BLE001 - not the same: recompute the user
            valid = False
        finally:
            _RECOMPUTING.discard((relative, str(root)))
    _REF_VALID[memo_key] = (checker, valid)
    if type(entry) is dict:
        for listed in ("reads", "listings"):
            for relative_path in entry.get(listed) or ():
                spelled = str(root / relative_path)
                if spelled not in _REF_READS:
                    _REF_READS[spelled] = _stamp(spelled)
    return valid


def _valid(entry: dict[str, Any], root: Path, verify_note: Callable[[tuple[str, ...]], bool] | None,
           store: Path) -> bool:
    try:
        code = entry["code"]
        if any(not Path(p).is_file() or _source_digest(p) != d for p, d in code["files"].items()):
            return False
        if any(_current_datum(spelled) != d for spelled, d in code["data"].items()):
            return False
        if any(_file(root, p) != d for p, d in entry["reads"].items()):
            return False
        if any(_listing(root, p) != d for p, d in entry["listings"].items()):
            return False
        if entry["notes"] and (verify_note is None or not all(verify_note(tuple(n)) for n in entry["notes"])):
            return False
        if any(not _ref_valid(store, root, relative, verify_note) for relative in entry["refs"]):
            return False
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        return False
    return True


def cached(namespace: str, root: str | Path, key: Any, compute: Callable[[], Any], *,
           verify_note: Callable[[tuple[str, ...]], bool] | None = None) -> Any:
    """``compute()``, or its saved result when every input it depended on is unchanged.

    ``key`` must name every explicit argument of the computation; the result must be a
    JSON value.  A saved result keeps the inputs it read itself and refers to each saved
    result it used whole, which is checked in its turn.  Up to a few results are kept per
    key, each under the digest of its own content, so a result one caller saved is never
    replaced under another that refers to it.  Using a result counts its inputs for any
    enclosing computation.
    """
    store = _store()
    root = Path(root).resolve()
    if store is None or store == root or store.is_relative_to(root) or not _install():
        return compute()
    folder = _entry_dir(store, namespace, key)
    chosen: tuple[str, Any] | None = None
    if _top() is None:
        _kept_checks_hold()
    with suspended():
        try:
            variants = sorted(folder.iterdir(), key=lambda p: p.stat().st_mtime_ns, reverse=True)
        except OSError:
            variants = []
        for candidate in variants:
            if candidate.suffix != ".json":
                continue
            entry = _load(candidate)
            if (type(entry) is dict and entry.get("schema_version") == SCHEMA
                    and entry.get("namespace") == namespace and entry.get("key") == key
                    and _valid(entry, root, verify_note, store)):
                chosen = (candidate.relative_to(store).as_posix(), entry)
                break
    counts = STATS.setdefault(namespace, [0, 0, 0])
    counts[0 if chosen is not None else 1] += 1
    if chosen is not None:
        frame = _top()
        if frame is not None:
            frame.links.add(_saved_held(store, root, chosen[0], chosen[1]))
        return chosen[1]["result"]
    _push(_Frame(root))
    try:
        result = compute()
    finally:
        frames = _frames()
        frame = frames.pop()
        held = _Held(frame)
        unsaved = frame.unsaved
        whole = None if unsaved else _flattened(frame)
    saved = None
    if whole is not None and whole.impure is None:
        saved = _save(store, folder, namespace, key, root, whole, result)
    if saved is not None:
        counts[2] += 1
        held = _Held(_Frame(root), ref=(str(root), saved))
        held.links = frozenset({_Held(frame)})
    outer = _top()
    if outer is not None:
        outer.links.add(held)
    return result


def _saved_held(store: Path, root: Path, relative: str, entry: dict[str, Any]) -> _Held:
    """A record standing for a saved entry: by reference when saved under the same root,
    else by the inputs it lists."""
    detail = _Frame(root)
    detail.inherited["files"].update(entry["code"]["files"])
    detail.inherited["data"].update(entry["code"]["data"])
    detail.notes.update(tuple(n) for n in entry["notes"])
    detail.reads.update(str(root / p) for p in entry["reads"])
    detail.listings.update(str(root / p) for p in entry["listings"])
    detail.refs.update((str(root), r) for r in entry["refs"])
    held = _Held(_Frame(root), ref=(str(root), relative))
    held.links = frozenset({_Held(detail)})
    return held


def _save(store: Path, folder: Path, namespace: str, key: Any, root: Path, frame: _Frame,
          result: Any) -> str | None:
    """Write one saved result; its path under the store, or None when it cannot be saved."""
    with suspended():
        try:
            canonical = _canonical(result)
            if json.loads(canonical) != result:
                return None    # a tuple, a non-string key ...: the saved form would differ
            if any(r[0] != str(root) for r in frame.refs):
                return None
            code = _code_key(frame.code)
            code = {"files": {**frame.inherited["files"], **code["files"]},
                    "data": {**frame.inherited["data"], **code["data"]}}
            placed = _placed(frame)
            if placed is None:
                return None
            reads, listings = placed
            entry = {
                "schema_version": SCHEMA, "namespace": namespace, "key": key, "code": code,
                "reads": {p: _file(root, p) for p in reads},
                "listings": {p: _listing(root, p) for p in listings},
                "notes": sorted(list(n) for n in frame.notes),
                "refs": sorted(r[1] for r in frame.refs),
                "result": json.loads(canonical),
                "result_digest": _fs_digest(canonical),
            }
            if None in entry["reads"].values() or None in entry["listings"].values():
                return None
            raw = _canonical(entry)
            path = folder / (_fs_digest(raw)[7:] + ".json")
            folder.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                handle, temporary = tempfile.mkstemp(dir=folder, prefix=".entry-", suffix=".tmp")
                try:
                    with os.fdopen(handle, "wb") as stream:
                        stream.write(raw)
                    os.replace(temporary, path)
                except BaseException:
                    Path(temporary).unlink(missing_ok=True)
                    raise
            else:
                os.utime(path)
            variants = sorted((p for p in folder.iterdir() if p.suffix == ".json"),
                              key=lambda p: p.stat().st_mtime_ns, reverse=True)
            for stale in variants[_VARIANTS:]:
                stale.unlink(missing_ok=True)
            return path.relative_to(store).as_posix()
        except (TypeError, ValueError, OSError):
            return None


@contextmanager
def suspended() -> Iterator[None]:
    """Run code that must not count as an input (the store's own bookkeeping, or an index
    whose every use is noted instead)."""
    frames = getattr(_LOCAL, "frames", None)
    _LOCAL.frames = []
    try:
        yield
    finally:
        _LOCAL.frames = frames if frames is not None else []
        if frames and _MONITORING:
            sys.monitoring.restart_events()     # code run meanwhile reports again


# The store's own bookkeeping is not an input of anything it saves.
cache_global(__name__, "_ENABLED", "_FILE_DIGESTS", "_SPACES", "_HOLDERS", "_PRIMED", "_LOCAL", "_HOOKED", "_MONITORING",
             "_CACHE_GLOBALS", "STATS", "_READ_DIGESTS",
             "_DATA_DIGESTS", "_RESOLVED", "_REF_VALID", "_REF_READS", "_RECOMPUTING")

# Short names for the store's entry points, used by the code below.
_fs_cache_global = cache_global
_fs_cached = cached
_fs_enabled = enabled
_fs_label = label
_fs_note = note
_fs_recording = recording
_fs_replay = replay
_fs_skip_save = skip_save
_fs_suspended = suspended
# ---------------------------------------------------------------------------
from verifier.runtime import namespace_refutation as refutation
from verifier.runtime import package_original_kind_review as effects
from verifier.runtime.namespace_contracts import KindContract, ancestors, requirements_for
from verifier.runtime.namespace_manifest import REFUTATION
from verifier.runtime.tier_zero_manifest import MAX_PACKAGE_MANIFEST_BYTES
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest


# This denominator bounds graph reasoning independently of the transport
# profile.  A larger v5 envelope may describe more source evidence, but it must
# not turn obligation derivation into an unbounded Cartesian expansion.
MAX_DERIVED_ITEMS = 65_536
MAX_DERIVED_BYTES = MAX_PACKAGE_MANIFEST_BYTES

# An aggregate assessment used to repeat every installed obligation contract,
# repository-authored declaration and trigger sentence in every derived row.
# Repetition is not evidence.  Exact contracts now appear once in a typed
# catalog, and deterministic profiles remove only values recoverable from that
# catalog or an adjacent profile definition.  Actionable rows retain their
# object/obligation identity and all non-profiled repair data.
MAX_PASS_REASON_SUMMARY_BYTES = 128
MAX_PASS_DECLARATION_VALUE_SUMMARY_BYTES = 64
MAX_TRIGGER_SUMMARY_BYTES = 128
SHARED_OBLIGATION_CONTRACT_PROFILE = "SHARED_OBLIGATION_CONTRACT"
MISSING_OBLIGATION_BINDING_PROFILE = "MISSING_OBLIGATION_BINDING"
DOCUMENTED_APPLIES_RETENTION_PROFILE = "DOCUMENTED_APPLIES_RETENTION"
REQUIRED_OBLIGATION_FINDING_PROFILE = "REQUIRED_OBLIGATION_REFERENCE"

# A name-only closure cannot see a renamed write, so an owned consequence in an
# external-write channel keeps absence unestablished for every kind alike.  The
# set is generic: no kind is mapped to a channel here.
_EXTERNAL_WRITE_CHANNELS = frozenset({"filesystem_write", "hardware_device", "network", "subprocess_process"})
_CLOSED_EFFECT_NOT_CLOSED = "CLOSED_EFFECT_AUDIT_NOT_CLOSED"
_EMPTY_CENSUS = "EMPTY_CENSUS"
_CLOSED_EFFECT_CODES = frozenset({_CLOSED_EFFECT_NOT_CLOSED, _EMPTY_CENSUS})
# A DOES_NOT_APPLY is admitted as DOCUMENTED, never ESTABLISHED, only when four things
# hold together: a repository-specific reason, current owned evidence, a fresh clean
# closure scan and a clean owned closed-effect audit of the same bytes.  Without a stored
# witness the scan runs now over the object's exact current owned census, every owned
# file; a stored EXECUTABLE_CLOSURE witness, when present, must bind and judge clean
# instead.  Data files are scanned but cannot execute, so only code goes to the audit.
# DOCUMENTED records the repository's negative interpretation over exact bytes.  It is
# not proof, so it never removes an obligation that a source hint selected and never
# overrides a declared role.
DOCUMENTED = "DOCUMENTED"
DOCUMENTED_CODE = "DOCUMENTED_BOUNDED_ABSENCE"
_PACKAGE_MARKER = "__init__.py"
_EMPTY_FILE_DIGEST = "sha256:" + hashlib.sha256(b"").hexdigest()
_MAX_BLOCKER_BYTES = 256


def _utf8_prefix(value: str, limit: int) -> str:
    """Return at most ``limit`` UTF-8 bytes without splitting a code point."""
    return value.encode("utf-8")[:limit].decode("utf-8", errors="ignore")


def _bounded_text_summary(value: str, *, limit: int, reference: str) -> str:
    """Keep short prose inline and make longer prose visibly referential."""
    if len(value.encode("utf-8")) <= limit:
        return value
    suffix = f" ... [bounded; exact text bound by {reference}]"
    available = max(0, limit - len(suffix.encode("utf-8")))
    return _utf8_prefix(value, available).rstrip() + suffix


def _trigger_summary(values: list[str]) -> tuple[list[str], str, str]:
    """Return exact small triggers or one bounded preview, plus exact digest."""
    selected = sorted(set(values))
    digest = value_digest(selected)
    joined = " ".join(selected)
    if len(canonical_bytes(selected)) <= MAX_TRIGGER_SUMMARY_BYTES:
        return selected, joined, digest
    # Both callers publish ``digest`` in the adjacent typed digest field.  Do
    # not repeat its 71-byte rendering inside every human preview: on the full
    # graph that display-only duplication alone can exhaust the derived-output
    # envelope.  The preview remains visibly referential and the exact identity
    # remains independently machine-checkable beside it.
    suffix = f" ... [{len(selected)} triggers; digest adjacent]"
    available = max(0, MAX_TRIGGER_SUMMARY_BYTES - len(suffix.encode("utf-8")))
    summary = _utf8_prefix(joined, available).rstrip() + suffix
    return [summary], summary, digest


def _bounded_explanation(values: list[str], *, noun: str) -> str:
    selected = sorted(set(values))
    joined = ", ".join(selected)
    if len(joined.encode("utf-8")) <= 4096:
        return joined
    return (
        f"{len(selected)} {noun}; exact sorted identity digest "
        f"{value_digest(selected)}"
    )


def finding(code: str, status: str, coordinate: str, explanation: str, next_action: str,
            *, object_id: str | None = None, obligation_id: str | None = None,
            surface_id: str | None = None,
            gate_id: str = "namespace-admission") -> dict[str, Any]:
    normalized_reason = explanation
    if type(normalized_reason) is not str or not normalized_reason.strip():
        normalized_reason = (code.replace("_", " ").capitalize() + "."
                             if type(code) is str and code.strip()
                             else "Unspecified verification failure.")
    selected = obligation_id or coordinate + "-namespace-admission"
    return {"code": code, "status": status, "coordinate": coordinate,
            "gate_id": gate_id, "object_id": object_id,
            "obligation_id": selected, "surface_id": surface_id,
            "reason": normalized_reason, "explanation": normalized_reason,
            "next_action": next_action,
            "rerun_argv": (["vstd", "gate", "--object", object_id, "--obligation", selected]
                           if object_id else ["vstd", "polish", "0"])}


_OWNER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_NEXT_ACTION_ESTABLISH = ("Record APPLIES for this kind, or clear the blocker named in the reason and rerun; "
                          "DOES_NOT_APPLY is admitted as DOCUMENTED only when a fresh closure scan of every owned "
                          "file and the owned effect audit are clean and its reason binds current owned evidence.")
_NEXT_ACTION_REFERENCE = ("Review the boundary reference the fresh scan found in this object's owned files; record "
                          "APPLIES if the object does that work.  The claim stays unadmitted while the reference "
                          "remains.")
_NEXT_ACTION_EVIDENCE = ("Re-bind this decision's evidence to this object's current owned bytes and rerun; stale or "
                         "self-referential evidence contradicts the claim.")
_NEXT_ACTION_BOUNDED = ("A finite boundary scan alone never admits non-applicability; rerun with the source root so "
                        "the owned effect audit runs, or record APPLIES and keep its obligations required.")
_NEXT_ACTION_SUPPORT = ("Restore a repository-specific reason and evidence that binds this object's current owned "
                        "bytes; the clean scan and effect audit then admit the claim as DOCUMENTED.")
_NEXT_ACTION_CONTRADICTION = ("Resolve the witness contradiction with the current source; "
                              "its obligations stay required meanwhile.")
# Moving another object's helper into this object or deleting a needed write is not an honest
# repository action, so an unclosed audit offers APPLIES or a reviewed audit change, nothing else.
_NEXT_ACTION_CLOSED_EFFECT = ("Record APPLIES if this object does this kind's work; otherwise the claim stays "
                              "unadmitted until the owned effect audit can account for the blocker named in the "
                              "reason, which is a reviewed change to that audit.")
_NEXT_ACTION_EMPTY_CENSUS = ("Bind this object's real surfaces: its owned files are empty or package markers, so no "
                             "scan or audit can show what it does.")


def witness_owner(path: str) -> str | None:
    """Return the dotted identity that owns one repository file, or ``None``.

    The extension stays in the leaf, so ``x.py`` and ``x.mjs`` never share an
    owner.  ``None`` means the path cannot be named as a witness owner, so a
    witness citing it cannot be bound and remains non-admissible.
    """
    directories, _, name = path.rpartition("/")
    stem, dot, suffix = name.rpartition(".")
    if not dot:
        stem, suffix = name, ""
    if not stem:
        return None
    leaf = stem + "_" + suffix if suffix else stem
    dotted = ".".join([*directories.split("/"), leaf]) if directories else leaf
    return dotted if _OWNER_RE.fullmatch(dotted) else None


_WINDOWS_REPARSE_POINT = 0x400


def _is_reparse_point(path: Path) -> bool:
    """Return True for a symbolic link, a Windows junction or any other reparse point.

    An unreadable entry counts as a reparse point, so it is refused rather than
    followed.
    """
    try:
        status = os.lstat(path)
    except OSError:
        return True
    return stat.S_ISLNK(status.st_mode) or bool(getattr(status, "st_file_attributes", 0) & _WINDOWS_REPARSE_POINT)


def _source_reader(root: Path) -> Callable[[str], bytes]:
    """Read one census path under ``root`` for a fresh closure run.

    The reader is not trusted: the closure compares every byte string against the
    census digest before it scans, so a changed or substituted file is STALE.  Every
    path component below ``root`` must be a plain directory or file, so a link
    cannot redirect a read outside the census.  The read is bounded one byte past
    the anchor limit so an oversize file is refused.
    """
    cache: dict[str, bytes] = {}
    base = root.resolve(strict=True)

    def read(path: str) -> bytes:
        if path not in cache:
            target = root / path
            current = root
            for part in path.split("/"):
                current = current / part
                if _is_reparse_point(current):
                    raise OSError("CENSUS_PATH_REPARSE_POINT")
            if not target.is_file():
                raise OSError("CENSUS_PATH_NOT_A_REGULAR_FILE")
            if not target.resolve(strict=True).is_relative_to(base):
                raise OSError("CENSUS_PATH_ESCAPES_ROOT")
            with target.open("rb") as handle:
                cache[path] = handle.read(refutation.MAX_ANCHOR_BYTES + 1)
        return cache[path]

    return read


def refutation_context(observed: dict[str, Any], mechanism_digest: str, *,
                       root: Path | None = None) -> dict[str, Any]:
    """Return the expected installed mechanism, the anchors a witness may cite, and a reader.

    A census file enters the inventory only when the witness validator accepts
    its path, owner and digest.  Any other file is absent, so a witness citing it
    is UNKNOWN rather than causing one malformed inventory to reject every witness.
    Without ``root`` the context has no reader, and no closure can run: every
    DOES_NOT_APPLY then stays UNKNOWN.  ``files`` holds every census digest, so a
    decision without a witness is scanned over its exact owned census.  ``memo`` and
    ``audit_memo`` let one assessment normalize, gate and audit each exact census once
    across kinds; both are keyed by digests that each run verifies.
    """
    files = {row["path"]: row["sha256"] for row in observed["census"]["files"]}
    inventory: dict[str, dict[str, Any]] = {}
    for path, digest in files.items():
        owner = witness_owner(path)
        if owner is None:
            continue
        entry = {"owner": owner, "sha256": digest, "available": True}
        if refutation._inventory_verdict({path: entry}) is None:
            inventory[path] = entry
    return {"mechanism_digest": mechanism_digest, "inventory": inventory, "files": files, "root": root,
            "read": None if root is None else _source_reader(root), "memo": {}, "audit_memo": {}}


def _review_module(owned_paths: set[str]) -> str | None:
    owners = {witness_owner(path) for path in owned_paths}
    if len(owners) != 1:
        return None
    (owner,) = owners
    return owner


def _closed_effect_unknown(code: str, detail: str) -> refutation.Verdict:
    return refutation.Verdict(refutation.UNKNOWN, code, _utf8_prefix(detail, _MAX_BLOCKER_BYTES))


def _closed_effect_blocker(context: dict[str, Any], module: str | None,
                           owned_paths: set[str], kind: str | None = None) -> refutation.Verdict | None:
    """Return the typed UNKNOWN that keeps a clean closure scan from being admitted.

    The closure scans only owned text, so a helper that escapes the census or a
    renamed write is invisible to it.  The current closed-effect audit therefore runs
    over the object's full owned census: its surface paths plus, for a bound witness's
    review ``module``, every inventory file that module owns.  Data files cannot
    execute, so only code files are audited; any other language still blocks inside
    the audit.  The audit is bound to the census digests, so it judges the bytes the
    scan judged, and one context audits each exact code census once.  Admission as
    DOCUMENTED needs state CLOSED, no blocker, no owned write consequence and at least
    one substantive file.  The first underlying blocker is reported verbatim, bounded,
    so it can be acted on.
    """
    census = set(owned_paths)
    if module is not None:
        census |= {path for path, entry in context["inventory"].items() if entry["owner"] == module}
    if not census:
        return _closed_effect_unknown(_EMPTY_CENSUS, "")
    root = context.get("root")
    if root is None:
        return _closed_effect_unknown(_CLOSED_EFFECT_NOT_CLOSED, "AUDIT_ROOT_ABSENT")
    known = context.get("files")
    if known is None:
        known = {path: entry["sha256"] for path, entry in context["inventory"].items()}
    absent = sorted(path for path in census if path not in known)
    if absent:
        return _closed_effect_unknown(_CLOSED_EFFECT_NOT_CLOSED, "SOURCE_DIGEST_ABSENT:" + absent[0])
    code = {path: known[path] for path in census if not refutation.is_data_path(path)}
    # A data file is substantive when its verified census bytes are not empty.
    substantive = any(known[path] != _EMPTY_FILE_DIGEST for path in census if refutation.is_data_path(path))
    if code:
        audit = _audit_code_census(context, root, code)
        if type(audit) is str:
            return _closed_effect_unknown(_CLOSED_EFFECT_NOT_CLOSED, audit)
        if audit.status != "CLOSED" or audit.blockers:
            first = min(audit.blockers) if audit.blockers else "STATUS:" + str(audit.status)
            return _closed_effect_unknown(_CLOSED_EFFECT_NOT_CLOSED, first)
        outside = sorted(set(getattr(audit, "footprint", ())) - set(census))
        if outside:
            # Agent update (Claude, 2026-12-26), not yet read by Tyler.  The joined audit relied
            # on code outside the owned census.  The kind's boundary names must not occur in it
            # either, or a helper could carry the kind past the owned-text scan.
            refused = _footprint_reference(context, root, known, outside, kind)
            if refused is not None:
                return _closed_effect_unknown(_CLOSED_EFFECT_NOT_CLOSED, refused)
        writes = sorted((row for row in audit.consequences if row.channel in _EXTERNAL_WRITE_CHANNELS),
                        key=lambda row: (row.path, row.line, row.column, row.channel))
        if writes:
            first = writes[0]
            return _closed_effect_unknown(_CLOSED_EFFECT_NOT_CLOSED,
                                          f"EXTERNAL_WRITE_CONSEQUENCE:{first.channel}:{first.path}:{first.line}")
        substantive = substantive or any(PurePosixPath(row.path).name != _PACKAGE_MARKER and row.byte_count > 0
                                         for row in audit.sources)
    if not substantive:
        return _closed_effect_unknown(_EMPTY_CENSUS, "")
    return None


def _audit_code_census(context: dict[str, Any], root: Path, code: dict[str, str]) -> Any:
    """Run, or reuse from this context, the closed-effect audit of one exact code census.

    The memo key is every path with its census digest, and the audit refuses bytes that
    differ from those digests, so a reused result always describes the same bytes.  An
    audit that cannot run is kept as its error text.
    """
    memo = context.get("audit_memo")
    key = tuple(sorted(code.items()))
    if memo is not None and key in memo:
        return memo[key]
    files = context.get("files")
    if files is None:
        try:
            outcome: Any = effects.audit_closed_effects(root, sorted(code), expected_source_digests=dict(code))
        except (OSError, ValueError) as exc:
            outcome = str(exc) or type(exc).__name__
    else:
        # Agent update (Claude, 2026-12-27), not yet read by Tyler.  Speed only: the joined
        # audit of this exact code census is handed back from the fact store when every
        # input it consulted is unchanged (see _joined_note_holds), and recomputed otherwise.
        # A fresh and a saved audit pass through the same record, so both read the same.
        record = _fs_cached(
            "joined-effect-audit", root, {"code": [list(item) for item in key]},
            lambda: _joined_record(root, files, code),
            verify_note=_joined_composer(root, files).note_check)
        outcome = _joined_from_record(record)
    if memo is not None:
        memo[key] = outcome
    return outcome


def prefetch_joined_audits(root: str | Path, files: dict[str, str], code_sets: Iterable[dict[str, str]], *,
                           workers: int | None = None) -> dict[str, int]:
    """Compute the joined audits of many code censuses in parallel into the fact store.

    Agent update (Claude, 2026-12-27), not yet read by Tyler.  Speed only, and only while
    the fact store is in use: each worker process audits whole code censuses and saves
    them; nothing is returned or kept here, so the run that follows hands each audit back
    from the store, checked against everything it read, or computes it itself as before.
    A worker that fails costs only its share of the head start.
    """
    if not _fs_enabled():
        return {"workers": 0, "sets": 0}
    sets = sorted({tuple(sorted(code.items())) for code in code_sets if code})
    count = workers if workers is not None else max(1, min(len(sets), (os.cpu_count() or 1) - 1, 2))
    if count < 2 or len(sets) < 2:
        return {"workers": 0, "sets": len(sets)}
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor
    from concurrent.futures.process import BrokenProcessPool

    global _PREFETCH_TASK
    _PREFETCH_TASK = (str(Path(root).resolve()), dict(files))
    done = 0
    try:
        # A worker that dies (out of memory, say) breaks the pool; the run then computes
        # whatever is still missing itself, as it would without this head start.
        with ProcessPoolExecutor(count, mp_context=multiprocessing.get_context("fork")) as pool:
            for finished in pool.map(_prefetch_one, sets, chunksize=1):
                done += finished
    except BrokenProcessPool:
        pass
    finally:
        _PREFETCH_TASK = None
    return {"workers": count, "sets": len(sets), "done": done}


_PREFETCH_TASK: tuple[str, dict[str, str]] | None = None
_PREFETCH_CONTEXT: dict[str, Any] = {}


def _prefetch_one(code: tuple[tuple[str, str], ...]) -> int:
    assert _PREFETCH_TASK is not None
    root, files = _PREFETCH_TASK
    context = _PREFETCH_CONTEXT.setdefault(root, {"files": files, "audit_memo": {}})
    try:
        _audit_code_census(context, Path(root), dict(code))
    except Exception:                                   # noqa: BLE001 - the run computes it itself
        return 0
    return 1


def _joined_record(root: Path, files: dict[str, str], code: dict[str, str]) -> dict[str, Any]:
    """The joined audit of one code census as plain data, or the error that stopped it."""
    try:
        with _fs_recording() as owned_record:
            owned = effects.audit_closed_effects(root, sorted(code), expected_source_digests=dict(code))
        joined = _joined_effect_audit(root, files, code, owned, owned_record.held)
    except (OSError, ValueError) as exc:
        return {"error": str(exc) or type(exc).__name__}
    return {"status": joined.status, "blockers": list(joined.blockers),
            "consequences": [[row.channel, row.path, row.line, row.column, row.operation]
                             for row in joined.consequences],
            "sources": [[row.path, row.sha256, row.byte_count] for row in joined.sources],
            "evidence_digest": joined.evidence_digest, "footprint": list(joined.footprint)}


def _joined_from_record(record: dict[str, Any]) -> Any:
    if "error" in record:
        return record["error"]
    return _JoinedAudit(record["status"], tuple(record["blockers"]),
                        tuple(_JoinedConsequence(*row) for row in record["consequences"]),
                        tuple(effects.EffectSourceEvidence(*row) for row in record["sources"]),
                        record["evidence_digest"], tuple(record["footprint"]))


def _joined_composer(root: Path, files: dict[str, str]) -> "Composer":
    key = (str(Path(root).resolve()), value_digest(sorted(files.items())))
    composer = _JOINED_COMPOSERS.get(key)
    if composer is None:
        _JOINED_COMPOSERS.clear()
        composer = _JOINED_COMPOSERS[key] = Composer(root, files)
    return composer


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  The owned audit above sees only
# the owned files.  Importing an owned module also runs every parent package __init__ and
# the import-time code of what it imports, which that audit does not count.  The joined
# audit (the Joined closed-effect audit section below) starts from the same owned audit, adds those, and
# discharges a blocker only by a proven summary of the code it names; its result replaces
# the owned one, so a clean owned audit under an unproven parent package stays UNKNOWN.
_JOINED_COMPOSERS: dict[tuple[str, str], Any] = {}


@dataclass(frozen=True, slots=True)
class _JoinedConsequence:
    channel: str
    path: str
    line: int
    column: int
    operation: str


@dataclass(frozen=True, slots=True)
class _JoinedAudit:
    status: str
    blockers: tuple[str, ...]
    consequences: tuple[_JoinedConsequence, ...]
    sources: Any
    evidence_digest: str
    footprint: tuple[str, ...] = ()


def _footprint_reference(context: dict[str, Any], root: Path, known: dict[str, str], paths: list[str],
                         kind: str | None) -> str | None:
    """The first reason the joined footprint cannot stand beside an owned-text scan, or None."""
    closure = refutation._CLOSURES.get(kind) if kind is not None else None
    if closure is None:
        return "JOINED_FOOTPRINT_UNSCANNED:" + paths[0]
    read = context.get("read")
    if read is None:
        return "JOINED_FOOTPRINT_UNREADABLE:" + paths[0]
    memo = context.get("memo")
    pattern = None
    for path in paths:
        try:
            raw = read(path)
        except OSError as exc:
            return "JOINED_FOOTPRINT_UNREADABLE:" + path + ":" + str(exc)
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if digest != known.get(path):
            return "JOINED_FOOTPRINT_STALE:" + path
        if memo is not None:
            ref_key = ("ref", closure.kind, closure.identifiers, path, digest)
            if ref_key in memo:
                detail = memo[ref_key]
                if detail is None:
                    continue
                if len(detail) < refutation._MAX_DETAIL:
                    return "JOINED_FOOTPRINT_REFERENCES:" + path + ":" + detail.rsplit(" references ", 1)[-1]
            text_key = ("text", path, digest)
            if text_key not in memo:
                try:
                    memo[text_key] = refutation._normalized_for_scan(raw.decode("utf-8"))
                except UnicodeDecodeError:
                    return "JOINED_FOOTPRINT_UNREADABLE:" + path
            text = memo[text_key]
            if pattern is None:
                pattern = refutation._identifier_pattern(closure.identifiers)
            match = pattern.search(text)
            memo[ref_key] = (
                (path + " references " + match.group(0))[:refutation._MAX_DETAIL]
                if match is not None else None
            )
            if match is not None:
                return "JOINED_FOOTPRINT_REFERENCES:" + path + ":" + match.group(0)
        else:
            try:
                text = refutation._normalized_for_scan(raw.decode("utf-8"))
            except UnicodeDecodeError:
                return "JOINED_FOOTPRINT_UNREADABLE:" + path
            if pattern is None:
                pattern = refutation._identifier_pattern(closure.identifiers)
            match = pattern.search(text)
            if match is not None:
                return "JOINED_FOOTPRINT_REFERENCES:" + path + ":" + match.group(0)
    return None


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  The owned audit does not see a
# read of a reflective attribute such as ``fn.__globals__``, which reaches another module's
# state or code without a call; the word-level gate names only some of them.  The composed
# audit refuses the set the symbol-closure check refuses (package_kind_requirements'
# _SYMBOL_CLOSURE_DUNDER_DYNAMIC; a test keeps the two equal) wherever code runs: in every
# owned file whole, in import-time code as it runs, and in each definition whose summary
# is used.  ``__setattr__`` and
# ``__delattr__`` are left to the owned audit, which already judges the frozen-dataclass
# ``object.__setattr__`` idiom as a write to the object being built.
_REFLECTIVE_ATTRIBUTES = frozenset({
    "__dict__", "__globals__", "__builtins__", "__subclasses__",
    "__bases__", "__mro__", "__code__", "__closure__",
    "__getattribute__", "__setattr__", "__delattr__", "__import__",
    "__loader__", "__spec__",
})
_REFLECTIVE_REFUSED = _REFLECTIVE_ATTRIBUTES - {"__setattr__", "__delattr__"}


def _reflective_hits(tree: ast.AST) -> list[tuple[int, str]]:
    """Reads of a reflective attribute or name in ``tree``, by line."""
    return sorted({(n.lineno, n.attr) for n in _walk(tree)
                   if isinstance(n, ast.Attribute) and n.attr in _REFLECTIVE_REFUSED}
                  | {(n.lineno, n.id) for n in _walk(tree)
                     if isinstance(n, ast.Name) and n.id in _REFLECTIVE_REFUSED})


def _joined_effect_audit(root: Path, files: dict[str, str], code: dict[str, str], owned: Any,
                         owned_held: Any = None) -> Any:
    composer = _joined_composer(root, files)
    base_key = tuple(sorted(code))
    if base_key not in composer._base:               # the same audit over the same bytes
        composer._base[base_key] = owned
        if owned_held is not None:
            composer._held[("_base", base_key)] = owned_held
    joined = composer.compose(sorted(code))
    if joined.base_evidence_digest != owned.evidence_digest:
        raise ValueError("JOINED_EFFECT_AUDIT_BASE_DIFFERS")
    rows = tuple(_JoinedConsequence(*row) for row in joined.consequences)
    return _JoinedAudit(joined.status, tuple(joined.blockers), rows, owned.sources, joined.evidence_digest,
                        tuple(joined.footprint))


def _census_verdict(identifier: str, kind: str, decision: dict[str, Any], owned_paths: set[str],
                    context: dict[str, Any]) -> refutation.Verdict:
    """Judge a DOES_NOT_APPLY that carries no witness by a fresh run over its exact owned census.

    Nothing is stored or read back from the manifest.  The registered closure runs now
    over every owned file at its current census digest, and the owned effect audit
    judges the same bytes.  Only a clean scan whose audit is also clean is DOCUMENTED.
    A registered boundary reference is UNKNOWN: no reviewer bound a claim it could
    contradict.  The caller still requires the decision's own reason and current owned
    evidence.
    """
    if not owned_paths:
        return _closed_effect_unknown(_EMPTY_CENSUS, "")
    files = context.get("files") or {}
    absent = sorted(path for path in owned_paths if path not in files)
    if absent:
        return refutation.Verdict(refutation.UNKNOWN, "CENSUS_FILE_ABSENT",
                                  _utf8_prefix(absent[0], _MAX_BLOCKER_BYTES))
    verdict = refutation.judge_census_closure(
        object_id=identifier, kind=kind,
        decision_row_digest=value_digest({key: item for key, item in decision.items() if key != REFUTATION}),
        mechanism_digest=context["mechanism_digest"], census={path: files[path] for path in owned_paths},
        read=context.get("read"), memo=context.get("memo"))
    receipt = verdict.receipt
    if (verdict.code != refutation.BOUNDED_ABSENCE_CODE or receipt is None
            or receipt["status"] != refutation.CLOSURE_PASS):
        return verdict
    blocker = _closed_effect_blocker(context, None, owned_paths, kind)
    if blocker is not None:
        # Keep the fresh receipt, so the blocker still names the bounded scan it demoted.
        return refutation.Verdict(blocker.status, blocker.code, blocker.detail, receipt=receipt)
    return refutation.Verdict(DOCUMENTED, DOCUMENTED_CODE, verdict.detail, receipt=receipt)


def _non_applicability_verdict(identifier: str, kind: str, decision: dict[str, Any],
                               owned_paths: set[str],
                               context: dict[str, Any] | None) -> refutation.Verdict:
    """Judge a DOES_NOT_APPLY decision against exact, current inputs.

    A decision without a stored witness is judged by a fresh closure run over its
    exact owned census (``_census_verdict``).  A stored witness must bind instead: the
    expected review identity comes from this object's owned surfaces and the installed
    mechanism, never from the witness.  The basis is the witness's own claim, so an
    audited document is reported as AUDITED_NOT_ESTABLISHED instead of a mismatch.  No
    installed closure yields ESTABLISHED: a clean fresh run is a bounded observation
    that keeps its receipt.  The census precondition demotes that observation to
    UNKNOWN but never a FAIL, because FAIL outranks UNKNOWN.  Only a clean receipt whose
    owned effect audit also ran clean is DOCUMENTED; the caller still requires the
    decision's own reason and current owned evidence.
    """
    if context is None:
        return refutation.Verdict(refutation.UNKNOWN, "REFUTATION_CONTEXT_ABSENT", "")
    witness = decision.get(REFUTATION)
    if witness is None:
        return _census_verdict(identifier, kind, decision, owned_paths, context)
    module = _review_module(owned_paths)
    if module is None:
        return refutation.Verdict(refutation.UNKNOWN, "REVIEW_MODULE_UNBOUND", "")
    basis = witness.get("basis") if type(witness) is dict else None
    if type(basis) is not str or basis not in refutation.BASES:
        basis = refutation.BASIS_EXECUTABLE_CLOSURE
    expected = refutation.ExpectedReview(
        object_id=identifier,
        kind=kind,
        basis=basis,
        review_module=module,
        review_mechanism_digest=context["mechanism_digest"],
        review_row_digest=value_digest({key: item for key, item in decision.items()
                                        if key != REFUTATION}),
    )
    audited = (type(witness) is dict and basis == refutation.BASIS_EXECUTABLE_CLOSURE
               and context.get("read") is not None)
    closed_effect = _closed_effect_blocker(context, module, owned_paths, kind) if audited else None
    verdict = refutation.establish_dne_witness(
        witness, expected=expected, inventory=context["inventory"], read=context.get("read"))
    if closed_effect is not None and verdict.status != refutation.FAIL:
        # Keep the fresh receipt, so the blocker still names the bounded scan it demoted.
        return refutation.Verdict(closed_effect.status, closed_effect.code, closed_effect.detail,
                                  receipt=verdict.receipt)
    if verdict.code == "EXPECTED_MALFORMED":
        return refutation.Verdict(refutation.UNKNOWN, "REVIEW_IDENTITY_UNBINDABLE", verdict.detail)
    if (audited and verdict.status == refutation.UNKNOWN and verdict.code == refutation.BOUNDED_ABSENCE_CODE
            and verdict.receipt is not None and verdict.receipt["status"] == refutation.CLOSURE_PASS):
        # A fresh clean receipt over a clean owned audit is documented, never established.
        return refutation.Verdict(DOCUMENTED, DOCUMENTED_CODE, verdict.detail, receipt=verdict.receipt)
    return verdict


def _non_applicability_finding(identifier: str, kind: str, verdict: refutation.Verdict,
                               support: str, support_reason: str, *, required: bool) -> dict[str, Any]:
    """State exactly why a DOES_NOT_APPLY claim does not remove the kind's obligations.

    A kind that adds no obligation has none to keep, so the message says only that
    nothing was removed; it never claims obligations that do not exist.
    """
    failed = verdict.status == refutation.FAIL or support == "FAIL"
    consequence = ("its obligations remain required." if required
                   else "it adds no obligation, so no obligation is removed; the unestablished claim still blocks admission.")
    if verdict.status == DOCUMENTED:
        # The scan and the audit are clean, so only the decision's own support keeps it out.
        reason = (kind + " declares DOES_NOT_APPLY, but that claim is not admitted: its fresh closure scan and "
                  "owned effect audit are clean (" + verdict.code + "), yet its reason and evidence do not bind "
                  "current owned bytes; " + consequence + " " + support_reason)
    else:
        reason = (kind + " declares DOES_NOT_APPLY, but that claim is "
                  + verdict.status + " (" + verdict.code + "); " + consequence)
        if support != "PASS":
            reason += " " + support_reason
    receipt = verdict.receipt
    if receipt is not None and receipt["status"] == refutation.CLOSURE_PASS:
        # State exactly what the clean scan supports, so a bounded observation is never read as proof.
        reason += (" The fresh closure scan of " + str(len(receipt["anchors"]))
                   + " anchored files found no registered boundary reference (census "
                   + receipt["census_digest"] + ", closure " + receipt["closure_digest"]
                   + ", receipt " + receipt["receipt_digest"] + "). It supports only the claim: "
                   + str(refutation.closure_claim(kind)) + " A finite scan does not establish non-applicability.")
    if verdict.code == _CLOSED_EFFECT_NOT_CLOSED:
        reason += (" The owned closed-effect audit is not CLOSED; first underlying blocker: "
                   + verdict.detail + ".")
    elif verdict.code == _EMPTY_CENSUS:
        reason += " The owned census holds no substantive source to audit."
    elif verdict.status == refutation.UNKNOWN and verdict.detail and verdict.code != refutation.BOUNDED_ABSENCE_CODE:
        # Name what stopped the claim, such as the file and identifier a fresh scan found.
        reason += " Blocker detail: " + verdict.detail + "."
    if verdict.status == DOCUMENTED:
        next_action = _NEXT_ACTION_SUPPORT
    elif verdict.status == refutation.FAIL:
        next_action = _NEXT_ACTION_CONTRADICTION
    elif failed:
        next_action = _NEXT_ACTION_EVIDENCE
    elif verdict.code == _EMPTY_CENSUS:
        next_action = _NEXT_ACTION_EMPTY_CENSUS
    elif verdict.code in _CLOSED_EFFECT_CODES:
        next_action = _NEXT_ACTION_CLOSED_EFFECT
    elif verdict.code == refutation.REFERENCE_CODE:
        next_action = _NEXT_ACTION_REFERENCE
    elif verdict.code == refutation.BOUNDED_ABSENCE_CODE:
        next_action = _NEXT_ACTION_BOUNDED
    else:
        next_action = _NEXT_ACTION_ESTABLISH
    return finding("NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED", "FAIL" if failed else "UNKNOWN",
                   "VSTD-T0.2", reason, next_action, object_id=identifier)


def binding_status(binding: dict[str, Any] | None, files: dict[str, str],
                   owned_paths: set[str]) -> tuple[str, str]:
    """Check support presence and byte identity, never the truth of prose."""
    if binding is None or not binding["reason"].strip() or not binding["evidence"]:
        return "UNKNOWN", "Provide a repository-specific reason and current source evidence."
    references = binding["evidence"]
    if any(ref["path"] == "objects.vstd" or files.get(ref["path"]) != ref["sha256"] for ref in references):
        return "FAIL", "An evidence reference is missing, stale or self-referential."
    if not any(ref["path"] in owned_paths for ref in references):
        return "UNKNOWN", "Bind at least one source file owned by this object, not only an unrelated document."
    return "PASS", "The stated reason and evidence references are present and bind current owned bytes; semantic fulfillment is not established."


def declaration_status(binding: dict[str, Any] | None, fields: tuple[str, ...]) -> dict[str, Any]:
    """Ask each named question; a reason and file hash cannot answer it implicitly.

    Empty declarations are unfinished work (UNKNOWN). Extra keys are a contract
    error (FAIL), not alternate spellings that silently satisfy a different field.
    Text is a source-bound declaration, never proof that the program enforces it.
    """
    declaration = binding.get("declaration", {}) if binding else {}
    missing = [field for field in fields if not declaration.get(field, "").strip()]
    unexpected = sorted(set(declaration) - set(fields))
    reason = ("Remove unregistered declaration fields: " + ", ".join(unexpected) + "." if unexpected else
              "Describe these required declaration fields: " + ", ".join(missing) + "." if missing else
              "All named declaration fields are present; their truth is not independently established.")
    return {"status": "FAIL" if unexpected else "UNKNOWN" if missing else "PASS", "reason": reason,
            "missing_declaration_fields": missing, "unexpected_declaration_fields": unexpected}


def _exact_required_binding_index(
        rows: Sequence[dict[str, Any]], registry: dict[str, KindContract],
        decisions: Sequence[dict[str, str]],
) -> dict[str, dict[str, tuple[dict[str, Any], str]]]:
    """Index the caller's selected Tier 0 projection from the sole root reason ledger."""
    if not decisions:
        return {}
    owners = {row["object_id"] for row in rows}
    registered: dict[str, dict[str, Any]] = {}
    for contract in requirements_for(registry, registry):
        coordinate = contract["id"]
        if not coordinate.startswith(contract["kind"] + "-0."):
            continue
        if coordinate in registered:
            raise ValueError("NAMESPACE_REQUIRED_BINDING_CONTRACT_AMBIGUOUS")
        registered[coordinate] = contract
    bindings: dict[str, dict[str, tuple[dict[str, Any], str]]] = {}
    reason_ids: set[str] = set()
    for decision in decisions:
        if (
            type(decision) is not dict
            or set(decision) != {"object_id", "coordinate", "reason_id", "decision"}
            or any(type(value) is not str or not value for value in decision.values())
            or decision["decision"] != "REQUIRED"
        ):
            raise ValueError("NAMESPACE_REQUIRED_BINDING_DECISION_INVALID")
        owner = decision["object_id"]
        coordinate = decision["coordinate"]
        reason_id = decision["reason_id"]
        if owner not in owners:
            raise ValueError("NAMESPACE_REQUIRED_BINDING_OWNER_OUTSIDE_SCOPE")
        if coordinate not in registered:
            raise ValueError("NAMESPACE_REQUIRED_BINDING_COORDINATE_UNREGISTERED")
        owner_bindings = bindings.setdefault(owner, {})
        if coordinate in owner_bindings or reason_id in reason_ids:
            raise ValueError("NAMESPACE_REQUIRED_BINDING_DUPLICATE")
        owner_bindings[coordinate] = (registered[coordinate], reason_id)
        reason_ids.add(reason_id)
    return bindings


def assess_classification(rows: list[dict[str, Any]], registry: dict[str, KindContract],
                          discovery: dict[str, Any], *,
                          consequence_kinds: dict[str, list[str]] | None = None,
                          refutation_context: dict[str, Any] | None = None,
                          documented_applicability_answers: Sequence[dict[str, str]] = (),
                          exact_required_bindings: Sequence[dict[str, str]] = (),
                          documentary_source_denials: dict[tuple[str, str], tuple[str, str]] | None = None,
                          derived_item_limit: int = MAX_DERIVED_ITEMS,
                          derived_byte_limit: int = MAX_DERIVED_BYTES) -> dict[str, Any]:
    """Derive requirements before evaluating labels: changing a label cannot prune them.

    Without a ``refutation_context`` no DOES_NOT_APPLY can be admitted, so every
    non-applicability claim keeps its kind's obligations and blocks.
    """
    independent_bindings = _exact_required_binding_index(rows, registry, exact_required_bindings)
    documented_answers: dict[tuple[str, str], dict[str, str]] = {}
    for answer in documented_applicability_answers:
        if (
            type(answer) is not dict
            or set(answer) != {
                "reason_id", "object_id", "object_kind", "decision",
            }
            or any(type(answer[field]) is not str for field in answer)
            or answer["decision"] != "APPLIES"
        ):
            raise ValueError("NAMESPACE_DOCUMENTED_APPLICABILITY_ANSWER_INVALID")
        key = (answer["object_id"], answer["object_kind"])
        if key in documented_answers:
            raise ValueError("NAMESPACE_DOCUMENTED_APPLICABILITY_ANSWER_DUPLICATE")
        documented_answers[key] = answer

    surfaces = {row["surface_id"]: row for row in discovery["surfaces"]}
    files = {row["path"]: row["sha256"] for row in discovery["census"]["files"]}
    findings, required, objects, verdicts = [], [], [], []
    obligation_contracts: dict[str, dict[str, Any]] = {}
    derived_items = 0
    derived_bytes = 0

    def append_bounded(target: list[dict[str, Any]], item: dict[str, Any]) -> None:
        nonlocal derived_bytes
        derived_bytes += len(canonical_bytes(item))
        if derived_bytes > derived_byte_limit:
            raise ValueError("NAMESPACE_DERIVATION_OUTPUT_CAPACITY")
        target.append(item)

    def record_finding(item: dict[str, Any]) -> None:
        append_bounded(findings, item)

    # Every installed semantic kind except the deliberately generic OBJECT is
    # an applicability question.  Reviewing only additive refinements allowed
    # an AGENT, BOT, SIM, or other original kind to be labeled OBJECT and avoid
    # its higher-tier route denominator whenever no explicit marker was present.
    # Missing decisions stay UNKNOWN; current owned evidence may support a
    # bounded DOES_NOT_APPLY statement, but a label or lexical hint is never
    # promoted into semantic proof.
    review_kinds = set(registry) - {"OBJECT"}
    for row in rows:
        identifier = row["object_id"]
        owned = [surfaces[key] for key in row["surfaces"] if key in surfaces]
        owned_paths = {surface["path"] for surface in owned}
        declared = {kind for label in [row["kind"], *row["specializations"]]
                    for kind in ancestors(registry, label)}
        source = {kind for surface in owned for kind in surface["source_kinds"]}
        hints = {kind for surface in owned for kind in surface["hints"]}
        consequential = set((consequence_kinds or {}).get(identifier, []))
        effective = set(declared)
        necessary = set(declared)
        triggers: dict[str, list[str]] = {}

        def include(kind: str, trigger: str, *, is_necessary: bool) -> None:
            for ancestor in ancestors(registry, kind):
                effective.add(ancestor)
                if is_necessary:
                    necessary.add(ancestor)
                triggers.setdefault(ancestor, []).append(trigger + (
                    " Inherited through " + kind + "." if ancestor != kind else ""))

        for label in [row["kind"], *row["specializations"]]:
            include(label, "Manifest declares " + label + ".", is_necessary=True)
        decisions = []
        if not row["reason"].strip():
            record_finding(finding("NAMESPACE_OBJECT_REASON_REQUIRED", "UNKNOWN", "VSTD-T0.6",
                "This object's role has no repository-specific reason.", "Describe why these exact surfaces belong to this object.", object_id=identifier))
        if any(surface["unresolved_marker"] for surface in owned):
            record_finding(finding("NAMESPACE_SOURCE_LABEL_UNRESOLVED", "UNKNOWN", "VSTD-T0.2",
                "A source kind annotation is not a supported literal nonempty collection for its source language.",
                "Use literal kind names or supply a supported discovery adapter; the subject is never executed.", object_id=identifier))
        reviews = sorted(review_kinds | source | hints | consequential | row["classification"].keys())
        derived_items += len(reviews)
        if derived_items > derived_item_limit:
            raise ValueError("NAMESPACE_DERIVATION_CAPACITY")
        for kind in reviews:
            if kind not in registry:
                record_finding(finding("NAMESPACE_SOURCE_KIND_UNREGISTERED", "FAIL", "VSTD-T0.2",
                    "Source declares unregistered kind " + kind + ".", "Register its additive contract; do not substitute OBJECT.", object_id=identifier))
                continue
            decision = row["classification"].get(kind)
            support, reason = binding_status(decision, files, owned_paths)
            documented_answer = documented_answers.get((identifier, kind))
            reason_applies = documented_answer is not None
            if reason_applies and (
                decision is None
                or decision.get("status") not in {"UNRESOLVED", "DOES_NOT_APPLY"}
            ):
                raise ValueError("NAMESPACE_DOCUMENTED_APPLICABILITY_TARGET_NOT_ANSWERABLE")
            adopted = kind in declared or kind in source or kind in consequential or bool(decision and decision["status"] == "APPLIES")
            # Evidence-bearing UNRESOLVED is an explicit repository selection of
            # a conditional candidate.  Keep its obligations in the denominator
            # even when that evidence is stale, so freshness failure cannot erase
            # work.  This does not adopt the kind or turn uncertainty into APPLIES;
            # an empty draft entry remains inert unless another trigger selects it.
            conditional_candidate = bool(decision and decision["status"] == "UNRESOLVED"
                                         and decision["evidence"])
            # No installed closure establishes non-applicability.  A DOES_NOT_APPLY is
            # admitted as DOCUMENTED only when its reason and current owned evidence, its
            # fresh clean closure receipt and the clean owned effect audit all hold.
            # Prose, source hashes, audited review, stale, forged or unavailable
            # witnesses, and DOCUMENTED claims, never remove what a hint, source,
            # consequence or declaration already requires; unadmitted claims block PASS.
            # They do not add obligations for kinds that nothing selected, which
            # keeps the derived denominator bounded like any undetermined kind.
            # A documented APPLIES answer may conservatively supersede a compiled
            # denial for obligation retention.  The compiled decision remains in
            # the assessment row and semantic adoption remains NOT_ESTABLISHED;
            # only the unsafe subtraction and its blocker are disabled.
            non_applicable = bool(
                decision
                and decision["status"] == "DOES_NOT_APPLY"
                and not reason_applies
            )
            witness = (_non_applicability_verdict(identifier, kind, decision, owned_paths, refutation_context)
                       if non_applicable else None)
            bounded_source = (documentary_source_denials or {}).get((identifier, kind))
            if bounded_source is not None:
                receipt_digest, unavailable_code = bounded_source
                if (unavailable_code not in {"UNSUPPORTED_LANGUAGE", "EMPTY_CENSUS"}
                        or witness is None or witness.status != refutation.UNKNOWN
                        or witness.code != unavailable_code or support != "PASS"
                        or kind in declared or kind in source or kind in consequential
                        or kind in hints or kind in effective or not non_applicable):
                    raise ValueError("NAMESPACE_DOCUMENTARY_SOURCE_DENIAL_INVALID")
                witness = refutation.Verdict(
                    DOCUMENTED, "REGISTERED_DOCUMENTARY_SOURCE_ONLY",
                    "The registered owner-source and selected consequence scope are bounded; represented roles remain separate.",
                    receipt={"receipt_digest": receipt_digest},
                )
            established = witness is not None and witness.is_established and support == "PASS"
            documented = witness is not None and witness.status == DOCUMENTED and support == "PASS"
            if witness is not None and established:
                # The fresh receipt's identity fields are what admission publishes to the
                # independent reconciler; nothing here is read back from the manifest.
                verdicts.append({"object_id": identifier, "kind": kind,
                    "status": refutation.ESTABLISHED,
                    "receipt_digest": witness.receipt["receipt_digest"],
                    "closure_digest": witness.receipt["closure_digest"],
                    "decision_row_digest": witness.receipt["decision_row_digest"]})
            open_non_applicability = non_applicable and not (established or documented)
            # Only an establishment refutes a hint; a DOCUMENTED claim is never published as one.
            refuted = established and not adopted
            supported_cross_root = bool(
                decision
                and decision["status"] == "APPLIES"
                and support == "PASS"
                and registry[kind].extends is None
            )
            if kind in source:
                locations = [surface["surface_id"] for surface in owned if kind in surface["source_kinds"]]
                include(kind, "Source declares " + kind + " at "
                    + _bounded_explanation(locations, noun="source surfaces") + ".", is_necessary=True)
            if decision and decision["status"] == "APPLIES":
                include(kind, "Repository applicability declaration: " + decision["reason"], is_necessary=True)
            if kind in consequential:
                include(kind, "Declared consequence graph requires " + kind + "; simulation or generic labels cannot erase an external path.", is_necessary=True)
            if kind in hints and not refuted:
                locations = [surface["surface_id"] for surface in owned if kind in surface["hints"]]
                include(kind, "Unrefuted source hint at "
                    + _bounded_explanation(locations, noun="hint surfaces") + ".", is_necessary=False)
            if conditional_candidate:
                include(kind, "Repository selected " + kind +
                    " as an evidence-bearing unresolved applicability candidate.", is_necessary=False)
            if reason_applies:
                include(
                    kind,
                    "reasons.vstd: APPLIES; adoption/source truth remain "
                    "NOT_ESTABLISHED.",
                    is_necessary=True,
                )
            if adopted and kind not in declared and not supported_cross_root:
                record_finding(finding("NAMESPACE_LABEL_CONTRADICTS_SOURCE", "FAIL", "VSTD-T0.2",
                    kind + " is required by a source, applicability or consequence declaration but absent from this object's labels.",
                    "Use kind " + kind + " or a compatible specialization; its obligations remain required meanwhile.", object_id=identifier))
            if adopted and decision and decision["status"] == "DOES_NOT_APPLY":
                record_finding(finding("NAMESPACE_REFUTATION_CONTRADICTS_DECLARATION", "FAIL", "VSTD-T0.2",
                    "The non-applicability statement contradicts a declared " + kind + " role.",
                    "Resolve the contradiction with source evidence; a reason alone cannot override it.", object_id=identifier))
            # Every installed non-generic kind is considered, even when no name
            # hints exist. Absence of a heuristic match is not evidence of
            # absence for either an original kind or an additive refinement.
            unresolved = (
                decision is None
                or decision["status"] == "UNRESOLVED"
                or support != "PASS"
            ) and not (reason_applies and support != "FAIL")
            if witness is not None and open_non_applicability:
                record_finding(_non_applicability_finding(identifier, kind, witness, support, reason,
                                                          required=kind in effective))
            elif unresolved:
                status = "FAIL" if support == "FAIL" else "UNKNOWN"
                if decision and decision["status"] == "UNRESOLVED" and support == "PASS":
                    reason = "Current evidence is bound, but applicability has not been decided."
                record_finding(finding("NAMESPACE_CLASSIFICATION_UNRESOLVED", status, "VSTD-T0.2",
                    kind + ": " + reason, "Record APPLIES or an evidenced DOES_NOT_APPLY reason for this kind.", object_id=identifier))
            decision_result = {"kind": kind, "declared": kind in declared, "source_declared": kind in source,
                "hinted": kind in hints, "decision": decision["status"] if decision else "UNRESOLVED",
                "support_status": support,
                "non_applicability": ("EXECUTABLE_WITNESS_ESTABLISHED" if established
                                      else DOCUMENTED if documented else "NOT_ESTABLISHED"),
                "refutation_status": witness.status if witness else None,
                "refutation_code": witness.code if witness else None,
                "refutation_receipt_digest": (witness.receipt["receipt_digest"]
                                              if witness is not None and witness.receipt is not None else None),
                "semantic_classification_status": "NOT_ESTABLISHED"}
            if reason_applies:
                # The profile below defines the four omitted constants once.
                # Their absence is representational only: the compiled decision
                # remains visible, while non-applicability and source truth stay
                # NOT_ESTABLISHED.
                for field in (
                    "non_applicability",
                    "refutation_status",
                    "refutation_code",
                    "refutation_receipt_digest",
                ):
                    decision_result.pop(field)
                decision_result.update(
                    detail_profile=DOCUMENTED_APPLIES_RETENTION_PROFILE,
                    reason_decision="APPLIES",
                    reason_status="DOCUMENTED",
                    reason_id=documented_answer["reason_id"],
                )
            decisions.append(decision_result)
        obligations = requirements_for(registry, effective)
        explicit_bindings = independent_bindings.get(identifier, {})
        if explicit_bindings:
            already_required = {obligation["id"] for obligation in obligations}
            obligations.extend(contract for coordinate, (contract, _) in sorted(explicit_bindings.items())
                               if coordinate not in already_required)
        derived_items += len(obligations) + len(effective)
        if derived_items > derived_item_limit:
            raise ValueError("NAMESPACE_DERIVATION_CAPACITY")
        expected = {obligation["id"] for obligation in obligations}
        for extra in sorted(set(row["obligations"]) - expected):
            record_finding(finding("NAMESPACE_OBLIGATION_NOT_APPLICABLE_OR_REGISTERED", "FAIL", "VSTD-T0.5",
                "The declaration includes an obligation outside the derived kind contract: " + extra,
                "Correct the exact identifier or classification; requirements cannot be self-invented.", object_id=identifier, obligation_id=extra))
        for obligation in obligations:
            contract = dict(obligation)
            previous_contract = obligation_contracts.setdefault(
                obligation["id"], contract,
            )
            if previous_contract != contract:
                raise ValueError("NAMESPACE_OBLIGATION_CONTRACT_IDENTITY_AMBIGUOUS")
            binding = row["obligations"].get(obligation["id"])
            status, reason = binding_status(binding, files, owned_paths)
            declaration = declaration_status(binding, obligation["declaration_fields"])
            if declaration["status"] == "FAIL" or (status != "FAIL" and declaration["status"] != "PASS"):
                status = declaration["status"]
            if declaration["status"] != "PASS":
                reason += " " + declaration["reason"]
            explicit_binding = explicit_bindings.get(obligation["id"])
            trigger_set = set(triggers[obligation["kind"]] if explicit_binding is None
                              else triggers.get(obligation["kind"], ()))
            if explicit_binding is not None:
                _, reason_id = explicit_binding
                trigger_set.add("Exact Tier 0 obligation REQUIRED by reasons.vstd:" + reason_id + ".")
            trigger_values = sorted(trigger_set)
            exact_applicability = " ".join(trigger_values)
            required_row = {
                "id": obligation["id"],
                "kind": obligation["kind"],
                "contract_profile": SHARED_OBLIGATION_CONTRACT_PROFILE,
                "contract_digest": value_digest(contract),
                "object_id": identifier, "applicability_reason": exact_applicability,
                "necessity": (
                    "NECESSARY" if explicit_binding is not None or obligation["kind"] in necessary
                    else "CONDITIONAL_UNRESOLVED"
                ),
                "repository_reason": binding["reason"] if binding else None, "status": status,
                "declaration": binding.get("declaration", {}) if binding else {},
                "declaration_status": declaration["status"],
                "missing_declaration_fields": declaration["missing_declaration_fields"],
                "unexpected_declaration_fields": declaration["unexpected_declaration_fields"],
                "assessment_reason": reason, "semantic_fulfillment": "NOT_ESTABLISHED"}
            if binding is None:
                expected_missing = list(obligation["declaration_fields"])
                expected_assessment = (
                    "Provide a repository-specific reason and current source evidence. "
                    "Describe these required declaration fields: "
                    + ", ".join(expected_missing)
                    + "."
                )
                if (
                    status != "UNKNOWN"
                    or required_row["repository_reason"] is not None
                    or required_row["declaration"] != {}
                    or required_row["declaration_status"] != "UNKNOWN"
                    or required_row["missing_declaration_fields"] != expected_missing
                    or required_row["unexpected_declaration_fields"] != []
                    or required_row["assessment_reason"] != expected_assessment
                    or required_row["semantic_fulfillment"] != "NOT_ESTABLISHED"
                ):
                    raise ValueError("NAMESPACE_MISSING_BINDING_PROFILE_MISMATCH")
                for field in (
                    "repository_reason",
                    "declaration",
                    "declaration_status",
                    "missing_declaration_fields",
                    "unexpected_declaration_fields",
                    "assessment_reason",
                    "semantic_fulfillment",
                ):
                    required_row.pop(field)
                required_row["detail_profile"] = MISSING_OBLIGATION_BINDING_PROFILE
            if status == "PASS":
                # The manifest binding is authoritative.  Keep exact identity,
                # field names and outcomes here, while replacing only verbose
                # successful prose with a digest-bound preview.  A consumer can
                # resolve the reference without guessing an array position.
                exact_declaration = binding.get("declaration", {})
                _, applicability, applicability_digest = _trigger_summary(trigger_values)
                required_row.update(
                    detail_profile="BOUNDED_PASS_REFERENCE",
                    binding_reference={
                        "source": "objects.vstd",
                        "object_id": identifier,
                        "obligation_id": obligation["id"],
                    },
                    binding_digest=value_digest(binding),
                    contract_digest=value_digest(obligation),
                    repository_reason_digest=value_digest(binding["reason"]),
                    declaration_digest=value_digest(exact_declaration),
                    applicability_reason_digest=applicability_digest,
                    applicability_reason=applicability,
                    repository_reason=_bounded_text_summary(
                        binding["reason"],
                        limit=MAX_PASS_REASON_SUMMARY_BYTES,
                        reference="repository_reason_digest",
                    ),
                    declaration={
                        field: _bounded_text_summary(
                            value,
                            limit=MAX_PASS_DECLARATION_VALUE_SUMMARY_BYTES,
                            reference="declaration_digest",
                        )
                        for field, value in exact_declaration.items()
                    },
                )
            append_bounded(required, required_row)
            if status != "PASS":
                repair_fields = [
                    *declaration["missing_declaration_fields"],
                    *declaration["unexpected_declaration_fields"],
                ]
                next_action = (
                    "Correct the exact declaration field(s): "
                    + ", ".join(repair_fields)
                    + "; then rerun."
                    if binding is not None and repair_fields
                    else (
                        "Repair the referenced required-obligation row using its "
                        "assessment and shared obligation contract, then rerun."
                    )
                )
                unresolved_finding = finding(
                    "NAMESPACE_OBLIGATION_EVIDENCE_UNRESOLVED",
                    status,
                    "VSTD-T0.6",
                    (
                        "Why required: "
                        + obligation["reason"]
                        + " The referenced required-obligation assessment is unresolved; "
                        "its exact assessment and contract are retained by object_id "
                        "and obligation_id."
                    ),
                    next_action,
                    object_id=identifier,
                    obligation_id=obligation["id"],
                )
                unresolved_finding["detail_profile"] = (
                    REQUIRED_OBLIGATION_FINDING_PROFILE
                )
                record_finding(unresolved_finding)
        kind_summaries = {
            kind: _trigger_summary(values)
            for kind, values in sorted(triggers.items())
        }
        object_row = {"object_id": identifier, "declared_kinds": sorted(declared),
                        "effective_kinds": sorted(effective), "classification": decisions,
                        "necessary_kinds": sorted(necessary),
                        "kind_reasons": {kind: summary[0] for kind, summary in kind_summaries.items()},
                        "kind_reason_digests": {kind: summary[2] for kind, summary in kind_summaries.items()},
                        "required_obligation_ids": sorted(expected)}
        append_bounded(objects, object_row)
    result = {
              "detail_profiles": {
                  DOCUMENTED_APPLIES_RETENTION_PROFILE: {
                      "non_applicability": "NOT_ESTABLISHED",
                      "refutation_status": None,
                      "refutation_code": None,
                      "refutation_receipt_digest": None,
                  },
                  MISSING_OBLIGATION_BINDING_PROFILE: {
                      "repository_reason": None,
                      "declaration": {},
                      "declaration_status": "UNKNOWN",
                      "missing_declaration_fields": "obligation_contracts[id].declaration_fields",
                      "unexpected_declaration_fields": [],
                      "assessment_reason": (
                          "Provide a repository-specific reason and current source evidence. "
                          "Describe these required declaration fields: "
                          "{obligation_contracts[id].declaration_fields}."
                      ),
                      "semantic_fulfillment": "NOT_ESTABLISHED",
                  },
                  REQUIRED_OBLIGATION_FINDING_PROFILE: {
                      "assessment_reference": "required_obligations[object_id,id]",
                      "contract_reference": "obligation_contracts[id]",
                  },
              },
              "obligation_contracts": [
                  obligation_contracts[key]
                  for key in sorted(obligation_contracts)
              ],
              "objects": objects, "required_obligations": required, "findings": findings,
              "non_applicability_verdicts": sorted(verdicts, key=lambda row: (row["object_id"], row["kind"])),
              "derived_item_count": derived_items, "derived_output_bytes": 0}
    # Include the envelope itself in the byte claim.  The integer reaches a
    # fixed point after at most a few digit-width changes.
    for _ in range(4):
        materialized = len(canonical_bytes(result))
        if result["derived_output_bytes"] == materialized:
            break
        result["derived_output_bytes"] = materialized
    if len(canonical_bytes(result)) > derived_byte_limit:
        raise ValueError("NAMESPACE_DERIVATION_OUTPUT_CAPACITY")
    return result

# ======================================================================================
# Joined (composed) closed-effect audit.
# Compose closed-effect audits along project imports (meta-verified module summaries).
#
# Agent-written (Claude, 2026-12-26), not yet read by Tyler.
#
# ``package_original_kind_review.audit_closed_effects`` judges one explicit owned path set
# and treats every project import outside it as a blocker.  This module reuses that exact
# audit, unchanged, as a once-proven summary of each imported module and composes the
# summaries:
#
# * A project module that an owned file imports, or whose definitions an owned file calls,
#   is audited by the same function over its own unit: the module itself, or the whole
#   import cycle it belongs to.  The unit's audit is bound to the census digest of every
#   file in it.
# * An import or call into that unit is discharged only when the unit's own composed audit
#   is CLOSED with no blocker.  Its consequences are then carried into the importer's
#   consequences, so a write anywhere in the unit is still a write of the importer.  The
#   union over-approximates what any one call can do.
# * ``getattr(value, "name"[, default])`` and ``hasattr(value, "name")`` with a literal
#   identifier name read one named attribute, which the audit already treats as plain
#   attribute access.  Such a blocker is discharged.  A computed name, ``setattr``,
#   ``delattr`` and every other dynamic operation still block.  The same holds when the name
#   is drawn from a finite set fixed in the source: a loop over a literal tuple, list or set
#   of identifier strings, over the identifier keys of a dict literal bound once, or over
#   ``dataclasses.fields(...)`` / ``__dataclass_fields__`` (a dataclass field name).
#
# * A method call on ``self`` or ``cls`` inside a project class, or on a local name bound
#   exactly once in the same function to a call of a project class, resolves to that
#   method's definitions: the class, its project bases and, for ``self``/``cls``, every
#   project subclass in the census (the census is the closed world).  It is discharged only
#   when every definition sits in the owned set or in a proven unit, no assignment anywhere
#   in the census writes an attribute of that name, and no class on the path defines
#   ``__getattr__``, ``__getattribute__``, ``__new__`` or a metaclass.
#
# * A method call on a name bound exactly once (in its function, or at module level and
#   never rebound) to an expression of a known builtin type, a compiled ``re`` pattern or a
#   project class is resolved by that type.  Builtin method results are typed only through
#   ``BUILTIN_RETURN_TYPES``, a table the tests check by calling each method.  A builtin or
#   pattern method is discharged only when the installed audit already counts it pure
#   (``_PURE_METHODS``; the reviewed ``re.`` prefix for patterns).
#
# * A method call on a parameter of a project top-level function resolves through that
#   function's callers: every census reference to the function must be a direct call, and
#   at every call the argument for that parameter must have a type (by the rules above) for
#   which the method resolves and is proven.  A function with no census caller stays open.
#
# * Importing a module runs only its top level.  An import that the module's full proof
#   cannot discharge is discharged when the module's import-time code is proven: the same
#   audit runs over a copy of every census module in which each function body that no
#   import-time code can reach is replaced by ``pass``.  In that copy only attribute
#   reads, typed builtin receivers and further imports may be discharged; any call into
#   project code, any decorator other than ``dataclasses.dataclass``, ``property``,
#   ``staticmethod`` and ``classmethod``, and any class whose bases are not project
#   classes, ``object`` or builtin types stays a blocker.
#
# * A method call on an expression receiver (a call result, a subscript, ``(a / b)``) is
#   handled as the base audit handles a named receiver: a method whose name the base audit
#   maps to an effect channel (``read_bytes``, ``write_text``, ``unlink`` ...) is an
#   accounted consequence on that channel, and a pure method on an expression of a known
#   builtin type is pure.  Any other method on such a receiver stays a blocker.
#
# Receiver and caller resolution treat the census as the whole program: a subclass or a
# caller outside it is outside this claim, as it is outside the base audit's closure.
#
# Nothing here widens the base audit: a blocker that is not discharged by one of the two
# rules above is reported verbatim, and the composed result is CLOSED only when no blocker
# remains.  The result names every discharged blocker and the unit that discharged it.
# ======================================================================================
import ast
import json
import dataclasses
from typing import Iterable, Mapping


# Agent update (Claude, 2026-12-27), not yet read by Tyler.  Speed only.  The composer parses
# each census file once and never changes a tree after that (the import-time view strips its
# own fresh parse before it is frozen).  Walking a frozen subtree again gives the same nodes
# in the same order, so the first walk's list is kept and returned again.  A tree that was
# never frozen is walked afresh every time, exactly as before.
_FROZEN_ROOTS: list[ast.AST] = []      # strong references: a frozen node's id stays its own
_FROZEN_IDS: set[int] = set()
_WALKS: dict[int, tuple[ast.AST, list[ast.AST]]] = {}   # node id -> (node, its walk)
# A census file's frozen parse and its frozen import-time view, by path and exact digest, so
# composers over the same bytes share them instead of parsing again.
_PARSED: dict[tuple[str, str], ast.AST] = {}
_IMPORT_VIEWS: dict[tuple[str, str], tuple[frozenset[str], ast.AST]] = {}
_fs_cache_global(__name__, "_FROZEN_ROOTS", "_FROZEN_IDS", "_WALKS", "_PARSED",
                        "_IMPORT_VIEWS", "_SCOPE_FACTS", "_JOINED_COMPOSERS", "_PREFETCH_TASK",
                        "_PREFETCH_CONTEXT")


def _bfs_nodes(root: ast.AST) -> list[ast.AST]:
    """Return all AST nodes in exact ``ast.walk`` BFS order without generator frames."""
    ast_cls = ast.AST
    list_cls = list
    nodes: list[ast.AST] = [root]
    append = nodes.append
    index = 0
    while index < len(nodes):
        node = nodes[index]
        index += 1
        for field in node._fields:
            value = getattr(node, field, None)
            if isinstance(value, ast_cls):
                append(value)
            elif isinstance(value, list_cls):
                for item in value:
                    if isinstance(item, ast_cls):
                        append(item)
    return nodes


def _freeze(tree: ast.AST) -> ast.AST:
    """Promise that ``tree`` will not change again, so its walks can be kept."""
    if id(tree) not in _FROZEN_IDS:
        _FROZEN_ROOTS.append(tree)
        _FROZEN_IDS.update(id(node) for node in _bfs_nodes(tree))
    return tree


def _walk(node: ast.AST) -> list[ast.AST] | Iterable[ast.AST]:
    """``_walk(node)``, kept for nodes of frozen trees."""
    key = id(node)
    if key not in _FROZEN_IDS:
        return _bfs_nodes(node)
    found = _WALKS.get(key)
    if found is None:
        found = _WALKS[key] = (node, _bfs_nodes(node))
    return found[1]


def _parsed(path: str, digest: str, raw: bytes) -> ast.AST:
    """The frozen parse of ``raw`` (whose digest the caller checked), shared by path and digest."""
    key = (path, digest)
    tree = _PARSED.get(key)
    if tree is None:
        tree = _PARSED[key] = _freeze(ast.parse(raw, filename=_fs_label(path)))
    return tree

review = effects
SCHEMA_VERSION = "verifier-composed-closed-effect-audit-1"
CLAIM_BOUNDARY = (
    "Composition of the installed closed-effect audit along project imports. Each unit "
    "is audited by the same function over exact census bytes; an escape into a unit is "
    "discharged only when that unit's composed audit is CLOSED with no blocker, and its "
    "consequences are carried. Literal-name getattr and hasattr read one attribute. "
    "Receivers resolve by single-binding types, project classes and census callers, "
    "treating the census as the whole program. Every other blocker remains."
)
_LITERAL_ATTRIBUTE_READS = frozenset({"getattr", "hasattr"})
_MAX_UNITS = 4096


@dataclass(frozen=True, slots=True)
class Discharge:
    blocker: str
    rule: str
    unit: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ComposedEffectAudit:
    schema_version: str
    status: str
    owned_paths: tuple[str, ...]
    units: tuple[tuple[str, ...], ...]
    consequences: tuple[tuple[str, str, int, int, str], ...]
    discharged: tuple[Discharge, ...]
    blockers: tuple[str, ...]
    claim_boundary: str
    evidence_digest: str
    base_evidence_digest: str = ""
    # Every census file whose code a discharge relied on, owned files included: the code
    # that may run when the owned code runs.  A caller that scans text for a kind's
    # boundary names scans these files too.
    footprint: tuple[str, ...] = ()


def _digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _module_path(dotted: str, census: Mapping[str, str]) -> str | None:
    """Return the census module that defines the longest importable prefix of ``dotted``."""
    parts = dotted.split(".")
    for end in range(len(parts), 0, -1):
        base = "/".join(parts[:end])
        for prefix in ("", "src/", "lib/"):
            for candidate in (prefix + base + ".py", prefix + base + "/__init__.py"):
                if candidate in census:
                    return candidate
    return None


def _literal_attribute_read(root: Path, blocker: str, trees: Any) -> bool:
    """True only for DYNAMIC_EXECUTION_UNRESOLVED on getattr/hasattr with a literal name."""
    parts = blocker.split(":")
    if len(parts) != 5 or parts[0] != "DYNAMIC_EXECUTION_UNRESOLVED" or parts[4] not in _LITERAL_ATTRIBUTE_READS:
        return False
    path, line, column = parts[1], parts[2], parts[3]
    if not (line.isdigit() and column.isdigit()):
        return False
    tree = trees(path) if callable(trees) else trees.get(path)
    if tree is None:
        return False
    for node in _walk(tree):
        if (isinstance(node, ast.Call) and node.lineno == int(line) and node.col_offset == int(column)
                and isinstance(node.func, ast.Name) and node.func.id == parts[4]):
            arity = (2, 3) if parts[4] == "getattr" else (2,)
            return (len(node.args) in arity and not node.keywords
                    and isinstance(node.args[1], ast.Constant) and type(node.args[1].value) is str
                    and node.args[1].value.isidentifier())
    return False


def _escape_target(blocker: str, census: Mapping[str, str]) -> str | None:
    """The census module an escape blocker leaves for, or None for any other blocker."""
    kind, _, rest = blocker.partition(":")
    if kind == "IMPORT_ESCAPES_OWNERSHIP":
        target = rest.rsplit(":", 1)[-1]
        return target if target in census else None
    if kind == "CALL_TARGET_UNRESOLVED":
        target = rest.rsplit(":", 1)[-1]
        if target.startswith("<") or "." not in target or not target[:1].isalpha():
            return None
        return _module_path(target, census)
    return None


import re as _re

PATTERN = _re.Pattern
# Return types of builtin methods, keyed by (receiver type, method).  The tests call every
# entry on a sample value and compare the result's type, so the table is checked, not trusted.
BUILTIN_RETURN_TYPES: dict[tuple[type, str], type] = {
    **{(str, m): str for m in ("strip", "lstrip", "rstrip", "lower", "upper", "casefold", "capitalize",
                                "title", "swapcase", "replace", "format", "join", "zfill", "rjust",
                                "ljust", "center", "expandtabs", "removeprefix", "removesuffix")},
    **{(str, m): list for m in ("split", "rsplit", "splitlines")},
    **{(str, m): tuple for m in ("partition", "rpartition")},
    (str, "encode"): bytes,
    **{(bytes, m): bytes for m in ("strip", "lstrip", "rstrip", "replace", "removeprefix", "removesuffix")},
    **{(bytes, m): list for m in ("split", "rsplit", "splitlines")},
    (bytes, "decode"): str, (bytes, "hex"): str,
    (dict, "copy"): dict, (list, "copy"): list, (set, "copy"): set, (set, "union"): set,
    (set, "intersection"): set, (frozenset, "union"): frozenset,
}
import collections as _collections
import weakref as _weakref

_COLLECTION_CONSTRUCTORS: dict[str, type] = {
    "collections.Counter": _collections.Counter, "collections.OrderedDict": _collections.OrderedDict,
    "collections.defaultdict": _collections.defaultdict, "collections.deque": _collections.deque,
}
_TEXT_FILE_READS = frozenset({"read", "readline"})
_BUILTIN_CONSTRUCTORS: dict[str, type] = {
    "str": str, "bytes": bytes, "bytearray": bytearray, "dict": dict, "list": list, "set": set,
    "tuple": tuple, "frozenset": frozenset,
}
_PATTERN_METHODS = frozenset({"match", "fullmatch", "search", "findall", "finditer", "sub", "subn", "split"})

# Agent update (Claude, 2026-12-26), not yet read by Tyler.  Standard-library callables that
# compute their result from their arguments alone: no file, process, network, clock,
# randomness or environment access and no callback argument.  Like the pure builtins the
# owned audit already accepts, they may use an argument's own data protocol (iteration,
# buffer, index); that is the same bar.  A call counts only when its spelling resolves to
# one of these through a single import of the standard module (or, for the builtin
# classmethods, an unbound builtin name) and no census module shadows that module.
# gzip.compress is left out: without an explicit mtime it reads the clock.
_PURE_STDLIB_FUNCTIONS = frozenset({
    "base64.b16decode", "base64.b16encode", "base64.b32decode", "base64.b32encode",
    "base64.b64decode", "base64.b64encode", "base64.b85decode", "base64.b85encode",
    "base64.urlsafe_b64decode", "base64.urlsafe_b64encode",
    "binascii.crc32", "binascii.hexlify", "binascii.unhexlify",
    "gzip.decompress", "hmac.compare_digest", "html.escape",
    "pathlib.PurePosixPath", "struct.calcsize", "struct.pack", "struct.unpack",
    "types.MappingProxyType", "zlib.adler32", "zlib.compress", "zlib.crc32", "zlib.decompress",
    "hashlib.blake2b", "hashlib.blake2s", "hashlib.md5", "hashlib.sha1", "hashlib.sha224",
    "hashlib.sha256", "hashlib.sha384", "hashlib.sha3_256", "hashlib.sha3_512", "hashlib.sha512",
})
# Agent update (Claude, 2026-12-26), not yet read by Tyler.  A module name bound once to a
# function of these standard modules may be called by that name (see _pure_function_alias);
# their functions compute from their arguments and take no callback.
_ALIASABLE_STDLIB_PREFIXES = ("math.", "statistics.")
# statistics.NormalDist methods that read only its stored mean and deviation and their
# arguments.  samples() draws random numbers and is left out.
_NORMAL_DIST_PURE_METHODS = frozenset({"cdf", "inv_cdf", "overlap", "pdf", "quantiles", "zscore"})
# random.Random methods that change only the generator's own state and read their arguments.
# shuffle writes into its argument; seed and setstate take arbitrary values: left out.
_RANDOM_DRAW_METHODS = frozenset({
    "betavariate", "binomialvariate", "choice", "choices", "expovariate", "gammavariate", "gauss",
    "getrandbits", "lognormvariate", "normalvariate", "paretovariate", "randbytes", "randint",
    "random", "randrange", "sample", "triangular", "uniform", "vonmisesvariate", "weibullvariate",
})
# Writing one of these on any function replaces what calling it runs.
_FUNCTION_REWRITE_ATTRIBUTES = frozenset({"__call__", "__code__", "__defaults__", "__kwdefaults__"})
_PURE_BUILTIN_CLASSMETHODS = frozenset({
    "bytearray.fromhex", "bytes.fromhex", "dict.fromkeys", "int.from_bytes", "str.maketrans",
})
# Methods of exact builtin values that read only the value and their arguments, beyond the
# owned audit's own pure-method table.
_EXTRA_PURE_BUILTIN_METHODS = frozenset({
    "bit_length", "center", "difference", "expandtabs", "hex", "isdisjoint", "issubset",
    "issuperset", "ljust", "removeprefix", "removesuffix", "symmetric_difference",
})
# The exact type a pathlib.Path(...) call returns, and what its methods touch.  The read
# methods are carried as filesystem_read consequences, never treated as pure.
_HASH_PURE_METHODS = frozenset({"copy", "digest", "hexdigest", "update"})
_HASH_CONSTRUCTORS = frozenset({
    "hashlib.blake2b", "hashlib.blake2s", "hashlib.md5", "hashlib.sha1", "hashlib.sha224",
    "hashlib.sha256", "hashlib.sha384", "hashlib.sha3_256", "hashlib.sha3_512", "hashlib.sha512",
})
_PATH_TYPE = type(Path())
_PATH_PURE_METHODS = frozenset({
    "as_posix", "is_absolute", "is_relative_to", "joinpath", "match", "relative_to",
    "with_name", "with_stem", "with_suffix",
})
_PATH_READ_METHODS = frozenset({
    "absolute", "exists", "glob", "is_dir", "is_file", "is_symlink", "iterdir", "lstat",
    "read_bytes", "read_text", "resolve", "rglob", "samefile", "stat",
})
_GUARD_TYPES: dict[str, type] = {
    "bool": bool, "bytes": bytes, "dict": dict, "float": float, "frozenset": frozenset,
    "int": int, "list": list, "set": set, "str": str, "tuple": tuple,
}


def _module_binding_counts(tree: ast.AST) -> dict[str, int]:
    """How often each name is bound anywhere in a module: an import counts 1, any other binding 2."""
    counts: dict[str, int] = {}
    for node in _walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] = counts.get(node.id, 0) + 2
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[node.name] = counts.get(node.name, 0) + 2
        elif isinstance(node, ast.arg):
            counts[node.arg] = counts.get(node.arg, 0) + 2
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                counts[name] = counts.get(name, 0) + 2
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                key = alias.asname or alias.name.partition(".")[0]
                counts[key] = counts.get(key, 0) + 1
        elif isinstance(node, ast.MatchAs) and node.name:
            counts[node.name] = counts.get(node.name, 0) + 2
        elif isinstance(node, ast.MatchStar) and node.name:
            counts[node.name] = counts.get(node.name, 0) + 2
        elif isinstance(node, ast.MatchMapping) and node.rest:
            counts[node.rest] = counts.get(node.rest, 0) + 2
    return counts


def _standard_spelling(tree: ast.AST, dotted: str, census: Mapping[str, str],
                       counts: dict[str, int]) -> str | None:
    """The standard-library name ``dotted`` resolves to through one top-level import, or None.

    ``import m`` (``import m as a``) binds the module; ``from m import n`` (``as a``) binds one
    name.  The bound name must be bound exactly once in the whole module, the module must be
    a standard module and no census module may have that name.
    """
    head, _, tail = dotted.partition(".")
    if counts.get(head) != 1:
        return None
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if (alias.asname or alias.name.partition(".")[0]) == head:
                    module = alias.name if alias.asname else head
                    resolved = ".".join(filter(None, (module, tail)))
                    break
            else:
                continue
            break
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for alias in node.names:
                if (alias.asname or alias.name) == head and alias.name != "*":
                    module = node.module
                    resolved = ".".join(filter(None, (node.module, alias.name, tail)))
                    break
            else:
                continue
            break
    else:
        return None
    top = module.partition(".")[0]
    if top not in sys.stdlib_module_names or _module_path(top, census) is not None:
        return None
    return resolved
_ATTRIBUTE_HOOKS = frozenset({"__getattr__", "__getattribute__", "__new__"})


@dataclass(frozen=True, slots=True)
class _ClassInfo:
    path: str
    name: str
    bases: tuple[str, ...]          # resolved dotted names of the bases
    methods: frozenset[str]
    hooks: bool                      # defines an attribute hook, __new__ or a metaclass


def _module_name(path: str) -> str:
    return review._preferred_module_name(path)


def _import_aliases(tree: ast.AST, path: str) -> dict[str, str]:
    """Top-level import aliases of one module, as dotted names."""
    aliases: dict[str, str] = {}
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(node, ast.ImportFrom):
            base = review._absolute_import_name(node.module, node.level, current_path=path)
            for item in node.names:
                if item.name != "*":
                    aliases[item.asname or item.name] = ".".join(filter(None, (base, item.name)))
    return aliases


def _parent_inits(path: str, census: Mapping[str, str]) -> list[str]:
    """Package ``__init__.py`` files that Python runs before ``path`` itself (outermost first)."""
    parts = PurePosixPath(path).parts
    found = []
    for end in range(1, len(parts)):
        init = "/".join(parts[:end]) + "/__init__.py"
        if init != path and init in census:
            found.append(init)
    return found


def _type_checking_tests(tree: ast.Module) -> set[str]:
    """Spellings of ``typing.TYPE_CHECKING`` in a module that never rebinds them."""
    spellings: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "typing" and node.level == 0:
            spellings.update(a.asname or a.name for a in node.names if a.name == "TYPE_CHECKING")
        elif isinstance(node, ast.Import):
            spellings.update((a.asname or a.name) + ".TYPE_CHECKING" for a in node.names if a.name == "typing")
    heads = {name.partition(".")[0] for name in spellings}
    bindings: dict[str, int] = {}
    for node in _walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bindings[node.id] = bindings.get(node.id, 0) + 2
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bindings[node.name] = bindings.get(node.name, 0) + 2
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                bindings[name] = bindings.get(name, 0) + 2
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound = alias.asname or alias.name.partition(".")[0]
                bindings[bound] = bindings.get(bound, 0) + 1
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)) \
                and node.attr == "TYPE_CHECKING":
            return set()
    return {name for name in spellings if bindings.get(name.partition(".")[0], 0) == 1} if heads else set()


def _type_checking_spans(tree: ast.Module) -> list[tuple[int, int]]:
    """Line spans of top-level ``if TYPE_CHECKING:`` bodies; they never run (their else does)."""
    tests = _type_checking_tests(tree)
    spans = []
    for node in tree.body:
        if isinstance(node, ast.If) and (_dotted(node.test) or "") in tests and node.body:
            spans.append((node.body[0].lineno, max(getattr(n, "end_lineno", n.lineno) for n in node.body)))
    return spans


def _strip_type_checking(tree: ast.Module) -> ast.Module:
    tests = _type_checking_tests(tree)
    for node in tree.body:
        if isinstance(node, ast.If) and (_dotted(node.test) or "") in tests:
            node.body = [ast.copy_location(ast.Pass(), node)]
    return tree


def _unconditional_bindings(tree: ast.Module) -> set[str]:
    """Names every import of the module binds: direct top-level statements only."""
    bound: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if isinstance(node, ast.AnnAssign) and node.value is None:
                continue
            for target in targets:
                for sub in _walk(target):
                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                        bound.add(sub.id)
        elif isinstance(node, ast.Import):
            bound.update(a.asname or a.name.partition(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            bound.update(a.asname or a.name for a in node.names if a.name != "*")
    return bound


def _cache_write_target(function: ast.FunctionDef) -> ast.AST | None:
    """The ``globals()[name]`` subscript of a lazy ``__getattr__``'s cache write."""
    for statement in function.body:
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1 \
                and isinstance(statement.targets[0], ast.Subscript):
            return statement.targets[0]
    return None


@dataclass(frozen=True, slots=True)
class _ModuleGetattr:
    """A module that defines a module-level ``__getattr__`` (PEP 562)."""
    path: str
    bound: frozenset[str]
    table: Mapping[str, tuple[str, str]] | None  # lazy name -> (census module path, attribute)
    star: tuple[str, ...] | None        # names ``from module import *`` reads, when known


class _ClassIndex:
    """Every top-level class of the census, its resolved bases and its method names."""

    _FIELDS = ("by_name", "assigned_attributes", "assigned_by_class", "attribute_values",
               "class_level", "unparsed", "computed_writes", "dynamic_everywhere",
               "dynamic_modules", "dynamic_instances", "dynamic_standard", "string_targets",
               "subclasses")

    def fields(self) -> dict[str, Any]:
        """Everything the index holds, by name, for comparing two indexes."""
        return {name: getattr(self, name) for name in self._FIELDS}

    def __init__(self, root: Path, census: Mapping[str, str], trees: dict[str, ast.AST]) -> None:
        self.by_name: dict[str, _ClassInfo] = {}
        self.assigned_attributes: set[str] = set()
        self.assigned_by_class: dict[str, set[str]] = {}
        # (class, attribute) -> resolved project class of every ``self.attribute = C(...)`` in
        # that class's methods, or "?" for any other value.
        self.attribute_values: dict[tuple[str, str], set[str]] = {}
        self.class_level: dict[str, set[str]] = {}
        self.unparsed = False
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  Writes whose attribute
        # name is computed: (path, tree, node, receiver, name expression or None).  The
        # composer bounds them; until it has, every name counts as written.
        self.computed_writes: list[tuple[str, ast.AST, ast.AST, ast.AST, ast.AST | None]] = []
        self.dynamic_everywhere = True
        self.dynamic_modules: set[str] = set()
        # Project classes some of whose instances a computed write may change, and standard
        # (or builtin) names a write may replace.
        self.dynamic_instances: set[str] = set()
        self.dynamic_standard: set[str] = set()
        self.string_targets: list[tuple[str, str]] = []
        for path in sorted(census):
            if PurePosixPath(path).suffix != ".py":
                continue
            tree = trees(path)
            if tree is None:
                self.unparsed = True
                continue
            module = _module_name(path)
            aliases = _import_aliases(tree, path)
            local = {n.name for n in tree.body if isinstance(n, ast.ClassDef)}
            for node in tree.body:
                if not isinstance(node, ast.ClassDef):
                    continue
                bases = []
                for base in node.bases:
                    dotted = _dotted(base)
                    if dotted is None:
                        bases.append("<unresolved>")
                        continue
                    head, _, tail = dotted.partition(".")
                    if head in local and not tail:
                        bases.append(module + "." + head)
                    elif head in aliases:
                        bases.append(".".join(filter(None, (aliases[head], tail))))
                    else:
                        bases.append(dotted)
                methods = frozenset(item.name for item in node.body
                                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)))
                class_assigned = {t.id for item in node.body if isinstance(item, (ast.Assign, ast.AnnAssign))
                                  for t in (item.targets if isinstance(item, ast.Assign) else [item.target])
                                  if isinstance(t, ast.Name)}
                decorators_ok = all(
                    ".".join(filter(None, (aliases.get((_dotted(d.func if isinstance(d, ast.Call) else d) or "")
                                                       .partition(".")[0], ""),
                                           (_dotted(d.func if isinstance(d, ast.Call) else d) or "").partition(".")[2])))
                    in ("dataclasses.dataclass",)
                    or (_dotted(d.func if isinstance(d, ast.Call) else d) or "") == "dataclasses.dataclass"
                    for d in node.decorator_list)
                hooks = bool(methods & _ATTRIBUTE_HOOKS) or any(k.arg == "metaclass" for k in node.keywords) \
                    or bool(methods & class_assigned) or not decorators_ok
                self.by_name[module + "." + node.name] = _ClassInfo(path, node.name, tuple(bases), methods, hooks)
                self.class_level[module + "." + node.name] = class_assigned | set(methods)
            owner_of: dict[int, str] = {}
            for node in tree.body:
                if isinstance(node, ast.ClassDef):
                    for method in node.body:
                        if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) and method.args.args:
                            first = method.args.args[0].arg
                            for sub in _walk(method):
                                if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) \
                                        and sub.value.id == first and isinstance(sub.ctx, (ast.Store, ast.Del)):
                                    owner_of[id(sub)] = module + "." + node.name
            for item in _walk(tree):
                targets = []
                if isinstance(item, ast.Assign):
                    targets = item.targets
                elif isinstance(item, (ast.AugAssign, ast.AnnAssign)):
                    targets = [item.target]
                elif isinstance(item, ast.Delete):
                    targets = item.targets
                for target in targets:
                    if isinstance(target, ast.Name):
                        continue
                    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                        subs: Iterable[ast.AST] = (target,)
                    else:
                        subs = _walk(target)
                    for sub in subs:
                        if isinstance(sub, ast.Attribute) and isinstance(sub.ctx, (ast.Store, ast.Del)):
                            owner = owner_of.get(id(sub))
                            if owner is not None and sub is target:
                                # self.m = ... in a method: only that class family's instances.
                                self.assigned_by_class.setdefault(owner, set()).add(sub.attr)
                                value = item.value if isinstance(item, (ast.Assign, ast.AnnAssign)) else None
                                kind = "?"
                                if isinstance(value, ast.Call) and len(targets) == 1:
                                    dotted = _dotted(value.func) or ""
                                    head, _, tail = dotted.partition(".")
                                    if head in local and not tail:
                                        kind = module + "." + head
                                    elif head in aliases:
                                        kind = ".".join(filter(None, (aliases[head], tail)))
                                self.attribute_values.setdefault((owner, sub.attr), set()).add(kind)
                            else:
                                self.assigned_attributes.add(sub.attr)
                        elif isinstance(sub, ast.Subscript) and isinstance(sub.ctx, (ast.Store, ast.Del)):
                            if isinstance(sub.slice, ast.Constant) and type(sub.slice.value) is str:
                                if ((isinstance(sub.value, ast.Attribute) and sub.value.attr == "__dict__")
                                        or (isinstance(sub.value, ast.Call) and _dotted(sub.value.func) == "vars")):
                                    self.assigned_attributes.add(sub.slice.value)
                            elif (owner := _namespace_owner(sub.value)) is not None:
                                self.computed_writes.append((path, tree, sub, owner, sub.slice))
                # setattr, delattr, object.__setattr__, monkeypatch.setattr ... with a literal name.
                if (isinstance(item, ast.Call) and (_dotted(item.func) or "").rpartition(".")[2] in (
                        "setattr", "delattr", "__setattr__", "__delattr__") and len(item.args) >= 2
                        and isinstance(item.args[1], ast.Constant) and type(item.args[1].value) is str):
                    self.assigned_attributes.add(item.args[1].value)
                # Agent update (Claude, 2026-12-26), not yet read by Tyler.  The same writes with
                # a computed name, kept for the composer to bound (see _bound_computed_writes).
                # monkeypatch.setattr("pkg.mod.name", value) names its attribute in a string.
                elif isinstance(item, ast.Call) and isinstance(item.func, (ast.Name, ast.Attribute)) and (
                        item.func.id if isinstance(item.func, ast.Name) else item.func.attr) in (
                        "setattr", "delattr", "__setattr__", "__delattr__"):
                    called = item.func.id if isinstance(item.func, ast.Name) else item.func.attr
                    spelled = _dotted(item.func) or ""
                    first = item.args[0] if item.args else None
                    if isinstance(item.func, ast.Attribute) and called in ("setattr", "delattr") \
                            and isinstance(first, ast.Constant) and type(first.value) is str \
                            and "." in first.value:
                        # monkeypatch.setattr("pkg.mod.name", v): the string names the attribute.
                        owner, _, attribute = first.value.rpartition(".")
                        self.assigned_attributes.add(attribute)
                        self.string_targets.append((owner, attribute))
                    elif called in ("setattr", "delattr") or (
                            isinstance(item.func.value, ast.Name) and item.func.value.id in ("object", "type")):
                        # setattr(obj, name, v), monkeypatch.setattr(obj, name, v), object.__setattr__(obj, name, v)
                        if first is not None:
                            self.computed_writes.append(
                                (path, tree, item, first, item.args[1] if len(item.args) > 1 else None))
                    else:
                        # obj.__setattr__(name, v), super().__setattr__(name, v): bound to its receiver.
                        self.computed_writes.append((path, tree, item, item.func.value, first))
                elif isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) \
                        and item.func.attr == "update" and (owner := _namespace_owner(item.func.value)) is not None:
                    self.computed_writes.append((path, tree, item, owner, None))
        self.subclasses: dict[str, set[str]] = {}
        for name, info in self.by_name.items():
            for base in info.bases:
                self.subclasses.setdefault(base, set()).add(name)

    def mro_project(self, name: str) -> list[str] | None:
        """Project classes from ``name`` up its bases; None if any base is unknown or hooked."""
        seen: list[str] = []
        todo = [name]
        while todo:
            current = todo.pop()
            if current in seen:
                continue
            info = self.by_name.get(current)
            if info is None:
                if current == "object" or current in review._PURE_BUILTIN_TYPES:
                    continue
                return None
            if info.hooks:
                return None
            seen.append(current)
            todo.extend(info.bases)
        return seen

    def all_subclasses(self, name: str) -> set[str]:
        found: set[str] = set()
        todo = [name]
        while todo:
            for sub in self.subclasses.get(todo.pop(), ()):
                if sub not in found:
                    found.add(sub)
                    todo.append(sub)
        return found

    def module_dynamic(self, module: str) -> bool:
        """True when a computed-name write may replace a name in ``module`` (or anywhere)."""
        return self.dynamic_everywhere or module in self.dynamic_modules

    def definitions(self, name: str, method: str, *, open_world: bool,
                    sites: set[tuple[str, str]] | None = None) -> list[str] | None:
        """Paths that define ``method`` for an instance of ``name`` (and subclasses if open)."""
        if method in self.assigned_attributes or method.startswith("__") or self.unparsed \
                or self.dynamic_everywhere:
            return None
        classes = [name] + (sorted(self.all_subclasses(name)) if open_world else [])
        paths: list[str] = []
        for cls in classes:
            chain = self.mro_project(cls)
            if chain is None:
                return None
            if any(c.rpartition(".")[0] in self.dynamic_modules for c in chain) or cls in self.dynamic_instances:
                return None
            if any(method in self.assigned_by_class.get(c, ()) for c in chain):
                return None
            owners = [c for c in chain if method in self.by_name[c].methods]
            if not owners:
                return None
            paths.extend(self.by_name[c].path for c in owners)
            if sites is not None:
                sites.update((self.by_name[c].path, self.by_name[c].name + "." + method) for c in owners)
        return sorted(set(paths))


def _namespace_owner(node: ast.AST) -> ast.AST | None:
    """For ``x.__dict__`` or ``vars(x)``: the ``x`` whose attributes that mapping holds."""
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return node.value
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "vars" \
            and len(node.args) == 1 and not node.keywords:
        return node.args[0]
    return None


def _dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _enclosing(tree: ast.AST, line: int) -> tuple[ast.ClassDef | None, ast.AST | None]:
    """Innermost top-level class and function around ``line``."""
    cls = func = None
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.ClassDef) and node.lineno <= line <= (node.end_lineno or node.lineno):
            cls = node
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                        and item.lineno <= line <= (item.end_lineno or item.lineno):
                    func = item
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and node.lineno <= line <= (node.end_lineno or node.lineno):
            func = node
    return cls, func


def _bound_once_to_class_call(func: ast.AST, name: str) -> ast.Call | None:
    """The single binding of ``name`` in ``func`` if it is ``name = Something(...)``."""
    if any(a.arg == name for a in (*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs)) \
            or (func.args.vararg and func.args.vararg.arg == name) or (func.args.kwarg and func.args.kwarg.arg == name):
        return None
    bindings = []
    for node in _walk(func):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return None
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)) and node is not func:
            # A nested scope may rebind or capture the name; stay conservative.
            if any(isinstance(sub, ast.Name) and sub.id == name for sub in _walk(node)):
                return None
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
            bindings.append(node)
        if isinstance(node, ast.arg) and node.arg == name and node is not func:
            return None
    if len(bindings) != 1:
        return None
    for node in _walk(func):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and node.targets[0] is bindings[0] \
                and isinstance(node.value, ast.Call):
            return node.value
    return None


# Builtins that only read a table's keys into a new value (agent update, Claude, 2026-12-26,
# not yet read by Tyler: set/list/tuple/frozenset added to the original sorted/len).
_TABLE_KEY_COPIES = ("sorted", "len", "set", "list", "tuple", "frozenset")


def _table_view(node: ast.AST, parent: ast.AST | None, call: ast.AST | None) -> bool:
    """``node.items()``, ``node.keys()``, ``node.values()`` or ``node.get(key[, default])``."""
    return (isinstance(parent, ast.Attribute) and parent.value is node and isinstance(parent.ctx, ast.Load)
            and parent.attr in ("items", "keys", "values", "get")
            and isinstance(call, ast.Call) and call.func is parent and not call.keywords
            and not any(isinstance(a, ast.Starred) for a in call.args)
            and len(call.args) <= (2 if parent.attr == "get" else 0))


def _own_snapshot_restore(func: ast.AST | None, node: ast.AST, receiver: ast.AST) -> bool:
    """``x.__dict__.update(prior)`` where ``prior`` is bound once in the same function to a copy
    of that same ``x.__dict__`` and ``x`` is a name the function never rebinds.

    Agent update (Claude, 2026-12-26), not yet read by Tyler.  Such a call puts back only the
    names the instance already held, each once written by some other accounted write, so it
    writes no new name.  Any other mapping, or a rebound receiver, keeps the ordinary reading.
    """
    if not (isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)) and isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and node.func.attr == "update"
            and len(node.args) == 1 and not node.keywords and isinstance(node.args[0], ast.Name)
            and isinstance(receiver, ast.Name)):
        return False
    owner = receiver.id
    if sum(1 for n in _walk(func) if isinstance(n, ast.Name) and n.id == owner
           and isinstance(n.ctx, (ast.Store, ast.Del))) or any(
            isinstance(n, (ast.Global, ast.Nonlocal)) and owner in n.names for n in _walk(func)):
        return False
    value = _single_binding(func, node.args[0].id, module_level=False)
    if not isinstance(value, ast.Call):
        return False
    copied = None
    if (_dotted(value.func) in ("copy.deepcopy", "copy.copy", "dict") and len(value.args) == 1
            and not value.keywords):
        copied = value.args[0]
    elif (isinstance(value.func, ast.Attribute) and value.func.attr == "copy" and not value.args
          and not value.keywords):
        copied = value.func.value
    return (isinstance(copied, ast.Attribute) and copied.attr == "__dict__"
            and isinstance(copied.value, ast.Name) and copied.value.id == owner)


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  Facts about one parsed scope,
# kept while its tree lives.  Census trees are parsed once per composer and never changed
# after their import-time view is built, so a fact read once is the same fact read again;
# only speed changes.
_SCOPE_FACTS: "_weakref.WeakKeyDictionary[ast.AST, dict[Any, Any]]" = _weakref.WeakKeyDictionary()


def _scope_facts(scope: ast.AST) -> dict[Any, Any]:
    facts = _SCOPE_FACTS.get(scope)
    if facts is None:
        facts = _SCOPE_FACTS[scope] = {}
    return facts


def _stored_names(scope: ast.AST) -> frozenset[str]:
    """Every name ``scope`` stores or deletes anywhere inside it, nested scopes included."""
    facts = _scope_facts(scope)
    if "stored" not in facts:
        facts["stored"] = frozenset(node.id for node in _walk(scope) if isinstance(node, ast.Name)
                                    and isinstance(node.ctx, (ast.Store, ast.Del)))
    return facts["stored"]


def _argument_names(scope: ast.AST) -> frozenset[str]:
    """Every parameter name anywhere inside ``scope``, nested scopes included."""
    facts = _scope_facts(scope)
    if "arguments" not in facts:
        facts["arguments"] = frozenset(node.arg for node in _walk(scope) if isinstance(node, ast.arg))
    return facts["arguments"]


def _single_binding(scope: ast.AST, name: str, *, module_level: bool) -> ast.AST | None:
    """The value bound to ``name`` when ``scope`` binds it exactly once by ``name = value``."""
    facts = _scope_facts(scope)
    key = ("single", name, module_level)
    if key not in facts:
        facts[key] = _single_binding_uncached(scope, name, module_level=module_level)
    return facts[key]


def _single_binding_uncached(scope: ast.AST, name: str, *, module_level: bool) -> ast.AST | None:
    if not module_level:
        args = scope.args
        if any(a.arg == name for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)) \
                or (args.vararg and args.vararg.arg == name) or (args.kwarg and args.kwarg.arg == name):
            return None
    stores = []
    for node in _walk(scope):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            if not module_level:
                return None
            return None
        if not module_level and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)) \
                and node is not scope and any(isinstance(sub, ast.Name) and sub.id == name for sub in _walk(node)):
            return None
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
            stores.append(node)
        if isinstance(node, ast.arg) and node.arg == name and (module_level or node is not scope):
            if not module_level:
                return None
        if isinstance(node, (ast.Import, ast.ImportFrom)) and any((a.asname or a.name.split(".")[0]) == name
                                                                  for a in node.names):
            return None
    if len(stores) != 1:
        return None
    body = scope.body if module_level else list(_walk(scope))
    for node in (body if module_level else body):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and node.targets[0] is stores[0]:
            return node.value
    return None


def _target_route(target: ast.AST, store: ast.AST) -> tuple[tuple[int, int], ...] | None:
    """Where ``store`` sits inside a plain tuple or list assignment target, or None.

    Agent update (Claude, 2026-12-26), not yet read by Tyler.  Each step is the element index
    and the width of the tuple at that level; a starred target has no fixed place.
    """
    if target is store:
        return ()
    if isinstance(target, (ast.Tuple, ast.List)) and not any(isinstance(e, ast.Starred) for e in target.elts):
        for index, element in enumerate(target.elts):
            route = _target_route(element, store)
            if route is not None:
                return ((index, len(target.elts)),) + route
    return None


class _Types:
    """Conservative single-binding types for one module."""

    def __init__(self, tree: ast.AST, path: str, index: "_ClassIndex", functions: Any = None,
                 factory: Any = None) -> None:
        self.tree, self.path, self.index, self.functions = tree, path, index, functions
        self.aliases = _import_aliases(tree, path)
        self.module = _module_name(path)
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  One answer per exact
        # (node, scope, depth) of this fixed tree and index; the answer never changes.
        self.factory = factory
        self._answers: dict[tuple[int, int, int], Any] = {}
        self._helds: dict[tuple[int, int, int], Any] = {}

    def _resolved(self, dotted: str) -> str:
        head, _, tail = dotted.partition(".")
        if head in self.aliases:
            return ".".join(filter(None, (self.aliases[head], tail)))
        if not tail and any(isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == head
                            for n in self.tree.body):
            return self.module + "." + head
        return dotted

    def _function_return(self, resolved: str, depth: int) -> Any:
        """The one type every ``return`` of a project top-level function yields (or None).

        A path that falls off the end yields None; a method call on None only raises,
        so for effect resolution "T or None" is typed as T.  Generators, coroutines and
        decorated functions are not typed.
        """
        resolver = self.functions
        if resolver is None or depth > 6:
            return None
        found = resolver(resolved)
        if found is None:
            return None
        path, tree, func = found
        if func.decorator_list or isinstance(func, ast.AsyncFunctionDef) \
                or any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in _walk(func)):
            return None
        returns = [n for n in _walk(func) if isinstance(n, ast.Return)
                   and not any(isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
                               and inner is not func and n in _walk(inner) for inner in _walk(func))]
        if not returns or any(r.value is None for r in returns):
            return None
        other = self if path == self.path else (self.factory(path, tree) if self.factory is not None
                                                else _Types(tree, path, self.index, self.functions))
        kinds = {other.of(r.value, func, depth + 2) for r in returns}
        if len(kinds) != 1:
            return None
        kind = kinds.pop()
        return kind if isinstance(kind, type) or kind is PATTERN else None

    def _text_file(self, func: ast.AST, name: str, use: ast.AST | None = None) -> bool:
        """True when ``name`` is a text-mode ``with open(path[, mode]) as name`` file at ``use``.

        Either that ``with`` is ``name``'s only binding in the function, or ``use`` sits in
        the body of such a ``with`` that never rebinds ``name``.
        """
        if "open" in self.aliases or any(
                isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == "open" for n in self.tree.body) \
                or any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names for n in _walk(func)):
            return False
        stores = [n for n in _walk(func) if isinstance(n, ast.Name) and n.id == name
                  and isinstance(n.ctx, (ast.Store, ast.Del))]

        def text_mode(call: ast.Call) -> bool:
            mode = call.args[1] if len(call.args) > 1 else next(
                (k.value for k in call.keywords if k.arg == "mode"), None)
            return mode is None or (isinstance(mode, ast.Constant) and type(mode.value) is str
                                    and "b" not in mode.value)

        for node in _walk(func):
            if not isinstance(node, (ast.With, ast.AsyncWith)):
                continue
            for item in node.items:
                if not (isinstance(item.optional_vars, ast.Name) and item.optional_vars.id == name
                        and isinstance(item.context_expr, ast.Call)
                        and isinstance(item.context_expr.func, ast.Name) and item.context_expr.func.id == "open"):
                    continue
                if len(stores) == 1 and item.optional_vars is stores[0]:
                    return text_mode(item.context_expr)
                if use is None:
                    continue
                inside = [n for statement in node.body for n in _walk(statement)]
                if any(n is use for n in inside) and not any(
                        (isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del)))
                        or isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef))
                        for n in inside) and node.items.index(item) == len(node.items) - 1:
                    return text_mode(item.context_expr)
        return False

    _ELEMENTS = {(str, "split"): str, (str, "rsplit"): str, (str, "splitlines"): str,
                 (bytes, "split"): bytes, (bytes, "rsplit"): bytes, (bytes, "splitlines"): bytes}

    def _every_binding_type(self, func: ast.AST, name: str, depth: int) -> type | None:
        """The one builtin type of a local bound more than once, each time as the sole target
        of a plain assignment whose value has that type (for example two list displays).

        Agent update (Claude, 2026-12-26), not yet read by Tyler.  Any other binding of the
        name (a loop, ``with``, augmented assignment, unpacking, ``del``, a parameter, an
        except name, a walrus, ``global``/``nonlocal``) leaves the type unknown.
        """
        if any(isinstance(a, ast.arg) and a.arg == name for a in _walk(func)) or any(
                isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names for n in _walk(func)):
            return None
        stores = [n for n in _walk(func) if isinstance(n, ast.Name) and n.id == name
                  and isinstance(n.ctx, (ast.Store, ast.Del))]
        if len(stores) < 2:
            return None
        values = []
        for statement in _walk(func):
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1 \
                    and isinstance(statement.targets[0], ast.Name) and statement.targets[0].id == name:
                values.append((statement.targets[0], statement.value))
            elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name) \
                    and statement.target.id == name and statement.value is not None:
                values.append((statement.target, statement.value))
            elif isinstance(statement, ast.ExceptHandler) and statement.name == name:
                return None
        if sorted(id(t) for t, _ in values) != sorted(id(n) for n in stores):
            return None
        kinds = {self.of(value, func, depth + 1) for _, value in values}
        if len(kinds) != 1:
            return None
        kind = kinds.pop()
        return kind if isinstance(kind, type) else None

    def _loop_element(self, func: ast.AST, name: str, depth: int) -> Any:
        """Element type when ``name``'s only binding is a loop target over a typed split."""
        stores = [n for n in _walk(func) if isinstance(n, ast.Name) and n.id == name
                  and isinstance(n.ctx, (ast.Store, ast.Del))]
        if len(stores) != 1 or any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names
                                   for n in _walk(func)):
            return None
        for node in _walk(func):
            if not isinstance(node, (ast.For, ast.comprehension)):
                continue
            route = _target_route(node.target, stores[0])
            if route is None:
                continue
            source = node.iter
            if not route and isinstance(source, ast.Call) and isinstance(source.func, ast.Attribute):
                receiver = self.of(source.func.value, func, depth + 1)
                if isinstance(receiver, type):
                    return self._ELEMENTS.get((receiver, source.func.attr))
            # Agent update (Claude, 2026-12-26), not yet read by Tyler.  A loop over a literal
            # tuple, list or set: the target, or the name at one fixed place inside a tuple
            # target, takes the one builtin type every element has at that place.  The name's
            # only binding is this target, so the body cannot rebind it.
            return self._literal_element(source, route, func, depth)
        return None

    def _literal_element(self, source: ast.AST, route: tuple[tuple[int, int], ...],
                         func: ast.AST, depth: int) -> Any:
        if not isinstance(source, (ast.Tuple, ast.List, ast.Set)) or not source.elts:
            return None
        kinds = set()
        for element in source.elts:
            for index, width in route:
                if not isinstance(element, (ast.Tuple, ast.List)) or len(element.elts) != width \
                        or any(isinstance(item, ast.Starred) for item in element.elts):
                    return None
                element = element.elts[index]
            if isinstance(element, ast.Starred):
                return None
            kinds.add(self.of(element, func, depth + 1))
        kind = kinds.pop() if len(kinds) == 1 else None
        return kind if isinstance(kind, type) or kind is PATTERN else None

    def of(self, node: ast.AST, func: ast.AST | None, depth: int = 0) -> Any:
        key = (id(node), id(func), depth)
        found = self._answers.get(key, _UNSET)
        if found is not _UNSET:
            _fs_replay(self._helds.get(key))
            return found
        owner = getattr(self.functions, "__self__", None)
        if not isinstance(owner, Composer):
            found = self._answers[key] = self._of(node, func, depth)
            return found
        pkey = (id(self), "_answers", key)
        hit, value = owner._provisional_hit(pkey)
        if hit:
            return value
        owner._begin(pkey, False)
        try:
            with _fs_recording() as record:
                found = self._of(node, func, depth)
        finally:
            assumed = owner._end()
        if assumed:
            owner._keep_provisional(pkey, found, record.held, assumed)
            return found
        self._answers[key] = found
        if record.held is not None:
            self._helds[key] = record.held
        return found

    def _of(self, node: ast.AST, func: ast.AST | None, depth: int = 0) -> Any:
        if depth > 8:
            return None
        if isinstance(node, ast.Constant):
            return type(node.value) if type(node.value) in (str, bytes) else None
        if isinstance(node, ast.JoinedStr):
            return str
        literal = {ast.List: list, ast.ListComp: list, ast.Dict: dict, ast.DictComp: dict,
                   ast.Set: set, ast.SetComp: set, ast.Tuple: tuple}
        if type(node) in literal:
            return literal[type(node)]
        if isinstance(node, ast.IfExp):
            left, right = self.of(node.body, func, depth + 1), self.of(node.orelse, func, depth + 1)
            return left if left is not None and left == right else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            left = self.of(node.left, func, depth + 1)
            if left is str and (isinstance(node.op, ast.Mod) or self.of(node.right, func, depth + 1) is str):
                return str
            return None
        if isinstance(node, ast.Name):
            value = None
            if func is not None:
                value = _single_binding(func, node.id, module_level=False)
                if value is None:
                    element = self._loop_element(func, node.id, depth)
                    if element is not None:
                        return element
                    same = self._every_binding_type(func, node.id, depth)
                    if same is not None:
                        return same
                if value is None and node.id in _stored_names(func):
                    return None
                if value is None and node.id in _argument_names(func):
                    return None
            if value is None:
                value = _single_binding(self.tree, node.id, module_level=True)
                if value is None or node.id in self.index.assigned_attributes \
                        or self.index.module_dynamic(self.module):
                    return None
                return self.of(value, None, depth + 1)
            return self.of(value, func, depth + 1)
        if isinstance(node, ast.Call):
            dotted = _dotted(node.func)
            if dotted is not None and "." not in dotted and dotted in _BUILTIN_CONSTRUCTORS \
                    and dotted not in self.aliases and not any(
                        isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == dotted for n in self.tree.body):
                return _BUILTIN_CONSTRUCTORS[dotted]
            if dotted is not None:
                resolved = self._resolved(dotted)
                if resolved == "re.compile" and dotted.partition(".")[0] in self.aliases | {"re": "re"} \
                        and self.aliases.get(dotted.partition(".")[0], "re") == "re":
                    return PATTERN
                if resolved == "json.dumps":
                    return str
                if resolved in _COLLECTION_CONSTRUCTORS and dotted.partition(".")[0] in self.aliases | {"collections": ""}:
                    if dotted.partition(".")[0] == "collections" and "collections" in self.aliases \
                            and self.aliases["collections"] != "collections":
                        return None
                    return _COLLECTION_CONSTRUCTORS[resolved]
                if resolved in self.index.by_name and self.index.mro_project(resolved) is not None:
                    return ("class", resolved)
                returned = self._function_return(resolved, depth)
                if returned is not None:
                    return returned
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in _TEXT_FILE_READS and isinstance(node.func.value, ast.Name) and func is not None \
                        and self._text_file(func, node.func.value.id, node):
                    return str
                receiver = self.of(node.func.value, func, depth + 1)
                if isinstance(receiver, type):
                    return BUILTIN_RETURN_TYPES.get((receiver, node.func.attr))
        return None


_CLASS_CREATION_HOOKS = frozenset({"__init_subclass__", "__set_name__", "__class_getitem__", "__prepare__",
                                   "__mro_entries__"})
_IMPORT_TIME_DECORATORS = frozenset({"property", "staticmethod", "classmethod", "dataclasses.dataclass"})


class _ImportTimeStrip(ast.NodeTransformer):
    """Replace the body of every function that import-time code cannot reach with ``pass``."""

    def __init__(self, keep: set[str]) -> None:
        self.keep = keep
        self.depth = 0
        self.metaclasses: set[str] = set()

    def visit_FunctionDef(self, node: ast.AST) -> ast.AST:
        if (self.depth == 0 and node.name in self.keep) or (self.depth > 0 and node.name in _CLASS_CREATION_HOOKS):
            return node
        node.decorator_list = [self.visit(d) for d in node.decorator_list]
        node.args = self.visit(node.args)
        node.body = [ast.copy_location(ast.Pass(), node)]
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        if node.name in self.keep or any((_dotted(b) or "") in ("type",) or (_dotted(b) or "") in self.metaclasses
                                         for b in node.bases):
            self.metaclasses.add(node.name) if any((_dotted(b) or "") == "type" or (_dotted(b) or "") in self.metaclasses
                                                   for b in node.bases) else None
            return node
        self.depth += 1
        try:
            return self.generic_visit(node)
        finally:
            self.depth -= 1


# Constructors that store their arguments and never call them.  A later call through
# what they hold is a call on a subscript or attribute, which the audit itself flags.
_INERT_CONSTRUCTORS = frozenset({
    "dict", "list", "tuple", "set", "frozenset", "types.MappingProxyType", "typing.TypeVar",
    "typing.NewType", "typing.cast",
})


def _inert_spellings(tree: ast.Module) -> set[str]:
    """How the module spells each inert constructor, when that spelling is bound only once."""
    counts: dict[str, int] = {}
    for node in _walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] = counts.get(node.id, 0) + 2
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[node.name] = counts.get(node.name, 0) + 2
        elif isinstance(node, ast.arg):
            counts[node.arg] = counts.get(node.arg, 0) + 2
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                key = alias.asname or alias.name.partition(".")[0]
                counts[key] = counts.get(key, 0) + 1
    spellings = {name for name in ("dict", "list", "tuple", "set", "frozenset") if name not in counts}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module in ("types", "typing"):
            for alias in node.names:
                bound = alias.asname or alias.name
                if node.module + "." + alias.name in _INERT_CONSTRUCTORS and counts.get(bound) == 1:
                    spellings.add(bound)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name in ("types", "typing") and counts.get(bound) == 1:
                    spellings.update(bound + "." + c.partition(".")[2] for c in _INERT_CONSTRUCTORS
                                     if c.startswith(alias.name + "."))
    return spellings


def _import_time_keep(tree: ast.Module) -> set[str]:
    """Top-level functions and classes that the module's import-time code can reach."""
    top = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    inert = _inert_spellings(tree)

    def loads(node: ast.AST, *, skip_bodies: bool) -> set[str]:
        """Names that import-time code may run: call targets, call arguments, decorators, bases.

        Inside a kept body every name counts, since that body itself runs.
        """
        names: set[str] = set()
        todo = [(node, not skip_bodies)]
        while todo:
            current, running = todo.pop()
            if skip_bodies and isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                todo.extend((d, True) for d in current.decorator_list)
                todo.extend((d, True) for d in current.args.defaults)
                todo.extend((d, True) for d in current.args.kw_defaults if d is not None)
                continue
            if isinstance(current, ast.ClassDef):
                # A plain-name base runs nothing of its own when subclassed: its class-creation
                # hooks are kept for every class and metaclasses are kept whole.  A computed
                # base expression does run.
                todo.extend((d, True) for d in current.decorator_list)
                todo.extend((b, not isinstance(b, (ast.Name, ast.Attribute))) for b in current.bases)
                todo.extend((k.value, True) for k in current.keywords)
                todo.extend((child, running) for child in current.body)
                continue
            if isinstance(current, ast.Call):
                todo.append((current.func, True))
                stores = (_dotted(current.func) or "") in inert
                # A name handed to an inert constructor is stored, not run; calls nested in
                # its arguments still run.
                todo.extend((a, running or not stores) for a in current.args)
                todo.extend((k.value, running or not stores) for k in current.keywords)
                continue
            if isinstance(current, ast.Name) and running:
                names.add(current.id)
            todo.extend((child, running) for child in ast.iter_child_nodes(current))
        return names

    keep: set[str] = set()
    # A module-level __getattr__ (PEP 562) runs when another module reads a name this
    # module does not bind; Composer._getattr_triggers accounts for it at those readers.
    frontier: set[str] = set()
    for statement in tree.body:
        frontier |= loads(statement, skip_bodies=True)
    while frontier:
        name = frontier.pop()
        if name in top and name not in keep:
            keep.add(name)
            frontier |= loads(top[name], skip_bodies=False)
    return keep


class _NotedCensus(dict):
    """A census that notes each entry a computation asks about (agent update, 2026-12-27).

    A saved result of the joined audit depends on the census entries it consulted, so
    each lookup is noted as (kind, path, digest or None).  Listing the whole census notes
    the whole census.  An index built from every entry is built unnoted and its uses are
    noted instead (``Composer.classes``, ``Composer._references``).
    """
    __slots__ = ("_kind", "_whole")

    def __init__(self, items: Mapping[str, str], kind: str) -> None:
        super().__init__(items)
        self._kind = kind
        self._whole: str | None = None

    def _all(self) -> None:
        if self._whole is None:
            self._whole = value_digest(sorted(dict.items(self)))
        _fs_note(self._kind + "-all", self._whole)

    def __contains__(self, key: object) -> bool:
        found = dict.__contains__(self, key)
        _fs_note(self._kind + "-has", key, found)   # presence only: the bytes are not read
        return found

    def __getitem__(self, key: str) -> str:
        _fs_note(self._kind, key, dict.get(self, key))
        return dict.__getitem__(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        _fs_note(self._kind, key, dict.get(self, key))
        return dict.get(self, key, default)

    def __iter__(self):
        self._all()
        return dict.__iter__(self)

    def keys(self):
        self._all()
        return dict.keys(self)

    def items(self):
        self._all()
        return dict.items(self)

    def values(self):
        self._all()
        return dict.values(self)

    def __len__(self) -> int:
        self._all()
        return dict.__len__(self)


_UNSET = object()


def _index_fact(value: Any, depth: int = 0) -> Any:
    """A position-faithful, identity-free form of a class index attribute, for its digest."""
    if depth > 40:
        return "<deep>"
    if isinstance(value, ast.Module):
        return "<tree>"
    if isinstance(value, ast.AST):
        return ast.dump(value, include_attributes=True)
    if isinstance(value, (set, frozenset)):
        return sorted((_index_fact(v, depth + 1) for v in value), key=repr)
    if isinstance(value, dict):
        return sorted(([_index_fact(k, depth + 1), _index_fact(v, depth + 1)] for k, v in value.items()), key=repr)
    if isinstance(value, (list, tuple)):
        return [_index_fact(v, depth + 1) for v in value]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return [type(value).__name__] + [_index_fact(getattr(value, f.name), depth + 1)
                                         for f in dataclasses.fields(value)]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return "<" + type(value).__name__ + ">"


_BASE_PARTS = (("sources", "EffectSourceEvidence"), ("imports", "EffectImportEvidence"),
               ("public_definitions", "EffectDefinitionEvidence"), ("calls", "EffectCallEvidence"),
               ("consequences", "ConsequenceEvidence"))


def _listed(value: Any) -> Any:
    return list(value) if type(value) is tuple else value


def _base_record(audit: Any) -> dict[str, Any]:
    """One base effect audit as plain data, field for field."""
    import dataclasses
    record: dict[str, Any] = {}
    for field in dataclasses.fields(audit):
        value = getattr(audit, field.name)
        if field.name in dict(_BASE_PARTS):
            record[field.name] = [[_listed(getattr(row, f.name)) for f in dataclasses.fields(row)] for row in value]
        elif type(value) is tuple:
            record[field.name] = list(value)
        else:
            record[field.name] = value
    return record


def _base_from_record(record: dict[str, Any]) -> Any:
    import dataclasses
    values: dict[str, Any] = {}
    parts = dict(_BASE_PARTS)
    for field in dataclasses.fields(review.ClosedEffectAudit):
        value = record[field.name]
        if field.name in parts:
            row_type = getattr(review, parts[field.name])
            values[field.name] = tuple(row_type(*(tuple(c) if type(c) is list else c for c in row)) for row in value)
        elif type(value) is list:
            values[field.name] = tuple(value)
        else:
            values[field.name] = value
    return review.ClosedEffectAudit(**values)


def _composed_record(audit: "ComposedEffectAudit") -> dict[str, Any]:
    return {"schema_version": audit.schema_version, "status": audit.status, "owned_paths": list(audit.owned_paths),
            "units": [list(unit) for unit in audit.units], "consequences": [list(row) for row in audit.consequences],
            "discharged": [[d.blocker, d.rule, list(d.unit)] for d in audit.discharged],
            "blockers": list(audit.blockers), "claim_boundary": audit.claim_boundary,
            "evidence_digest": audit.evidence_digest, "base_evidence_digest": audit.base_evidence_digest,
            "footprint": list(audit.footprint)}


def _composed_from_record(record: dict[str, Any]) -> "ComposedEffectAudit":
    return ComposedEffectAudit(
        record["schema_version"], record["status"], tuple(record["owned_paths"]),
        tuple(tuple(unit) for unit in record["units"]), tuple(tuple(row) for row in record["consequences"]),
        tuple(Discharge(blocker, rule, tuple(unit)) for blocker, rule, unit in record["discharged"]),
        tuple(record["blockers"]), record["claim_boundary"], record["evidence_digest"],
        record["base_evidence_digest"], tuple(record["footprint"]))


class _Progress:
    """Answers being computed now, shared by a composer and its import-time view.

    Agent update (Claude, 2026-12-27), not yet read by Tyler.  An answer computed while it
    used another answer that was still being computed (a cycle back into an open answer)
    rests on that open state.  It is kept only until that open answer is finished, so every
    kept answer is the same whatever order the run reached it in: a saved result and a
    fresh one agree, and a partial rerun gives what a full one gives.
    """
    __slots__ = ("frames", "index", "provisional", "assumers", "last_self_hit")

    def __init__(self) -> None:
        self.frames: list[list[Any]] = []            # [key, keys it used while they were open, hittable]
        self.index: dict[Any, int] = {}
        self.provisional: dict[Any, tuple[Any, Any, frozenset]] = {}
        self.assumers: dict[Any, set[Any]] = {}
        self.last_self_hit = False                   # whether the answer just finished used itself


class Composer:
    """One composition context: units are audited once per exact census digest set."""

    def __init__(self, root: str | Path, census: Mapping[str, str], *, import_time: bool = False) -> None:
        self.root = Path(root).resolve(strict=True)
        self.census = _NotedCensus(census, "world" if import_time else "census")
        self.import_time = import_time
        # Agent update (Claude, 2026-12-27), not yet read by Tyler.  What computing each kept
        # answer depended on, so that a saved result reusing it depends on that too.
        self._held: dict[tuple[str, Any], Any] = {}
        self._progress = _Progress()
        self._import_world: "Composer | None" = None
        self._base: dict[tuple[str, ...], review.ClosedEffectAudit] = {}
        self._composed: dict[tuple[str, ...], ComposedEffectAudit] = {}
        self._trees: dict[str, ast.AST] = {}
        self._edges: dict[str, frozenset[str]] = {}
        self._unit_of: dict[str, tuple[str, ...]] = {}
        self._classes: _ClassIndex | None = None
        self._sites: set[tuple[str, str]] = set()
        self._summaries: dict[tuple[str, str], tuple[bool, frozenset] | None] = {}
        self._spans: dict[str, dict[str, tuple[int, int]]] = {}
        self._real: "Composer | None" = None   # the full-source composer, for the import world
        self._world_trees: dict[str, ast.AST] | None = None  # import world: stripped trees
        self._kept: dict[str, frozenset[str]] = {}  # import world: top-level names kept whole
        self._frames: list[set[str]] = []          # open footprints, shared with the import world
        self._summary_fp: dict[tuple[str, str], frozenset[str]] = {}

    def note_check(self, fact: tuple[Any, ...]) -> bool:
        """Whether a noted input of a saved joined audit holds for this census now.

        Agent update (Claude, 2026-12-27), not yet read by Tyler.  An entry is compared by
        its digest; a whole-census query is asked again here and compared by its answer;
        an answer that rested on the order of a run (a cycle) never holds.
        """
        checks = self.__dict__.setdefault("_note_checks", {})
        if fact not in checks:
            with _fs_suspended():
                checks[fact] = self._note_holds(fact)
        return checks[fact]

    def _view(self, kind: str) -> str:
        """A whole-census query of the import-time view is noted apart from the full one's."""
        return "import-" + kind if self.import_time else kind

    # Agent update (Claude, 2026-12-27), not yet read by Tyler.  Checking a saved result's
    # notes on the census-wide views (the class index, the modules with ``__getattr__`` and
    # the files that name each spelling) used to rebuild those views, parsing the whole
    # census, only to compare their digests.  Each view is a pure function of the census
    # bytes (every tree is read against its census digest) and of the code, so their digests
    # are saved once per exact census as one result, whose code inputs are checked like any
    # other's.  A note the saved digests cannot answer is checked by the full path below.
    def _census_key(self) -> str:
        held = self.__dict__.get("_census_key")
        if held is None:
            held = self.__dict__["_census_key"] = value_digest(sorted(dict.items(self.census)))
        return held

    def _view_digests(self) -> dict[str, Any]:
        """The digests the view notes carry, computed afresh over this census."""
        classes = self.__dict__.get("_class_digest") if self._classes is not None else None
        if not classes:
            classes = value_digest(_index_fact(_ClassIndex(self.root, self.census, self._tree).fields()))
        hooked = self.__dict__.get("_hooked_digest")
        if hooked is None:
            hooked = value_digest([m for m in sorted(self.census)
                                   if m.endswith(".py") and self._module_getattr(m) is not None])
        if not hasattr(self, "_reference_index"):
            self._build_reference_index()
        return {
            "classes": classes,
            "hooked": hooked,
            "refs": {name: value_digest(sorted({path for path, *_ in found}))
                     for name, found in sorted(self._reference_index.items())},
            "refs_unparsed": bool(getattr(self, "_unparsed_reference", False)),
        }

    def _saved_views(self, world: bool) -> dict[str, Any] | None:
        """The view digests of this census, or of its import-time view; None when unsaved."""
        slot = "_saved_world_views" if world else "_saved_views_held"
        held = self.__dict__.get(slot)
        if held is None and not self.import_time and _fs_enabled():
            self.__dict__[slot] = False                  # a check made while loading takes the full path
            if world:
                def compute() -> dict[str, Any]:
                    inner = self.import_world()
                    return {**inner._view_digests(), "census": dict(dict.items(inner.census))}
            else:
                compute = self._view_digests
            held = self.__dict__[slot] = _fs_cached(
                "joined-views", self.root, {"view": "import" if world else "full", "census": self._census_key()},
                compute, verify_note=self._saved_check())
        return held if type(held) is dict else None

    @staticmethod
    def _saved_answer(views: dict[str, Any], kind: str, rest: tuple[Any, ...]) -> bool | None:
        if kind == "classes" and len(rest) == 1:
            return views["classes"] == rest[0]
        if kind == "hooked" and len(rest) == 1:
            return views["hooked"] == rest[0]
        if kind == "refs" and len(rest) == 2:
            return (not views["refs_unparsed"]
                    and views["refs"].get(rest[0], value_digest([])) == rest[1])
        if kind == "refs-unparsed" and not rest:
            return views["refs_unparsed"]
        census = views.get("census")
        if type(census) is dict:
            if kind == "census" and len(rest) == 2:
                return census.get(rest[0]) == rest[1]
            if kind == "census-has" and len(rest) == 2:
                return (rest[0] in census) == rest[1]
            if kind == "census-all" and len(rest) == 1:
                return value_digest(sorted(census.items())) == rest[0]
        return None

    def _note_holds(self, fact: tuple[Any, ...]) -> bool:
        kind, rest = fact[0], fact[1:]
        if kind.startswith("import-") and not self.import_time:
            views = self._saved_views(world=True)
            answer = None if views is None else self._saved_answer(views, kind[len("import-"):], tuple(rest))
            if answer is not None:
                return answer
            return self.import_world()._note_holds((kind[len("import-"):],) + tuple(rest))
        if kind in ("classes", "hooked", "refs", "refs-unparsed"):
            views = self._saved_views(world=False)
            answer = None if views is None else self._saved_answer(views, kind, tuple(rest))
            if answer is not None:
                return answer
        census = dict(dict.items(self.census))
        if kind == "census" and len(rest) == 2:
            return census.get(rest[0]) == rest[1]
        if kind == "census-has" and len(rest) == 2:
            return (rest[0] in census) == rest[1]
        if kind == "world-has" and len(rest) == 2:
            if rest[1] is False and rest[0] not in census:
                return True
            return dict.__contains__(self.import_world().census, rest[0]) == rest[1]
        if kind == "census-all" and len(rest) == 1:
            return value_digest(sorted(census.items())) == rest[0]
        if kind == "world" and len(rest) == 2:
            if rest[1] is not None:
                return census.get(rest[0]) == rest[1]
            return dict.get(self.import_world().census, rest[0]) is None
        if kind == "world-all" and len(rest) == 1:
            return value_digest(sorted(dict.items(self.import_world().census))) == rest[0]
        if kind == "classes" and len(rest) == 1:
            self.classes()
            return self._class_digest == rest[0]
        if kind == "refs" and len(rest) == 2:
            self._references(rest[0])
            return not getattr(self, "_unparsed_reference", False) \
                and self.__dict__["_reference_digests"].get(rest[0]) == rest[1]
        if kind == "refs-unparsed" and not rest:
            self._references("")
            return bool(getattr(self, "_unparsed_reference", False))
        if kind == "hooked" and len(rest) == 1:
            self._hooked_modules()
            return self.__dict__["_hooked_digest"] == rest[0]
        if kind == "contained" and len(rest) == 3:
            private = set(rest[1].split("\x1f")) if rest[1] else set()
            return self._module_object_contained(rest[0], private) == rest[2]
        return False

    def _open_hit(self, pkey: Any) -> None:
        """An open answer was used: everything opened after it now rests on it."""
        progress = self._progress
        for frame in progress.frames[progress.index[pkey] + 1:]:
            frame[1].add(pkey)

    def _begin(self, pkey: Any, hittable: bool) -> None:
        progress = self._progress
        if hittable:
            progress.index[pkey] = len(progress.frames)
        progress.frames.append([pkey, set(), hittable])

    def _end(self) -> set[Any]:
        progress = self._progress
        pkey, assumed, hittable = progress.frames.pop()
        if hittable:
            del progress.index[pkey]
        for dropped in progress.assumers.pop(pkey, ()):
            progress.provisional.pop(dropped, None)
        progress.last_self_hit = pkey in assumed
        assumed.discard(pkey)
        return assumed

    def recompute(self, namespace: str, key: Any) -> Any:
        """The saved form of one answer computed now, for the store's cutoff check; None when
        it cannot be told here (an answer still resting on an open one, say)."""
        view = self.import_world() if type(key) is dict and key.get("view") == "import" else self
        if self.import_time or type(key) is not dict:
            return None
        if namespace == "joined-composition":
            return _composed_record(view.compose(key["owned"]))
        if namespace == "joined-base":
            return _base_record(view._audit(tuple(key["paths"])))
        if namespace == "joined-edges":
            return sorted(view._module_edges(key["path"]))
        if namespace == "joined-summary":
            pair = (key["path"], key["qualified"])
            view.function_summary(*pair)
            answer = view._summaries.get(pair)
            if answer is None:
                return None
            return {"proven": answer[0], "effects": sorted(list(row) for row in (answer[1] if answer[0] else ())),
                    "footprint": sorted(view._summary_fp[pair])}
        return None

    def _saved_check(self) -> Any:
        """Saved answers of either view are checked against the full census."""
        return (self._real or self).note_check

    def _saved_view(self) -> str:
        return "import" if self.import_time else "full"

    def _provisional_hit(self, pkey: Any) -> tuple[bool, Any]:
        entry = self._progress.provisional.get(pkey)
        if entry is None:
            return False, None
        value, held, assumed = entry
        for open_key in assumed:
            self._open_hit(open_key)
        _fs_replay(held)
        return True, value

    def _keep_provisional(self, pkey: Any, value: Any, held: Any, assumed: set[Any]) -> None:
        progress = self._progress
        progress.provisional[pkey] = (value, held, frozenset(assumed))
        for open_key in assumed:
            progress.assumers.setdefault(open_key, set()).add(pkey)

    def _memo(self, table: str, key: Any, compute: Any, *, guard: Any = _UNSET) -> Any:
        """``compute()`` once per key, with what it depended on recorded beside the answer.

        Agent update (Claude, 2026-12-27), not yet read by Tyler.  A later use hands the
        recorded inputs to the computation running then.  A ``guard`` answers a use of the
        key while its own answer is still being computed, as the inline caches did; an
        answer that rested on such a use is kept only while that use stays open (see
        ``_Progress``).
        """
        found = self.__dict__.setdefault(table, {})
        pkey = (id(self), table, key)
        if pkey in self._progress.index:
            self._open_hit(pkey)
            return found[key]
        if key in found:
            _fs_replay(self._held.get((table, key)))
            return found[key]
        hit, value = self._provisional_hit(pkey)
        if hit:
            return value
        hittable = guard is not _UNSET
        if hittable:
            found[key] = guard
        self._begin(pkey, hittable)
        try:
            with _fs_recording() as record:
                value = compute()
        except BaseException:
            self._end()
            raise
        assumed = self._end()
        if assumed:
            found.pop(key, None)
            self._keep_provisional(pkey, value, record.held, assumed)
            return value
        found[key] = value
        if record.held is not None:
            self._held[(table, key)] = record.held
        return value

    def import_world(self) -> "Composer":
        """The import-time view of the census, held in memory.

        Every census module whose bytes match its digest is parsed afresh, its
        ``if TYPE_CHECKING:`` bodies are emptied and every function body that its
        import-time code cannot reach is replaced by ``pass``.  The same base audit
        steps then run over these trees; nothing is written to disk.
        """
        if self._import_world is None:
            with _fs_suspended():
                self._import_world = self._build_import_world()
        return self._import_world

    def _build_import_world(self) -> "Composer":
        if True:
            census: dict[str, str] = {}
            kept: dict[str, frozenset[str]] = {}
            trees: dict[str, ast.AST] = {}
            for path, digest in sorted(self.census.items()):
                if not path.endswith(".py"):
                    continue
                try:
                    raw = (self.root / path).read_bytes()
                except OSError:
                    continue
                if "sha256:" + hashlib.sha256(raw).hexdigest() != digest:
                    continue  # a module whose bytes differ from the census has no import-time view
                view = _IMPORT_VIEWS.get((path, digest))
                if view is None:
                    try:
                        # A fresh parse of its own: stripping changes the tree it is given.
                        tree = ast.parse(raw, filename=_fs_label(path))
                    except (SyntaxError, ValueError):
                        continue
                    if not raw.isascii() or b"TYPE_CHECKING" in raw:
                        tree = _strip_type_checking(tree)
                    keep = _import_time_keep(tree)
                    view = _IMPORT_VIEWS[(path, digest)] = (frozenset(keep), _freeze(
                        _ImportTimeStrip(keep).visit(tree)))
                kept[path], trees[path] = view
                census[path] = digest
            world = Composer(self.root, census, import_time=True)
            world._trees = trees
            world._world_trees = trees
            # A lazy table is read from the real source, where __getattr__ keeps its body.
            world._module_getattr = self._module_getattr  # type: ignore[method-assign]
            world._real = self
            world._kept = kept
            world._frames = self._frames
            world._progress = self._progress
            return world

    def _import_time_blockers(self, path: str) -> list[str]:
        """Decorators and class bases that run code at import time and are not proven."""
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  The answer depends only on
        # the census bytes of ``path`` and the census class index, which never change inside one
        # composer, so it is computed once per path.  Each import-time proof walks a module's
        # whole import closure, and recomputing this for every file it visits was most of the
        # joined audit's run time.  A copy is returned so no caller can change the kept answer.
        return list(self._memo("_import_time_blocker_cache", path,
                               lambda: tuple(self._import_time_blockers_uncached(path))))

    def _import_time_blockers_uncached(self, path: str) -> list[str]:
        tree = self._tree(path)
        if tree is None:
            return ["IMPORT_TIME_SOURCE_UNPARSED:" + path]
        aliases = _import_aliases(tree, path)
        index = self.classes()
        module = _module_name(path)
        found = []
        for node in _walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for decorator in node.decorator_list:
                    dotted = _dotted(decorator.func if isinstance(decorator, ast.Call) else decorator) or ""
                    head, _, tail = dotted.partition(".")
                    resolved = ".".join(filter(None, (aliases.get(head, head), tail)))
                    if resolved in _IMPORT_TIME_DECORATORS or dotted in _IMPORT_TIME_DECORATORS:
                        continue
                    if head in aliases and _module_path(resolved.rpartition(".")[0] or resolved, self.census):
                        # A project decorator from another module: its body is stripped there.
                        found.append(f"IMPORT_TIME_DECORATOR_UNRESOLVED:{path}:{decorator.lineno}:{dotted}")
            if isinstance(node, ast.ClassDef):
                for keyword in node.keywords:
                    dotted = _dotted(keyword.value) or ""
                    head, _, tail = dotted.partition(".")
                    if keyword.arg == "metaclass" and head in aliases:
                        target = ".".join(filter(None, (aliases[head], tail)))
                        if _module_path(target.rpartition(".")[0] or target, self.census):
                            found.append(f"IMPORT_TIME_METACLASS_UNRESOLVED:{path}:{node.lineno}:{dotted}")
        return found

    def classes(self) -> _ClassIndex:
        if self._classes is None:
            with _fs_suspended():
                index = _ClassIndex(self.root, self.census, self._tree)
                self._class_digest = value_digest(_index_fact(
                    index.fields())) if _fs_enabled() else ""
                self._classes = index
                # The bounding below reads the index while it is being bounded; its answers
                # follow from the unbounded index and the files they read, both noted.
                self._bound_computed_writes(index)
        _fs_note(self._view("classes"), self._class_digest)
        return self._classes

    # -- Agent update (Claude, 2026-12-26), not yet read by Tyler: computed-name writes -----

    def _bound_computed_writes(self, index: _ClassIndex) -> None:
        """Bound what each computed-name attribute write could replace.

        A name that can only be one of a few literals (a literal, a concatenation of them, a
        loop target over a literal, or a lambda default that is one of these) is written by
        name, like a literal.  Otherwise the receiver decides: a census module may have any of
        its names replaced; a node of a freshly parsed syntax tree reaches no census code;
        anything else may be a census class or module, so every name counts as written.
        A literal name resolved through a module-level binding counts only while no
        computed write can replace that binding itself.
        """
        index.dynamic_everywhere = False
        used: set[str] = set()
        # A literal string target ("builtins.open") is a literal name, kept as before in
        # assigned_attributes.  That a literal write can replace a standard or builtin name
        # the audit trusts is not modelled for literal writes, here or before this change.
        for path, tree, node, receiver, name in index.computed_writes:
            _cls, func = _enclosing(tree, node.lineno)
            if name is None and _own_snapshot_restore(func, node, receiver):
                continue
            names = None if name is None else self._finite_names(path, tree, func, name, node, used, 0)
            if names is not None:
                index.assigned_attributes.update(names)
                continue
            targets = self._write_receivers(path, tree, func, receiver, node, 0)
            if targets is None:
                index.dynamic_everywhere = True
                continue
            for target in targets:
                kind, _, value = target.partition(":")
                if kind == "module":
                    index.dynamic_modules.add(value)
                elif kind == "instances":
                    index.dynamic_instances.add(value)
                elif kind == "standard":
                    index.dynamic_standard.add(value)
        if any(index.module_dynamic(module) for module in used):
            index.dynamic_everywhere = True

    def _parametrized(self, tree: ast.AST, func: ast.AST, name: str) -> list[ast.AST] | None:
        """Literal values pytest.mark.parametrize gives parameter ``name`` of ``func``, or None."""
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None
        values: list[ast.AST] = []
        for decorator in func.decorator_list:
            if not (isinstance(decorator, ast.Call) and (_dotted(decorator.func) or "").endswith("mark.parametrize")
                    and len(decorator.args) >= 2):
                continue
            argnames = decorator.args[0]
            # Agent update (Claude, 2026-12-26), not yet read by Tyler: argument names may
            # also be a tuple or list of strings, and the rows a module-level tuple bound once.
            if isinstance(argnames, ast.Constant) and type(argnames.value) is str:
                names = [n.strip() for n in argnames.value.split(",") if n.strip()]
            elif isinstance(argnames, (ast.Tuple, ast.List)) and argnames.elts and all(
                    isinstance(e, ast.Constant) and type(e.value) is str for e in argnames.elts):
                names = [e.value.strip() for e in argnames.elts]
            else:
                continue
            if name not in names:
                continue
            rows = decorator.args[1]
            if isinstance(rows, ast.Name):
                rows = self._literal_source(tree, None, rows)
            if not isinstance(rows, (ast.List, ast.Tuple)) or not rows.elts:
                return None
            place = names.index(name)
            for row in rows.elts:
                if isinstance(row, ast.Call) and (_dotted(row.func) or "").endswith("param") and row.args:
                    row = row.args[0] if len(names) == 1 else ast.Tuple(elts=list(row.args), ctx=ast.Load())
                if len(names) == 1:
                    values.append(row)
                elif isinstance(row, (ast.Tuple, ast.List)) and len(row.elts) == len(names):
                    values.append(row.elts[place])
                else:
                    return None
            return values
        return None

    def _enclosing_lambda_default(self, scope: ast.AST, name: str, site: ast.AST) -> ast.AST | None:
        """The default of lambda parameter ``name`` for the innermost lambda holding ``site``."""
        holders = [n for n in _walk(scope) if isinstance(n, ast.Lambda) and any(s is site for s in _walk(n))]
        if not holders:
            return None
        lam = min(holders, key=lambda n: sum(1 for _ in _walk(n)))
        positional = [*lam.args.posonlyargs, *lam.args.args]
        defaults = dict(zip((a.arg for a in positional[len(positional) - len(lam.args.defaults):]),
                            lam.args.defaults))
        defaults.update({a.arg: d for a, d in zip(lam.args.kwonlyargs, lam.args.kw_defaults) if d is not None})
        if name in defaults:
            return defaults[name]
        if any(a.arg == name for a in (*positional, *lam.args.kwonlyargs)) \
                or (lam.args.vararg and lam.args.vararg.arg == name) or (lam.args.kwarg and lam.args.kwarg.arg == name):
            return ast.Pass()      # a parameter with no default: unknown
        return None

    def _finite_names(self, path: str, tree: ast.AST, func: ast.AST | None, expr: ast.AST,
                      site: ast.AST, used: set[str], depth: int) -> frozenset[str] | None:
        if depth > 6:
            return None
        if isinstance(expr, ast.Constant):
            return frozenset({expr.value}) if type(expr.value) is str else None
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left = self._finite_names(path, tree, func, expr.left, site, used, depth + 1)
            right = self._finite_names(path, tree, func, expr.right, site, used, depth + 1)
            if left is None or right is None or len(left) * len(right) > 64:
                return None
            return frozenset(a + b for a in left for b in right)
        table = self._local_table_values(func, expr)
        if table is not None:
            found_values: set[str] = set()
            for item in table:
                names = self._finite_names(path, tree, func, item, item, used, depth + 1)
                if names is None:
                    return None
                found_values |= names
            return frozenset(found_values)
        if isinstance(expr, ast.IfExp):
            body = self._finite_names(path, tree, func, expr.body, site, used, depth + 1)
            other = self._finite_names(path, tree, func, expr.orelse, site, used, depth + 1)
            return None if body is None or other is None else body | other
        if not isinstance(expr, ast.Name):
            return None
        name = expr.id
        scope = func if func is not None else tree
        default = self._enclosing_lambda_default(scope, name, site)
        if default is not None:
            if isinstance(default, ast.Pass):
                return None
            return self._finite_names(path, tree, func, default, default, used, depth + 1)
        enclosing = self._enclosing_loop_names(path, tree, func, name, site, used, depth)
        if enclosing is not None:
            return enclosing if enclosing else None
        module_level = func is None
        if func is not None and any(a.arg == name for a in (*func.args.posonlyargs, *func.args.args,
                                                             *func.args.kwonlyargs)) \
                and not any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del))
                            for statement in func.body for n in _walk(statement)):
            # Agent update (Claude, 2026-12-26), not yet read by Tyler: only the body can rebind
            # a parameter; decorators and defaults run in the enclosing scope (a decorator's
            # `ids=[name for name, _ in ROWS]` binds its own comprehension variable).
            values = self._parametrized(tree, func, name)
            if values is None:
                return None
            found: set[str] = set()
            for value in values:
                names = self._finite_names(path, tree, None, value, value, used, depth + 1)
                if names is None:
                    return None
                found |= names
            return frozenset(found)
        if func is not None:
            if any(isinstance(a, ast.arg) and a.arg == name for a in _walk(func)) \
                    or any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names for n in _walk(func)):
                return None
            if not any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del))
                       for n in _walk(func)):
                module_level = True
        scope = tree if module_level else func
        inner = None if module_level else func
        if module_level:
            counts = {path: self._module_counts(path, tree)}
            if counts[path].get(name) != 2:
                return None
            used.add(_module_name(path))
        stores = [n for n in _walk(scope) if isinstance(n, ast.Name) and n.id == name
                  and isinstance(n.ctx, (ast.Store, ast.Del))]
        if len(stores) != 1:
            return None
        value = _single_binding(scope, name, module_level=module_level)
        if value is not None:
            return self._finite_names(path, tree, inner, value, value, used, depth + 1)
        for loop in _walk(scope):
            if not isinstance(loop, (ast.For, ast.comprehension)):
                continue
            route = _target_route(loop.target, stores[0])
            if route is None:
                continue
            source = loop.iter
            if not isinstance(source, (ast.Tuple, ast.List, ast.Set)) or not source.elts:
                return None
            found: set[str] = set()
            for element in source.elts:
                for index_, width in route:
                    if not isinstance(element, (ast.Tuple, ast.List)) or len(element.elts) != width:
                        return None
                    element = element.elts[index_]
                names = self._finite_names(path, tree, inner, element, element, used, depth + 1)
                if names is None:
                    return None
                found |= names
            return frozenset(found)
        return None

    def _literal_source(self, tree: ast.AST, func: ast.AST | None, source: ast.AST) -> ast.AST | None:
        """A literal loop source: a tuple, list or set display, or a name bound once (in ``func``
        or, if not bound there, at module level) to a tuple display, which cannot change."""
        if isinstance(source, (ast.Tuple, ast.List, ast.Set)):
            return source if source.elts else None
        if not isinstance(source, ast.Name):
            return None
        value = None
        if func is not None and any(isinstance(n, ast.Name) and n.id == source.id
                                    and isinstance(n.ctx, (ast.Store, ast.Del)) for n in _walk(func)):
            value = _single_binding(func, source.id, module_level=False)
        elif func is None or not any(isinstance(a, ast.arg) and a.arg == source.id for a in _walk(func)):
            counts = _module_binding_counts(tree)
            if counts.get(source.id) == 2 and source.id not in self.classes().assigned_attributes:
                value = _single_binding(tree, source.id, module_level=True)
        return value if isinstance(value, ast.Tuple) and value.elts else None

    def _local_table_values(self, func: ast.AST | None, expr: ast.AST) -> list[ast.AST] | None:
        """The values of ``d[key]`` where ``d`` is bound once in ``func`` to a dict display and
        is only ever read there by subscript or ``in``: it cannot hold anything else."""
        if func is None or not isinstance(expr, ast.Subscript) or not isinstance(expr.value, ast.Name) \
                or not isinstance(expr.ctx, ast.Load):
            return None
        name = expr.value.id
        value = _single_binding(func, name, module_level=False)
        if not isinstance(value, ast.Dict) or not value.values or any(k is None for k in value.keys):
            return None
        parents = {child: parent for parent in _walk(func) for child in ast.iter_child_nodes(parent)}
        for node in _walk(func):
            if not (isinstance(node, ast.Name) and node.id == name):
                continue
            if isinstance(node.ctx, ast.Store):
                continue
            parent = parents.get(node)
            if isinstance(parent, ast.Subscript) and parent.value is node and isinstance(parent.ctx, ast.Load):
                continue
            if isinstance(parent, ast.Compare) and node in parent.comparators \
                    and all(isinstance(op, (ast.In, ast.NotIn)) for op in parent.ops):
                continue
            return None
        return list(value.values)

    def _enclosing_loop_names(self, path: str, tree: ast.AST, func: ast.AST | None, name: str,
                              site: ast.AST, used: set[str], depth: int) -> frozenset[str] | None:
        """Names ``name`` may hold at ``site`` when the innermost loop around ``site`` binds it.

        The loop iterates a literal; ``name`` is its target or one fixed place in a tuple
        target, and nothing in the loop body rebinds ``name``, so at ``site`` it is the
        current element.  Returns None when no such loop holds ``site`` (other readings then
        apply) and an empty set when one does but its elements are not all finite.
        """
        scope = func if func is not None else tree
        loops = []
        for loop in _walk(scope):
            if isinstance(loop, ast.For):
                body = loop.body
            else:
                continue
            stores = [n for n in _walk(loop.target) if isinstance(n, ast.Name) and n.id == name]
            if len(stores) != 1 or not any(any(s is site for s in _walk(statement)) for statement in body):
                continue
            loops.append((loop, stores[0]))
        if not loops:
            return None
        loop, store = min(loops, key=lambda item: sum(1 for _ in _walk(item[0])))
        if any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del))
               for statement in loop.body for n in _walk(statement)) \
                or any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names for n in _walk(scope)):
            return frozenset()
        route = _target_route(loop.target, store)
        source = self._literal_source(tree, func, loop.iter)
        if route is None or source is None:
            return frozenset()
        found: set[str] = set()
        for element in source.elts:
            for index_, width in route:
                if not isinstance(element, (ast.Tuple, ast.List)) or len(element.elts) != width:
                    return frozenset()
                element = element.elts[index_]
            names = self._finite_names(path, tree, func, element, element, used, depth + 1)
            if not names:
                return frozenset()
            found |= names
        return frozenset(found)

    def _write_receivers(self, path: str, tree: ast.AST, func: ast.AST | None, receiver: ast.AST,
                         site: ast.AST, depth: int) -> set[str] | None:
        """What a computed write's receiver can be: "module:<m>", "instances:<class>",
        "standard:<name>" or "<foreign>" entries, or None when it could be anything."""
        if depth > 3 or not isinstance(receiver, ast.Name):
            return None
        name = receiver.id
        if func is not None:
            params = [a.arg for a in (*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs)]
            stored = [n for n in _walk(func) if isinstance(n, ast.Name) and n.id == name
                      and isinstance(n.ctx, (ast.Store, ast.Del))]
            imports = [a for n in _walk(func) if isinstance(n, (ast.Import, ast.ImportFrom))
                       for a in n.names if (a.asname or a.name.partition(".")[0]) == name]
            if name in params and not stored and not imports:
                cls, method = _enclosing(tree, site.lineno)
                if cls is not None and method is func and params and params[0] == name \
                        and not func.decorator_list:
                    owner = _module_name(path) + "." + cls.name
                    index = self.classes()
                    return {"instances:" + c for c in {owner} | index.all_subclasses(owner)}
                values = self._parametrized(tree, func, name)
                if values is None:
                    return None
                found: set[str] = set()
                for value in values:
                    more = self._write_receivers(path, tree, None, value, value, depth + 1) \
                        if isinstance(value, ast.Name) else None
                    if more is None:
                        return None
                    found |= more
                return found
            if len(imports) == 1 and not stored and name not in params:
                alias = imports[0]
                node = next(n for n in _walk(func) if isinstance(n, (ast.Import, ast.ImportFrom))
                            and alias in n.names)
                if isinstance(node, ast.Import):
                    module = alias.name if alias.asname else alias.name.partition(".")[0]
                elif node.level == 0 and node.module:
                    module = node.module + "." + alias.name
                else:
                    return None
                if _module_path(module, self.census) is not None:
                    return {"module:" + module}
                return {"standard:" + module} if module.partition(".")[0] in sys.stdlib_module_names else None
            if stored or name in params:
                single = _single_binding(func, name, module_level=False)
                if isinstance(single, ast.Call):
                    kind = self._types(path, tree).of(single, func)
                    if isinstance(kind, tuple) and kind[0] == "class":
                        return {"instances:" + kind[1]}
                target = self._write_receiver(path, tree, func, receiver, site)
                return None if target is None else {target}
        target = self._write_receiver(path, tree, None, receiver, site)
        if target is not None:
            return {target}
        return None

    def _write_receiver(self, path: str, tree: ast.AST, func: ast.AST | None, receiver: ast.AST,
                        site: ast.AST) -> str | None:
        """The census module a computed write targets ("module:<m>"), "standard:<name>" for a
        standard module or class, "<foreign>" when it reaches no census code, or None when it
        could be anything."""
        counts = {path: self._module_counts(path, tree)}
        if not isinstance(receiver, ast.Name):
            return None
        name = receiver.id
        local = func is not None and (
            any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del))
                for n in _walk(func)) or any(isinstance(a, ast.arg) and a.arg == name for a in _walk(func)))
        if not local:
            # Every binding of the name anywhere in its module must be an import of one and
            # the same module (a test file may import it in several places); then the name is
            # that module wherever it is bound at all.
            modules: set[str] = set()
            imports = 0
            for node in _walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.asname == name or (alias.asname is None and alias.name == name):
                            modules.add(alias.name)
                            imports += 1
                        elif alias.asname is None and alias.name.partition(".")[0] == name:
                            return None
                elif isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        if (alias.asname or alias.name) == name:
                            if node.level != 0 or not node.module:
                                return None
                            modules.add(node.module + "." + alias.name)
                            imports += 1
            if imports == 0 or counts[path].get(name) != imports or len(modules) != 1:
                return None
            (module,) = modules
            if _module_path(module, self.census) is not None:
                return "module:" + module
            if module.partition(".")[0] in sys.stdlib_module_names \
                    and _module_path(module.partition(".")[0], self.census) is None:
                return "standard:" + module
            return None
        if func is None:
            return None
        return "<foreign>" if self._parsed_tree_node(path, tree, func, name, counts[path], 0) else None

    def _standard_replaced(self, base: Any) -> str | None:
        """A call in ``base`` into a standard or builtin name some computed write replaces."""
        replaced = self.classes().dynamic_standard
        if not replaced:
            return None
        for call in base.calls:
            for name in replaced:
                if call.target == name or call.target.startswith(name + ".") or (
                        name == "builtins" and "." not in call.target and call.resolution.startswith("PURE_BUILTIN")):
                    return f"STANDARD_NAME_REPLACED:{call.path}:{call.line}:{name}"
        # A replaced pathlib name may run in place of any path method; the audit carries those
        # as filesystem consequences, so an audit with one stays open.
        if any(name.startswith("pathlib.") for name in replaced):
            for consequence in base.consequences:
                if consequence.channel.startswith("filesystem"):
                    return f"STANDARD_NAME_REPLACED:{consequence.path}:{consequence.line}:pathlib"
        return None

    def _parsed_tree_node(self, path: str, tree: ast.AST, func: ast.AST, name: str,
                          counts: dict[str, int], depth: int) -> bool:
        """True when ``name`` holds a node of a syntax tree ``ast.parse`` built in ``func``.

        ``name`` is bound once in ``func``: by ``ast.parse(...)``, or as a loop target over
        ``_walk(t)`` (or ``list(_walk(t))``, directly or through a name bound once to
        it) with ``t`` itself such a node.  ``ast`` must spell the standard module.
        """
        if depth > 4:
            return False
        stores = [n for n in _walk(func) if isinstance(n, ast.Name) and n.id == name
                  and isinstance(n.ctx, (ast.Store, ast.Del))]
        if len(stores) != 1 or any(isinstance(a, ast.arg) and a.arg == name for a in _walk(func)):
            return False

        def standard(call: ast.AST, target: str) -> bool:
            return isinstance(call, ast.Call) and (spelled := _dotted(call.func)) is not None \
                and _standard_spelling(tree, spelled, self.census, counts) == target

        def walked(source: ast.AST, level: int) -> bool:
            if isinstance(source, ast.Call) and isinstance(source.func, ast.Name) and source.func.id == "list" \
                    and counts.get("list", 0) == 0 and len(source.args) == 1 and not source.keywords:
                source = source.args[0]
            if isinstance(source, ast.Name):
                bound = _single_binding(func, source.id, module_level=False)
                return bound is not None and level < 3 and walked(bound, level + 1)
            return standard(source, "ast.walk") and len(source.args) == 1 and isinstance(source.args[0], ast.Name) \
                and self._parsed_tree_node(path, tree, func, source.args[0].id, counts, depth + 1)

        value = _single_binding(func, name, module_level=False)
        if value is not None:
            return standard(value, "ast.parse")
        for loop in _walk(func):
            if isinstance(loop, (ast.For, ast.comprehension)) and loop.target is stores[0]:
                return walked(loop.iter, 0)
        return False

    def _audit(self, paths: tuple[str, ...]) -> review.ClosedEffectAudit:
        def audit() -> review.ClosedEffectAudit:
            # Agent update (Claude, 2026-12-27), not yet read by Tyler.  A module's own audit
            # rests on that module alone, so it is saved apart: after an edit only the edited
            # module's audit is computed again.
            return _base_from_record(_fs_cached(
                "joined-base", self.root, {"view": self._saved_view(), "paths": list(paths)},
                lambda: _base_record(self._audit_uncached(paths)), verify_note=self._saved_check()))
        return self._memo("_base", paths, audit)

    def _audit_uncached(self, paths: tuple[str, ...]) -> review.ClosedEffectAudit:
        if self._world_trees is not None:
            return self._audit_world(paths)
        return review.audit_closed_effects(
            self.root, paths, expected_source_digests={p: self.census[p] for p in paths})

    def _audit_world(self, paths: tuple[str, ...]) -> review.ClosedEffectAudit:
        """The base audit's own steps over the import-time trees of ``paths``."""
        selected = review._normalize_effect_paths(paths)
        for p in selected:
            _fs_note("world", p, dict.get(self.census, p))
        trees = {p: self._world_trees[p] for p in selected if p in self._world_trees}
        blockers: set[str] = {"IMPORT_TIME_SOURCE_UNAVAILABLE:" + p for p in selected if p not in trees}
        imports, aliases, import_blockers = review._resolve_imports(self.root, trees, selected)
        blockers.update(import_blockers)
        public, definitions, simple = review._definition_inventory(trees)
        calls, consequences, call_blockers = review._call_and_consequence_inventory(
            trees, aliases, definitions, simple)
        blockers.update(call_blockers)
        sources = tuple(review.EffectSourceEvidence(path=p, sha256=self.census[p], byte_count=0)
                        for p in selected if p in trees)
        return review._seal_effect_audit(owned_paths=selected, sources=sources, imports=imports,
                                         public_definitions=public, calls=calls,
                                         consequences=consequences, blockers=blockers)

    def _module_edges(self, path: str) -> frozenset[str]:
        def edges_of() -> frozenset[str]:
            # Agent update (Claude, 2026-12-27), not yet read by Tyler.  The edges of a
            # module are saved apart: they carry no line numbers, so an edit that only moves
            # lines leaves them, and everything built on them, as they were.
            return frozenset(_fs_cached(
                "joined-edges", self.root, {"view": self._saved_view(), "path": path},
                lambda: sorted(self._module_edges_uncached(path)), verify_note=self._saved_check()))
        return self._memo("_edges", path, edges_of)

    def _module_edges_uncached(self, path: str) -> frozenset[str]:
        if True:
            audit = self._audit((path,))
            edges = {target for blocker in audit.blockers
                     if (target := _escape_target(blocker, self.census)) is not None and target != path}
            if self.import_time:
                # Importing a module first runs every parent package __init__.
                edges.update(_parent_inits(path, self.census))
            return frozenset(edges)

    def unit(self, path: str) -> tuple[str, ...]:
        """The strongly connected import component that contains ``path`` (Tarjan, iterative)."""
        if path in self._unit_of:
            _fs_replay(self._held.get(("_unit_of", path)))
            return self._unit_of[path]
        placed_before = set(self._unit_of)
        with _fs_recording() as record:
            unit = self._unit_uncached(path)
        for member in set(self._unit_of) - placed_before:
            self._held[("_unit_of", member)] = record.held
        return unit

    def _unit_uncached(self, path: str) -> tuple[str, ...]:
        index: dict[str, int] = {}
        low: dict[str, int] = {}
        stack: list[str] = []
        on_stack: set[str] = set()
        counter = 0
        work = [(path, iter(sorted(self._module_edges(path))))]
        index[path] = low[path] = counter; counter += 1
        stack.append(path); on_stack.add(path)
        while work:
            node, edges = work[-1]
            advanced = False
            for target in edges:
                if target in self._unit_of:
                    _fs_replay(self._held.get(("_unit_of", target)))
                    continue
                if target not in index:
                    if len(index) >= _MAX_UNITS:
                        raise ValueError("COMPOSED_EFFECT_UNIT_BOUND")
                    index[target] = low[target] = counter; counter += 1
                    stack.append(target); on_stack.add(target)
                    work.append((target, iter(sorted(self._module_edges(target)))))
                    advanced = True
                    break
                if target in on_stack:
                    low[node] = min(low[node], index[target])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                members = []
                while True:
                    member = stack.pop(); on_stack.discard(member); members.append(member)
                    if member == node:
                        break
                unit = tuple(sorted(members))
                for member in unit:
                    self._unit_of[member] = unit
        return self._unit_of[path]

    def _types(self, path: str, tree: ast.AST) -> "_Types":
        """One single-binding typer per exact tree of this composer (agent update, 2026-12-26)."""
        cache = self.__dict__.setdefault("_types_cache", {})
        held = cache.get(path)
        if held is not None and held.tree is tree:
            _fs_replay(self._held.get(("_types_cache", path)))
            return held
        with _fs_recording() as record:
            held = cache[path] = _Types(tree, path, self.classes(), self._function_def, self._types)
        self._held[("_types_cache", path)] = record.held
        return held

    def _tree(self, path: str) -> ast.AST | None:
        if self._world_trees is not None:
            _fs_note("world", path, dict.get(self.census, path))
            return self._world_trees.get(path)
        _fs_note("census", path, dict.get(self.census, path))
        tree = self._trees.get(path)
        if tree is None:
            if path not in self.census:
                return None
            try:
                raw = (self.root / path).read_bytes()
                # Every rule reads the same bytes the census names, or nothing.
                if "sha256:" + hashlib.sha256(raw).hexdigest() != self.census[path]:
                    return None
                tree = _parsed(path, self.census[path], raw)
            except (OSError, SyntaxError, ValueError):
                return None
            self._trees[path] = tree
        return tree

    def _receiver_call(self, blocker: str) -> tuple[str, ast.AST, ast.AST | None, ast.Call] | None:
        parts = blocker.split(":")
        if not (parts[0] == "CALL_TARGET_UNRESOLVED" and len(parts) == 5 and parts[4].count(".") == 1
                and not parts[4].startswith("<") and parts[2].isdigit() and parts[3].isdigit()):
            return None
        path = parts[1]
        if path not in self.census:
            return None
        tree = self._tree(path)
        if tree is None:
            return None
        _cls, func = _enclosing(tree, int(parts[2]))
        for node in _walk(func if func is not None else tree):
            if (isinstance(node, ast.Call) and node.lineno == int(parts[2]) and node.col_offset == int(parts[3])
                    and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                    and node.func.value.id + "." + node.func.attr == parts[4]):
                return path, tree, func, node
        return None

    def _function_def(self, dotted: str) -> tuple[str, ast.AST, ast.AST] | None:
        """The census path, tree and top-level ``def`` that ``dotted`` names, if exactly one."""
        return self._memo("_function_memo", dotted, lambda: self._function_def_uncached(dotted))

    def _function_def_uncached(self, dotted: str) -> tuple[str, ast.AST, ast.AST] | None:
        module, _, name = dotted.rpartition(".")
        if not module or not name:
            return None
        path = _module_path(module, self.census)
        if path is None or _module_name(path) != module and module not in review._module_names(path):
            return None
        tree = self._tree(path)
        if tree is None:
            return None
        defs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]
        rebound = [n for n in _walk(tree) if isinstance(n, ast.Name) and n.id == name
                   and isinstance(n.ctx, (ast.Store, ast.Del))]
        if len(defs) != 1 or rebound or name in self.classes().assigned_attributes \
                or self.classes().module_dynamic(module):
            return None
        return path, tree, defs[0]

    def _only_called_or_reexported(self, blocker: str) -> bool:
        """True when the names an escaping import binds are used only as direct call targets.

        A direct call into the module is a separate CALL_TARGET blocker that needs the full
        proof.  Any other use (a decorator, a callback, a stored reference) could run the
        module's code without one, so it keeps the import open.
        """
        parts = blocker.split(":")
        if len(parts) != 4 or not parts[2].isdigit():
            return False
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  The answer depends only on
        # the census tree of the path and the import's line, fixed inside one composer: computed
        # once per (path, line).
        key = (parts[1], int(parts[2]))
        return self._memo("_only_called_cache", key, lambda: self._only_called_or_reexported_uncached(*key))

    def _only_called_or_reexported_uncached(self, path: str, line: int) -> bool:
        found = self._memo("_only_called_facts", path, lambda: self._only_called_facts_of(path))
        if found is None:
            return False
        imports, called_only = found
        bound = imports.get(line)
        if bound is None or "*" in bound or not bound:
            return False
        return all(called_only.get(name, True) for name in bound)

    def _only_called_facts_of(self, path: str) -> tuple[dict[int, set[str]], dict[str, bool]] | None:
        """Per file: the names each import line binds, and for each name whether every use of it
        is a load that is (through attribute reads only) the target of a direct call.

        Agent update (Claude, 2026-12-26), not yet read by Tyler.  One walk of the census tree
        per file replaces a walk and a parent map per import line; the answer for an import
        line is the same conjunction over its bound names that the per-line walk computed.
        """
        tree = self._tree(path)
        if tree is None:
            return None
        imports: dict[int, set[str]] = {}
        for node in _walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = imports.setdefault(node.lineno, set())
                for item in node.names:
                    names.add("*" if item.name == "*" else item.asname or item.name.partition(".")[0])
        parents = {child: parent for parent in _walk(tree) for child in ast.iter_child_nodes(parent)}
        called_only: dict[str, bool] = {}
        for node in _walk(tree):
            if isinstance(node, ast.Name):
                if called_only.get(node.id, True) is False:
                    continue
                if not isinstance(node.ctx, ast.Load):
                    called_only[node.id] = False
                    continue
                current, parent = node, parents.get(node)
                while isinstance(parent, ast.Attribute) and parent.value is current:
                    current, parent = parent, parents.get(parent)
                called_only[node.id] = isinstance(parent, ast.Call) and parent.func is current
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  A name the module exports
        # through ``__all__`` is handed to every importer uncalled, so it is not only called.
        # An ``__all__`` that is not a literal list or tuple of strings may export any name.
        for node in _walk(tree):
            targets = (node.targets if isinstance(node, ast.Assign) else
                       [node.target] if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else [])
            if not any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
                continue
            value = node.value
            if isinstance(value, (ast.List, ast.Tuple)) and all(
                    isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts):
                for element in value.elts:
                    called_only[element.value] = False
            else:
                for names in imports.values():
                    for name in names:
                        called_only[name] = False
        return imports, called_only

    # -- PEP 562 module __getattr__ -------------------------------------------------------

    def _module_getattr(self, path: str) -> _ModuleGetattr | None:
        return self._memo("_getattr_cache", path, lambda: self._module_getattr_uncached(path), guard=None)

    def _module_getattr_uncached(self, path: str) -> _ModuleGetattr | None:
        """The module-level ``__getattr__`` of ``path``, or None when it defines none."""
        cache: dict[Any, Any] = {}  # the recorded memo lives in the wrapper
        if path in cache:
            return cache[path]
        cache[path] = None
        tree = self._tree(path)
        if tree is None or not any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "__getattr__"
                                   for n in getattr(tree, "body", ())):
            if tree is None:
                cache[path] = _ModuleGetattr(path, frozenset(), None, None)
            return cache[path]
        bound = _unconditional_bindings(tree)
        table = self._lazy_table(tree, path)
        star: tuple[str, ...] | None = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                    and node.targets[0].id == "__all__":
                value = node.value
                if isinstance(value, (ast.List, ast.Tuple)) and all(
                        isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts):
                    star = tuple(e.value for e in value.elts)
                elif isinstance(value, ast.Call) and _dotted(value.func) == "list" and len(value.args) == 1 \
                        and table is not None and isinstance(value.args[0], ast.Name) \
                        and value.args[0].id == self.__dict__["_lazy_table_name"].get(path):
                    star = tuple(table)
        if sum(1 for n in _walk(tree) if isinstance(n, ast.Name) and n.id == "__all__"
               and isinstance(n.ctx, (ast.Store, ast.Del))) != 1:
            star = None
        cache[path] = _ModuleGetattr(path, frozenset(bound), table, star)
        return cache[path]

    def _lazy_table(self, tree: ast.Module, path: str) -> dict[str, tuple[str, str]] | None:
        """``name -> module path`` when ``__getattr__`` is exactly a lazy-export table lookup.

        The proven shape: ``target = TABLE.get(name)``; ``if target is None: raise ...``;
        optionally ``d = EMPTY.get(name)`` with ``if d is not None: ...`` where EMPTY is an
        empty dict literal (the branch never runs); ``module_name, attribute_name = target``;
        ``value = getattr(import_module(module_name), attribute_name)``;
        ``globals()[name] = value``; ``return value``.  TABLE is a dict literal bound once
        whose keys are identifiers and whose values are (census module, attribute bound
        unconditionally there) string pairs; no census file names TABLE or EMPTY otherwise,
        and the module object never escapes into code that could change them.
        """
        names = self.__dict__.setdefault("_lazy_table_name", {})
        functions = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and n.name == "__getattr__"]
        if len(functions) != 1 or not isinstance(functions[0], ast.FunctionDef) or functions[0].decorator_list:
            return None
        function = functions[0]
        args = function.args
        positional = [*args.posonlyargs, *args.args]
        if len(positional) != 1 or args.vararg or args.kwarg or args.kwonlyargs or args.defaults:
            return None
        parameter = positional[0].arg
        body = list(function.body)
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
            body = body[1:]

        def name_of(node: ast.AST) -> str | None:
            return node.id if isinstance(node, ast.Name) else None

        def get_call(node: ast.AST) -> str | None:
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
                    and isinstance(node.func.value, ast.Name) and len(node.args) == 1 and not node.keywords \
                    and name_of(node.args[0]) == parameter:
                return node.func.value.id
            return None

        def is_none_test(node: ast.AST, variable: str, op: type) -> bool:
            return isinstance(node, ast.Compare) and name_of(node.left) == variable and len(node.ops) == 1 \
                and isinstance(node.ops[0], op) and isinstance(node.comparators[0], ast.Constant) \
                and node.comparators[0].value is None

        position = 0

        def take() -> ast.stmt | None:
            nonlocal position
            if position >= len(body):
                return None
            position += 1
            return body[position - 1]

        first = take()
        if not (isinstance(first, ast.Assign) and len(first.targets) == 1 and name_of(first.targets[0])):
            return None
        target_name, table_name = name_of(first.targets[0]), get_call(first.value)
        if table_name is None:
            return None
        guard = take()
        if not (isinstance(guard, ast.If) and is_none_test(guard.test, target_name, ast.Is) and not guard.orelse
                and len(guard.body) == 1 and isinstance(guard.body[0], ast.Raise)):
            return None
        empties: list[str] = []
        statement = take()
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and name_of(statement.targets[0]) \
                and get_call(statement.value):
            dead_name, empty_name = name_of(statement.targets[0]), get_call(statement.value)
            branch = take()
            if not (isinstance(branch, ast.If) and is_none_test(branch.test, dead_name, ast.IsNot) and not branch.orelse):
                return None
            empties.append(empty_name)
            locals_used = {target_name, dead_name}
            statement = take()
        else:
            locals_used = {target_name}
        if not (isinstance(statement, ast.Assign) and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Tuple) and len(statement.targets[0].elts) == 2
                and all(name_of(e) for e in statement.targets[0].elts) and name_of(statement.value) == target_name):
            return None
        module_var, attribute_var = (e.id for e in statement.targets[0].elts)
        statement = take()
        importer_names = {"importlib.import_module"}
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module == "importlib" and node.level == 0:
                importer_names.update(a.asname or a.name for a in node.names if a.name == "import_module")
        if not (isinstance(statement, ast.Assign) and len(statement.targets) == 1 and name_of(statement.targets[0])
                and isinstance(statement.value, ast.Call) and _dotted(statement.value.func) == "getattr"
                and len(statement.value.args) == 2 and not statement.value.keywords
                and name_of(statement.value.args[1]) == attribute_var
                and isinstance(statement.value.args[0], ast.Call)
                and (_dotted(statement.value.args[0].func) or "") in importer_names
                and len(statement.value.args[0].args) == 1 and not statement.value.args[0].keywords
                and name_of(statement.value.args[0].args[0]) == module_var):
            return None
        value_var = statement.targets[0].id
        statement = take()
        if not (isinstance(statement, ast.Assign) and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Subscript)
                and isinstance(statement.targets[0].value, ast.Call)
                and _dotted(statement.targets[0].value.func) == "globals" and not statement.targets[0].value.args
                and name_of(statement.targets[0].slice) == parameter and name_of(statement.value) == value_var):
            return None
        statement = take()
        if not (isinstance(statement, ast.Return) and name_of(statement.value) == value_var) or take() is not None:
            return None
        if len({parameter, *locals_used, module_var, attribute_var, value_var}) != 4 + len(locals_used):
            return None
        # Builtins and the importer are never rebound in the module.
        rebound = {n.id for n in _walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))}
        rebound |= {n.name for n in _walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        rebound |= {a.arg for n in _walk(tree) if isinstance(n, ast.arguments)
                    for a in (*n.posonlyargs, *n.args, *n.kwonlyargs, *(x for x in (n.vararg, n.kwarg) if x))
                    if not (n is function.args)}
        if {"getattr", "globals", "importlib"} & rebound or (importer_names - {"importlib.import_module"}) & rebound:
            return None
        imports_of: dict[str, int] = {}
        for n in _walk(tree):
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                for a in n.names:
                    key = a.asname or a.name.partition(".")[0]
                    imports_of[key] = imports_of.get(key, 0) + 1
        if any(imports_of.get(name, 0) != 1 for name in importer_names - {"importlib.import_module"}):
            return None

        def dict_binding(name: str) -> ast.Dict | None:
            stores = [n for n in _walk(tree) if isinstance(n, ast.Name) and n.id == name
                      and isinstance(n.ctx, (ast.Store, ast.Del))]
            if len(stores) != 1 or any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names
                                       for n in _walk(tree)):
                return None
            for node in tree.body:
                target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else \
                    (node.target if isinstance(node, ast.AnnAssign) else None)
                if target is stores[0] and isinstance(node.value, ast.Dict):
                    return node.value
            return None

        def read_only_uses(name: str) -> bool:
            parents = {id(child): node for node in _walk(tree) for child in ast.iter_child_nodes(node)}
            for node in _walk(tree):
                if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load):
                    parent = parents.get(id(node))
                    if isinstance(parent, ast.Attribute) and parent.attr in ("get", "keys", "items", "values") \
                            and isinstance(parents.get(id(parent)), ast.Call) and parents[id(parent)].func is parent:
                        continue
                    if isinstance(parent, ast.Call) and _dotted(parent.func) in ("list", "set", "sorted", "frozenset",
                                                                                 "tuple", "len") \
                            and parent.args == [node]:
                        continue
                    if isinstance(parent, ast.Compare) and node in parent.comparators \
                            and all(isinstance(o, (ast.In, ast.NotIn)) for o in parent.ops):
                        continue
                    return False
            return True

        table = dict_binding(table_name)
        if table is None or not read_only_uses(table_name):
            return None
        for empty in empties:
            literal = dict_binding(empty)
            if literal is None or literal.keys or not read_only_uses(empty):
                return None
        own_names = {n.id for n in _walk(tree) if isinstance(n, ast.Name)} | _unconditional_bindings(tree)
        entries: dict[str, tuple[str, str]] = {}
        for key, value in zip(table.keys, table.values):
            if not (isinstance(key, ast.Constant) and isinstance(key.value, str) and key.value.isidentifier()
                    and isinstance(value, ast.Tuple) and len(value.elts) == 2
                    and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts)):
                return None
            module_name, attribute = value.elts[0].value, value.elts[1].value
            if key.value in own_names or key.value in entries:
                return None  # the cache write could rebind a name the module itself uses
            module_path = _module_path(module_name, self.census)
            if module_path is None or _module_name(module_path) != module_name or not attribute.isidentifier():
                return None
            module_tree = self._tree(module_path)
            if module_tree is None or attribute not in _unconditional_bindings(module_tree):
                return None
            entries[key.value] = (module_path, attribute)
        # Only the cache write may write the module's globals; reads of globals() are pure.
        parents = {id(child): node for node in _walk(tree) for child in ast.iter_child_nodes(node)}
        for node in _walk(tree):
            if isinstance(node, ast.Call) and _dotted(node.func) == "globals":
                parent = parents.get(id(node))
                if isinstance(parent, ast.Subscript) and parent is _cache_write_target(function):
                    continue
                if isinstance(parent, ast.Call) and _dotted(parent.func) in ("set", "sorted", "list", "frozenset") \
                        and parent.args == [node]:
                    continue
                return None
        if not self._module_object_contained(path, {table_name, *empties}):
            return None
        names[path] = table_name
        return entries

    def _module_object_contained(self, path: str, private: set[str]) -> bool:
        """The answer of ``_module_object_contained_uncached``, asked once and noted whole.

        Agent update (Claude, 2026-12-27), not yet read by Tyler.  It reads every census
        file, so a saved result rests on the answer, re-asked over the current census.
        """
        spelled = "\x1f".join(sorted(private))
        found = self.__dict__.setdefault("_contained", {})
        if (path, spelled) not in found:
            with _fs_suspended():
                found[(path, spelled)] = self._module_object_contained_uncached(path, set(private))
        _fs_note(self._view("contained"), path, spelled, found[(path, spelled)])
        return found[(path, spelled)]

    def _module_object_contained_uncached(self, path: str, private: set[str]) -> bool:
        """No census file names ``private`` or lets ``path``'s module object escape."""
        for other in self.census:
            if not other.endswith(".py"):
                continue
            tree = self._tree(other)
            if tree is None:
                return False
            if other != path and not self._private_names_read_only(tree, private):
                return False
            if other == path:
                if any(isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value in private
                       for n in _walk(tree)):
                    return False
                continue
            for use in self._module_alias_uses(other, tree, path):
                if use[1] is None:
                    return False
        return True

    @staticmethod
    def _private_names_read_only(tree: ast.AST, private: set[str]) -> bool:
        """Another file may read a private table, or name it in a string it only compares.

        Writing through it, passing it to a call other than a pure reader, or using its name
        as a string key of a call or a stored subscript (``setattr``, ``monkeypatch``,
        ``vars(m)[...] = ...``) refuses.
        """
        parents = {id(child): node for node in _walk(tree) for child in ast.iter_child_nodes(node)}
        for node in _walk(tree):
            parent = parents.get(id(node))
            if isinstance(node, ast.Constant) and node.value in private:
                # A name in a string reaches the binding only through reflection: getattr,
                # setattr, delattr, a monkeypatch helper, or a subscript of vars(), globals(),
                # locals() or __dict__.
                if isinstance(parent, ast.Call) and (_dotted(parent.func) or "").rpartition(".")[2] in (
                        "getattr", "setattr", "delattr", "setitem", "delitem", "__setitem__", "__delitem__",
                        "__getattribute__", "__setattr__", "__delattr__"):
                    return False
                if isinstance(parent, ast.Subscript) and parent.slice is node and (
                        (isinstance(parent.value, ast.Call) and _dotted(parent.value.func) in ("vars", "globals", "locals"))
                        or (isinstance(parent.value, ast.Attribute) and parent.value.attr == "__dict__")):
                    return False
                continue
            if isinstance(node, ast.Attribute) and node.attr in private:
                if not isinstance(node.ctx, ast.Load):
                    return False
                if isinstance(parent, ast.Subscript) and parent.value is node and isinstance(parent.ctx, ast.Load):
                    continue
                if isinstance(parent, ast.Attribute) and parent.attr in ("get", "keys", "items", "values") \
                        and isinstance(parents.get(id(parent)), ast.Call) and parents[id(parent)].func is parent:
                    continue
                if isinstance(parent, ast.Call) and _dotted(parent.func) in ("list", "set", "sorted", "frozenset",
                                                                             "tuple", "len") and parent.args == [node]:
                    continue
                if isinstance(parent, ast.Compare) and node in parent.comparators \
                        and all(isinstance(o, (ast.In, ast.NotIn)) for o in parent.ops):
                    continue
                return False
        return True

    def _module_alias_uses(self, path: str, tree: ast.AST, module_path: str) -> list[tuple[int, str | None]]:
        """Each read of ``module_path``'s module object in ``path``: (line, attribute or None).

        None means the object is used in a way that is not a plain attribute read.
        """
        module = _module_name(module_path)
        aliases: set[str] = set()
        for node in _walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname and alias.name == module:
                        aliases.add(alias.asname)
                    elif not alias.asname and (alias.name == module or alias.name.startswith(module + ".")) \
                            and "." not in module:
                        aliases.add(module)
            elif isinstance(node, ast.ImportFrom):
                base = review._absolute_import_name(node.module, node.level, current_path=path)
                for alias in node.names:
                    if base and base + "." + alias.name == module:
                        aliases.add(alias.asname or alias.name)
        if not aliases:
            return []
        parents = {id(child): node for node in _walk(tree) for child in ast.iter_child_nodes(node)}
        uses: list[tuple[int, str | None]] = []
        for node in _walk(tree):
            if isinstance(node, ast.Name) and node.id in aliases and isinstance(node.ctx, ast.Load):
                parent = parents.get(id(node))
                if isinstance(parent, ast.Attribute) and isinstance(parent.ctx, ast.Load) \
                        and parent.attr != "__dict__":
                    uses.append((node.lineno, parent.attr))
                elif isinstance(parent, ast.Call) and _dotted(parent.func) in ("getattr", "hasattr") \
                        and parent.args and parent.args[0] is node and len(parent.args) >= 2 \
                        and isinstance(parent.args[1], ast.Constant) and isinstance(parent.args[1].value, str):
                    uses.append((node.lineno, parent.args[1].value))
                else:
                    uses.append((node.lineno, None))
            elif isinstance(node, ast.Name) and node.id in aliases and isinstance(node.ctx, (ast.Store, ast.Del)):
                continue  # rebinding the alias reads nothing from the module
        return uses

    def _getattr_triggers(self, path: str) -> list[tuple[int, str | None]]:
        return self._memo("_trigger_cache", path, lambda: self._getattr_triggers_uncached(path))

    def _getattr_triggers_uncached(self, path: str) -> list[tuple[int, str | None]]:
        """Lines of ``path`` that may run a census module's ``__getattr__``, and what that imports.

        Each entry is (line, census module that the lazy lookup imports) or (line, None) when
        the lookup is not proven.  A name the module binds unconditionally, or a name a
        proven table does not hold (the lookup raises before any import), needs nothing.
        """
        cache: dict[Any, Any] = {}  # the recorded memo lives in the wrapper
        if path in cache:
            return cache[path]
        tree = self._tree(path)
        found: list[tuple[int, str | None]] = []
        if tree is None:
            # The base audit of these exact bytes already blocks a file it cannot read.
            cache[path] = []
            return cache[path]
        hooked = self._hooked_modules()

        def need(info: _ModuleGetattr, line: int, name: str) -> None:
            if name in info.bound:
                return
            if info.table is None:
                found.append((line, None))
            elif name in info.table:
                found.append((line, info.table[name][0]))

        for module_path in hooked:
            if module_path == path:
                continue
            info = self._module_getattr(module_path)
            module = _module_name(module_path)
            for node in _walk(tree):
                if isinstance(node, ast.ImportFrom):
                    base = review._absolute_import_name(node.module, node.level, current_path=path)
                    if base != module:
                        continue
                    for alias in node.names:
                        if alias.name == "*":
                            if info.star is None:
                                found.append((node.lineno, None))
                            else:
                                for name in info.star:
                                    need(info, node.lineno, name)
                        else:
                            need(info, node.lineno, alias.name)
            for line, attribute in self._module_alias_uses(path, tree, module_path):
                if attribute is None:
                    found.append((line, None))
                else:
                    need(info, line, attribute)
        cache[path] = found
        return found

    def _hooked_modules(self) -> list[str]:
        """Census modules that define ``__getattr__``: built unnoted, its use noted whole."""
        if "_hooked" not in self.__dict__:
            with _fs_suspended():
                self.__dict__["_hooked"] = [m for m in sorted(self.census)
                                            if m.endswith(".py") and self._module_getattr(m) is not None]
            self.__dict__["_hooked_digest"] = value_digest(self.__dict__["_hooked"])
        _fs_note(self._view("hooked"), self.__dict__["_hooked_digest"])
        return self.__dict__["_hooked"]

    def _lazy_import_effects(self, module_path: str, owned: tuple[str, ...]) -> frozenset | None:
        """Consequences of importing ``module_path`` from a lazy lookup, or None if unproven."""
        if self.import_time:
            unit = self.unit(module_path)
            if set(unit) <= set(owned):
                return frozenset()
            if set(unit) & set(owned):
                return None
            proven = self.compose(unit)
            return frozenset(proven.consequences) if proven.status == "CLOSED" and not proven.blockers else None
        if not self._import_time_closed((module_path,)):
            return None
        return self._import_time_effects(module_path)

    def _trigger_effects(self, path: str, owned: tuple[str, ...], span: tuple[int, int] | None = None
                         ) -> tuple[frozenset, list[str]]:
        effects: set = set()
        open_: list[str] = []
        for line, module_path in self._getattr_triggers(path):
            if span is not None and not span[0] <= line <= span[1]:
                continue
            carried = None if module_path is None else self._lazy_import_effects(module_path, owned)
            if carried is None:
                open_.append(f"MODULE_GETATTR_UNPROVEN:{path}:{line}:{module_path or '<lookup>'}")
            else:
                effects |= carried
        return frozenset(effects), open_

    def _type_checking_only(self, blocker: str) -> bool:
        """An import inside a top-level ``if TYPE_CHECKING:`` body, which never runs."""
        parts = blocker.split(":")
        if len(parts) != 4 or not parts[2].isdigit() or parts[2] == "0":
            return False
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  The spans depend only on the
        # census tree of the path, which never changes inside one composer: computed once per path.
        def spans_of() -> tuple[tuple[int, int], ...] | None:
            tree = self._tree(parts[1])
            return None if tree is None else tuple(_type_checking_spans(tree))
        spans = self._memo("_type_checking_span_cache", parts[1], spans_of)
        if spans is None:
            return False
        line = int(parts[2])
        return any(start <= line <= end for start, end in spans)

    def _import_time_closed(self, unit: tuple[str, ...]) -> bool:
        """True when importing ``unit`` runs only proven code (see the module docstring)."""
        world = self.import_world()
        members = [p for p in unit if p in world.census]
        if len(members) != len(unit):
            return False
        visited: set[tuple[str, ...]] = set()
        todo = [world.unit(members[0])]
        while todo:
            current = todo.pop()
            if current in visited:
                continue
            visited.add(current)
            if any(self._import_time_blockers(p) for p in current):
                return False
            result = world.compose(current)
            if result.status != "CLOSED" or result.blockers:
                return False
            todo.extend(tuple(u) for u in result.units if tuple(u) != current)
        return set(unit) <= {p for u in visited for p in u}

    def _owned_definition(self, blocker: str, owned: tuple[str, ...]) -> bool:
        """A call to a top-level function of another file inside the same owned set."""
        parts = blocker.split(":")
        if parts[0] != "CALL_TARGET_UNRESOLVED" or len(parts) != 5 or parts[4].startswith("<"):
            return False
        target = parts[4]
        found = self._function_def(target)
        if found is not None and found[0] in owned:
            return True
        module, _, name = target.rpartition(".")
        path = _module_path(module, self.census) if module else None
        if path is None or path not in owned or _module_name(path) != module and module not in review._module_names(path):
            return False
        tree = self._tree(path)
        if tree is None:
            return False
        index = self.classes()
        qualified = _module_name(path) + "." + name
        info = index.by_name.get(qualified)
        # Constructing a project class runs its __init__ (and dataclass-generated code): the
        # class must be unhooked and every class on its project chain must be in the owned set.
        if info is None:
            return False
        chain = index.mro_project(qualified)
        return chain is not None and all(index.by_name[c].path in owned for c in chain)

    def _finite_name_attribute_read(self, blocker: str) -> bool:
        """getattr/hasattr whose name comes from a finite identifier set fixed in the source."""
        parts = blocker.split(":")
        if len(parts) != 5 or parts[0] != "DYNAMIC_EXECUTION_UNRESOLVED" or parts[4] not in _LITERAL_ATTRIBUTE_READS \
                or not (parts[2].isdigit() and parts[3].isdigit()) or parts[1] not in self.census:
            return False
        path = parts[1]
        tree = self._tree(path)
        if tree is None:
            return False
        _cls, func = _enclosing(tree, int(parts[2]))
        scope = func if func is not None else tree
        call = next((n for n in _walk(scope) if isinstance(n, ast.Call) and n.lineno == int(parts[2])
                     and n.col_offset == int(parts[3]) and isinstance(n.func, ast.Name)
                     and n.func.id == parts[4]), None)
        if call is None or call.keywords or len(call.args) not in ((2, 3) if parts[4] == "getattr" else (2,)):
            return False
        name = call.args[1]
        aliases = _import_aliases(tree, path)

        def identifiers(node: ast.AST) -> bool:
            return isinstance(node, (ast.Tuple, ast.List, ast.Set)) and bool(node.elts) and all(
                isinstance(e, ast.Constant) and type(e.value) is str and e.value.isidentifier() for e in node.elts)

        def loop_source(variable: str) -> tuple[ast.AST, ast.AST] | None:
            """(iterable, target) when ``variable``'s only binding is one loop or comprehension target."""
            if func is None:
                return None
            stores = [n for n in _walk(func) if isinstance(n, ast.Name) and n.id == variable
                      and isinstance(n.ctx, (ast.Store, ast.Del))]
            if len(stores) != 1 or any(isinstance(n, (ast.Global, ast.Nonlocal)) and variable in n.names
                                       for n in _walk(func)) or any(
                    a.arg == variable for a in _walk(func) if isinstance(a, ast.arg)):
                return None
            for node in _walk(func):
                if isinstance(node, (ast.For, ast.comprehension)):
                    target = node.target
                    if target is stores[0] or (isinstance(target, ast.Tuple) and target.elts and target.elts[0] is stores[0]):
                        return node.iter, target
            return None

        def dict_literal_keys(node: ast.AST) -> bool:
            value = node
            if isinstance(node, ast.Name):
                value = (_single_binding(func, node.id, module_level=False) if func is not None else None) \
                    or _single_binding(tree, node.id, module_level=True)
                if value is None or node.id in self.classes().assigned_attributes \
                        or self.classes().module_dynamic(_module_name(path)):
                    return False
            return isinstance(value, ast.Dict) and bool(value.keys) and all(
                isinstance(k, ast.Constant) and type(k.value) is str and k.value.isidentifier() for k in value.keys)

        def is_fields_call(node: ast.AST) -> bool:
            if not isinstance(node, ast.Call):
                return False
            dotted = _dotted(node.func) or ""
            head, _, tail = dotted.partition(".")
            return ".".join(filter(None, (aliases.get(head, head), tail))) == "dataclasses.fields"

        if isinstance(name, ast.Name):
            found = loop_source(name.id)
            if found is None:
                return False
            iterable, target = found
            if target is not None and isinstance(target, ast.Tuple):
                # for key, value in D.items(): the key of a dict literal
                return isinstance(iterable, ast.Call) and isinstance(iterable.func, ast.Attribute) \
                    and iterable.func.attr == "items" and not iterable.args and dict_literal_keys(iterable.func.value)
            if identifiers(iterable):
                return True
            if isinstance(iterable, ast.Call) and isinstance(iterable.func, ast.Attribute) \
                    and iterable.func.attr == "keys" and not iterable.args:
                return dict_literal_keys(iterable.func.value)
            if dict_literal_keys(iterable):
                return True
            return isinstance(iterable, ast.Attribute) and iterable.attr == "__dataclass_fields__"
        if isinstance(name, ast.Attribute) and name.attr == "name" and isinstance(name.value, ast.Name):
            found = loop_source(name.value.id)
            return found is not None and not isinstance(found[1], ast.Tuple) and is_fields_call(found[0])
        return False

    def _expression_receiver(self, blocker: str) -> frozenset | None:
        """Consequences of a method call on an expression receiver, or None if it stays open."""
        parts = blocker.split(":")
        if not (len(parts) == 5 and parts[0] == "CALL_TARGET_UNRESOLVED" and parts[4] == "<dynamic-call-target>"
                and parts[2].isdigit() and parts[3].isdigit() and parts[1] in self.census):
            return None
        path, line, column = parts[1], int(parts[2]), int(parts[3])
        tree = self._tree(path)
        if tree is None:
            return None
        _cls, func = _enclosing(tree, line)
        call = next((n for n in _walk(func if func is not None else tree) if isinstance(n, ast.Call)
                     and n.lineno == line and n.col_offset == column), None)
        if call is None or not isinstance(call.func, ast.Attribute):
            return None
        method = call.func.attr
        probe = "receiver." + method
        channels = review._effect_channels(probe, probe, call)
        if channels and "dynamic_import_eval_exec_reflection" not in channels:
            return frozenset((channel, path, line, column, "<expression>." + method) for channel in channels)
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  A method on the value a
        # standard hashlib constructor or pathlib.Path returns, spelled through one import:
        # hash methods are pure; a Path method is pure or a filesystem read, which is carried.
        receiver = call.func.value
        if isinstance(receiver, ast.Call) and (spelled := _dotted(receiver.func)) is not None:
            counts = {path: self._module_counts(path, tree)}
            standard = _standard_spelling(tree, spelled, self.census, counts[path])
            if standard in _HASH_CONSTRUCTORS and method in _HASH_PURE_METHODS:
                return frozenset()
            if standard == "pathlib.Path" and not any(
                    name.startswith("pathlib.") for name in self.classes().dynamic_standard):
                if method in _PATH_PURE_METHODS:
                    return frozenset()
                if method in _PATH_READ_METHODS:
                    return frozenset({("filesystem_read", path, line, column, "<expression>." + method)})
        kind = self._types(path, tree).of(call.func.value, func)
        if kind is PATTERN and method in _PATTERN_METHODS:
            return frozenset()
        if isinstance(kind, type) and method in review._PURE_METHODS and hasattr(kind, method):
            return frozenset()
        return None

    # -- Agent update (Claude, 2026-12-26), not yet read by Tyler: three presets -----------

    def _pure_stdlib_call(self, blocker: str) -> bool:
        return self._memo("_pure_stdlib_cache", blocker, lambda: self._pure_stdlib_call_uncached(blocker), guard=False)

    def _pure_stdlib_call_uncached(self, blocker: str) -> bool:
        """A call whose spelling resolves to a standard function that computes from its arguments.

        The call at the blocker's exact position must be spelled by a plain dotted name.  For a
        standard module the name must resolve through one top-level import (see
        ``_standard_spelling``); for a builtin classmethod the builtin's name must be bound
        nowhere in the module.  Its arguments are audited where they stand.
        """
        cache: dict[Any, Any] = {}  # the recorded memo lives in the wrapper
        if blocker in cache:
            return cache[blocker]
        cache[blocker] = False
        parts = blocker.split(":")
        if not (len(parts) == 5 and parts[0] == "CALL_TARGET_UNRESOLVED" and parts[2].isdigit()
                and parts[3].isdigit() and parts[1] in self.census):
            return False
        target = parts[4]
        if target not in _PURE_STDLIB_FUNCTIONS and target not in _PURE_BUILTIN_CLASSMETHODS:
            proven = self._pure_function_alias(parts)
            cache[blocker] = proven
            return proven
        tree = self._tree(parts[1])
        if tree is None:
            return False
        line, column = int(parts[2]), int(parts[3])
        # A call on a call's result starts at the same position, so take the calls there that
        # a plain dotted name spells; one must resolve to the target and none may differ.
        spelled = {_dotted(n.func) for n in _walk(tree) if isinstance(n, ast.Call) and n.lineno == line
                   and n.col_offset == column} - {None}
        if not spelled:
            return False
        counts = {parts[1]: self._module_counts(parts[1], tree)}

        def resolves(dotted: str) -> bool:
            if target in _PURE_BUILTIN_CLASSMETHODS:
                return dotted == target and counts[parts[1]].get(dotted.partition(".")[0], 0) == 0
            return _standard_spelling(tree, dotted, self.census, counts[parts[1]]) == target

        proven = any(resolves(dotted) for dotted in spelled)
        cache[blocker] = proven
        return proven

    # -- Agent update (Claude, 2026-12-26), not yet read by Tyler: readings that pure ------
    # numeric code needs, first met in open-perinatal-sim's growth standards.

    def _module_counts(self, path: str, tree: ast.AST) -> dict[str, int]:
        return self._memo("_binding_counts", path, lambda: _module_binding_counts(tree))

    def _calls_at(self, tree: ast.AST, line: int, column: int) -> list[ast.Call]:
        return [n for n in _walk(tree) if isinstance(n, ast.Call) and n.lineno == line
                and n.col_offset == column]

    def _pure_function_alias(self, parts: list[str]) -> bool:
        """A call of a module name bound once, at top level, to a pure math or statistics
        function (or a function in the pure standard table).

        The name has no other binding anywhere in its module and no census module writes it as
        an attribute, so every call of it at run time calls the standard function.  A call made
        before the binding runs raises NameError and has no effect.  As for the spelled call,
        its arguments are audited where they stand and may use their own data protocol.
        """
        path, name = parts[1], parts[4]
        if not name.isidentifier():
            return False
        tree = self._tree(path)
        if tree is None:
            return False
        counts = self._module_counts(path, tree)
        if counts.get(name) != 2 or name in self.classes().assigned_attributes \
                or self.classes().module_dynamic(_module_name(path)):
            return False
        value = _single_binding(tree, name, module_level=True)
        dotted = _dotted(value) if isinstance(value, (ast.Name, ast.Attribute)) else None
        if dotted is None:
            return False
        standard = _standard_spelling(tree, dotted, self.census, counts)
        if standard is None or not (standard in _PURE_STDLIB_FUNCTIONS
                                    or standard.startswith(_ALIASABLE_STDLIB_PREFIXES)):
            return False
        line, column = int(parts[2]), int(parts[3])
        return any(isinstance(n.func, ast.Name) and n.func.id == name for n in self._calls_at(tree, line, column))

    def _bound_value(self, tree: ast.AST, func: ast.AST | None, name: str,
                     path: str = "") -> ast.AST | None:
        """The one value ``name`` is bound to where a use in ``func`` reads it, or None."""
        if func is not None:
            value = _single_binding(func, name, module_level=False)
            if value is not None:
                return value
            if any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del))
                   for n in _walk(func)) or any(isinstance(a, ast.arg) and a.arg == name for a in _walk(func)):
                return None
        if name in self.classes().assigned_attributes or self.classes().module_dynamic(_module_name(path)):
            return None
        return _single_binding(tree, name, module_level=True)

    def _stdlib_instance_method(self, blocker: str) -> frozenset | None:
        """Consequences of a method call on a named statistics.NormalDist or random.Random.

        The receiver's one binding is a call that a single import spells as the standard
        constructor, so its type is exact (no subclass).  NormalDist built from numeric
        constants answers cdf, inv_cdf, pdf, zscore, overlap and quantiles from its stored
        mean and deviation and its arguments; no census module may write those attributes.
        A Random generator's draws change only its own state: each carries the same
        randomness consequence as a call of the random module.  Methods that write into an
        argument (shuffle) or take arbitrary state (seed, setstate) are not read here.
        """
        found = self._receiver_call(blocker)
        if found is None:
            return None
        path, tree, func, call = found
        name, method = call.func.value.id, call.func.attr
        value = self._bound_value(tree, func, name, path)
        if not isinstance(value, ast.Call) or (spelled := _dotted(value.func)) is None:
            return None
        counts = self._module_counts(path, tree)
        standard = _standard_spelling(tree, spelled, self.census, counts)
        assigned = self.classes().assigned_attributes
        if standard == "statistics.NormalDist":
            constants = [*value.args, *(k.value for k in value.keywords)]
            if any(k.arg is None for k in value.keywords) or not all(
                    isinstance(c, ast.Constant) and type(c.value) in (int, float) for c in constants):
                return None
            if method in _NORMAL_DIST_PURE_METHODS and not assigned & {"_mu", "_sigma"}:
                return frozenset()
            return None
        if standard == "random.Random" and method in _RANDOM_DRAW_METHODS and "gauss_next" not in assigned:
            return frozenset({("randomness", path, call.lineno, call.col_offset, name + "." + method)})
        return None

    def _constant_table_call(self, blocker: str) -> bool:
        """A call of a local name taken from a constant module table of owned functions.

        ``fn = TABLE[key]`` or ``first, second = TABLE[key]`` is the name's only binding in
        its function, and ``TABLE`` is bound once at top level to a dict literal whose every
        value is (at the called place) an owned lambda or an undecorated top-level function
        of the same module.  Every census reference to ``TABLE`` only reads it: a subscript
        load, an ``in`` test, or ``sorted``/``len`` of its keys; it never escapes, so no code
        can put another value into it.  The called function's body is part of this module's
        own audit, so the call adds nothing that audit has not already counted.
        """
        parts = blocker.split(":")
        if not (len(parts) == 5 and parts[0] == "CALL_TARGET_UNRESOLVED" and parts[2].isdigit()
                and parts[3].isdigit() and parts[1] in self.census and parts[4].isidentifier()):
            return False
        path, name = parts[1], parts[4]
        tree = self._tree(path)
        if tree is None:
            return False
        line, column = int(parts[2]), int(parts[3])
        _cls, func = _enclosing(tree, line)
        if func is None or not any(isinstance(n.func, ast.Name) and n.func.id == name
                                   for n in self._calls_at(func, line, column)):
            return False
        stores = [n for n in _walk(func) if isinstance(n, ast.Name) and n.id == name
                  and isinstance(n.ctx, (ast.Store, ast.Del))]
        if len(stores) != 1 or any(isinstance(a, ast.arg) and a.arg == name for a in _walk(func)) \
                or any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names for n in _walk(func)):
            return False
        assign = next((n for n in _walk(func) if isinstance(n, ast.Assign) and len(n.targets) == 1
                       and _target_route(n.targets[0], stores[0]) is not None), None)
        if assign is None or not isinstance(assign.value, ast.Subscript) \
                or not isinstance(assign.value.value, ast.Name):
            return False
        route = _target_route(assign.targets[0], stores[0])
        if len(route) > 1:
            return False
        table = assign.value.value.id
        literal = self._read_only_table(path, tree, func, table)
        if literal is None:
            return False
        counts = self._module_counts(path, tree)
        assigned = self.classes().assigned_attributes
        if assigned & _FUNCTION_REWRITE_ATTRIBUTES:
            return False
        tops = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

        def owned(item: ast.AST) -> bool:
            if isinstance(item, ast.Lambda):
                return True
            if isinstance(item, ast.Name) and item.id in tops:
                definition = tops[item.id]
                return (isinstance(definition, ast.FunctionDef) and not definition.decorator_list
                        and counts.get(item.id) == 2 and item.id not in assigned)
            return False

        for item in literal.values:
            for index, width in route:
                if not isinstance(item, ast.Tuple) or len(item.elts) != width:
                    return False
                item = item.elts[index]
            if not owned(item):
                return False
        return True

    def _read_only_table(self, path: str, tree: ast.AST, func: ast.AST, table: str) -> ast.Dict | None:
        """The dict literal ``table`` is bound to, when no census code can change its values.

        ``table`` is bound once in its module, at top level, to a dict literal without ``**``
        entries, is not rebound in ``func``, and every census Name or Attribute spelled
        ``table`` only reads it: a subscript load, an ``in`` test, a loop over its keys, or
        ``sorted``/``len``/``set``/``list``/``tuple``/``frozenset`` of its keys, a view
        (``.items()``/``.keys()``/``.values()``/``.get()``), or one call of a same-module function
        that only reads its parameter so.  It is never otherwise passed on, returned or stored, so no
        code can reach it to write a value.  A census name spelled the same in another
        module counts against it too.
        """
        counts = self._module_counts(path, tree)
        if counts.get(table) != 2 or self._bound_value(tree, func, table, path) is None \
                or any(isinstance(n, ast.Name) and n.id == table and isinstance(n.ctx, (ast.Store, ast.Del))
                       for n in _walk(func)):
            return None
        literal = _single_binding(tree, table, module_level=True)
        if not isinstance(literal, ast.Dict) or not literal.values or any(k is None for k in literal.keys):
            return None
        for ref_path, ref_tree, node, parent in self._references(table):
            if ref_path == "<unparsed>":
                return None
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                if ref_path == path and _single_binding(ref_tree, table, module_level=True) is literal \
                        and any(isinstance(s, ast.Assign) and s.targets[0] is node for s in ref_tree.body):
                    continue
                return None
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                return None
            if isinstance(parent, ast.Subscript) and parent.value is node and isinstance(parent.ctx, ast.Load):
                continue
            if isinstance(parent, ast.Compare) and node in parent.comparators \
                    and all(isinstance(op, (ast.In, ast.NotIn)) for op in parent.ops):
                continue
            if isinstance(parent, (ast.For, ast.comprehension)) and parent.iter is node:
                continue
            if isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name) \
                    and parent.func.id in _TABLE_KEY_COPIES and node in parent.args \
                    and _module_binding_counts(ref_tree).get(parent.func.id, 0) == 0:
                continue
            # Agent update (Claude, 2026-12-26), not yet read by Tyler: a view of the table
            # (.items(), .keys(), .values(), .get()) and one call of an owned function of the
            # same module that only reads its parameter in these same ways also only read it.
            if _table_view(node, parent, self._parents(ref_path).get(parent)):
                continue
            if self._read_only_argument(ref_path, ref_tree, node, parent):
                continue
            return None
        return literal

    def _read_only_argument(self, path: str, tree: ast.AST, node: ast.AST, call: ast.AST | None) -> bool:
        """``node`` is a positional argument of a call to a function defined once at the top of
        the same module, undecorated, whose matching parameter is never rebound there and is
        read only by subscript, ``in``, iteration, ``sorted``/``len`` or a table view."""
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and node in call.args
                and not any(isinstance(a, ast.Starred) for a in call.args)):
            return False
        counts = self._module_counts(path, tree)
        if counts.get(call.func.id) != 2:
            return False
        defs = [d for d in tree.body if isinstance(d, ast.FunctionDef) and d.name == call.func.id]
        if len(defs) != 1 or defs[0].decorator_list:
            return False
        func = defs[0]
        positional = [*func.args.posonlyargs, *func.args.args]
        index = call.args.index(node)
        if index >= len(positional):
            return False
        name = positional[index].arg
        if any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names for n in _walk(func)) \
                or any(isinstance(n, ast.arg) and n.arg == name and n is not positional[index]
                       for n in _walk(func)):
            return False
        parents = self._parents(path)
        builtins_free = _module_binding_counts(tree)
        for n in _walk(func):
            if not (isinstance(n, ast.Name) and n.id == name):
                continue
            if not isinstance(n.ctx, ast.Load):
                return False
            up = parents.get(n)
            if isinstance(up, ast.Subscript) and up.value is n and isinstance(up.ctx, ast.Load):
                continue
            if isinstance(up, ast.Compare) and n in up.comparators \
                    and all(isinstance(op, (ast.In, ast.NotIn)) for op in up.ops):
                continue
            if isinstance(up, (ast.For, ast.comprehension)) and up.iter is n:
                continue
            if isinstance(up, ast.Call) and isinstance(up.func, ast.Name) and up.func.id in _TABLE_KEY_COPIES \
                    and n in up.args and builtins_free.get(up.func.id, 0) == 0:
                continue
            if _table_view(n, up, parents.get(up)):
                continue
            return False
        return True

    def _table_receiver_definitions(self, blocker: str) -> list[str] | None:
        """Definition paths for ``value.method()`` where ``value = TABLE[key]``.

        ``value``'s only binding in its function takes it from a read-only constant table
        (see ``_read_only_table``) whose every value is a constructor call of one project
        class.  The method then resolves as on any instance of that class.
        """
        found = self._receiver_call(blocker)
        if found is None:
            return None
        path, tree, func, call = found
        if func is None:
            return None
        name = call.func.value.id
        value = _single_binding(func, name, module_level=False)
        if not isinstance(value, ast.Subscript) or not isinstance(value.value, ast.Name):
            return None
        literal = self._read_only_table(path, tree, func, value.value.id)
        if literal is None:
            return None
        types = self._types(path, tree)
        kinds = {types.of(item, None) if isinstance(item, ast.Call) else None for item in literal.values}
        if len(kinds) != 1:
            return None
        kind = kinds.pop()
        if not (isinstance(kind, tuple) and kind[0] == "class"):
            return None
        return self._resolve_type_methods(kind, {call.func.attr})

    def _reflective_reads(self, path: str) -> list[tuple[int, str]]:
        """Reflective reads in the code of ``path`` that this world runs (an import world's
        trees keep only import-time code).  Bytes that do not parse or do not match the census
        are left to the owned audit of the same bytes, which blocks them itself."""
        def hits() -> list[tuple[int, str]]:
            tree = self._tree(path)
            return [] if tree is None else _reflective_hits(tree)
        return self._memo("_reflective_cache", path, hits)

    def _parents(self, path: str) -> dict[ast.AST, ast.AST]:
        def parents() -> dict[ast.AST, ast.AST]:
            tree = self._tree(path)
            return {} if tree is None else {
                child: parent for parent in _walk(tree) for child in ast.iter_child_nodes(parent)}
        return self._memo("_parent_maps", path, parents)

    def _exact_type_guard(self, blocker: str) -> bool:
        return self._memo("_exact_guard_cache", blocker, lambda: self._exact_type_guard_uncached(blocker), guard=False)

    def _exact_type_guard_uncached(self, blocker: str) -> bool:
        """A method call on a local name that an exact ``type(name) is T`` test has just proven.

        ``type(x) is T`` is true only when ``x`` is exactly the builtin ``T``, never a subclass,
        so the method is the builtin's own.  The test must govern the call: an earlier
        conjunct of an ``and``, an earlier ``type(x) is not T`` disjunct of an ``or``, the test
        of the ``if`` or conditional expression whose branch holds the call, or an earlier
        ``if type(x) is not T ...: <exit>`` in the same block whose body always ends by
        returning, raising, continuing or breaking.  Between the test and the call ``x`` must
        not be rebound, and the call must not sit in a lambda, generator expression or nested
        definition that could run later.  ``x`` must be a local of the enclosing function
        that no nested scope declares nonlocal and the function does not declare global, and
        ``type`` and ``T`` must be bound nowhere in the module.
        """
        cache: dict[Any, Any] = {}  # the recorded memo lives in the wrapper
        if blocker in cache:
            return cache[blocker]
        cache[blocker] = False
        if blocker.startswith("INJECTED_CALLABLE_UNRESOLVED:"):
            cache[blocker] = self._guarded_injected_line(blocker)
            return cache[blocker]
        found = self._receiver_call(blocker)
        if found is None:
            return False
        path, tree, func, call = found
        cache[blocker] = self._guarded_method(path, tree, func, call)
        return cache[blocker]

    def _guarded_injected_line(self, blocker: str) -> bool:
        """Every reason the owned audit names a parameter on a line as an injected callable is
        a method call on it that an exact type test governs.

        The owned audit reports one blocker per line and name for two reasons: a call whose
        callee is rooted at the name, and the name passed where a callback goes.  So every
        call starting on the line must either call ``name.method(...)`` (one attribute, a
        governed pure method) or not be rooted at the name, and no call there may take the
        bare name, or an attribute of it, as an argument, except ``type(name)`` itself.
        """
        parts = blocker.split(":")
        if not (len(parts) == 4 and parts[2].isdigit() and parts[1] in self.census and parts[3].isidentifier()):
            return False
        path, line, name = parts[1], int(parts[2]), parts[3]
        tree = self._tree(path)
        if tree is None:
            return False
        _cls, func = _enclosing(tree, line)
        if func is None:
            return False
        calls = [n for n in _walk(func) if isinstance(n, ast.Call) and n.lineno == line]
        governed = False
        for call in calls:
            callee = _dotted(call.func)
            if callee is not None and callee.partition(".")[0] == name:
                if not (isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name)
                        and call.func.value.id == name and self._guarded_method(path, tree, func, call)):
                    return False
                governed = True
            elif callee is None and any(isinstance(n, ast.Name) and n.id == name for n in _walk(call.func)):
                return False
            is_type_test = isinstance(call.func, ast.Name) and call.func.id == "type"
            for argument in (*call.args, *(k.value for k in call.keywords)):
                if isinstance(argument, ast.Starred):
                    argument = argument.value
                passed = _dotted(argument)
                if passed is not None and passed.partition(".")[0] == name and not is_type_test:
                    return False
        return governed

    def _guarded_method(self, path: str, tree: ast.AST, func: ast.AST | None, call: ast.Call) -> bool:
        if func is None:
            return False
        name, method = call.func.value.id, call.func.attr
        counts = {path: self._module_counts(path, tree)}
        if counts[path].get("type", 0) != 0:
            return False
        args = func.args
        params = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
        params |= {a.arg for a in (args.vararg, args.kwarg) if a is not None}
        local = name in params or any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Store)
                                      for n in _walk(func))
        if not local or name in ("self", "cls") or any(
                isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names for n in _walk(func)):
            return False
        kind = self._governing_type(path, func, call, name, counts[path])
        return isinstance(kind, type) and (method in review._PURE_METHODS or method in _EXTRA_PURE_BUILTIN_METHODS) \
            and hasattr(kind, method)

    def _guarded_class_definitions(self, blocker: str) -> list[str] | None:
        """``[path]`` when every call on an injected parameter's line is ``name.method(...)``
        governed by ``type(name) is C`` for a class C of the same module whose own body
        defines ``method`` (see ``_owned_class_method``), and the line passes the name nowhere.

        Agent update (Claude, 2026-12-26), not yet read by Tyler.
        """
        parts = blocker.split(":")
        if not (parts[0] == "INJECTED_CALLABLE_UNRESOLVED" and len(parts) == 4 and parts[2].isdigit()
                and parts[1] in self.census and parts[3].isidentifier()) or parts[3] in ("self", "cls"):
            return None
        path, line, name = parts[1], int(parts[2]), parts[3]
        tree = self._tree(path)
        if tree is None:
            return None
        _cls, func = _enclosing(tree, line)
        if func is None:
            return None
        counts = self._module_counts(path, tree)
        if counts.get("type", 0) != 0:
            return None
        params = {a.arg for a in (*func.args.posonlyargs, *func.args.args, *func.args.kwonlyargs)}
        if name not in params or any(isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names
                                     for n in _walk(func)):
            return None
        governed = False
        for call in (n for n in _walk(func) if isinstance(n, ast.Call) and n.lineno == line):
            callee = _dotted(call.func)
            if callee is not None and callee.partition(".")[0] == name:
                if not (isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name)
                        and call.func.value.id == name):
                    return None
                kind = self._governing_type(path, func, call, name, counts)
                if not (isinstance(kind, tuple) and self._owned_class_method(path, tree, kind[1], call.func.attr)):
                    return None
                governed = True
            elif callee is None and any(isinstance(n, ast.Name) and n.id == name for n in _walk(call.func)):
                return None
            is_type_test = isinstance(call.func, ast.Name) and call.func.id == "type"
            for argument in (*call.args, *(k.value for k in call.keywords)):
                if isinstance(argument, ast.Starred):
                    argument = argument.value
                passed = _dotted(argument)
                if passed is not None and passed.partition(".")[0] == name and not is_type_test:
                    return None
        return [path] if governed else None

    def _owned_class_method(self, path: str, tree: ast.AST, name: str, method: str) -> bool:
        """``name`` is a class defined once at the top of ``path``, with no metaclass and at most
        dataclass decorators, whose own body defines ``method`` undecorated; neither it nor a
        same-module base defines ``__getattribute__``; and no census code writes ``method``
        onto anything or makes the class's instances or module dynamic."""
        if method.startswith("__"):
            return False
        index = self.classes()
        if method in index.assigned_attributes or name in index.assigned_attributes \
                or index.module_dynamic(_module_name(path)) \
                or _module_name(path) + "." + name in index.dynamic_instances:
            return False
        counts = self._module_counts(path, tree)
        seen: set[str] = set()

        def chain(cname: str) -> list[ast.ClassDef] | None:
            if cname in seen or counts.get(cname) != 2:
                return None
            seen.add(cname)
            defs = [d for d in tree.body if isinstance(d, ast.ClassDef) and d.name == cname]
            if len(defs) != 1 or defs[0].keywords:
                return None
            cdef = defs[0]
            if any((_dotted(d.func if isinstance(d, ast.Call) else d) or "") not in ("dataclass", "dataclasses.dataclass")
                   for d in cdef.decorator_list):
                return None
            out = [cdef]
            for base in cdef.bases:
                if isinstance(base, ast.Name) and base.id == "object" and counts.get("object", 0) == 0:
                    continue
                if not isinstance(base, ast.Name):
                    return None
                rest = chain(base.id)
                if rest is None:
                    return None
                out += rest
            return out

        classes = chain(name)
        if classes is None:
            return False
        for cdef in classes:
            for statement in cdef.body:
                if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                        and statement.name == "__getattribute__":
                    return False
                if isinstance(statement, (ast.Assign, ast.AnnAssign)) and any(
                        isinstance(t, ast.Name) and t.id in ("__getattribute__", method)
                        for t in (statement.targets if isinstance(statement, ast.Assign) else [statement.target])):
                    return False
        own = [st for st in classes[0].body if isinstance(st, ast.FunctionDef) and st.name == method]
        return len(own) == 1 and not own[0].decorator_list

    def _governing_type(self, path: str, func: ast.AST, call: ast.Call, name: str,
                        counts: dict[str, int]) -> type | None:
        parents = self._parents(path)

        def guard(test: ast.AST, positive: bool) -> type | None:
            if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1
                    and isinstance(test.ops[0], ast.Is if positive else ast.IsNot)):
                return None
            left, right = test.left, test.comparators[0]
            if not (isinstance(left, ast.Call) and isinstance(left.func, ast.Name) and left.func.id == "type"
                    and len(left.args) == 1 and not left.keywords and isinstance(left.args[0], ast.Name)
                    and left.args[0].id == name and isinstance(right, ast.Name)):
                return None
            if right.id in _GUARD_TYPES and counts.get(right.id, 0) == 0:
                return _GUARD_TYPES[right.id]
            # Agent update (Claude, 2026-12-26), not yet read by Tyler: a class defined once at
            # the top of this module; the caller decides whether its method is resolved.
            if counts.get(right.id, 0) == 2 and any(isinstance(d, ast.ClassDef) and d.name == right.id
                                                    for d in self._tree(path).body):
                return ("class", right.id)
            return None

        def conjunct(test: ast.AST) -> type | None:
            if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
                for value in test.values:
                    if (kind := conjunct(value)) is not None:
                        return kind
                return None
            return guard(test, True)

        def negated(test: ast.AST) -> type | None:
            if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
                for value in test.values:
                    if (kind := negated(value)) is not None:
                        return kind
                return None
            return guard(test, False)

        def binds(node: ast.AST) -> bool:
            for n in _walk(node):
                if isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load):
                    return True
                if isinstance(n, ast.ExceptHandler) and n.name == name:
                    return True
                if isinstance(n, (ast.Import, ast.ImportFrom)) and any(
                        (a.asname or a.name.partition(".")[0]) == name for a in n.names):
                    return True
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == name:
                    return True
                if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name == name:
                    return True
                if isinstance(n, ast.MatchMapping) and n.rest == name:
                    return True
                if isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names:
                    return True
            return False

        def exits(body: list[ast.stmt]) -> bool:
            return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))

        child: ast.AST = call
        node = parents.get(call)
        while node is not None:
            if node is not func and isinstance(node, (ast.Lambda, ast.GeneratorExp, ast.FunctionDef,
                                                      ast.AsyncFunctionDef, ast.ClassDef)):
                return None
            if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)) and any(
                    binds(generator.target) for generator in node.generators):
                return None
            if isinstance(node, ast.BoolOp):
                index = node.values.index(child)
                pick = conjunct if isinstance(node.op, ast.And) else negated
                for at in range(index):
                    kind = pick(node.values[at])
                    if kind is not None and not any(binds(v) for v in node.values[at:index + 1]):
                        return kind
            if isinstance(node, ast.IfExp) and child is not node.test:
                kind = conjunct(node.test) if child is node.body else negated(node.test)
                if kind is not None and not binds(node.test) and not binds(child):
                    return kind
            if isinstance(node, ast.If) and child is not node.test:
                kind = conjunct(node.test) if child in node.body else negated(node.test)
                block = node.body if child in node.body else node.orelse
                index = block.index(child)
                if kind is not None and not binds(node.test) and not any(binds(s) for s in block[:index + 1]):
                    return kind
            for field in ("body", "orelse", "finalbody"):
                block = getattr(node, field, None)
                if isinstance(block, list) and child in block:
                    index = block.index(child)
                    for at in range(index - 1, -1, -1):
                        statement = block[at]
                        if isinstance(statement, ast.If) and not statement.orelse and exits(statement.body):
                            kind = negated(statement.test)
                            if kind is not None and not binds(statement.test) \
                                    and not any(binds(s) for s in block[at + 1:index + 1]):
                                return kind
                        if binds(statement):
                            break
            if node is func:
                return None
            child, node = node, parents.get(node)
        return None

    def _typed_builtin_receiver(self, blocker: str) -> bool:
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  The answer depends only on
        # the census tree named in the blocker and the fixed class index: computed once per blocker.
        return self._memo("_typed_receiver_cache", blocker, lambda: self._typed_builtin_receiver_uncached(blocker))

    def _typed_builtin_receiver_uncached(self, blocker: str) -> bool:
        found = self._receiver_call(blocker)
        if found is None:
            return False
        path, tree, func, call = found
        kind = self._types(path, tree).of(call.func.value, func)
        method = call.func.attr
        if kind is PATTERN:
            return method in _PATTERN_METHODS
        return isinstance(kind, type) and method in review._PURE_METHODS and hasattr(kind, method)

    def _references(self, name: str) -> list[tuple[str, ast.AST, ast.AST, ast.AST | None]]:
        """Every Name or Attribute in the census spelled ``name``, with its parent and tree."""
        if not hasattr(self, "_reference_index"):
            with _fs_suspended():
                self._build_reference_index()
        if getattr(self, "_unparsed_reference", False):
            _fs_note(self._view("refs-unparsed"))
            return [("<unparsed>", ast.Module(body=[], type_ignores=[]), ast.Pass(), None)]
        found = self._reference_index.get(name, [])
        digests = self.__dict__.setdefault("_reference_digests", {})
        if name not in digests:
            digests[name] = value_digest(sorted({path for path, *_ in found}))
        _fs_note(self._view("refs"), name, digests[name])
        for path in {path for path, *_ in found}:
            _fs_note("census", path, dict.get(self.census, path))
        return found

    def _build_reference_index(self) -> None:
        if True:
            index: dict[str, list[tuple[str, ast.AST, ast.AST, ast.AST | None]]] = {}
            setdefault = index.setdefault
            ast_cls = ast.AST
            list_cls = list
            name_cls = ast.Name
            attr_cls = ast.Attribute
            for path in sorted(self.census):
                if not path.endswith(".py"):
                    continue
                tree = self._tree(path)
                if tree is None:
                    setdefault("<unparsed>", [])
                    self._unparsed_reference = True
                    continue
                for parent in _walk(tree):
                    for field in parent._fields:
                        value = getattr(parent, field, None)
                        if isinstance(value, name_cls):
                            setdefault(value.id, []).append((path, tree, value, parent))
                        elif isinstance(value, attr_cls):
                            setdefault(value.attr, []).append((path, tree, value, parent))
                        elif isinstance(value, list_cls):
                            for item in value:
                                if isinstance(item, name_cls):
                                    setdefault(item.id, []).append((path, tree, item, parent))
                                elif isinstance(item, attr_cls):
                                    setdefault(item.attr, []).append((path, tree, item, parent))
            self._reference_index = index

    def _resolve_type_methods(self, kind: Any, methods: set[str]) -> list[str] | None:
        """Definition paths (empty for builtins) if every method resolves for ``kind``."""
        if kind is PATTERN:
            return [] if methods <= _PATTERN_METHODS else None
        if isinstance(kind, type):
            return [] if all(m in review._PURE_METHODS and hasattr(kind, m) for m in methods) else None
        if isinstance(kind, tuple) and kind[0] == "class":
            paths: set[str] = set()
            for method in methods:
                found = self.classes().definitions(kind[1], method, open_world=False, sites=self._sites)
                if found is None:
                    return None
                paths.update(found)
            return sorted(paths)
        return None

    def _parameter_definitions(self, blocker: str) -> list[str] | None:
        """Resolve method calls on a parameter through every census caller of its function."""
        parts = blocker.split(":")
        if not (parts[0] == "INJECTED_CALLABLE_UNRESOLVED" and len(parts) == 4
                and parts[3] not in ("self", "cls") and parts[2].isdigit() and parts[1] in self.census):
            return None
        path, line, name = parts[1], int(parts[2]), parts[3]
        tree = self._tree(path)
        if tree is None:
            return None
        cls, func = _enclosing(tree, line)
        if cls is not None or func is None or func.decorator_list or isinstance(func, ast.AsyncFunctionDef):
            return None
        positional = [a.arg for a in (*func.args.posonlyargs, *func.args.args)]
        keyword_only = [a.arg for a in func.args.kwonlyargs]
        if name not in positional and name not in keyword_only:
            return None
        if _single_binding(func, name, module_level=False) is not None or any(
                isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, (ast.Store, ast.Del))
                for n in _walk(func)):
            return None
        on_line = [node for node in _walk(func) if isinstance(node, ast.Call) and node.lineno == line]
        rooted = [node for node in on_line if (_dotted(node.func) or "").partition(".")[0] == name]
        calls = [node for node in rooted if isinstance(node.func, ast.Attribute)
                 and isinstance(node.func.value, ast.Name) and node.func.value.id == name]
        if not calls and name == "self" and rooted and all(
                isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Attribute)
                and isinstance(n.func.value.value, ast.Name) and n.func.value.value.id == "self" for n in rooted):
            return self._attribute_receiver_definitions(path, tree, cls, func, rooted)
        if not calls or len(calls) != len(rooted):
            return None
        for node in on_line:
            target = _dotted(node.func) or ""
            candidates = list(node.args) if target in review._CALLBACK_BUILTINS else []
            candidates += [node.args[i] for i in review._POSITIONAL_CALLBACKS.get(target, ()) if i < len(node.args)]
            candidates += [k.value for k in node.keywords if k.arg in review._CALLBACK_KEYWORDS or k.arg == "key"]
            if any((_dotted(c) or "").partition(".")[0] == name for c in candidates):
                return None
        methods = {node.func.attr for node in calls}
        module = _module_name(path)
        qualified = module + "." + func.name
        if self._function_def(qualified) is None:
            return None
        defaults = dict(zip(positional[len(positional) - len(func.args.defaults):], func.args.defaults))
        defaults.update({a.arg: d for a, d in zip(func.args.kwonlyargs, func.args.kw_defaults) if d is not None})
        sites = 0
        paths: set[str] = set()
        for ref_path, ref_tree, node, parent in self._references(func.name):
            if ref_path == "<unparsed>":
                return None
            if isinstance(parent, (ast.Import, ast.ImportFrom, ast.alias)):
                continue
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node is not None:
                return None
            if ref_path == path and node is func:
                continue
            if not (isinstance(parent, ast.Call) and parent.func is node):
                return None
            types = self._types(ref_path, ref_tree)
            resolved = types._resolved(_dotted(node) or "")
            if resolved != qualified:
                return None
            call = parent
            if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
                return None
            argument = None
            if name in positional and positional.index(name) < len(call.args):
                argument = call.args[positional.index(name)]
            for keyword in call.keywords:
                if keyword.arg == name:
                    argument = keyword.value
            if argument is None:
                argument = defaults.get(name)
                if argument is None:
                    return None
                site_tree, site_path, site_func = tree, path, None
            else:
                site_tree, site_path = ref_tree, ref_path
                site_func = _enclosing(ref_tree, call.lineno)[1]
            kind = self._types(site_path, site_tree).of(argument, site_func)
            found = self._resolve_type_methods(kind, methods)
            if found is None:
                return None
            paths.update(found)
            sites += 1
        if sites == 0:
            return None
        return sorted(paths) if paths else [path]

    def _receiver_definitions(self, blocker: str) -> list[str] | None:
        """Definition paths for a method call on self/cls or a constructor-bound local."""
        parts = blocker.split(":")
        if parts[0] == "INJECTED_CALLABLE_UNRESOLVED" and len(parts) == 4 and parts[3] in ("self", "cls"):
            path, line, name = parts[1], parts[2], parts[3]
            column = None
        elif parts[0] == "CALL_TARGET_UNRESOLVED" and len(parts) == 5 and parts[4].count(".") == 1 \
                and not parts[4].startswith("<"):
            path, line, column, name = parts[1], parts[2], parts[3], parts[4].split(".")[0]
        else:
            return None
        if not line.isdigit() or path not in self.census:
            return None
        tree = self._tree(path)
        if tree is None:
            return None
        cls, func = _enclosing(tree, int(line))
        if func is None:
            return None
        on_line = [node for node in _walk(func) if isinstance(node, ast.Call) and node.lineno == int(line)
                   and (column is None or node.col_offset == int(column))]
        rooted = [node for node in on_line if (_dotted(node.func) or "").partition(".")[0] == name]
        calls = [node for node in rooted if isinstance(node.func, ast.Attribute)
                 and isinstance(node.func.value, ast.Name) and node.func.value.id == name]
        if not calls and name == "self" and rooted and all(
                isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Attribute)
                and isinstance(n.func.value.value, ast.Name) and n.func.value.value.id == "self" for n in rooted):
            return self._attribute_receiver_definitions(path, tree, cls, func, rooted)
        if not calls or len(calls) != len(rooted):
            return None
        if column is None:
            # The base audit also reports a name passed as a callback; any such use stays open.
            for node in on_line:
                target = _dotted(node.func) or ""
                candidates = list(node.args) if target in review._CALLBACK_BUILTINS else []
                candidates += [node.args[i] for i in review._POSITIONAL_CALLBACKS.get(target, ()) if i < len(node.args)]
                candidates += [k.value for k in node.keywords if k.arg in review._CALLBACK_KEYWORDS or k.arg == "key"]
                if any((_dotted(c) or "").partition(".")[0] == name for c in candidates):
                    return None
        index = self.classes()
        module = _module_name(path)
        if name in ("self", "cls"):
            if cls is None or not func.args.args or func.args.args[0].arg != name:
                return None
            decorators = {(_dotted(d) or "") for d in func.decorator_list}
            if (name == "self" and decorators) or (name == "cls" and decorators != {"classmethod"}):
                return None
            owner, open_world = module + "." + cls.name, True
        else:
            bound = _bound_once_to_class_call(func, name)
            if bound is None:
                return None
            dotted = _dotted(bound.func)
            if dotted is None:
                return None
            aliases = _import_aliases(tree, path)
            head, _, tail = dotted.partition(".")
            if head in aliases:
                owner = ".".join(filter(None, (aliases[head], tail)))
            elif not tail and any(isinstance(n, ast.ClassDef) and n.name == head for n in tree.body):
                owner = module + "." + head
            else:
                return None
            if owner not in index.by_name:
                return None
            open_world = False
        paths: set[str] = set()
        for call in calls:
            found = index.definitions(owner, call.func.attr, open_world=open_world, sites=self._sites)
            if found is None:
                return None
            paths.update(found)
        return sorted(paths)

    def _attribute_receiver_definitions(self, path: str, tree: ast.AST, cls: ast.ClassDef | None,
                                        func: ast.AST, calls: list[ast.Call]) -> list[str] | None:
        """``self.attribute.method()`` where every census write of the attribute is a constructor.

        The attribute must be written only as ``self.attribute = C(...)`` inside methods of the
        enclosing class's family (its project bases and census subclasses), always with the same
        project class C, never at class level, through ``setattr`` or ``__dict__``, nor on any
        other receiver.  The value is then an exact C instance, and the method resolves on C.
        """
        if cls is None or not func.args.args or func.args.args[0].arg != "self" or func.decorator_list:
            return None
        index = self.classes()
        owner = _module_name(path) + "." + cls.name
        chain = index.mro_project(owner)
        if chain is None or index.dynamic_everywhere:
            return None
        family = set(chain) | index.all_subclasses(owner)
        if family & index.dynamic_instances:
            return None
        found: set[str] = set()
        for call in calls:
            attribute = call.func.value.attr
            if attribute in index.assigned_attributes or attribute.startswith("__"):
                return None
            if any(attribute in index.class_level.get(k, ()) for k in family):
                return None
            writers = [k for k, names in index.assigned_by_class.items() if attribute in names]
            if not writers or any(k not in family for k in writers):
                return None
            kinds = set().union(*(index.attribute_values.get((k, attribute), {"?"}) for k in writers))
            if len(kinds) != 1 or "?" in kinds:
                return None
            (kind,) = kinds
            if kind not in index.by_name or index.mro_project(kind) is None:
                return None
            paths = index.definitions(kind, call.func.attr, open_world=False, sites=self._sites)
            if paths is None:
                return None
            found.update(paths)
        return sorted(found)

    # ----- per-function summaries -------------------------------------------------------

    def _definition_spans(self, path: str) -> dict[str, tuple[int, int]]:
        """Line spans of top-level functions, classes and methods (``f``, ``C``, ``C.m``)."""
        held = self.__dict__.setdefault("_spans", {}).get(path)
        if held is not None:
            _fs_replay(self._held.get(("_spans", path)))
            return held
        return self._memo("_spans", path, lambda: self._definition_spans_uncached(path))

    def _definition_spans_uncached(self, path: str) -> dict[str, tuple[int, int]]:
        if True:
            spans: dict[str, tuple[int, int]] = {}
            tree = self._tree(path)
            for node in getattr(tree, "body", ()):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    spans[node.name] = (node.lineno, node.end_lineno or node.lineno)
                elif isinstance(node, ast.ClassDef):
                    spans[node.name] = (node.lineno, node.end_lineno or node.lineno)
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            spans[node.name + "." + item.name] = (item.lineno, item.end_lineno or item.lineno)
        return spans

    def _receiver_sites(self, blocker: str) -> set[tuple[str, str]] | None:
        self._sites = set()
        found = self._receiver_definitions(blocker)
        if found is None:
            self._sites = set()
            found = self._parameter_definitions(blocker)
        if found is None:
            return None
        return set(self._sites)

    def _sites_closed(self, sites: set[tuple[str, str]], owned: tuple[str, ...]) -> frozenset | None:
        """Consequences of every site if each method's summary and module import are proven."""
        effects: set = set()
        for path, qualified in sites:
            if path in owned:
                continue
            summary = self.function_summary(path, qualified)
            if summary is None or not self._import_time_closed(self.unit(path)):
                return None
            effects |= summary
            effects |= self._import_time_effects(path)
        return frozenset(effects)

    def _call_target_closed(self, blocker: str, owned: tuple[str, ...],
                            importing: frozenset[str] = frozenset()) -> frozenset | None:
        """A call into another module discharged by the called definition's own summary.

        ``importing`` names modules whose import-time code the caller is proving in the same
        step (an import-time unit calling its own members); their import is not re-proven.
        """
        target = blocker.rsplit(":", 1)[-1]
        module_path = _escape_target(blocker, self.census)
        if module_path is None or module_path in owned:
            return None
        module = target
        for name in review._module_names(module_path):
            if target.startswith(name + "."):
                module = name
                break
        rest = target[len(module) + 1:] if target.startswith(module + ".") else ""
        if not rest or rest.count(".") > 1:
            return None
        info = self._module_getattr(module_path)
        if info is not None and rest.partition(".")[0] not in info.bound:
            # A name the module leaves to its __getattr__: follow a proven lazy entry.
            head, _, tail = rest.partition(".")
            if info.table is None or head in info.bound or head not in info.table or tail:
                return None
            lazy_path, attribute = info.table[head]
            summary = self.function_summary(lazy_path, attribute)
            if summary is None:
                return None
            effects = set(summary)
            for imported in (lazy_path, module_path):
                if imported in importing:
                    continue
                if not self._import_time_closed(self.unit(imported)):
                    return None
                effects |= self._import_time_effects(imported)
            return frozenset(effects)
        summary = self.function_summary(module_path, rest)
        if summary is None:
            return None
        if module_path in importing:
            return frozenset(summary)
        if not self._import_time_closed(self.unit(module_path)):
            return None
        return frozenset(summary | self._import_time_effects(module_path))

    def _import_time_effects(self, path: str) -> frozenset:
        world = self.import_world()
        if path not in world.census:
            return frozenset()
        return frozenset(world.compose(world.unit(path)).consequences)

    def function_summary(self, path: str, qualified: str) -> frozenset | None:
        """Consequences of running ``qualified`` in ``path`` if all of it is proven, else None.

        The span of a function or method is the base audit's evidence at those lines, so a
        nested definition inside it counts as part of it.  A class means constructing it:
        ``__init__`` and ``__post_init__`` along its project chain.  Every blocker in the span
        must be discharged by the rules of this module; calls the base audit resolved to a
        definition of the same module are followed into that definition's summary, and so is
        any same-module definition the span refers to by name.  Recursion is not followed:
        a definition reached again while its own summary is open is not proven.
        """
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  A computed-name write may
        # replace a name of this module, so no summary of its definitions is proven.
        if path.endswith(".py") and self.classes().module_dynamic(_module_name(path)):
            return None
        key = (path, qualified)
        pkey = (id(self), "_summaries", key)
        if pkey in self._progress.index:
            self._open_hit(pkey)
            return None                 # in progress: a cycle back here is not proven
        if key in self._summaries:
            cached = self._summaries[key]
            _fs_replay(self._held.get(("_summaries", key)))
            if cached is not None and cached[0]:
                self._touch(self._summary_fp.get(key, frozenset({path})))
            return None if cached is None or cached[0] is False else cached[1]
        hit, kept = self._provisional_hit(pkey)
        if hit:
            cached, footprint = kept
            if cached[0]:
                self._touch(footprint)
            return cached[1] if cached[0] else None
        self._summaries[key] = None
        fresh: dict[str, Any] = {}

        def compute() -> dict[str, Any]:
            self._frames.append({path})
            self._begin(pkey, True)
            try:
                result = self._function_summary(path, qualified)
            finally:
                frame = self._frames.pop()
                assumed = self._end()
            fresh.update(result=result, frame=frame, assumed=assumed)
            if assumed or self._progress.last_self_hit:
                _fs_skip_save()      # part of a cycle: kept in this run only
            return {"proven": result is not None,
                    "effects": sorted(list(row) for row in (result or ())), "footprint": sorted(frame)}

        # Agent update (Claude, 2026-12-27), not yet read by Tyler.  A settled summary that
        # is part of no cycle is saved, and handed back while everything it read holds.
        try:
            with _fs_recording() as record:
                saved = _fs_cached(
                    "joined-summary", self.root,
                    {"view": self._saved_view(), "path": path, "qualified": qualified},
                    compute, verify_note=self._saved_check())
        except BaseException:
            self._summaries.pop(key, None)
            raise
        if fresh:
            result, frame, assumed = fresh["result"], fresh["frame"], fresh["assumed"]
        else:
            result = frozenset(tuple(row) for row in saved["effects"]) if saved["proven"] else None
            frame, assumed = set(saved["footprint"]), set()
        answer = (result is not None, result if result is not None else frozenset())
        if assumed:
            del self._summaries[key]
            self._keep_provisional(pkey, (answer, frozenset(frame)), record.held, assumed)
        else:
            self._held[("_summaries", key)] = record.held
            self._summaries[key] = answer
            self._summary_fp[key] = frozenset(frame)
        self._touch(frame)
        return result

    def _touch(self, files: Iterable[str]) -> None:
        """Add files whose code was relied on to every footprint being built."""
        for frame in self._frames:
            frame.update(files)

    def _function_summary(self, path: str, qualified: str) -> frozenset | None:
        if path not in self.census:
            return None
        spans = self._definition_spans(path)
        index = self.classes()
        module = _module_name(path)
        if "." not in qualified and (module + "." + qualified) in index.by_name:
            chain = index.mro_project(module + "." + qualified)
            if chain is None:
                return None
            effects: set = set()
            for cls in chain:
                info = index.by_name[cls]
                for method in ("__init__", "__post_init__"):
                    if method in info.methods:
                        summary = self.function_summary(info.path, info.name + "." + method)
                        if summary is None:
                            return None
                        effects |= summary
            return frozenset(effects)
        span = spans.get(qualified)
        if span is None:
            return None
        start, end = span
        if any(start <= line <= end for line, _name in self._reflective_reads(path)):
            return None
        base = self._audit((path,))
        tree = self._tree(path)
        effects = {(c.channel, c.path, c.line, c.column, c.operation) for c in base.consequences if start <= c.line <= end}

        def line_of(blocker: str) -> int | None:
            parts = blocker.split(":")
            return int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else None

        for blocker in base.blockers:
            line = line_of(blocker)
            if line is None:
                return None
            if not start <= line <= end:
                continue
            if _literal_attribute_read(self.root, blocker, self._tree) or self._finite_name_attribute_read(blocker) \
                    or self._typed_builtin_receiver(blocker):
                continue
            expression = self._expression_receiver(blocker)
            if expression is not None:
                effects |= expression
                continue
            sites = self._receiver_sites(blocker)
            if sites is not None:
                carried = self._sites_closed({s for s in sites if s[0] != path}, (path,))
                if carried is None:
                    return None
                for site_path, site in sites:
                    if site_path == path:
                        summary = self.function_summary(path, site)
                        if summary is None:
                            return None
                        effects |= summary
                effects |= carried
                continue
            if blocker.startswith("CALL_TARGET_UNRESOLVED:"):
                carried = self._call_target_closed(blocker, (path,))
                if carried is not None:
                    effects |= carried
                    continue
            if blocker.startswith("IMPORT_ESCAPES_OWNERSHIP:"):
                if self._type_checking_only(blocker):
                    continue
                target = _escape_target(blocker, self.census)
                if target is not None and self._import_time_closed(self.unit(target)):
                    effects |= self._import_time_effects(target)
                    continue
            return None
        carried, unproven = self._trigger_effects(path, (path,), span)
        if unproven:
            return None
        effects |= carried
        local = {name for name in spans if "." not in name}
        followed: set[str] = set()
        for call in base.calls:
            if start <= call.line <= end and call.resolution == "OWNED_LOCAL_DEFINITION":
                tail = call.target[len(module) + 1:] if call.target.startswith(module + ".") else call.target
                followed.add(tail)
        for node in _walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in local \
                    and start <= getattr(node, "lineno", 0) <= end:
                followed.add(node.id)
        for name in sorted(followed):
            if name == qualified:
                continue
            if name not in spans:
                return None
            summary = self.function_summary(path, name)
            if summary is None:
                return None
            effects |= summary
        return frozenset(effects)

    def compose(self, owned_paths: Iterable[str]) -> ComposedEffectAudit:
        owned = tuple(sorted(set(owned_paths)))
        pkey = (id(self), "_composed", owned)
        if pkey in self._progress.index:
            self._open_hit(pkey)
            self._touch(self._composed[owned].footprint or owned)
            return self._composed[owned]          # the in-progress marker: not proven
        if owned in self._composed:
            _fs_replay(self._held.get(("_composed", owned)))
            self._touch(self._composed[owned].footprint or owned)
            return self._composed[owned]
        hit, kept = self._provisional_hit(pkey)
        if hit:
            self._touch(kept.footprint or owned)
            return kept
        missing = [p for p in owned if p not in self.census]
        if missing:
            raise ValueError("COMPOSED_EFFECT_CENSUS_ABSENT:" + missing[0])
        fresh: dict[str, Any] = {}

        def compute() -> dict[str, Any]:
            self._frames.append(set(owned))
            self._begin(pkey, True)
            try:
                result = self._compose(owned)
            finally:
                frame = self._frames.pop()
                assumed = self._end()
            result = dataclasses.replace(result, footprint=tuple(sorted(frame)))
            fresh.update(result=result, frame=frame, assumed=assumed)
            if assumed or self._progress.last_self_hit:
                _fs_skip_save()      # part of a cycle: kept in this run only
            return _composed_record(result)

        # Agent update (Claude, 2026-12-27), not yet read by Tyler.  A settled composition
        # that is part of no cycle is saved, and handed back while everything it read holds.
        with _fs_recording() as record:
            saved = _fs_cached("joined-composition", self.root,
                                      {"view": self._saved_view(), "owned": list(owned)},
                                      compute, verify_note=self._saved_check())
        if fresh:
            result, frame, assumed = fresh["result"], fresh["frame"], fresh["assumed"]
        else:
            result, assumed = _composed_from_record(saved), set()
            frame = set(result.footprint)
        if assumed:
            self._composed.pop(owned, None)
            self._keep_provisional(pkey, result, record.held, assumed)
        else:
            self._held[("_composed", owned)] = record.held
            self._composed[owned] = result
        self._touch(frame)
        return result

    def _compose(self, owned: tuple[str, ...]) -> ComposedEffectAudit:
        # Mark this set in progress so a cycle back into it cannot be read as proven.
        self._composed[owned] = ComposedEffectAudit(
            SCHEMA_VERSION, "UNKNOWN", owned, (), (), (), ("COMPOSED_EFFECT_CYCLE_IN_PROGRESS",),
            CLAIM_BOUNDARY, "")
        base = self._audit(owned)
        units: dict[tuple[str, ...], None] = {owned: None}
        reflective = {f"REFLECTIVE_ATTRIBUTE_READ:{path}:{hits[0][0]}:{hits[0][1]}"
                      for path in owned if path.endswith(".py") and (hits := self._reflective_reads(path))}
        consequences = {(c.channel, c.path, c.line, c.column, c.operation) for c in base.consequences}
        discharged: list[Discharge] = []
        blockers: set[str] = set(reflective)
        # Agent update (Claude, 2026-12-26), not yet read by Tyler.  A computed-name write that
        # may replace this module's names (see _bound_computed_writes) means a call between its
        # own definitions may run other code: the module's summary is not closed.
        index = self.classes()
        blockers.update("COMPUTED_ATTRIBUTE_WRITE:" + path for path in owned
                        if path.endswith(".py") and index.module_dynamic(_module_name(path)))
        replaced = self._standard_replaced(base)
        if replaced is not None:
            blockers.add(replaced)
        pending = list(base.blockers)
        if self.import_time:
            # The base audit resolves a call between members of this unit to the member's
            # definition, whose body the import-time copy may have replaced by ``pass``.
            # Such a call runs the real body: it needs that body's proven summary.
            names = {name: path for path in owned for name in review._module_names(path)}
            for call in base.calls:
                if call.resolution != "OWNED_LOCAL_DEFINITION":
                    continue
                module = next((m for m in sorted(names, key=len, reverse=True)
                               if call.target.startswith(m + ".")), None)
                if module is None:
                    continue
                path, rest = names[module], call.target[len(module) + 1:]
                _fs_note("world", path, dict.get(self.census, path))
                if rest.partition(".")[0] in self._kept.get(path, frozenset()) or self._real is None:
                    continue
                summary = self._real.function_summary(path, rest)
                if summary is None:
                    blockers.add(f"IMPORT_TIME_STRIPPED_CALL:{call.path}:{call.line}:{call.target}")
                else:
                    discharged.append(Discharge(f"IMPORT_TIME_STRIPPED_CALL:{call.path}:{call.line}:{call.target}",
                                                "IMPORT_TIME_PROVEN_CALL", (path,)))
                    consequences.update(summary)
        for path in owned:
            # Python runs every parent package __init__ before an owned module; the base
            # audit does not count them, so each becomes an import to prove.
            if path.endswith(".py"):
                pending.extend(f"IMPORT_ESCAPES_OWNERSHIP:{path}:0:{parent}"
                               for parent in _parent_inits(path, self.census) if parent not in owned)
            carried, unproven = self._trigger_effects(path, owned)
            consequences.update(carried)
            blockers.update(unproven)
        for blocker in pending:
            if blocker.startswith("IMPORT_ESCAPES_OWNERSHIP:") and self._type_checking_only(blocker):
                discharged.append(Discharge(blocker, "TYPE_CHECKING_IMPORT", owned))
                continue
            if not self.import_time and blocker.startswith("IMPORT_ESCAPES_OWNERSHIP:") and ":0:" in blocker:
                parent = blocker.rsplit(":", 1)[1]
                if self._import_time_closed((parent,)):
                    discharged.append(Discharge(blocker, "PARENT_PACKAGE_IMPORT_TIME_CLOSED", (parent,)))
                    units.setdefault(("import-time:" + parent,), None)
                    consequences.update(self._import_time_effects(parent))
                else:
                    blockers.add(blocker)
                continue
            if _literal_attribute_read(self.root, blocker, self._tree):
                discharged.append(Discharge(blocker, "LITERAL_ATTRIBUTE_READ", owned))
                continue
            if self._finite_name_attribute_read(blocker):
                discharged.append(Discharge(blocker, "FINITE_NAME_ATTRIBUTE_READ", owned))
                continue
            if self._typed_builtin_receiver(blocker):
                discharged.append(Discharge(blocker, "TYPED_BUILTIN_RECEIVER", owned))
                continue
            if self._pure_stdlib_call(blocker):
                discharged.append(Discharge(blocker, "PURE_STDLIB_FUNCTION", owned))
                continue
            instance = self._stdlib_instance_method(blocker)
            if instance is not None:
                discharged.append(Discharge(blocker, "STANDARD_INSTANCE_METHOD", owned))
                consequences.update(instance)
                continue
            if self._constant_table_call(blocker):
                discharged.append(Discharge(blocker, "CONSTANT_TABLE_CALL", owned))
                continue
            if self._exact_type_guard(blocker):
                discharged.append(Discharge(blocker, "EXACT_TYPE_GUARD_RECEIVER", owned))
                continue
            expression = self._expression_receiver(blocker)
            if expression is not None:
                discharged.append(Discharge(blocker, "EXPRESSION_RECEIVER_METHOD", owned))
                consequences.update(expression)
                continue
            if self.import_time and self._real is not None and blocker.startswith("CALL_TARGET_UNRESOLVED:"):
                # Import-time code calling a project function or class runs that definition:
                # discharged by the definition's own proven summary in the full source.
                carried_effects = self._real._call_target_closed(blocker, (), frozenset(owned))
                if carried_effects is not None:
                    discharged.append(Discharge(blocker, "IMPORT_TIME_PROVEN_CALL",
                                                (_escape_target(blocker, self.census) or "",)))
                    consequences.update(carried_effects)
                    continue
            if self.import_time:
                target = _escape_target(blocker, self.census) if blocker.startswith("IMPORT_ESCAPES_OWNERSHIP:") else None
                if target is not None and target not in owned and not set(self.unit(target)) & set(owned):
                    proven = self.compose(self.unit(target))
                    if proven.status == "CLOSED" and not proven.blockers:
                        discharged.append(Discharge(blocker, "IMPORT_TIME_CLOSED", proven.owned_paths))
                        units.setdefault(proven.owned_paths, None)
                        units.update((u, None) for u in proven.units)
                        consequences.update(proven.consequences)
                        continue
                blockers.add(blocker)
                continue
            receiver = self._receiver_definitions(blocker)
            if receiver is None:
                receiver = self._parameter_definitions(blocker)
            if receiver is None:
                receiver = self._table_receiver_definitions(blocker)
            if receiver is None:
                receiver = self._guarded_class_definitions(blocker)
            if receiver is not None:
                proven_all = True
                carried: list[ComposedEffectAudit] = []
                for path in receiver:
                    if path in owned:
                        continue
                    unit = self.unit(path)
                    if set(unit) & set(owned):
                        proven_all = False
                        break
                    proven = self.compose(unit)
                    if proven.status != "CLOSED" or proven.blockers:
                        proven_all = False
                        break
                    carried.append(proven)
                if proven_all:
                    discharged.append(Discharge(blocker, "PROJECT_RECEIVER_METHOD", tuple(receiver)))
                    for proven in carried:
                        units.setdefault(proven.owned_paths, None)
                        units.update((u, None) for u in proven.units)
                        consequences.update(proven.consequences)
                    continue
                sites = self._receiver_sites(blocker)
                if sites is not None:
                    carried_effects = self._sites_closed(sites, owned)
                    if carried_effects is not None:
                        discharged.append(Discharge(blocker, "PROVEN_FUNCTION_SUMMARY",
                                                    tuple(sorted(p + "::" + q for p, q in sites))))
                        consequences.update(carried_effects)
                        continue
            if self._owned_definition(blocker, owned):
                discharged.append(Discharge(blocker, "OWNED_MODULE_DEFINITION", owned))
                continue
            target = _escape_target(blocker, self.census)
            if target is None or target in owned:
                blockers.add(blocker)
                continue
            unit = self.unit(target)
            if set(unit) & set(owned):
                # The target cycles back into the owned set: audit owned and unit together.
                blockers.add(blocker)
                continue
            proven = self.compose(unit)
            if proven.status == "CLOSED" and not proven.blockers:
                discharged.append(Discharge(blocker, "PROVEN_MODULE_SUMMARY", unit))
                units.setdefault(unit, None)
                units.update((u, None) for u in proven.units)
                consequences.update(proven.consequences)
            elif blocker.startswith("CALL_TARGET_UNRESOLVED:") and (
                    carried_effects := self._call_target_closed(blocker, owned)) is not None:
                discharged.append(Discharge(blocker, "PROVEN_FUNCTION_SUMMARY", (target,)))
                consequences.update(carried_effects)
            elif blocker.startswith("IMPORT_ESCAPES_OWNERSHIP:") and self._only_called_or_reexported(blocker) \
                    and self._import_time_closed(unit):
                world = self.import_world()
                at_import = world.compose(world.unit(target))
                discharged.append(Discharge(blocker, "IMPORT_TIME_CLOSED", at_import.owned_paths))
                units.setdefault(tuple("import-time:" + p for p in at_import.owned_paths), None)
                consequences.update(at_import.consequences)
            else:
                blockers.add(blocker)
        if base.status != "CLOSED" and not base.blockers:
            # A base audit that is not CLOSED without naming a blocker has nothing to discharge.
            blockers.add("BASE_AUDIT_STATUS:" + str(base.status))
        status = "UNKNOWN" if blockers else "CLOSED"
        body = {
            "schema_version": SCHEMA_VERSION, "status": status, "owned_paths": list(owned),
            "units": [list(u) for u in sorted(units)],
            "unit_digests": {p: (self.census[p] if not p.startswith("import-time:")
                                 else "import-time:" + self.import_world().census[p.removeprefix("import-time:")])
                             for u in units for p in u},
            "base_evidence_digest": base.evidence_digest,
            "consequences": sorted(list(c) for c in consequences),
            "discharged": sorted([d.blocker, d.rule, list(d.unit)] for d in discharged),
            "blockers": sorted(blockers), "claim_boundary": CLAIM_BOUNDARY,
        }
        result = ComposedEffectAudit(
            SCHEMA_VERSION, status, owned, tuple(sorted(units)), tuple(sorted(consequences)),
            tuple(sorted(discharged, key=lambda d: (d.blocker, d.rule, d.unit))),
            tuple(sorted(blockers)), CLAIM_BOUNDARY, _digest(body), base.evidence_digest)
        self._composed[owned] = result
        return result


def compose_closed_effects(root: str | Path, owned_paths: Iterable[str],
                           census: Mapping[str, str]) -> ComposedEffectAudit:
    """Compose the closed-effect audit of ``owned_paths`` over the exact ``census``."""
    return Composer(root, census).compose(owned_paths)
