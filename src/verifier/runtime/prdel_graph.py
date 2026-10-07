"""Bounded abstract syntax tree (AST) relationships for pull request descriptions.

Pull Request Domain Explanation Language (PRDEL) uses this data-only index to
ask about affected contracts. Strongly connected components (SCCs) preserve cycles
when rendered as a directed acyclic graph (DAG). No candidate source is executed.
Resolved syntax is not a verified contract, and the graph does not prove runtime
effects, complete applicability, or arbitrary dynamic dispatch.
"""

from __future__ import annotations

import ast
from collections import deque
import hashlib
import json
from typing import Any


def _identifier(prefix: str, *parts: Any) -> str:
    data = json.dumps(parts, sort_keys=True, separators=(",", ":"))
    return prefix + ":" + hashlib.sha256(data.encode("utf-8")).hexdigest()[:24]


def _module_name(path: str) -> str:
    parts = path.replace("\\", "/").split("/")
    if parts[0] == "src":
        parts = parts[1:]
    parts[-1] = parts[-1][:-3]
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([node.id] + list(reversed(parts)))


class _Limit(Exception):
    pass


class _Graph:
    def __init__(self, changes: list[dict[str, Any]], limits: dict[str, int]) -> None:
        self.changes = changes
        self.path_changes: dict[str, list[dict[str, Any]]] = {}
        for change in changes:
            self.path_changes.setdefault(change.get("path", ""), []).append(change)
        self.limits = limits
        self.operations = 0
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}
        self.frontier: dict[str, dict[str, Any]] = {}
        self.incomplete = False

    def step(self, count: int = 1) -> None:
        if self.operations + count > self.limits["max_operations"]:
            self.boundary(
                "operation_bound",
                "",
                "both",
                None,
                "Increase the declared operation bound and rerun the graph.",
            )
            raise _Limit
        self.operations += count

    def affected(self, path: str, side: str, start: int, end: int) -> list[str]:
        result: list[str] = []
        for change in self.path_changes.get(path, []):
            self.step()
            span = change.get("old_range" if side == "before" else "new_range", [])
            if len(span) == 2 and span[0] > 0 and start <= span[1] and span[0] <= end:
                result.append(str(change["id"]))
        return sorted(set(result))

    def boundary(
        self,
        kind: str,
        path: str,
        side: str,
        ref: dict[str, Any] | None,
        question: str,
        changes: list[str] | None = None,
        consumer_id: str | None = None,
    ) -> None:
        key = _identifier("frontier", kind, path, side, ref, question)
        if len(self.frontier) >= self.limits["max_edges"] and key not in self.frontier:
            key = "frontier:frontier_bound"
            kind, path, side, ref = "frontier_bound", "", "both", None
            question = (
                "Additional unresolved boundaries were truncated; "
                "rerun with larger bounds."
            )
            self.incomplete = True
        self.frontier[key] = {
            "id": key,
            "kind": kind,
            "path": path,
            "side": side,
            "source_ref": ref,
            "question": question,
            "source_obligations": sorted(set(changes or [])),
            "consumer_id": consumer_id,
        }
        if kind.endswith("_bound") or kind in {"parse_failure", "source_size_bound"}:
            self.incomplete = True

    def node(
        self,
        path: str,
        side: str,
        symbol: str,
        kind: str,
        ref: dict[str, Any],
        *,
        parent: str | None = None,
    ) -> str:
        key = _identifier("node", side, path, symbol, kind)
        if key in self.nodes:
            return key
        if len(self.nodes) >= self.limits["max_nodes"]:
            self.boundary(
                "node_bound",
                path,
                side,
                ref,
                "The node bound omitted source relationships; increase it and rerun.",
            )
            raise _Limit
        changes = self.affected(path, side, ref["start_line"], ref["end_line"])
        self.nodes[key] = {
            "id": key,
            "path": path,
            "side": side,
            "symbol": symbol,
            "node_kind": kind,
            "source_ref": ref,
            "parent": parent,
            "changed": bool(changes),
            "source_obligations": changes,
        }
        return key

    def edge(
        self,
        source: str,
        target: str,
        kind: str,
        side: str,
        ref: dict[str, Any],
        state: str = "resolved_relationship",
    ) -> None:
        key = _identifier("edge", side, source, target, kind, ref)
        if key in self.edges:
            return
        if len(self.edges) >= self.limits["max_edges"]:
            self.boundary(
                "edge_bound",
                ref["path"],
                side,
                ref,
                "The edge bound omitted relationships; increase it and rerun.",
            )
            raise _Limit
        changes = set(self.nodes[source]["source_obligations"])
        changes.update(self.nodes[target]["source_obligations"])
        changes.update(
            self.affected(ref["path"], side, ref["start_line"], ref["end_line"])
        )
        self.edges[key] = {
            "id": key,
            "source": source,
            "target": target,
            "relationship": kind,
            "direction": "dependency_to_consumer",
            "side": side,
            "source_ref": ref,
            "evidence_state": state,
            "source_obligations": sorted(changes),
        }


class _Snapshot:
    def __init__(self, graph: _Graph, files: dict[str, bytes], side: str) -> None:
        self.graph, self.files, self.side = graph, files, side
        self.modules: dict[str, list[str]] = {}
        self.definitions: dict[tuple[str, str], str] = {}
        self.imports: dict[tuple[str, str, str], str] = {}
        self.instances: dict[tuple[str, str, str], str] = {}
        self.shadowed: set[tuple[str, str, str]] = set()
        self.instance_writes: dict[tuple[str, str, str], int] = {}
        self.items: list[tuple[str, ast.AST, str, str | None]] = []
        self.file_nodes: dict[str, str] = {}
        self.blobs: dict[str, str] = {}

    def ref(self, path: str, node: ast.AST | None = None) -> dict[str, Any]:
        return {
            "path": path,
            "start_line": getattr(node, "lineno", 1),
            "end_line": getattr(node, "end_lineno", None) or getattr(node, "lineno", 1),
            "blob_sha256": self.blobs[path],
        }

    def incomplete_source(
        self, kind: str, path: str, ref: dict[str, Any], question: str
    ) -> None:
        consumer = self.file_nodes[path]
        changes = self.graph.nodes[consumer]["source_obligations"]
        if not changes:
            # Without an index, absence of an edge cannot establish independence
            # from any selected producer. Keep potential applicability explicit.
            changes = sorted({str(change["id"]) for change in self.graph.changes})
            question += (
                " This unindexed path may consume changed producers; "
                "establish applicability before excluding it."
            )
        self.graph.boundary(
            kind, path, self.side, ref, question, changes, consumer_id=consumer
        )

    def index(self) -> None:
        for path in sorted(self.files):
            self.graph.step()
            data = self.files[path]
            self.blobs[path] = hashlib.sha256(data).hexdigest()
            ref = self.ref(path)
            ref["end_line"] = max(1, data.count(b"\n") + 1)
            file_id = self.graph.node(path, self.side, "<module>", "module", ref)
            self.file_nodes[path] = file_id
            if not path.endswith(".py"):
                if self.graph.nodes[file_id]["changed"]:
                    self.graph.boundary(
                        "unsupported_language",
                        path,
                        self.side,
                        ref,
                        (
                            "Supply schema/configuration or "
                            "language-specific relationship evidence."
                        ),
                        self.graph.nodes[file_id]["source_obligations"],
                    )
                continue
            module = _module_name(path)
            self.modules.setdefault(module, []).append(path)
            # Parsing is bounded separately because ast.parse itself is not
            # interruptible.
            if len(data) > self.graph.limits["max_operations"] * 64:
                self.incomplete_source(
                    "source_size_bound",
                    path,
                    ref,
                    (
                        "This source exceeds the parse-size bound; "
                        "increase bounds or split analysis."
                    ),
                )
                continue
            try:
                tree = ast.parse(data, filename=path)
            except (
                SyntaxError,
                ValueError,
                TypeError,
                RecursionError,
                MemoryError,
            ) as exc:
                self.incomplete_source(
                    "parse_failure",
                    path,
                    ref,
                    "Provide parseable source or explicit relationship evidence: "
                    + type(exc).__name__,
                )
                continue
            queue: list[tuple[ast.AST, str, str | None]] = [(tree, "", None)]
            while queue:
                self.graph.step()
                node, owner, class_name = queue.pop()
                if isinstance(
                    node,
                    (
                        ast.Call,
                        ast.Import,
                        ast.ImportFrom,
                        ast.ClassDef,
                        ast.FunctionDef,
                        ast.AsyncFunctionDef,
                        ast.AnnAssign,
                    ),
                ):
                    self.items.append((path, node, owner, class_name))
                child_owner, child_class = owner, class_name
                if isinstance(
                    node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    name = owner + "." + node.name if owner else node.name
                    kind = "class" if isinstance(node, ast.ClassDef) else "function"
                    parent = self.definitions.get((path, owner), file_id)
                    key = self.graph.node(
                        path, self.side, name, kind, self.ref(path, node), parent=parent
                    )
                    self.definitions[(path, name)] = key
                    child_owner = name
                    if isinstance(node, ast.ClassDef):
                        child_class = name
                    else:
                        args = (
                            node.args.posonlyargs
                            + node.args.args
                            + node.args.kwonlyargs
                        )
                        args += [
                            arg for arg in (node.args.vararg, node.args.kwarg) if arg
                        ]
                        self.shadowed.update((path, name, arg.arg) for arg in args)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        self.imports[
                            (path, owner, alias.asname or alias.name.split(".")[0])
                        ] = (alias.name if alias.asname else alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom):
                    package = (
                        module.split(".")
                        if path.endswith("/__init__.py")
                        else module.split(".")[:-1]
                    )
                    prefix = node.module or ""
                    if node.level:
                        trim = node.level - 1
                        prefix = ".".join(
                            package[: len(package) - trim]
                            + ([prefix] if prefix else [])
                        )
                    for alias in node.names:
                        self.imports[(path, owner, alias.asname or alias.name)] = (
                            ".".join(part for part in (prefix, alias.name) if part)
                        )
                elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    constructor = _dotted(node.value.func)
                    if constructor:
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                self.instances[(path, owner, target.id)] = constructor
                if isinstance(node, ast.Name) and isinstance(
                    node.ctx, (ast.Store, ast.Del)
                ):
                    key = (path, owner, node.id)
                    self.shadowed.add(key)
                    self.instance_writes[key] = self.instance_writes.get(key, 0) + 1
                children = list(ast.iter_child_nodes(node))
                queue.extend(
                    (child, child_owner, child_class) for child in reversed(children)
                )

    def resolve(
        self,
        path: str,
        owner: str,
        name: str,
        class_name: str | None,
        *,
        instance: bool = True,
    ) -> str | None:
        self.graph.step()
        first, _, suffix = name.partition(".")
        if first in {"self", "cls"} and class_name and suffix:
            return self.definitions.get((path, class_name + "." + suffix))
        scopes = owner.split(".")
        for size in range(len(scopes), -1, -1):
            self.graph.step()
            scope = ".".join(scopes[:size])
            if instance and suffix:
                constructor = self.instances.get((path, scope, first))
                if constructor and self.instance_writes.get((path, scope, first)) == 1:
                    target = self.resolve(
                        path, scope, constructor, class_name, instance=False
                    )
                    if target:
                        definition = self.graph.nodes[target]
                        found = self.definitions.get(
                            (definition["path"], definition["symbol"] + "." + suffix)
                        )
                        if found:
                            return found
            if (path, scope, first) in self.shadowed:
                return None
            local = scope + "." + name if scope else name
            found = self.definitions.get((path, local))
            if found:
                return found
            imported = self.imports.get((path, scope, first))
            if imported:
                return self.absolute(imported + ("." + suffix if suffix else ""))
        return self.absolute(name)

    def absolute(self, name: str) -> str | None:
        parts = name.split(".")
        for size in range(len(parts), 0, -1):
            self.graph.step()
            paths = self.modules.get(".".join(parts[:size]), [])
            if len(paths) != 1:
                continue
            path = paths[0]
            suffix = ".".join(parts[size:])
            return (
                self.definitions.get((path, suffix))
                if suffix
                else self.file_nodes[path]
            )
        return None

    def connection(
        self,
        path: str,
        owner: str,
        class_name: str | None,
        expression: ast.AST,
        kind: str,
    ) -> str | None:
        name = _dotted(expression)
        target = self.definitions.get((path, owner), self.file_nodes[path])
        source = self.resolve(path, owner, name, class_name) if name else None
        if source:
            candidate = False
            if name and kind in {"call", "registration"}:
                first, _, suffix = name.partition(".")
                candidate = bool(suffix and first in {"self", "cls"} and class_name)
                scopes = owner.split(".")
                candidate = candidate or bool(
                    suffix
                    and any(
                        (path, ".".join(scopes[:size]), first) in self.instances
                        for size in range(len(scopes), -1, -1)
                    )
                )
            state = "syntactic_candidate" if candidate else "resolved_relationship"
            self.graph.edge(
                source, target, kind, self.side, self.ref(path, expression), state
            )
            if candidate:
                changes = sorted(
                    set(self.graph.nodes[source]["source_obligations"])
                    | set(self.graph.nodes[target]["source_obligations"])
                )
                self.graph.boundary(
                    "dynamic_dispatch",
                    path,
                    self.side,
                    self.ref(path, expression),
                    (
                        "Establish the actual receiver, overrides "
                        "and mutation boundaries for "
                    )
                    + name
                    + (
                        "; the retained class endpoint is a "
                        "syntactic candidate, not a resolved runtime "
                        "target."
                    ),
                    changes,
                    consumer_id=target,
                )
        else:
            self.graph.boundary(
                "unresolved_" + kind,
                path,
                self.side,
                self.ref(path, expression),
                "Resolve "
                + (name or "dynamic expression")
                + " and supply its contract or external-boundary evidence.",
                self.graph.nodes[target]["source_obligations"],
                consumer_id=target,
            )
        return source

    def relationships(self) -> None:
        for path, node, owner, class_name in self.items:
            self.graph.step()
            if isinstance(node, ast.Call):
                name = _dotted(node.func) or ""
                kind = (
                    "registration"
                    if any(word in name.lower() for word in ("register", "registry"))
                    else "call"
                )
                self.connection(path, owner, class_name, node.func, kind)
                if kind == "registration":
                    for argument in node.args + [
                        keyword.value for keyword in node.keywords
                    ]:
                        if isinstance(argument, (ast.Name, ast.Attribute)):
                            self.connection(
                                path, owner, class_name, argument, "registration_input"
                            )
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    local = alias.asname or (
                        alias.name.split(".")[0]
                        if isinstance(node, ast.Import)
                        else alias.name
                    )
                    self.connection(
                        path,
                        owner,
                        class_name,
                        ast.copy_location(ast.Name(id=local), node),
                        "import",
                    )
            elif isinstance(node, ast.ClassDef):
                derived = owner + "." + node.name if owner else node.name
                for base in node.bases:
                    base_id = self.connection(
                        path, derived, class_name, base, "inheritance"
                    )
                    if base_id:
                        base_node = self.graph.nodes[base_id]
                        for child in node.body:
                            if isinstance(
                                child, (ast.FunctionDef, ast.AsyncFunctionDef)
                            ):
                                overridden = self.definitions.get(
                                    (
                                        base_node["path"],
                                        base_node["symbol"] + "." + child.name,
                                    )
                                )
                                overriding = self.definitions.get(
                                    (path, derived + "." + child.name)
                                )
                                if overridden and overriding:
                                    self.graph.edge(
                                        overridden,
                                        overriding,
                                        "override",
                                        self.side,
                                        self.ref(path, child),
                                    )
            elif isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.AnnAssign)
            ):
                annotations: list[ast.AST] = []
                if isinstance(node, ast.AnnAssign):
                    annotations = [node.annotation]
                else:
                    args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
                    args += [arg for arg in (node.args.vararg, node.args.kwarg) if arg]
                    annotations = [
                        arg.annotation for arg in args if arg.annotation is not None
                    ]
                    if node.returns is not None:
                        annotations.append(node.returns)
                annotation_owner = owner
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    annotation_owner = owner + "." + node.name if owner else node.name
                for annotation in annotations:
                    pending = [annotation]
                    while pending:
                        self.graph.step()
                        expression = pending.pop()
                        if isinstance(
                            expression, (ast.Name, ast.Attribute, ast.Constant)
                        ):
                            self.connection(
                                path,
                                annotation_owner,
                                class_name,
                                expression,
                                "annotation",
                            )
                        else:
                            pending.extend(ast.iter_child_nodes(expression))


def _propagate(graph: _Graph) -> None:
    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in graph.edges.values():
        adjacency.setdefault(edge["source"], []).append(edge)
    seeds: dict[str, list[str]] = {}
    for node in graph.nodes.values():
        for change in node["source_obligations"]:
            seeds.setdefault(change, []).append(node["id"])
    for change, starting in sorted(seeds.items()):
        queue = deque(sorted(starting))
        visited = set(starting)
        while queue:
            graph.step()
            current = queue.popleft()
            for edge in adjacency.get(current, []):
                graph.step()
                edge["source_obligations"] = sorted(
                    set(edge["source_obligations"]) | {change}
                )
                target = graph.nodes[edge["target"]]
                target["source_obligations"] = sorted(
                    set(target["source_obligations"]) | {change}
                )
                if target["id"] not in visited:
                    visited.add(target["id"])
                    queue.append(target["id"])
    # Missing after-side edges can affect consumers reached in the before-side graph.
    counterparts: dict[tuple[str, str, str], set[str]] = {}
    for node in graph.nodes.values():
        graph.step()
        key = (node["path"], node["symbol"], node["node_kind"])
        counterparts.setdefault(key, set()).update(node["source_obligations"])
    for boundary in graph.frontier.values():
        graph.step()
        consumer = graph.nodes.get(boundary["consumer_id"])
        if consumer:
            key = (consumer["path"], consumer["symbol"], consumer["node_kind"])
            boundary["source_obligations"] = sorted(
                set(boundary["source_obligations"]) | counterparts[key]
            )


def _condense(graph: _Graph) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Iterative SCC condensation retains all original edges, including cycles."""
    adjacency: dict[str, list[str]] = {key: [] for key in graph.nodes}
    reverse: dict[str, list[str]] = {key: [] for key in graph.nodes}
    for edge in graph.edges.values():
        adjacency[edge["source"]].append(edge["target"])
        reverse[edge["target"]].append(edge["source"])
    seen: set[str] = set()
    order: list[str] = []
    for initial in sorted(adjacency):
        stack = [(initial, False)]
        while stack:
            graph.step()
            node, complete = stack.pop()
            if complete:
                order.append(node)
            elif node not in seen:
                seen.add(node)
                stack.append((node, True))
                stack.extend(
                    (child, False)
                    for child in sorted(set(adjacency[node]), reverse=True)
                    if child not in seen
                )
    components: list[dict[str, Any]] = []
    owner: dict[str, str] = {}
    for initial in reversed(order):
        if initial in owner:
            continue
        members: list[str] = []
        pending = [initial]
        temporary: set[str] = set()
        while pending:
            graph.step()
            node = pending.pop()
            if node in owner or node in temporary:
                continue
            temporary.add(node)
            members.append(node)
            pending.extend(reverse[node])
        members.sort()
        key = _identifier("component", members)
        components.append(
            {
                "id": key,
                "members": members,
                "cyclic": len(members) > 1
                or any(node in adjacency[node] for node in members),
            }
        )
        owner.update((node, key) for node in members)
    dag: dict[tuple[str, str], list[str]] = {}
    for edge in graph.edges.values():
        graph.step()
        pair = (owner[edge["source"]], owner[edge["target"]])
        if pair[0] != pair[1]:
            dag.setdefault(pair, []).append(edge["id"])
    return sorted(components, key=lambda item: item["id"]), [
        {"source": source, "target": target, "edge_ids": sorted(ids)}
        for (source, target), ids in sorted(dag.items())
    ]


# vstd-explanation: begin prdel.self.prdel-graph
# Authored intent (not verified):
#   Retain syntactic relationships and unresolved consumers for the exact selected
# changes.
# Requirements: bounded-source-description
# Invariant (authored): Known unmet required obligations remain FAIL; unsupported
# observations remain UNKNOWN.
# Limit (authored): Resolved syntax does not establish runtime compatibility or complete
# consumer discovery.
# vstd-explanation: end prdel.self.prdel-graph
def build_impact_graph(
    before: dict[str, bytes],
    after: dict[str, bytes],
    changes: list[dict[str, Any]],
    *,
    max_nodes: int = 10000,
    max_edges: int = 20000,
    max_operations: int = 200000,
) -> dict[str, Any]:
    """Index exact snapshots without importing them; unresolved relationships stay open.

    Changes carry id/path/old_range/new_range. Edges point from dependencies to
    consumers; before and after remain distinct. Operation counts bound explicit
    traversal work, while the parse-size bound is max_operations * 64 bytes/file.
    Neither bound is a wall-clock, memory, semantic, or runtime correctness proof.
    """
    limits = {
        "max_nodes": max_nodes,
        "max_edges": max_edges,
        "max_operations": max_operations,
    }
    if any(
        not isinstance(value, int) or isinstance(value, bool) or value < 1
        for value in limits.values()
    ):
        raise ValueError("Graph bounds must be positive integers.")
    graph = _Graph(changes, limits)
    components: list[dict[str, Any]] = []
    dag_edges: list[dict[str, Any]] = []
    try:
        for side, files in (("before", before), ("after", after)):
            snapshot = _Snapshot(graph, files, side)
            snapshot.index()
            snapshot.relationships()
        _propagate(graph)
        components, dag_edges = _condense(graph)
    except _Limit:
        graph.incomplete = True
        graph.boundary(
            "analysis_bound",
            "",
            "both",
            None,
            (
                "Analysis stopped at a declared bound; omitted "
                "relationships and condensation remain unresolved."
            ),
            # A global stop cannot exclude selected producers that were not
            # reached. Bind the whole selected change scope; this is not a
            # resolved relationship or complete consumer-discovery claim.
            changes=sorted({str(change["id"]) for change in changes}),
        )
    obligations = []
    for edge in sorted(graph.edges.values(), key=lambda item: item["id"]):
        if not edge["source_obligations"]:
            continue
        source, target = graph.nodes[edge["source"]], graph.nodes[edge["target"]]
        obligations.append(
            {
                "id": _identifier("contract", edge["id"]),
                "kind": "contract",
                "path": target["path"],
                "source_obligations": edge["source_obligations"],
                "endpoints": [edge["source"], edge["target"]],
                "edge_id": edge["id"],
                "question": "Explain the "
                + edge["relationship"]
                + " contract from "
                + source["path"]
                + ":"
                + source["symbol"]
                + " to "
                + target["path"]
                + ":"
                + target["symbol"]
                + ", including compatibility, invariants and impacted behavior.",
                ("evidence_requirement"): (
                    "Bind relevant executed producer/consumer and "
                    "negative-case evidence; syntax does not "
                    "establish the invariant."
                ),
            }
        )

    def digest(files: dict[str, bytes]) -> str:
        return hashlib.sha256(
            json.dumps(
                [
                    [path, hashlib.sha256(data).hexdigest()]
                    for path, data in sorted(files.items())
                ],
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

    return {
        "schema_version": "verifier-prdel-impact-1",
        "status": (
            "UNKNOWN"
            if graph.incomplete or graph.frontier
            else "BOUNDED_ANALYSIS_COMPLETE"
        ),
        "snapshot_digests": {"before": digest(before), "after": digest(after)},
        "nodes": sorted(graph.nodes.values(), key=lambda item: item["id"]),
        "edges": sorted(graph.edges.values(), key=lambda item: item["id"]),
        "obligations": obligations,
        "frontier": sorted(graph.frontier.values(), key=lambda item: item["id"]),
        "components": components,
        "dag_edges": dag_edges,
        "bounds": limits,
        "counters": {
            "operations": graph.operations,
            "nodes": len(graph.nodes),
            "edges": len(graph.edges),
        },
        "limits": [
            "No source execution; syntax is not verified contract evidence.",
            (
                "Dynamic, external and unsupported-language "
                "relationships require additional evidence."
            ),
            (
                "Traversal and parse bounds do not establish "
                "complete runtime impact or correctness."
            ),
        ],
    }
