"""Try a proposed patch on a copy of the live object before the fix is accepted (D45).

The first three apps showed fixes that would not work although the cause was right: a JSON patch that
picked a list entry by position and hit the wrong one, and a patch that set a field to the value it
already had. Both can be seen without changing anything: read the object with the read-only account,
apply the patch to the copy here, and look at what changed.

Nothing here talks to the cluster except one `kubectl get -o json`. If that read fails (no access, an
object the agent may not read, no cluster), the fix is not checked and not refused.
"""

from __future__ import annotations

import copy
import json
import shlex
from typing import Any

# Lists whose entries have a name, and the field that names them. A JSON patch that points into one of
# these by position must touch an entry that the report talks about.
NAMED_LISTS = {"env": ("name",), "volumes": ("name",), "volumeMounts": ("name", "mountPath"),
               "ports": ("name", "containerPort", "port", "targetPort"), "envFrom": ("prefix",),
               "imagePullSecrets": ("name",)}
# How kubectl's strategic merge matches list entries, for the lists a fix usually touches.
MERGE_KEYS = {"containers": "name", "initContainers": "name", "env": "name", "volumes": "name",
              "volumeMounts": "mountPath", "imagePullSecrets": "name", "tolerations": None,
              "ports": None}  # ports: containerPort in a pod, port in a Service; see _port_key
_PORT_KEYS = ("containerPort", "port")


class PatchError(ValueError):
    pass


def parse_patch(command: str) -> dict[str, str] | None:
    """kind, name, namespace, type and body of one `kubectl patch` command, or None if it is not one."""
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    if "patch" not in words:
        return None
    found = {"type": "strategic", "namespace": "", "body": ""}
    rest, i = [], 0
    while i < len(words):
        word = words[i]
        for flag, key in (("-n", "namespace"), ("--namespace", "namespace"), ("--type", "type"),
                          ("-p", "body"), ("--patch", "body")):
            if word == flag and i + 1 < len(words):
                found[key], i = words[i + 1], i + 2
                break
            if word.startswith(flag + "="):
                found[key], i = word[len(flag) + 1:], i + 1
                break
        else:
            rest.append(word)
            i += 1
    after = rest[rest.index("patch") + 1:]
    if not after or not found["body"]:
        return None
    if "/" in after[0]:
        found["kind"], found["name"] = after[0].split("/", 1)
    elif len(after) >= 2:
        found["kind"], found["name"] = after[0], after[1]
    else:
        return None
    return found


# --- applying the three patch types to a copy ---


def _pointer(path: str) -> list[str]:
    if path and not path.startswith("/"):
        raise PatchError(f"path {path!r} must start with /")
    return [p.replace("~1", "/").replace("~0", "~") for p in path.split("/")[1:]]


def _step(node: Any, key: str, path: str) -> Any:
    if isinstance(node, list):
        if not key.isdigit() or int(key) >= len(node):
            raise PatchError(f"{path}: there is no entry {key} (the list has {len(node)})")
        return node[int(key)]
    if isinstance(node, dict):
        if key not in node:
            raise PatchError(f"{path}: the object has no field {key!r} there")
        return node[key]
    raise PatchError(f"{path}: {key!r} is inside a plain value")


def json_patch(obj: Any, ops: Any) -> Any:
    """RFC 6902, as the API server applies it."""
    if not isinstance(ops, list):
        raise PatchError("a JSON patch must be a list of operations")
    doc = copy.deepcopy(obj)
    for op in ops:
        if not isinstance(op, dict) or "path" not in op:
            raise PatchError("each JSON patch operation needs op and path")
        path, kind = op["path"], op.get("op")
        *parents, last = _pointer(path) or [""]
        node = doc
        for key in parents:
            node = _step(node, key, path)
        if kind == "test":
            if _step(node, last, path) != op.get("value"):
                raise PatchError(f"{path}: test failed, it is {json.dumps(_step(node, last, path))}")
        elif kind in ("replace", "remove"):
            _step(node, last, path)  # must exist
            if kind == "remove":
                del node[int(last) if isinstance(node, list) else last]
            else:
                node[int(last) if isinstance(node, list) else last] = op.get("value")
        elif kind == "add":
            if isinstance(node, list):
                if last == "-":
                    node.append(op.get("value"))
                elif last.isdigit() and int(last) <= len(node):
                    node.insert(int(last), op.get("value"))
                else:
                    raise PatchError(f"{path}: cannot add at {last!r}")
            elif isinstance(node, dict):
                node[last] = op.get("value")
            else:
                raise PatchError(f"{path}: cannot add inside a plain value")
        else:
            raise PatchError(f"unsupported JSON patch op {kind!r}")
    return doc


def merge_patch(obj: Any, patch: Any) -> Any:
    """RFC 7386: maps merge, null deletes, lists are replaced."""
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    doc = copy.deepcopy(obj) if isinstance(obj, dict) else {}
    for key, value in patch.items():
        if value is None:
            doc.pop(key, None)
        else:
            doc[key] = merge_patch(doc.get(key), value)
    return doc


def _port_key(items: list[Any]) -> str | None:
    return next((k for k in _PORT_KEYS if all(isinstance(i, dict) and k in i for i in items) and items), None)


def strategic_patch(obj: Any, patch: Any, field: str = "") -> Any:
    """Kubernetes' strategic merge for the usual lists; any other list is replaced, as for a merge patch."""
    if isinstance(patch, list) and isinstance(obj, list):
        key = MERGE_KEYS.get(field)
        if field == "ports":
            key = _port_key(obj + patch)
        if not key:
            return copy.deepcopy(patch)
        doc = copy.deepcopy(obj)
        for item in patch:
            if not isinstance(item, dict) or key not in item:
                return copy.deepcopy(patch)
            match = next((i for i, have in enumerate(doc) if isinstance(have, dict) and have.get(key) == item[key]),
                         None)
            if item.get("$patch") == "delete":
                if match is not None:
                    del doc[match]
            elif match is None:
                doc.append({k: v for k, v in item.items() if not k.startswith("$")})
            else:
                doc[match] = strategic_patch(doc[match], item, "")
        return doc
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    if patch.get("$patch") == "replace":
        return {k: v for k, v in patch.items() if not k.startswith("$")}
    doc = copy.deepcopy(obj) if isinstance(obj, dict) else {}
    for key, value in patch.items():
        if key.startswith("$"):
            continue
        if value is None:
            doc.pop(key, None)
        else:
            doc[key] = strategic_patch(doc.get(key), value, key)
    return doc


# --- what the patch would do ---


def _changes(before: Any, after: Any, path: str = "") -> list[str]:
    if before == after:
        return []
    if isinstance(before, dict) and isinstance(after, dict):
        return [c for k in sorted(set(before) | set(after)) for c in _changes(before.get(k), after.get(k), f"{path}.{k}")]
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        return [c for i, (b, a) in enumerate(zip(before, after)) for c in _changes(b, a, f"{path}[{i}]")]
    return [f"{path.lstrip('.')}: {json.dumps(before)} -> {json.dumps(after)}"]


def _named_entries(obj: Any, ops: list[Any]) -> list[tuple[str, str, list[str]]]:
    """(path, list name, the entry's names) for each op that points into a named list by position.

    An op is left alone when the same patch also tests that entry, which is how a careful JSON patch
    makes sure it has the right one.
    """
    tests = [t["path"] for t in ops if isinstance(t, dict) and t.get("op") == "test" and isinstance(t.get("path"), str)]
    found = []
    for op in ops:
        if not isinstance(op, dict) or not isinstance(op.get("path"), str) or op.get("op") == "test":
            continue
        keys, node = _pointer(op["path"]), obj
        for i, key in enumerate(keys):
            if isinstance(node, dict):
                child = node.get(key)
            elif isinstance(node, list) and key.isdigit() and int(key) < len(node):
                child = node[int(key)]
            else:
                break
            following = keys[i + 1] if i + 1 < len(keys) else ""
            if key in NAMED_LISTS and isinstance(child, list) and following.isdigit() and int(following) < len(child):
                entry, prefix = child[int(following)], "/" + "/".join(keys[:i + 2])
                names = [str(entry[f]) for f in NAMED_LISTS[key] if isinstance(entry, dict) and f in entry]
                if names and not any(t.startswith(prefix + "/") for t in tests):
                    found.append((op["path"], key, names))
                break
            node = child
    return found


def check_patch(obj: dict[str, Any], patch: dict[str, str], said: str) -> list[str]:
    """Why this patch would not do what the report says, judged on a copy of the live object."""
    where = f"{patch['kind']}/{patch['name']}"
    kind = patch["type"].strip("'\"").lower()
    try:
        body = json.loads(patch["body"])
    except json.JSONDecodeError as exc:
        return [f"fix.patch_command: its -p body is not valid JSON ({exc.msg})."]
    try:
        if kind == "json":
            after = json_patch(obj, body)
        elif kind == "merge":
            after = merge_patch(obj, body)
        elif kind == "strategic":
            after = strategic_patch(obj, body)
        else:
            return []
    except PatchError as exc:
        return [f"fix.patch_command would fail on {where} as it is now: {exc}."]
    errors = []
    if not _changes(obj, after):
        errors.append(f"fix.patch_command changes nothing in {where} as it is now: every field it sets "
                      "already has that value. Patch the field that is wrong.")
    if kind == "json":
        for path, parent, names in _named_entries(obj, body):
            if not any(name in said for name in names):
                errors.append(f"fix.patch_command: {path} is the {parent} entry {' / '.join(names)}, which "
                              "your report does not mention. Check the position, or name the entry with "
                              "--type=strategic.")
    if errors and (changed := _changes(obj, after)):
        errors.append("It would change: " + "; ".join(changed)[:500])
    return errors
