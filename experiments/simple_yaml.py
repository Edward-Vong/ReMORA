"""Tiny YAML helpers for ReMORA's simple config and manifest files."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def parse_scalar(value: str) -> Any:
    value = value.strip()
    if value == "null":
        return None
    if value == "true":
        return True
    if value == "false":
        return False
    if value.startswith('"') and value.endswith('"'):
        return value[1:-1].replace('\\"', '"')
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1]
    if value.startswith("[") and value.endswith("]"):
        items = value[1:-1].strip()
        if not items:
            return []
        return [parse_scalar(item.strip()) for item in items.split(",")]
    try:
        return int(value)
    except ValueError:
        return value


def load_yaml(path: Path) -> dict[str, Any]:
    """Load the mapping/list/scalar YAML subset used by this project."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any] | list[Any]]] = [(-1, root)]

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue

        indent = len(line) - len(line.lstrip(" "))
        text = line.strip()

        while indent <= stack[-1][0]:
            stack.pop()

        parent = stack[-1][1]
        if text.startswith("- "):
            if not isinstance(parent, list):
                raise ValueError(f"{path}: list item has no list parent: {raw_line}")
            item_text = text[2:].strip()
            if ":" in item_text and not item_text.startswith('"'):
                key, value = item_text.split(":", 1)
                item: dict[str, Any] = {}
                parent.append(item)
                if value.strip():
                    item[key.strip()] = parse_scalar(value)
                else:
                    child: dict[str, Any] = {}
                    item[key.strip()] = child
                    stack.append((indent + 2, child))
                stack.append((indent, item))
            else:
                parent.append(parse_scalar(item_text))
            continue

        if ":" not in text:
            raise ValueError(f"{path}: unsupported YAML line: {raw_line}")

        key, value = text.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not isinstance(parent, dict):
            raise ValueError(f"{path}: mapping item has no mapping parent: {raw_line}")

        if value:
            parent[key] = parse_scalar(value)
            continue

        child: dict[str, Any] | list[Any] = {}
        parent[key] = child
        stack.append((indent, child))

    return root


def yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    text = str(value)
    if not text:
        return '""'
    if any(character in text for character in ":#[]{}<>,&*?|-!%@`"):
        return '"' + text.replace('"', '\\"') + '"'
    return text


def yaml_lines(value: Any, indent: int = 0) -> list[str]:
    prefix = " " * indent
    if isinstance(value, dict):
        lines: list[str] = []
        for key, item in value.items():
            if isinstance(item, dict | list):
                lines.append(f"{prefix}{key}:")
                lines.extend(yaml_lines(item, indent + 2))
            else:
                lines.append(f"{prefix}{key}: {yaml_scalar(item)}")
        return lines

    if isinstance(value, list):
        lines: list[str] = []
        for item in value:
            if isinstance(item, dict):
                item_lines = yaml_lines(item, indent + 2)
                lines.append(f"{prefix}- {item_lines[0].lstrip()}")
                lines.extend(item_lines[1:])
            else:
                lines.append(f"{prefix}- {yaml_scalar(item)}")
        return lines

    return [f"{prefix}{yaml_scalar(value)}"]


def write_yaml(path: Path, value: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(yaml_lines(value)) + "\n", encoding="utf-8")
    return path
