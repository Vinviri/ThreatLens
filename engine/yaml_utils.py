"""Strict and safe YAML loading shared by every ThreatLens YAML reader.

Two problems with plain PyYAML are handled here:

1. ``yaml.load`` with a full loader can build arbitrary Python objects from tags
   such as ``!!python/object/apply``. The loader below derives from ``SafeLoader``,
   which only builds plain data (dicts, lists, strings, numbers, booleans, null).
2. PyYAML silently accepts duplicate keys and keeps the last value. In a detection
   rule or a threshold, that hides mistakes, so duplicates are rejected.
"""

from __future__ import annotations

import yaml
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode

_MERGE_TAG = "tag:yaml.org,2002:merge"


class YamlLoadError(ValueError):
    """Raised when YAML text cannot be loaded safely and unambiguously."""


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate mapping keys."""


def _construct_mapping_without_duplicates(loader: _StrictSafeLoader, node: MappingNode) -> dict:
    seen: set[object] = set()
    for key_node, _value_node in node.value:
        if key_node.tag == _MERGE_TAG:
            continue
        key = loader.construct_object(key_node, deep=True)
        try:
            is_duplicate = key in seen
        except TypeError as exc:
            raise ConstructorError(
                "while constructing a mapping", node.start_mark,
                f"unhashable key {key!r}", key_node.start_mark,
            ) from exc
        if is_duplicate:
            raise ConstructorError(
                "while constructing a mapping", node.start_mark,
                f"duplicate key {key!r}", key_node.start_mark,
            )
        seen.add(key)
    return loader.construct_mapping(node, deep=True)


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_without_duplicates,
)


def load_yaml_strict(text: str, source_name: str) -> object:
    """Parse ``text`` as YAML with safe constructors and no duplicate keys.

    ``source_name`` (usually a file path) is included in error messages.
    Returns plain Python data; an empty document returns ``None``.
    """
    try:
        return yaml.load(text, Loader=_StrictSafeLoader)  # noqa: S506 - loader is a SafeLoader subclass
    except yaml.YAMLError as exc:
        raise YamlLoadError(f"{source_name}: invalid YAML: {exc}") from exc
