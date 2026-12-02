"""Unit tests for engine.yaml_utils: the strict, safe YAML loader."""

import pytest

from engine.yaml_utils import YamlLoadError, load_yaml_strict


def test_loads_mapping():
    assert load_yaml_strict("a: 1\nb: [x, y]", "inline") == {"a": 1, "b": ["x", "y"]}


def test_duplicate_keys_rejected():
    # Plain PyYAML would silently keep a: 2.
    with pytest.raises(YamlLoadError, match="'a'"):
        load_yaml_strict("a: 1\na: 2", "inline")


def test_nested_duplicate_keys_rejected():
    with pytest.raises(YamlLoadError, match="'window_seconds'"):
        load_yaml_strict("dedup:\n  window_seconds: 300\n  window_seconds: 600", "inline")


def test_python_object_tag_rejected():
    # A full (unsafe) loader would execute this. The safe loader must refuse it.
    with pytest.raises(YamlLoadError):
        load_yaml_strict("!!python/object/apply:os.system ['echo hi']", "inline")


def test_syntax_error_wrapped_with_source_name():
    with pytest.raises(YamlLoadError, match=r"broken.yaml"):
        load_yaml_strict("a: [1, 2", "broken.yaml")


def test_merge_keys_still_work():
    loaded = load_yaml_strict("base: &b {x: 1}\nchild:\n  <<: *b\n  y: 2\n", "inline")
    assert loaded["child"] == {"x": 1, "y": 2}


def test_unhashable_key_rejected():
    with pytest.raises(YamlLoadError, match="unhashable key"):
        load_yaml_strict("? [a, b]\n: 1\n", "inline")
