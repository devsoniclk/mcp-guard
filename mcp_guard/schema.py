"""A small JSON Schema subset for checking tool arguments, with no dependencies.

Supported keywords: type, enum, const, pattern, minLength, maxLength,
minimum, maximum, required, properties, additionalProperties, items,
minItems and maxItems. Any other keyword is refused when the schema is
loaded, so a rule that would not be enforced is never silently accepted.
``pattern`` uses Python's ``re.search``, which matches the JSON Schema
meaning (unanchored) for ordinary patterns.
"""
import math
import re
from typing import Any, List, Optional

KEYWORDS = {
    "type", "enum", "const", "pattern", "minLength", "maxLength", "minimum", "maximum",
    "required", "properties", "additionalProperties", "items", "minItems", "maxItems",
    # annotations, never checked
    "$schema", "title", "description", "default", "examples",
}
TYPES = {"string", "number", "integer", "boolean", "object", "array", "null"}


class SchemaError(ValueError):
    """The schema itself is not one mcp-guard can enforce."""


def check_schema(schema: Any, where: str = "schema") -> None:
    """Raise SchemaError if *schema* uses anything outside the supported subset."""
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        raise SchemaError(f"{where} must be an object or a boolean")
    unknown = sorted(set(schema) - KEYWORDS)
    if unknown:
        raise SchemaError(f"{where} uses unsupported keywords: {', '.join(unknown)}")
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        bad = [t for t in types if t not in TYPES]
        if bad or not types:
            raise SchemaError(f"{where}.type has unknown types: {bad}")
    if "enum" in schema and not isinstance(schema["enum"], list):
        raise SchemaError(f"{where}.enum must be a list")
    if "pattern" in schema:
        try:
            re.compile(schema["pattern"])
        except (re.error, TypeError) as exc:
            raise SchemaError(f"{where}.pattern is not a valid regex: {exc}") from None
    for key in ("minLength", "maxLength", "minItems", "maxItems"):
        v = schema.get(key)
        if key in schema and (isinstance(v, bool) or not isinstance(v, int) or v < 0):
            raise SchemaError(f"{where}.{key} must be a whole number of 0 or more")
    for key in ("minimum", "maximum"):
        v = schema.get(key)
        if key in schema and (isinstance(v, bool) or not isinstance(v, (int, float))):
            raise SchemaError(f"{where}.{key} must be a number")
    if "required" in schema and not (
        isinstance(schema["required"], list) and all(isinstance(r, str) for r in schema["required"])
    ):
        raise SchemaError(f"{where}.required must be a list of names")
    if "properties" in schema:
        if not isinstance(schema["properties"], dict):
            raise SchemaError(f"{where}.properties must be an object")
        for name, sub in schema["properties"].items():
            check_schema(sub, f"{where}.properties.{name}")
    if "additionalProperties" in schema:
        check_schema(schema["additionalProperties"], f"{where}.additionalProperties")
    if "items" in schema:
        check_schema(schema["items"], f"{where}.items")


def _type_ok(value: Any, t: str) -> bool:
    if t == "string":
        return isinstance(value, str)
    if t == "boolean":
        return isinstance(value, bool)
    if t == "null":
        return value is None
    if t == "object":
        return isinstance(value, dict)
    if t == "array":
        return isinstance(value, list)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if not math.isfinite(value):
        return False           # NaN and Infinity: Python's json reads them, JSON has none
    if t == "integer":
        return isinstance(value, int) or value.is_integer()
    return True  # number


def _equal(a: Any, b: Any) -> bool:
    # JSON equality: true is not 1, and 1 equals 1.0.
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    return a == b


def validate(value: Any, schema: Any, path: str = "arguments") -> Optional[str]:
    """Return None if *value* matches *schema*, else a short reason."""
    if schema is True:
        return None
    if schema is False:
        return f"{path} is not allowed"
    if "type" in schema:
        types: List[str] = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(value, t) for t in types):
            return f"{path} must be of type {' or '.join(types)}"
    if "const" in schema and not _equal(value, schema["const"]):
        return f"{path} must be {schema['const']!r}"
    if "enum" in schema and not any(_equal(value, e) for e in schema["enum"]):
        return f"{path} must be one of {schema['enum']!r}"
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            return f"{path} does not match pattern /{schema['pattern']}/"
        if "minLength" in schema and len(value) < schema["minLength"]:
            return f"{path} is shorter than {schema['minLength']} characters"
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            return f"{path} is longer than {schema['maxLength']} characters"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if ("minimum" in schema or "maximum" in schema) and not math.isfinite(value):
            # NaN is neither below nor above any bound, so it would pass both.
            return f"{path} must be a finite number"
        if "minimum" in schema and value < schema["minimum"]:
            return f"{path} is below the minimum {schema['minimum']}"
        if "maximum" in schema and value > schema["maximum"]:
            return f"{path} is above the maximum {schema['maximum']}"
    if isinstance(value, dict):
        for name in schema.get("required", []):
            if name not in value:
                return f"{path}.{name} is required"
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for name, v in value.items():
            sub = props.get(name, extra)
            why = validate(v, sub, f"{path}.{name}")
            if why:
                return why
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            return f"{path} has fewer than {schema['minItems']} items"
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            return f"{path} has more than {schema['maxItems']} items"
        if "items" in schema:
            for i, v in enumerate(value):
                why = validate(v, schema["items"], f"{path}[{i}]")
                if why:
                    return why
    return None
