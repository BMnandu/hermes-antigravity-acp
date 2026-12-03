"""Parked bridge: JSON-Schema ``type`` unions must never reach agy's Go parser.

agy_acp_server 1.5.2 unmarshals every MCP ``inputSchema`` node into a Go struct
whose ``type`` field is a plain string, so a spec-legal union such as
``"type": ["number", "string"]`` aborts the whole session with ``Agent execution
error: json: cannot unmarshal array into Go struct field .type of type string``.
Hermes' own tool-schema sanitizer rewrites that shape for its provider payloads;
the parked bridge reads the raw registry schema, so ``mcp_tools`` repeats the
rewrite instead of importing Core internals.
"""

from antigravity_acp_mcp.conversation import mcp_tools


def _schema(params):
    tools = [{"type": "function", "function": {"name": "t", "parameters": params}}]
    return mcp_tools(tools)[0]["inputSchema"]


def test_union_type_becomes_any_of():
    out = _schema({"type": "object", "properties": {"as_of": {"type": ["number", "string"]}}})
    assert out["properties"]["as_of"] == {"anyOf": [{"type": "number"}, {"type": "string"}]}


def test_nullable_type_collapses_to_the_single_kind():
    out = _schema({"type": "object", "properties": {"x": {"type": ["string", "null"]}}})
    assert out["properties"]["x"] == {"type": "string"}


def test_all_null_union_drops_the_key():
    out = _schema({"type": "object", "properties": {"x": {"type": ["null"]}}})
    assert out["properties"]["x"] == {}


def test_plain_schemas_are_unchanged():
    params = {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}
    assert _schema(params) == params


def test_no_input_schema_ever_keeps_an_array_type():
    """Whole-bridge guard: the failure mode is a single node, so sweep the tree."""
    params = {"type": "object", "properties": {
        "a": {"type": ["number", "string"]},
        "b": {"type": ["string", "null"]},
        "c": {"items": {"type": ["boolean", "integer"]}},
        "d": {"type": "string"}}}
    out = _schema(params)
    stack = [out]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            assert not isinstance(node.get("type"), list), node
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
