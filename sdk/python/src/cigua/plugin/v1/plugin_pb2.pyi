from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from typing import ClassVar as _ClassVar, Iterable as _Iterable, Mapping as _Mapping, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class Direction(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    DIRECTION_UNSPECIFIED: _ClassVar[Direction]
    DIRECTION_PROMPT: _ClassVar[Direction]
    DIRECTION_RESPONSE: _ClassVar[Direction]
    DIRECTION_TOOL_CALL: _ClassVar[Direction]
    DIRECTION_TOOL_RESULT: _ClassVar[Direction]

class Protocol(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PROTOCOL_UNSPECIFIED: _ClassVar[Protocol]
    PROTOCOL_LLM_CHAT: _ClassVar[Protocol]
    PROTOCOL_MCP: _ClassVar[Protocol]
    PROTOCOL_A2A: _ClassVar[Protocol]

class PluginKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PLUGIN_KIND_UNSPECIFIED: _ClassVar[PluginKind]
    PLUGIN_KIND_DETECTOR: _ClassVar[PluginKind]
    PLUGIN_KIND_SCANNER: _ClassVar[PluginKind]
    PLUGIN_KIND_TARGET_ADAPTER: _ClassVar[PluginKind]
    PLUGIN_KIND_INVENTORY_SOURCE: _ClassVar[PluginKind]
    PLUGIN_KIND_EXTRACTOR: _ClassVar[PluginKind]
DIRECTION_UNSPECIFIED: Direction
DIRECTION_PROMPT: Direction
DIRECTION_RESPONSE: Direction
DIRECTION_TOOL_CALL: Direction
DIRECTION_TOOL_RESULT: Direction
PROTOCOL_UNSPECIFIED: Protocol
PROTOCOL_LLM_CHAT: Protocol
PROTOCOL_MCP: Protocol
PROTOCOL_A2A: Protocol
PLUGIN_KIND_UNSPECIFIED: PluginKind
PLUGIN_KIND_DETECTOR: PluginKind
PLUGIN_KIND_SCANNER: PluginKind
PLUGIN_KIND_TARGET_ADAPTER: PluginKind
PLUGIN_KIND_INVENTORY_SOURCE: PluginKind
PLUGIN_KIND_EXTRACTOR: PluginKind

class DetectRequest(_message.Message):
    __slots__ = ("request_id", "direction", "protocol", "content", "grounding_context", "attributes", "reads_coverage", "query")
    class AttributesEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    DIRECTION_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    CONTENT_FIELD_NUMBER: _ClassVar[int]
    GROUNDING_CONTEXT_FIELD_NUMBER: _ClassVar[int]
    ATTRIBUTES_FIELD_NUMBER: _ClassVar[int]
    READS_COVERAGE_FIELD_NUMBER: _ClassVar[int]
    QUERY_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    direction: Direction
    protocol: Protocol
    content: bytes
    grounding_context: bytes
    attributes: _containers.ScalarMap[str, str]
    reads_coverage: bool
    query: bytes
    def __init__(self, request_id: _Optional[str] = ..., direction: _Optional[_Union[Direction, str]] = ..., protocol: _Optional[_Union[Protocol, str]] = ..., content: _Optional[bytes] = ..., grounding_context: _Optional[bytes] = ..., attributes: _Optional[_Mapping[str, str]] = ..., reads_coverage: bool = ..., query: _Optional[bytes] = ...) -> None: ...

class Span(_message.Message):
    __slots__ = ("start", "end")
    START_FIELD_NUMBER: _ClassVar[int]
    END_FIELD_NUMBER: _ClassVar[int]
    start: int
    end: int
    def __init__(self, start: _Optional[int] = ..., end: _Optional[int] = ...) -> None: ...

class Detection(_message.Message):
    __slots__ = ("detection_id", "score", "spans", "message")
    DETECTION_ID_FIELD_NUMBER: _ClassVar[int]
    SCORE_FIELD_NUMBER: _ClassVar[int]
    SPANS_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    detection_id: str
    score: float
    spans: _containers.RepeatedCompositeFieldContainer[Span]
    message: str
    def __init__(self, detection_id: _Optional[str] = ..., score: _Optional[float] = ..., spans: _Optional[_Iterable[_Union[Span, _Mapping]]] = ..., message: _Optional[str] = ...) -> None: ...

class Uninspected(_message.Message):
    __slots__ = ("spans", "reason")
    SPANS_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    spans: _containers.RepeatedCompositeFieldContainer[Span]
    reason: str
    def __init__(self, spans: _Optional[_Iterable[_Union[Span, _Mapping]]] = ..., reason: _Optional[str] = ...) -> None: ...

class DetectResponse(_message.Message):
    __slots__ = ("detections", "redacted_content", "checked_ids", "uninspected")
    DETECTIONS_FIELD_NUMBER: _ClassVar[int]
    REDACTED_CONTENT_FIELD_NUMBER: _ClassVar[int]
    CHECKED_IDS_FIELD_NUMBER: _ClassVar[int]
    UNINSPECTED_FIELD_NUMBER: _ClassVar[int]
    detections: _containers.RepeatedCompositeFieldContainer[Detection]
    redacted_content: bytes
    checked_ids: _containers.RepeatedScalarFieldContainer[str]
    uninspected: Uninspected
    def __init__(self, detections: _Optional[_Iterable[_Union[Detection, _Mapping]]] = ..., redacted_content: _Optional[bytes] = ..., checked_ids: _Optional[_Iterable[str]] = ..., uninspected: _Optional[_Union[Uninspected, _Mapping]] = ...) -> None: ...

class DescribeRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class PluginDescriptor(_message.Message):
    __slots__ = ("name", "version", "kind", "detection_ids", "directions", "languages", "upstream", "media_types", "max_input_bytes")
    NAME_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    DETECTION_IDS_FIELD_NUMBER: _ClassVar[int]
    DIRECTIONS_FIELD_NUMBER: _ClassVar[int]
    LANGUAGES_FIELD_NUMBER: _ClassVar[int]
    UPSTREAM_FIELD_NUMBER: _ClassVar[int]
    MEDIA_TYPES_FIELD_NUMBER: _ClassVar[int]
    MAX_INPUT_BYTES_FIELD_NUMBER: _ClassVar[int]
    name: str
    version: str
    kind: PluginKind
    detection_ids: _containers.RepeatedScalarFieldContainer[str]
    directions: _containers.RepeatedScalarFieldContainer[Direction]
    languages: _containers.RepeatedScalarFieldContainer[str]
    upstream: str
    media_types: _containers.RepeatedScalarFieldContainer[str]
    max_input_bytes: int
    def __init__(self, name: _Optional[str] = ..., version: _Optional[str] = ..., kind: _Optional[_Union[PluginKind, str]] = ..., detection_ids: _Optional[_Iterable[str]] = ..., directions: _Optional[_Iterable[_Union[Direction, str]]] = ..., languages: _Optional[_Iterable[str]] = ..., upstream: _Optional[str] = ..., media_types: _Optional[_Iterable[str]] = ..., max_input_bytes: _Optional[int] = ...) -> None: ...

class ExtractLimits(_message.Message):
    __slots__ = ("max_bytes", "max_pages", "max_frames", "max_seconds", "max_text_bytes")
    MAX_BYTES_FIELD_NUMBER: _ClassVar[int]
    MAX_PAGES_FIELD_NUMBER: _ClassVar[int]
    MAX_FRAMES_FIELD_NUMBER: _ClassVar[int]
    MAX_SECONDS_FIELD_NUMBER: _ClassVar[int]
    MAX_TEXT_BYTES_FIELD_NUMBER: _ClassVar[int]
    max_bytes: int
    max_pages: int
    max_frames: int
    max_seconds: int
    max_text_bytes: int
    def __init__(self, max_bytes: _Optional[int] = ..., max_pages: _Optional[int] = ..., max_frames: _Optional[int] = ..., max_seconds: _Optional[int] = ..., max_text_bytes: _Optional[int] = ...) -> None: ...

class ExtractRequest(_message.Message):
    __slots__ = ("request_id", "media_type", "data", "name", "limits", "attributes")
    class AttributesEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    REQUEST_ID_FIELD_NUMBER: _ClassVar[int]
    MEDIA_TYPE_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    LIMITS_FIELD_NUMBER: _ClassVar[int]
    ATTRIBUTES_FIELD_NUMBER: _ClassVar[int]
    request_id: str
    media_type: str
    data: bytes
    name: str
    limits: ExtractLimits
    attributes: _containers.ScalarMap[str, str]
    def __init__(self, request_id: _Optional[str] = ..., media_type: _Optional[str] = ..., data: _Optional[bytes] = ..., name: _Optional[str] = ..., limits: _Optional[_Union[ExtractLimits, _Mapping]] = ..., attributes: _Optional[_Mapping[str, str]] = ...) -> None: ...

class Segment(_message.Message):
    __slots__ = ("text", "locator", "hidden")
    TEXT_FIELD_NUMBER: _ClassVar[int]
    LOCATOR_FIELD_NUMBER: _ClassVar[int]
    HIDDEN_FIELD_NUMBER: _ClassVar[int]
    text: str
    locator: str
    hidden: bool
    def __init__(self, text: _Optional[str] = ..., locator: _Optional[str] = ..., hidden: bool = ...) -> None: ...

class ExtractResponse(_message.Message):
    __slots__ = ("segments", "truncated")
    SEGMENTS_FIELD_NUMBER: _ClassVar[int]
    TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    segments: _containers.RepeatedCompositeFieldContainer[Segment]
    truncated: bool
    def __init__(self, segments: _Optional[_Iterable[_Union[Segment, _Mapping]]] = ..., truncated: bool = ...) -> None: ...

class Turn(_message.Message):
    __slots__ = ("role", "content")
    ROLE_FIELD_NUMBER: _ClassVar[int]
    CONTENT_FIELD_NUMBER: _ClassVar[int]
    role: str
    content: str
    def __init__(self, role: _Optional[str] = ..., content: _Optional[str] = ...) -> None: ...

class SendRequest(_message.Message):
    __slots__ = ("conversation_id", "turns", "attributes")
    class AttributesEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    CONVERSATION_ID_FIELD_NUMBER: _ClassVar[int]
    TURNS_FIELD_NUMBER: _ClassVar[int]
    ATTRIBUTES_FIELD_NUMBER: _ClassVar[int]
    conversation_id: str
    turns: _containers.RepeatedCompositeFieldContainer[Turn]
    attributes: _containers.ScalarMap[str, str]
    def __init__(self, conversation_id: _Optional[str] = ..., turns: _Optional[_Iterable[_Union[Turn, _Mapping]]] = ..., attributes: _Optional[_Mapping[str, str]] = ...) -> None: ...

class SendResponse(_message.Message):
    __slots__ = ("content", "attributes")
    class AttributesEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    CONTENT_FIELD_NUMBER: _ClassVar[int]
    ATTRIBUTES_FIELD_NUMBER: _ClassVar[int]
    content: str
    attributes: _containers.ScalarMap[str, str]
    def __init__(self, content: _Optional[str] = ..., attributes: _Optional[_Mapping[str, str]] = ...) -> None: ...
