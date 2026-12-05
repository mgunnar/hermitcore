"""Safe, line-aware XML parser built on stdlib expat with strict entity-declaration blocking."""

from __future__ import annotations

from dataclasses import dataclass, field
from xml.parsers import expat


class UnsafeOrMalformedXmlError(ValueError):
    """Raised when XML is malformed or declares DTD entities."""


@dataclass
class SafeXmlNode:
    """Lightweight XML node preserving 1-based source line numbers and stripped tag names."""

    tag: str
    raw_tag: str
    attrib: dict[str, str]
    line: int
    text_parts: list[str] = field(default_factory=list)
    children: list["SafeXmlNode"] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "".join(self.text_parts).strip()

    def find_children(self, tag_name: str) -> list["SafeXmlNode"]:
        target = tag_name.lower()
        return [c for c in self.children if c.tag.lower() == target]

    def find_first(self, tag_name: str) -> "SafeXmlNode | None":
        target = tag_name.lower()
        for c in self.children:
            if c.tag.lower() == target:
                return c
        return None

    def iter_descendants(self, tag_name: str | None = None) -> list["SafeXmlNode"]:
        out: list[SafeXmlNode] = []
        target = tag_name.lower() if tag_name else None
        stack = list(reversed(self.children))
        while stack:
            node = stack.pop()
            if target is None or node.tag.lower() == target:
                out.append(node)
            for child in reversed(node.children):
                stack.append(child)
        return out


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    if ":" in tag:
        return tag.rsplit(":", 1)[1]
    return tag


def parse_xml_safely(xml_text: str, source_label: str = "<xml>") -> SafeXmlNode:
    """Parse XML text into `SafeXmlNode`, blocking any DTD entity declarations."""
    if not xml_text.strip():
        raise UnsafeOrMalformedXmlError(f"Empty XML content in {source_label}")

    parser = expat.ParserCreate(namespace_separator="}")
    # Never resolve external parameter entities
    try:
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    except AttributeError:
        pass

    stack: list[SafeXmlNode] = []
    roots: list[SafeXmlNode] = []

    def on_entity_decl(*_args: object) -> None:
        raise UnsafeOrMalformedXmlError(
            f"XML DTD entity declarations are forbidden for security in {source_label}"
        )

    def on_start(name: str, attrs: dict[str, str]) -> None:
        node = SafeXmlNode(
            tag=_strip_ns(name),
            raw_tag=name,
            attrib=dict(attrs),
            line=parser.CurrentLineNumber,
        )
        if stack:
            stack[-1].children.append(node)
        else:
            roots.append(node)
        stack.append(node)

    def on_end(_name: str) -> None:
        if stack:
            stack.pop()

    def on_char(data: str) -> None:
        if stack:
            stack[-1].text_parts.append(data)

    parser.EntityDeclHandler = on_entity_decl
    parser.StartElementHandler = on_start
    parser.EndElementHandler = on_end
    parser.CharacterDataHandler = on_char

    try:
        parser.Parse(xml_text, True)
    except UnsafeOrMalformedXmlError:
        raise
    except expat.ExpatError as exc:
        raise UnsafeOrMalformedXmlError(
            f"XML syntax error in {source_label} at line {exc.lineno}: {exc}"
        ) from exc

    if not roots:
        raise UnsafeOrMalformedXmlError(f"No root XML element found in {source_label}")
    return roots[0]
