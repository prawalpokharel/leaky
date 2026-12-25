"""Flatten an XMP packet into {"prefix:Name": [values]}."""

from __future__ import annotations

import re
from xml.etree import ElementTree

RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"

PREFIXES = {
    "http://purl.org/dc/elements/1.1/": "dc",
    "http://ns.adobe.com/xap/1.0/": "xmp",
    "http://ns.adobe.com/xap/1.0/rights/": "xmpRights",
    "http://ns.adobe.com/xap/1.0/mm/": "xmpMM",
    "http://ns.adobe.com/xap/1.0/sType/ResourceEvent#": "stEvt",
    "http://ns.adobe.com/xap/1.0/sType/ResourceRef#": "stRef",
    "http://ns.adobe.com/exif/1.0/": "exif",
    "http://cipa.jp/exif/1.0/": "exifEX",
    "http://ns.adobe.com/exif/1.0/aux/": "aux",
    "http://ns.adobe.com/tiff/1.0/": "tiff",
    "http://ns.adobe.com/photoshop/1.0/": "photoshop",
    "http://ns.adobe.com/camera-raw-settings/1.0/": "crs",
    "http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/": "Iptc4xmpCore",
    "http://iptc.org/std/Iptc4xmpExt/2008-02-29/": "Iptc4xmpExt",
    "http://www.metadataworkinggroup.com/schemas/regions/": "mwg-rs",
    "http://ns.microsoft.com/photo/1.2/t/Region#": "MPReg",
    "http://ns.microsoft.com/photo/1.0/": "MicrosoftPhoto",
    "http://ns.google.com/photos/1.0/camera/": "GCamera",
    "http://ns.google.com/photos/1.0/panorama/": "GPano",
    "http://ns.useplus.org/ldf/xmp/1.0/": "plus",
    "http://ns.adobe.com/lightroom/1.0/": "lr",
}

_PACKET = re.compile(rb"<x:xmpmeta.*?</x:xmpmeta>|<rdf:RDF.*?</rdf:RDF>", re.DOTALL)


def _name(qualified: str) -> tuple[str, str]:
    if qualified.startswith("{"):
        namespace, local = qualified[1:].split("}", 1)
        return namespace, local
    return "", qualified


def _label(namespace: str, local: str) -> str:
    prefix = PREFIXES.get(namespace)
    if prefix is None:
        prefix = namespace.rstrip("/#").rsplit("/", 1)[-1] or "x"
    return f"{prefix}:{local}"


def parse_xmp(packet: bytes) -> dict[str, list[str]] | None:
    """Flatten a packet. Returns None when the packet holds data but cannot be read."""
    fields: dict[str, list[str]] = {}
    if not packet.strip(b"\x00 \t\r\n"):
        return fields
    if b"<!DOCTYPE" in packet or b"<!ENTITY" in packet:
        return None
    match = _PACKET.search(packet)
    if not match:
        return None
    try:
        root = ElementTree.fromstring(match.group(0))
    except ElementTree.ParseError:
        return None

    def add(key: str, value: str | None) -> None:
        value = (value or "").strip()
        if value:
            fields.setdefault(key, []).append(value)

    def walk(element: ElementTree.Element, owner: str | None) -> None:
        namespace, local = _name(element.tag)
        if namespace not in (RDF, "adobe:ns:meta/", ""):
            owner = _label(namespace, local)
        for attribute, value in element.attrib.items():
            attr_namespace, attr_local = _name(attribute)
            if attr_namespace in (RDF, "", "http://www.w3.org/XML/1998/namespace", "adobe:ns:meta/"):
                continue
            add(_label(attr_namespace, attr_local), value)
        children = list(element)
        if not children and owner:
            add(owner, element.text)
        for child in children:
            walk(child, owner)

    walk(root, None)
    return fields
