"""Observable provenance and documentary coverage signals, not trust scores."""
import re
from urllib.parse import urlsplit

MAX_SOURCES = 3
MAX_CONTENT = 4000
MAX_URL = 2048
MAX_TITLE = 256
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def _origin(url):
    """Describe the URL only; never perform DNS, HTTP or certificate checks."""
    try:
        parsed = urlsplit(url)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or "\\" in url or any(ch.isspace() or ord(ch) < 32 for ch in url)):
            return "unknown", None
        # Accessing .port rejects malformed authority/port syntax.
        _ = parsed.port
        host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        if len(host) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in host.split(".")):
            return "unknown", None
        return parsed.scheme, host
    except (ValueError, UnicodeError):
        return "unknown", None


def _groups(index):
    return [tuple(ids) for ids in index.values() if len(ids) > 1]


def assess_source_quality(evidence):
    """Assess only parent-owned, reviewed records. No author/date/authority inference."""
    if type(evidence) is not list or not 1 <= len(evidence) <= MAX_SOURCES:
        raise ValueError("Invalid evidence snapshot.")
    sources, hosts, texts = [], {}, {}
    for index, item in enumerate(evidence, 1):
        if (type(item) is not dict or set(item) != {"id","title","url","content","read"}
                or item["id"] != f"S{index}" or type(item["read"]) is not bool
                or any(type(item[k]) is not str or len(item[k]) > limit
                       for k, limit in (("title",MAX_TITLE),("url",MAX_URL),("content",MAX_CONTENT)))):
            raise ValueError("Invalid evidence record.")
        scheme, host = _origin(item["url"])
        text = item["content"]
        normalized = " ".join(text.split())
        source_id = item["id"]
        row = {"id": source_id, "read": item["read"], "scheme": scheme,
               "has_text": bool(normalized), "chars": len(text),
               "at_limit": len(text) == MAX_CONTENT}
        sources.append(row)
        # Descriptions from the search engine are not read page excerpts.
        if item["read"] and normalized:
            if host is not None:
                hosts.setdefault(host, []).append(source_id)
            texts.setdefault(normalized, []).append(source_id)
    return {"sources": sources, "read_count": sum(r["read"] for r in sources),
            "read_with_text": sum(r["read"] and r["has_text"] for r in sources),
            "distinct_read_hosts": len(hosts), "same_host_groups": _groups(hosts),
            "same_excerpt_groups": _groups(texts)}


def format_source_quality(evidence):
    result = assess_source_quality(evidence)
    lines = [
        "========== CALIDAD DOCUMENTAL Y PROCEDENCIA ==========",
        "Indicadores observables, sin puntuación de confianza.",
        f'Fuentes revisadas: {len(result["sources"])}; extractos de páginas con texto: {result["read_with_text"]}; '
        f'descripciones del buscador: {len(result["sources"]) - result["read_count"]}.',
        f'Hosts distintos en URLs de páginas leídas con texto: {result["distinct_read_hosts"]}.',
    ]
    for row in result["sources"]:
        origin = "extracto de página leída" if row["read"] else "descripción del buscador (página no leída)"
        scheme = {"http": "HTTP", "https": "HTTPS"}.get(row["scheme"], "no identificable")
        limit = "; alcanza el límite de extracción, posible recorte" if row["at_limit"] else ""
        empty = "; sin texto útil" if not row["has_text"] else ""
        lines.append(f'[{row["id"]}] {origin}; esquema de URL: {scheme}; '
                     f'{row["chars"]} caracteres{limit}{empty}.')
    for group in result["same_host_groups"]:
        lines.append("HOST COINCIDENTE: " + ", ".join(f"[{source_id}]" for source_id in group)
                     + " (no demuestra identidad editorial).")
    for group in result["same_excerpt_groups"]:
        lines.append("EXTRACTOS COINCIDENTES (espacios normalizados): "
                     + ", ".join(f"[{source_id}]" for source_id in group)
                     + " (no implica documentos completos idénticos).")
    lines.append("Autoría, fecha, revisión editorial, independencia, integridad del documento completo "
                 "y veracidad no evaluadas; HTTPS y diversidad de hosts no acreditan fiabilidad.")
    return "\n".join(lines)
