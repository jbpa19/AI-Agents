"""Conservative EVM numeric discrepancy signals from reviewed source text.

No semantic equivalence, source independence, or factual correctness is inferred.
Only explicit CPI/SPI dimensionless assignments are supported.
"""
from decimal import Decimal
import re

# The HTML reader flattens whitespace. Require explicit assignment and a
# sentence/field boundary, not an arbitrary number in a paragraph.
_ASSIGNMENT = re.compile(
    r"(?<![\w./-])(?P<metric>[Cc][Pp][Ii]|[Ss][Pp][Ii])[ \t]*[:=][ \t]*"
    r"(?P<value>[0-9]{1,6}(?:\.[0-9]{1,6})?)"
    r"(?=[ \t]*(?:[;!?\r\n]|\.(?:[ \t\r\n]|$)|$))",
)
_METRICS = ("CPI", "SPI")
_MAX_CONTENT = 4000


def _values(content):
    result = {metric: set() for metric in _METRICS}
    for match in _ASSIGNMENT.finditer(content):
        # A terminal number at the reader's maximum may have been truncated.
        if len(content) == _MAX_CONTENT and content[match.end():].strip() in ("", "."):
            continue
        result[match["metric"].upper()].add(Decimal(match["value"]))
    return result


def compare_numeric_evidence(evidence):
    """Return comparisons only for unambiguous values from distinct read URLs."""
    if type(evidence) is not list or not 1 <= len(evidence) <= 3:
        raise ValueError("Invalid evidence snapshot.")
    by_metric = {metric: [] for metric in _METRICS}
    seen_urls = set()
    ambiguous = []
    for index, source in enumerate(evidence, 1):
        if (type(source) is not dict or source.get("id") != f"S{index}"
                or type(source.get("read")) is not bool
                or type(source.get("url")) is not str
                or type(source.get("content")) is not str
                or len(source["content"]) > _MAX_CONTENT):
            raise ValueError("Invalid evidence record.")
        if not source["read"] or not source["url"] or source["url"] in seen_urls:
            continue
        seen_urls.add(source["url"])
        values = _values(source["content"])
        for metric, candidates in values.items():
            if len(candidates) > 1:
                ambiguous.append((source["id"], metric))
            elif len(candidates) == 1:
                by_metric[metric].append((source["id"], next(iter(candidates))))

    comparable = []
    differences = []
    for metric, items in by_metric.items():
        if len(items) >= 2:
            comparable.append(metric)
            if len({value for _, value in items}) > 1:
                differences.append((metric, items))
    return comparable, differences, ambiguous


def format_numeric_review(evidence):
    """Fixed parent-owned diagnostic, never a model-generated truth judgment."""
    comparable, differences, ambiguous = compare_numeric_evidence(evidence)
    lines = [
        "========== REVISIÓN NUMÉRICA LIMITADA ==========",
        "Solo asignaciones explícitas CPI/SPI en páginas leídas; no certifica "
        "veracidad, independencia ni igualdad de proyecto, período o contexto.",
        f"Indicadores comparables bajo esta regla: {len(comparable)} de 2.",
    ]
    for source_id, metric in ambiguous:
        lines.append(f"[{source_id}] {metric}: múltiples valores; excluido para este indicador.")
    for metric, items in differences:
        values = "; ".join(f"[{source_id}] {value:f}" for source_id, value in items)
        lines.append(f"DIFERENCIA CANDIDATA (NO CONTRADICCIÓN CONFIRMADA): {metric}: {values}")
    if not differences:
        lines.append("No se detectaron diferencias bajo esta regla; no demuestra acuerdo ni exactitud.")
    return "\n".join(lines)
