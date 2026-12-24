"""Validate and score analyst-supplied CVSS 3.1 base vectors."""

from decimal import ROUND_CEILING, Decimal
from math import prod

METRICS = {
    "AV": {"N": ".85", "A": ".62", "L": ".55", "P": ".20"},
    "AC": {"L": ".77", "H": ".44"},
    "PR": {"N": ".85", "L": ".62", "H": ".27"},
    "UI": {"N": ".85", "R": ".62"},
    "S": {"U": "", "C": ""},
    **{key: {"N": "0", "L": ".22", "H": ".56"} for key in "CIA"},
}


def score_vector(vector: str) -> tuple[str, str, str]:
    items = vector.strip().split("/")
    if items[0] != "CVSS:3.1":
        raise ValueError("Expected a CVSS:3.1 base vector.")
    values: dict[str, str] = {}
    for item in items[1:]:
        metric, separator, value = item.partition(":")
        if not separator or metric in values or metric not in METRICS or value not in METRICS[metric]:
            raise ValueError("CVSS:3.1 base metrics must have unique, supported values.")
        values[metric] = value
    if values.keys() != METRICS.keys():
        raise ValueError("All eight CVSS:3.1 base metrics are required.")

    changed = values["S"] == "C"
    weights = {metric: Decimal(METRICS[metric][value]) for metric, value in values.items() if metric != "S"}
    if changed and values["PR"] in {"L", "H"}:
        weights["PR"] = Decimal(".68" if values["PR"] == "L" else ".50")
    isc = 1 - prod(1 - weights[metric] for metric in "CIA")
    if changed:
        impact = Decimal("7.52") * (isc - Decimal(".029")) - Decimal("3.25") * (isc - Decimal(".02")) ** 15
    else:
        impact = Decimal("6.42") * isc
    if impact <= 0:
        score = Decimal("0.0")
    else:
        exploitability = Decimal("8.22") * prod(weights[metric] for metric in ("AV", "AC", "PR", "UI"))
        subtotal = (impact + exploitability) * (Decimal("1.08") if changed else 1)
        score = min(Decimal(10), subtotal).quantize(Decimal(".1"), rounding=ROUND_CEILING)
    severity = next(
        label
        for threshold, label in (
            ("9", "CRITICAL"),
            ("7", "HIGH"),
            ("4", "MEDIUM"),
            (".1", "LOW"),
            ("0", "NONE"),
        )
        if score >= Decimal(threshold)
    )
    canonical = "CVSS:3.1/" + "/".join(f"{metric}:{values[metric]}" for metric in METRICS)
    return canonical, str(score), severity
