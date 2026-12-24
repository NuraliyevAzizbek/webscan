"""Strict JSON object handling for untrusted report data."""


def unique_report_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON field in report.")
        result[name] = value
    return result
