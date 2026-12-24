"""Project-authorized aggregates over stored finding occurrences."""

from datetime import timedelta

from django.db.models import Count
from django.utils import timezone


def observation_trend(scans, occurrences, days: int = 30) -> list[dict]:
    """Count distinct observed findings per day and severity, grouped by ingestion UTC."""
    cutoff = timezone.localdate() - timedelta(days=days - 1)
    from datetime import datetime, time
    from datetime import timezone as datetime_timezone

    scans = scans.filter(ingested_at__gte=datetime.combine(cutoff, time.min, tzinfo=datetime_timezone.utc))
    points = {
        row["ingested_at__date"]: {
            "date": row["ingested_at__date"].isoformat(),
            "assessments": row["total"],
            "distinct_findings": 0,
            "severity": {},
        }
        for row in scans.values("ingested_at__date").annotate(total=Count("pk"))
    }
    findings = occurrences.filter(scan__in=scans)
    for row in findings.values("scan__ingested_at__date").annotate(total=Count("finding_id", distinct=True)):
        if row["scan__ingested_at__date"] in points:
            points[row["scan__ingested_at__date"]]["distinct_findings"] = row["total"]
    for row in findings.values("scan__ingested_at__date", "severity").annotate(
        total=Count("finding_id", distinct=True)
    ):
        if row["scan__ingested_at__date"] in points:
            points[row["scan__ingested_at__date"]]["severity"][row["severity"]] = row["total"]
    return [points[key] for key in sorted(points)]
