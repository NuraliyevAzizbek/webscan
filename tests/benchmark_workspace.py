"""Run an offline SQLite/API benchmark against disposable synthetic records."""

import json
import os
import platform
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter


def run_benchmark(directory: Path) -> dict:
    import django
    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile
    from django.core.management import call_command
    from django.db import connection
    from django.test import Client

    os.environ.update(
        DJANGO_SETTINGS_MODULE="webscan.workspace.settings",
        WEBSCAN_WORKSPACE_DB=str(directory / "fixture.sqlite3"),
        WEBSCAN_WORKSPACE_KEY=secrets.token_urlsafe(48),
    )
    django.setup()
    call_command("migrate", interactive=False, verbosity=0)
    client = Client(HTTP_HOST="127.0.0.1")
    client.force_login(get_user_model().objects.create_user(username="benchmark-fixture"))

    def post(path: str, payload: dict) -> dict:
        response = client.post("/api/v1/" + path, payload, content_type="application/json")
        assert response.status_code == 201, response.status_code
        return response.json()

    def timed_get(path: str) -> tuple[float, object]:
        start = perf_counter()
        response = client.get("/api/v1/" + path)
        elapsed = perf_counter() - start
        assert response.status_code == 200, response.status_code
        return elapsed, response

    results = []
    origin = "https://fixture.invalid/"
    for size in (2000, 10_000, 50_000):
        project = post("projects/", {"name": f"Synthetic {size}"})["id"]
        target = post("targets/", {"project": project, "url": origin, "label": "Fixture"})["id"]
        import_sum = 0.0
        for offset in range(0, size, 2000):
            report = {
                "schema_version": 1,
                "target": origin,
                "final_url": origin,
                "http_status": 200,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "duration_seconds": 0.02,
                "modules": ["headers"],
                "errors": [],
                "limitations": [],
                "dataset_complete": True,
                "module_coverage": {"headers": "COMPLETED - Synthetic"},
                "findings": [
                    {
                        "module": "Headers",
                        "target": origin,
                        "check_id": "HDR-003",
                        "title": "Fixture",
                        "status": "WARNING",
                        "severity": "HIGH" if index % 2 else "MEDIUM",
                        "confidence": "HIGH",
                        "description": "Fixture",
                        "evidence": "Fixture",
                        "recommendation": "Fixture",
                        "scanner_key": "headers",
                        "subject": f"finding-{index}",
                    }
                    for index in range(offset, offset + 2000)
                ],
            }
            payload = json.dumps(report).encode()
            start = perf_counter()
            result = client.post(
                "/api/v1/reports/import/",
                {
                    "target": target,
                    "source": "webscan",
                    "file": SimpleUploadedFile("fixture.json", payload),
                },
            )
            import_sum += perf_counter() - start
            assert result.status_code == 201, (result.status_code, result.content[:150])
        scan = result.json()["id"]
        page, listing = timed_get(f"findings/?target={target}&page_size=100&page={size // 100}")
        filtered, filtered_result = timed_get(f"findings/?target={target}&severity=HIGH&q=fixture.invalid")
        analytics, trend = timed_get(f"portfolio/assets/{target}/?profile=risk-trend")
        export, exported = timed_get(f"scans/{scan}/report/?format=html")
        assert listing.json()["count"] == size and len(listing.json()["results"]) == 100
        assert filtered_result.json()["count"] == size // 2
        assert trend.json()["portfolio"]["risk_trend"][0]["distinct_findings"] == size
        results.append(
            {
                "findings": size,
                "imports": size // 2000,
                "import_seconds": round(import_sum, 4),
                "last_page_100_seconds": round(page, 4),
                "filtered_page_seconds": round(filtered, 4),
                "asset_trend_seconds": round(analytics, 4),
                "scan_html_seconds": round(export, 4),
                "scan_html_bytes": len(exported.content),
            }
        )
    with connection.cursor() as cursor:
        cursor.execute("select sqlite_version()")
        sqlite_version = cursor.fetchone()[0]
    connection.close()
    return {
        "dataset": "Synthetic WebScan reports, batches of 2000 per scoped asset, one measurement per operation",
        "system": platform.system(),
        "version": platform.mac_ver()[0] or platform.release(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "sqlite": sqlite_version,
        "transport": "Django test client, real temporary SQLite, no network",
        "results": results,
    }


if __name__ == "__main__":
    with TemporaryDirectory(prefix="webscan-benchmark-") as scratch:
        json.dump(run_benchmark(Path(scratch)), sys.stdout, indent=2)
        print()
