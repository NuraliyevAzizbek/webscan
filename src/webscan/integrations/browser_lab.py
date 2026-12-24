
"""Opt-in browser assessment of the existing fixed loopback lab, with mediated I/O."""

import base64
import json
import re

from dataclasses import replace
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import urlsplit

from webscan.core.http_client import HTTPClient
from webscan.core.lab import lab_origin
from webscan.modules.browser_capture import analyze_capture
from webscan.reporting.scan_report import (
    OutputFormat,
    load_scan_report,
    render_report,
    write_report,
)
from webscan.utils.url_validator import normalized_origin


BROWSER_ERRORS = {
    "import": (
        "Playwright is unavailable. Install the browser extra."
    ),
    "launch": (
        "Chromium startup failed. Check browser installation "
        "and sandbox support."
    ),
    "context": (
        "Could not initialize the isolated browser context."
    ),
    "navigation": (
        "Laboratory page navigation failed. Check the local "
        "server, HTTP response and request restrictions."
    ),
    "capture": (
        "Could not collect the rendered DOM or browser evidence."
    ),
    "analysis": (
        "Browser evidence analysis or report generation failed."
    ),
    "unknown": (
        "Browser capture failed for an unknown reason."
    ),
}


MAX_REQUESTS = 16

MAX_TOTAL_BYTES = 4 * 1024 * 1024


STATIC_PATH = re.compile(
    r"/[A-Za-z0-9_./-]{1,200}\."
    r"(?:js|mjs|css|png|jpg|jpeg|gif|webp|svg|woff2?|ico|json)",
    re.I,
)


HEADERS = {
    "content-type",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-content-type-options",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "vary",
    "cache-control",
    "referrer-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
}


def allowed_resource(origin, url, method, navigation=False):
    try:
        parsed = urlsplit(url)

        if (
            method != "GET"
            or normalized_origin(url) != origin
            or parsed.query
            or parsed.fragment
        ):
            return False

        path = parsed.path or "/"

        if path == "/":
            return True

        if (
            navigation
            or not STATIC_PATH.fullmatch(path)
            or any(
                p in {"", ".", ".."}
                for p in path[1:].split("/")
            )
        ):
            return False

        return True

    except ValueError:
        return False


class CaptureMediator:

    def __init__(self, origin, deadline):
        self.origin = lab_origin(origin)
        self.deadline = deadline

        self.entries = []
        self.total = 0
        self.requests = 0
        self.blocked = 0

    def handle(self, route):
        request = route.request

        self.requests += 1

        if (
            self.requests > MAX_REQUESTS
            or monotonic() >= self.deadline
            or not allowed_resource(
                self.origin,
                request.url,
                request.method,
                request.is_navigation_request(),
            )
            or self.total >= MAX_TOTAL_BYTES
        ):
            self.blocked += 1
            route.abort()
            return

        try:
            with HTTPClient(
                timeout=2,
                max_redirects=0,
                connect_retries=0,
                max_response_size=min(
                    1024 * 1024,
                    MAX_TOTAL_BYTES - self.total,
                ),
                deadline_at=self.deadline,
            ) as client:

                client.session.trust_env = False

                response = client.get(
                    request.url,
                    follow_redirects=False,
                )

            # Browser never follows an HTTP redirect.
            # Cookies and credentials are not transferred.
            if not 200 <= response.status_code < 300:
                self.blocked += 1
                route.abort()
                return

            body = response.content

            self.total += len(body)

            headers = {
                k.lower(): v
                for k, v in response.headers.items()
                if k.lower() in HEADERS
            }

            self.entries.append(
                {
                    "request": {
                        "url": request.url,
                        "method": "GET",
                        "headers": [],
                    },
                    "response": {
                        "status": response.status_code,
                        "headers": [
                            {
                                "name": k,
                                "value": v,
                            }
                            for k, v in headers.items()
                        ],
                        "content": {
                            "size": len(body),
                            "encoding": "base64",
                            "text": base64.b64encode(
                                body
                            ).decode("ascii"),
                        },
                    },
                }
            )

            route.fulfill(
                status=response.status_code,
                headers=headers,
                body=body,
            )

        except Exception:
            self.blocked += 1
            route.abort()


def _capture(origin, directory, timeout):

    stage_file = directory / "stage.txt"

    def set_stage(stage):
        stage_file.write_text(
            stage,
            encoding="utf-8",
        )

    # Stage 1: Import Playwright.
    set_stage("import")

    from playwright.sync_api import sync_playwright

    deadline = monotonic() + timeout

    mediator = CaptureMediator(
        origin,
        deadline,
    )

    # Stage 2: Launch Chromium.
    set_stage("launch")

    with sync_playwright() as playwright:

        # Use explicit offline mode, request routing,
        # no service workers, WebSockets or downloads.
        # Only mediated GET requests are permitted.

        browser = playwright.chromium.launch(
            headless=True,
            timeout=timeout * 1000,
            chromium_sandbox=True,
        )

        try:

            # Stage 3: Initialize browser context.
            set_stage("context")

            context = browser.new_context(
                offline=True,
                service_workers="block",
                accept_downloads=False,
            )

            context.route(
                "**/*",
                mediator.handle,
            )

            context.route_web_socket(
                "**/*",
                lambda socket: socket.close(),
            )

            page = context.new_page()

            page.on(
                "popup",
                lambda popup: popup.close(),
            )

            # Stage 4: Navigate to the laboratory page.
            set_stage("navigation")

            page.goto(
                origin + "/",
                wait_until="domcontentloaded",
                timeout=max(
                    1000,
                    int(
                        (deadline - monotonic()) * 1000
                    ),
                ),
            )

            # Stage 5: Capture rendered DOM.
            set_stage("capture")

            page.wait_for_timeout(300)

            dom = page.content().encode("utf-8")

            if len(dom) > 5 * 1024 * 1024:
                raise ValueError(
                    "Rendered DOM exceeds the supported limit."
                )

            if (
                not mediator.entries
                or mediator.entries[0]["request"]["url"].rstrip("/")
                != origin
            ):
                raise ValueError(
                    "Could not capture the root laboratory page."
                )

        finally:
            browser.close()

    # Stage 6: Analyze browser evidence.
    set_stage("analysis")

    dom_path = directory / "dom.html"

    har_path = directory / "capture.har"

    dom_path.write_bytes(dom)

    har_path.write_text(
        json.dumps(
            {
                "log": {
                    "entries": mediator.entries
                }
            }
        ),
        encoding="utf-8",
    )

    report = analyze_capture(
        dom_path,
        har_path,
        origin + "/",
    )

    report = replace(
        report,
        source="native:browser-lab",
        limitations=[
            (
                "JavaScript ran in an isolated offline browser; "
                "HTTP bytes were fetched by WebScan's guarded "
                "mediator, not by native browser networking."
            ),
            (
                "Only bounded anonymous GETs to the registered "
                "lab root and static-resource paths; "
                f"{mediator.blocked} blocked requests."
            ),
            (
                "No form submission, cookies, cross-origin requests, "
                "redirects or exploit probes; DOM/HAR evidence "
                "does not establish full browser policy enforcement."
            ),
        ],
        dataset_complete=False,
    )

    write_report(
        directory / "report.json",
        render_report(
            report,
            OutputFormat.JSON,
        ),
    )


def _worker(origin, directory, timeout):
    try:
        _capture(
            origin,
            directory,
            timeout,
        )

    except Exception:
        # Do not expose sensitive raw exception messages.
        # The parent process reads the last recorded stage.
        raise SystemExit(1) from None


def assess_browser_lab(origin, timeout=20):

    origin = lab_origin(origin)

    if not 5 <= timeout <= 30:
        raise ValueError(
            "Browser lab timeout must be between "
            "5 and 30 seconds."
        )

    with TemporaryDirectory(
        prefix="webscan-browser-"
    ) as tmp:

        directory = Path(tmp)

        process = get_context("spawn").Process(
            target=_worker,
            args=(
                origin,
                directory,
                timeout,
            ),
            daemon=True,
        )

        try:
            process.start()

            process.join(timeout)

            if process.is_alive():
                raise ValueError(
                    "Browser laboratory deadline exhausted."
                )

            if process.exitcode != 0:

                stage_file = directory / "stage.txt"

                try:
                    stage = stage_file.read_text(
                        encoding="utf-8"
                    ).strip()

                except (OSError, UnicodeError):
                    stage = "unknown"

                message = BROWSER_ERRORS.get(
                    stage,
                    BROWSER_ERRORS["unknown"],
                )

                raise ValueError(message)

            return load_scan_report(
                directory / "report.json"
            )

        finally:
            if process.pid is not None:

                if process.is_alive():
                    process.terminate()
                    process.join(1)

                if process.is_alive():
                    process.kill()
                    process.join(1)

                if not process.is_alive():
                    process.close()
