"""Bounded, opt-in URL observations and explicitly supplied report evidence.

No active web payload tests, crawling, port scanning or exploit execution.
"""

import os
import signal
import subprocess
import sys
from dataclasses import replace
from importlib.util import find_spec
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import urlsplit

from webscan.core.models import Finding, ScanReport, Severity, Status, link_origin_evidence
from webscan.integrations.tools import executable as resolve_tool, whatweb_directory
from webscan.integrations.dependency_audit import load_pip_audit
from webscan.integrations.tool_reports import load_sslyze_report, load_whatweb_report
from webscan.modules.document import DocumentParser, DocumentSecurityScanner
from webscan.reporting.sources import REPORT_LOADERS, ReportSource
from webscan.utils.url_validator import http_origin, normalized_origin

MAX_REPORT_BYTES = 16 * 1024 * 1024


def _endpoint(url):
    _, host, port = http_origin(url)
    host = host.encode('idna').decode('ascii') if ':' not in host else host
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def _wait_tool(command, timeout, *, cwd, env=None):
    """Bound execution and reap the owned process group on timeout or cancellation."""
    with subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          start_new_session=os.name == "posix") as child:
        try:
            return child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ValueError("Tool deadline exhausted.") from None
        finally:
            if child.poll() is None:
                try:
                    if os.name == "posix":
                        os.killpg(child.pid, signal.SIGKILL)
                    else:
                        child.kill()
                except ProcessLookupError:
                    pass
                child.wait()


def _run(command, report_path, timeout, *, cwd, env=None):
    code = _wait_tool(command, timeout, cwd=cwd, env=env)
    if code:
        raise ValueError(f"Tool exited with status {code}.")
    if not report_path.is_file() or report_path.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError('Tool did not produce a supported report.')


def sslyze_url(target, timeout):
    """Inventory TLS handshake protocols on the exact supplied HTTPS endpoint."""
    if urlsplit(target).scheme != 'https':
        return None
    if find_spec('sslyze') is None:
        raise ValueError('SSLyze is not installed in the current Python environment.')
    endpoint = _endpoint(target)
    with TemporaryDirectory(prefix='webscan-url-tls-') as tmp:
        output = Path(tmp) / 'sslyze.json'
        _run([
            sys.executable, '-m', 'sslyze', '--quiet', '--slow_connection',
            '--sslv2', '--sslv3', '--tlsv1', '--tlsv1_1', '--tlsv1_2',
            '--tlsv1_3', '--certinfo', '--json_out', str(output), endpoint,
        ], output, timeout, cwd=tmp)
        report = load_sslyze_report(output)
    if report.target != endpoint or any(f.target != endpoint for f in report.findings):
        raise ValueError(f'SSLyze mismatch: expected={endpoint!r}, received={report.target!r}, errors={report.errors!r}')
    return replace(report, source='native:sslyze-url', modules=['sslyze'],
                   findings=[replace(f, scanner_key='sslyze', target=normalized_origin(target),
                                     description='Reported by SSLyze on the requested TLS endpoint.',
                                     recommendation=('Disable obsolete SSL/TLS versions; require TLS 1.2 or newer and verify client compatibility.'
                                                     if f.status is Status.WARNING else f.recommendation))
                             for f in report.findings],
                   module_coverage={**report.module_coverage,
                                    'sslyze': 'PARTIAL - TLS handshake inventory'},
                   limitations=['SSLyze was executed against the supplied HTTPS endpoint.',
                                *report.limitations[1:]], dataset_complete=False)


def whatweb_url(target, timeout):
    """Read signatures from the supplied URL at WhatWeb aggression level 1."""
    directory = whatweb_directory()
    bundle = resolve_tool("bundle")
    if not directory.is_absolute() or not bundle or not (directory / "whatweb").is_file():
        raise ValueError("Configure WEBSCAN_WHATWEB_DIR and WEBSCAN_BUNDLE_BIN.")
    ruby = Path(bundle).parent
    if urlsplit(target).query or urlsplit(target).fragment:
        raise ValueError('WhatWeb URL mode requires a URL without query or fragment.')
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in {'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'}}
    env['PATH'] = str(ruby) + os.pathsep + env.get('PATH', '')
    env['NO_PROXY'] = '*'
    with TemporaryDirectory(prefix='webscan-url-whatweb-') as tmp:
        output = Path(tmp) / 'whatweb.json'
        _run([str(bundle), 'exec', 'ruby', './whatweb', target,
              '--aggression=1', '--follow-redirect=never', '--max-threads=1',
              '--open-timeout=5', '--read-timeout=5', f'--log-json={output}'],
             output, timeout, cwd=directory, env=env)
        report = load_whatweb_report(output)
    origin = normalized_origin(target)
    if report.target != origin or any(f.target != origin for f in report.findings):
        raise ValueError(f'WhatWeb mismatch: expected={origin!r}, received={report.target!r}')
    return replace(report, source='native:whatweb-url', modules=['whatweb'],
                   findings=[replace(f, scanner_key='whatweb',
                                     description='Reported by WhatWeb on the requested URL.')
                             for f in report.findings],
                   module_coverage={'whatweb': 'PARTIAL - Observed signatures only' if report.findings
                                    else 'NOT_TESTED - No recognized signature returned'},
                   limitations=['WhatWeb aggression 1, redirects disabled. Technology signatures are not confirmed vulnerabilities.',
                                'Product identity and TLS verification were not independently established by this adapter.'],
                   dataset_complete=False)


def browser_findings(response, timeout=10):
    """Render the already fetched document with JavaScript and all network I/O disabled."""
    if response.headers.get('Content-Type', '').split(';', 1)[0].strip().lower() != 'text/html' or not 200 <= response.status_code < 300:
        return [Finding('Browser DOM', 'HTML document unavailable', Severity.INFO, Status.SKIPPED,
                        'Offline Chromium document analysis.', 'No successful HTML response.',
                        'Supply a successful HTML page.', check_id='PW-000', target=response.url)]
    if len(response.content) > 5 * 1024 * 1024:
        raise ValueError('Browser document exceeds the supported size.')
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise ValueError('Playwright is not installed.') from None
    milliseconds = max(100, int(timeout * 1000))
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, chromium_sandbox=True, timeout=milliseconds)
        try:
            context = browser.new_context(offline=True, java_script_enabled=False,
                                          service_workers='block', accept_downloads=False)
            context.route('**/*', lambda route: route.abort())
            context.route_web_socket('**/*', lambda socket: socket.close())
            page = context.new_page()
            page.set_content(response.text, wait_until='domcontentloaded', timeout=milliseconds)
            html = page.content()
            if len(html.encode('utf-8')) > 5 * 1024 * 1024:
                raise ValueError('Browser DOM exceeds the supported size.')
        finally:
            browser.close()
    records = DocumentSecurityScanner().scan_html(html, response.url, response.headers.get('Content-Security-Policy', ''))
    counts = []
    for document in (response.text, html):
        parser = DocumentParser()
        try:
            parser.feed(document)
            parser.close()
        except Exception as error:
            raise ValueError("Document inventory could not be completed.") from error
        counts.append(parser.inventory)
    records.append(Finding("Browser DOM", "Source and static DOM inventory", Severity.INFO, Status.OBSERVED,
                           "Element counts before and after offline parsing.",
                           ", ".join(f"{tag}: source={n}, DOM={counts[1][tag]}" for tag, n in counts[0].items()),
                           "Review differences in parser behavior. JavaScript was disabled.",
                           check_id="PW-002", target=response.url))
    return [replace(f, module='Browser DOM', scanner_key='playwright',
                    description='Observed in offline Chromium DOM; JavaScript and network access disabled.') for f in records]


IMPORT_KEYS = {'nmap': ReportSource.NMAP, 'sqlmap': ReportSource.SQLMAP, 'zap': ReportSource.ZAP,
               'nuclei': ReportSource.NUCLEI, 'nikto': ReportSource.NIKTO}


def import_evidence(name, path, target):
    """Import an explicitly selected source; refuse unmatched or multi-target evidence."""
    origin = normalized_origin(target)
    if name == 'dependencies':
        report = load_pip_audit(path, origin)
        allowed = {origin}
    else:
        report = REPORT_LOADERS[IMPORT_KEYS[name]](path)
        if name == 'nmap':
            host = urlsplit(target).hostname
            try:
                allowed = {str(ip_address(host))}
            except ValueError:
                raise ValueError('Nmap import requires an IP URL to match the report without guessing DNS identity.') from None
        elif name == 'nikto':
            allowed = {_endpoint(target)}
        else:
            allowed = {origin}
    if report.target not in allowed or any(f.target not in allowed for f in report.findings):
        raise ValueError(f'{name} report target is absent, multiple, or does not match the requested URL.')
    return replace(report, modules=[f'{name} report import'],
                   findings=[replace(f, scanner_key=f'imported:{name}',
                                     recommendation=('If independently confirmed, replace dynamic SQL concatenation with parameterized queries and least-privilege database access.'
                                                     if name == 'sqlmap' else f.recommendation)) for f in report.findings],
                   dataset_complete=False,
                   limitations=[f'{name}: supplied report only; no tool execution by this command.', *report.limitations])


def add_evidence(base: ScanReport, *, direct, imports, timeout, deadline_at=None):
    """Add independent bounded observations; retain failures and source provenance."""
    started = monotonic()
    findings, errors = list(base.findings), list(base.errors)
    modules, limitations = list(base.modules), list(base.limitations)
    timings = dict(base.module_seconds)
    coverage = dict(base.module_coverage)
    operations = [(name, lambda budget, fn=fn: fn(base.target, budget)) for name, fn in direct]
    operations += [(name, lambda budget, name=name, path=path: import_evidence(name, path, base.target))
                   for name, path in imports.items()]
    for name, operation in operations:
        if base.cancelled or (deadline_at is not None and monotonic() >= deadline_at):
            coverage[name] = 'NOT_TESTED - Cancelled or deadline reached'
            if not base.cancelled:
                errors.append(f'{name}: Assessment deadline exhausted.')
            continue
        modules.append(name if name not in imports else f'{name} report import')
        budget = timeout if deadline_at is None else min(timeout, max(0.1, deadline_at - monotonic()))
        begin = monotonic()
        try:
            result = operation(budget)
            if result is None:
                coverage[name] = 'NOT_APPLICABLE - HTTPS required'
                continue
            findings.extend(result.findings)
            errors.extend(f'{name}: {error}' for error in result.errors)
            limitations.extend(f'{name}: {limit}' for limit in result.limitations)
            coverage.update(result.module_coverage)
        except KeyboardInterrupt:
            base = replace(base, cancelled=True)
            errors.append(f"{name}: Assessment cancelled.")
            coverage[name] = "NOT_TESTED - Interrupted"
        except (ValueError, OSError, TypeError, KeyError, RecursionError) as error:
            errors.append(f'{name}: {error}')
            coverage[name] = 'ERROR - Assessment or import failed'
        finally:
            timings[name] = monotonic() - begin
    source = ('mixed:modular-url' if imports and (base.modules or direct) else
              'imported:modular-url' if imports else 'native:modular-url')
    combined = replace(base, module_seconds=timings, modules=modules, findings=findings, errors=errors, limitations=limitations,
                   module_coverage=coverage, source=source, dataset_complete=False,
                   duration_seconds=(base.duration_seconds or 0) + monotonic() - started)
    return link_origin_evidence(combined) if direct else combined


def _har_entry(response):
    import base64
    from datetime import datetime, timezone
    from webscan.reporting.privacy import SENSITIVE
    # Requests exposes decoded bytes. Remove transport-encoding headers rather
    # than misrepresenting the body as the compressed wire message.
    excluded = {'content-encoding', 'transfer-encoding', 'content-length', 'connection'}
    raw_headers = getattr(getattr(response, 'raw', None), 'headers', None)
    pairs = list(raw_headers.items()) if raw_headers is not None else list(response.headers.items())
    headers = []
    for key, value in pairs:
        if key.lower() in excluded or SENSITIVE.search(key):
            continue
        if key.lower() == "set-cookie":
            pair, separator, attrs = value.partition(";")
            value = pair.partition("=")[0] + "=[redacted]" + separator + attrs
        headers.append({"name": key, "value": value})
    headers.append({'name': 'Content-Length', 'value': str(len(response.content))})
    request = response.request
    request_headers = [{'name': k, 'value': v} for k, v in (request.headers.items() if request else [])
                       if k.lower() != 'cookie' and not SENSITIVE.search(k)]
    return {
        'startedDateTime': datetime.now(timezone.utc).isoformat(), 'time': 0,
        'request': {'method': 'GET', 'url': response.url, 'httpVersion': 'HTTP/1.1',
                    'headers': request_headers, 'queryString': [], 'cookies': [], 'headersSize': -1, 'bodySize': 0},
        'response': {'status': response.status_code, 'statusText': str(response.reason or ''),
                     'httpVersion': 'HTTP/1.1', 'headers': headers, 'cookies': [],
                     'content': {'size': len(response.content), 'mimeType': response.headers.get('Content-Type', 'application/octet-stream'),
                                 'encoding': 'base64', 'text': base64.b64encode(response.content).decode('ascii')},
                     'redirectURL': '', 'headersSize': -1, 'bodySize': len(response.content)},
        'cache': {}, 'timings': {'send': 0, 'wait': 0, 'receive': 0},
    }


def zap_findings(response, timeout=90):
    return _zap_session([response], timeout, batched=False)


def zap_batch(responses, timeout=90):
    return _zap_session(responses, timeout, batched=True)


def _zap_session(responses, timeout, *, batched):
    import json
    from webscan.integrations.zap_json import load_zap_report

    executable = resolve_tool("zap")
    if not executable:
        raise ValueError("Configure WEBSCAN_ZAP_BIN.")
    urls = {r.url for r in responses}
    if not 1 <= len(urls) <= 20 or len(urls) != len(responses):
        raise ValueError("Expected distinct captured URLs.")
    origin = normalized_origin(responses[0].url)
    if any(normalized_origin(url) != origin for url in urls):
        raise ValueError("Mixed origins in ZAP capture.")
    message = {"log": {"version": "1.2", "creator": {"name": "WebScan", "version": "1"},
                       "entries": [_har_entry(r) for r in responses]}}
    with TemporaryDirectory(prefix='webscan-url-zap-') as tmp:
        directory = Path(tmp)
        har, plan, output = directory / 'message.har', directory / 'plan.yaml', directory / 'zap.json'
        home = directory / 'zap-home'
        home.mkdir()
        har.write_text(json.dumps(message), encoding='utf-8')
        # No requestor, spider, activeScan, replay, or externally supplied plan.
        plan.write_text(f'''env:
  contexts:
    - name: WebScanObserved
      urls:
        - {json.dumps(origin)}
  parameters:
    failOnError: true
    failOnWarning: true
jobs:
  - type: passiveScan-config
    parameters:
      scanOnlyInScope: true
  - type: import
    parameters:
      type: har
      fileName: {json.dumps(str(har))}
      sendRequests: false
      maxMessages: {len(responses)}
  - type: passiveScan-wait
    parameters:
      maxDuration: 1
  - type: report
    parameters:
      template: traditional-json
      reportDir: {json.dumps(str(directory))}
      reportFile: zap
      displayReport: false
''', encoding='utf-8')
        command = [str(executable), '-dir', str(home), '-host', '127.0.0.1', '-port', '8091',
                   '-cmd', '-autorun', str(plan)]
        code = _wait_tool(command, timeout, cwd=directory)
        if code != 0 or not output.is_file() or output.stat().st_size > MAX_REPORT_BYTES:
            raise ValueError('ZAP passive HAR analysis did not produce a supported report.')
        result = load_zap_report(output, captured_urls=urls if batched else None)
    if result.target != origin or any(normalized_origin(f.target) != origin for f in result.findings):
        raise ValueError('ZAP output did not identify the supplied origin.')
    if batched:
        return {url: [replace(f, scanner_key="zap") for f in result.findings if f.target == url]
                for url in urls}
    if not result.findings:
        return [Finding('ZAP', 'No alert evidence returned', Severity.INFO, Status.SKIPPED,
                        'ZAP passive HAR import was requested.', 'No matching alert was returned.',
                        'Review coverage; absence of alerts is not proof of security.',
                        check_id='ZAP-EMPTY', target=origin)]
    return [replace(f, scanner_key='zap', description='Reported by ZAP passive rules on the captured HTTP message. ' + f.description)
            for f in result.findings]


def nuclei_findings(response, timeout=30):
    """Run fixed offline checks against a minimized capture, never a URL."""
    import json
    from webscan.integrations.nuclei_lab import TEMPLATE
    from webscan.utils.report_input import unique_report_fields

    if response.status_code != 200:
        return [Finding("Nuclei", "Configuration rules not applicable", Severity.INFO, Status.SKIPPED,
                        "The fixed rules apply to HTTP 200 responses.", f"HTTP status {response.status_code}.",
                        "Review a successful response.", check_id="NUCLEI-NOT-APPLICABLE", target=response.url)]
    executable = resolve_tool("nuclei")
    if not executable:
        raise ValueError("Nuclei is not installed.")
    rules = {"webscan-url-nosniff": ("X-Content-Type-Options", Severity.LOW)}
    mime = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
    if mime in {"text/html", "application/xhtml+xml"}:
        rules.update({"webscan-url-csp": ("Content-Security-Policy", Severity.MEDIUM),
                      "webscan-url-referrer": ("Referrer-Policy", Severity.INFO)})
        rules["webscan-url-permissions"] = ("Permissions-Policy", Severity.INFO)
        csp = response.headers.get("Content-Security-Policy", "")
        if "frame-ancestors" not in csp.lower():
            rules["webscan-url-framing"] = ("X-Frame-Options", Severity.MEDIUM)
    from ipaddress import ip_address
    if mime in {"text/html", "application/xhtml+xml"} and urlsplit(response.url).scheme == "https":
        try:
            ip_address(urlsplit(response.url).hostname)
        except ValueError:
            rules["webscan-url-hsts"] = ("Strict-Transport-Security", Severity.INFO)
    observations = {}
    for field in ("Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy",
                  "Cross-Origin-Resource-Policy", "Cache-Control"):
        if field in response.headers:
            key = "webscan-url-" + field.lower()
            rules[key] = (field, Severity.INFO)
            observations[key] = f"{field} declared. Effectiveness was not tested."
    raw = "HTTP/1.1 200 OK\r\n"
    for header, _ in rules.values():
        value = response.headers.get(header)
        if value is not None:
            if any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in value):
                raise ValueError("Unsupported captured header value.")
            raw += f"{header}: {value}\r\n"
    wire = getattr(response.raw, "headers", None)
    if hasattr(wire, "getlist"):
        for cookie in wire.getlist("Set-Cookie"):
            flags = [attr.strip().lower() for attr in cookie.split(";")[1:]]
            if "samesite=none" in flags:
                raw += "Set-Cookie: [redacted]; SameSite=None\r\n"
                rules["webscan-url-cookie"] = ("Set-Cookie", Severity.INFO)
                observations["webscan-url-cookie"] = "SameSite=None declared. Delivery was not verified."
                break
    raw += "Content-Length: 0\r\n\r\n"
    findings = []
    with TemporaryDirectory(prefix="webscan-url-nuclei-") as tmp:
        directory = Path(tmp)
        capture = directory / "response.txt"
        targets = directory / "inputs.txt"
        output = directory / "result.jsonl"
        config = directory / "config.yaml"
        capture.write_bytes(raw.encode("latin-1"))
        targets.write_text(str(capture) + "\n", encoding="utf-8")
        templates = []
        for key, (header, severity) in rules.items():
            template = directory / (key + ".yaml")
            if key == "webscan-url-nosniff":
                body = TEMPLATE.replace("webscan-lab-nosniff", key)
            else:
                positive = key in observations
                suffix = ".*SameSite=None" if key == "webscan-url-cookie" else ""
                body = f"""id: {key}
info:
  name: {"Observed" if positive else "Missing"} {header}
  author: webscan
  severity: {severity.value.lower()}
http:
  - method: GET
    path: ["{{{{BaseURL}}}}/"]
    redirects: false
    matchers:
      - type: regex
        part: header
        regex: ['(?mi)^{header}:{suffix}']
        negative: {str(not positive).lower()}
"""
            template.write_text(body, encoding="utf-8")
            templates.extend(["-t", str(template)])
        config.write_text("{}\n", encoding="utf-8")
        output.touch(mode=0o600)
        _run([executable, "-config", str(config), "-passive", "-l", str(targets), *templates,
              "-jsonl", "-no-interactsh", "-disable-update-check", "-disable-redirects", "-rate-limit", "1",
              "-o", str(output)], output, timeout, cwd=directory)
        seen = set()
        for line in output.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            event = json.loads(line, object_pairs_hook=unique_report_fields)
            key = event.get("template-id") if isinstance(event, dict) else None
            if not isinstance(key, str) or key not in rules or event.get("matcher-status", True) is not True:
                raise ValueError("Unexpected Nuclei offline result.")
            if not any(event.get(k) == str(capture) for k in ("host", "matched-at", "url")):
                raise ValueError("Nuclei output did not identify the captured response file.")
            header, severity = rules[key]
            value = response.headers.get(header)
            if key not in observations and value is not None and (key != "webscan-url-nosniff" or value.strip().lower() == "nosniff"):
                raise ValueError("Nuclei result contradicts the captured header.")
            if key in seen:
                continue
            seen.add(key)
            evidence = f"{header} absent." if value is None else f"{header} does not declare nosniff."
            evidence = observations.get(key, evidence)
            status = Status.OBSERVED if key in observations else Status.MISSING if severity is Severity.INFO else Status.WARNING
            findings.append(Finding("Nuclei", evidence, severity, status,
                                    "Fixed passive header match on this captured response.", evidence,
                                    f"Review {header} for this response and applicable browser defaults.",
                                    check_id="NUCLEI-" + key, target=response.url,
                                    subject=header if key in observations else "absent" if value is None else "invalid"))
    return findings or [Finding("Nuclei", "No matching evidence returned", Severity.INFO, Status.SKIPPED,
                                "Only fixed offline header rules were requested.", "No matching evidence was returned.",
                                "Do not infer a clean scan from empty output.", check_id="NUCLEI-EMPTY", target=response.url)]
