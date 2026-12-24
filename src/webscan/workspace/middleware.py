"""Bound request bodies before middleware consumes multipart or JSON input."""

from django.http import JsonResponse


class RequestBodyLimit:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method in {"POST", "PUT", "PATCH"}:
            path = request.path_info.removeprefix("/api/v1/")
            report_upload = path in {"/api/reports/import/", "reports/import/"}
            batch_upload = path in {"/api/reports/import-batch/", "reports/import-batch/"}
            html_upload = path in {"/api/jobs/", "jobs/"}
            maximum = (
                8 * 1024 * 1024 + 16384
                if batch_upload
                else 2 * 1024 * 1024 + 16384
                if report_upload
                else 128 * 1024 + 16384
                if html_upload
                else 65536
            )
            size = str(request.META.get("CONTENT_LENGTH") or "")
            if (not size and (report_upload or batch_upload or html_upload)) or (
                size and (not size.isascii() or not size.isdecimal() or len(size) > 8 or int(size) > maximum)
            ):
                return JsonResponse({"detail": "Request exceeds the workspace size limit."}, status=413)
        return self.get_response(request)


class VersionedAPI:
    """Normalize response errors on v1 while preserving legacy payloads."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if not request.path_info.startswith("/api/v1/"):
            return response
        if response.status_code >= 400:
            import json

            code = response.status_code
            message = {
                400: "Invalid request.",
                403: "Access denied.",
                404: "Resource not found.",
                405: "Method not allowed.",
                413: "Upload limit exceeded.",
                415: "Unsupported media type.",
                503: "Workspace unavailable.",
            }.get(code, "Request failed.")
            details = {}
            if code in {400, 413, 415} and response.headers.get("Content-Type") == "application/json":
                try:
                    body = json.loads(response.content)
                    if isinstance(body, (dict, list)):
                        details = body
                except (ValueError, UnicodeError):
                    pass
            headers = {
                name: response[name]
                for name in ("Allow", "Retry-After", "WWW-Authenticate")
                if name in response
            }
            response = JsonResponse(
                {"error": {"status": code, "message": message, "details": details}},
                status=code,
                headers=headers,
            )
        response["Cache-Control"] = "no-store"
        return response
