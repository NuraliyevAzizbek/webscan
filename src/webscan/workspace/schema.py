"""OpenAPI contract for the versioned workspace API."""

import re

from django.http import JsonResponse

ERROR = {"$ref": "#/components/schemas/Error"}
JSON_OBJECT = {"type": "object", "additionalProperties": True}
PAGINATED = {
    "type": "object",
    "required": ["count", "next", "previous", "results"],
    "properties": {
        "count": {"type": "integer"},
        "next": {"type": "string", "nullable": True},
        "previous": {"type": "string", "nullable": True},
        "results": {"type": "array", "items": JSON_OBJECT},
    },
}
INTEGER = {"type": "integer", "minimum": 1}
TEXT = {"type": "string"}
FILE = {"type": "string", "format": "binary"}
FORMAT = {"type": "string", "enum": ["json", "html", "csv", "pdf"]}
FILTERS = {"project": INTEGER, "target": INTEGER}
PAGES = {"page": INTEGER, "page_size": {**INTEGER, "maximum": 100}}
PROJECT = {
    "name": TEXT,
    "allowed_origins": {"type": "array", "items": TEXT},
    "assessment_profiles": {"type": "object", "additionalProperties": {**INTEGER, "maximum": 30}},
}
ASSET = {
    "label": TEXT,
    "asset_type": {"type": "string", "enum": ["WEB", "SERVICE"]},
    "tags": {"type": "array", "items": TEXT},
    "owner_label": TEXT,
}
FINDING = {
    "state": TEXT,
    "assignee": {**INTEGER, "nullable": True},
    "cvss_vector": TEXT,
    "reviewer_note": TEXT,
    "remediation_note": TEXT,
    "remediation_due": {"type": "string", "format": "date", "nullable": True},
}


def _json(schema: dict) -> dict:
    return {"application/json": {"schema": schema}}


def _operation(
    summary,
    *,
    code=200,
    query=None,
    body=None,
    required=(),
    multipart=False,
    page=False,
    public=False,
    exports=False,
):
    success = {"description": "Successful response"}
    if code != 204:
        success["content"] = _json(PAGINATED if page else JSON_OBJECT)
    if exports:
        for media in ("text/html", "text/csv", "application/pdf"):
            success["content"][media] = {"schema": FILE if media == "application/pdf" else TEXT}
    errors = {
        str(status): {"description": label, "content": _json(ERROR)}
        for status, label in {
            400: "Invalid input",
            403: "Session, CSRF or permission required",
            404: "Resource unavailable",
            413: "Upload limit",
            503: "Workspace unavailable",
        }.items()
    }
    parameters = {**(PAGES if page else {}), **(query or {})}
    op = {
        "summary": summary,
        "responses": {str(code): success, **errors},
        "parameters": [{"name": key, "in": "query", "schema": value} for key, value in parameters.items()],
    }
    if public:
        op["security"] = []
    if body is not None:
        media = "multipart/form-data" if multipart else "application/json"
        schema = {"type": "object", "properties": body}
        if required:
            schema["required"] = list(required)
        op["requestBody"] = {"required": True, "content": {media: {"schema": schema}}}
    return op


PATHS = {
    "/health/": {"get": _operation("Workspace readiness", public=True)},
    "/lab-assessment/": {
        "get": _operation("Local lab capability"),
        "post": _operation(
            "Run opt-in bounded local lab assessment",
            code=201,
            body={
                "target": INTEGER,
                "confirm_local_lab": {"type": "boolean"},
                "mode": {"type": "string", "enum": ["http", "browser"]},
            },
            required=("target", "confirm_local_lab"),
        ),
    },
    "/openapi.json": {"get": _operation("OpenAPI document", public=True)},
    "/overview/": {"get": _operation("Workspace totals and risk trend")},
    "/modules/": {"get": _operation("Available modules and import sources")},
    "/projects/": {
        "get": _operation("List projects", page=True),
        "post": _operation("Create project", code=201, body=PROJECT, required=("name",)),
    },
    "/projects/{id}/": {
        "get": _operation("Read project"),
        "patch": _operation("Update project", body=PROJECT),
        "put": _operation("Replace project fields", body=PROJECT, required=("name",)),
    },
    "/projects/{id}/retention-plan/": {
        "get": _operation(
            "Preview project retention without deleting records",
            query={"days": {**INTEGER, "maximum": 3650, "default": 90}},
        )
    },
    "/projects/{id}/members/": {
        "get": _operation("List memberships", page=True),
        "post": _operation(
            "Grant or change role",
            code=201,
            body={"username": TEXT, "role": TEXT},
            required=("username", "role"),
        ),
    },
    "/projects/{id}/members/{user_id}/": {"delete": _operation("Revoke membership", code=204)},
    "/targets/": {
        "get": _operation("List targets", page=True, query={"project": INTEGER}),
        "post": _operation(
            "Register target",
            code=201,
            body={**ASSET, "project": INTEGER, "url": TEXT},
            required=("project", "label", "url"),
        ),
    },
    "/assets/{id}/": {
        "get": _operation("Asset inventory and risk trend"),
        "patch": _operation("Update asset metadata", body=ASSET),
    },
    "/scans/": {"get": _operation("List stored scans", page=True, query=FILTERS)},
    "/scans/{id}/report/": {
        "get": _operation(
            "Export scan report and optional comparison",
            query={"format": FORMAT, "before": INTEGER},
            exports=True,
        )
    },
    "/findings/": {
        "get": _operation(
            "List findings",
            page=True,
            query={
                **FILTERS,
                **dict.fromkeys(
                    ("q", "severity", "confidence", "state", "module", "assignee", "remediation", "sort"),
                    TEXT,
                ),
            },
        )
    },
    "/findings/{id}/": {
        "get": _operation("Read finding"),
        "patch": _operation("Review finding", body=FINDING),
    },
    "/findings/{id}/history/": {"get": _operation("List evidence history", page=True)},
    "/findings/{id}/reviews/": {"get": _operation("List review history", page=True)},
    "/reports/import-batch/": {
        "post": _operation(
            "Import up to ten bounded reports",
            multipart=True,
            body={"target": INTEGER, "source": TEXT, "files": {"type": "array", "items": FILE}},
            required=("target", "files"),
        ),
    },
    "/reports/import/": {
        "post": _operation(
            "Import a report up to 2 MiB",
            code=201,
            multipart=True,
            body={"target": INTEGER, "file": FILE, "source": TEXT},
            required=("target", "file"),
        )
    },
    "/compare/": {
        "get": _operation(
            "Compare compatible scans",
            query={"before": INTEGER, "after": INTEGER, "status": TEXT, "module": TEXT},
        )
    },
    "/audit/": {
        "get": _operation(
            "Query audit events or download CSV",
            page=True,
            exports=True,
            query={"project": INTEGER, "action": TEXT, "format": {"type": "string", "enum": ["csv"]}},
        )
    },
    "/jobs/": {
        "get": _operation("List offline jobs", page=True, query=FILTERS),
        "post": _operation(
            "Queue offline HTML assessment up to 128 KiB",
            code=202,
            multipart=True,
            body={
                "target": INTEGER,
                "module": {"type": "string", "enum": ["html"]},
                "file": FILE,
                "timeout_seconds": {**INTEGER, "maximum": 30},
                "profile": TEXT,
            },
            required=("target", "module", "file"),
        ),
    },
    "/jobs/{id}/": {"get": _operation("Read offline job")},
    "/jobs/{id}/cancel/": {"post": _operation("Cancel offline job")},
    "/standards/": {"get": _operation("Versioned OWASP and ASVS coverage")},
    "/portfolio/{kind}/{id}/": {
        "get": _operation(
            "Export a project or asset report", exports=True, query={"profile": TEXT, "format": FORMAT}
        )
    },
    "/notifications/": {
        "get": _operation("List account notifications", page=True, query={"unread": {"type": "boolean"}})
    },
    "/notifications/{id}/read/": {"post": _operation("Mark a notification read")},
}


def openapi(_request):
    paths = {
        route: {
            "parameters": [
                {
                    "name": name,
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string", "enum": ["projects", "assets"]}
                    if name == "kind"
                    else INTEGER,
                }
                for name in re.findall(r"\{(\w+)\}", route)
            ],
            **operations,
        }
        for route, operations in PATHS.items()
    }
    for route in ("/projects/{id}/members/", "/reports/import/"):
        responses = paths[route]["post"]["responses"]
        responses["200"] = {
            "description": "Updated membership or existing import",
            "content": _json(JSON_OBJECT),
        }
    return JsonResponse(
        {
            "openapi": "3.0.3",
            "info": {"title": "WebScan Workspace", "version": "1"},
            "servers": [{"url": "/api/v1"}],
            "paths": paths,
            "security": [{"session": []}],
            "components": {
                "securitySchemes": {
                    "session": {
                        "type": "apiKey",
                        "in": "cookie",
                        "name": "webscan_workspace_session",
                        "description": "Unsafe methods require X-CSRFToken.",
                    }
                },
                "schemas": {
                    "Error": {
                        "type": "object",
                        "required": ["error"],
                        "properties": {
                            "error": {
                                "type": "object",
                                "required": ["status", "message", "details"],
                                "properties": {"status": INTEGER, "message": TEXT, "details": {}},
                            },
                        },
                    }
                },
            },
        }
    )
