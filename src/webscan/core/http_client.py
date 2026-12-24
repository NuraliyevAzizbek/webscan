
import logging
from io import BytesIO
from time import monotonic, sleep
from urllib.parse import urlsplit, urljoin

import requests

from requests.auth import AuthBase

from webscan import __version__
from webscan.utils.url_validator import http_origin, normalize_url


logger = logging.getLogger(__name__)


class DeadlineExceeded(requests.exceptions.Timeout):
    """The cooperative assessment budget expired."""


class ResponseTooLarge(requests.RequestException):
    """The response body exceeded the configured read limit."""


class _AnonymousAuth(AuthBase):
    """Suppress Requests' implicit netrc login while retaining proxy and CA settings."""

    def __call__(self, request: requests.PreparedRequest) -> requests.PreparedRequest:
        return request


class _ManualRedirectSession(requests.Session):
    def get_redirect_target(self, resp: requests.Response) -> None:
        # Requests can consume a redirect body while preparing Response.next.
        # HTTPClient handles redirects and response limits itself.
        return None


class HTTPClient:
    """Fetch bounded HTTP responses using a session scoped to one assessment."""

    REDIRECT_CODES = {301, 302, 303, 307, 308}

    def __init__(
        self,
        timeout: float = 10.0,
        max_redirects: int = 5,
        max_response_size: int = 5 * 1024 * 1024,
        connect_retries: int = 0,
        request_interval: float = 0.0,
        deadline_at: float | None = None,
    ) -> None:
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.max_response_size = max_response_size
        self.connect_retries = connect_retries
        self.request_interval = request_interval
        self.deadline_at = deadline_at
        self._last_request: float | None = None

        self.session = _ManualRedirectSession()
        self.session.auth = _AnonymousAuth()

        self.session.headers.update({
            "User-Agent": f"WebScan/{__version__}",
            "Accept": "*/*"
        })

    def _remaining(self) -> float:
        if self.deadline_at is None:
            return self.timeout
        remaining = self.deadline_at - monotonic()
        if remaining <= 0:
            raise DeadlineExceeded("Assessment deadline exhausted.")
        return remaining

    def _send(self, method: str, url: str) -> requests.Response:
        retries = self.connect_retries if method.upper() in {"GET", "HEAD"} else 0
        for retry in range(retries + 1):
            if self._last_request is not None and self.request_interval:
                delay = self.request_interval - (monotonic() - self._last_request)
                if delay > 0:
                    sleep(min(delay, self._remaining()) if self.deadline_at is not None else delay)
            self._last_request = monotonic()
            logger.debug("Sending HTTP request: %s", method)
            try:
                return self.session.request(
                    method=method, url=url, timeout=min(self.timeout, self._remaining()),
                    allow_redirects=False, verify=True, stream=True,
                )
            except requests.exceptions.ConnectTimeout:
                if retry == retries:
                    raise
                logger.warning("Connection timed out. Retrying HTTP request (%d/%d).", retry + 1, retries)
                delay = 0.25 * (2 ** retry)
                sleep(min(delay, self._remaining()) if self.deadline_at is not None else delay)
        raise AssertionError("HTTP request loop exhausted.")

    def request(
        self,
        method: str,
        url: str,
        follow_redirects: bool = False
    ) -> requests.Response:

        current_url = normalize_url(url)
        original_origin = http_origin(current_url)
        history = []

        for attempt in range(self.max_redirects + 1):

            response = self._send(method, current_url)

            try:
                self._remaining()
                location = response.headers.get("Location")

                is_redirect = (
                    response.status_code in self.REDIRECT_CODES
                    and location
                )

                if follow_redirects and is_redirect:

                    try:
                        next_url = urljoin(current_url, location)
                        if urlsplit(next_url).scheme not in {"http", "https"}:
                            raise ValueError("Unsupported redirect scheme.")
                        next_url = normalize_url(next_url)
                        next_origin = http_origin(next_url)
                    except ValueError as error:
                        raise requests.exceptions.InvalidURL(
                            "Invalid redirect URL.", response=response
                        ) from error

                    if next_origin != original_origin:
                        logger.warning(
                            "Cross-origin redirect blocked."
                        )

                    elif attempt >= self.max_redirects:
                        raise requests.TooManyRedirects(
                            "Maximum redirects exceeded."
                        )

                    else:
                        response._content = b""
                        history.append(response)
                        current_url = next_url
                        continue

                if method.upper() == "HEAD":
                    response._content = b""

                else:
                    body = BytesIO()
                    total_size = 0

                    for chunk in response.iter_content(
                        chunk_size=8192
                    ):
                        self._remaining()
                        if not chunk:
                            continue

                        total_size += len(chunk)

                        if total_size > self.max_response_size:
                            raise ResponseTooLarge(
                                "Response exceeds configured size limit."
                            )

                        body.write(chunk)

                    self._remaining()
                    response._content = body.getvalue()

                response._content_consumed = True
                response.history = history

                return response

            finally:
                response.close()

        raise requests.TooManyRedirects(
            "Maximum redirects exceeded."
        )

    def get(
        self,
        url: str,
        follow_redirects: bool = False
    ) -> requests.Response:

        return self.request(
            "GET",
            url,
            follow_redirects
        )

    def head(
        self,
        url: str,
        follow_redirects: bool = False
    ) -> requests.Response:

        return self.request(
            "HEAD",
            url,
            follow_redirects
        )

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> "HTTPClient":
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
