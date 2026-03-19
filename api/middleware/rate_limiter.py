#api/middleware/rate_limiter.py
import time
import logging
from collections import defaultdict
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

logger = logging.getLogger(__name__)

# IPs that bypass rate limiting (internal services)
WHITELIST = {"127.0.0.1", "::1", "localhost"}
MAX_REQUESTS_PER_MINUTE = 100
MAX_CONCURRENT_TRIAGE = 10


class RateLimiterMiddleware(BaseHTTPMiddleware):
    """Per-IP rate limiting: 100 requests/minute, max 10 concurrent triage requests.
    Returns HTTP 429 with Retry-After header when limits are exceeded.
    """

    def __init__(self, app):
        super().__init__(app)
        # {ip: [timestamps]}
        self._request_log: dict = defaultdict(list)
        self._concurrent_triage = 0

    def _clean_old_requests(self, ip: str):
        cutoff = time.time() - 60.0
        self._request_log[ip] = [t for t in self._request_log[ip] if t > cutoff]

    async def dispatch(self, request: Request, call_next):
        client_ip = request.client.host if request.client else "unknown"

        # Whitelist internal IPs
        if client_ip in WHITELIST:
            return await call_next(request)

        # Per-IP rate limit
        self._clean_old_requests(client_ip)
        request_count = len(self._request_log[client_ip])

        if request_count >= MAX_REQUESTS_PER_MINUTE:
            logger.warning(f"Rate limit exceeded for {client_ip}: {request_count} req/min")
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Max 100 requests per minute."},
                headers={"Retry-After": "60"},
            )

        # Concurrent triage limit
        is_triage = "/triage" in request.url.path and request.method == "POST"
        if is_triage:
            if self._concurrent_triage >= MAX_CONCURRENT_TRIAGE:
                logger.warning(
                    f"Concurrent triage limit reached ({self._concurrent_triage}). "
                    f"Request from {client_ip} queued."
                )
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": f"Max {MAX_CONCURRENT_TRIAGE} concurrent triage requests. Retry shortly."
                    },
                    headers={"Retry-After": "5"},
                )
            self._concurrent_triage += 1

        self._request_log[client_ip].append(time.time())

        try:
            response = await call_next(request)
        finally:
            if is_triage:
                self._concurrent_triage -= 1

        return response
