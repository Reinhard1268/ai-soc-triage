#api/middleware/logging_middleware.py
import time
import json
import logging
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logger = logging.getLogger("soc_triage.access")


class LoggingMiddleware(BaseHTTPMiddleware):
    """Structured JSON request/response logging middleware.
    Logs every request with method, path, status, duration, and alert ID.
    Warns on slow requests exceeding 10 seconds.
    """

    SLOW_REQUEST_THRESHOLD_SECONDS = 10.0

    async def dispatch(self, request: Request, call_next) -> Response:
        start = time.time()

        # Extract alert ID from request body if present (for triage requests)
        alert_id = None
        if request.method == "POST" and "/triage" in request.url.path:
            try:
                body = await request.body()
                data = json.loads(body)
                alert_id = data.get("id") if isinstance(data, dict) else None
                # Re-inject body for downstream processing
                request._body = body
            except Exception:
                pass

        response = await call_next(request)
        elapsed = round(time.time() - start, 3)

        log_entry = {
            "method": request.method,
            "path": request.url.path,
            "query": str(request.url.query),
            "status": response.status_code,
            "duration_seconds": elapsed,
            "client_ip": request.client.host if request.client else "unknown",
            "alert_id": alert_id,
        }

        if elapsed >= self.SLOW_REQUEST_THRESHOLD_SECONDS:
            log_entry["warning"] = "SLOW_REQUEST"
            logger.warning(json.dumps(log_entry))
        elif response.status_code >= 500:
            logger.error(json.dumps(log_entry))
        elif response.status_code >= 400:
            logger.warning(json.dumps(log_entry))
        else:
            logger.info(json.dumps(log_entry))

        return response
