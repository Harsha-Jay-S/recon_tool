"""Retry policy for the single configured loopback HTTP endpoint."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from random import uniform
from time import sleep


class LoopbackError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def retry_delay(attempt, header):
    delay = 0.25 * 2 ** attempt + uniform(0, 0.1)
    if not header:
        return delay
    try:
        seconds = int(header)
    except (TypeError, ValueError):
        try:
            seconds = (parsedate_to_datetime(header) - datetime.now(timezone.utc)).total_seconds()
        except (TypeError, ValueError, OverflowError):
            return delay
    return max(delay, seconds)


def health_status(port, connection_factory, *, retries):
    for attempt in range(retries + 1):
        connection = connection_factory("127.0.0.1", port, timeout=3)
        retry_after = None
        try:
            connection.request("GET", "/")
            # http.client bounds header lines and count. No response body is read.
            with connection.getresponse() as response:
                status = response.status
                if 200 <= status < 300:
                    return status
                if status not in (429, 503):
                    raise LoopbackError("HTTP_STATUS", f"loopback health check returned HTTP {status}")
                if attempt < retries:
                    retry_after = response.getheader("Retry-After")
                failure = LoopbackError("HTTP_THROTTLED", f"loopback health check throttled (HTTP {status})")
        except TimeoutError as exc:
            failure = LoopbackError("NETWORK_TIMEOUT", f"loopback health check failed ({type(exc).__name__})")
        except (OSError, HTTPException) as exc:
            raise LoopbackError(
                "LOOPBACK_UNREACHABLE",
                f"loopback health check failed ({type(exc).__name__}); check the local port and service",
            ) from exc
        finally:
            connection.close()
        if attempt == retries:
            raise failure
        delay = retry_delay(attempt, retry_after)
        if delay > 5:
            raise LoopbackError(failure.code, f"{failure}; Retry-After exceeds 5 seconds, retry later")
        sleep(delay)
