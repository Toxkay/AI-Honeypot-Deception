"""Error codes from the Backend contract (section 5)."""

# code -> (HTTP status, retryable)
ERRORS = {
    "pool_empty": (503, True),
    "allocate_failed": (502, True),
    "not_found": (404, False),
    "path_invalid": (422, False),
    "path_exists": (409, False),
    "inject_failed": (502, True),
    "destroy_failed": (500, True),
    "list_failed": (502, True),
    "backend_unavailable": (503, True),
}


class BackendError(Exception):
    def __init__(self, code: str, message: str = ""):
        if code not in ERRORS:
            raise ValueError(f"unknown error code: {code}")
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.http_status, self.retryable = ERRORS[code]

    def body(self) -> dict:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "retryable": self.retryable,
            }
        }
