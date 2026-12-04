from requests.exceptions import HTTPError, Timeout


def retry_read_once(operation):
    """Retry one transient failure for an explicitly read-only request."""
    try:
        return operation()
    except Timeout:
        return operation()
    except HTTPError as error:
        if error.response is None or error.response.status_code not in {502, 503, 504}:
            raise
        return operation()
