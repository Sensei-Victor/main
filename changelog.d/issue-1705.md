### Fixed
- The webhook dispatcher thread now waits on a `threading.Event` between polls, so `stop()` returns promptly instead of sleeping out the poll interval. Dispatcher loop failures are logged with the exception type and the redacted message from `sanitize_exception`, keeping raw exception text, paths and secret-shaped values out of logs (#1705).
