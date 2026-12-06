"""The exit-code contract (PHASE4_CLI_DESIGN.md, 4.1). Scripts and CI depend on these numbers: never renumber."""
OK = 0
FINDINGS = 1          # findings at or above --fail-on, or a verification that is still reproducible
USAGE = 2             # click's own usage errors also exit 2
AUTH = 3              # not signed in, or the token expired and could not be refreshed
DENIED = 4            # the server's policy refused (role, scope, tier, entitlement, consent)
SERVER = 5            # server or network error
TIMEOUT = 6           # gave up waiting; the operation continues on the server
CONSENT = 7           # the project has not consented to the upload this scope needs
INCONCLUSIVE = 8      # verification could not decide


class CliError(Exception):
    """An error the CLI reports in one line and exits with `code`."""

    def __init__(self, message: str, code: int = SERVER, request_id: str = ""):
        super().__init__(message)
        self.message, self.code, self.request_id = message, code, request_id
