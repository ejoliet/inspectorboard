"""Errors carrying the exit codes documented in README "Error handling"."""


class InspectorboardError(Exception):
    exit_code = 1


class UsageError(InspectorboardError):
    exit_code = 2


class RegionUnsetError(UsageError):
    def __init__(self) -> None:
        super().__init__("No region resolved. Pass --region or set AWS_REGION.")


class NoCredentialsError(InspectorboardError):
    exit_code = 3

    def __init__(self, profile: str | None = None) -> None:
        hint = f"aws sso login --profile {profile}" if profile else "aws sso login"
        super().__init__(f"No AWS credentials in the default chain. Try: {hint}")


class InspectorNotEnabledError(InspectorboardError):
    exit_code = 4

    def __init__(self, status: str) -> None:
        super().__init__(
            f"Amazon Inspector EC2 scanning is not enabled for this account (status: {status}). "
            "No report was written."
        )


class AccessDeniedError(InspectorboardError):
    exit_code = 5

    def __init__(self, action: str) -> None:
        self.action = action
        super().__init__(f"Access denied for {action}.")
