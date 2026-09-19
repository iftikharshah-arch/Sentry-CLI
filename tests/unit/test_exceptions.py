from app.core.exceptions import (
    AppException,
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    DatabaseError,
    NotFoundError,
    RateLimitError,
    ValidationAppException,
)


class TestExceptionHierarchy:
    def test_all_specific_exceptions_are_app_exceptions(self):
        for exc_cls in (
            ValidationAppException,
            AuthenticationError,
            AuthorizationError,
            NotFoundError,
            ConflictError,
            DatabaseError,
            RateLimitError,
        ):
            assert issubclass(exc_cls, AppException)

    def test_default_message_used_when_none_provided(self):
        exc = NotFoundError()
        assert exc.message == "The requested resource was not found."
        assert exc.status_code == 404
        # Uppercase per API_CONTRACTS.md section 5's exact example
        # ("VALIDATION_ERROR") -- this was lowercase until a code
        # review caught the mismatch against the approved contract.
        assert exc.error_code == "NOT_FOUND"

    def test_custom_message_overrides_default(self):
        exc = NotFoundError("Scan 42 was not found.")
        assert exc.message == "Scan 42 was not found."

    def test_details_default_to_empty_list(self):
        """
        `details` is a LIST of {field, issue} dicts per
        API_CONTRACTS.md section 5, not a bare dict -- this test used
        to assert `== {}`, matching the pre-fix (contract-incorrect)
        behavior.
        """
        exc = ValidationAppException()
        assert exc.details == []

    def test_details_are_preserved(self):
        details = [{"field": "target", "issue": "invalid"}]
        exc = ValidationAppException(details=details)
        assert exc.details == details

    def test_status_codes_are_distinct_and_correct(self):
        assert AuthenticationError().status_code == 401
        assert AuthorizationError().status_code == 403
        assert NotFoundError().status_code == 404
        assert ConflictError().status_code == 409
        assert RateLimitError().status_code == 429
        assert DatabaseError().status_code == 500

    def test_all_error_codes_are_uppercase(self):
        """
        Regression guard for the exact bug class Claude A's review
        caught: every error_code must be SCREAMING_SNAKE_CASE per
        API_CONTRACTS.md section 5, never lowercase.
        """
        for exc_cls in (
            ValidationAppException, AuthenticationError, AuthorizationError,
            NotFoundError, ConflictError, DatabaseError, RateLimitError,
        ):
            code = exc_cls().error_code
            assert code == code.upper(), f"{exc_cls.__name__}.error_code '{code}' is not uppercase"
