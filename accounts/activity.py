from .models import OperatorActivity


def record_activity(operator, action, subject, *, detail="", administrator_only=False, status="succeeded"):
    """Record an explicit operation summary. Callers supply no credential or request data."""
    OperatorActivity.objects.create(
        operator=operator, action=action, subject=subject, detail=detail, administrator_only=administrator_only, status=status,
    )
