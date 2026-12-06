from django.core.exceptions import PermissionDenied


def key_access(user):
    # Existing staff accounts retain their existing access. Scoped accounts always have a grant row.
    if user.is_active and user.is_staff and not user.is_superuser:
        return getattr(user, "key_access", None)
    return None


class KeyAccessMiddleware:
    routes = {
        "local_users": "local",
        "remote_users": "remote",
        "reveal_local_psk": "reveal_local",
        "reveal_remote_psk": "reveal_remote",
        "reset_local_psk": "reset_local",
        "reset_remote_psk": "reset_remote",
    }

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view, args, kwargs):
        access = key_access(request.user)
        request.key_access = access
        if access is None:
            return
        route = request.resolver_match.url_name
        if route in {"dashboard", "login", "logout", "health", "psk_delivery_retrieve"}:
            return
        permission = self.routes.get(route)
        if not permission or not getattr(access, permission):
            raise PermissionDenied
