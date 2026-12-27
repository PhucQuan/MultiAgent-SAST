"""Driver: the attacker controls the session id in the pgAdmin cookie (the digest is only checked after loading)."""
from standalone import load

session = load("web/pgadmin/utils/session.py")


def view(value):
    store = session.FileBackedSessionManager.__new__(session.FileBackedSessionManager)
    store.path, store.skip_paths = "/var/lib/pgadmin/sessions", []
    return store.get(value, "digest")
