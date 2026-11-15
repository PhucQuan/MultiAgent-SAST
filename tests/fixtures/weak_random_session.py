import random
import secrets


def unsafe_session(session):
    value = str(random.getrandbits(64))
    session["remember"] = value


def unsafe_cookie(response):
    response.set_cookie("session", str(random.randint(0, 1000)))


def safe_session(session):
    value = secrets.token_urlsafe(32)
    session["remember"] = value


def non_security_random():
    points = {}
    points["roll"] = random.randint(1, 6)
    return points


def overwritten_random(session):
    value = random.getrandbits(64)
    value = secrets.token_urlsafe(32)
    session["remember"] = value


def sliced_random_session(session):
    value = str(random.random())[2:]
    session["remember"] = value


def random_bytes_session(session):
    value = random.randbytes(32).hex()
    session["remember"] = value


def sliced_secure_session(session):
    value = str(secrets.randbelow(2**128))[2:]
    session["remember"] = value


def random_prefix_session(session):
    value = str(random.random())[:8]
    session["remember"] = value


def random_range_session(session):
    value = str(random.random())[1:8]
    session["remember"] = value
