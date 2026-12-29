# pyapiauth — Claude Code instructions

A public Python library, not a server. There is no entry point; it ships to
PyPI and is imported by Python web APIs whose users log in through an OIDC
provider. pyclilogin is the command-line client those users log in with.

Its users are strangers, who know it only through what it ships. Treat the
public API, the README and the docstrings as the product. A change that suits
one known consumer is not right for that reason alone.

It is the Python sibling of goapiauth and keeps its contract: the checks and
their order, the client prefixes, held keys that outlive an outage, and an
opaque refusal. A behavior changed here is checked against goapiauth first.

## Layout

| Path | Holds |
| --- | --- |
| `errors.py` | `AuthError`, `Rejected` and `IssuerUnreachable` |
| `verifier.py` | `Verifier`, `LazyVerifier`, `HeldKeys`, `Caller`, `PERSON`, discovery and the client prefixes |
| `fastapi_dependencies.py` | The FastAPI dependencies admitting a bearer token |
| `fastapi_token_or_session.py` | `token_or_session`, admitting a bearer token or a pybrowserlogin session. The only module importing pybrowserlogin |

## Constraints that must not regress

- **The type check runs first.** An id_token from the same issuer is signed by
  the same key and would pass every later check.
  `test_an_expired_id_token_is_rejected_as_the_wrong_type` holds the order.
- **The client id decides person or service, never the presence of `sub`.**
- **An empty service prefix refuses every service token.** Every string has
  the empty prefix, so an unguarded check reads every client as a service.
  `test_an_api_naming_no_service_prefix_refuses_every_service_token` fails
  without the guard.
- **Held keys verify through an outage.** A failed re-read never discards
  them. `TestTheHeldKeys` holds that and the one-read-per-gap bound under
  forged tokens.
- **A refusal is opaque to the caller and specific in the log.** The
  dependencies answer one sentence per refusal, and log the check that failed.
- **A request carrying a bearer token is judged on it alone.** A bad token
  beside a good session cookie is refused, so a junk token cannot ride a
  stolen cookie.
  `test_a_bearer_is_judged_alone_and_a_cookie_without_the_csrf_header_is_refused`
  holds it.
- **Every request to the issuer goes through `read_issuer_json`.** Discovery
  and the key reads share it, so the timeout, the user agent and the refusal
  to follow a redirect are set in one place. Ruff's `banned-api` in
  `pyproject.toml` refuses httpx2 outside `verifier.py` and the test that
  serves the issuer, and refuses PyJWT's own key fetching everywhere.
- **An unreachable issuer is a 503, never a 401.** A login cannot fix a network
  fault.
- **FastAPI stays confined to the two `fastapi_*` modules,** installed through
  the `fastapi` extra, so an API on another framework never installs it.
  pybrowserlogin stays confined to `fastapi_token_or_session.py`, under the
  `browserlogin` extra. An API importing `fastapi_dependencies` with only the
  `fastapi` extra then keeps working.
  `test_an_api_installing_only_the_fastapi_extra_imports_the_bearer_dependencies`
  fails on an import of pybrowserlogin there.
- **The floor is Python 3.11.** CI tests it.

## Where it differs from goapiauth

goapiauth's refusal body is `{"error", "message", "code"}`, and its clients
branch on the code. FastAPI answers an `HTTPException` as `{"detail": ...}`,
and the Python clients of these APIs read `detail`, so the dependencies keep
FastAPI's shape. goapiauth answers a stale held key's token without waiting on
the re-read. `HeldKeys` re-reads first, holding a lock, and falls back to the
held keys where the read fails.

goapiauth's `tokenorsession.Require` is middleware over the whole mux, so it
takes the public paths the login routes sit on. `token_or_session` is a
dependency, attached to the routes it guards, so the login routes simply sit
outside it. Its `admit` stands in for goapiauth's `LimitServices` and
`RequireGroup`, which wrap the handler after the identity is set.
