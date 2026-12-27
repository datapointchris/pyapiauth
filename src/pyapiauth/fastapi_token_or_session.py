"""A FastAPI dependency admitting a bearer token or a pybrowserlogin session, installed with the `browserlogin` extra.

goapiauth's `tokenorsession`, as a dependency factory. A command-line client
sends the provider's access token. The API's own page sends the session cookie
pybrowserlogin set, with its CSRF header:

    from fastapi import APIRouter, Depends
    from pyapiauth import LazyVerifier, person_prefix
    from pyapiauth.fastapi_token_or_session import token_or_session

    verifier = LazyVerifier('https://auth.example.com', person_prefix('acme'))
    router = APIRouter(dependencies=[Depends(token_or_session(verifier, sessions, 'acme-web'))])

`sessions` is the API's `pybrowserlogin.Connecting` or `Sessions`, and `acme-web` the client
id its `Config` names. The dependency puts the `Caller` on
`request.state.caller` and returns it.

A request carrying a bearer token is judged on it alone and never reaches the
session, so a caller cannot pair a junk token with a stolen cookie. It is
answered as `caller_dependency` answers it. A request without one is judged on
its session:

- **401** with a `WWW-Authenticate` challenge where it carries no live session.
- **403** where it carries the session cookie without pybrowserlogin's CSRF
  header.
- **503** where the session store cannot be read, because a login cannot fix
  that.

`admit` then decides whether the route answers the caller, and a caller it
refuses is a 403. Each refusal is one sentence, and the log names its reason.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Protocol

from fastapi import HTTPException
from fastapi import Request
from pybrowserlogin import CSRF_HEADER
from pybrowserlogin import Identity
from pybrowserlogin import NoCSRFHeader
from pybrowserlogin import NoSession

from .fastapi_dependencies import UNAUTHORIZED_DETAIL
from .fastapi_dependencies import caller_dependency
from .verifier import PERSON
from .verifier import Caller
from .verifier import bearer_token

log = logging.getLogger(__name__)

CSRF_REFUSED_DETAIL = f'A request carrying the session cookie must send the {CSRF_HEADER} header'
SESSION_STORE_UNAVAILABLE_DETAIL = 'Session store unavailable'
NOT_ADMITTED_DETAIL = 'This route does not answer this caller'


class SessionAuthenticator(Protocol):
    """What `token_or_session` authenticates a browser with, as `pybrowserlogin.Sessions` and `Connecting` do.

    `authenticate` returns the session's identity, or raises `NoSession` or
    `NoCSRFHeader`. Anything else it raises is the session store failing.
    """

    def authenticate(self, request: Request) -> Identity: ...


def token_or_session(verifier, sessions: SessionAuthenticator, web_client_id: str, *, admit: Callable[[Caller], bool] = PERSON):
    """A dependency admitting a caller by its bearer token, or else by its browser session.

    `web_client_id` names the browser login's own client at the provider, and a
    session's `Caller` carries it as its `client_id`. `admit` takes the
    established `Caller` and says whether the route answers it. The default,
    `PERSON`, refuses a service client's token, as `person_dependency` does.
    """
    require_bearer = caller_dependency(verifier)

    def require_token_or_session(request: Request) -> Caller:
        if bearer_token(request.headers.get('Authorization', '')):
            caller = require_bearer(request)
        else:
            caller = session_caller(request, sessions, web_client_id)
            request.state.caller = caller
        if not admit(caller):
            log.info('caller_not_admitted', extra={'path': request.url.path, 'client_id': caller.client_id, 'session': caller.session})
            raise HTTPException(403, NOT_ADMITTED_DETAIL)
        return caller

    return require_token_or_session


def session_caller(request, sessions, web_client_id):
    """The caller the request's session establishes, or the `HTTPException` its absence or the store's failure answers."""
    try:
        identity = sessions.authenticate(request)
    except NoSession as error:
        log.info('missing_token', extra={'path': request.url.path, 'error': str(error)})
        raise HTTPException(401, UNAUTHORIZED_DETAIL, {'WWW-Authenticate': 'Bearer'}) from None
    except NoCSRFHeader as error:
        log.warning('missing_csrf_header', extra={'path': request.url.path, 'error': str(error)})
        raise HTTPException(403, CSRF_REFUSED_DETAIL) from None
    except Exception as error:
        # Anything else is unexpected, from a locked store to a bug in it, so the traceback goes with it.
        log.exception('session_store_unavailable', extra={'path': request.url.path, 'error': repr(error)})
        raise HTTPException(503, SESSION_STORE_UNAVAILABLE_DETAIL) from None
    return Caller.of_session(identity, client_id=web_client_id)
