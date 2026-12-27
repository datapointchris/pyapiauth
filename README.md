# pyapiauth

Verify an OIDC provider's RFC 9068 access tokens inside a Python web API. A CLI
logs in with the device grant, a service with the client-credentials grant, and
each sends the provider's access token as a bearer. pyapiauth checks it against
the issuer's published keys and says who is asking: a person, or a service
client limited to its scopes.

It is the Python sibling of
[goapiauth](https://github.com/datapointchris/goapiauth). Its client-side
counterpart is [pyclilogin](https://github.com/datapointchris/pyclilogin),
which obtains the tokens this package verifies.

## Install

```bash
uv add pyapiauth                   # the verifier
uv add "pyapiauth[fastapi]"        # plus the FastAPI dependencies
uv add "pyapiauth[browserlogin]"   # plus the one admitting a pybrowserlogin session
```

## Starting from scratch

An API for a product called `acme` trusts one issuer and two client prefixes:
`acme-cli-` for each person's machine, and `acme-svc-` for each service.

```python
from fastapi import APIRouter, Depends
from pyapiauth import LazyVerifier, person_prefix, service_prefix
from pyapiauth.fastapi_dependencies import person_dependency, person_or_scoped_service_dependency

verifier = LazyVerifier('https://auth.example.com', person_prefix('acme'), service_prefix=service_prefix('acme'))

people = APIRouter(dependencies=[Depends(person_dependency(verifier))])
readers = APIRouter(dependencies=[Depends(person_or_scoped_service_dependency(verifier, 'acme.read'))])
```

Each dependency puts the verified `Caller` on `request.state.caller`. Without
FastAPI, `verifier.verify(token)` returns the `Caller` or raises.

`LazyVerifier` reads the issuer's discovery document on the first request,
rather than at startup. An issuer that is down then cannot stop the API from
starting, and a failed read is tried again on the next request.

## A page's browser session is admitted through the same dependency

An API whose own page logs in through
[pybrowserlogin](https://github.com/datapointchris/pybrowserlogin) admits the
page's session and each CLI's bearer token through one dependency. The page
logs in as the provider's confidential client `acme-web`.

```python
import contextlib
import threading

from fastapi import APIRouter, Depends, FastAPI
from pybrowserlogin import Config, Connecting
from pybrowserlogin.fastapi_routes import router as login_routes
from pyapiauth.fastapi_token_or_session import token_or_session

login = Connecting(
    Config(
        issuer='https://auth.example.com',
        client_id='acme-web',
        client_secret=secret,
        redirect_url='https://acme.example.com/api/auth/callback',
        store=store,
    )
)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    stop = threading.Event()
    threading.Thread(target=login.run, args=(stop,), daemon=True, name='browser-login').start()
    yield
    stop.set()


app = FastAPI(lifespan=lifespan)
app.include_router(login_routes(login))
api = APIRouter(prefix='/api/v1', dependencies=[Depends(token_or_session(verifier, login, 'acme-web'))])
```

The login routes sit outside the dependency, because a browser reaches them
before it holds a session. Like `LazyVerifier`, `Connecting` reads nothing
when it is built, so the API starts while the provider is down. Its `run`
reads the provider's discovery document in the background, and a session is
judged from the store alone. `Connecting` needs pybrowserlogin 0.2.0 or
newer. `Sessions.new` is admitted the same way, and reads the provider before
it returns.

A request carrying a bearer token is judged on it alone, as
`caller_dependency` judges it. It never reaches the session, so a bad token
beside a good cookie is refused. A junk token then cannot ride a stolen cookie.
A request without a bearer is judged on its session. pybrowserlogin requires
its `X-CSRF` header beside the cookie, which a cross-site page cannot send.

A session's `Caller` is the person who logged in. It carries the session's
subject, its username as `name`, its groups and its scopes. Its `client_id` is
`acme-web`, and `session` is set.

`admit` says which callers the route answers, and the rest get a 403. It takes
the `Caller` and returns whether to answer it. The default, `PERSON`, answers a
person by token or session, and refuses a service client's token. A route that
also answers a service holding a scope passes its own:

```python
token_or_session(verifier, sessions, 'acme-web', admit=lambda caller: not caller.service or 'acme.read' in caller.scopes)
```

## A token passes six checks, in this order

1. The header's `typ` is `at+jwt`.
2. The signature verifies against a key from the issuer's JWKS.
3. `iss` is the issuer the API trusts.
4. `client_id` starts with the person prefix or the service prefix.
5. `exp` is in the future.
6. A person's token carries a `sub`. A service's token carries a non-empty
   `scp`.

The type check comes first because an id_token from the same issuer is signed
by the same key, and would otherwise pass every later step. The prefix decides
whether a token is a person's or a service's, never the absence of `sub`. The
audience claim is not checked, because some providers leave it empty on a
device grant's token. The client prefix keeps another product's tokens out.

A prefix no product name builds is refused when the verifier is built. A bare
`acme` would admit `acmecorp-cli-desk`. An empty service prefix refuses every
service token.

## A refusal tells the caller nothing, and an outage is not a refusal

| Outcome | Exception | FastAPI answer |
| --- | --- | --- |
| No bearer, or one that fails a check | `Rejected` | 401 `Invalid credentials`, with a `WWW-Authenticate` challenge |
| The issuer cannot be read | `IssuerUnreachable` | 503 `Identity provider unavailable` |
| A service on a route no scope of its admits | — | 403 |
| No bearer, and no live session | `NoSession` | 401 `Invalid credentials`, with a `Bearer` challenge |
| The session cookie without the CSRF header | `NoCSRFHeader` | 403 |
| The session store cannot be read | the store's own | 503 `Session store unavailable` |
| A caller `admit` refuses | — | 403 |

The last four are `token_or_session`'s. A caller probing with forged tokens
learns nothing about which check failed. The reason goes to the
`pyapiauth.fastapi_dependencies` logger, as `bearer_rejected` at WARNING,
`issuer_unreachable` at ERROR, and `bearer_missing` and `service_refused` at
INFO. `token_or_session` logs its own to `pyapiauth.fastapi_token_or_session`:
`missing_token` and `caller_not_admitted` at INFO, `missing_csrf_header` at
WARNING, and `session_store_unavailable` at ERROR. A 503 never sends anyone to
log in again, because a login cannot fix a network fault.

## The keys outlive an outage of the issuer

`HeldKeys` reads the key set once and holds it. A token naming a `kid` no held
key carries reads it again, which finds a key the provider has just rotated in.
Those reads are at least `pyapiauth.verifier.KEY_REREAD_GAP_SECONDS` apart, so
a stream of forged tokens costs the provider one read per gap. Keys older than
`pyapiauth.verifier.KEY_SET_LIFESPAN_SECONDS` are read again too, which bounds
how long a key the provider stopped publishing still verifies. A
read that fails keeps the held keys, so an outage of the issuer is not an
outage of the API. Until the next read succeeds, a token naming a `kid` no
held key carries is refused as `IssuerUnreachable`, a 503. Its key may be one
the provider rotated in during the outage, and a login cannot fix that.

## What it deliberately does not do

It does not issue, refresh or store tokens; pyclilogin does that on the client.
It does not log a browser in or keep its session; pybrowserlogin does that.
It verifies RS256 alone, and does not introspect opaque tokens.
