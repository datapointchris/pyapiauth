"""What token_or_session answers: a bearer judged alone, or else the session, against stand-ins for the verifier and the sessions."""

from __future__ import annotations

import sqlite3
import subprocess
import sys

import pytest
from fastapi import Depends
from fastapi import FastAPI
from fastapi import Request
from fastapi.testclient import TestClient
from pybrowserlogin import CSRF_HEADER
from pybrowserlogin import CSRF_HEADER_VALUE
from pybrowserlogin import Identity
from pybrowserlogin import NoCSRFHeader
from pybrowserlogin import NoSession

from pyapiauth import Caller
from pyapiauth import Rejected
from pyapiauth.fastapi_token_or_session import token_or_session

PERSON_CALLER = Caller(subject='a-user', client_id='acme-cli-laptop', name='chris')
SERVICE_CALLER = Caller(subject='', client_id='acme-svc-scheduler', scopes=frozenset({'acme.read'}), service=True)
SESSION_COOKIE = {'Cookie': 'session=secret'}
CSRF = {CSRF_HEADER: CSRF_HEADER_VALUE}


class NamedTokens:
    """Each token string names its outcome."""

    def verify(self, token):
        match token:
            case 'person':
                return PERSON_CALLER
            case 'service':
                return SERVICE_CALLER
        raise Rejected('signature: forged')


class Sessions:
    """pybrowserlogin's `Sessions.authenticate`: a cookie needs the CSRF header, and the store can be down."""

    def __init__(self):
        self.store_down = False
        self.asked = 0

    def authenticate(self, request):
        self.asked += 1
        if not request.cookies.get('session'):
            raise NoSession('the request carries no session cookie')
        if request.headers.get(CSRF_HEADER) != CSRF_HEADER_VALUE:
            raise NoCSRFHeader('the request carries the session cookie without the header')
        if self.store_down:
            raise sqlite3.OperationalError('database is locked')
        return Identity(subject='a-user', username='chris', groups=('admin',), scopes=('openid', 'acme.write'))


@pytest.fixture
def sessions():
    return Sessions()


@pytest.fixture
def client(sessions):
    app = FastAPI()

    @app.get('/api', dependencies=[Depends(token_or_session(NamedTokens(), sessions, 'acme-web'))])
    def whoami(request: Request):
        caller = request.state.caller
        return {
            'who': caller.who,
            'client_id': caller.client_id,
            'session': caller.session,
            'groups': sorted(caller.groups),
            'scopes': sorted(caller.scopes),
        }

    return TestClient(app)


def bearer(token):
    return {'Authorization': f'Bearer {token}'}


@pytest.mark.parametrize(
    ('headers', 'status'),
    [
        ({**bearer('person'), **SESSION_COOKIE, **CSRF}, 200),
        ({**bearer('forged'), **SESSION_COOKIE, **CSRF}, 401),
        ({**bearer('service'), **SESSION_COOKIE, **CSRF}, 403),
        (SESSION_COOKIE, 403),
    ],
    ids=['a good bearer', 'a bad bearer with a good cookie', 'a service bearer where admit is PERSON', 'a cookie without the header'],
)
def test_a_bearer_is_judged_alone_and_a_cookie_without_the_csrf_header_is_refused(client, sessions, headers, status):
    response = client.get('/api', headers=headers)
    assert response.status_code == status
    if status == 200:
        assert response.json()['client_id'] == 'acme-cli-laptop'
    assert sessions.asked == (0 if 'Authorization' in headers else 1)


def test_a_session_is_the_person_on_the_web_client_and_an_outage_is_not_a_refusal(client, sessions):
    assert client.get('/api', headers={**SESSION_COOKIE, **CSRF}).json() == {
        'who': 'chris',
        'client_id': 'acme-web',
        'session': True,
        'groups': ['admin'],
        'scopes': ['acme.write', 'openid'],
    }

    unauthenticated = client.get('/api')
    assert (unauthenticated.status_code, unauthenticated.headers['WWW-Authenticate']) == (401, 'Bearer')

    sessions.store_down = True
    assert client.get('/api', headers={**SESSION_COOKIE, **CSRF}).status_code == 503


def test_an_api_installing_only_the_fastapi_extra_imports_the_bearer_dependencies():
    """An API on `pyapiauth[fastapi]` has no pybrowserlogin, so `fastapi_dependencies` must import without it."""
    blocked = "import sys; sys.modules['pybrowserlogin'] = None; import pyapiauth.fastapi_dependencies"
    imported = subprocess.run([sys.executable, '-c', blocked], capture_output=True, text=True)
    assert imported.returncode == 0, imported.stderr
