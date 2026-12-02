# imports
import datetime
import uvicorn

from fastapi import FastAPI, HTTPException
from fastapi.templating import Jinja2Templates
from fastapi.responses import RedirectResponse

from starlette.middleware.sessions import SessionMiddleware
from starlette.requests import Request

from dotenv import load_dotenv
from authlib.integrations.starlette_client import OAuth
from starlette.config import Config

                                                    ##### OAUTH + APPLICATION SETUP #####

# create FastAPI application and read configurations from .env file
# attach Authlib to the FastAPI app and register Stanford Login as the IdP (identity provider)
# desired scopes:
# openid, profile, email, eduperson_entitlement (user's workgroup memberships)
# enable PKCE (s256 -- client transforms a code_verifier into a code_challenge using SHA-256 hash followed by
# Base64-URL encoding)

app = FastAPI()
config = Config('.env')

templates = Jinja2Templates(directory="templates")

oauth = OAuth(config)
oauth.register(
    name='stanford',
    server_metadata_url='https://login.stanford.edu/.well-known/openid-configuration',
    client_kwargs={
        'scope': 'openid profile email eduperson_entitlement',
        'code_challenge_method': 'S256',
    },
)

########################################################################################################################

                                                        ##### BEFORE REQUEST LOGIC #####

# check the user is logged in before every incoming request

# "http" = run this function for connections whose scope type is http
# call_next passes the request along the chain
# this check_logged_in needs to be registered first so it runs last
# request: check session cookie, check logged in, route
@app.middleware("http")
async def check_logged_in(request: Request, call_next):

    # each new request from the browser has its own request.session dictionary object
    session = request.session

    # use request.state as a data container for checking if the user is logged in
    # set variables as if the user is not logged in
    request.state.is_logged_in = False
    request.state.name = None
    request.state.email= None
    request.state.sunetid = None

    # check for expiration time in the session
    # if there is no time, end the session -- an invalid or non-existent session cookie means request.session
    # will be empty
    if 'user_expires' not in request.session:
        return await call_next(request)

    # convert epoch time from session into datetime object
    user_expires_datetime = datetime.datetime.fromtimestamp(
        request.session['user_expires'],
        datetime.timezone.utc,
    )
    now_datetime = datetime.datetime.now(datetime.timezone.utc)
    if now_datetime > user_expires_datetime:
        # login expired - clear the session dictionary so user has to log in again
        request.session.clear()
        return await call_next(request)

    # check all session information is present
    if (('name' not in request.session)
            or ('email' not in request.session)
            or ('sunetid' not in request.session)
    ):
        request.session.clear()
        return await call_next(request)

    # copy info from session to state
    request.state.name = session['name']
    request.state.email = session['email']
    request.state.sunetid = session['sunetid']
    request.state.is_logged_in = True

    return await call_next(request)


# Starlette middleware that gives each request a request.session
# SessionMiddleware performs a signature check to ensure nothing in the session cookie was modified
# if they don't match, the cookie is discarded and an empty request.session is returned
# SessionMiddleware needs to be registered last so it runs first (outermost layer)
app.add_middleware(SessionMiddleware, secret_key=config("SECRET_KEY"))

########################################################################################################################

                                                        ##### MAIN PAGE + LOG IN/OUT + AUTH ROUTES #####

# landing page
@app.get('/')
def main_page(request: Request):
    # logic for showing login vs actual landing page content is in the HTML file
    return templates.TemplateResponse(request, "index.html", {"state": request.state})

# login start
# send user to OAuth Authorization Server
@app.get('/login')
async def page_login_redirect(request: Request):

    # redirect URI -- where should the auth server send the user to finish the login?
    # must be registered in SPDB bas a redirect URI
    redirect_uri = request.url_for("page_login_process")

    # Authlib will do the following:
    # generate a nonce to use in the state parameter for OAuth Authorization Flow's state
        # protects against login CSRF - is the incoming login response the one initially requested?
    # generate a nonce to use as the OIDC nonce
        # protects against ID token replay -- is the ID token the client application received for
        # the same login initiated?
    # generate a nonce to use for PKCE (code verifier)
        # protection for if an auth code is stolen -- ensure the client application redeeming the
        # auth code is the one that started the login process
        # the code_verifier is hashed (S256) and sent to the Auth Server
    # store all nonces in the request session (request.session), which is sent to the user's browser
    # get the Authorization Endpoint URL from Stanford Login's server metadata
    # build a redirect URL using the Authorization Endpoint URL and the state.
    # redirects the user
    return await oauth.stanford.authorize_redirect(request, redirect_uri)

# login end
# user gets sent here from the Authorization Server to redeem an Authorization Code ('code') for an access token
# upon successful authentication, the user is redirected to the callback (redirect URI) with an authorization code and
# state
@app.get('/auth')
async def page_login_process(request: Request):

    # exchange auth code for access token
    # Authlib is:
    # pulling the state from the request session and checking that it matches the state from the query string
    # getting the token endpoint URL from Stanford Login's server metadata
    # pulling the code_challenge from the request session
    # Calling out to the token endpoint, exchanging the auth code and code_challenge for an OAuth Access Token and
    # an OIDC ID Token
    # check if token is not None and no exceptions are thrown -- is return the proper code? i think the
    try:
        token = await oauth.stanford.authorize_access_token(request)
        if not token:
            return RedirectResponse(str(request.url_for("main_page")))
    except Exception as e:
        # if this were actually an application, I'd display this as an error with a link to return the main page. for
        # now i'll redirect to the main page automatically
        print('Exception occurred due to {}'.format(e))
        return RedirectResponse(str(request.url_for("main_page")))

    # `token` is a dict, containing the following keys:
    # * access_token: The OAuth Access Token.
    # * expires_at: The epoch time at which the Access Token expires.
    # * expires_in: The number of seconds, from the time the Access Token was
    #   issued, before it expires.
    # * scope: The list of scopes attached to the Access Token.
    # * token_type: How this token should be used.  "Bearer" means to pass the
    #   token as a Bearer token in an HTTP request header.
    # * id_token: The encoded OIDC ID Token, in a digitally-signed form.
    #   The signing key is contained in Stanford Login's server metadata.


    # After verifying the ID Token's signature and decoding it, Authlib does
    # the following checks:
    # * The nonce (the `nonce` claim) matches the OIDC nonce that Authlib
    #   generated inside `page_login_redirect()`.
    # * The issuer (the `iss` claim) matches the issuer from the
    #   OIDC Metadata.
    # * The audience (the `aud` claim) contains our OAuth Client ID.
    # * The Access Token hash (the `at_hash` claim) is correct for the Access
    #   Token.
    # * The current time is later than the "Issued At" (`iat`) claim, and
    #   earlier than the "Expires At" (`exp`) claim.
    # If any of those checks fail, `token['userinfo']` will be missing or an
    # exception will be raised.

    # Authlib creates `token['userinfo']` as a dict, with one key per OIDC
    # claim.  Here are some claims to expect:
    # * iss: The URL of the Authorization Server.
    # * sub: A unique ID for the authenticating user.  Since we chose "subject
    #   type 'pairwise'" with the SPDB, this user's unique ID is unique to us;
    #   other OAuth clients will see a different unique ID for the same user.
    # * aud: The OAuth Client IDs that are allowed to rely on this ID Token.
    #   In this case, it should only contain our OAuth Client ID.
    # * auth_time: An epoch time, showing when the user last authenticated.
    # * iat: The epoch time at which the ID Token was issued.
    # * exp: The epoch time at which the ID Token expires.  This is often time
    #   when the Access Token expires.
    # * at_hash: A hash of the Access Token.  Used to 'bind' the ID Token and
    #   Access Token.
    # Other keys (claims) might be included, depending on what the Authorization
    # Server included in the ID Token.

    # get user info, now that we have our access token
    # Stanford Login requires you to call the Userinfo endpoint to get information about the user
    # the Userinfo endpoint URL comes from the Stanford Logins' server metadata
    userinfo = await oauth.stanford.userinfo(token=token)
    # store information in request session

    # expiration time -- examine access token and ID token expiration times -- use the one that expires first
    request.session['user_expires'] = min(
        token['expires_at'],
        token['userinfo']['exp'],
    )

    # user's name, email, SUNetID, and workgroup memberships
    request.session['name'] = userinfo['name']
    request.session['workgroups'] = userinfo['eduPersonEntitlement']
    request.session['email'] = userinfo['email']
    request.session['sunetid'] = userinfo['preferred_username']

    # send user back to main page
    return RedirectResponse(str(request.url_for("main_page")))

##### USERS MUST BE LOGGED IN TO ACCESS THESE PAGES/ROUTES #####

# multiply
@app.get('/multiply')
def page_multiply_get(request: Request):

    # send user to login page if they aren't logged in
    if not request.state['is_logged_in']:
        return RedirectResponse(str(request.url_for("page_login_redirect")))

    return templates.TemplateResponse(request, "multiply.html", {"showing_result": False})

# log out the user by clearing the user's request session, removing our data and Authlib data
@app.get('/logout')
def page_logout(request: Request):

    # send user back to main page if they aren't logged in
    if not request.state['is_logged_in']:
        return RedirectResponse(str(request.url_for("main_page")))

    # clear the SESSION and send user back to the main page
    request.session.clear()
    return RedirectResponse(str(request.url_for("main_page")))

# multiply form submission
# validates the input is a string, reverses it, and prints the result
@app.post('/multiply')
async def page_multiply_post(request: Request):

    # send user back to main page if they aren't logged in
    if not request.state['is_logged_in']:
        return RedirectResponse(str(request.url_for("main_page")))

    form = await request.form()

    # send a and b to the template
    # c will be the result of the multiplication, or None type object if the inputs could not be parsed
    a: int | str = form['a']
    b: int | str = form['b']
    c: int | None = None

    # check inputs and perform multiplication
    try:
        a = int(a)
        b = int(b)
        c = a * b
    except ValueError:
        pass

    return templates.TemplateResponse(request, "multiply.html", {"showing_result": True, "a": a, "b": b, "c": c})

if __name__ == "__main__":
    uvicorn.run("main:app", host="localhost", port=5000, reload=True)