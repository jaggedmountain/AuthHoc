#!/usr/bin/env python3
"""Generate suite-config.json: the suite's view of AuthHoc, plus the browser steps that make runs unattended.

    python3 deploy/conformance/make-config.py

The suite's headless browser (HtmlUnit, in its server container) follows these steps. A `browser` block matches the
URL the test starts at; its tasks run as the browser reaches each URL. Overrides replace the steps for one test.
Text matches are case-sensitive regex searches over the page, so they depend on AuthHoc's page wording:

    login page      inputs named Username / Password, a submit button in the form, heading "Sign in"
    error page      prints the error_description, which for every redirect error mentions "redirect_uri"
    logout page     "You're signed out"
"""
import json
import os

OP = "https://authhoc.localhost:9445"
USERNAME, PASSWORD = "suite", "suite-password-local-only"    # must match seed.json
AUTHORIZE = f"{OP}/oidc/authorize*"
ENDSESSION = f"{OP}/oidc/endsession*"


def login(placeholder=None):
    commands = []
    if placeholder:
        # Screenshot the login page: the evidence that the OP really re-authenticated (prompt=login, max_age).
        commands.append(["wait", "xpath", "//*", 10, "Sign in", placeholder])
    commands += [
        ["text", "name", "Username", USERNAME, "optional"],
        ["text", "name", "Password", PASSWORD, "optional"],
        ["click", "css", "form button[type=submit]"],
    ]
    return {"task": "Login", "optional": True, "match": f"{OP}/Login*", "commands": commands}


COMPLETE = {"task": "Verify Complete", "match": "*/test/*/callback*",
            "commands": [["wait", "id", "submission_complete", 10]]}


def authorize(placeholder=None):
    return {"match": AUTHORIZE, "tasks": [login(placeholder), COMPLETE]}


# AuthHoc's end-session never asks for confirmation: it redirects to the registered URI, or lands on /Logout when
# there is nothing valid to redirect to. One block covers both, so the RP-logout tests need no overrides.
END_SESSION = {"match": ENDSESSION, "tasks": [
    {"task": "Signed-out page (no valid post-logout redirect)", "optional": True, "match": f"{OP}/Logout*",
     "commands": [["wait", "xpath", "//*", 10, "signed out", "update-image-placeholder-optional"]]},
    {"task": "Verify Complete", "optional": True, "match": "*/test/*/post*"},
]}

# Tests whose correct outcome is AuthHoc's error page rather than a redirect back to the suite.
ERROR_PAGE = {"browser": [{"match": AUTHORIZE, "tasks": [
    {"task": "Expect redirect_uri error page", "match": f"{OP}/Error*",
     "commands": [["wait", "xpath", "//*", 10, "redirect_uri", "update-image-placeholder"]]}]}]}

EXPECT_ERROR_PAGE = [
    "oidcc-ensure-registered-redirect-uri",
    "oidcc-ensure-redirect-uri-in-authorization-request",
    "oidcc-redirect-uri-query-added",
    "oidcc-redirect-uri-query-mismatch",
    # Unregistered redirect_uri outside a request object. The spec allows processing the object or an error page;
    # AuthHoc doesn't support request objects, so it's the error page.
    "oidcc-ensure-request-object-with-redirect-uri",
]

config = {
    "alias": "authhoc",
    "description": "AuthHoc (local, docker-compose-local.yml)",
    "server": {"discoveryUrl": f"{OP}/.well-known/openid-configuration"},
    "client": {"client_id": "suite-client-1", "client_secret": "suite-secret-1-local-only-hs256-needs-32-bytes"},
    "client2": {"client_id": "suite-client-2", "client_secret": "suite-secret-2-local-only-hs256-needs-32-bytes"},
    # AuthHoc accepts either auth method from any client, so the post variant can reuse client 1.
    "client_secret_post": {"client_id": "suite-client-1", "client_secret": "suite-secret-1-local-only-hs256-needs-32-bytes"},
    "browser": [authorize(), END_SESSION],
    "override": {
        "oidcc-prompt-login": {"browser": [authorize("update-image-placeholder-optional")]},
        "oidcc-max-age-1": {"browser": [authorize("update-image-placeholder-optional")]},
        **{test: ERROR_PAGE for test in EXPECT_ERROR_PAGE},
    },
}

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "suite-config.json")
with open(out, "w") as f:
    json.dump(config, f, indent=2)
    f.write("\n")
print(f"wrote {out}")
