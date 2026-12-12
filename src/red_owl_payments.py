import json

from js import fetch, Object
from pyodide.ffi import run_sync, to_js

INTASEND_API = "https://api.intasend.com/api/v1/"


def intasend_request(env, method, endpoint, payload=None, use_secret=True):
    if use_secret:
        key = env.get("INTASEND_SECRET_KEY")
        auth_header = "Authorization"
        auth_value = f"Bearer {key}"
    else:
        key = env.get("INTASEND_PUBLISHABLE_KEY")
        auth_header = "X-IntaSend-Public-API-Key"
        auth_value = str(key)

    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        auth_header: auth_value,
    }

    options = {
        "method": method.upper(),
        "headers": headers,
    }

    if payload is not None:
        options["body"] = json.dumps(payload)

    response = run_sync(
        fetch(
            INTASEND_API + endpoint.lstrip("/"),
            to_js(options, dict_converter=Object.fromEntries),
        )
    )

    response_body = run_sync(response.text())

    try:
        data = json.loads(response_body)
    except (ValueError, TypeError):
        data = {"error": "IntaSend returned an invalid response"}

    return response.status, data
