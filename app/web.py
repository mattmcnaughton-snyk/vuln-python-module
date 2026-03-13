"""
Web entry: HTTP request parameters flow from root into shared_lib (submodule).
Cross-module taint: request args -> shared_lib sinks.
"""
from flask import Flask, request

from shared_lib.database import get_user_by_id
from shared_lib.shell import run_command
from shared_lib.render import render_template
from shared_lib.deserialize import load_object
from shared_lib.file_handler import read_file, write_file
from shared_lib.http_client import fetch_url, post_data

app = Flask(__name__)


@app.route("/user")
def user_lookup():
    """User-controlled query param flows into SQL in shared_lib (SQL injection)."""
    user_id = request.args.get("id", "")  # User-controlled source
    return str(get_user_by_id(user_id))


@app.route("/exec")
def exec_route():
    """User-controlled query param flows into shell in shared_lib (command injection)."""
    cmd = request.args.get("cmd", "")  # User-controlled source
    return run_command(cmd)


@app.route("/render")
def render_route():
    """User-controlled query param flows into eval in shared_lib (code injection)."""
    template = request.args.get("t", "")  # User-controlled source
    return render_template(template)


@app.route("/deserialize")
def deserialize_route():
    """User-controlled base64 data flows into pickle.loads in shared_lib (insecure deserialization)."""
    data = request.args.get("data", "")  # User-controlled source
    result = load_object(data)
    return str(result)


@app.route("/file")
def file_route():
    """User-controlled path flows into open() in shared_lib (path traversal)."""
    path = request.args.get("path", "")  # User-controlled source
    return read_file(path)


@app.route("/file/write")
def file_write_route():
    """User-controlled path and content flow into open() in shared_lib (path traversal)."""
    path = request.args.get("path", "")  # User-controlled source
    content = request.args.get("content", "")  # User-controlled source
    write_file(path, content)
    return "written"


@app.route("/fetch")
def fetch_route():
    """User-controlled URL flows into requests.get in shared_lib (SSRF)."""
    url = request.args.get("url", "")  # User-controlled source
    return fetch_url(url)


@app.route("/post")
def post_route():
    """User-controlled URL and payload flow into requests.post in shared_lib (SSRF)."""
    url = request.args.get("url", "")  # User-controlled source
    payload = request.args.get("payload", "")  # User-controlled source
    return post_data(url, payload)


if __name__ == "__main__":
    app.run(port=5000)
