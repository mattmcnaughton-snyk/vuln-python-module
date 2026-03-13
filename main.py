#!/usr/bin/env python3
"""
Root entry point: receives user input and passes it to shared_lib (submodule).
SAST should trace taint from this file into shared_lib.
"""
import sys

# Import from the "submodule" folder - vulnerability flows root -> shared_lib
from shared_lib.database import get_user_by_id
from shared_lib.shell import run_command
from shared_lib.render import render_template
from shared_lib.deserialize import load_object
from shared_lib.file_handler import read_file, write_file
from shared_lib.http_client import fetch_url, post_data


def cli_lookup_user():
    """User input from argv flows into submodule SQL query (SQL injection)."""
    if len(sys.argv) < 2:
        print("Usage: python main.py <user_id>")
        sys.exit(1)
    user_id = sys.argv[1]  # User-controlled source
    return get_user_by_id(user_id)


def cli_run_command():
    """User input from argv flows into submodule shell (command injection)."""
    if len(sys.argv) < 3:
        print("Usage: python main.py run <command>")
        sys.exit(1)
    cmd = sys.argv[2]  # User-controlled source
    return run_command(cmd)


def cli_render():
    """User input from argv flows into submodule eval (code injection)."""
    if len(sys.argv) < 3:
        print("Usage: python main.py render <template>")
        sys.exit(1)
    template = sys.argv[2]  # User-controlled source
    return render_template(template)


def cli_deserialize():
    """User input from argv flows into submodule pickle.loads (insecure deserialization)."""
    if len(sys.argv) < 3:
        print("Usage: python main.py deserialize <base64_data>")
        sys.exit(1)
    data = sys.argv[2]  # User-controlled source
    return load_object(data)


def cli_read_file():
    """User input from argv flows into submodule open() (path traversal)."""
    if len(sys.argv) < 3:
        print("Usage: python main.py readfile <path>")
        sys.exit(1)
    path = sys.argv[2]  # User-controlled source
    return read_file(path)


def cli_write_file():
    """User input from argv flows into submodule open() write (path traversal)."""
    if len(sys.argv) < 4:
        print("Usage: python main.py writefile <path> <content>")
        sys.exit(1)
    path = sys.argv[2]  # User-controlled source
    content = sys.argv[3]  # User-controlled source
    write_file(path, content)


def cli_fetch():
    """User input from argv flows into submodule requests.get (SSRF)."""
    if len(sys.argv) < 3:
        print("Usage: python main.py fetch <url>")
        sys.exit(1)
    url = sys.argv[2]  # User-controlled source
    return fetch_url(url)


def cli_post():
    """User input from argv flows into submodule requests.post (SSRF)."""
    if len(sys.argv) < 4:
        print("Usage: python main.py post <url> <payload>")
        sys.exit(1)
    url = sys.argv[2]  # User-controlled source
    payload = sys.argv[3]  # User-controlled source
    return post_data(url, payload)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) >= 2 else ""
    if cmd == "run":
        cli_run_command()
    elif cmd == "render":
        cli_render()
    elif cmd == "deserialize":
        cli_deserialize()
    elif cmd == "readfile":
        cli_read_file()
    elif cmd == "writefile":
        cli_write_file()
    elif cmd == "fetch":
        cli_fetch()
    elif cmd == "post":
        cli_post()
    else:
        cli_lookup_user()
