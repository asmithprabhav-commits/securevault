"""Admin tools.  python -m securevault create-admin <username>   |   python -m securevault promote <username>

Admin accounts can only be made here, on the server, never from the website's Register page.
"""

import argparse
import getpass
import sys

from . import core


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m securevault")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-admin", help="create a new admin account (asks for the password)")
    c.add_argument("username")
    pr = sub.add_parser("promote", help="make an existing user an admin")
    pr.add_argument("username")
    d = sub.add_parser("demote", help="make an admin a normal user")
    d.add_argument("username")
    a = p.parse_args(argv)
    core.init_db()
    if a.cmd == "create-admin":
        pw = getpass.getpass("Admin password: ")
        if pw != getpass.getpass("Repeat password: "):
            print("Passwords don't match.", file=sys.stderr)
            return 1
        r = core.register(a.username, pw, role="admin")
        print(r.message)
        return 0 if r.ok else 1
    ok = core.set_role(a.username, "admin" if a.cmd == "promote" else "user")
    print("Done." if ok else f"No user named {a.username!r}.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
