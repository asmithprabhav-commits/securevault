"""Drive the real Streamlit page headlessly (streamlit.testing)."""

from pathlib import Path

import pytest

from securevault import core

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
APP = str(Path(__file__).resolve().parent.parent / "app.py")
STRONG = "correct-horse-battery-staple-91"


def page(menu):
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.sidebar.selectbox[0].select(menu).run()
    return at


def sign_in(username, password):
    at = page("Login")
    at.text_input[0].input(username)
    at.text_input[1].input(password)
    at.button[0].click().run()
    return at


def test_register_page_creates_normal_user():
    at = page("Register")
    at.text_input[0].input("ui_user")
    at.text_input[1].input(STRONG)
    at.button[0].click().run()
    assert at.success[0].value == "Account created."
    assert core.role_of("ui_user") == "user"


def test_wrong_password_message():
    core.register("ui_wrong", STRONG)
    at = sign_in("ui_wrong", "nope")
    assert at.error[0].value == "Invalid credentials."


def test_admin_panel_only_for_admin_role():
    core.register("admin", STRONG)                 # a normal user who merely picked the name "admin"
    at = sign_in("admin", STRONG)
    assert "Admin Panel" not in at.sidebar.selectbox[0].options
    core.register("boss", STRONG, role="admin")
    at = sign_in("boss", STRONG)
    assert "Admin Panel" in at.sidebar.selectbox[0].options


def test_review_markdown_is_not_rendered():
    core.register("ui_reviewer", STRONG)
    core.add_review("ui_reviewer", "[click me](https://evil.example) ![x](https://evil.example/t.png)")
    at = sign_in("ui_reviewer", STRONG)
    assert any("[click me](https://evil.example)" in t.value for t in at.text)
    assert not any("](https://evil.example)" in m.value and "\\]" not in m.value for m in at.markdown)
