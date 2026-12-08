# run karne ke liye:  pip install -r requirements.txt   phir   streamlit run app.py
import time

import streamlit as st

from securevault import core


def md_escape(text) -> str:
    """User text shown inside Markdown must not become links, images or formatting."""
    out = str(text)
    for ch in "\\`*_{}[]()#+-.!|<>~":
        out = out.replace(ch, "\\" + ch)
    return out.replace("\n", " ")


# Ab page ka configuration banynge
st.set_page_config(page_title="SecureVault", layout="wide")

# background ka colour define karenge
st.markdown("""
    <style>
    .stApp { background: linear-gradient(135deg, #0f0c29, #302b63, #24243e); color: white; }
    </style>
    """, unsafe_allow_html=True)

core.init_db()

# session state ka use karenge user authentication ke liye
st.session_state.setdefault("auth", False)
st.session_state.setdefault("current_user", None)

# sidebar se user easily navigate kar ske. Admin Panel sirf admin role wale ko (username se nahi)
menu = ["Login", "Register"]
if st.session_state["auth"]:
    menu = ["Dashboard"]
    if core.role_of(st.session_state["current_user"]) == "admin":
        menu.append("Admin Panel")

choice = st.sidebar.selectbox("Menu", menu)

if st.session_state["auth"]:
    st.sidebar.write(f"Logged in as: **{md_escape(st.session_state['current_user'])}**")
    if st.sidebar.button("Logout"):
        core.log_event("LOGOUT", st.session_state["current_user"])
        st.session_state["auth"] = False
        st.session_state["current_user"] = None
        st.rerun()

st.title("🛡️ SecureVault")

if choice == "Register":
    new_user = st.text_input("Username", max_chars=core.MAX_USERNAME)
    new_pwd = st.text_input("Password", type="password")
    if st.button("Register"):
        r = core.register(new_user, new_pwd)
        (st.success if r.ok else st.error)(r.message)

elif choice == "Login":
    user = st.text_input("Username", max_chars=core.MAX_USERNAME)
    pwd = st.text_input("Password", type="password")
    if st.button("Login"):
        r = core.login(user, pwd)
        if r.ok:
            st.session_state["auth"] = True
            st.session_state["current_user"] = user.strip()
            st.toast("Welcome back! Have a nice day! ☀️", icon="👋")
            time.sleep(1)
            st.rerun()
        else:
            st.error(r.message)

elif choice == "Dashboard":
    st.subheader(f"Welcome back, {md_escape(st.session_state['current_user'])}!")

    # ab hum user ko reviews aur challenge ka option denge
    tab1, tab2 = st.tabs(["📝 Reviews", "🧩 Challenge"])

    with tab1:
        content = st.text_area("Share your thoughts:", max_chars=core.MAX_REVIEW)
        if st.button("Submit Review"):
            r = core.add_review(st.session_state["current_user"], content)
            (st.success if r.ok else st.error)(r.message)

        st.subheader("Recent Reviews")
        for username, text, ts in core.recent_reviews():
            st.markdown(f"**{md_escape(username)}** · {md_escape(ts[:16])}")
            st.text(text)  # shown exactly as typed: no Markdown, links or images

    with tab2:
        st.subheader("Password Cracking Simulator")
        st.caption("Find any text whose (sum of character codes × 31) mod 1,000,000 equals the target. "
                   "A toy example of why simple checksums make bad password hashes.")
        target = 660851
        st.session_state.setdefault("attempts", 0)
        guess = st.text_input("Guess the simple hash:")
        if st.button("Crack it!"):
            st.session_state["attempts"] += 1
            if (sum(ord(ch) for ch in guess) * 31 % 1000000) == target:
                st.balloons()
                st.success("Correct!")
            else:
                st.error(f"Try again! Attempts: {st.session_state['attempts']}")

elif choice == "Admin Panel" and core.role_of(st.session_state["current_user"]) == "admin":
    st.subheader("System Audit Logs")
    rows = ["| Time | Event | User |", "|---|---|---|"]
    rows += [f"| {md_escape(t[:19])} | {md_escape(e)} | {md_escape(u)} |" for t, e, u in core.audit_log()]
    st.markdown("\n".join(rows))
