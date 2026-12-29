import os, tempfile, app as a
a.app.config["DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
def client(email):
    c = a.app.test_client(); c.get("/register")
    def post(url, **d):
        with c.session_transaction() as s: d["csrf"] = s["csrf"]
        return c.post(url, data=d, follow_redirects=True).get_data(as_text=True)
    post("/register", name="T", email=email, password="secret123", confirm="secret123")
    return c, post
c, post = client("a@b.com")
for u in ["/", "/dashboard", "/connect-gmail", "/scan", "/settings", "/privacy", "/insights", "/websites", "/risk"]:
    assert c.get(u).status_code == 200, u
post("/connect-gmail", action="demo")
assert "15 new accounts" in post("/scan")
assert "0 new accounts" in post("/scan")
other, op = client("c@d.com")
assert "amazon.in" not in other.get("/dashboard").get_data(as_text=True)
with other.session_transaction() as s: token = s["csrf"]
assert other.post("/google-setup", data={"csrf": token, "client_id": "a", "client_secret": "b"}).status_code == 403
assert "Client secret" not in other.get("/connect-gmail").get_data(as_text=True)
op("/remove/1"); assert "/remove/1" in c.get("/dashboard").get_data(as_text=True); assert a.app.test_client().get("/dashboard").status_code == 302
assert c.post("/scan").status_code == 403
# Fake Google replies exercise the real Gmail scanning code
assert "does not look right" in post("/google-setup", client_id="bad", client_secret="x")
os.environ.update(GOOGLE_CLIENT_ID="x", GOOGLE_CLIENT_SECRET="y")
def fake(url, token=None, data=None):
    if url.endswith("/token"): return {"access_token": "t"}
    if url.endswith("profile"): return {"emailAddress": "me@gmail.com"}
    if "messages?" in url: return {"messages": [{"id": "1"}]}
    return {"internalDate": "1700000000000", "payload": {"headers": [{"name": "From", "value": "X <no@mail.udemy.com>"}, {"name": "Subject", "value": "Verify your email"}]}}
a.gapi = fake
with c.session_transaction() as s: csrf = s["csrf"]
assert "accounts.google.com" in c.post("/connect-gmail", data={"action": "google", "csrf": csrf}).location
with c.session_transaction() as s: state = s["state"]
assert "Gmail connected" in c.get(f"/oauth2callback?code=1&state={state}", follow_redirects=True).get_data(as_text=True)
post("/scan"); assert "udemy.com" in c.get("/dashboard").get_data(as_text=True)
assert "Verification" in c.get("/dashboard").get_data(as_text=True)
assert a.app.test_client().get("/demo").status_code == 200
post("/settings", action="account"); assert c.get("/dashboard").status_code == 302
import re
for v in "dashboard insights websites gmail scan settings privacy risk".split():
    h = a.app.test_client().get("/demo?view=" + v).get_data(as_text=True)
    assert "DEMO" in h, v
    links = re.findall(r'href=["\']?(/[^"\' >]*)', h)
    bad = [u for u in links if not u.startswith(("/demo", "/static", "/login", "/register")) and u != "/"]
    assert not bad, (v, bad)
print("ALL TESTS PASSED")
