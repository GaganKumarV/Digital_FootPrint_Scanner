import threading, webbrowser, os, re, json, time, secrets, sqlite3, urllib.parse, urllib.request
from datetime import date, datetime, timezone
from email.utils import parseaddr
from flask import Flask, g, request, session, redirect, abort, flash, render_template, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

os.chdir(os.path.dirname(os.path.abspath(__file__)))
app = Flask(__name__)
if not os.path.exists("secret.key"):
    open("secret.key", "w").write(secrets.token_hex(32))
app.config.update(SECRET_KEY=open("secret.key").read(), DB="dfs.db", SESSION_COOKIE_SAMESITE="Lax")
TOKENS = {}  # Gmail access tokens stay in memory only
CATS = {"Finance": "hdfcbank.com paytm.com paypal.com icicibank.com zerodha.com", "Shopping": "amazon.in amazon.com flipkart.com myntra.com",
        "Social": "facebook.com instagram.com linkedin.com x.com reddit.com", "Education": "coursera.org leetcode.com udemy.com",
        "Tech": "github.com google.com microsoft.com", "Jobs": "naukri.com indeed.com", "Entertainment": "netflix.com spotify.com hotstar.com",
        "Travel": "irctc.co.in makemytrip.com booking.com"}
SCHEMA = """
create table if not exists users(id integer primary key, name text, email text unique, pw text);
create table if not exists gmails(id integer primary key, user_id integer references users on delete cascade, address text, demo int, scanned text, unique(user_id,address));
create table if not exists sites(id integer primary key, gmail_id integer references gmails on delete cascade, domain text, category text, first_seen text, unique(gmail_id,domain));
create table if not exists history(id integer primary key, user_id integer references users on delete cascade, at text, score int, found int);
"""

def db(sql, *args):
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DB"]); g.db.row_factory = sqlite3.Row
        g.db.execute("pragma foreign_keys=on"); g.db.executescript(SCHEMA)
        if "evidence" not in [c[1] for c in g.db.execute("pragma table_info(sites)")]:
            g.db.execute("alter table sites add column evidence text default 'Signup email'")
    with g.db:
        return g.db.execute(sql, args).fetchall()

@app.teardown_appcontext
def close(_):
    if "db" in g: g.db.close()

def domain_of(sender):
    p = parseaddr(sender)[1].lower().rpartition("@")[2].split(".")
    n = 3 if len(p) > 2 and ".".join(p[-2:]) in ("co.in", "co.uk", "com.au", "ac.in", "org.in", "gov.in") else 2
    d = ".".join(p[-n:])
    return None if len(p) < 2 or d in ("gmail.com", "yahoo.com", "outlook.com") else d

def category(d):
    return next((c for c, v in CATS.items() if d in v.split()), "Other")

def evidence(subject):
    for name, rule in (("Verification", r"\b(verify|confirm|activate)\b"), ("Account created", r"account (has been )?created|signing up"), ("Welcome", r"\bwelcome to\b")):
        if re.search(rule, subject, re.I): return name

def enrich(r):
    days = (date.today() - date.fromisoformat(r["first_seen"])).days
    pts = {"Finance": 2, "Shopping": 1, "Social": 1}.get(r["category"], 0) + (days >= 730)
    why = []
    if r["category"] == "Finance": why.append("holds money or payment details")
    if r["category"] in ("Shopping", "Social"): why.append("holds personal details")
    if days >= 730: why.append("first email is over 2 years old")
    fix = "Turn on two-step verification and use a unique password." if r["category"] == "Finance" else "Change the password, or close the account if unused." if pts >= 2 else "Keep a unique password."
    return dict(r, why=", ".join(why) or "no extra risk factor found", fix=fix, age=f"{days//365}y {days%365//30}m", risk="High" if pts >= 3 else "Medium" if pts == 2 else "Low")

def websites(uid):
    return [enrich(r) for r in db("select s.*, m.address from sites s join gmails m on m.id=s.gmail_id where m.user_id=? order by domain", uid)]

def score(rows):
    best = {}
    for r in rows:
        best[r["domain"]] = max(best.get(r["domain"], 0), {"High": 10, "Medium": 4, "Low": 1}[r["risk"]])
    return min(100, sum(best.values()))

@app.after_request
def no_cache(response):
    if not request.path.startswith("/static/"): response.headers["Cache-Control"] = "no-store"
    return response

@app.before_request
def guard():
    if request.host == "127.0.0.1:5000": return redirect(request.url.replace("127.0.0.1", "localhost", 1))
    if request.method == "POST" and request.form.get("csrf") != session.get("csrf", "-"): abort(403)
    session.setdefault("csrf", secrets.token_hex(16))
    g.user = None
    if "uid" in session:
        found = db("select * from users where id=?", session["uid"])
        g.user = found[0] if found else None
    if not g.user and request.path not in ("/", "/login", "/register", "/privacy", "/demo") and not request.path.startswith("/static/"): return redirect("/login")

BASE = """<!doctype html><html lang=en data-theme=dark class="{{'with-side' if g.user or request.path=='/demo'}}"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Digital Footprint Scanner</title>
<script>let t;try{t=localStorage.theme}catch(e){}document.documentElement.dataset.theme=t||"light"</script><link rel=stylesheet href=/static/style.css><link rel=stylesheet href=/static/app.css><script src=/static/app.js defer></script>
<script>try{if(localStorage.mini!="0")document.documentElement.classList.add("mini")}catch(e){}</script>
{% include "splash.html" %}
{% if g.user or request.path=='/demo' %}
{% set here=request.path+('?view='+request.args.view if request.args.view else '') %}
{% set items=[('/dashboard','home','Dashboard'),('/insights','chart','Insights'),('/websites','globe','Websites'),('/connect-gmail','mail','Gmail accounts'),('/scan','scan','Scan'),('/risk','warn','Risk analysis'),('/settings','gear','Settings'),('/privacy','shield','Privacy')] if g.user else [('/demo','home','Dashboard'),('/demo?view=insights','chart','Insights'),('/demo?view=websites','globe','Websites'),('/demo?view=gmail','mail','Gmail accounts'),('/demo?view=scan','scan','Scan'),('/demo?view=risk','warn','Risk analysis'),('/demo?view=settings','gear','Settings'),('/demo?view=privacy','shield','Privacy'),('/login','lock','Log in')] %}
{% set icon={'warn':'M12 4l9 16H3zM12 10v4M12 17v.5','home':'M3 11l9-8 9 8M5 10v10h14V10','chart':'M4 4v16h16M8 16v-4M12 16V8M16 16v-6','globe':'M12 3a9 9 0 100 18 9 9 0 000-18M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18','mail':'M3 6h18v12H3zM3 7l9 7 9-7','scan':'M11 4a7 7 0 100 14 7 7 0 000-14M16 16l5 5','gear':'M4 7h16M4 17h16M9 4v6M15 14v6','shield':'M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6z','user':'M12 4a4 4 0 100 8 4 4 0 000-8M4 21c1-8 15-8 16 0','lock':'M6 11h12v9H6zM9 11V7a3 3 0 016 0v4'} %}
<aside class=side><a href="/" class=brand><span>🛡️</span><b>Footprint<small>Scanner</small></b></a>{% for url,ic,name in items %}<a href="{{url}}" title="{{name}}" class="{{'on' if here==url}}"><svg viewBox="0 0 24 24"><path d="{{icon[ic]}}"/></svg><b>{{name}}</b></a>{% endfor %}</aside>
<div class=top><button type=button id=sideToggle aria-label="Open or close sidebar">◫</button><strong>{% for url,ic,name in items if url==here %}{{name}}{% endfor %}</strong>{% if not g.user %}<span class=badge>DEMO · example data</span>{% endif %}<button type="button" id="themeToggle" aria-label="Switch light or dark theme">🌓</button></div>
{% elif request.path not in ['/login','/register'] %}<header class="navbar"><a href="/" class="logo">Footprint<span>Scanner</span></a><nav class="nav-links">{% set p=request.path %}{% for url,name in ([('/dashboard','Dashboard'),('/connect-gmail','Gmail'),('/scan','Scan'),('/settings','Settings')] if g.user else [('/demo','Demo'),('/login','Log in')])+[('/privacy','Privacy')] %}<a href={{url}} class="{{'active' if p==url}}">{{name}}</a>{% endfor %}<button type="button" id="themeToggle" class="theme-toggle" aria-label="Switch light or dark theme">🌓</button></nav></header>{% endif %}
<main>{% for m in get_flashed_messages() %}<div class=card>{{m}}</div>{% endfor %}BODY</main>"""
C = "<input type=hidden name=csrf value='{{session.csrf}}'>"
def page(body, **kw):
    return render_template_string(BASE.replace("BODY", body.replace("CSRF", C)), **kw)

@app.get("/")
def home():
    return render_template("home.html")

@app.route("/register", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def auth():
    reg = request.path == "/register"
    if g.user: return redirect("/dashboard")
    if request.method == "POST":
        f = request.form; email = f["email"].strip().lower(); pw = f["password"]
        u = db("select * from users where email=?", email)
        if reg:
            if u or len(pw) < 8 or pw != f["confirm"] or "@" not in email: flash("Use a new email, 8+ character password, and matching confirmation.")
            else:
                db("insert into users(name,email,pw) values(?,?,?)", f["name"], email, generate_password_hash(pw))
                u = db("select * from users where email=?", email)
        elif not (u and check_password_hash(u[0]["pw"], pw)):
            flash("Email or password is incorrect."); u = None
        if u and (not reg or check_password_hash(u[0]["pw"], pw)):
            session.clear(); session["uid"] = u[0]["id"]; return redirect("/dashboard")
    return page("<div class='card auth'><div class=orb>🛡️</div><h2>{{'Create account' if reg else 'Welcome back'}}</h2><p>Discover. Understand. Protect.</p><div class=seg><a href=/login class='{{\'\' if reg else \'on\'}}'>Log in</a><a href=/register class='{{\'on\' if reg else \'\'}}'>Register</a></div><form method=post>CSRF{% if reg %}<input name=name placeholder=Name required>{% endif %}<input type=email name=email placeholder=Email required><input type=password name=password placeholder=Password required>{% if reg %}<input type=password name=confirm placeholder='Confirm password' required>{% endif %}<button>{{'Create account' if reg else 'Log in'}}</button></form><p><a href=/demo>Try the demo without an account</a></p><p><a href=/>Back to home</a></p></div>", reg=reg)

@app.get("/dashboard")
@app.get("/insights")
@app.get("/websites")
def dashboard():
    uid = g.user["id"]
    return show(websites(uid), len(db("select id from gmails where user_id=?", uid)), db("select * from history where user_id=? order by id desc limit 10", uid))

PAL = ["#007aff", "#34c759", "#ff9f0a", "#af52de", "#ff3b30", "#5ac8fa", "#ff2d55", "#5856d6", "#8e8e93"]

def show(rows, ngmail, hist, demo=False):
    rank = {"High": 0, "Medium": 1, "Low": 2}
    rows = sorted(rows, key=lambda r: (rank[r["risk"]], r["domain"]))
    groups = {}
    for r in sorted(rows, key=lambda r: r["address"]):
        groups.setdefault(r["address"], {}).setdefault(r["category"], []).append(r)
    groups = {a: {c: sorted(v, key=lambda r: rank[r["risk"]]) for c, v in sorted(cats.items())} for a, cats in groups.items()}
    view = request.args.get("view", "dashboard") if demo else request.path.strip("/")
    cats = [r["category"] for r in rows]; stops = []; at = 0
    for i, c in enumerate(sorted(set(cats))):
        end = at + 100 * cats.count(c) / len(cats); stops.append(f"{PAL[i%9]} {at}% {end}%"); at = end
    scores = [h["score"] for h in hist][::-1]
    if len(scores) == 1: scores *= 2
    line = " ".join(f"{200*i/(len(scores)-1)},{100-v}" for i, v in enumerate(scores))
    donut = ",".join(stops) or "#8884 0 100%"
    domains = [r["domain"] for r in rows]
    count = lambda k: {v: sum(r[k] == v for r in rows) for v in sorted({r[k] for r in rows})}
    stats = {"Digital Footprint Score": score(rows), "Total accounts": len(rows), "Unique websites": len(set(domains)),
             "Gmails connected": ngmail, "High risk": sum(r["risk"] == "High" for r in rows)}
    return page("""{% if demo %}<div class='card warn'><b>Privacy alert: this is sample data.</b> These are example Gmails. To scan your own, <a href={{'/connect-gmail' if g.user else '/register'}}>{{'connect a Gmail' if g.user else 'create an account'}}</a> and read the <a href="/demo?view=privacy">privacy page</a> first.</div>{% endif %}
<div class=seg>{% for k,t in [('dashboard','Overview'),('insights','Insights'),('websites','Websites')] %}<a class="{{'on' if view==k}}" href="{{'/demo?view='+k if demo else '/'+k}}">{{t}}</a>{% endfor %}</div>
<section {{'hidden' if view!='dashboard'}}><div class="card hero-card"><div class=ring style="--p:{{stats['Digital Footprint Score']}}"><b>{{stats['Digital Footprint Score']}}</b></div><div><h2>{{'Welcome, '+g.user.name if g.user and not demo else 'Sample footprint'}}</h2><p>Footprint score out of 100. {{stats['High risk']}} high-risk account(s) to review.</p></div></div>
<div class=grid>{% for k,v in stats.items() if k!='Digital Footprint Score' %}<div class=card>{{k}}<div class=big>{{v}}</div></div>{% endfor %}</div>
<p>Score: 10 per high, 4 per medium, 1 per low website, max 100. It is informational, not a security measurement.</p>
<div class=card><h3>Same website in 2+ Gmails</h3>{{dups|join(', ') or 'None'}}</div>
<div class=card><h3>Risk alerts, highest first</h3>{% for r in rows if r.risk!='Low' %}<div class=alert><b>{{loop.index}}</b><span>{{r.domain}}<small>{{r.category}}, {{r.address}}</small></span><em class="tag {{r.risk}}">{{r.risk}}</em></div>{% else %}No alerts{% endfor %}</div>
<div class=grid>{% for address,cats in groups.items() %}<div class=card><h3>✉️ {{address}}</h3>{% for c,list in cats.items() %}<h4>{{c}} ({{list|length}})</h4>{% for r in list %}<span class="tag {{r.risk}}">{{r.domain}} · {{r.risk}}</span>{% endfor %}{% endfor %}</div>{% endfor %}</div>
{% if not demo %}<p><a class=pill href=/connect-gmail>+ Add another Gmail</a> <a class=pill href=/scan>Scan now</a></p>{% endif %}<div class=card><h3>Gmails in this view</h3>{% for a in rows|map(attribute='address')|unique %}<span class=pill>✉️ {{a}}</span> {% else %}No results yet. Add a Gmail and scan.{% endfor %}</div></section><section {{'hidden' if view!='insights'}}><div class=grid><div class=card><h3>Accounts by category</h3><div class=donut style="background:conic-gradient({{donut}})"></div>{% for k,v in charts[0][1].items() %}<span class=key><i style="background:{{pal[loop.index0%9]}}"></i>{{k}} {{v}}</span>{% endfor %}</div>
<div class=card><h3>Risk levels</h3><div class=cols>{% for k,col in [('High','#ff3b30'),('Medium','#ff9f0a'),('Low','#34c759')] %}{% set v=charts[1][1].get(k,0) %}<div><b>{{v}}</b><i style="height:{{150*v/(rows|length or 1)}}px;background:{{col}}"></i>{{k}}</div>{% endfor %}</div></div>
<div class=card><h3>Score history</h3>{% if hist %}<svg viewBox="-4 -4 208 108" width=100%><path d="M0 0H200M0 50H200M0 100H200" stroke="#8884" fill=none /><polyline points="{{line}}" fill=none stroke="#007aff" stroke-width=3 /></svg>{% for h in hist %}<div>{{h.at}}: {{h.score}}</div>{% endfor %}{% else %}Scan to start your history.{% endif %}</div></div>
<div class=grid><div class=card><h3>🔐 Strong passwords</h3>Use a different password on every site, starting with banking.</div><div class=card><h3>✅ Two-step verification</h3>Turn it on for your Gmail first.</div><div class=card><h3>🧹 Old accounts</h3>Close the ones you no longer use.</div></div>
</section><section {{'hidden' if view!='websites'}}><div class=card><h3>Where you have signed up</h3><input id=q placeholder='Search website, category or risk' oninput="for(const r of document.querySelectorAll('tbody tr'))r.hidden=!r.textContent.toLowerCase().includes(q.value.toLowerCase())">
<table><thead><tr><th>Website<th>Category<th>Gmail<th>Evidence<th>First email<th>Age<th>Risk<th></thead><tbody>{% for r in rows %}<tr><td><span class=ic>{{r.domain[0]|upper}}</span>{{r.domain}}<td>{{r.category}}<td>{{r.address}}<td>{{r.evidence}}<td>{{r.first_seen}}<td>{{r.age}}<td>{{r.risk}}<td>{% if not demo %}<form method=post action=/remove/{{r.id}}>CSRF<button class=red>Remove</button></form>{% endif %}{% endfor %}</tbody></table>
<p>An email suggests a signup. It does not prove the account is still active.</p></div></section>""",
        stats=stats, rows=rows, dups=sorted({d for d in domains if domains.count(d) > 1}),
        charts=[("Accounts by category", count("category")), ("Risk levels", count("risk"))],
        hist=hist, demo=demo, view=view, line=line, donut=donut, pal=PAL, groups=groups)

NOTE = "<div class='card warn'><b>Demo.</b> These are example details. Nothing is read or saved. <a href=/register>Create an account</a> to use your own.</div>"
DEMO_PAGES = {
 "gmail": NOTE + "<div class=card><h2>Connect Gmail</h2><p>Read-only access. Only subject, sender and date are read.</p><button onclick=\"msg.textContent='This is a demo. Log in to connect a real Gmail.'\">+ Connect a Gmail</button><p id=msg></p></div><div class=card><h3>Example Gmails</h3>{% for m in gmails %}<p>✉️ {{m}} <span class='tag Low'>connected (example)</span></p>{% endfor %}</div>",
 "scan": NOTE + "<div class=card><h2>Scan</h2><ul>{% for m in gmails %}<li>{{m}}{% endfor %}</ul><button onclick=\"msg.textContent='Scanning example mail...';setTimeout(()=>msg.innerHTML='Done. 15 example accounts found. <a href=/demo>See results</a>',1500)\">Scan now</button><p id=msg></p></div>",
 "settings": NOTE + "<div class=card><h2>Settings</h2><p>Sample User, sample@example.com</p><input disabled placeholder='Current password'> <input disabled placeholder='New password'><p><button onclick=\"msg.textContent='This is a demo. Nothing was changed.'\">Change password</button></p><p id=msg></p></div>",
 "privacy": NOTE + "<div class=card><h2>Privacy and security</h2><p>With a real account, website names, categories, dates and connected Gmail addresses are saved on this computer. Subjects and email content are never saved. You can delete everything in Settings.</p></div>"}

@app.get("/demo")
def demo():
    if g.user: return redirect("/dashboard")
    view = request.args.get("view", "dashboard")
    if view == "risk":
        return risk_page([enrich(dict(domain=d, category=category(d), first_seen=day, address=m)) for m, v in DEMO.items() for d, day in (x.split(":") for x in v.split())])
    if view in DEMO_PAGES: return page(DEMO_PAGES[view], gmails=list(DEMO))
    rows = [enrich(dict(id=0, domain=d, category=category(d), first_seen=day, address=m, evidence="Welcome")) for m, v in DEMO.items() for d, day in (x.split(":") for x in v.split())]
    return show(rows, 3, [], True)

@app.post("/remove/<int:i>")
def remove(i):
    db("delete from sites where id=? and gmail_id in (select id from gmails where user_id=?)", i, g.user["id"])
    return redirect("/websites")

def add_gmail(address, demo):
    db("insert or ignore into gmails(user_id,address,demo) values(?,?,?)", g.user["id"], address, demo)
    return db("select id from gmails where user_id=? and address=?", g.user["id"], address)[0]["id"]

@app.route("/connect-gmail", methods=["GET", "POST"])
def connect():
    if request.method == "POST":
        action = request.form["action"]
        if action == "demo":
            add_gmail("demo1@example.com", 1); add_gmail("demo2@example.com", 1); add_gmail("demo3@example.com", 1)
        elif action == "remove":
            i = request.form["id"]
            if db("select id from gmails where id=? and user_id=?", i, g.user["id"]):
                token = TOKENS.pop(int(i), None)
                if token:
                    try: gapi("https://oauth2.googleapis.com/revoke", data={"token": token})
                    except OSError: flash("Revoke the app in your Google Account too.")
                db("delete from gmails where id=?", i)
        elif not os.getenv("GOOGLE_CLIENT_ID") or not os.getenv("GOOGLE_CLIENT_SECRET"):
            flash("Gmail connection is not set up yet. Ask the app owner.")
        else:
            session["state"] = secrets.token_urlsafe(24)
            return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(dict(
                client_id=os.environ["GOOGLE_CLIENT_ID"], redirect_uri="http://localhost:5000/oauth2callback", response_type="code",
                scope="https://www.googleapis.com/auth/gmail.readonly", state=session["state"], prompt="select_account consent")))
        return redirect("/connect-gmail")
    return page("""<div class=card><h2>Connect Gmail</h2><p>Read-only access. We read only the subject, sender and date of signup emails. Subjects are checked, not saved. Email content is never saved.</p>
<form method=post>CSRF<button name=action value=google>+ Connect a Gmail</button> <button name=action value=demo>Use demo data</button></form></div>
{% if owner %}<div class=card><h3>{{'Google setup is saved ✅' if ready else 'One-time Google setup'}}</h3><details {{'' if ready else 'open'}}><summary>Show steps</summary><ol>
<li>Open <a href=https://console.cloud.google.com/auth target=_blank rel=noopener>Google Cloud console</a> and create a project.</li><li>Search for <b>Gmail API</b> and click Enable.</li><li>Google Auth Platform: fill in Branding, choose <b>External</b>, then Audience > Test users > add your Gmail.</li>
<li>Data Access: add the scope <code>https://www.googleapis.com/auth/gmail.readonly</code></li><li>Clients > Create client > Web application. Add this redirect URI: <code>http://localhost:5000/oauth2callback</code></li><li>Copy the Client ID and Client secret into the boxes below.</li></ol>
<form method=post action=/google-setup>CSRF<input name=client_id placeholder='Client ID' required size=40> <input type=password name=client_secret placeholder='Client secret' required> <button>Save</button></form></details></div>{% endif %}
<div class=card><h3>Connected Gmails</h3>{% for m in gmails %}<form method=post>CSRF<input type=hidden name=id value={{m.id}}>{{m.address}} ({{'demo' if m.demo else 'Gmail'}}, {{m.scanned or 'not scanned yet'}}) <button class=red name=action value=remove>Remove</button></form>{% else %}None yet{% endfor %}<a href=/scan>Go to scan</a></div>""",
        gmails=db("select * from gmails where user_id=?", g.user["id"]), ready=bool(os.getenv("GOOGLE_CLIENT_ID")), owner=is_owner())

def gapi(url, token=None, data=None):
    req = urllib.request.Request(url, urllib.parse.urlencode(data).encode() if data else None, {"Authorization": "Bearer " + token} if token else {})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read() or b"{}")

API = "https://gmail.googleapis.com/gmail/v1/users/me/"

@app.get("/oauth2callback")
def callback():
    state = session.pop("state", None)
    if not state or request.args.get("state") != state or "code" not in request.args:
        reason = request.args.get("error")
        flash("Google blocked access. Add this Gmail under Audience > Test users, and allow read-only access." if reason == "access_denied" else f"Gmail was not connected ({reason or 'session expired, try again'}).")
        return redirect("/connect-gmail")
    try:
        token = gapi("https://oauth2.googleapis.com/token", data=dict(code=request.args["code"], client_id=os.environ["GOOGLE_CLIENT_ID"],
            client_secret=os.environ["GOOGLE_CLIENT_SECRET"], redirect_uri="http://localhost:5000/oauth2callback", grant_type="authorization_code"))["access_token"]
        TOKENS[add_gmail(gapi(API + "profile", token)["emailAddress"], 0)] = token
        flash("Gmail connected.")
        return redirect("/scan?auto=1")
    except OSError as e:
        detail = e.read().decode(errors="replace")[:300] if hasattr(e, "read") else str(e)
        flash("Google said: " + detail + " (Check the Client secret and that Gmail API is enabled.)")
    return redirect("/connect-gmail")

def gmail_messages(token):
    q = 'subject:(verify OR welcome OR "confirm your" OR "account created" OR "activate your" OR "thanks for signing up")'
    page_token, ids = "", []
    while len(ids) < 500:
        res = gapi(API + "messages?" + urllib.parse.urlencode({"q": q, "maxResults": 100, "pageToken": page_token}), token)
        ids += res.get("messages", []); page_token = res.get("nextPageToken")
        if not page_token: break
    for m in ids:
        msg = gapi(API + f"messages/{m['id']}?format=metadata&metadataHeaders=From&metadataHeaders=Subject", token)
        head = {h["name"].lower(): h["value"] for h in msg["payload"]["headers"]}
        yield head.get("from", ""), head.get("subject", ""), datetime.fromtimestamp(int(msg["internalDate"]) / 1000, timezone.utc).date().isoformat()

DEMO = {"demo1@example.com": "hdfcbank.com:2023-08-31 amazon.in:2023-12-09 coursera.org:2024-08-15 instagram.com:2022-11-04 netflix.com:2024-06-26 paytm.com:2026-09-04 github.com:2025-01-12",
        "demo2@example.com": "facebook.com:2022-04-18 flipkart.com:2024-10-04 netflix.com:2026-02-16 leetcode.com:2025-11-08 linkedin.com:2025-04-22",
        "demo3@example.com": "naukri.com:2026-02-16 spotify.com:2026-10-24 myntra.com:2026-05-07"}

@app.route("/scan", methods=["GET", "POST"])
def scan():
    gmails = db("select * from gmails where user_id=?", g.user["id"])
    if request.method == "POST":
        found = 0
        for m in gmails:
            if m["demo"]:
                mails = [(f"x@{d}", "Welcome to " + d, day) for d, day in (s.split(":") for s in DEMO[m["address"]].split())]
            elif m["id"] in TOKENS:
                try: mails = list(gmail_messages(TOKENS[m["id"]]))
                except OSError:
                    flash(f"Could not scan {m['address']}. Connect it again."); continue
            else:
                flash(f"Connect {m['address']} again to scan it."); continue
            for sender, subject, day in mails:
                d, why = domain_of(sender), evidence(subject)
                if not d or not why: continue
                found += not db("select 1 from sites where gmail_id=? and domain=?", m["id"], d)
                db("insert into sites(gmail_id,domain,category,first_seen,evidence) values(?,?,?,?,?) on conflict(gmail_id,domain) do update set first_seen=min(first_seen,excluded.first_seen)", m["id"], d, category(d), day, why)
            db("update gmails set scanned=? where id=?", f"scanned {date.today()}", m["id"])
        if gmails:
            db("insert into history(user_id,at,score,found) values(?,?,?,?)", g.user["id"], datetime.now().strftime("%d %b %H:%M"), score(websites(g.user["id"])), found)
        flash(f"Scan finished. {found} new accounts found." if gmails else "Connect a Gmail first.")
        return redirect("/dashboard")
    return page("<div class=card><h2>Scan</h2><ul>{% for m in gmails %}<li>{{m.address}}{% endfor %}</ul><form method=post onsubmit=\"this.lastElementChild.textContent='Scanning, please wait...'\">CSRF<button>Scan now</button></form></div>{% if request.args.auto %}<script>document.querySelector('main form').requestSubmit()</script>{% endif %}", gmails=gmails)

RISK = """<div class=card><h2>Risk analysis</h2><p>Points: Finance 2, Shopping or Social 1, older than 2 years 1. High is 3 or more, Medium is 2, Low is below 2. This is a simple guide. It does not detect hacks or leaked passwords.</p></div>
<div class=card><table><tr><th>Website<th>Gmail<th>Risk<th>Why<th>What to do</tr>{% for r in rows %}<tr><td>{{r.domain}}<td>{{r.address}}<td><span class="tag {{r.risk}}">{{r.risk}}</span><td>{{r.why}}<td>{{r.fix}}</tr>{% else %}<tr><td colspan=5>No results yet. <a href=/scan>Run a scan</a></tr>{% endfor %}</table></div>"""

def is_owner():
    return g.user["id"] == db("select min(id) m from users")[0]["m"]

def risk_page(rows):
    order = {"High": 0, "Medium": 1, "Low": 2}
    body = RISK if g.user else RISK.replace("href=/scan", "href=/demo?view=scan")
    return page(body, rows=sorted(rows, key=lambda r: order[r["risk"]]))

@app.get("/risk")
def risk():
    return risk_page(websites(g.user["id"]))

@app.post("/google-setup")
def google_setup():
    if not is_owner(): abort(403)
    cid, key = request.form["client_id"].strip(), request.form["client_secret"].strip()
    if re.fullmatch(r"[\w.-]+\.apps\.googleusercontent\.com", cid) and re.fullmatch(r"[\w-]{10,}", key):
        with open(".env", "w") as f:
            f.write(f"GOOGLE_CLIENT_ID={cid}\nGOOGLE_CLIENT_SECRET={key}\n")
        os.environ.update(GOOGLE_CLIENT_ID=cid, GOOGLE_CLIENT_SECRET=key)
        flash("Saved. Now click Connect a Gmail.")
    else:
        flash("That does not look right. Copy the Client ID and Client secret again.")
    return redirect("/connect-gmail")

@app.route("/settings", methods=["GET", "POST"])
def settings():
    if request.method == "POST":
        f = request.form; uid = g.user["id"]; action = f["action"]
        if action == "password":
            if check_password_hash(g.user["pw"], f["old"]) and len(f["new"]) >= 8:
                db("update users set pw=? where id=?", generate_password_hash(f["new"]), uid); flash("Password changed.")
            else: flash("Check your current password. The new one needs 8+ characters.")
        elif action == "logout": session.clear(); return redirect("/")
        else:
            for m in db("select id from gmails where user_id=?", uid): TOKENS.pop(m["id"], None)
            db("delete from gmails where user_id=?", uid); db("delete from history where user_id=?", uid)
            if action == "account":
                db("delete from users where id=?", uid); session.clear(); return redirect("/")
            flash("Saved data deleted.")
    return page("""<div class=card><h2>Settings</h2><p>{{g.user.name}}, {{g.user.email}}</p><form method=post>CSRF<input type=password name=old placeholder='Current password'> <input type=password name=new placeholder='New password'> <button name=action value=password>Change password</button></form>
<form method=post onsubmit="return confirm('This cannot be undone. Continue?')">CSRF<button class=red name=action value=data>Delete all my saved data</button> <button class=red name=action value=account>Delete account</button></form>
<form method=post>CSRF<button name=action value=logout>Log out</button></form><p>Also remove the app under your Google Account's third-party access.</p></div>""")

@app.get("/privacy")
def privacy():
    return page("<div class=card><h2>Privacy and security</h2><p>Stored in a database file on this computer: your name, email, password hash, connected Gmail addresses, website domains, categories, dates and scan scores. Subjects are read during a scan to detect signups. Subjects, email bodies and attachments are never stored.</p><p>Gmail access is read-only. Access tokens are held in memory and are lost when the app stops. You can delete your data or account in Settings.</p></div>")

@app.errorhandler(404)
def missing(_):
    return page("<div class='card auth'><h2>Page not found</h2><p><a href=/>Back to home</a></p></div>"), 404

if __name__ == "__main__":
    threading.Timer(1.5, webbrowser.open, ["http://localhost:5000"]).start()
    app.run(host="localhost", port=5000)
