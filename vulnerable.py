"""DELIBERATELY INSECURE demo for coursework. Run only on your own computer."""
import sqlite3
from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE users(username TEXT, password TEXT)")
db.execute("INSERT INTO users VALUES('admin','secret123')")   # plain text: bad

@app.route("/", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u, p = request.form["username"], request.form["password"]
        # FLAW 1, SQL injection: input is pasted into the query
        row = db.execute(f"SELECT * FROM users WHERE username='{u}' AND password='{p}'").fetchone()
        # FLAW 2, cross-site scripting: input is returned as raw HTML
        msg = "Logged in" if row else f"No match for {u}"
    return f"""<h1>Insecure login</h1><form method=post>
      <input name=username placeholder=username><input name=password placeholder=password>
      <button>Sign in</button></form><p>{msg}</p>"""

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
