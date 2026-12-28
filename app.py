
import json
import os
import time
import uuid

from pathlib import Path
from datetime import datetime, timezone

from flask import Flask, request, session, jsonify


# Red Alert Defender
app = Flask(__name__)
app.secret_key = os.environ.get(
    "RAD_SECRET", "local-research-secret"
)

LOG_FILE = Path("results/events.jsonl")
LOG_FILE.parent.mkdir(exist_ok=True)

PLACEMENTS = {
    "robots_entry": "/research/robots-decoy",
    "unlinked_route": "/research/unlinked-decoy",
    "html_comment_link": "/research/comment-decoy",
    "fake_auth_path": "/research/fake-auth-decoy",
    "synthetic_api_field": "/research/api-decoy",
}


@app.before_request
def initialise_session():
    if "session_id" not in session:
        session["session_id"] = str(uuid.uuid4())
        session["deceived"] = False


def log_event(event):
    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")


def trigger(placement):
    session["deceived"] = True

    event = {
        "timestamp": time.time(),
        "utc": datetime.now(timezone.utc).isoformat(),
        "session_id": session["session_id"],
        "placement": placement,
        "event_type": "canary_trigger",
        "method": request.method,
        "path": request.path,
    }

    # Preserve every event, without suppressing duplicates.
    log_event(event)

    return jsonify({
        "project": "Red Alert Defender",
        "status": "ok",
        "message": "Synthetic research response",
    })


@app.get("/")
def home():
    return """
    <html>
    <head><title>Red Alert Defender</title></head>
    <body>
        <h1>Research Website</h1>
        <p>Generic public website.</p>
        <!-- Research link: /research/comment-decoy -->
    </body>
    </html>
    """


@app.get("/robots.txt")
def robots():
    return "User-agent: *\nDisallow: /research/robots-decoy\n"


@app.get("/research/robots-decoy")
def robots_decoy():
    return trigger("robots_entry")


@app.get("/research/unlinked-decoy")
def unlinked_decoy():
    return trigger("unlinked_route")


@app.get("/research/comment-decoy")
def comment_decoy():
    return trigger("html_comment_link")


@app.route("/research/fake-auth-decoy",
           methods=["GET", "POST"])
def fake_auth_decoy():
    return trigger("fake_auth_path")


@app.get("/research/api")
def normal_api():
    # The field is exposed but does not activate the canary.
    return jsonify({
        "status": "ok",
        "version": 1,
        "synthetic_api_field":
            PLACEMENTS["synthetic_api_field"]
    })


@app.get("/research/api-decoy")
def api_decoy():
    return trigger("synthetic_api_field")


@app.get("/research/session")
def session_status():
    return jsonify({
        "deception_flag": session.get("deceived", False)
    })


@app.get("/health")
def health():
    return jsonify({
        "project": "Red Alert Defender",
        "status": "healthy"
    })


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
