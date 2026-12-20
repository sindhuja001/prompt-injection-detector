"""Web app: serves the UI and a JSON API around InjectionDetector.

Run locally:   python app.py
Production:    gunicorn app:app --bind 0.0.0.0:$PORT
"""
import os

from flask import Flask, jsonify, request, send_from_directory

from injection_detector import InjectionDetector

MAX_CHARS = 20000

app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 128 * 1024  # reject huge request bodies

detector = InjectionDetector(max_length=MAX_CHARS)


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/analyze")
def analyze():
    data = request.get_json(silent=True) or {}
    text = data.get("text")
    if not isinstance(text, str):
        return jsonify(error="Send JSON like {\"text\": \"...\"}"), 400
    if len(text) > MAX_CHARS:
        return jsonify(error=f"Text too long (max {MAX_CHARS} characters)"), 413
    return jsonify(detector.analyze(text).to_dict())


@app.errorhandler(413)
def too_large(_e):
    return jsonify(error="Request too large"), 413


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
