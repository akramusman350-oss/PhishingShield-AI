# app.py
# d:\PhishingShield\app.py
# Flask server for PhishShield AI

from flask import Flask, request, jsonify
from flask_cors import CORS
import time

from hybrid_engine import predict
from cache_manager import get_cache

app = Flask(__name__)
CORS(app)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "service": "PhishShield AI - HOTFIX TEST",
        "time": time.time(),
    })


@app.route("/predict", methods=["POST"])
def predict_url():
    """Main prediction endpoint."""
    try:
        data = request.get_json()
        if not data or "url" not in data:
            return jsonify({"error": "Missing url"}), 400

        url = str(data["url"]).strip()
        if not url:
            return jsonify({"error": "Empty url"}), 400
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        result = predict(url)
        return jsonify(result), 200

    except Exception as e:
        import traceback
        return jsonify({
            "error": str(e),
            "trace": traceback.format_exc(),
        }), 500


@app.route("/stats", methods=["GET"])
def stats():
    try:
        days = int(request.args.get("days", 7))
        cache = get_cache()
        data = cache.get_statistics(days)
        return jsonify(data), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/test", methods=["GET"])
def test():
    """Quick validation endpoint."""
    test_urls = [
        ("https://www.google.com",              "SAFE"),
        ("http://abc.paypol.io",                "PHISHING"),
        ("https://googie.com",                  "PHISHING"),
        ("http://paypal.com.secure-login.xyz",  "PHISHING"),
        ("https://aol-108318.weeblysite.com",   "PHISHING"),
        ("http://192.168.1.1/bank/login",       "PHISHING"),
        ("https://legit-site.com/login?redirect=http://attacker-site.net", "PHISHING")
    ]
    results = []
    for url, expected in test_urls:
        r = predict(url)
        results.append({
            "url": url,
            "expected": expected,
            "got": r["verdict"],
            "match": r["verdict"] == expected,
            "confidence": round(r["confidence"], 4),
            "source": r["source"],
            "rules": r.get("rules_triggered", []),
        })
    matches = sum(1 for r in results if r["match"])
    return jsonify({
        "results": results,
        "accuracy": f"{matches}/{len(results)}",
    })


@app.route("/cache/clear", methods=["POST"])
def clear_cache():
    try:
        cache = get_cache()
        deleted = cache.cleanup_expired()
        return jsonify({"success": True, "deleted_entries": deleted}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print(" PhishShield AI - Hybrid Engine Server v4")
    print("=" * 60)
    print(" Predict: http://127.0.0.1:5000/predict")
    print(" Health:  http://127.0.0.1:5000/health")
    print(" Test:    http://127.0.0.1:5000/test")
    print(" Stats:   http://127.0.0.1:5000/stats")
    print("=" * 60 + "\n")

    app.run(host="127.0.0.1", port=5000, debug=False)
