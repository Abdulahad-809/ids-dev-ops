"""ML inference microservice (Flask) for the CICIDS 2017 Random Forest.

This service is internal: only the PHP backend calls it, over the Docker
network. It does model work only (load, preprocess, predict). Users,
detection records, CSV handling and metrics live in backend-php/.

Run locally:  python app.py   (listens on http://127.0.0.1:5000)
"""

import os

import pandas as pd
from flask import Flask, jsonify, request

from ids.model import FeatureError, IntrusionDetector
from ids.samples import SAMPLES

MAX_FLOWS_PER_REQUEST = int(os.environ.get("ML_MAX_FLOWS", "20000"))


def create_app(model_path=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024 * 1024
    detector = IntrusionDetector(model_path) if model_path else IntrusionDetector()

    @app.get("/health")
    def health():
        return jsonify(status="ok", service="ml-service", model_loaded=True,
                       n_features=len(detector.features))

    @app.get("/model")
    def model_info():
        return jsonify(detector.info())

    @app.get("/features")
    def features():
        return jsonify(features=detector.features, ignored=detector.ignored_columns())

    @app.get("/samples")
    def samples():
        return jsonify(SAMPLES)

    @app.post("/predict")
    def predict():
        """Body: {"flows": [{feature: value, ...}, ...], "strict": false}.

        Missing features are filled with 0 unless strict is true. Rows with
        non-numeric or infinite values come back as prediction "INVALID".
        """
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("flows"), list):
            return jsonify(error='Send JSON: {"flows": [{feature: value, ...}]}'), 400
        flows = payload["flows"]
        if not flows:
            return jsonify(error="No flows supplied."), 400
        if len(flows) > MAX_FLOWS_PER_REQUEST:
            return jsonify(error=f"At most {MAX_FLOWS_PER_REQUEST} flows per request."), 413
        if not all(isinstance(f, dict) for f in flows):
            return jsonify(error="Each flow must be a JSON object of feature: value."), 400

        try:
            results = detector.predict_frame(pd.DataFrame(flows),
                                             fill_missing=not payload.get("strict", False))
        except FeatureError as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(results=results)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "5000")),
            debug=os.environ.get("FLASK_DEBUG") == "1")
