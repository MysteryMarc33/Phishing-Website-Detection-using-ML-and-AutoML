import os
import pickle
import numpy as np
from flask import Flask, request, jsonify, render_template
from feature_extractor import extract_features

app = Flask(__name__)

# Load the trained machine learning model
MODEL_PATH = "phishing_model.pkl"
model = None

try:
    if os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            model = pickle.load(f)
        print("Success: Machine learning model loaded successfully.")
    else:
        print("Error: Model file not found. Please run train.py first.")
except Exception as e:
    print(f"Error loading model: {e}")

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/predict", methods=["POST"])
def predict():
    if model is None:
        return jsonify({"error": "Machine learning model is not loaded."}), 500
        
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "No URL provided."}), 400
        
    url = data["url"].strip()
    if not url:
        return jsonify({"error": "URL cannot be empty."}), 400
        
    try:
        # Extract features from the URL
        features_dict, feature_vector = extract_features(url)
        
        # Reshape for model prediction
        features_arr = np.array([feature_vector])
        
        # Run prediction
        prediction = int(model.predict(features_arr)[0])
        probabilities = model.predict_proba(features_arr)[0]
        phishing_probability = float(probabilities[1])
        
        # Determine classification and confidence level
        if prediction == 1:
            result = "Phishing"
            confidence = phishing_probability * 100
        else:
            result = "Legitimate"
            confidence = (1 - phishing_probability) * 100
            
        # Return response payload
        return jsonify({
            "url": url,
            "result": result,
            "confidence": round(confidence, 2),
            "phishing_probability": round(phishing_probability, 4),
            "features": features_dict
        })
        
    except Exception as e:
        return jsonify({"error": f"An error occurred during analysis: {str(e)}"}), 500

if __name__ == "__main__":
    # Host on localhost:5000
    app.run(debug=True, host="127.0.0.1", port=5000)
