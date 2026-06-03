from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import joblib
import pandas as pd
from feature_extractor import extract_features

app = FastAPI(title="Phishing Detection Core")

# Load model and encoder at startup so they are fast
try:
    model = joblib.load('phishing_xgboost_model.pkl')
    encoder = joblib.load('label_encoder.pkl')
    
    # We extract the feature names the model expects from the trained model
    expected_features = model.feature_names_in_
except Exception as e:
    print(f"Error loading models: {e}")

class URLRequest(BaseModel):
    url: str

@app.post("/analyze-url")
async def analyze(request: URLRequest):
    try:
        # 1. Extract the 89 features from the raw URL
        raw_features = extract_features(request.url)
        
        # 2. Convert to DataFrame and ensure columns match the training data exactly
        df_features = pd.DataFrame([raw_features])
        
        # Ensure we only have the columns the model expects, in the exact order
        # Missing columns will be filled with 0
        for col in expected_features:
            if col not in df_features.columns:
                df_features[col] = 0
        df_features = df_features[expected_features]

        # 3. Make Prediction
        prediction_num = model.predict(df_features)[0]
        prediction_label = encoder.inverse_transform([prediction_num])[0]
        
        # 4. Get Confidence Score
        probabilities = model.predict_proba(df_features)[0]
        confidence = float(max(probabilities))

        return {
            "url": request.url,
            "verdict": prediction_label,
            "confidence": round(confidence, 4)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
