# anomaly_detection.py
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os

MODEL_PATH = 'models/anomaly_detector.joblib'
SCALER_PATH = 'models/scaler.joblib'

class AnomalyDetector:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.features = [
            'src_port', 'dst_port', 'length'
        ]
        
    def is_trained(self):
        """Check if model is already trained"""
        return os.path.exists(MODEL_PATH) and os.path.exists(SCALER_PATH)
    
    def load_model(self):
        """Load trained model and scaler"""
        self.model = joblib.load(MODEL_PATH)
        self.scaler = joblib.load(SCALER_PATH)
    
    def train_model(self, training_data_path):
        """Train the anomaly detection model"""
        # Load and preprocess training data
        data = pd.read_csv(training_data_path)
        X = data[self.features].fillna(0)
        
        # Scale features
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)
        
        # Train Isolation Forest
        self.model = IsolationForest(
            n_estimators=200, # More trees for better accuracy
            contamination=0.01, # Expect more anomalies during testing
            random_state=42
        )
        self.model.fit(X_scaled)
        
        # Save model and scaler
        os.makedirs('models', exist_ok=True)
        joblib.dump(self.model, MODEL_PATH)
        joblib.dump(self.scaler, SCALER_PATH)
    
    def detect(self, packet_info):
        """Detect anomalies in packet data"""
        if not self.is_trained():
            return 0.0
            
        if self.model is None:
            self.load_model()
        
        # Prepare features
        features = {
            'src_port': packet_info.get('src_port', 0),
            'dst_port': packet_info.get('dst_port', 0),
            'length': packet_info.get('length', 0)
        }
        X = pd.DataFrame([features])[self.features]
        X_scaled = self.scaler.transform(X)
        
        # Get anomaly score (-1 is anomalous, 1 is normal)
        score = self.model.decision_function(X_scaled)[0]
        
        # Convert to probability-like value (0-1 where 1 is anomalous)
        anomaly_prob = (1 - (score + 1) / 2)
        return anomaly_prob
    
# Manually inject attack packets
# ad = AnomalyDetector()
# attack = {
#     'src_port': 443,
#     'dst_port': 21,
#     'length': 1000
# }
# print(f"Attack score: {ad.detect(attack):.2f}")  # Should be >0.7