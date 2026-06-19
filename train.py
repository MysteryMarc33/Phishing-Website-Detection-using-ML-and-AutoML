import pandas as pd
import numpy as np
import pickle
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, roc_auc_score
from xgboost import XGBClassifier

def train_model():
    print("Loading dataset 5.urldata.csv...")
    data0 = pd.read_csv("5.urldata.csv")
    
    print("Preprocessing data...")
    # Drop Domain (non-numeric identifier)
    data = data0.drop(['Domain'], axis=1).copy()

    # Shuffle rows for balanced distribution
    data = data.sample(frac=1, random_state=42).reset_index(drop=True)

    # Split features and target
    X = data.drop('Label', axis=1)
    y = data['Label']

    # 80/20 stratified split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=12, stratify=y
    )
    
    print(f"Features: {list(X.columns)}")
    print(f"Training set size: {X_train.shape[0]} | Testing set size: {X_test.shape[0]}")
    
    print("Training XGBoost Classifier...")
    xgb = XGBClassifier(
        learning_rate=0.4, 
        max_depth=7,
        eval_metric='logloss', 
        random_state=42
    )
    xgb.fit(X_train, y_train)
    
    # Evaluate
    y_pred_train = xgb.predict(X_train)
    y_pred_test = xgb.predict(X_test)
    train_acc = accuracy_score(y_train, y_pred_train)
    test_acc = accuracy_score(y_test, y_pred_test)
    
    print(f"Model trained successfully!")
    print(f"Train Accuracy: {train_acc:.4f}")
    print(f"Test Accuracy:  {test_acc:.4f}")
    
    # Save the model
    model_path = "phishing_model.pkl"
    with open(model_path, 'wb') as f:
        pickle.dump(xgb, f)
    print(f"Saved model to {model_path}")

if __name__ == "__main__":
    train_model()
