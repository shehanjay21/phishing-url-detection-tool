# Phishing URL Detection Tool

A defensive cybersecurity + machine learning portfolio project that predicts whether a URL looks **Legitimate** or **Suspicious/Phishing** using URL-based features.

> Ethical note: This tool is for defensive learning and awareness only. It does not visit, scan, attack, or interact with websites. It only analyzes the text structure of a URL.

## Project Goal

Phishing attacks often use deceptive URLs to trick users into entering sensitive information. This project extracts safe, text-based URL features and uses a machine learning model to classify URLs as:

- Legitimate
- Suspicious / Phishing

## Features

- URL feature extraction without opening the website
- ML model training using Random Forest
- Streamlit web dashboard
- Risk score and prediction explanation
- Safe example dataset included
- Easy to replace with a real public dataset

## Tech Stack

- Python
- pandas
- scikit-learn
- joblib
- Streamlit

## Folder Structure

```text
phishing_url_detection_tool/
│
├── app.py
├── train_model.py
├── feature_extraction.py
├── requirements.txt
├── data/
│   └── sample_urls.csv
├── models/
│   └── phishing_url_model.pkl
└── README.md
```

## How to Run

### 1. Create a virtual environment

```bash
python -m venv venv
```

### 2. Activate it

Windows:

```bash
venv\Scripts\activate
```

Mac/Linux:

```bash
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Train the model

```bash
python train_model.py
```

### 5. Run the Streamlit app

```bash
streamlit run app.py
```

## Dataset Format

Your CSV file should have this format:

```csv
url,label
https://www.example.com,0
https://login-update-example.test/verify,1
```

Where:

- `0` = Legitimate
- `1` = Suspicious / Phishing

## Suggested Future Improvements

- Use a larger public dataset
- Add SHAP explainability
- Add model comparison: Logistic Regression, Random Forest, XGBoost
- Add a downloadable PDF security report
- Add browser extension prototype
- Add Google Safe Browsing API check as an optional feature

## LinkedIn Post Template

I built a cybersecurity ML project: **Phishing URL Detection Tool**.

This tool analyzes URL structure and predicts whether a link appears legitimate or suspicious. It does not open or interact with websites, making it safe for defensive learning.

Key features:
- URL-based feature extraction
- Machine learning classification
- Risk score dashboard
- Streamlit user interface
- Ethical cybersecurity disclaimer

This project helped me understand phishing indicators, secure user awareness, and how machine learning can support cyber defense.

#CyberSecurity #MachineLearning #Python #Streamlit #InfoSec #StudentProjects #Portfolio
