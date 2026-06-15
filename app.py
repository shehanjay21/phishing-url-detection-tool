from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd
import streamlit as st

from feature_extraction import extract_features


MODEL_PATH = Path("models/phishing_url_model.pkl")


st.set_page_config(
    page_title="Phishing URL Detection Tool",
    page_icon="🛡️",
    layout="wide"
)


CUSTOM_CSS = """
<style>
.main-title {
    font-size: 42px;
    font-weight: 800;
    margin-bottom: 5px;
}
.sub-title {
    font-size: 18px;
    color: #c9c9c9;
    margin-bottom: 25px;
}
.info-box {
    background-color: #1f2937;
    padding: 18px;
    border-radius: 12px;
    border-left: 5px solid #38bdf8;
    margin-bottom: 20px;
}
.safe-box {
    background-color: #143d2b;
    padding: 18px;
    border-radius: 12px;
    border-left: 5px solid #22c55e;
}
.risk-box {
    background-color: #4a1f2a;
    padding: 18px;
    border-radius: 12px;
    border-left: 5px solid #ef4444;
}
.warning-box {
    background-color: #423611;
    padding: 18px;
    border-radius: 12px;
    border-left: 5px solid #facc15;
}
.small-text {
    font-size: 14px;
    color: #b5b5b5;
}
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


@st.cache_resource
def load_model():
    if not MODEL_PATH.exists():
        return None
    return joblib.load(MODEL_PATH)


def normalize_url(user_url: str) -> str:
    user_url = user_url.strip()
    if user_url and "://" not in user_url:
        user_url = "http://" + user_url
    return user_url


def get_risk_level(probability: float) -> str:
    if probability >= 0.75:
        return "High Risk"
    if probability >= 0.45:
        return "Medium Risk"
    return "Low Risk"


def build_explanation(features: dict) -> list:
    explanation_points = []

    if features["url_length"] > 75:
        explanation_points.append("The URL is unusually long, which is common in deceptive links.")

    if features["has_ip_address"] == 1:
        explanation_points.append("The hostname appears to use an IP address instead of a normal domain name.")

    if features["at_symbol_count"] > 0:
        explanation_points.append("The URL contains an '@' symbol, which can hide the real destination.")

    if features["hyphen_count"] >= 2:
        explanation_points.append("The URL contains multiple hyphens, which may be used to imitate trusted brands.")

    if features["suspicious_word_count"] > 0:
        explanation_points.append("The URL contains words commonly seen in suspicious links, such as login, verify, update, or account.")

    if features["uses_https"] == 0:
        explanation_points.append("The URL does not use HTTPS.")

    if features["subdomain_count"] >= 3:
        explanation_points.append("The URL contains many subdomains, which can make the destination harder to understand.")

    if not explanation_points:
        explanation_points.append("No major suspicious URL-text pattern was detected by the feature rules.")

    return explanation_points


def get_domain(url: str) -> str:
    parsed = urlparse(url)
    return parsed.netloc if parsed.netloc else "Not detected"


bundle = load_model()

if bundle is None:
    st.error("Model not found. Please run `python train_model.py` first.")
    st.stop()

model = bundle["model"]
feature_names = bundle["feature_names"]


with st.sidebar:
    st.title("🛡️ Project Info")
    st.write("**Project:** Phishing URL Detection Tool")
    st.write("**Type:** Defensive Cybersecurity + ML")
    st.write("**Model:** Random Forest Classifier")
    st.write("**Input:** URL text only")
    st.write("**Output:** Legitimate or Suspicious")

    st.divider()

    st.warning(
        "This tool does not open, scan, attack, or interact with any website. "
        "It only analyzes the text structure of the URL."
    )

    st.divider()

    st.write("### Portfolio Skills Shown")
    st.write("- Cybersecurity awareness")
    st.write("- URL feature extraction")
    st.write("- Machine learning")
    st.write("- Streamlit dashboard")
    st.write("- Ethical security design")


st.markdown('<div class="main-title">🛡️ Phishing URL Detection Tool</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="sub-title">A defensive machine learning tool that analyzes URL text patterns and predicts whether a link appears legitimate or suspicious.</div>',
    unsafe_allow_html=True
)

st.markdown(
    """
    <div class="info-box">
    <b>Ethical Safety Note:</b> This application does not visit or scan websites.
    It only extracts features from the URL text entered by the user.
    </div>
    """,
    unsafe_allow_html=True
)


tab1, tab2, tab3 = st.tabs(["🔍 URL Analysis", "📊 Model Features", "📘 About Project"])


with tab1:
    st.subheader("Analyze a URL")

    example = st.selectbox(
        "Choose an example or enter your own URL:",
        [
            "Custom URL",
            "Legitimate example - https://www.google.com",
            "Legitimate example - https://www.wikipedia.org",
            "Suspicious example - http://login-update-account-security.test/verify",
            "Suspicious example - http://secure-bank-confirm-password.test/signin",
        ]
    )

    default_url = ""

    if "https://www.google.com" in example:
        default_url = "https://www.google.com"
    elif "https://www.wikipedia.org" in example:
        default_url = "https://www.wikipedia.org"
    elif "login-update-account-security" in example:
        default_url = "http://login-update-account-security.test/verify"
    elif "secure-bank-confirm-password" in example:
        default_url = "http://secure-bank-confirm-password.test/signin"

    url = st.text_input(
        "Enter URL:",
        value=default_url,
        placeholder="https://www.example.com"
    )

    analyze_btn = st.button("Analyze URL", type="primary")

    if analyze_btn:
        if not url.strip():
            st.error("Please enter a URL before analyzing.")
        else:
            clean_url = normalize_url(url)
            features = extract_features(clean_url)
            X = pd.DataFrame([features])[feature_names]

            prediction = int(model.predict(X)[0])
            probability = float(model.predict_proba(X)[0][1])
            risk_score = probability * 100
            risk_level = get_risk_level(probability)
            domain = get_domain(clean_url)

            st.divider()
            st.subheader("Prediction Result")

            col1, col2, col3 = st.columns(3)

            with col1:
                if prediction == 1:
                    st.metric("Prediction", "Suspicious")
                else:
                    st.metric("Prediction", "Legitimate")

            with col2:
                st.metric("Suspicious Risk Score", f"{risk_score:.2f}%")

            with col3:
                st.metric("Risk Level", risk_level)

            if prediction == 1:
                st.markdown(
                    """
                    <div class="risk-box">
                    <h3>⚠️ Suspicious / Possible Phishing</h3>
                    <p>This URL contains patterns that are commonly found in suspicious links.</p>
                    </div>
                    """,
                    unsafe_allow_html=True
                )
            elif risk_level == "Medium Risk":
                st.markdown(
                    """
                    <div class="warning-box">
                    <h3>⚠️ Medium Risk</h3>
                    <p>The URL is not clearly phishing, but it contains some suspicious patterns.</p>
                    </div>
                    """,
                    unsafe_allow_html=True
                )
            else:
                st.markdown(
                    """
                    <div class="safe-box">
                    <h3>✅ Likely Legitimate</h3>
                    <p>No strong suspicious URL pattern was detected by the model.</p>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

            st.write("### URL Summary")

            summary_df = pd.DataFrame(
                {
                    "Item": ["Entered URL", "Detected Domain", "HTTPS Used", "URL Length"],
                    "Value": [
                        clean_url,
                        domain,
                        "Yes" if features["uses_https"] == 1 else "No",
                        features["url_length"],
                    ],
                }
            )
            st.dataframe(summary_df, use_container_width=True, hide_index=True)

            st.write("### Basic Explanation")
            for point in build_explanation(features):
                st.write(f"- {point}")

            st.write("### Safety Recommendation")
            if prediction == 1 or risk_level in ["High Risk", "Medium Risk"]:
                st.write(
                    "Do not enter passwords, card details, or personal information on this link unless you can verify the source from an official channel."
                )
            else:
                st.write(
                    "The URL appears low risk based on text patterns, but users should still verify the website source before entering sensitive information."
                )

            st.write("### Extracted URL Features")
            feature_table = X.T.reset_index()
            feature_table.columns = ["Feature", "Value"]
            st.dataframe(feature_table, use_container_width=True, hide_index=True)


with tab2:
    st.subheader("Model Feature Explanation")

    feature_info = pd.DataFrame(
        [
            ["url_length", "Total number of characters in the URL"],
            ["hostname_length", "Length of the domain/hostname"],
            ["path_length", "Length of the URL path after the domain"],
            ["dot_count", "Number of dots in the URL"],
            ["hyphen_count", "Number of hyphens in the URL"],
            ["at_symbol_count", "Number of '@' symbols"],
            ["question_mark_count", "Number of '?' symbols"],
            ["ampersand_count", "Number of '&' symbols"],
            ["equal_sign_count", "Number of '=' symbols"],
            ["slash_count", "Number of '/' symbols"],
            ["digit_count", "Number of numeric characters"],
            ["letter_count", "Number of alphabetic characters"],
            ["special_char_count", "Number of non-alphanumeric characters"],
            ["has_ip_address", "Checks whether the hostname is an IP address"],
            ["uses_https", "Checks whether the URL uses HTTPS"],
            ["subdomain_count", "Approximate number of subdomains"],
            ["suspicious_word_count", "Count of suspicious words such as login, verify, update, account"],
        ],
        columns=["Feature", "Meaning"]
    )

    st.dataframe(feature_info, use_container_width=True, hide_index=True)

    st.info(
        "These features are extracted safely from the URL text only. "
        "The system does not connect to the website."
    )


with tab3:
    st.subheader("About This Project")

    st.write(
        """
        This project is designed as a cybersecurity portfolio project.
        It demonstrates how machine learning can support phishing awareness by analyzing URL patterns.
        """
    )

    st.write("### System Workflow")
    st.write("1. User enters a URL")
    st.write("2. System extracts URL-based features")
    st.write("3. Trained ML model predicts legitimate or suspicious")
    st.write("4. Dashboard displays risk score and explanation")

    st.write("### Technologies Used")
    st.write("- Python")
    st.write("- pandas")
    st.write("- scikit-learn")
    st.write("- Random Forest Classifier")
    st.write("- Streamlit")

    st.write("### Future Improvements")
    st.write("- Train with a larger public phishing URL dataset")
    st.write("- Add SHAP explainability")
    st.write("- Compare multiple ML models")
    st.write("- Add downloadable PDF report")
    st.write("- Deploy the app online for portfolio demonstration")

st.divider()
st.markdown(
    '<p class="small-text">Built for ethical cybersecurity learning, awareness, and portfolio demonstration.</p>',
    unsafe_allow_html=True
)
