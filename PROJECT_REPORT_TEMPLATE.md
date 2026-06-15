# Phishing URL Detection Tool - Mini Report

## 1. Introduction

Phishing is a cyber threat where attackers use deceptive links to trick users into sharing sensitive information. This project uses machine learning to detect suspicious URL patterns.

## 2. Objective

The objective is to build a defensive tool that classifies URLs as legitimate or suspicious using URL-text features.

## 3. Methodology

The system follows these steps:

1. User enters a URL.
2. The system extracts URL-based features.
3. A trained machine learning model predicts the class.
4. The dashboard displays the prediction, risk score, and explanation.

## 4. Features Extracted

- URL length
- Hostname length
- Path length
- Number of dots
- Number of hyphens
- Number of special characters
- HTTPS usage
- IP address usage
- Subdomain count
- Suspicious keyword count

## 5. Model

The current version uses Random Forest because it works well with tabular features and can handle non-linear patterns.

## 6. Ethical Considerations

This project does not open or scan websites. It only analyzes URL text. It is designed for awareness, education, and defensive cybersecurity learning.

## 7. Future Work

- Train with a larger public dataset
- Add SHAP explainability
- Compare multiple ML models
- Add PDF report generation
- Add optional Safe Browsing API lookup
