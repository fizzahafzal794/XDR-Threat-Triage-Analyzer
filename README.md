# XDR-Threat-Triage-Analyzer
Automated Cybersecurity XDR Log Analyzer &amp; Cyber Risk Exposure Management (CREM) triage dashboard built with Python, Pandas, Plotly, and Streamlit.
# 🔐 Automated Cybersecurity XDR Threat Triage & CREM Analyzer

An enterprise security operations (SOC) and **Extended Detection and Response (XDR)** triage dashboard built with **Python, Pandas, Plotly, and Streamlit**. Inspired by modern enterprise endpoint protection and **Cyber Risk Exposure Management (CREM)** workflows.

## 🎯 Key Security Capabilities
- **Automated Risk Scoring & Prioritization:** Evaluates endpoint telemetry, MITRE ATT&CK tactics, and CVSS scores to classify incidents into `Critical`, `High`, `Medium`, and `Low` severity tiers.
- **Workbench Root-Cause Mapping:** Aggregates multi-layer alerts across endpoints, email gateways, and cloud identities to highlight compromised hosts and attack vectors.
- **Automated Playbook Recommendations:** Suggests immediate containment actions (e.g., host isolation, token revocation, hash blacklisting) based on detected MITRE ATT&CK techniques.

## 🛠️ Tech Stack
- **Language:** Python 3.10+
- **Data Processing:** Pandas, NumPy
- **Interactive Visualization:** Plotly Express
- **Frontend Dashboard:** Streamlit

## 🚀 How to Run Locally
1. Clone the repository:
   ```bash
   git clone https://github.com
   cd XDR-Threat-Triage-Analyzer
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Launch the SOC dashboard:
   ```bash
   streamlit run app.py
   ```
