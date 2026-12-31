import streamlit as st
import pandas as pd
import plotly.express as px

st.set_page_config(
    page_title="XDR Threat Triage & CREM Analyzer",
    page_icon="🔐",
    layout="wide"
)

# Automated Playbook Mapping
PLAYBOOKS = {
    "Execution": "1. Isolate endpoint via XDR console. 2. Terminate parent process tree. 3. Block script SHA-256 hash globally.",
    "Initial Access": "1. Quarantine phishing email across all mailboxes. 2. Block sender domain/IP. 3. Reset user session tokens.",
    "Credential Access": "1. Force immediate Kerberos TGT & password reset. 2. Isolate Domain Controller/Host. 3. Audit privileged group memberships.",
    "Persistence": "1. Delete unauthorized scheduled task/registry key. 2. Run deep endpoint memory scan. 3. Review local admin accounts.",
    "Command and Control": "1. Sinkhole malicious C2 domain at firewall/DNS. 2. Isolate affected host. 3. Capture PCAP for IOC extraction.",
    "Impact": "1. CRITICAL: Immediately isolate host from network. 2. Snapshot volume state. 3. Activate Ransomware Incident Response Playbook.",
    "Lateral Movement": "1. Disable compromised service account. 2. Restrict SMB/RDP lateral traffic. 3. Audit recent authentication logs.",
    "Discovery": "1. Rate-limit internal scanning IP. 2. Verify host legitimacy with asset owner. 3. Monitor for follow-up exploitation.",
    "Exfiltration": "1. Block outbound destination IP/bucket immediately. 2. Isolate database server. 3. Assess data exposure scope."
}

@st.cache_data
def load_alerts():
    df = pd.read_csv("xdr_alerts.csv")
    criticality_weight = {"Low": 1.0, "Medium": 1.15, "High": 1.3, "Critical": 1.5}
    df["CREM_Risk_Score"] = (df["CVSS_Score"] * df["Asset_Criticality"].map(criticality_weight)).clip(upper=10.0).round(2)

    def classify_severity(score):
        if score >= 9.0:
            return "Critical"
        elif score >= 7.5:
            return "High"
        elif score >= 5.5:
            return "Medium"
        return "Low"

    df["Severity"] = df["CREM_Risk_Score"].apply(classify_severity)
    df["Recommended_Playbook"] = df["MITRE_Tactic"].map(PLAYBOOKS)
    return df

df = load_alerts()

# Sidebar Filters
st.sidebar.header("🛡️ XDR Workbench Filters")
severity_filter = st.sidebar.multiselect(
    "Filter by Severity:",
    options=["Critical", "High", "Medium", "Low"],
    default=["Critical", "High", "Medium", "Low"]
)
layer_filter = st.sidebar.multiselect(
    "Telemetry Sensor Layer:",
    options=df["Sensor_Layer"].unique(),
    default=df["Sensor_Layer"].unique()
)

filtered_df = df[(df["Severity"].isin(severity_filter)) & (df["Sensor_Layer"].isin(layer_filter))]

# Title & Header
st.title("🔐 XDR Threat Investigation & Cyber Risk Exposure (CREM) Workbench")
st.markdown("Automated multi-layer alert correlation, risk scoring, and incident response playbook triage.")

# KPI Metrics
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total XDR Alerts", len(filtered_df))
c2.metric("Critical Risk Alerts", len(filtered_df[filtered_df["Severity"] == "Critical"]))
c3.metric("Open Uncontained Threats", len(filtered_df[filtered_df["Status"] == "Open"]))
c4.metric("Avg CREM Risk Score", f"{filtered_df['CREM_Risk_Score'].mean():.2f} / 10" if not filtered_df.empty else "0.00")

st.divider()

# Charts
col_left, col_right = st.columns(2)

with col_left:
    st.subheader("Alerts by MITRE ATT&CK Tactic")
    tactic_counts = filtered_df["MITRE_Tactic"].value_counts().reset_index()
    tactic_counts.columns = ["MITRE_Tactic", "Count"]
    fig_tactic = px.bar(
        tactic_counts,
        x="Count",
        y="MITRE_Tactic",
        orientation="h",
        color="Count",
        color_continuous_scale="Reds"
    )
    st.plotly_chart(fig_tactic, use_container_width=True)

with col_right:
    st.subheader("Telemetry Distribution Across Sensor Layers")
    fig_layer = px.pie(
        filtered_df,
        names="Sensor_Layer",
        hole=0.45,
        color_discrete_sequence=px.colors.qualitative.Set2
    )
    st.plotly_chart(fig_layer, use_container_width=True)

# Workbench Root-Cause & Playbook Triage
st.subheader("🚨 Workbench Incident Triage & Automated Response Playbooks")
selected_alert = st.selectbox(
    "Select an Alert ID to inspect Root Cause & Automated Playbook:",
    options=filtered_df["Alert_ID"].tolist()
)

if selected_alert:
    row = filtered_df[filtered_df["Alert_ID"] == selected_alert].iloc[0]
    info_col, action_col = st.columns([1, 1.5])
    with info_col:
        st.markdown(f"**Host:** `{row['Host_Name']}` ({row['Endpoint_IP']})")
        st.markdown(f"**Threat:** {row['Threat_Name']}")
        st.markdown(f"**MITRE Technique:** `{row['Technique_ID']}` ({row['MITRE_Tactic']})")
        st.markdown(f"**CREM Risk Score:** **{row['CREM_Risk_Score']} / 10** ({row['Severity']})")
    with action_col:
        st.info(f"**Recommended Automated Security Playbook:**\n\n{row['Recommended_Playbook']}")

# Full Telemetry Table
with st.expander("View Full XDR Telemetry Log & Export IOC Report"):
    st.dataframe(filtered_df, use_container_width=True)
    csv = filtered_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="📥 Export Triage Report (CSV)",
        data=csv,
        file_name="XDR_Triage_Report.csv",
        mime="text/csv"
    )
