import streamlit as st
from email_analyzer import analyze_email
from url_analyzer import analyze_url
from scam_detector import analyze_scam
from qr_analyzer import analyze_qr
from database import (
    initialize_database,
    save_investigation,
    get_investigations,
    get_statistics
)
from report_generator import generate_report
st.set_page_config(
	page_title="Cybrot ThreatLens",
	page_icon="🛡️",
	layout="wide",
)
initialize_database()

st.title("🛡️ CYBROT ThreatLens")
st.subheader("Intelligent Threat Investigation Platform")

st.sidebar.title("Investigation Modules")

module = st.sidebar.radio(
	"Select a module",
	[
		"Dashboard",
		"Email Analyzer",
		"URL Scanner",
		"Job Scam Detector",
		"QR Code Analyzer",
		"Investigation Reports",
	],
)

if module == "Dashboard":
    st.header("Security Investigation Dashboard")

    col1, col2, col3 = st.columns(3)

    stats = get_statistics()

    col1.metric("Investigations", stats["total"])
    col2.metric("High-Risk Cases", stats["high_risk"])
    col3.metric("Critical Cases", stats["critical"])

    st.info("Welcome to Cybrot ThreatLens v0.1")
    st.write(
        "A cybersecurity investigation platform "
        "for detecting phishing, scams, and suspicious activity."
    )

elif module == "Email Analyzer":

    st.header("Email & Phishing Analyzer")

    st.write(
        "Analyze suspicious emails for phishing, "
        "spoofing, and social engineering indicators."
    )

    raw_email = st.text_area(
        "Paste suspicious email and headers",
        height=300
    )

    if st.button("Analyze Email", type="primary"):

        if not raw_email.strip():
            st.warning("Please enter an email to analyze.")

        else:
            result = analyze_email(raw_email)
            case_id = save_investigation("Email Analyzer", result)
            st.success(f"Investigation saved: {case_id}")

            col1, col2 = st.columns(2)

            col1.metric("Risk Score", f"{result['score']}/100")
            col2.metric("Threat Level", result["risk"])

            st.progress(result["score"] / 100)

            if result["risk"] in ["High", "Critical"]:
                st.error("Multiple suspicious indicators detected.")
            elif result["risk"] == "Medium":
                st.warning("Further investigation recommended.")
            else:
                st.info("Few indicators detected. Safety is not confirmed.")

            st.subheader("Email Information")

            st.write("Sender:", result["sender"])
            st.write("Reply-To:", result["reply_to"])
            st.write("Subject:", result["subject"])

            st.subheader("Investigation Findings")

            if result["findings"]:
                st.dataframe(
                    result["findings"],
                    use_container_width=True
                )
            else:
                st.info("No matching indicators found.")

            st.subheader("Extracted URLs")

            for url in result["urls"]:
                st.code(url)

            st.subheader("Recommended Actions")

            st.write("- Verify the sender independently.")
            st.write("- Do not open suspicious links or attachments.")
            st.write("- Preserve the original email for investigation.")
            st.write("- Report suspected phishing to the security team.")





    if module == "URL Scanner":
        st.header("Suspicious URL Scanner")
        st.write("Analyze suspicious URLs without visiting them.")

    url = st.text_input("Enter suspicious URL")

    if st.button("Scan URL", type="primary"):
        result = analyze_url(url)

        if "error" in result:
            st.error(result["error"])
        else:
            col1, col2 = st.columns(2)

            col1.metric("Risk Score", f"{result['score']}/100")
            col2.metric("Threat Level", result["risk"])

            st.progress(result["score"] / 100)

            st.subheader("URL Information")
            st.write("Domain:", result["domain"])
            st.write("Protocol:", result["protocol"])

            st.subheader("Investigation Findings")

            if result["findings"]:
                st.dataframe(result["findings"])
            else:
                st.info("No matching indicators found.")

            st.subheader("Recommended Actions")
            st.write("- Verify the domain independently.")
            st.write("- Avoid entering personal information.")
            st.write("- Do not download suspicious files.")
            st.write("- Report suspected phishing websites.")

            st.caption("Offline analysis only. Safety is not guaranteed.")
       
if module == "Job Scam Detector":
    st.header("Job Scam Investigation")

    st.write(
        "Analyze suspicious job offers, recruiter "
        "messages, and employment opportunities."
    )

    message = st.text_area(
        "Paste the suspicious job offer or message",
        height=300
    )

    if st.button("Investigate Job Offer", type="primary"):

        if not message.strip():
            st.warning("Please enter a message.")

        else:
            result = analyze_scam(message)
            case_id = save_investigation("Job Scam Detector", result)
            st.success(f"Investigation saved: {case_id}")

            col1, col2 = st.columns(2)

            col1.metric(
                "Risk Score",
                f"{result['score']}/100"
            )

            col2.metric(
                "Threat Level",
                result["risk"]
            )

            st.progress(result["score"] / 100)

            if result["risk"] in ["High", "Critical"]:
                st.error("Multiple scam indicators detected.")
            elif result["risk"] == "Medium":
                st.warning("Further investigation recommended.")
            else:
                st.info("Few matching indicators detected.")

            st.subheader("Investigation Findings")

            if result["findings"]:
                st.dataframe(result["findings"])
            else:
                st.info("No matching indicators found.")

            st.subheader("Extracted Email Addresses")

            for address in result["emails"]:
                st.code(address)

            st.subheader("Extracted URLs")

            for url in result["urls"]:
                st.code(url)

            st.subheader("Recommended Actions")

            st.write("- Verify the company independently.")
            st.write("- Confirm the recruiter is legitimate.")
            st.write("- Never pay upfront employment fees.")
            st.write("- Do not deposit suspicious checks.")
            st.write("- Protect your personal information.")
            st.write("- Report suspected employment fraud.")

            st.caption(
                "Experimental rule-based assessment. "
                "Results do not prove fraud or legitimacy."
            )

     
if module == "QR Code Analyzer":

    st.header("QR Code Security Analyzer")

    st.write(
        "Decode and investigate suspicious QR codes "
        "without visiting embedded websites."
    )

    uploaded_file = st.file_uploader(
        "Upload a QR code image",
        type=["png", "jpg", "jpeg"]
    )

    if uploaded_file is not None:

        st.image(uploaded_file, width=250)

        if st.button("Analyze QR Code", type="primary"):

            result = analyze_qr(uploaded_file.getvalue())

            if "error" in result:
                st.error(result["error"])

            else:
                st.success("QR code successfully decoded!")

                st.subheader("Decoded Content")
                st.code(result["content"])

                st.write("Content Type:", result["type"])

                analysis = result["analysis"]

                if analysis and "error" not in analysis:

                    col1, col2 = st.columns(2)

                    col1.metric(
                        "Risk Score",
                        f"{analysis['score']}/100"
                    )

                    col2.metric(
                        "Threat Level",
                        analysis["risk"]
                    )

                    st.progress(analysis["score"] / 100)

                    st.subheader("Investigation Findings")

                    if analysis["findings"]:
                        st.dataframe(analysis["findings"])
                    else:
                        st.info("No matching indicators found.")

                elif analysis:
                    st.warning(analysis["error"])

                else:
                    st.info("Non-URL content. Manual review required.")

                st.subheader("Recommended Actions")
                st.write("- Verify the QR code source.")
                st.write("- Avoid opening suspicious links.")
                st.write("- Never submit sensitive information.")
                st.write("- Report suspected QR phishing.")

                st.caption(
                    "Offline heuristic analysis. "
                    "A low score does not guarantee safety."
                )


if module == "Investigation Reports":

    st.header("Investigation History")

    st.write(
        "Review previously completed cybersecurity "
        "investigations."
    )

    records = get_investigations()

    if not records:
        st.info("No investigations saved yet.")

    else:
        for record in records:

            case_id = f"CYBROT-TL-{record['id']:04d}"

            with st.expander(
                f"{case_id} | "
                f"{record['module']} | "
                f"{record['risk']}"
            ):

                st.write("Case ID:", case_id)
                st.write("Module:", record["module"])
                st.write("Created:", record["created_at"])

                col1, col2 = st.columns(2)

                col1.metric(
                    "Risk Score",
                    f"{record['score']}/100"
                )

                col2.metric(
                    "Threat Level",
                    record["risk"]
                )

                import json

                findings = json.loads(record["findings"])

                st.subheader("Investigation Findings")

                if findings:
                    st.dataframe(findings)
                else:
                    st.info("No matching indicators found.")
                st.download_button(
                        label="Download PDF Report",
                        data=generate_report(record),
                        file_name=f"{case_id}.pdf",
                        mime="application/pdf",
                        key=f"download_{record['id']}"
                )

st.sidebar.divider()
st.sidebar.caption("CYBROT ThreatLens v0.1")
st.sidebar.caption("Research & Development Prototype")
