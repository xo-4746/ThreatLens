import json
import streamlit as st
import pandas as pd
import altair as alt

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
from threat_intelligence import (
    lookup_domain,
    lookup_ip,
    lookup_url,
)

from file_analyzer import analyze_file
from threat_intelligence import lookup_file_hash
from yara_engine import scan_with_yara

st.set_page_config(
	page_title="CYBROT ThreatLens",
	page_icon="🛡️",
	layout="wide"
)

initialize_database()

# APPLICATION STYLING

st.markdown("""
<style>
.stApp {
	background-color: #0b1220;
	color: #e2e8f0;
}

[data-testid="stSidebar"] {
	background-color: #111c2e;
}

[data-testid="stMetric"] {
	background-color: #152238;
	border: 1px solid #263c57;
	border-radius: 12px;
	padding: 20px;
}

[data-testid="stMetricValue"] {
	color: #38bdf8;
}

h1, h2, h3 {
	color: #e2e8f0;
}

.stButton > button {
	background-color: #2563eb;
	color: white;
	border-radius: 8px;
	border: none;
}

.stDownloadButton > button {
	border-radius: 8px;
}

[data-testid="stSidebar"] label,
[data-testid="stSidebar"] p,
[data-testid="stMetricLabel"],
.stApp label,
.stApp p {
	color: #e2e8f0;
}
</style>
""", unsafe_allow_html=True)

# HEADER

st.title("🛡️ CYBROT ThreatLens")
st.caption(
	"INTELLIGENT THREAT INVESTIGATION PLATFORM | v0.3"
)

st.divider()

# SIDEBAR

st.sidebar.title("🛡️ ThreatLens")
st.sidebar.caption("Security Operations Center")


module = st.sidebar.radio(
    "Investigation Modules",
    [
        "Dashboard",
        "Email Analyzer",
        "URL Scanner",
        "Job Scam Detector",
        "QR Code Analyzer",
        "File & Malware Analyzer",
        "Investigation Reports",
        "Threat Intelligence"
    ]
)

st.sidebar.divider()
st.sidebar.success("● System Online")
st.sidebar.caption("CYBROT ThreatLens v0.5")
st.sidebar.caption("Research & Development Prototype")


# SHARED FUNCTIONS

def display_risk(result):

	score = result["score"]
	risk = result["risk"]

	col1, col2 = st.columns(2)

	col1.metric("Risk Score", f"{score}/100")
	col2.metric("Threat Level", risk)

	st.progress(max(0, min(score / 100, 1)))

	if risk.lower() == "critical":
		st.error("🔴 CRITICAL — Immediate review recommended.")

	elif risk.lower() == "high":
		st.error("🟠 HIGH — Multiple suspicious indicators detected.")

	elif risk.lower() == "medium":
		st.warning("🟡 MEDIUM — Further investigation recommended.")

	else:
		st.info("🟢 Few indicators detected. Safety is not confirmed.")


def display_findings(findings):

	st.subheader("Investigation Findings")

	if findings:
		st.dataframe(
			findings,
			use_container_width=True,
			hide_index=True
		)
	else:
		st.info("No matching indicators found.")


def display_items(title, items):

	st.subheader(title)

	if items:
		for item in items:
			st.code(str(item))
	else:
		st.caption("No items detected.")


def display_actions(actions):

	st.subheader("Recommended Actions")

	for action in actions:
		st.write("- " + action)

	st.caption(
		"Automated heuristic assessment. "
		"Independent validation is required."
	)


def save_case(name, result):

	case_id = save_investigation(name, result)
	st.success(f"Investigation saved: {case_id}")


# DASHBOARD

if module == "Dashboard":

	st.header("Security Operations Dashboard")

	stats = get_statistics()
	records = [dict(record) for record in get_investigations()]

	scores = [record["score"] for record in records]

	average = round(sum(scores) / len(scores), 1) if scores else 0

	col1, col2, col3, col4 = st.columns(4)

	col1.metric("Investigations", stats["total"])
	col2.metric("High-Risk Cases", stats["high_risk"])
	col3.metric("Critical Cases", stats["critical"])
	col4.metric("Average Risk", f"{average}/100")

	st.divider()

	if records:

		df = pd.DataFrame(records)

		left, right = st.columns(2)

		with left:

			st.subheader("Threat Severity Distribution")

			severity = (
				df["risk"]
				.value_counts()
				.rename_axis("Severity")
				.reset_index(name="Cases")
			)

			chart = alt.Chart(severity).mark_arc(
				innerRadius=65
			).encode(
				theta=alt.Theta("Cases:Q"),
				color=alt.Color(
					"Severity:N",
					scale=alt.Scale(
						domain=[
							"Low",
							"Medium",
							"High",
							"Critical"
						],
						range=[
							"#22c55e",
							"#eab308",
							"#f97316",
							"#ef4444"
						]
					)
				),
				tooltip=["Severity", "Cases"]
			).properties(height=300)

			st.altair_chart(
				chart,
				use_container_width=True
			)

		with right:

			st.subheader("Investigations by Module")

			modules = (
				df["module"]
				.value_counts()
				.rename_axis("Module")
				.reset_index(name="Cases")
			)

			chart = alt.Chart(modules).mark_bar(
				color="#38bdf8",
				cornerRadiusEnd=5
			).encode(
				x=alt.X("Cases:Q"),
				y=alt.Y("Module:N", sort="-x"),
				tooltip=["Module", "Cases"]
			).properties(height=300)

			st.altair_chart(
				chart,
				use_container_width=True
			)

		st.divider()

		st.subheader("Investigation Risk Scores")

		df["Case ID"] = df["id"].apply(
			lambda value: f"CYBROT-TL-{value:04d}"
		)

		chart = alt.Chart(df).mark_bar().encode(
			x=alt.X("Case ID:N", sort=None),
			y=alt.Y(
				"score:Q",
				title="Risk Score",
				scale=alt.Scale(domain=[0, 100])
			),
			color=alt.Color(
				"risk:N",
				title="Severity",
				scale=alt.Scale(
					domain=[
						"Low",
						"Medium",
						"High",
						"Critical"
					],
					range=[
						"#22c55e",
						"#eab308",
						"#f97316",
						"#ef4444"
					]
				)
			),
			tooltip=[
				"Case ID",
				"module",
				"score",
				"risk"
			]
		).properties(height=280)

		st.altair_chart(
			chart,
			use_container_width=True
		)

		st.subheader("Recent Investigations")

		recent = df.sort_values(
			"id",
			ascending=False
		).head(10)

		recent = recent[
			[
				"Case ID",
				"module",
				"score",
				"risk",
				"created_at"
			]
		].rename(columns={
			"module": "Module",
			"score": "Risk Score",
			"risk": "Threat Level",
			"created_at": "Created (UTC)"
		})

		st.dataframe(
			recent,
			use_container_width=True,
			hide_index=True
		)

	else:

		st.info(
			"No investigations recorded. "
			"Select an analyzer to begin."
		)

	st.divider()

	st.subheader("Investigation Capabilities")

	a, b = st.columns(2)

	with a:
		st.markdown("### 📧 Email & Phishing")
		st.write(
			"Identify suspicious email headers, "
			"authentication indicators and phishing language."
		)

		st.markdown("### 💼 Employment Fraud")
		st.write(
			"Identify suspicious recruitment messages "
			"and employment scam indicators."
		)

	with b:
		st.markdown("### 🌐 URL Investigation")
		st.write(
			"Analyze suspicious URL characteristics "
			"without visiting the destination."
		)

		st.markdown("### 📱 QR Code Security")
		st.write(
			"Decode QR images and assess embedded URLs."
		)


# EMAIL ANALYZER
elif module == "Email Analyzer":

    
    from email.utils import parseaddr

    st.header("📧 Email & Phishing Analyzer")

    st.write(
        "Investigate suspicious emails, spoofing "
        "and social engineering indicators."
    )

    raw_email = st.text_area(
        "Paste suspicious email and headers",
        height=300
    )

    use_intelligence = st.checkbox(
        "Enable VirusTotal domain reputation checks"
    )

    check_urls = st.checkbox(
        "Include extracted URL reputation checks"
    )

    if use_intelligence or check_urls:
        st.warning(
            "Selected domains and URLs will be shared "
            "with VirusTotal. Do not submit confidential "
            "or sensitive indicators."
        )

    if st.button("Analyze Email", type="primary"):

        if not raw_email.strip():
            st.warning("Please enter an email.")

        else:

            result = analyze_email(raw_email)

            if "error" in result:
                st.error(result["error"])

            else:

                intelligence_rows = []
                targets = []

                if use_intelligence:

                    for field in ["sender", "reply_to"]:

                        address = parseaddr(
                            str(result.get(field) or "")
                        )[1]

                        if "@" in address:
                            domain = address.rsplit(
                                "@", 1
                            )[1].lower()

                            target = ("Domain", domain)

                            if target not in targets:
                                targets.append(target)

                if check_urls:

                    for url in result.get("urls", []):

                        target = ("URL", url)

                        if target not in targets:
                            targets.append(target)

                if len(targets) > 4:
                    st.warning(
                        "Only the first four unique "
                        "indicators will be checked."
                    )

                if targets:

                    with st.spinner(
                        "Retrieving VirusTotal intelligence..."
                    ):

                        for indicator_type, indicator in targets[:4]:

                            if indicator_type == "Domain":
                                intel = lookup_domain(indicator)

                            else:
                                intel = lookup_url(indicator)

                            if "error" in intel:

                                st.warning(
                                    f"{indicator}: {intel['error']}"
                                )

                                continue

                            malicious = intel.get("malicious", 0)
                            suspicious = intel.get("suspicious", 0)

                            intelligence_rows.append({
                                "Indicator": indicator,
                                "Type": indicator_type,
                                "Malicious": malicious,
                                "Suspicious": suspicious,
                                "Harmless": intel.get("harmless", 0),
                                "Undetected": intel.get("undetected", 0)
                            })

                            points = (
                                malicious * 15
                                + suspicious * 5
                            )

                            result["findings"].append({
                                "Finding": (
                                    f"VirusTotal: {indicator} | "
                                    f"Malicious: {malicious} | "
                                    f"Suspicious: {suspicious}"
                                ),
                                "Risk Points": points
                            })

                            result["score"] = min(
                                100,
                                result["score"] + points
                            )

                if intelligence_rows:

                    if result["score"] >= 80:
                        result["risk"] = "Critical"

                    elif result["score"] >= 50:
                        result["risk"] = "High"

                    elif result["score"] >= 25:
                        result["risk"] = "Medium"

                    else:
                        result["risk"] = "Low"

                result["intelligence"] = {
                    "provider": "VirusTotal",
                    "results": intelligence_rows
                } if intelligence_rows else {}

                result["indicator"] = ", ".join(
                    row["Indicator"]
                    for row in intelligence_rows
                )

                save_case("Email Analyzer", result)

                display_risk(result)

                st.subheader("Email Information")

                st.write(
                    "Sender:",
                    result.get("sender", "Unknown")
                )

                st.write(
                    "Reply-To:",
                    result.get("reply_to", "Unknown")
                )

                st.write(
                    "Subject:",
                    result.get("subject", "Unknown")
                )

                display_findings(result["findings"])

                display_items(
                    "Extracted URLs",
                    result.get("urls", [])
                )

                if intelligence_rows:

                    st.divider()

                    st.subheader(
                        "🌐 VirusTotal Threat Intelligence"
                    )

                    st.dataframe(
                        intelligence_rows,
                        use_container_width=True,
                        hide_index=True
                    )

                    st.caption(
                        "Source: VirusTotal reputation data. "
                        "Results do not guarantee safety."
                    )

                display_actions([
                    "Verify the sender independently.",
                    "Do not open suspicious links or attachments.",
                    "Preserve the original email.",
                    "Report suspected phishing to the security team."
                ])

# URL SCANNER

elif module == "URL Scanner":
    
    st.header("🌐 Suspicious URL Scanner")

    st.write(
        "Analyze suspicious URLs without visiting them."
    )

    url = st.text_input("Enter suspicious URL")

    use_intelligence = st.checkbox(
        "Enable VirusTotal threat intelligence"
    )

    if use_intelligence:
        st.caption(
            "The URL will be shared with VirusTotal. "
            "Do not submit private or sensitive URLs."
        )

    if st.button("Scan URL", type="primary"):

        if not url.strip():
            st.warning("Please enter a URL.")

        else:
            result = analyze_url(url)

            if "error" in result:
                st.error(result["error"])

            else:

                intelligence = None

                if use_intelligence:

                    with st.spinner(
                        "Retrieving VirusTotal intelligence..."
                    ):
                        intelligence = lookup_url(url.strip())

                    if "error" in intelligence:
                        st.warning(intelligence["error"])

                    else:

                        malicious = intelligence.get("malicious", 0)
                        suspicious = intelligence.get("suspicious", 0)

                        extra_score = (
                            malicious * 15
                            + suspicious * 5
                        )

                        result["findings"].extend([
                            {
                                "Finding": f"VirusTotal malicious detections: {malicious}",
                                "Risk Points": malicious * 15
                            },
                            {
                                "Finding": f"VirusTotal suspicious detections: {suspicious}",
                                "Risk Points": suspicious * 5
                            }
                        ])

                        result["score"] = min(
                            100,
                            result["score"] + extra_score
                        )

                        if result["score"] >= 80:
                            result["risk"] = "Critical"
                        elif result["score"] >= 50:
                            result["risk"] = "High"
                        elif result["score"] >= 25:
                            result["risk"] = "Medium"
                        else:
                            result["risk"] = "Low"

                result["indicator"] = url.strip()

                result["intelligence"] = {
                    "provider": "VirusTotal",
                    "results": [{
                        "Indicator": url.strip(),
                        "Type": "URL",
                        "Malicious": intelligence.get("malicious", 0),
                        "Suspicious": intelligence.get("suspicious", 0),
                        "Harmless": intelligence.get("harmless", 0),
                        "Undetected": intelligence.get("undetected", 0)
                    }]
                } if intelligence and "error" not in intelligence else {}

                save_case("URL Scanner", result)

                display_risk(result)

                st.subheader("URL Information")

                st.write(
                    "Domain:",
                    result.get("domain", "Unknown")
                )

                st.write(
                    "Protocol:",
                    result.get("protocol", "Unknown")
                )

                display_findings(result["findings"])

                if intelligence and "error" not in intelligence:

                    st.divider()

                    st.subheader("🌐 VirusTotal Threat Intelligence")

                    col1, col2, col3, col4 = st.columns(4)

                    col1.metric(
                        "Malicious",
                        intelligence.get("malicious", 0)
                    )

                    col2.metric(
                        "Suspicious",
                        intelligence.get("suspicious", 0)
                    )

                    col3.metric(
                        "Harmless",
                        intelligence.get("harmless", 0)
                    )

                    col4.metric(
                        "Undetected",
                        intelligence.get("undetected", 0)
                    )

                    st.caption(
                        "Source: VirusTotal reputation data. "
                        "Results do not guarantee safety."
                    )

                display_actions([
                    "Verify the domain independently.",
                    "Avoid entering personal information.",
                    "Do not download suspicious files.",
                    "Report suspected phishing websites."
                ])


# JOB SCAM DETECTOR

elif module == "Job Scam Detector":
    
    st.header("💼 Job Scam Investigation")

    st.write(
        "Analyze suspicious job offers and recruiter messages."
    )

    message = st.text_area(
        "Paste the suspicious job offer or message",
        height=300
    )

    check_domains = st.checkbox(
        "Enable recruiter domain reputation checks"
    )

    check_urls = st.checkbox(
        "Enable recruitment URL reputation checks"
    )

    if check_domains or check_urls:

        st.warning(
            "Selected domains and URLs will be shared "
            "with VirusTotal. Do not submit confidential "
            "or sensitive indicators."
        )

    if st.button("Investigate Job Offer", type="primary"):

        if not message.strip():

            st.warning("Please enter a message.")

        else:

            result = analyze_scam(message)

            if "error" in result:

                st.error(result["error"])

            else:

                targets = []
                intelligence_rows = []

                if check_domains:

                    for email in result.get("emails", []):

                        if "@" in email:

                            domain = email.rsplit(
                                "@", 1
                            )[1].lower().strip()

                            target = ("Domain", domain)

                            if target not in targets:
                                targets.append(target)

                if check_urls:

                    for url in result.get("urls", []):

                        target = ("URL", url.strip())

                        if target not in targets:
                            targets.append(target)

                if len(targets) > 4:

                    st.warning(
                        "Only the first four unique "
                        "indicators will be checked."
                    )

                if targets:

                    with st.spinner(
                        "Retrieving VirusTotal intelligence..."
                    ):

                        for indicator_type, indicator in targets[:4]:

                            if indicator_type == "Domain":

                                intel = lookup_domain(indicator)

                            else:

                                intel = lookup_url(indicator)

                            if "error" in intel:

                                st.warning(
                                    f"{indicator}: {intel['error']}"
                                )

                                continue

                            malicious = intel.get(
                                "malicious", 0
                            )

                            suspicious = intel.get(
                                "suspicious", 0
                            )

                            intelligence_rows.append({
                                "Indicator": indicator,
                                "Type": indicator_type,
                                "Malicious": malicious,
                                "Suspicious": suspicious,
                                "Harmless": intel.get("harmless", 0),
                                "Undetected": intel.get("undetected", 0)
                            })

                            points = (
                                malicious * 15
                                + suspicious * 5
                            )

                            result["findings"].append({
                                "Finding": (
                                    f"VirusTotal: {indicator} | "
                                    f"Malicious: {malicious} | "
                                    f"Suspicious: {suspicious}"
                                ),
                                "Risk Points": points
                            })

                            result["score"] = min(
                                100,
                                result["score"] + points
                            )

                if intelligence_rows:

                    if result["score"] >= 80:

                        result["risk"] = "Critical"

                    elif result["score"] >= 50:

                        result["risk"] = "High"

                    elif result["score"] >= 25:

                        result["risk"] = "Medium"

                    else:

                        result["risk"] = "Low"

                result["intelligence"] = {
                    "provider": "VirusTotal",
                    "results": intelligence_rows
                } if intelligence_rows else {}

                result["indicator"] = ", ".join(
                    row["Indicator"]
                    for row in intelligence_rows
                )

                save_case("Job Scam Detector", result)

                display_risk(result)

                display_findings(result["findings"])

                display_items(
                    "Extracted Email Addresses",
                    result.get("emails", [])
                )

                display_items(
                    "Extracted URLs",
                    result.get("urls", [])
                )

                if intelligence_rows:

                    st.divider()

                    st.subheader(
                        "🌐 VirusTotal Threat Intelligence"
                    )

                    st.dataframe(
                        intelligence_rows,
                        use_container_width=True,
                        hide_index=True
                    )

                    st.caption(
                        "Source: VirusTotal reputation data. "
                        "Results do not confirm recruiter "
                        "or company legitimacy."
                    )

                display_actions([
                    "Verify the company independently.",
                    "Confirm the recruiter is legitimate.",
                    "Never pay upfront employment fees.",
                    "Do not deposit suspicious checks.",
                    "Protect your personal information.",
                    "Report suspected employment fraud."
                ])


# QR CODE ANALYZER

elif module == "QR Code Analyzer":
    
    st.header("📱 QR Code Security Analyzer")

    st.write(
        "Decode suspicious QR codes without "
        "visiting embedded websites."
    )

    uploaded_file = st.file_uploader(
        "Upload a QR code image",
        type=["png", "jpg", "jpeg"]
    )

    use_intelligence = st.checkbox(
        "Enable VirusTotal threat intelligence"
    )

    if use_intelligence:
        st.warning(
            "Embedded URLs will be shared with VirusTotal. "
            "Do not submit confidential or sensitive URLs."
        )

    if uploaded_file is not None:

        st.image(uploaded_file, width=250)

        if st.button("Analyze QR Code", type="primary"):

            result = analyze_qr(
                uploaded_file.getvalue()
            )

            if "error" in result:

                st.error(result["error"])

            else:

                st.success("QR code successfully decoded!")

                st.subheader("Decoded Content")

                st.code(result["content"])

                st.write(
                    "Content Type:",
                    result["type"]
                )

                analysis = result.get("analysis")

                if analysis and "error" not in analysis:

                    intelligence = None

                    if use_intelligence:

                        with st.spinner(
                            "Retrieving VirusTotal intelligence..."
                        ):

                            intelligence = lookup_url(
                                result["content"].strip()
                            )

                        if "error" in intelligence:

                            st.warning(intelligence["error"])

                        else:

                            malicious = intelligence.get(
                                "malicious", 0
                            )

                            suspicious = intelligence.get(
                                "suspicious", 0
                            )

                            extra_score = (
                                malicious * 15
                                + suspicious * 5
                            )

                            analysis["findings"].extend([
                                {
                                    "Finding": f"VirusTotal malicious detections: {malicious}",
                                    "Risk Points": malicious * 15
                                },
                                {
                                    "Finding": f"VirusTotal suspicious detections: {suspicious}",
                                    "Risk Points": suspicious * 5
                                }
                            ])

                            analysis["score"] = min(
                                100,
                                analysis["score"] + extra_score
                            )

                            if analysis["score"] >= 80:
                                analysis["risk"] = "Critical"

                            elif analysis["score"] >= 50:
                                analysis["risk"] = "High"

                            elif analysis["score"] >= 25:
                                analysis["risk"] = "Medium"

                            else:
                                analysis["risk"] = "Low"

                    analysis["indicator"] = result["content"].strip()

                    analysis["intelligence"] = {
                        "provider": "VirusTotal",
                        "results": [{
                            "Indicator": result["content"].strip(),
                            "Type": "URL",
                            "Malicious": intelligence.get("malicious", 0),
                            "Suspicious": intelligence.get("suspicious", 0),
                            "Harmless": intelligence.get("harmless", 0),
                            "Undetected": intelligence.get("undetected", 0)
                        }]
                    } if intelligence and "error" not in intelligence else {}

                    save_case("QR Code Analyzer", analysis)

                    display_risk(analysis)

                    display_findings(
                        analysis["findings"]
                    )

                    if intelligence and "error" not in intelligence:

                        st.divider()

                        st.subheader(
                            "🌐 VirusTotal Threat Intelligence"
                        )

                        col1, col2, col3, col4 = st.columns(4)

                        col1.metric(
                            "Malicious",
                            intelligence.get("malicious", 0)
                        )

                        col2.metric(
                            "Suspicious",
                            intelligence.get("suspicious", 0)
                        )

                        col3.metric(
                            "Harmless",
                            intelligence.get("harmless", 0)
                        )

                        col4.metric(
                            "Undetected",
                            intelligence.get("undetected", 0)
                        )

                        st.caption(
                            "Source: VirusTotal reputation data. "
                            "Results do not guarantee safety."
                        )

                elif analysis:

                    st.warning(analysis["error"])

                else:

                    st.info(
                        "Non-URL content. Manual review required."
                    )

                display_actions([
                    "Verify the QR code source.",
                    "Avoid opening suspicious links.",
                    "Never submit sensitive information.",
                    "Report suspected QR phishing."
                ])


# INVESTIGATION REPORTS

elif module == "Investigation Reports":

	st.header("📁 Investigation Management")

	st.write(
		"Search, review and export completed investigations."
	)

	records = [
		dict(record)
		for record in get_investigations()
	]

	if not records:

		st.info("No investigations saved yet.")

	else:

		col1, col2, col3 = st.columns(3)

		with col1:

			search = st.text_input(
				"Search Case ID or Module"
			)

		with col2:

			selected_module = st.selectbox(
				"Filter by Module",
				[
					"All",
					"Email Analyzer",
					"URL Scanner",
					"Job Scam Detector",
					"QR Code Analyzer"
				]
			)

		with col3:

			selected_risk = st.selectbox(
				"Filter by Threat Level",
				[
					"All",
					"Low",
					"Medium",
					"High",
					"Critical"
				]
			)

		filtered = []

		for record in records:

			case_id = f"CYBROT-TL-{record['id']:04d}"

			searchable = (
				case_id + " " + record["module"]
			).lower()

			if search.lower() not in searchable:
				continue

			if (
				selected_module != "All"
				and record["module"] != selected_module
			):
				continue

			if (
				selected_risk != "All"
				and record["risk"] != selected_risk
			):
				continue

			filtered.append(record)

		st.caption(
			f"Showing {len(filtered)} of "
			f"{len(records)} investigations"
		)

		if not filtered:
			st.info("No matching investigations.")

		severity_icons = {
			"Critical": "🔴",
			"High": "🟠",
			"Medium": "🟡",
			"Low": "🟢"
		}

		for record in filtered:

			case_id = f"CYBROT-TL-{record['id']:04d}"

			icon = severity_icons.get(
				record["risk"],
				"⚪"
			)

			with st.expander(
				f"{icon} {case_id} | "
				f"{record['module']} | "
				f"{record['risk']}"
			):

				st.write("Case ID:", case_id)
				st.write("Module:", record["module"])
				st.write("Created (UTC):", record["created_at"])

				display_risk(record)

				findings = json.loads(
					record["findings"]
				)

				display_findings(findings)

				st.download_button(
					label="📄 Download PDF Report",
					data=generate_report(record),
					file_name=f"{case_id}.pdf",
					mime="application/pdf",
					key=f"download_{record['id']}"
				)

elif module == "File & Malware Analyzer":

    st.header("🛡️ File & Malware Analyzer")

    st.write(
        "Investigate suspicious files using static file "
        "analysis and VirusTotal hash reputation checks."
    )

    uploaded_file = st.file_uploader(
        "Upload a suspicious file for analysis"
    )

    use_intelligence = st.checkbox(
        "Enable VirusTotal file hash reputation checks"
    )

    st.caption(
        "Files are analyzed locally without execution. "
        "Only the file hash is sent to VirusTotal "
        "when authorized."
    )

    if uploaded_file is not None:

        st.write("File Name:", uploaded_file.name)
        st.write("File Size:", uploaded_file.size, "bytes")

        if st.button("Analyze File", type="primary"):

            with st.spinner("Performing static file analysis..."):

                result = analyze_file(
                    uploaded_file.name,
                    uploaded_file.getvalue()
                )

            if "error" in result:

                st.error(result["error"])

            else:

                st.success("Static file analysis completed.")

                st.subheader("File Identification")

                st.write("File Name:", result["filename"])
                st.write("Extension:", result["extension"])
                st.write("File Size:", result["file_size"], "bytes")
                st.write("MIME Type:", result["mime_type"])

                st.write(
                    "Detected File Type:",
                    result.get("detected_type", "Unknown")
                )

                st.subheader("Cryptographic Hashes")

                st.write("SHA-256")
                st.code(result["sha256"])

                st.write("SHA-1")
                st.code(result["sha1"])

                st.write("MD5")
                st.code(result["md5"])

                st.divider()

                st.subheader("Static File Analysis")

                c1, c2, c3 = st.columns(3)

                entropy = result.get("entropy")

                c1.metric(
                    "File Entropy",
                    f"{entropy:.3f}/8.0"
                    if entropy is not None else "N/A"
                )

                c2.metric(
                    "Extracted Strings",
                    result.get("string_count", 0)
                )

                c3.metric(
                    "Embedded URLs",
                    len(result.get("urls", []))
                )

                st.caption(
                    "High entropy may indicate compression "
                    "or encryption. Entropy alone does not "
                    "establish malicious activity."
                )

                with st.expander("Extracted File Strings"):

                    strings = result.get("strings", [])

                    if strings:

                        st.code(
                            "\n".join(
                                str(item)
                                for item in strings[:100]
                            ),
                            language="text"
                        )

                    else:

                        st.info("No printable strings found.")

                with st.expander("Embedded URLs"):

                    urls = result.get("urls", [])

                    if urls:

                        for url in urls:
                            st.code(url)

                    else:

                        st.info("No embedded URLs detected.")


                st.divider()

                st.subheader("🔍 YARA Malware Detection")

                with st.spinner("Scanning file with YARA rules..."):

                    yara_result = scan_with_yara(
                        uploaded_file.getvalue()
                    )

                if yara_result["status"] == "Error":

                    st.warning(
                        "YARA scan failed: "
                        + yara_result.get("error", "Unknown error")
                    )

                    result["findings"].append({
                        "Finding": "YARA scan could not be completed",
                        "Risk Points": 0
                    })

                else:

                    y1, y2 = st.columns(2)

                    y1.metric(
                        "Scan Status",
                        yara_result["status"]
                    )

                    y2.metric(
                        "Matched Rules",
                        yara_result["match_count"]
                    )

                    severity_points = {
                        "Informational": 0,
                        "Low": 5,
                        "Medium": 15,
                        "High": 30,
                        "Critical": 50
                    }

                    if yara_result["matches"]:

                        st.warning(
                            "YARA rule matches detected. "
                            "Manual investigation is recommended."
                        )

                        yara_rows = []

                        for match in yara_result["matches"]:

                            severity = match.get(
                                "Severity", "Informational"
                            )

                            points = severity_points.get(
                                severity, 0
                            )

                            yara_rows.append({
                                "Rule": match["Rule"],
                                "Description": match["Description"],
                                "Severity": severity,
                                "Risk Points": points
                            })

                            result["findings"].append({
                                "Finding": (
                                    f"YARA: {match['Rule']} | "
                                    f"{match['Description']} | "
                                    f"Severity: {severity}"
                                ),
                                "Risk Points": points
                            })

                            result["score"] = min(
                                100,
                                result["score"] + points
                            )

                        st.dataframe(
                            yara_rows,
                            use_container_width=True,
                            hide_index=True
                        )

                    else:

                        st.success(
                            "No matching YARA rules detected."
                        )

                        result["findings"].append({
                            "Finding": "YARA scan: No rule matches",
                            "Risk Points": 0
                        })

                st.caption(
                    "YARA performs local pattern matching. "
                    "Rule matches do not confirm malware, "
                    "and no matches do not guarantee safety."
                )

                intelligence_rows = []


                result["findings"].append({
                    "Finding": "SHA-256: " + result["sha256"],
                    "Risk Points": 0
                })

                if use_intelligence:

                    with st.spinner(
                        "Checking VirusTotal file reputation..."
                    ):

                        intel = lookup_file_hash(
                            result["sha256"]
                        )

                    if "error" in intel:

                        st.warning(intel["error"])

                        result["findings"].append({
                            "Finding": (
                                "VirusTotal lookup unavailable: "
                                + intel["error"]
                            ),
                            "Risk Points": 0
                        })

                    else:

                        malicious = intel.get("malicious", 0)
                        suspicious = intel.get("suspicious", 0)

                        points = (
                            malicious * 15
                            + suspicious * 5
                        )

                        result["score"] = min(
                            100,
                            result["score"] + points
                        )

                        intelligence_rows.append({
                            "Indicator": result["sha256"],
                            "Type": "SHA-256",
                            "Malicious": malicious,
                            "Suspicious": suspicious,
                            "Harmless": intel.get("harmless", 0),
                            "Undetected": intel.get("undetected", 0)
                        })

                        result["findings"].extend([
                            {
                                "Finding": (
                                    f"VirusTotal malicious "
                                    f"detections: {malicious}"
                                ),
                                "Risk Points": malicious * 15
                            },
                            {
                                "Finding": (
                                    f"VirusTotal suspicious "
                                    f"detections: {suspicious}"
                                ),
                                "Risk Points": suspicious * 5
                            }
                        ])

                        st.divider()

                        st.subheader(
                            "🌐 VirusTotal Threat Intelligence"
                        )

                        v1, v2, v3, v4 = st.columns(4)

                        v1.metric("Malicious", malicious)
                        v2.metric("Suspicious", suspicious)
                        v3.metric(
                            "Harmless",
                            intel.get("harmless", 0)
                        )
                        v4.metric(
                            "Undetected",
                            intel.get("undetected", 0)
                        )

                        st.caption(
                            "Source: VirusTotal reputation data. "
                            "Undetected does not mean safe."
                        )

                if result["score"] >= 80:
                    result["risk"] = "Critical"

                elif result["score"] >= 50:
                    result["risk"] = "High"

                elif result["score"] >= 25:
                    result["risk"] = "Medium"

                else:
                    result["risk"] = "Low"

                result["indicator"] = result["sha256"]

                result["intelligence"] = {
                    "rows": intelligence_rows
                } if intelligence_rows else {}

                st.divider()

                save_case("File & Malware Analyzer", result)

                display_risk(result)

                display_findings(result["findings"])

                display_actions([
                    "Do not execute suspicious files.",
                    "Preserve the original file as evidence.",
                    "Verify the file source independently.",
                    "Use an isolated environment for further analysis.",
                    "Report suspected malware to the security team."
                ])

                st.caption(
                    "Static analysis and hash reputation do not "
                    "guarantee file safety. This module does "
                    "not execute uploaded files."
                )


elif module == "Threat Intelligence":

    st.header("🌐 Threat Intelligence Center")

    st.write(
        "Investigate domains, IP addresses and URLs "
        "using VirusTotal threat intelligence."
    )

    st.caption("Intelligence Provider: VirusTotal")

    lookup_type = st.selectbox(
        "Select Indicator Type",
        ["Domain", "IP Address", "URL"]
    )

    indicator = st.text_input(
        "Enter Indicator",
        placeholder="example.com"
    )

    consent = st.checkbox(
        "I authorize sending this indicator to VirusTotal."
    )

    if st.button("Investigate Indicator", type="primary"):

        if not indicator.strip():
            st.warning("Please enter an indicator.")

        elif not consent:
            st.warning("Please authorize the external lookup.")

        else:
            with st.spinner("Retrieving threat intelligence..."):

                if lookup_type == "Domain":
                    result = lookup_domain(indicator)

                elif lookup_type == "IP Address":
                    result = lookup_ip(indicator)

                else:
                    result = lookup_url(indicator)

            if "error" in result:
                st.error(result["error"])

            else:
                st.success("Intelligence retrieved successfully.")
                malicious = result.get("malicious", 0)
                suspicious = result.get("suspicious", 0)

                score = min(
                    100,
                    (malicious * 15) + (suspicious * 5)
                )

                if score >= 80:
                    risk = "Critical"
                elif score >= 50:
                    risk = "High"
                elif score >= 25:
                    risk = "Medium"
                else:
                    risk = "Low"

                findings = [
                    {
                        "Finding": f"Indicator: {indicator}",
                        "Risk Points": 0
                    },
                    {
                        "Finding": f"Indicator type: {lookup_type}",
                        "Risk Points": 0
                    },
                    {
                        "Finding": f"VirusTotal malicious detections: {malicious}",
                        "Risk Points": malicious * 15
                    },
                    {
                        "Finding": f"VirusTotal suspicious detections: {suspicious}",
                        "Risk Points": suspicious * 5
                    }
                ]

                investigation = {
                    "score": score,
                    "risk": risk,
                    "findings": findings
                }

                case_id = save_investigation(
                    "Threat Intelligence",
                    investigation
                )

                st.success(f"Investigation saved: {case_id}")

                st.subheader("Detection Summary")

                col1, col2, col3, col4 = st.columns(4)

                col1.metric(
                    "Malicious",
                    result["malicious"]
                )

                col2.metric(
                    "Suspicious",
                    result["suspicious"]
                )

                col3.metric(
                    "Harmless",
                    result["harmless"]
                )

                col4.metric(
                    "Undetected",
                    result["undetected"]
                )

                st.divider()

                st.subheader("Reputation Assessment")

                if result["malicious"] > 0:
                    st.error(
                        "Malicious detections reported by vendors."
                    )

                elif result["suspicious"] > 0:
                    st.warning(
                        "Suspicious activity reported by vendors."
                    )

                else:
                    st.info(
                        "No malicious or suspicious detections "
                        "reported in the retrieved record."
                    )

                reputation = result.get("reputation")

                st.metric(
                    "Community Reputation",
                    reputation if reputation is not None else "N/A"
                )

                st.subheader("Security Vendor Results")

                vendors = result.get("vendors", {})

                vendor_rows = []

                for vendor, details in vendors.items():
                    vendor_rows.append({
                        "Security Vendor": vendor,
                        "Category": details.get("category", ""),
                        "Result": details.get("result", "")
                    })

                if vendor_rows:
                    st.dataframe(
                        vendor_rows,
                        use_container_width=True,
                        hide_index=True
                    )

                else:
                    st.info("No vendor results available.")

                st.subheader("Domain Categories")

                categories = result.get("categories", {})

                if categories:
                    st.json(categories)

                else:
                    st.info("No categories available.")

                st.caption(
                    "Source: VirusTotal | Existing reputation data. "
                    "Results do not guarantee safety."
                )

st.divider()

st.caption(
	"CYBROT ThreatLens v0.6 | "
	"Cybersecurity Research & Development | "
	"Automated Heuristic Investigation"
)
