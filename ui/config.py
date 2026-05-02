STEPS = ["CT Logs", "FDNS", "WHOIS", "Port Scan"]
STEP_INDICES = {name: i for i, name in enumerate(STEPS)}

FINGERPRINT_PAGES = ["JARM", "Favicon", "JA4TScan"]

FINGERPRINT_DESCRIPTIONS = {
    "JARM": "TLS stack identity",
    "Favicon": "Favicon hash fingerprint",
    "JA4TScan": "TCP stack / OS attribution",
}

ACT3_MODES = ["SOC", "Exposure Scan", "Typosquat Detection"]

ANALYSIS_TOOLS = ["Threat Correlation", "CVE Exposure"]
