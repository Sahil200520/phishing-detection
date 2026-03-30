Phishing Detection

A powerful Bash-based OSINT tool to analyze and detect phishing URLs using domain age, SSL scrutiny, URL structure, and VirusTotal API integration.

Ultimate Phishing Analyzer (v3.0)

Ultimate Phishing Analyzer is an advanced Bash-based OSINT (Open Source Intelligence) tool. It performs deep analysis of any suspicious URL to identify phishing attacks and malicious links.

Key Features
URL Structure Analysis:
Checks the length of the URL, detects the presence of @ symbols, and identifies if a raw IP address is being used instead of a domain name.

Whois Domain Age:
Retrieves the domain registration date. If the domain is less than 30 days old, it is marked as High Risk.

SSL/TLS Scrutiny:
Examines the SSL certificate. Provides warnings for newly issued certificates or specific issuers (such as Let's Encrypt).

Redirect Detection:
Checks whether the original URL redirects to another hidden or suspicious URL.

VirusTotal Integration:
Uses the VirusTotal API to check the URL’s reputation across 70+ antivirus engines.

Installation & Usage
1. Prerequisites (Required Tools)

Run the following command in your terminal:

sudo apt update && sudo apt install curl whois dnsutils openssl jq -y

2. Clone the Repository
git clone https://github.com/Sahil200520/phishing-detection.git

3. Navigate to the Folder
cd phishing-detection

4. Grant Execute Permission
chmod +x phishing_analyzer.sh

5. Run the Script
./phishing_analyzer.sh https://suspicious-link.com
