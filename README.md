# phishing-detection
A powerful Bash-based OSINT tool to analyze and detect phishing URLs using domain age, SSL scrutiny, URL structure, and VirusTotal API integration.

#  Ultimate Phishing Analyzer (v3.0)

**Ultimate Phishing Analyzer** ek advanced Bash-based OSINT (Open Source Intelligence) tool hai. Yeh tool kisi bhi suspicious URL ka deep analysis karta hai taaki phishing attacks aur malicious links ka pata lagaya ja sake.

---

##  Key Features

* **URL Structure Analysis:** Check karta hai ki URL ki length kitni hai, usme `@` symbols hain ya nahi, aur kahin raw IP address toh use nahi ho raha.
* **Whois Domain Age:** Domain ki registration date nikaalta hai. Agar domain 30 din se naya hai, toh use "High Risk" maana jaata hai.
* **SSL/TLS Scrutiny:** SSL certificate check karta hai. Naye certificates ya specific issuers (jaise Let's Encrypt) par warning deta hai.
* **Redirect Detection:** Check karta hai ki asli URL kisi dusre hidden URL par redirect toh nahi kar raha.
* **VirusTotal Integration:** VirusTotal API ka use karke 70+ antivirus engines se URL ki reputation check karta hai.

---

##  Installation & Usage

### 1. Prerequisites (Zaroori Tools)
Sabse pehle apne terminal mein niche di gayi command run karein:
```bash
sudo apt update && sudo apt install curl whois dnsutils openssl jq -y

# Clone the repository
git clone [https://github.com/Sahil200520/phishing-detection.git](https://github.com/Sahil200520/phishing-detection.git)

# Folder mein jaayein
cd phishing-detection

# Execute permission dein
chmod +x phishing_analyzer.sh

# Script ko run karein
./phishing_analyzer.sh [https://suspicious-link.com](https://suspicious-link.com)
