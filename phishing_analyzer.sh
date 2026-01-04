#!/bin/bash

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'
THRESHOLD=4

VT_API_KEY="Enter your API_KEY of VirusTotal" 

print_banner() {
    echo -e "${BLUE}"
    echo "========================================"
    echo "   ULTIMATE PHISHING ANALYZER (v3.0)    "
    echo "========================================"
    echo -e "${NC}"
}
check_dependencies() {
    local missing_deps=0
    # Added 'jq' for JSON parsing
    for cmd in curl whois dig openssl jq; do
        if ! command -v $cmd &> /dev/null; then
            echo -e "${RED}[ERROR] Command '$cmd' not found.${NC}"
            missing_deps=1
        fi
    done

    if [ $missing_deps -eq 1 ]; then
        echo -e "Try: sudo apt install curl whois dnsutils openssl jq"
        exit 1
    fi
}
get_domain() {
    local url="${1#*://}"
    url="${url%%/*}"
    url="${url%%:*}"
    echo "$url"
}
analyze_url_structure() {
    local url=$1
    local score=0
    local url_len=${#url}

    echo -e "\n${CYAN}[*] Phase 1: Analyzing URL Structure...${NC}"

    if [ "$url_len" -gt 75 ]; then
        echo -e "${YELLOW}[!] URL is suspiciously long ($url_len chars).${NC}"
        ((score++))
    fi

    local dot_count=$(echo "$url" | grep -o "\." | wc -l)
    if [ "$dot_count" -gt 4 ]; then
        echo -e "${YELLOW}[!] High number of subdomains detected ($dot_count dots).${NC}"
        ((score++))
    fi

    if [[ "$url" == *"@"* ]]; then
        echo -e "${RED}[!!!] URL contains '@' symbol.${NC}"
        ((score+=2))
    fi

    if [[ "$url" =~ ^http[s]?://[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ]]; then
        echo -e "${RED}[!!!] URL uses a raw IP address.${NC}"
        ((score+=2))
    fi

    if [[ "$url" =~ "login" || "$url" =~ "secure" || "$url" =~ "account" || "$url" =~ "update" ]]; then
        if [[ "$url" =~ "-" ]]; then
             echo -e "${YELLOW}[!] Sensitive keywords found with hyphens.${NC}"
             ((score++))
        fi
    fi
    return $score
}

check_domain_age() {
    local domain=$1
    local score=0
    echo -e "\n${CYAN}[*] Phase 2: Checking Domain Registration (Whois)...${NC}"
    local creation_date=$(whois "$domain" | grep -iE "Creation Date|Registered on|created:" | head -n 1 | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}')

    if [ -z "$creation_date" ]; then
        echo -e "${YELLOW}[?] Could not determine domain age.${NC}"
    else
        local current_ts=$(date +%s)
        local creation_ts=$(date -d "$creation_date" +%s 2>/dev/null)
        if [ -n "$creation_ts" ]; then
            local age_days=$(( (current_ts - creation_ts) / 86400 ))
            echo -e "    Domain created: $creation_date ($age_days days old)"
            if [ "$age_days" -lt 30 ]; then
                echo -e "${RED}[!!!] NEW DOMAIN (< 30 days). High Phishing Risk.${NC}"
                ((score+=2))
            elif [ "$age_days" -lt 180 ]; then
                echo -e "${YELLOW}[!] Domain is young (< 6 months).${NC}"
                ((score++))
            else
                echo -e "${GREEN}[+] Domain is established.${NC}"
            fi
        fi
    fi
    return $score
}

check_ssl_cert() {
    local domain=$1
    local port=443
    local score=0
    echo -e "\n${CYAN}[*] Phase 3: Analyzing SSL/TLS Certificate...${NC}"
    local output=$(timeout 5s echo | openssl s_client -connect ${domain}:${port} -servername ${domain} 2>/dev/null)

    if [ -z "$output" ]; then
        echo -e "${YELLOW}[?] Could not retrieve SSL certificate.${NC}"
        return 0
    fi

    local issuer=$(echo "$output" | grep -i "issuer=" | head -n 1)
    echo -e "    $issuer"

    if [[ "$issuer" == *"Let's Encrypt"* ]]; then
        echo -e "${YELLOW}[!] Certificate issued by 'Let's Encrypt'.${NC}"
        ((score++)) 
    fi

    local start_date_str=$(echo "$output" | grep -i "notBefore=" | cut -d= -f2)
    if [ -n "$start_date_str" ]; then
        local start_ts=$(date -d "$start_date_str" +%s 2>/dev/null)
        local current_ts=$(date +%s)
        local cert_age_days=$(( (current_ts - start_ts) / 86400 ))
        echo -e "    Certificate Age: $cert_age_days days"
        if [ "$cert_age_days" -lt 14 ]; then
            echo -e "${RED}[!!!] SSL Certificate is EXTREMELY NEW (< 14 days).${NC}"
            ((score+=2))
        fi
    fi
    return $score
}

check_redirects() {
    local url=$1
    local score=0
    echo -e "\n${CYAN}[*] Phase 4: Checking Redirects...${NC}"
    local http_code=$(curl -o /dev/null --silent --head --write-out '%{http_code}\n' "$url")
    local final_url=$(curl -Ls -o /dev/null -w %{url_effective} "$url")
    echo -e "    HTTP Status: $http_code"
    echo -e "    Final URL:   $final_url"
    if [[ "$url" != "$final_url" ]]; then
        echo -e "${YELLOW}[!] Redirect detected.${NC}"
        ((score++))
    fi
    return $score
}
check_virustotal() {
    local url=$1
    local score=0

    if [[ "$VT_API_KEY" == *"PASTE_KAREIN"* ]] || [ -z "$VT_API_KEY" ]; then
        echo -e "\n${YELLOW}[!] VirusTotal Key missing. Skipping VT Check.${NC}"
        return 0
    fi

    echo -e "\n${CYAN}[*] Phase 5: Checking VirusTotal Reputation...${NC}"
    local url_id=$(echo -n "$url" | base64 | tr -d '=')
    local response=$(curl --silent --request GET \
      --url "https://www.virustotal.com/api/v3/urls/$url_id" \
      --header "x-apikey: $VT_API_KEY")

    local malicious_count=$(echo "$response" | jq '.data.attributes.last_analysis_stats.malicious')

    if [ "$malicious_count" != "null" ] && [ "$malicious_count" -gt 0 ]; then
        echo -e "${RED}[DANGER] VirusTotal flagged this URL as MALICIOUS by $malicious_count engines!${NC}"
        ((score+=5))
    else
        echo -e "${GREEN}[+] VirusTotal reports clean.${NC}"
    fi
    return $score
}
main() {
    print_banner
    check_dependencies

    if [ -z "$1" ]; then
        echo "Usage: $0 <url>"
        exit 1
    fi

    TARGET_URL=$1
    DOMAIN=$(get_domain "$TARGET_URL")
    TOTAL_SCORE=0

    echo -e "Target: $TARGET_URL"
    echo -e "Domain: $DOMAIN"
    analyze_url_structure "$TARGET_URL"
    TOTAL_SCORE=$((TOTAL_SCORE + $?))
    check_domain_age "$DOMAIN"
    TOTAL_SCORE=$((TOTAL_SCORE + $?))
    check_ssl_cert "$DOMAIN"
    TOTAL_SCORE=$((TOTAL_SCORE + $?))
    check_redirects "$TARGET_URL"
    TOTAL_SCORE=$((TOTAL_SCORE + $?))
    check_virustotal "$TARGET_URL"
    TOTAL_SCORE=$((TOTAL_SCORE + $?))

    echo -e "\n${BLUE}========================================${NC}"
    echo -e "         FINAL SECURITY REPORT          "
    echo -e "${BLUE}========================================${NC}"
    echo -e "Risk Score: $TOTAL_SCORE / 10"

    if [ "$TOTAL_SCORE" -ge "$THRESHOLD" ]; then
        echo -e "${RED}[DANGER] PHISHING DETECTED! Do not click this link.${NC}"
    elif [ "$TOTAL_SCORE" -ge 2 ]; then
        echo -e "${YELLOW}[WARNING] Suspicious link. Verify source before clicking.${NC}"
    else
        echo -e "${GREEN}[SAFE] Standard checks passed.${NC}"
    fi
    echo -e "${BLUE}========================================${NC}"
}

main "$@"
