import requests
from bs4 import BeautifulSoup
import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime

def analyze_headers(headers):
    """Module 1: Check security headers and calculate grades."""
    checks = {
        "Content-Security-Policy": {"status": False, "desc": "Protects against XSS attacks."},
        "X-Frame-Options": {"status": False, "desc": "Protects against Clickjacking."},
        "Strict-Transport-Security": {"status": False, "desc": "Forces HTTPS connections."}
    }
    
    score_modifier = 0
    passed = []
    failed = []

    for header, info in checks.items():
        # Case-insensitive header check
        header_key = next((k for k in headers if k.lower() == header.lower()), None)
        if header_key:
            score_modifier += 10
            passed.append({"check": header, "message": f"Found: {headers[header_key][:40]}...", "fix": "N/A"})
        else:
            score_modifier -= 10
            failed.append({
                "check": header, 
                "message": f"Missing {header} header.", 
                "fix": f"Add the {header} header to your web server configuration (Nginx/Apache)."
            })
            
    return score_modifier, passed, failed

def inspect_ssl(url):
    """Module 2: Validate SSL/TLS certificate configuration."""
    parsed = urlparse(url)
    hostname = parsed.hostname or url
    
    # Clean up domain string if no protocol was provided
    if not parsed.scheme and '/' in hostname:
        hostname = hostname.split('/')[0]

    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                
                exp_str = cert.get('notAfter')
                exp_date = datetime.strptime(exp_str, '%b %d %H:%M:%S %Y %Z')
                days_left = (exp_date - datetime.utcnow()).days
                cipher = ssock.cipher()
                
                if days_left > 0:
                    return 10, [{
                        "check": "SSL/TLS Certificate", 
                        "message": f"Valid certificate found. Expires in {days_left} days. Cipher: {cipher[0]}", 
                        "fix": "N/A"
                    }], []
                else:
                    return -10, [], [{
                        "check": "SSL/TLS Certificate", 
                        "message": "Certificate has expired!", 
                        "fix": "Renew your SSL certificate immediately via Let's Encrypt."
                    }]
    except Exception as e:
        return -20, [], [{
            "check": "SSL/TLS Certificate", 
            "message": f"Failed secure connection: {str(e)}", 
            "fix": "Ensure port 443 is open and a valid SSL certificate is active."
        }]

def detect_cms(html_content, headers):
    """Module 3: Passive CMS and framework disclosure identification."""
    passed = []
    failed = []
    score_modifier = 0
    
    soup = BeautifulSoup(html_content, 'html.parser')
    generator = soup.find('meta', attrs={'name': 'generator'})
    
    # Check for X-Powered-By safely matching casing
    x_powered = next((headers[k] for k in headers if k.lower() == 'x-powered-by'), '')
    
    detected_tech = []
    if generator:
        detected_tech.append(generator.get('content', ''))
    if x_powered:
        detected_tech.append(x_powered)
        
    if detected_tech:
        score_modifier -= 10
        failed.append({
            "check": "Information Disclosure (CMS)",
            "message": f"Exposed technology stack details: {', '.join(detected_tech)}",
            "fix": "Hide the 'generator' meta tags from HTML templates and disable 'X-Powered-By' headers."
        })
    else:
        score_modifier += 10
        passed.append({
            "check": "Information Disclosure (CMS)",
            "message": "No obvious framework versions or server generation markers leaked.",
            "fix": "N/A"
        })
        
    return score_modifier, passed, failed

def run_scan(target_url):
    """Master engine execution function."""
    if not target_url.startswith(('http://', 'https://')):
        target_url = 'https://' + target_url

    try:
        response = requests.get(target_url, timeout=10, headers={'User-Agent': 'VulnScanLite/1.0'})
    except Exception as e:
        return {
            "error": f"Could not resolve or reach target URL: {str(e)}",
            "score": 0,
            "grade": "F",
            "passed": [],
            "failed": []
        }

    base_score = 60  
    
    h_score, h_passed, h_failed = analyze_headers(response.headers)
    s_score, s_passed, s_failed = inspect_ssl(target_url)
    c_score, c_passed, c_failed = detect_cms(response.text, response.headers)
    
    final_score = max(0, min(100, base_score + h_score + s_score + c_score))
    
    if final_score >= 90: grade = "A+"
    elif final_score >= 80: grade = "B"
    elif final_score >= 70: grade = "C"
    elif final_score >= 50: grade = "D"
    else: grade = "F"
    
    return {
        "url": target_url,
        "score": final_score,
        "grade": grade,
        "scan_time": datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC'),
        "passed": h_passed + s_passed + c_passed,
        "failed": h_failed + s_failed + c_failed
    }