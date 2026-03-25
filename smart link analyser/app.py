from flask import Flask, render_template, request, jsonify
import urllib.parse
import whois
import datetime
import re

app = Flask(__name__)

def calculate_risk(url):
    # Strip whitespace
    url = url.strip()
    
    # 1. Provide default scheme if missing for parsing purposes
    if not url.startswith(('http://', 'https://')):
        url_with_scheme = 'http://' + url
    else:
        url_with_scheme = url

    parsed = urllib.parse.urlparse(url_with_scheme)
    domain = parsed.netloc.lower()
    
    # Remove www.
    if domain.startswith('www.'):
        domain = domain[4:]

    # Remove port if exists
    domain = domain.split(':')[0]

    risk_score = 0
    risks_detected = []
    
    # Basic validation
    if not domain or '.' not in domain:
        return {"error": "Invalid URL format. Please enter a valid URL."}

    # 2. Government Website Detection
    if domain.endswith('.gov') or domain.endswith('.gov.in') or domain.endswith('.nic.in'):
        return {
            "risk_percentage": 0,
            "status": "Safe",
            "domain": domain,
            "domain_age": "N/A (Government Domain)",
            "https_status": "Secure" if url_with_scheme.startswith('https') else "Unsecure",
            "risks": ["Government domains are trusted immediately."]
        }

    # 3. Domain Age Check
    age_days = "Unknown"
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        
        # Handle cases where creation_date is a list
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if isinstance(creation_date, datetime.datetime):
            age_timedelta = datetime.datetime.now() - creation_date
            age_days = age_timedelta.days
            if age_days < 30:
                risk_score += 30
                risks_detected.append(f"Domain is very new ({age_days} days old).")
        else:
            risks_detected.append("Could not determine domain creation date.")
    except Exception as e:
        risks_detected.append("WHOIS lookup failed (could not determine age).")

    # 4. HTTPS Security Check
    if not url_with_scheme.startswith('https'):
        risk_score += 20
        risks_detected.append("Connection is not secure (HTTP instead of HTTPS).")

    # 5. URL Pattern Analysis
    suspicious_patterns_score = 0
    if '@' in url:
        suspicious_patterns_score += 10
        risks_detected.append("URL contains '@' symbol, often used to hide the real destination.")
    
    if len(url) > 75:
        suspicious_patterns_score += 5
        risks_detected.append("URL is unusually long.")
        
    if domain.count('-') >= 3:
        suspicious_patterns_score += 5
        risks_detected.append("Domain contains multiple hyphens.")
        
    phishing_keywords = ['login', 'verify', 'account', 'update', 'secure', 'support', 'auth']
    for keyword in phishing_keywords:
        if keyword in url.lower():
            suspicious_patterns_score += 5
            risks_detected.append(f"Suspicious keyword found: '{keyword}'.")
            break # Add score only once for these keywords
            
    # Cap pattern score to 20
    if suspicious_patterns_score > 20: 
        suspicious_patterns_score = 20
        
    risk_score += suspicious_patterns_score

    # 6. Payment Detection
    payment_keywords = ['pay', 'upi', 'checkout', 'bank', 'wallet', 'transfer']
    for keyword in payment_keywords:
        if keyword in url.lower():
            risk_score += 15
            risks_detected.append(f"Possible financial/payment request detected: '{keyword}'. High caution advised.")
            break

    # 7. Non-government base risk
    risk_score += 10
    
    # Cap total risk
    if risk_score > 100:
        risk_score = 100
        
    # Determine Status
    if risk_score < 30:
        status = "Safe"
    elif risk_score < 70:
        status = "Suspicious"
    else:
        status = "Dangerous"
        
    return {
        "risk_percentage": risk_score,
        "status": status,
        "domain": domain,
        "domain_age": f"{age_days} days" if age_days != "Unknown" else age_days,
        "https_status": "Secure (HTTPS)" if url_with_scheme.startswith('https') else "Unsecure (HTTP)",
        "risks": risks_detected if risks_detected else ["No significant risks detected."]
    }

@app.route('/', methods=['GET'])
def index():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    data = request.get_json()
    url = data.get('url', '')
    
    if not url:
        return jsonify({"error": "No URL provided."}), 400
        
    result = calculate_risk(url)
    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
