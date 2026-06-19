import re
import socket
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
import whois
from datetime import datetime

# A list of top domains to help with Web_Traffic scoring
TOP_DOMAINS = {
    "google.com", "youtube.com", "facebook.com", "baidu.com", "wikipedia.org", 
    "yahoo.com", "reddit.com", "amazon.com", "twitter.com", "instagram.com", 
    "linkedin.com", "github.com", "netflix.com", "microsoft.com", "apple.com"
}

def extract_features(url):
    """
    Extracts 16 features from a URL for the phishing detection model.
    Returns:
        dict: A dictionary of feature names and values.
        list: A list of feature values in the exact order needed for the model.
    """
    # Clean/normalize URL
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
        
    try:
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        if domain.startswith("www."):
            domain = domain[4:]
    except Exception:
        domain = ""
        parsed_url = None
        
    # Initialize features
    features = {}
    
    # 1. Have_IP (1 = Phishing IP used, 0 = Normal)
    ip_pattern = re.compile(
        r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    )
    features["Have_IP"] = 1 if ip_pattern.match(domain) else 0
    
    # 2. Have_At (1 = Phishing @ present, 0 = Normal)
    features["Have_At"] = 1 if "@" in url else 0
    
    # 3. URL_Length (1 = Legitimate < 54, 0 = Phishing >= 54)
    features["URL_Length"] = 1 if len(url) < 54 else 0
    
    # 4. URL_Depth (Numeric count of / after domain)
    if parsed_url and parsed_url.path:
        features["URL_Depth"] = parsed_url.path.count("/")
    else:
        features["URL_Depth"] = 0
        
    # 5. Redirection (1 = Phishing redirection present, 0 = Normal)
    features["Redirection"] = 1 if url.rfind("//") > 7 else 0
    
    # 6. https_Domain (1 = Phishing protocol mimic, 0 = Normal)
    features["https_Domain"] = 1 if "https" in domain else 0
    
    # 7. TinyURL (1 = Phishing shortener used, 0 = Normal)
    shortening_services = (
        r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|"
        r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|"
        r"short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|"
        r"cur\.lv|tiny\.cc|ow\.ly|bit\.do|ity\.im|q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|u\.to|"
        r"j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|x\.co|prettylinkpro\.com|scrnch\.me|filoops\.info|"
        r"vzturl\.com|qr\.net|1url\.com|twe\.ly|lists\.in|short\.ie|va\.mu|adfoc\.us|j\.mp|bit\.ly"
    )
    features["TinyURL"] = 1 if re.search(shortening_services, domain, re.IGNORECASE) else 0
    
    # 8. Prefix/Suffix (1 = Hyphen in domain/Phishing, 0 = Normal)
    features["Prefix/Suffix"] = 1 if "-" in domain else 0
    
    # 9. DNS_Record (1 = DNS Resolution Failed/Phishing, 0 = Normal)
    dns_record = 0
    try:
        socket.gethostbyname(domain)
    except Exception:
        dns_record = 1
    features["DNS_Record"] = dns_record
    
    # 10. Web_Traffic (1 = Popular/Legitimate, 0 = Unpopular/Phishing)
    features["Web_Traffic"] = 1 if any(td in domain for td in TOP_DOMAINS) else 0
    
    # Fetch WHOIS info for age/end
    whois_success = False
    domain_age_days = 0
    domain_end_days = 0
    
    if domain:
        try:
            w = whois.whois(domain)
            
            # Domain Age
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if creation_date:
                domain_age_days = (datetime.now() - creation_date).days
                
            # Domain End
            expiration_date = w.expiration_date
            if isinstance(expiration_date, list):
                expiration_date = expiration_date[0]
            if expiration_date:
                domain_end_days = (expiration_date - datetime.now()).days
                
            whois_success = True
        except Exception:
            pass
            
    # 11. Domain_Age (1 = Age >= 6 months/Legitimate, 0 = Phishing)
    features["Domain_Age"] = 1 if (whois_success and domain_age_days >= 180) else 0
    
    # 12. Domain_End (1 = End >= 6 months/Legitimate, 0 = Phishing)
    features["Domain_End"] = 1 if (whois_success and domain_end_days >= 180) else 0
    
    # Fetch page content for HTML/JS features
    response = None
    try:
        response = requests.get(url, timeout=4, headers={"User-Agent": "Mozilla/5.0"})
    except Exception:
        pass
        
    # Initialize HTML/JS features
    features["iFrame"] = 0
    features["Mouse_Over"] = 0
    features["Right_Click"] = 1 # 1 = Normal/Allowed, 0 = Disabled/Suspicious
    features["Web_Forwards"] = 1 # 1 = Low redirect count/Legitimate, 0 = High redirect/Phishing
    
    if response is not None and response.status_code == 200:
        try:
            html = response.text
            soup = BeautifulSoup(html, "html.parser")
            
            # 13. iFrame (1 = iframe found/Phishing, 0 = Normal)
            features["iFrame"] = 1 if soup.find("iframe") else 0
            
            # 14. Mouse_Over (1 = status bar changed/Phishing, 0 = Normal)
            if "window.status" in html or "onmouseover" in html:
                features["Mouse_Over"] = 1
                
            # 15. Right_Click (1 = Right-click allowed, 0 = Disabled/Phishing)
            if "event.button == 2" in html or "contextmenu" in html or "preventDefault()" in html:
                features["Right_Click"] = 0
                
            # 16. Web_Forwards (1 = redirect count < 2/Legitimate, 0 = Phishing)
            features["Web_Forwards"] = 0 if len(response.history) >= 2 else 1
        except Exception:
            pass
            
    # Return features as a list in the exact order the model expects
    feature_order = [
        "Have_IP", "Have_At", "URL_Length", "URL_Depth", "Redirection", 
        "https_Domain", "TinyURL", "Prefix/Suffix", "DNS_Record", "Web_Traffic", 
        "Domain_Age", "Domain_End", "iFrame", "Mouse_Over", "Right_Click", "Web_Forwards"
    ]
    
    feature_vector = [features[f] for f in feature_order]
    return features, feature_vector

if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "http://35.199.84.117/login",
        "https://css-tricks.com/snippets/",
        "http://bit.ly/randomshortcut"
    ]
    for u in test_urls:
        print(f"\nURL: {u}")
        feats, vec = extract_features(u)
        print("Feature Vector:", vec)
        for k, v in feats.items():
            print(f"  {k}: {v}")
