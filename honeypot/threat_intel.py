import requests
from config import ABUSEIPDB_API_KEY

def check_ip(ip):
    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Accept": "application/json",
        "Key": "f7482919aaaa3bb0e9eb312477f0689113816f04ae6eb3279d3a25ed7e343c0bfc56e594540cee00"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": True
    }

    try:
        response = requests.get(url, headers=headers, params=params)
        data = response.json()

        print("API RESPONSE:", data)   # debug

        ip_data = data.get("data", {})

        abuse_score = ip_data.get("abuseConfidenceScore", 0)
        total_reports = ip_data.get("totalReports", 0)

        # Risk logic
        if abuse_score >= 80:
            risk_level = "Critical"
        elif abuse_score >= 50:
            risk_level = "High"
        elif abuse_score >= 20:
            risk_level = "Medium"
        elif abuse_score > 0 or total_reports > 0:
            risk_level = "Low"
        else:
            risk_level = "Clean"

        return {
            "country": ip_data.get("countryCode", "Unknown"),
            "isp": ip_data.get("isp", "Unknown"),
            "domain": ip_data.get("domain", "Unknown"),
            "usage_type": ip_data.get("usageType", "Unknown"),
            "total_reports": total_reports,
            "last_reported": ip_data.get("lastReportedAt", "Never"),
            "abuse_score": abuse_score,
            "risk_level": risk_level
        }

    except Exception as e:
        print("ERROR:", e)
        return {
            "country": "Unknown",
            "isp": "Unknown",
            "domain": "Unknown",
            "usage_type": "Unknown",
            "total_reports": 0,
            "last_reported": "Unknown",
            "abuse_score": 0,
            "risk_level": "API Error"
        }