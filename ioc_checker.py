import re
import requests
import json
import csv
import time

# === Chargement des clés API ===
with open("config.json") as f:
    config = json.load(f)

VT_API_KEY = config["virustotal_api_key"]
ABUSE_API_KEY = config["abuseipdb_api_key"]

# === Détection du type d’IOC ===
def detect_type(ioc):
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ioc):
        return "ip"
    elif re.match(r"^[a-fA-F0-9]{32,64}$", ioc):
        return "hash"
    elif "." in ioc:
        return "domain"
    else:
        return "unknown"

# === Vérification IP via AbuseIPDB ===
def check_ip_abuseipdb(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    params = {
        "ipAddress": ip,
        "maxAgeInDays": "90"
    }
    headers = {
        "Key": ABUSE_API_KEY,
        "Accept": "application/json"
    }
    r = requests.get(url, headers=headers, params=params)
    if r.status_code == 200:
        data = r.json()["data"]
        return {
            "score": data["abuseConfidenceScore"],
            "country": data.get("countryCode", "N/A"),
            "source": "AbuseIPDB"
        }
    return {"error": f"Erreur API IP: {r.status_code}"}

# === Vérification via VirusTotal ===
def check_vt(ioc, ioc_type):
    url = f"https://www.virustotal.com/api/v3/{ioc_type}s/{ioc}"
    headers = {
        "x-apikey": VT_API_KEY
    }
    r = requests.get(url, headers=headers)
    if r.status_code == 200:
        data = r.json()["data"]["attributes"]
        malicious = data["last_analysis_stats"].get("malicious", 0)
        total = sum(data["last_analysis_stats"].values())
        return {
            "score": f"{malicious}/{total}",
            "date": data.get("last_modification_date", "N/A"),
            "source": "VirusTotal"
        }
    return {"error": f"Erreur API VT: {r.status_code}"}

# === Lecture des IOCs ===
with open("iocs.txt") as f:
    iocs = [line.strip() for line in f if line.strip()]

results = []

# === Traitement ===
for ioc in iocs:
    ioc_type = detect_type(ioc)
    result = {"ioc": ioc, "type": ioc_type}

    print(f"[+] Analyse de {ioc} ({ioc_type})...")

    if ioc_type == "ip":
        res = check_ip_abuseipdb(ioc)
    elif ioc_type in ("domain", "hash"):
        res = check_vt(ioc, "domain" if ioc_type == "domain" else "file")
    else:
        res = {"error": "Type inconnu"}

    result.update(res)
    results.append(result)
    time.sleep(1)  # éviter de dépasser le quota

# === Export CSV ===
with open("output.csv", "w", newline="") as csvfile:
    fieldnames = ["ioc", "type", "score", "country", "date", "source", "error"]
    writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
    writer.writeheader()
    for r in results:
        writer.writerow(r)

print("[✓] Analyse terminée. Résultats dans output.csv.")
