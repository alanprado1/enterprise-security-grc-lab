"""
soar-response.py - Python SOAR layer for the lab (see ADR-04)

Runs on the Cowrie VM from root cron every 5 minutes:
  */5 * * * * /usr/bin/python3 /opt/soar-response.py >> /var/log/soar-response.log 2>&1

1. Gets an Entra ID token for the Sentinel service principal (client credentials)
2. Lists new Sentinel incidents
3. Finds the attacker IP from CowrieLogs_CL
4. Enriches it with AlienVault OTX and AbuseIPDB
5. Posts a comment on the incident; state kept in /opt/soar-processed.json

Sanitised copy: tenant, client, subscription and workspace IDs, the client
secret and both threat intel API keys are replaced with "REDACTED". The live
script holds them in place on the VM (root-only).

Known limitation: extract_src_ip() takes the most recent source IP in
CowrieLogs_CL rather than the IP entity on the incident, so concurrent
attackers could be mis-attributed (see AAR in docs/).
"""
import json
import requests
import datetime
import os
import uuid

# Azure credentials
TENANT_ID = "REDACTED"
CLIENT_ID = "REDACTED"
CLIENT_SECRET = "REDACTED"
SUBSCRIPTION_ID = "REDACTED"
RESOURCE_GROUP = "rg-security-lab"
WORKSPACE = "law-security-labs"
WORKSPACE_ID = "REDACTED"  # Log Analytics workspace (customer) ID
PROCESSED_FILE = "/opt/soar-processed.json"

# Threat intelligence API keys
OTX_API_KEY = "REDACTED"
ABUSEIPDB_API_KEY = "REDACTED"

def get_token():
    url = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"
    data = {
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scope": "https://management.azure.com/.default"
    }
    response = requests.post(url, data=data)
    return response.json().get("access_token")

def get_new_incidents(token):
    url = f"https://management.azure.com/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.OperationalInsights/workspaces/{WORKSPACE}/providers/Microsoft.SecurityInsights/incidents?api-version=2023-02-01&$filter=properties/status eq 'New'&$orderby=properties/createdTimeUtc desc&$top=20"
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.get(url, headers=headers)
    return response.json().get("value", [])

def get_incident_alerts(token, incident_name):
    url = f"https://management.azure.com/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.OperationalInsights/workspaces/{WORKSPACE}/providers/Microsoft.SecurityInsights/incidents/{incident_name}/alerts?api-version=2023-02-01"
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.post(url, headers=headers)
    return response.json().get("value", [])

def extract_src_ip(incident, token):
 
    try:
        # Query Sentinel logs directly for the most recent attacker IP
        query_url = f"https://api.loganalytics.io/v1/workspaces/{WORKSPACE_ID}/query"
        query_token = requests.post(
            f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "scope": "https://api.loganalytics.io/.default"
            }
        ).json().get("access_token")
        
        headers = {
            "Authorization": f"Bearer {query_token}",
            "Content-Type": "application/json"
        }
        
        # Get most recent attacker IP from Cowrie logs
        body = {"query": "CowrieLogs_CL | where isnotempty(src_ip_s) | top 1 by TimeGenerated desc | project src_ip_s"}
        
        response = requests.post(query_url, headers=headers, json=body, timeout=15)
        data = response.json()
        rows = data.get("tables", [{}])[0].get("rows", [])
        if rows:
            return rows[0][0]

    except Exception as e:
        print(f"  IP extraction error: {e}")
    return None

def lookup_otx(ip):
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
        headers = {"X-OTX-API-KEY": OTX_API_KEY}
        response = requests.get(url, headers=headers, timeout=10)
        data = response.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        reputation = data.get("reputation", 0)
        return f"OTX: {pulse_count} threat pulses, reputation score {reputation}"
    except:
        return "OTX: lookup failed"

def lookup_abuseipdb(ip):
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        response = requests.get(url, headers=headers, params=params, timeout=10)
        data = response.json().get("data", {})
        confidence = data.get("abuseConfidenceScore", 0)
        total_reports = data.get("totalReports", 0)
        country = data.get("countryCode", "Unknown")
        isp = data.get("isp", "Unknown")
        return f"AbuseIPDB: confidence score {confidence}%, {total_reports} reports, country {country}, ISP {isp}"
    except:
        return "AbuseIPDB: lookup failed"

def post_comment(token, incident_name, message):
    comment_id = str(uuid.uuid4())
    url = f"https://management.azure.com/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.OperationalInsights/workspaces/{WORKSPACE}/providers/Microsoft.SecurityInsights/incidents/{incident_name}/comments/{comment_id}?api-version=2023-02-01"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }
    body = {"properties": {"message": message}}
    response = requests.put(url, headers=headers, json=body)
    return response.status_code

def load_processed():
    if os.path.exists(PROCESSED_FILE):
        with open(PROCESSED_FILE, "r") as f:
            return json.load(f)
    return []

def save_processed(processed):
    with open(PROCESSED_FILE, "w") as f:
        json.dump(processed, f)

if __name__ == "__main__":
    token = get_token()
    incidents = get_new_incidents(token)
    processed = load_processed()
    new_count = 0

    for incident in incidents:
        incident_name = incident.get("name")
        incident_title = incident.get("properties", {}).get("title", "Unknown")
        severity = incident.get("properties", {}).get("severity", "Unknown")
        created = incident.get("properties", {}).get("createdTimeUtc", "Unknown")

        if incident_name in processed:
            continue

        src_ip = extract_src_ip(incident, token)

        if src_ip:
            otx_result = lookup_otx(src_ip)
            abuseipdb_result = lookup_abuseipdb(src_ip)
            threat_intel = (
                f"THREAT INTEL for {src_ip}: "
                f"{otx_result} | {abuseipdb_result}"
            )
        else:
            threat_intel = "THREAT INTEL: no IP entity found in incident"

        message = (
            f"SOAR AUTO-RESPONSE | {datetime.datetime.now(datetime.timezone.utc).isoformat()} | "
            f"Incident: {incident_title} | Severity: {severity} | "
            f"Created: {created} | "
            f"Action: Incident acknowledged by automated SOAR pipeline. "
            f"Cowrie honeypot logs reviewed. Attacker IP flagged for threat intel correlation. | "
            f"{threat_intel}"
        )

        status = post_comment(token, incident_name, message)
        if status in [200, 201]:
            processed.append(incident_name)
            new_count += 1
            print(f"Responded to: {incident_title}")
            if src_ip:
                print(f"  IP: {src_ip}")
                print(f"  {otx_result}")
                print(f"  {abuseipdb_result}")
        else:
            print(f"Failed to respond to {incident_title} - HTTP {status}")

    save_processed(processed)
    print(f"Done - processed {new_count} new incidents")