import sys, os
sys.path.insert(0, '.')
from dotenv import load_dotenv
load_dotenv()
import requests, json, re
from services.mitre_service import get_technique_by_id
from services.rag_service import retrieve_threat_intel
from models.database import SessionLocal

db = SessionLocal()

key = os.getenv('GROQ_API_KEY')
mitre_details = get_technique_by_id('T1003')
threat_intel = retrieve_threat_intel('Credential Dumping Attempt', db=db, top_k=3)

prompt = f"""
You are a senior SOC analyst. Your task is to provide a factual analysis of the provided security event.
DO NOT hallucinate. Only mention products, IPs, or vulnerabilities present in the Event Data.
Respond ONLY in valid JSON format:

{{
  "executive_summary": "1-2 sentence overview.",
  "technical_analysis": "Technical breakdown of event mechanics.",
  "business_impact": "Organizational and risk impact.",
  "recommended_actions": "Remediation steps for this specific event."
}}

Event Data:
Parsed Log: {json.dumps({'source_ip': '203.0.113.99', 'user': 'admin', 'event_id': '4625', 'status': 'FAILED'}, default=str)}
Detection Result: {json.dumps({'threat_detected': 'Credential Dumping Attempt', 'mitre_candidate': 'T1003', 'confidence': 0.9}, default=str)}
MITRE: {json.dumps(mitre_details, default=str)}
CVEs: {json.dumps([], default=str)}
IP Intelligence: {json.dumps({}, default=str)}
Risk Assessment: {json.dumps({{'risk_level': 'CRITICAL', 'risk_score': 92}}, default=str)}
Historical Threat Intelligence (RAG Context): {json.dumps(threat_intel, default=str)}
"""

resp = requests.post(
    'https://api.groq.com/openai/v1/chat/completions',
    headers={'Authorization': f'Bearer {key}', 'Content-Type': 'application/json'},
    json={
        'model': 'openai/gpt-oss-120b',
        'messages': [
            {'role': 'system', 'content': 'You are an expert cybersecurity SOC analyst.'},
            {'role': 'user', 'content': prompt}
        ],
        'temperature': 0.3,
        'max_tokens': 600
    },
    timeout=15
)
print(f'Status: {resp.status_code}')
content = resp.json()['choices'][0]['message']['content']
print('=== RAW (ascii) ===')
print(content.encode('ascii', errors='replace').decode())

# Now test the regex
raw = content.strip().replace('```json', '').replace('```', '').strip()
match = re.search(r'\{.*\}', raw, re.DOTALL)
if match:
    try:
        parsed = json.loads(match.group(0))
        print('\n=== PARSED OK ===')
        print(list(parsed.keys()))
    except json.JSONDecodeError as e:
        print(f'\n=== JSON PARSE FAILED: {e} ===')
        print('Matched text (first 300):', match.group(0)[:300])
else:
    print('NO MATCH FOUND')

db.close()
