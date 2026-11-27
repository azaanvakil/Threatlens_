import requests, os, json, re
from dotenv import load_dotenv
load_dotenv()
key = os.getenv('GROQ_API_KEY')

prompt = (
    'You are a senior SOC analyst. Your task is to provide a factual analysis of the provided security event.\n'
    'DO NOT hallucinate. Respond ONLY in valid JSON format:\n\n'
    '{\n'
    '  "executive_summary": "1-2 sentence overview.",\n'
    '  "technical_analysis": "Technical breakdown of event mechanics.",\n'
    '  "business_impact": "Organizational and risk impact.",\n'
    '  "recommended_actions": "Remediation steps for this specific event."\n'
    '}\n\n'
    'Event Data:\n'
    'Parsed Log: {"source_ip": "10.0.0.5", "user": "jdoe", "process": "mimikatz.exe", "event_id": 4688}\n'
    'Detection Result: {"threat_detected": "Credential Dumping Attempt", "mitre_candidate": "T1003"}\n'
    'Risk Assessment: {"risk_level": "CRITICAL", "risk_score": 95}\n'
)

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
if resp.status_code == 200:
    content = resp.json()['choices'][0]['message']['content']
    print('=== RAW OUTPUT (ascii) ===')
    print(content.encode('ascii', errors='replace').decode('ascii'))
    print()
    # Try to parse like clean_llm_response does
    raw = content.strip().replace('```json', '').replace('```', '').strip()
    match = re.search(r'\{.*\}', raw, re.DOTALL)
    if match:
        parsed = json.loads(match.group(0))
        print('=== PARSED KEYS ===')
        for k, v in parsed.items():
            print(f'  {k}: {str(v)[:80]}')
    else:
        print('NO JSON FOUND IN RESPONSE')
else:
    print(resp.text)
