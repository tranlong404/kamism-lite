import { useEffect, useState } from 'react';
import { Copy } from 'lucide-react';
import toast from 'react-hot-toast';
import { api } from '../lib/api';
import type { AppItem } from './Apps';

export default function ApiDocs() {
  const [apps, setApps] = useState<AppItem[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [lang, setLang] = useState<'curl' | 'python' | 'js' | 'csharp'>('curl');

  useEffect(() => {
    api<{ items: AppItem[] }>('/apps')
      .then((res) => {
        setApps(res.items);
        if (res.items.length > 0) setSelectedId(res.items[0].id);
      })
      .catch(() => {});
  }, []);

  const app = apps.find((a) => a.id === selectedId);
  const baseUrl = window.location.origin;
  const appId = app?.id ?? '<APP_ID>';
  const apiKey = app?.api_key ?? '<API_KEY>';

  const snippets: Record<'curl' | 'python' | 'js' | 'csharp', string> = {
    curl: `# 1. Activate License Key
curl -s -X POST "${baseUrl}/api/v1/activate" \\
  -H "Content-Type: application/json" \\
  -d '{
    "app_id": "${appId}",
    "api_key": "${apiKey}",
    "card_code": "KAMI-XXXX-XXXX-XXXX-XXXX",
    "device_id": "hwid-12345",
    "device_name": "Workstation-01"
  }'

# 2. Verify License Key (on startup / heartbeat)
curl -s -X POST "${baseUrl}/api/v1/verify" \\
  -H "Content-Type: application/json" \\
  -d '{
    "app_id": "${appId}",
    "api_key": "${apiKey}",
    "card_code": "KAMI-XXXX-XXXX-XXXX-XXXX",
    "device_id": "hwid-12345"
  }'

# 3. Unbind Device
curl -s -X POST "${baseUrl}/api/v1/unbind" \\
  -H "Content-Type: application/json" \\
  -d '{
    "app_id": "${appId}",
    "api_key": "${apiKey}",
    "card_code": "KAMI-XXXX-XXXX-XXXX-XXXX",
    "device_id": "hwid-12345"
  }'`,
    python: `import requests

BASE_URL = "${baseUrl}"
APP_ID = "${appId}"
API_KEY = "${apiKey}"

def activate(card_code: str, device_id: str, device_name: str = ""):
    r = requests.post(f"{BASE_URL}/api/v1/activate", json={
        "app_id": APP_ID,
        "api_key": API_KEY,
        "card_code": card_code,
        "device_id": device_id,
        "device_name": device_name,
    }, timeout=10)
    return r.json()

def verify(card_code: str, device_id: str):
    r = requests.post(f"{BASE_URL}/api/v1/verify", json={
        "app_id": APP_ID,
        "api_key": API_KEY,
        "card_code": card_code,
        "device_id": device_id,
    }, timeout=10)
    return r.json()`,
    js: `const BASE_URL = "${baseUrl}";
const APP_ID = "${appId}";
const API_KEY = "${apiKey}";

export async function verifyLicense(cardCode, deviceId) {
  const res = await fetch(\`\${BASE_URL}/api/v1/verify\`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      app_id: APP_ID,
      api_key: API_KEY,
      card_code: cardCode,
      device_id: deviceId,
    }),
  });
  return res.json();
}`,
    csharp: `using System.Net.Http.Json;

var client = new HttpClient { BaseAddress = new Uri("${baseUrl}") };
var payload = new {
    app_id = "${appId}",
    api_key = "${apiKey}",
    card_code = "KAMI-XXXX-XXXX-XXXX-XXXX",
    device_id = "hwid-12345"
};

var response = await client.PostAsJsonAsync("/api/v1/verify", payload);
var body = await response.Content.ReadAsStringAsync();
Console.WriteLine(body);`,
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">API Snippets</h1>
          <p className="page-sub">
            Drop-in public endpoints: POST /api/v1/activate · /api/v1/verify · /api/v1/unbind
          </p>
        </div>
      </div>

      <div className="toolbar">
        <select
          className="select"
          style={{ maxWidth: 260 }}
          value={selectedId}
          onChange={(e) => setSelectedId(e.target.value)}
        >
          {apps.length === 0 ? (
            <option value="">Create an app first</option>
          ) : (
            apps.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))
          )}
        </select>

        {(['curl', 'python', 'js', 'csharp'] as const).map((k) => (
          <button
            key={k}
            type="button"
            className={`btn ${lang === k ? 'btn-primary' : ''}`}
            onClick={() => setLang(k)}
          >
            {k.toUpperCase()}
          </button>
        ))}

        <button
          type="button"
          className="btn"
          style={{ marginLeft: 'auto' }}
          onClick={() => {
            navigator.clipboard.writeText(snippets[lang]);
            toast.success('Snippet copied');
          }}
        >
          <Copy size={14} /> Copy Code
        </button>
      </div>

      <div className="card">
        <div className="code-block">{snippets[lang]}</div>
      </div>
    </div>
  );
}
