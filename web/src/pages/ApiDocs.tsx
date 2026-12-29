import { useEffect, useState } from 'react';
import { Copy } from 'lucide-react';
import toast from 'react-hot-toast';
import { api } from '../lib/api';
import type { AppItem } from './Apps';

type Lang = 'curl' | 'python' | 'js' | 'csharp' | 'cpp';

export default function ApiDocs() {
  const [apps, setApps] = useState<AppItem[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [lang, setLang] = useState<Lang>('curl');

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

  const snippets: Record<Lang, string> = {
    curl: `# 1. Activate + Stream Runtime Payload (single request, raw HTTPS)
curl -s -X POST "${baseUrl}/api/v1/payload/stream" \\
  -H "Content-Type: application/json" \\
  -D - -o payload.bin \\
  -d '{
    "app_id": "${appId}",
    "api_key": "${apiKey}",
    "card_code": "KAMI-XXXX-XXXX-XXXX-XXXX",
    "device_id": "hwid-12345",
    "device_name": "Android-ARM64",
    "auto_activate": true,
    "encrypted": false
  }'

# 2. Verify Key (also returns latest_payload metadata)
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

def fetch_payload_bytes(card_code: str, device_id: str) -> bytes:
    r = requests.post(
        f"{BASE_URL}/api/v1/payload/stream",
        json={
            "app_id": APP_ID,
            "api_key": API_KEY,
            "card_code": card_code,
            "device_id": device_id,
            "auto_activate": True,
            "encrypted": False,
        },
        timeout=30,
    )
    r.raise_for_status()
    return r.content`,
    js: `const BASE_URL = "${baseUrl}";
const APP_ID = "${appId}";
const API_KEY = "${apiKey}";

export async function fetchPayloadBuffer(cardCode, deviceId) {
  const res = await fetch(\`\${BASE_URL}/api/v1/payload/stream\`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify({
      app_id: APP_ID,
      api_key: API_KEY,
      card_code: cardCode,
      device_id: deviceId,
      auto_activate: true,
      encrypted: false,
    }),
  });
  if (!res.ok) throw new Error((await res.json()).message);
  return await res.arrayBuffer();
}`,
    csharp: `using System.Net.Http.Json;

var client = new HttpClient { BaseAddress = new Uri("${baseUrl}") };
var payload = new {
    app_id = "${appId}",
    api_key = "${apiKey}",
    card_code = "KAMI-XXXX-XXXX-XXXX-XXXX",
    device_id = "hwid-12345",
    auto_activate = true,
    encrypted = false
};

var response = await client.PostAsJsonAsync("/api/v1/payload/stream", payload);
response.EnsureSuccessStatusCode();
byte[] soBytes = await response.Content.ReadAsByteArrayAsync();`,
    cpp: `// Android Zygisk / JNI Runtime-Only Stream Flow
// 1) POST ${baseUrl}/api/v1/payload/stream via java.net.HttpURLConnection (useCaches = false)
//    Body: {"app_id":"${appId}","api_key":"${apiKey}","card_code":KEY,"device_id":HWID,"auto_activate":true,"encrypted":true}
//
// 2) If encrypted=true, response headers carry:
//      X-Payload-Enc: aes-256-gcm-chunked
//      X-Payload-Chunk-Size: 65536
//      X-Payload-Nonce: <24-hex>  (12-byte base_nonce)
//    Key = SHA-256(api_key + ":" + card_code + ":" + device_id + ":" + nonce_hex)
//    Stream frames: [4-byte big-endian len][ciphertext+tag]
//    Chunk i nonce = base_nonce with bytes[8..12] ^= big_endian_u32(i)
//
// 3) Write decrypted ELF bytes into memfd_create("mod-cache", MFD_CLOEXEC),
//    zeroize buffer, android_dlopen_ext(..., ANDROID_DLEXT_USE_LIBRARY_FD), close(fd).`,
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">API Snippets</h1>
          <p className="page-sub">
            Public endpoints: /api/v1/activate · /api/v1/verify · /api/v1/unbind · /api/v1/payload/stream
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

        {(['curl', 'python', 'js', 'csharp', 'cpp'] as const).map((k) => (
          <button
            key={k}
            type="button"
            className={`btn ${lang === k ? 'btn-primary' : ''}`}
            onClick={() => setLang(k)}
          >
            {k === 'cpp' ? 'C++ / JNI' : k.toUpperCase()}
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
