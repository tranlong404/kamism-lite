import { FormEvent, useEffect, useState } from 'react';
import { CheckCircle2, Copy, Search, Trash2, Upload } from 'lucide-react';
import toast from 'react-hot-toast';
import { api, formatBytes, formatDate } from '../lib/api';
import type { AppItem } from './Apps';

interface PayloadItem {
  id: string;
  app_id: string;
  version: string;
  filename: string;
  size_bytes: number;
  sha256: string;
  notes: string;
  is_active: number;
  download_count: number;
  watermark_offsets?: string;
  created_at: string;
}

interface LeakMatch {
  watermark_id: string;
  app_id: string;
  card_code: string;
  device_id: string;
  ip_address: string;
  payload_version: string;
  created_at: string;
  verified: boolean;
}

export default function Payloads() {
  const [apps, setApps] = useState<AppItem[]>([]);
  const [appId, setAppId] = useState('');
  const [items, setItems] = useState<PayloadItem[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [version, setVersion] = useState('1.0.0');
  const [notes, setNotes] = useState('');
  const [activate, setActivate] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [traceFile, setTraceFile] = useState<File | null>(null);
  const [tracing, setTracing] = useState(false);
  const [traceMatches, setTraceMatches] = useState<LeakMatch[] | null>(null);

  useEffect(() => {
    api<{ items: AppItem[] }>('/apps')
      .then((res) => {
        setApps(res.items);
        if (res.items.length > 0) setAppId(res.items[0].id);
      })
      .catch(() => {});
  }, []);

  const loadPayloads = async (targetAppId = appId) => {
    if (!targetAppId) {
      setItems([]);
      return;
    }
    try {
      const res = await api<{ items: PayloadItem[] }>(`/apps/${targetAppId}/payloads`);
      setItems(res.items);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load payloads');
    }
  };

  useEffect(() => {
    loadPayloads(appId);
  }, [appId]);

  const onUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (!appId || !file) return;
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append('version', version.trim() || '1.0.0');
      fd.append('notes', notes.trim());
      fd.append('activate', activate ? 'true' : 'false');
      fd.append('file', file);

      await api(`/apps/${appId}/payloads`, {
        method: 'POST',
        body: fd,
      });
      toast.success('Payload encrypted and stored');
      setFile(null);
      setNotes('');
      const inputEl = document.getElementById('payload-file-input') as HTMLInputElement | null;
      if (inputEl) inputEl.value = '';
      loadPayloads(appId);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setUploading(false);
    }
  };

  const setActive = async (id: string) => {
    try {
      await api(`/payloads/${id}/activate`, { method: 'POST' });
      toast.success('Active payload switched');
      loadPayloads(appId);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Activate failed');
    }
  };

  const remove = async (item: PayloadItem) => {
    if (!confirm(`Delete payload ${item.filename} v${item.version}?`)) return;
    try {
      await api(`/payloads/${item.id}`, { method: 'DELETE' });
      toast.success('Payload deleted');
      loadPayloads(appId);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const onTrace = async (e: FormEvent) => {
    e.preventDefault();
    if (!traceFile) return;
    setTracing(true);
    try {
      const fd = new FormData();
      fd.append('file', traceFile);
      const res = await api<{ matches: LeakMatch[] }>('/payloads/trace-leak', {
        method: 'POST',
        body: fd,
      });
      setTraceMatches(res.matches);
      toast.success(`Found ${res.matches.length} watermark match(es)`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Trace failed');
    } finally {
      setTracing(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Payloads</h1>
          <p className="page-sub">
            Encrypted at rest (AES-256-GCM) and streamed runtime-only to verified clients
          </p>
        </div>
        <select
          className="select"
          style={{ maxWidth: 240 }}
          value={appId}
          onChange={(e) => setAppId(e.target.value)}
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
      </div>

      <form className="card" style={{ marginBottom: 18 }} onSubmit={onUpload}>
        <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>Upload New Binary Payload</h2>
        <div className="grid-2" style={{ gap: 12 }}>
          <div className="field">
            <label className="label">Binary File (e.g. arm64-v8a.so)</label>
            <input
              id="payload-file-input"
              className="input"
              type="file"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              required
            />
          </div>
          <div className="field">
            <label className="label">Version</label>
            <input
              className="input"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              placeholder="1.0.0"
              required
            />
          </div>
        </div>

        <div className="field">
          <label className="label">Release Notes (optional)</label>
          <input
            className="input"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Updated offsets / features"
          />
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={activate}
              onChange={(e) => setActivate(e.target.checked)}
            />
            <span>Set as active payload immediately</span>
          </label>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={!appId || !file || uploading}
          >
            <Upload size={14} /> {uploading ? 'Encrypting & Uploading...' : 'Upload Payload'}
          </button>
        </div>
      </form>

      <div className="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>Version</th>
              <th>Filename</th>
              <th>Size</th>
              <th>SHA-256</th>
              <th>Streams</th>
              <th>Status</th>
              <th>Uploaded</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 ? (
              <tr>
                <td colSpan={8} style={{ color: 'var(--muted)' }}>
                  No payloads uploaded for this app yet.
                </td>
              </tr>
            ) : (
              items.map((it) => (
                <tr key={it.id}>
                  <td>
                    <div style={{ fontWeight: 600 }}>v{it.version}</div>
                    {it.notes && (
                      <div style={{ fontSize: 12, color: 'var(--muted)' }}>{it.notes}</div>
                    )}
                  </td>
                  <td className="mono">{it.filename}</td>
                  <td>{formatBytes(it.size_bytes)}</td>
                  <td className="mono">
                    {it.sha256.slice(0, 14)}…{' '}
                    <button
                      type="button"
                      className="btn btn-sm btn-icon"
                      onClick={() => {
                        navigator.clipboard.writeText(it.sha256);
                        toast.success('SHA-256 copied');
                      }}
                    >
                      <Copy size={12} />
                    </button>
                  </td>
                  <td>{it.download_count}</td>
                  <td>
                    {it.is_active ? (
                      <span className="badge badge-active">Active</span>
                    ) : (
                      <span className="badge badge-paused">Archived</span>
                    )}
                  </td>
                  <td style={{ color: 'var(--muted)' }}>{formatDate(it.created_at)}</td>
                  <td>
                    <div style={{ display: 'flex', gap: 6 }}>
                      {!it.is_active && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setActive(it.id)}
                          title="Make active"
                        >
                          <CheckCircle2 size={12} /> Activate
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        onClick={() => remove(it)}
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <form className="card" style={{ marginTop: 18 }} onSubmit={onTrace}>
        <h2 style={{ fontSize: 15, margin: '0 0 8px' }}>Trace Leaked Binary (Traitor Watermark)</h2>
        <p className="page-sub" style={{ marginBottom: 12 }}>
          Upload any leaked/dumped .so binary to identify the exact license key, device ID, and IP that streamed it.
        </p>
        <div className="toolbar" style={{ marginBottom: 0 }}>
          <input
            className="input"
            style={{ maxWidth: 340 }}
            type="file"
            onChange={(e) => setTraceFile(e.target.files?.[0] ?? null)}
            required
          />
          <button type="submit" className="btn btn-primary" disabled={!traceFile || tracing}>
            <Search size={14} /> {tracing ? 'Scanning...' : 'Scan Binary'}
          </button>
        </div>

        {traceMatches !== null && (
          <div style={{ marginTop: 14 }}>
            {traceMatches.length === 0 ? (
              <div style={{ color: 'var(--muted)' }}>No KamiSM watermark slots found in this file.</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>License Key</th>
                      <th>Device ID</th>
                      <th>IP Address</th>
                      <th>Version</th>
                      <th>Streamed</th>
                      <th>HMAC Verified</th>
                    </tr>
                  </thead>
                  <tbody>
                    {traceMatches.map((m) => (
                      <tr key={m.watermark_id}>
                        <td className="mono">{m.card_code}</td>
                        <td className="mono">{m.device_id}</td>
                        <td className="mono">{m.ip_address}</td>
                        <td>v{m.payload_version}</td>
                        <td style={{ color: 'var(--muted)' }}>{formatDate(m.created_at)}</td>
                        <td>
                          <span className={`badge ${m.verified ? 'badge-active' : 'badge-danger'}`}>
                            {m.verified ? 'Verified' : 'Invalid'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </form>
    </div>
  );
}
