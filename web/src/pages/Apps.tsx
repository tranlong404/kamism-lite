import { FormEvent, useEffect, useState } from 'react';
import { Copy, Eye, EyeOff, Plus, RefreshCw, Trash2, Edit3, X } from 'lucide-react';
import toast from 'react-hot-toast';
import { api } from '../lib/api';

export interface AppItem {
  id: string;
  name: string;
  version: string;
  api_key: string;
  status: string;
  allow_unbind: boolean;
  webhook_url: string;
  webhook_secret: string;
  card_count: number;
  device_count: number;
  created_at: string;
}

export default function Apps() {
  const [apps, setApps] = useState<AppItem[]>([]);
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<AppItem | null>(null);

  const [name, setName] = useState('');
  const [version, setVersion] = useState('1.0.0');
  const [allowUnbind, setAllowUnbind] = useState(true);
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookSecret, setWebhookSecret] = useState('');

  const load = async () => {
    try {
      const res = await api<{ items: AppItem[] }>('/apps');
      setApps(res.items);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load apps');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const openCreate = () => {
    setEditing(null);
    setName('');
    setVersion('1.0.0');
    setAllowUnbind(true);
    setWebhookUrl('');
    setWebhookSecret('');
    setModalOpen(true);
  };

  const openEdit = (app: AppItem) => {
    setEditing(app);
    setName(app.name);
    setVersion(app.version);
    setAllowUnbind(app.allow_unbind);
    setWebhookUrl(app.webhook_url);
    setWebhookSecret(app.webhook_secret);
    setModalOpen(true);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      if (editing) {
        await api(`/apps/${editing.id}`, {
          method: 'PATCH',
          body: JSON.stringify({
            name,
            version,
            allow_unbind: allowUnbind,
            webhook_url: webhookUrl,
            webhook_secret: webhookSecret,
          }),
        });
        toast.success('App updated');
      } else {
        await api('/apps', {
          method: 'POST',
          body: JSON.stringify({
            name,
            version,
            allow_unbind: allowUnbind,
            webhook_url: webhookUrl,
            webhook_secret: webhookSecret,
          }),
        });
        toast.success('App created');
      }
      setModalOpen(false);
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Save failed');
    }
  };

  const toggleStatus = async (app: AppItem) => {
    const next = app.status === 'active' ? 'paused' : 'active';
    try {
      await api(`/apps/${app.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: next }),
      });
      toast.success(`App ${next}`);
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Update failed');
    }
  };

  const rotateKey = async (app: AppItem) => {
    if (!confirm(`Rotate API key for "${app.name}"? Existing clients using the old key will break.`))
      return;
    try {
      await api(`/apps/${app.id}/rotate-key`, { method: 'POST' });
      toast.success('API key rotated');
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Rotate failed');
    }
  };

  const removeApp = async (app: AppItem) => {
    if (!confirm(`Delete "${app.name}" and ALL its license keys and activations?`)) return;
    try {
      await api(`/apps/${app.id}`, { method: 'DELETE' });
      toast.success('App deleted');
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    }
  };

  const copy = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    toast.success(`${label} copied`);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Applications</h1>
          <p className="page-sub">Manage app IDs, API keys, and webhook endpoints</p>
        </div>
        <button type="button" className="btn btn-primary" onClick={openCreate}>
          <Plus size={15} />
          <span>New App</span>
        </button>
      </div>

      <div className="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>App</th>
              <th>App ID</th>
              <th>API Key</th>
              <th>Keys / Devices</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {apps.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ color: 'var(--muted)' }}>
                  No apps yet — click "New App" to create one.
                </td>
              </tr>
            ) : (
              apps.map((app) => {
                const show = Boolean(revealed[app.id]);
                return (
                  <tr key={app.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{app.name}</div>
                      <div style={{ fontSize: 12, color: 'var(--muted)' }}>
                        v{app.version} · {app.allow_unbind ? 'Unbind ON' : 'Unbind OFF'}
                      </div>
                    </td>
                    <td className="mono">
                      <span>{app.id}</span>{' '}
                      <button
                        type="button"
                        className="btn btn-sm btn-icon"
                        onClick={() => copy(app.id, 'App ID')}
                        title="Copy App ID"
                      >
                        <Copy size={12} />
                      </button>
                    </td>
                    <td className="mono">
                      <span>{show ? app.api_key : `${app.api_key.slice(0, 12)}••••••••`}</span>{' '}
                      <button
                        type="button"
                        className="btn btn-sm btn-icon"
                        onClick={() => setRevealed((p) => ({ ...p, [app.id]: !show }))}
                        title={show ? 'Hide' : 'Reveal'}
                      >
                        {show ? <EyeOff size={12} /> : <Eye size={12} />}
                      </button>{' '}
                      <button
                        type="button"
                        className="btn btn-sm btn-icon"
                        onClick={() => copy(app.api_key, 'API Key')}
                        title="Copy API Key"
                      >
                        <Copy size={12} />
                      </button>
                    </td>
                    <td>
                      {app.card_count} keys · {app.device_count} devices
                    </td>
                    <td>
                      <button
                        type="button"
                        className={`badge badge-${app.status}`}
                        style={{ border: 'none', cursor: 'pointer' }}
                        onClick={() => toggleStatus(app)}
                      >
                        {app.status}
                      </button>
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => openEdit(app)}
                        >
                          <Edit3 size={12} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => rotateKey(app)}
                          title="Rotate API Key"
                        >
                          <RefreshCw size={12} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => removeApp(app)}
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <form
            className="modal"
            onClick={(e) => e.stopPropagation()}
            onSubmit={submit}
          >
            <div className="modal-header">
              <h2 className="modal-title">{editing ? 'Edit App' : 'Create App'}</h2>
              <button type="button" className="btn btn-icon" onClick={() => setModalOpen(false)}>
                <X size={15} />
              </button>
            </div>

            <div className="field">
              <label className="label">App Name</label>
              <input
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>

            <div className="field">
              <label className="label">Version</label>
              <input
                className="input"
                value={version}
                onChange={(e) => setVersion(e.target.value)}
              />
            </div>

            <div className="field">
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={allowUnbind}
                  onChange={(e) => setAllowUnbind(e.target.checked)}
                />
                <span>Allow clients to unbind devices via /api/v1/unbind</span>
              </label>
            </div>

            <div className="field">
              <label className="label">Webhook URL (optional)</label>
              <input
                className="input"
                placeholder="https://example.com/webhook"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
              />
            </div>

            <div className="field">
              <label className="label">Webhook HMAC Secret (optional)</label>
              <input
                className="input"
                value={webhookSecret}
                onChange={(e) => setWebhookSecret(e.target.value)}
              />
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 16 }}>
              <button type="button" className="btn" onClick={() => setModalOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary">
                {editing ? 'Save Changes' : 'Create App'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
