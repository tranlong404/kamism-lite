import { FormEvent, useEffect, useState } from 'react';
import { Copy, Download, Save } from 'lucide-react';
import toast from 'react-hot-toast';
import { api, formatBytes, getToken } from '../lib/api';

interface SettingsData {
  maintenance_mode: boolean;
  maintenance_message: string;
  uptime_seconds: number;
  db_path: string;
  db_size_bytes: number;
  signing_public_key?: string;
  auto_freeze_subnets?: number;
  auto_freeze_streams?: number;
}

export default function Settings() {
  const [maintenanceMode, setMaintenanceMode] = useState(false);
  const [maintenanceMessage, setMaintenanceMessage] = useState('');
  const [info, setInfo] = useState<SettingsData | null>(null);

  const load = async () => {
    try {
      const res = await api<SettingsData>('/settings');
      setMaintenanceMode(res.maintenance_mode);
      setMaintenanceMessage(res.maintenance_message);
      setInfo(res);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load settings');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api('/settings', {
        method: 'PATCH',
        body: JSON.stringify({
          maintenance_mode: maintenanceMode,
          maintenance_message: maintenanceMessage,
        }),
      });
      toast.success('Settings saved');
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Save failed');
    }
  };

  const downloadBackup = () => {
    const token = getToken();
    if (!token) return;
    window.location.href = `/api/settings/backup?token=${encodeURIComponent(token)}`;
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Settings & Backup</h1>
          <p className="page-sub">Maintenance switch and atomic SQLite snapshot export</p>
        </div>
      </div>

      <div className="grid-2">
        <form className="card" onSubmit={save}>
          <h2 style={{ fontSize: 15, margin: '0 0 14px' }}>Global Maintenance Mode</h2>

          <div className="field">
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={maintenanceMode}
                onChange={(e) => setMaintenanceMode(e.target.checked)}
              />
              <span>Pause all public client API requests (/activate, /verify, /unbind)</span>
            </label>
          </div>

          <div className="field">
            <label className="label">Maintenance Response Message</label>
            <textarea
              className="textarea"
              rows={3}
              value={maintenanceMessage}
              onChange={(e) => setMaintenanceMessage(e.target.value)}
            />
          </div>

          <button type="submit" className="btn btn-primary">
            <Save size={14} /> Save Settings
          </button>
        </form>

        <div className="card">
          <h2 style={{ fontSize: 15, margin: '0 0 14px' }}>Database & Runtime</h2>
          {info && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 16 }}>
              <div>
                <span className="stat-label">SQLite Path: </span>
                <span className="mono">{info.db_path}</span>
              </div>
              <div>
                <span className="stat-label">Database Size: </span>
                <span>{formatBytes(info.db_size_bytes)}</span>
              </div>
              <div>
                <span className="stat-label">Uptime: </span>
                <span>{info.uptime_seconds}s</span>
              </div>
              {info.signing_public_key && (
                <div>
                  <span className="stat-label">Ed25519 Public Key: </span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginTop: 4 }}>
                    <code className="mono" style={{ fontSize: 11, wordBreak: 'break-all' }}>
                      {info.signing_public_key}
                    </code>
                    <button
                      type="button"
                      className="btn btn-sm btn-icon"
                      onClick={() => {
                        navigator.clipboard.writeText(info.signing_public_key!);
                        toast.success('Ed25519 public key copied');
                      }}
                    >
                      <Copy size={12} />
                    </button>
                  </div>
                </div>
              )}
              <div>
                <span className="stat-label">Auto-Freeze Thresholds: </span>
                <span>
                  {info.auto_freeze_subnets ?? 3} subnets/h · {info.auto_freeze_streams ?? 15} streams/h
                </span>
              </div>
            </div>
          )}

          <button type="button" className="btn btn-primary" onClick={downloadBackup}>
            <Download size={14} /> Download SQLite Backup (.db)
          </button>
        </div>
      </div>
    </div>
  );
}
