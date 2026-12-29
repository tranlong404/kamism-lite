import { useEffect, useState } from 'react';
import { RefreshCw, Trash2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { api, formatDate } from '../lib/api';

interface LogItem {
  id: number;
  event_type: string;
  actor: string;
  app_id: string | null;
  card_code: string | null;
  device_id: string | null;
  ip_address: string;
  detail: string;
  created_at: string;
}

export default function Logs() {
  const [items, setItems] = useState<LogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [eventType, setEventType] = useState('');
  const [search, setSearch] = useState('');

  const load = async () => {
    try {
      const params = new URLSearchParams({ page: '1', page_size: '100' });
      if (eventType) params.set('event_type', eventType);
      if (search.trim()) params.set('search', search.trim());
      const res = await api<{ items: LogItem[]; total: number }>(`/logs?${params}`);
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load logs');
    }
  };

  useEffect(() => {
    load();
  }, [eventType, search]);

  const clear = async () => {
    if (!confirm('Clear all audit logs?')) return;
    try {
      await api('/logs', { method: 'DELETE' });
      toast.success('Logs cleared');
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Clear failed');
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Audit Logs</h1>
          <p className="page-sub">{total} event(s) stored (auto-pruned past 30d / 10k rows)</p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="btn" onClick={load}>
            <RefreshCw size={14} /> Refresh
          </button>
          <button type="button" className="btn btn-danger" onClick={clear}>
            <Trash2 size={14} /> Clear All
          </button>
        </div>
      </div>

      <div className="toolbar">
        <input
          className="input"
          style={{ maxWidth: 280 }}
          placeholder="Search key, device, IP, or detail..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          className="select"
          style={{ maxWidth: 180 }}
          value={eventType}
          onChange={(e) => setEventType(e.target.value)}
        >
          <option value="">All Events</option>
          <option value="activate">activate</option>
          <option value="verify">verify</option>
          <option value="unbind">unbind</option>
          <option value="blocked">blocked</option>
          <option value="login_success">login_success</option>
          <option value="login_failed">login_failed</option>
          <option value="cards_generated">cards_generated</option>
        </select>
      </div>

      <div className="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>Event</th>
              <th>Actor</th>
              <th>Key</th>
              <th>Device</th>
              <th>IP</th>
              <th>Detail</th>
              <th>Time</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ color: 'var(--muted)' }}>
                  No log entries.
                </td>
              </tr>
            ) : (
              items.map((l) => (
                <tr key={l.id}>
                  <td>
                    <span
                      className={`badge ${
                        l.event_type === 'blocked' || l.event_type === 'login_failed'
                          ? 'badge-danger'
                          : l.event_type === 'activate'
                            ? 'badge-active'
                            : 'badge-info'
                      }`}
                    >
                      {l.event_type}
                    </span>
                  </td>
                  <td>{l.actor}</td>
                  <td className="mono">{l.card_code || '—'}</td>
                  <td className="mono">{l.device_id || '—'}</td>
                  <td className="mono">{l.ip_address}</td>
                  <td>{l.detail}</td>
                  <td style={{ color: 'var(--muted)' }}>{formatDate(l.created_at)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
