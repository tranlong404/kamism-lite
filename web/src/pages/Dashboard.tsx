import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import toast from 'react-hot-toast';
import { api, formatBytes, formatDate } from '../lib/api';

interface StatsResponse {
  apps_count: number;
  cards: {
    total: number;
    unused: number;
    active: number;
    frozen: number;
    expired: number;
    disabled: number;
  };
  active_devices: number;
  blacklist_total: number;
  last_24h: {
    activations: number;
    verifications: number;
    blocked: number;
  };
  daily_activity: { date: string; activations: number; verifications: number }[];
  recent_logs: {
    id: number;
    event_type: string;
    card_code: string | null;
    device_id: string | null;
    ip_address: string;
    detail: string;
    created_at: string;
  }[];
  system: {
    uptime_seconds: number;
    db_size_bytes: number;
  };
}

function formatUptime(secs: number): string {
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${secs % 60}s`;
}

export default function Dashboard() {
  const [data, setData] = useState<StatsResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api<StatsResponse>('/dashboard/stats');
      setData(res);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load stats');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const maxBar = Math.max(
    1,
    ...(data?.daily_activity.map((d) => Math.max(d.activations, d.verifications)) ?? [1]),
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Dashboard</h1>
          <p className="page-sub">Real-time license key, device, and runtime status</p>
        </div>
        <button type="button" className="btn" onClick={load} disabled={loading}>
          <RefreshCw size={14} />
          <span>Refresh</span>
        </button>
      </div>

      {data && (
        <>
          <div className="grid-4">
            <div className="card">
              <div className="stat-label">Total Keys</div>
              <div className="stat-value">{data.cards.total}</div>
              <div className="stat-meta">
                {data.cards.active} active · {data.cards.unused} unused · {data.cards.frozen} frozen
              </div>
            </div>
            <div className="card">
              <div className="stat-label">Bound Devices</div>
              <div className="stat-value">{data.active_devices}</div>
              <div className="stat-meta">Across {data.apps_count} application(s)</div>
            </div>
            <div className="card">
              <div className="stat-label">24h Activity</div>
              <div className="stat-value">
                {data.last_24h.activations + data.last_24h.verifications}
              </div>
              <div className="stat-meta">
                {data.last_24h.activations} activations · {data.last_24h.verifications} verifies ·{' '}
                {data.last_24h.blocked} blocked
              </div>
            </div>
            <div className="card">
              <div className="stat-label">System Health</div>
              <div className="stat-value" style={{ fontSize: 20 }}>
                {formatUptime(data.system.uptime_seconds)}
              </div>
              <div className="stat-meta">
                SQLite: {formatBytes(data.system.db_size_bytes)} · Blacklist: {data.blacklist_total}
              </div>
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <div className="page-header" style={{ marginBottom: 12 }}>
                <h2 style={{ fontSize: 15, margin: 0 }}>7-Day Activity</h2>
                <span className="page-sub">Blue: Verifies · Green: Activations</span>
              </div>
              <svg viewBox="0 0 420 150" style={{ width: '100%', height: 165 }}>
                {data.daily_activity.map((day, i) => {
                  const x = 18 + i * 57;
                  const actH = (day.activations / maxBar) * 105;
                  const verH = (day.verifications / maxBar) * 105;
                  return (
                    <g key={day.date}>
                      <rect
                        x={x}
                        y={120 - actH}
                        width={16}
                        height={Math.max(2, actH)}
                        rx={3}
                        fill="#10b981"
                      />
                      <rect
                        x={x + 20}
                        y={120 - verH}
                        width={16}
                        height={Math.max(2, verH)}
                        rx={3}
                        fill="#3b82f6"
                      />
                      <text
                        x={x + 18}
                        y={140}
                        textAnchor="middle"
                        fill="#8b98b1"
                        fontSize="10"
                      >
                        {day.date.slice(5)}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            <div className="card">
              <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>Recent Events</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Event</th>
                      <th>Key / Detail</th>
                      <th>IP</th>
                      <th>Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.recent_logs.length === 0 ? (
                      <tr>
                        <td colSpan={4} style={{ color: 'var(--muted)' }}>
                          No events recorded yet
                        </td>
                      </tr>
                    ) : (
                      data.recent_logs.map((log) => (
                        <tr key={log.id}>
                          <td>
                            <span
                              className={`badge ${
                                log.event_type === 'blocked' || log.event_type === 'login_failed'
                                  ? 'badge-danger'
                                  : log.event_type === 'activate'
                                    ? 'badge-active'
                                    : 'badge-info'
                              }`}
                            >
                              {log.event_type}
                            </span>
                          </td>
                          <td className="mono">{log.card_code || log.detail}</td>
                          <td className="mono">{log.ip_address}</td>
                          <td style={{ color: 'var(--muted)' }}>{formatDate(log.created_at)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
