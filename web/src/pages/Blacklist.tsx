import { FormEvent, useEffect, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { api, formatDate } from '../lib/api';

interface IpEntry {
  id: string;
  ip: string;
  reason: string;
  created_at: string;
}

interface DeviceEntry {
  id: string;
  device_id: string;
  reason: string;
  created_at: string;
}

export default function Blacklist() {
  const [tab, setTab] = useState<'ips' | 'devices'>('ips');
  const [ips, setIps] = useState<IpEntry[]>([]);
  const [devices, setDevices] = useState<DeviceEntry[]>([]);
  const [target, setTarget] = useState('');
  const [reason, setReason] = useState('');

  const load = async () => {
    try {
      const [ipRes, devRes] = await Promise.all([
        api<{ items: IpEntry[] }>('/blacklist/ips'),
        api<{ items: DeviceEntry[] }>('/blacklist/devices'),
      ]);
      setIps(ipRes.items);
      setDevices(devRes.items);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load blacklist');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    try {
      if (tab === 'ips') {
        await api('/blacklist/ips', {
          method: 'POST',
          body: JSON.stringify({ ip: target, reason }),
        });
      } else {
        await api('/blacklist/devices', {
          method: 'POST',
          body: JSON.stringify({ device_id: target, reason }),
        });
      }
      setTarget('');
      setReason('');
      toast.success('Added to blacklist');
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to add');
    }
  };

  const remove = async (id: string) => {
    try {
      await api(`/blacklist/${tab}/${id}`, { method: 'DELETE' });
      toast.success('Removed');
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Remove failed');
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Blacklist</h1>
          <p className="page-sub">Block abusive IP addresses and hardware IDs</p>
        </div>
        <div style={{ display: 'flex', gap: 6 }}>
          <button
            type="button"
            className={`btn ${tab === 'ips' ? 'btn-primary' : ''}`}
            onClick={() => setTab('ips')}
          >
            IPs ({ips.length})
          </button>
          <button
            type="button"
            className={`btn ${tab === 'devices' ? 'btn-primary' : ''}`}
            onClick={() => setTab('devices')}
          >
            Devices ({devices.length})
          </button>
        </div>
      </div>

      <form className="toolbar" onSubmit={add}>
        <input
          className="input"
          style={{ maxWidth: 260 }}
          placeholder={tab === 'ips' ? 'IP address (e.g. 1.2.3.4)' : 'Device / HWID'}
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          required
        />
        <input
          className="input"
          style={{ maxWidth: 280 }}
          placeholder="Reason (optional)"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
        <button type="submit" className="btn btn-primary">
          <Plus size={14} /> Block
        </button>
      </form>

      <div className="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>{tab === 'ips' ? 'IP Address' : 'Device ID'}</th>
              <th>Reason</th>
              <th>Added</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {(tab === 'ips' ? ips : devices).length === 0 ? (
              <tr>
                <td colSpan={4} style={{ color: 'var(--muted)' }}>
                  No entries.
                </td>
              </tr>
            ) : tab === 'ips' ? (
              ips.map((entry) => (
                <tr key={entry.id}>
                  <td className="mono">{entry.ip}</td>
                  <td>{entry.reason || '—'}</td>
                  <td style={{ color: 'var(--muted)' }}>{formatDate(entry.created_at)}</td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => remove(entry.id)}
                    >
                      <Trash2 size={12} /> Remove
                    </button>
                  </td>
                </tr>
              ))
            ) : (
              devices.map((entry) => (
                <tr key={entry.id}>
                  <td className="mono">{entry.device_id}</td>
                  <td>{entry.reason || '—'}</td>
                  <td style={{ color: 'var(--muted)' }}>{formatDate(entry.created_at)}</td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => remove(entry.id)}
                    >
                      <Trash2 size={12} /> Remove
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
