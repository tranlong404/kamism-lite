import { useEffect, useState } from 'react';
import { Trash2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { api, formatDate } from '../lib/api';

interface ActivationItem {
  id: string;
  card_code: string;
  app_name: string;
  device_id: string;
  device_name: string;
  ip_address: string;
  activated_at: string;
  last_verified_at: string;
}

export default function Activations() {
  const [items, setItems] = useState<ActivationItem[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');

  const load = async () => {
    try {
      const params = new URLSearchParams({ page: '1', page_size: '100' });
      if (search.trim()) params.set('search', search.trim());
      const res = await api<{ items: ActivationItem[]; total: number }>(`/activations?${params}`);
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load devices');
    }
  };

  useEffect(() => {
    load();
  }, [search]);

  const unbind = async (item: ActivationItem) => {
    if (!confirm(`Unbind device ${item.device_id} from ${item.card_code}?`)) return;
    try {
      await api(`/activations/${item.id}`, { method: 'DELETE' });
      toast.success('Device unbound');
      load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unbind failed');
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Bound Devices</h1>
          <p className="page-sub">{total} active device binding(s)</p>
        </div>
      </div>

      <div className="toolbar">
        <input
          className="input"
          style={{ maxWidth: 300 }}
          placeholder="Search key, device ID, name, or IP..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      <div className="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>Key Code</th>
              <th>App</th>
              <th>Device ID / Name</th>
              <th>IP Address</th>
              <th>Activated</th>
              <th>Last Verify</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ color: 'var(--muted)' }}>
                  No device bindings found.
                </td>
              </tr>
            ) : (
              items.map((it) => (
                <tr key={it.id}>
                  <td className="mono">{it.card_code}</td>
                  <td>{it.app_name}</td>
                  <td>
                    <div className="mono">{it.device_id}</div>
                    {it.device_name && (
                      <div style={{ fontSize: 12, color: 'var(--muted)' }}>{it.device_name}</div>
                    )}
                  </td>
                  <td className="mono">{it.ip_address}</td>
                  <td style={{ color: 'var(--muted)' }}>{formatDate(it.activated_at)}</td>
                  <td style={{ color: 'var(--muted)' }}>{formatDate(it.last_verified_at)}</td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => unbind(it)}
                    >
                      <Trash2 size={12} /> Unbind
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
