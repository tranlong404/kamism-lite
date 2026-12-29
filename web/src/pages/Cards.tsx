import { FormEvent, useEffect, useState } from 'react';
import {
  Ban,
  CheckCircle2,
  Copy,
  Download,
  Pause,
  Play,
  Plus,
  RotateCcw,
  Trash2,
  X,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { api, formatDate, formatDuration } from '../lib/api';
import type { AppItem } from './Apps';

interface CardItem {
  id: string;
  app_id: string;
  app_name: string;
  code: string;
  status: string;
  duration_seconds: number;
  max_devices: number;
  bound_devices: number;
  note: string;
  metadata: string;
  activated_at: string | null;
  expires_at: string | null;
  created_at: string;
}

const DURATION_PRESETS = [
  { label: '1 Hour', seconds: 3600 },
  { label: '1 Day', seconds: 86400 },
  { label: '7 Days', seconds: 7 * 86400 },
  { label: '30 Days', seconds: 30 * 86400 },
  { label: '365 Days', seconds: 365 * 86400 },
  { label: 'Lifetime', seconds: 0 },
];

export default function Cards() {
  const [apps, setApps] = useState<AppItem[]>([]);
  const [cards, setCards] = useState<CardItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [appId, setAppId] = useState('');
  const [status, setStatus] = useState('');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const [genOpen, setGenOpen] = useState(false);
  const [genAppId, setGenAppId] = useState('');
  const [genCount, setGenCount] = useState(10);
  const [genDuration, setGenDuration] = useState(30 * 86400);
  const [genMaxDevices, setGenMaxDevices] = useState(1);
  const [genPrefix, setGenPrefix] = useState('KAMI');
  const [genSegCount, setGenSegCount] = useState(4);
  const [genSegLen, setGenSegLen] = useState(4);
  const [genNote, setGenNote] = useState('');
  const [generatedCodes, setGeneratedCodes] = useState<string[] | null>(null);

  const loadApps = async () => {
    const res = await api<{ items: AppItem[] }>('/apps');
    setApps(res.items);
    if (!genAppId && res.items.length > 0) setGenAppId(res.items[0].id);
  };

  const loadCards = async () => {
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: '50',
      });
      if (appId) params.set('app_id', appId);
      if (status) params.set('status', status);
      if (search.trim()) params.set('search', search.trim());

      const res = await api<{ items: CardItem[]; total: number }>(`/cards?${params}`);
      setCards(res.items);
      setTotal(res.total);
      setSelected(new Set());
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to load keys');
    }
  };

  useEffect(() => {
    loadApps().catch(() => {});
  }, []);

  useEffect(() => {
    loadCards();
  }, [page, appId, status, search]);

  const handleGenerate = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const res = await api<{ codes: string[]; count: number }>('/cards/generate', {
        method: 'POST',
        body: JSON.stringify({
          app_id: genAppId,
          count: Number(genCount),
          duration_seconds: Number(genDuration),
          max_devices: Number(genMaxDevices),
          prefix: genPrefix,
          segment_count: Number(genSegCount),
          segment_len: Number(genSegLen),
          note: genNote,
        }),
      });
      toast.success(`Generated ${res.count} key(s)`);
      setGeneratedCodes(res.codes);
      loadCards();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Generate failed');
    }
  };

  const toggleAll = () => {
    if (selected.size === cards.length) {
      setSelected(new Set());
    } else {
      setSelected(new Set(cards.map((c) => c.id)));
    }
  };

  const toggleOne = (id: string) => {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelected(next);
  };

  const bulkExtend = async (days: number) => {
    if (selected.size === 0) return;
    try {
      await api('/cards/bulk-extend', {
        method: 'POST',
        body: JSON.stringify({ ids: Array.from(selected), seconds: days * 86400 }),
      });
      toast.success(`Adjusted ${selected.size} key(s) by ${days}d`);
      loadCards();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Bulk extend failed');
    }
  };

  const bulkStatus = async (nextStatus: 'disabled' | 'enable') => {
    if (selected.size === 0) return;
    try {
      await api('/cards/bulk-status', {
        method: 'POST',
        body: JSON.stringify({ ids: Array.from(selected), status: nextStatus }),
      });
      toast.success('Updated selected keys');
      loadCards();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Bulk update failed');
    }
  };

  const bulkDelete = async () => {
    if (selected.size === 0) return;
    if (!confirm(`Delete ${selected.size} selected key(s)?`)) return;
    try {
      await api('/cards/bulk-delete', {
        method: 'POST',
        body: JSON.stringify({ ids: Array.from(selected) }),
      });
      toast.success('Deleted selected keys');
      loadCards();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Bulk delete failed');
    }
  };

  const toggleFreeze = async (card: CardItem) => {
    try {
      const endpoint = card.status === 'frozen' ? 'unfreeze' : 'freeze';
      await api(`/cards/${card.id}/${endpoint}`, { method: 'POST' });
      toast.success(card.status === 'frozen' ? 'Key unfrozen' : 'Key frozen');
      loadCards();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Action failed');
    }
  };

  const resetDevices = async (card: CardItem) => {
    if (!confirm(`Unbind all devices from ${card.code}?`)) return;
    try {
      await api(`/cards/${card.id}/reset-devices`, { method: 'POST' });
      toast.success('All bound devices cleared');
      loadCards();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Reset failed');
    }
  };

  const exportFile = (format: 'txt' | 'csv') => {
    const target = selected.size > 0 ? cards.filter((c) => selected.has(c.id)) : cards;
    if (target.length === 0) return;
    const content =
      format === 'txt'
        ? target.map((c) => c.code).join('\n')
        : [
            'code,app,status,duration_seconds,max_devices,bound_devices,expires_at,note',
            ...target.map(
              (c) =>
                `"${c.code}","${c.app_name}","${c.status}",${c.duration_seconds},${c.max_devices},${c.bound_devices},"${c.expires_at ?? ''}","${c.note.replace(/"/g, '""')}"`,
            ),
          ].join('\n');

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `kamism-keys.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">License Keys</h1>
          <p className="page-sub">{total} total key(s)</p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="btn" onClick={() => exportFile('txt')}>
            <Download size={14} /> TXT
          </button>
          <button type="button" className="btn" onClick={() => exportFile('csv')}>
            <Download size={14} /> CSV
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setGeneratedCodes(null);
              setGenOpen(true);
            }}
            disabled={apps.length === 0}
          >
            <Plus size={15} /> Generate Keys
          </button>
        </div>
      </div>

      <div className="toolbar">
        <input
          className="input"
          style={{ maxWidth: 260 }}
          placeholder="Search key code or note..."
          value={search}
          onChange={(e) => {
            setPage(1);
            setSearch(e.target.value);
          }}
        />
        <select
          className="select"
          style={{ maxWidth: 180 }}
          value={appId}
          onChange={(e) => {
            setPage(1);
            setAppId(e.target.value);
          }}
        >
          <option value="">All Apps</option>
          {apps.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </select>
        <select
          className="select"
          style={{ maxWidth: 150 }}
          value={status}
          onChange={(e) => {
            setPage(1);
            setStatus(e.target.value);
          }}
        >
          <option value="">All Statuses</option>
          <option value="unused">Unused</option>
          <option value="active">Active</option>
          <option value="frozen">Frozen</option>
          <option value="expired">Expired</option>
          <option value="disabled">Disabled</option>
        </select>

        {selected.size > 0 && (
          <div style={{ display: 'flex', gap: 6, marginLeft: 'auto', flexWrap: 'wrap' }}>
            <button type="button" className="btn btn-sm" onClick={() => bulkExtend(7)}>
              +7d
            </button>
            <button type="button" className="btn btn-sm" onClick={() => bulkExtend(30)}>
              +30d
            </button>
            <button type="button" className="btn btn-sm" onClick={() => bulkExtend(-7)}>
              -7d
            </button>
            <button type="button" className="btn btn-sm" onClick={() => bulkStatus('enable')}>
              <CheckCircle2 size={12} /> Enable
            </button>
            <button type="button" className="btn btn-sm" onClick={() => bulkStatus('disabled')}>
              <Ban size={12} /> Disable
            </button>
            <button type="button" className="btn btn-sm btn-danger" onClick={bulkDelete}>
              <Trash2 size={12} /> Delete ({selected.size})
            </button>
          </div>
        )}
      </div>

      <div className="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>
                <input
                  type="checkbox"
                  checked={cards.length > 0 && selected.size === cards.length}
                  onChange={toggleAll}
                />
              </th>
              <th>Key Code</th>
              <th>App</th>
              <th>Status</th>
              <th>Duration</th>
              <th>Devices</th>
              <th>Expires</th>
              <th>Note</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {cards.length === 0 ? (
              <tr>
                <td colSpan={9} style={{ color: 'var(--muted)' }}>
                  No keys matching current filters.
                </td>
              </tr>
            ) : (
              cards.map((c) => (
                <tr key={c.id}>
                  <td>
                    <input
                      type="checkbox"
                      checked={selected.has(c.id)}
                      onChange={() => toggleOne(c.id)}
                    />
                  </td>
                  <td className="mono">
                    {c.code}{' '}
                    <button
                      type="button"
                      className="btn btn-sm btn-icon"
                      onClick={() => {
                        navigator.clipboard.writeText(c.code);
                        toast.success('Copied');
                      }}
                    >
                      <Copy size={12} />
                    </button>
                  </td>
                  <td>{c.app_name}</td>
                  <td>
                    <span className={`badge badge-${c.status}`}>{c.status}</span>
                  </td>
                  <td>{formatDuration(c.duration_seconds)}</td>
                  <td>
                    {c.bound_devices} / {c.max_devices}
                  </td>
                  <td style={{ color: 'var(--muted)' }}>
                    {c.duration_seconds === 0 ? 'Never' : formatDate(c.expires_at)}
                  </td>
                  <td style={{ color: 'var(--muted)' }}>{c.note || '—'}</td>
                  <td>
                    <div style={{ display: 'flex', gap: 5 }}>
                      {(c.status === 'active' || c.status === 'frozen') && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => toggleFreeze(c)}
                          title={c.status === 'frozen' ? 'Unfreeze countdown' : 'Freeze countdown'}
                        >
                          {c.status === 'frozen' ? <Play size={12} /> : <Pause size={12} />}
                        </button>
                      )}
                      {c.bound_devices > 0 && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => resetDevices(c)}
                          title="Reset all HWID bindings"
                        >
                          <RotateCcw size={12} />
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        onClick={async () => {
                          await api(`/cards/${c.id}`, { method: 'DELETE' });
                          toast.success('Deleted');
                          loadCards();
                        }}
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

      {total > 50 && (
        <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 12 }}>
          <button
            type="button"
            className="btn btn-sm"
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
          >
            Previous
          </button>
          <span style={{ padding: '5px 8px', color: 'var(--muted)' }}>
            Page {page} / {Math.ceil(total / 50)}
          </span>
          <button
            type="button"
            className="btn btn-sm"
            disabled={page * 50 >= total}
            onClick={() => setPage((p) => p + 1)}
          >
            Next
          </button>
        </div>
      )}

      {genOpen && (
        <div className="modal-backdrop" onClick={() => setGenOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 className="modal-title">
                {generatedCodes ? `Generated ${generatedCodes.length} Key(s)` : 'Batch Generate Keys'}
              </h2>
              <button type="button" className="btn btn-icon" onClick={() => setGenOpen(false)}>
                <X size={15} />
              </button>
            </div>

            {generatedCodes ? (
              <div>
                <textarea
                  className="textarea mono"
                  rows={10}
                  readOnly
                  value={generatedCodes.join('\n')}
                />
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 12 }}>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      navigator.clipboard.writeText(generatedCodes.join('\n'));
                      toast.success('All generated keys copied');
                    }}
                  >
                    <Copy size={14} /> Copy All
                  </button>
                  <button type="button" className="btn" onClick={() => setGenOpen(false)}>
                    Close
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleGenerate}>
                <div className="field">
                  <label className="label">Target App</label>
                  <select
                    className="select"
                    value={genAppId}
                    onChange={(e) => setGenAppId(e.target.value)}
                    required
                  >
                    {apps.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="grid-2" style={{ gap: 10 }}>
                  <div className="field">
                    <label className="label">Quantity (1–1000)</label>
                    <input
                      className="input"
                      type="number"
                      min={1}
                      max={1000}
                      value={genCount}
                      onChange={(e) => setGenCount(Number(e.target.value))}
                    />
                  </div>
                  <div className="field">
                    <label className="label">Max Devices (1–100)</label>
                    <input
                      className="input"
                      type="number"
                      min={1}
                      max={100}
                      value={genMaxDevices}
                      onChange={(e) => setGenMaxDevices(Number(e.target.value))}
                    />
                  </div>
                </div>

                <div className="field">
                  <label className="label">Duration Preset</label>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 8 }}>
                    {DURATION_PRESETS.map((p) => (
                      <button
                        key={p.label}
                        type="button"
                        className={`btn btn-sm ${genDuration === p.seconds ? 'btn-primary' : ''}`}
                        onClick={() => setGenDuration(p.seconds)}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                  <input
                    className="input"
                    type="number"
                    min={0}
                    value={genDuration}
                    onChange={(e) => setGenDuration(Number(e.target.value))}
                    placeholder="Custom seconds (0 = lifetime)"
                  />
                </div>

                <div className="grid-2" style={{ gap: 10 }}>
                  <div className="field">
                    <label className="label">Prefix</label>
                    <input
                      className="input"
                      value={genPrefix}
                      onChange={(e) => setGenPrefix(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label className="label">Segments × Length</label>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <input
                        className="input"
                        type="number"
                        min={1}
                        max={8}
                        value={genSegCount}
                        onChange={(e) => setGenSegCount(Number(e.target.value))}
                      />
                      <input
                        className="input"
                        type="number"
                        min={2}
                        max={8}
                        value={genSegLen}
                        onChange={(e) => setGenSegLen(Number(e.target.value))}
                      />
                    </div>
                  </div>
                </div>

                <div className="field">
                  <label className="label">Note / Tag (optional)</label>
                  <input
                    className="input"
                    placeholder="e.g. VIP batch"
                    value={genNote}
                    onChange={(e) => setGenNote(e.target.value)}
                  />
                </div>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 16 }}>
                  <button type="button" className="btn" onClick={() => setGenOpen(false)}>
                    Cancel
                  </button>
                  <button type="submit" className="btn btn-primary">
                    Generate
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
