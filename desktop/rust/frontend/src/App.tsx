/**
 * File: desktop/rust/frontend/src/App.tsx
 * Purpose: React shell for the Tauri Command Center. Mirrors the Electron UI's
 *          sections (Models / Graph / Chat) but is intentionally behind it —
 *          the Electron build is the shipped client today.
 * Status: SCAFFOLD — layout and data flow only; the graph editor and chat are
 *         wired to the same commands the Rust backend will grow.
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, formatBytes, type ModelFile } from './api';

type Tab = 'models' | 'graph' | 'chat';

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'models', label: 'Models' },
  { id: 'graph', label: 'Swarm graph' },
  { id: 'chat', label: 'Chat' },
];

export default function App() {
  const [tab, setTab] = useState<Tab>('models');
  const [models, setModels] = useState<ModelFile[]>([]);
  const [scanning, setScanning] = useState(false);
  const [health, setHealth] = useState<string>('unknown');
  const [error, setError] = useState<string | null>(null);

  const scan = useCallback(async () => {
    setScanning(true);
    setError(null);
    try {
      setModels(await api.scanModels());
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setScanning(false);
    }
  }, []);

  useEffect(() => {
    void scan();
    void api
      .health()
      .then((result) => setHealth(result.status))
      .catch(() => setHealth('unavailable'));
  }, [scan]);

  const totals = useMemo(() => {
    const bytes = models.reduce((sum, model) => sum + model.bytes, 0);
    const convertible = models.filter((model) => model.convertible).length;
    return { count: models.length, bytes, convertible };
  }, [models]);

  return (
    <div className="app">
      <header className="bar">
        <div>
          <h1>NEXUS Command Center</h1>
          <p className="mono">Tauri shell · proxy {health}</p>
        </div>
        <button type="button" className="btn primary" onClick={() => void api.startProxy()}>
          Start proxy
        </button>
      </header>

      <nav className="tabs" role="tablist">
        {TABS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            role="tab"
            aria-selected={tab === entry.id}
            className={tab === entry.id ? 'tab active' : 'tab'}
            onClick={() => setTab(entry.id)}
          >
            {entry.label}
          </button>
        ))}
      </nav>

      <main className="view">
        {tab === 'models' && (
          <section className="card">
            <div className="row">
              <h2>Local models</h2>
              <button type="button" className="btn small" onClick={() => void scan()} disabled={scanning}>
                {scanning ? 'Scanning…' : 'Scan disk'}
              </button>
            </div>
            <p className="meta">
              {totals.count} files · {formatBytes(totals.bytes)} · {totals.convertible} convertible
            </p>
            {error && <p className="error">{error}</p>}
            <ul className="list">
              {models.map((model) => (
                <li key={model.path} className="row-item">
                  <div className="row-main">
                    <span className="name">{model.name}</span>
                    <span className="badges">
                      <span className="badge violet">{model.format}</span>
                      <span className="badge muted">{formatBytes(model.bytes)}</span>
                      <span className="badge muted">{model.arch}</span>
                      {model.convertible && <span className="badge teal">convertible</span>}
                    </span>
                  </div>
                </li>
              ))}
              {!models.length && !scanning && <li className="empty">No model files found.</li>}
            </ul>
          </section>
        )}

        {tab === 'graph' && (
          <section className="card">
            <h2>Swarm graph</h2>
            <p className="meta">
              The node editor lands here next: the same MoE / cluster / convert / runtime / sink
              catalogue the Electron build already ships is being ported into React.
            </p>
          </section>
        )}

        {tab === 'chat' && (
          <section className="card">
            <h2>Chat</h2>
            <p className="meta">
              Chat will call the supervised proxy at <code>/api/chat</code> through a Tauri command,
              keeping the renderer off the network.
            </p>
          </section>
        )}
      </main>
    </div>
  );
}
