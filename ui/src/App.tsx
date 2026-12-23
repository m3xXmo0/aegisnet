import { Shield } from 'lucide-react';

export function App() {
  return (
    <div className="aegis-shell">
      <aside className="aegis-sidebar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <Shield size={20} color="var(--accent-primary)" />
          <strong style={{ fontSize: 16, letterSpacing: '-0.02em' }}>AegisNet</strong>
        </div>
        <p style={{ color: 'var(--text-secondary)', fontSize: 12, margin: 0 }}>
          Scaffold ready — run Codex against <code>TASK_CODEX_UI.md</code> to build the full
          analytics dashboard.
        </p>
      </aside>
      <main className="aegis-main">
        <div className="aegis-card">
          <h1 style={{ marginTop: 0, fontSize: 20 }}>AegisNet Network Inspector &amp; Firewall</h1>
          <p style={{ color: 'var(--text-secondary)', marginBottom: 0 }}>
            Rust ETW + User-Mode WFP + SQLite + MCP core with Tauri 2 desktop UI.
          </p>
        </div>
      </main>
    </div>
  );
}
