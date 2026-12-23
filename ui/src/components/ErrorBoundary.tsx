import { Component, type ReactNode } from 'react';

type State = { details: string | null };

export class ErrorBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { details: null };

  static getDerivedStateFromError(error: unknown): State {
    return {
      details:
        error instanceof Error
          ? error.message
          : typeof error === 'string'
            ? error
            : 'Unknown rendering error',
    };
  }

  render() {
    if (this.state.details === null) return this.props.children;
    return (
      <section className="panel recovery" role="alert">
        <h1>Unable to display AegisNet</h1>
        <p>Try reconnecting to load fresh data. If the problem continues, reload the app.</p>
        <details>
          <summary>Error details</summary>
          <pre>{this.state.details}</pre>
        </details>
        <div className="submit">
          <button className="button" onClick={() => window.location.reload()}>
            Reload app
          </button>
          <button className="button primary" onClick={() => this.setState({ details: null })}>
            Reconnect
          </button>
        </div>
      </section>
    );
  }
}
