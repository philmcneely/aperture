/** Shared first-run UX states: loading, empty, retryable errors, and a
 * page-level crash boundary so one bad page never blanks the SPA. */
import { Component } from 'react';
import type { ErrorInfo, ReactNode } from 'react';

export function Loading({ label = 'Loading…' }: { label?: string }): ReactNode {
  return <p className="state-panel muted" role="status">{label}</p>;
}

export function EmptyState({ children }: { children: ReactNode }): ReactNode {
  return <div className="state-panel muted">{children}</div>;
}

export function ErrorState({ message, onRetry }: { message?: string; onRetry?: () => void }): ReactNode {
  return (
    <div className="state-panel error" role="alert">
      <b>Couldn’t load this view.</b>
      {message && <div>{message}</div>}
      {onRetry && <button onClick={onRetry}>retry</button>}
    </div>
  );
}

interface BoundaryProps { children: ReactNode }
interface BoundaryState { error: Error | undefined }

export class ErrorBoundary extends Component<BoundaryProps, BoundaryState> {
  override state: BoundaryState = { error: undefined };

  static getDerivedStateFromError(error: Error): BoundaryState {
    return { error };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('dashboard page error', error, info.componentStack);
  }

  override render(): ReactNode {
    if (!this.state.error) return this.props.children;
    return (
      <ErrorState
        message={this.state.error.message}
        onRetry={() => this.setState({ error: undefined })}
      />
    );
  }
}
