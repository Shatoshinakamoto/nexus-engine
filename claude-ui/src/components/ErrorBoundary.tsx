/**
 * File: claude-ui/src/components/ErrorBoundary.tsx
 * Purpose: Keeps one view's render error from blanking the whole window. The sidebar stays, the person sees a
 *          short message and a "Try again" button, and moving to another view works as before.
 * Inputs: children; an optional `label` naming the view.
 * Security: fails closed and shows no stack trace or internals in the window (CWE-209); the error is only
 *           written to the console for the developer log. Nothing is sent anywhere.
 * Dependencies: React.
 */
import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  children: ReactNode;
  label?: string;
}

export class ErrorBoundary extends Component<Props, { failed: boolean }> {
  override state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  override componentDidCatch(error: Error, info: ErrorInfo) {
    // SECURITY: details go to the console only, never into the page (CWE-209).
    console.error("view crashed", error.message, info.componentStack);
  }

  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert" className="card stack" style={{ padding: 16 }}>
        <strong>{this.props.label ? `${this.props.label} hit a problem` : "This page hit a problem"}</strong>
        <span className="muted small">Nothing was changed. You can try again or open another page from the sidebar.</span>
        <div>
          <button type="button" className="btn" onClick={() => this.setState({ failed: false })}>Try again</button>
        </div>
      </div>
    );
  }
}
