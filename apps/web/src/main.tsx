import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@/locales';
import '@/design-system/tokens.css';
import { App } from '@/app/App';
import { ErrorBoundary } from '@/app/ErrorBoundary';
import { startWebVitalsObserver } from '@/shared';

startWebVitalsObserver();

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('Root element #root not found');
}

createRoot(rootEl).render(
  <StrictMode>
    <ErrorBoundary scope="app" testId="root-error-boundary">
      <App />
    </ErrorBoundary>
  </StrictMode>,
);

if (import.meta.env.PROD && typeof window !== 'undefined' && 'serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    void navigator.serviceWorker.register('/sw.js').catch(() => {
      // Service worker registration is progressive enhancement only.
    });
  });
}
