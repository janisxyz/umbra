import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
import { applyTheme, getThemePreference } from './lib/theme';
import './styles.css';

// theme-init.js already set data-theme before first paint; re-applying here
// keeps React state and the DOM in agreement if storage changed meanwhile.
applyTheme(getThemePreference());

const rootElement = document.getElementById('root');
if (!rootElement) {
  throw new Error('Umbra could not start: missing #root element.');
}

createRoot(rootElement).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
