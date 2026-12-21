import { afterEach } from 'vitest';
import { cleanup } from '@testing-library/react';

document.documentElement.lang = 'en';
document.title = 'Aperture';
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

if (typeof HTMLCanvasElement !== 'undefined') {
  // jsdom has no canvas implementation; axe uses getContext only for
  // layout-dependent color-contrast checks (reported as incomplete).
  HTMLCanvasElement.prototype.getContext = (() => null) as typeof HTMLCanvasElement.prototype.getContext;
}

afterEach(() => {
  cleanup();
  window.sessionStorage?.clear();
});
