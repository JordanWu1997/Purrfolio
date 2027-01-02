export interface AuthStatusPayload {
  configured?: boolean;
  totp_configured?: boolean;
  cf_access_enabled?: boolean;
  authenticated: boolean;
  auth_method?: string;
  user_email?: string;
  device_trusted?: boolean;
}

declare global {
  interface Window {
    __purrfolioAuthStatusPromise?: Promise<AuthStatusPayload>;
  }
}

export function getAuthStatus(): Promise<AuthStatusPayload> {
  if (typeof document !== 'undefined' && document.documentElement.dataset.showcaseOnly === '1') {
    return Promise.resolve({ authenticated: false });
  }
  if (!window.__purrfolioAuthStatusPromise) {
    window.__purrfolioAuthStatusPromise = fetch('/api/auth/status')
      .then((res) => (res.ok ? res.json() : { authenticated: false }))
      .then((data) => ({ ...data, authenticated: Boolean(data?.authenticated) }))
      .catch(() => ({ authenticated: false }));
  }
  return window.__purrfolioAuthStatusPromise;
}

export function invalidateAuthStatus(): void {
  delete window.__purrfolioAuthStatusPromise;
}
