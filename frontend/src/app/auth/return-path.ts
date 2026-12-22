/**
 * Where to return after sign-in: a path of this console, never another origin. The value is kept in
 * the sign-in request's local state (session storage, like the PKCE verifier); it is not sent to the
 * identity provider.
 */
export function safeReturnPath(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) {
    return null;
  }
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\') || /[\u0000-\u001f\u007f]/.test(value)) {
    return null;
  }
  return value;
}
