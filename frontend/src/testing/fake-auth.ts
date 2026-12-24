import { signal } from '@angular/core';

/** A stand-in for AuthService in component tests; signIn and signOut record their calls. */
export function fakeAuth(signedIn: boolean) {
  const calls = { signIn: [] as Array<string | undefined>, signInAfresh: [] as Array<string | undefined>, signOut: 0 };
  const state = signal(signedIn);
  return {
    calls,
    state,
    service: {
      signedIn: state.asReadonly(),
      displayName: signal(signedIn ? 'idv-admin' : null),
      error: signal<string | null>(null),
      signIn: (returnPath?: string) => {
        calls.signIn.push(returnPath);
        return Promise.resolve();
      },
      signInAfresh: (returnPath?: string) => {
        calls.signInAfresh.push(returnPath);
        return Promise.resolve();
      },
      signOut: () => {
        calls.signOut++;
        state.set(false);
        return Promise.resolve();
      },
      accessToken: () => (state() ? 'token' : null),
    },
  };
}
