import { HttpErrorResponse } from '@angular/common/http';

/**
 * Whether the API asks for a more recent sign-in (RFC 9470) for this one operation. The session itself is still accepted, so
 * what is on screen may stay.
 */
export function isStepUpRequired(error: unknown): boolean {
  return (
    error instanceof HttpErrorResponse &&
    error.status === 401 &&
    /\berror="insufficient_user_authentication"/.test(error.headers.get('WWW-Authenticate') ?? '')
  );
}
