import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { tap } from 'rxjs';
import { ApiAccess } from './api-access';
import { AuthService } from './auth.service';
import { isStepUpRequired } from './step-up';

/**
 * Attaches the admin access token to same-origin requests under /api/ only.
 *
 * Absolute URLs (any origin) and other paths never receive the token, so it cannot leak to a third
 * party through an HTTP call made by the console. A 401 or 403 answer of the API is reported to ApiAccess,
 * so that data loaded earlier is withdrawn (the error itself is still delivered to the caller). A request for a more
 * recent sign-in is not a refusal of the session and withdraws nothing.
 */
export const authInterceptor: HttpInterceptorFn = (request, next) => {
  if (!request.url.startsWith('/api/')) {
    return next(request);
  }
  const access = inject(ApiAccess);
  const token = inject(AuthService).accessToken();
  const sent = token === null ? request : request.clone({ setHeaders: { Authorization: `Bearer ${token}` } });
  return next(sent).pipe(
    tap({
      error: (error: unknown) => {
        if (error instanceof HttpErrorResponse && (error.status === 401 || error.status === 403) && !isStepUpRequired(error)) {
          access.report(error);
        }
      },
    }),
  );
};
