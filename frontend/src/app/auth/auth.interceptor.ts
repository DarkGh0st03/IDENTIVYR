import { HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { AuthService } from './auth.service';

/**
 * Attaches the admin access token to same-origin requests under /api/ only.
 *
 * Absolute URLs (any origin) and other paths never receive the token, so it cannot leak to a third
 * party through an HTTP call made by the console.
 */
export const authInterceptor: HttpInterceptorFn = (request, next) => {
  if (!request.url.startsWith('/api/')) {
    return next(request);
  }
  const token = inject(AuthService).accessToken();
  if (token === null) {
    return next(request);
  }
  return next(request.clone({ setHeaders: { Authorization: `Bearer ${token}` } }));
};
