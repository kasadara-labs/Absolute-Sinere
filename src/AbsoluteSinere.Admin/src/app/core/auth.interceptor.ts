import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { InjectionToken, inject } from '@angular/core';
import { catchError, throwError } from 'rxjs';
import { API_BASE } from './api.service';

export const LOGIN_URL = '/login?returnUrl=' + encodeURIComponent('/admin/');

/** Full-page navigation hook (overridable in tests). */
export const NAVIGATE_TO = new InjectionToken<(url: string) => void>('NAVIGATE_TO', {
  providedIn: 'root',
  factory: () => (url: string) => { window.location.href = url; },
});

/** Any 401 from the admin API means the cookie session is gone: hand over to the server-side sign-in page. */
export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const navigate = inject(NAVIGATE_TO);
  return next(req).pipe(
    catchError((error: unknown) => {
      if (error instanceof HttpErrorResponse && error.status === 401 && req.url.startsWith(API_BASE)) {
        navigate(LOGIN_URL);
      }
      return throwError(() => error);
    }),
  );
};
