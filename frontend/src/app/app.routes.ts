import { Routes } from '@angular/router';

/**
 * Console routes (M1.5). Every view is read-only; detail views take their keys from query
 * parameters, which the router binds to component inputs and the API service encodes.
 */
export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'overview' },
  {
    path: 'overview',
    title: 'Overview · IDENTIVYR',
    loadComponent: () => import('./identity/overview.page').then((m) => m.OverviewPage),
  },
  {
    path: 'identities',
    title: 'Identities · IDENTIVYR',
    loadComponent: () => import('./identity/identities.page').then((m) => m.IdentitiesPage),
  },
  {
    path: 'identities/detail',
    title: 'Identity · IDENTIVYR',
    loadComponent: () => import('./identity/identity-detail.page').then((m) => m.IdentityDetailPage),
  },
  {
    path: 'principals',
    title: 'Principals · IDENTIVYR',
    loadComponent: () => import('./identity/principals.page').then((m) => m.PrincipalsPage),
  },
  {
    path: 'principals/detail',
    title: 'Principal · IDENTIVYR',
    loadComponent: () => import('./identity/principal-detail.page').then((m) => m.PrincipalDetailPage),
  },
  {
    path: 'sources',
    title: 'Sources · IDENTIVYR',
    loadComponent: () => import('./identity/sources.page').then((m) => m.SourcesPage),
  },
  {
    path: 'sources/:source',
    title: 'Source · IDENTIVYR',
    loadComponent: () => import('./identity/sources.page').then((m) => m.SourceDetailPage),
  },
  {
    path: 'session',
    title: 'Session · IDENTIVYR',
    loadComponent: () => import('./session.page').then((m) => m.SessionPage),
  },
  {
    path: '**',
    title: 'Not found · IDENTIVYR',
    loadComponent: () => import('./not-found.page').then((m) => m.NotFoundPage),
  },
];
