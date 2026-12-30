import { inject } from '@angular/core';
import { Routes } from '@angular/router';
import { SessionRoles } from './auth/session-roles';

/**
 * Console routes. Every view is read-only, except that a finding can propose its correction (ADR-054). Detail views take their keys from query
 * parameters, which the router binds to component inputs and the API service encodes. An access question is
 * never in the address (ADR-056 §2): its page takes no parameter.
 */
export const routes: Routes = [
  // Who only reads the ledger starts from there. An address that was typed is opened as it is: the core refuses it, and says so.
  { path: '', pathMatch: 'full', redirectTo: () => inject(SessionRoles).home() },
  {
    path: 'overview',
    title: 'Overview · IDENTIVYR',
    loadComponent: () => import('./identity/overview.page').then((m) => m.OverviewPage),
  },
  {
    path: 'posture',
    title: 'Posture · IDENTIVYR',
    loadComponent: () => import('./posture/posture.page').then((m) => m.PosturePage),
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
    path: 'non-human-identities',
    title: 'Non-human identities · IDENTIVYR',
    loadComponent: () => import('./inventory/owners.page').then((m) => m.OwnersPage),
  },
  {
    path: 'credentials',
    title: 'Credentials · IDENTIVYR',
    loadComponent: () => import('./inventory/credentials.page').then((m) => m.CredentialsPage),
  },
  {
    path: 'graph',
    title: 'Relations · IDENTIVYR',
    loadComponent: () => import('./graph/graph.page').then((m) => m.GraphPage),
  },
  {
    path: 'access',
    title: 'Access · IDENTIVYR',
    loadComponent: () => import('./access/access.page').then((m) => m.AccessPage),
  },
  {
    path: 'findings',
    title: 'Findings · IDENTIVYR',
    loadComponent: () => import('./governance/findings.page').then((m) => m.FindingsPage),
  },
  {
    path: 'findings/detail',
    title: 'Finding · IDENTIVYR',
    loadComponent: () => import('./governance/finding-detail.page').then((m) => m.FindingDetailPage),
  },
  {
    path: 'findings/evaluation',
    title: 'Latest evaluation · IDENTIVYR',
    loadComponent: () => import('./governance/evaluation.page').then((m) => m.EvaluationPage),
  },
  {
    path: 'findings/attempts',
    title: 'Attempts to evaluate · IDENTIVYR',
    loadComponent: () => import('./governance/attempts.page').then((m) => m.AttemptsPage),
  },
  {
    path: 'findings/evaluations',
    title: 'Recorded evaluations · IDENTIVYR',
    loadComponent: () => import('./governance/evaluations.page').then((m) => m.EvaluationsPage),
  },
  {
    path: 'findings/evaluations/:sequence',
    title: 'Evaluation · IDENTIVYR',
    loadComponent: () => import('./governance/evaluation.page').then((m) => m.EvaluationPage),
  },
  {
    path: 'corrections',
    title: 'Corrections · IDENTIVYR',
    loadComponent: () => import('./remediation/corrections.page').then((m) => m.CorrectionsPage),
  },
  {
    path: 'corrections/detail',
    title: 'Correction · IDENTIVYR',
    loadComponent: () => import('./remediation/correction-detail.page').then((m) => m.CorrectionDetailPage),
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
    path: 'audit',
    title: 'Audit · IDENTIVYR',
    loadComponent: () => import('./audit/audit.page').then((m) => m.AuditPage),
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
