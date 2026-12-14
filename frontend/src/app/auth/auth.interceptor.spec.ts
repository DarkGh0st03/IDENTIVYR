import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { authInterceptor } from './auth.interceptor';
import { AuthService } from './auth.service';

describe('authInterceptor', () => {
  let http: HttpClient;
  let backend: HttpTestingController;
  let token: string | null;

  beforeEach(() => {
    token = 'access-token-value';
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
        { provide: AuthService, useValue: { accessToken: () => token } },
      ],
    });
    http = TestBed.inject(HttpClient);
    backend = TestBed.inject(HttpTestingController);
  });

  afterEach(() => backend.verify());

  it('attaches the bearer token to same-origin /api/ requests', () => {
    http.get('/api/v1/admin/session').subscribe();

    expect(backend.expectOne('/api/v1/admin/session').request.headers.get('Authorization')).toBe(
      'Bearer access-token-value',
    );
  });

  it.each([
    'https://example.org/api/v1/admin/session',
    '//example.org/api/v1/admin/session',
    'http://localhost:8180/realms/identivyr-admin/protocol/openid-connect/userinfo',
    '/assets/config.json',
    '/apix/v1',
  ])('never sends the token to %s', (url) => {
    http.get(url).subscribe();

    expect(backend.expectOne(url).request.headers.has('Authorization')).toBe(false);
  });

  it('sends no header when signed out', () => {
    token = null;
    http.get('/api/v1/admin/session').subscribe();

    expect(backend.expectOne('/api/v1/admin/session').request.headers.has('Authorization')).toBe(false);
  });
});
