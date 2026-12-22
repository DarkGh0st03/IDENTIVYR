import { safeReturnPath } from './return-path';

describe('safeReturnPath', () => {
  it('accepts console paths with query parameters', () => {
    expect(safeReturnPath('/principals/detail?source=ad-lab&type=ad.user&nativeId=S-1')).toBe(
      '/principals/detail?source=ad-lab&type=ad.user&nativeId=S-1',
    );
  });

  it.each([
    ['https://evil.example/', 'absolute URL'],
    ['//evil.example/', 'protocol-relative URL'],
    ['/\\evil.example', 'backslash'],
    ['javascript:alert(1)', 'script URL'],
    ['/a\nb', 'control character'],
    ['', 'empty'],
    ['/' + 'a'.repeat(2048), 'too long'],
  ])('rejects %s (%s)', (value) => {
    expect(safeReturnPath(value)).toBeNull();
  });

  it('rejects values that are not strings', () => {
    expect(safeReturnPath(undefined)).toBeNull();
    expect(safeReturnPath({ path: '/x' })).toBeNull();
  });
});
