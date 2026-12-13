import { parseOptions as parse, UsageError, type CliOptions } from '../src/options.js';

const none = {};
const parseOptions = (argv: string[], env: Record<string, string | undefined>): CliOptions => parse(argv, env) as CliOptions;

describe('parseOptions', () => {
  it('defaults', () => {
    expect(parseOptions(['https://x.com'], none)).toEqual({ url: 'https://x.com', color: true, speed: true, force: false });
  });
  it('accepts an address without a scheme', () => {
    expect(parseOptions(['example.com'], none)).toMatchObject({ url: 'example.com' });
  });
  it('--no-color --no-speed --force', () => {
    expect(parseOptions(['https://x.com', '--no-color', '--no-speed', '--force'], none)).toMatchObject({ color: false, speed: false, force: true });
  });
  it('NO_COLOR in the environment turns colour off; an empty one does not', () => {
    expect(parseOptions(['x.com'], { NO_COLOR: '1' })).toMatchObject({ color: false });
    expect(parseOptions(['x.com'], { NO_COLOR: '' })).toMatchObject({ color: true });
  });
  it('--json out.json --md -', () => {
    expect(parseOptions(['https://x.com', '--json', 'out.json', '--md', '-'], none)).toMatchObject({ json: 'out.json', md: '-' });
  });
  it('--json=out.json and --html', () => {
    expect(parseOptions(['--json=out.json', '--html', 'r.html', 'x.com'], none)).toMatchObject({ json: 'out.json', html: 'r.html', url: 'x.com' });
  });
  it('--psi-key beats PAGESPEED_API_KEY; the env var is used otherwise', () => {
    expect(parseOptions(['x.com', '--psi-key', 'K'], { PAGESPEED_API_KEY: 'E' }).psiKey).toBe('K');
    expect(parseOptions(['x.com'], { PAGESPEED_API_KEY: 'E' }).psiKey).toBe('E');
    expect(parseOptions(['x.com'], { PAGESPEED_API_KEY: '  ' }).psiKey).toBeUndefined();
  });
  it('--vuln-index', () => {
    expect(parseOptions(['x.com', '--vuln-index', 'idx.json'], none).vulnIndex).toBe('idx.json');
  });
  it.each([
    ['no URL', []],
    ['two URLs', ['a.com', 'b.com']],
    ['an unknown flag', ['a.com', '--frobnicate']],
    ['two stdout targets', ['a.com', '--json', '-', '--md', '-']],
    ['a flag without its value', ['a.com', '--json']],
    ['an empty URL', ['']],
  ])('%s -> UsageError', (_n, argv) => {
    expect(() => parseOptions(argv as string[], none)).toThrow(UsageError);
  });
  it('the usage error never contains the psi key', () => {
    try {
      parseOptions(['a.com', 'b.com', '--psi-key', 'CANARY-KEY-123'], none);
    } catch (e) {
      expect(String((e as Error).message)).not.toContain('CANARY-KEY-123');
      return;
    }
    throw new Error('expected a UsageError');
  });
  it('--help and --version', () => {
    expect(parse(['--help'], none)).toEqual({ help: true });
    expect(parse(['-h'], none)).toEqual({ help: true });
    expect(parse(['--version'], none)).toEqual({ version: true });
    expect(parse(['--version', 'x.com'], none)).toEqual({ version: true });
  });
});
