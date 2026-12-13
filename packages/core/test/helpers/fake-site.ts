import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

export interface FakeRoute {
  status?: number;
  headers?: Record<string, string>;
  body?: string | Buffer;
  delayMs?: number;
}

export interface FakeSite {
  url: string;
  hostPort: string;
  requests: { method: string; path: string; headers: Record<string, string>; at: number }[];
  close(): Promise<void>;
}

/** Loopback HTTP server for tests. 127.0.0.1, random port, unknown paths answer 404. */
export async function startFakeSite(routes: Record<string, FakeRoute>): Promise<FakeSite> {
  const requests: FakeSite['requests'] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const path = req.url ?? '/';
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) headers[k] = Array.isArray(v) ? v.join(', ') : (v ?? '');
    requests.push({ method: req.method ?? 'GET', path, headers, at: Date.now() });
    const route = routes[path] ?? routes[path.split('?')[0]!] ?? { status: 404, body: 'not found' };
    const send = (): void => {
      if (res.destroyed) return;
      res.writeHead(route.status ?? 200, route.headers ?? {});
      res.end(req.method === 'HEAD' ? undefined : route.body);
    };
    if (route.delayMs && route.delayMs > 0) setTimeout(send, route.delayMs);
    else send();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    hostPort: `127.0.0.1:${port}`,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
