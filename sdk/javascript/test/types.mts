// Only compiled, never run: does index.d.ts say what a program needs? `check.py` does it when WARDFIX_TYPESCRIPT is set; types.cts does the same for `require`.
import { Client, AuthError, NetworkError, RateLimitedError, SDKError, UpdateError, type Config, type Notice, type Update, type User } from 'wardfix-sdk';

const config: Config = { server_url: 'https://license.example.com', owner_id: 'a', app_id: 'b', protocol: 1, public_keys: [{ kid: 'k', key: 'x' }] };
await using client: Client = await Client.open({ config, version: '1.0.0', proxy: null, onInvalid: async (reason) => { reason.toUpperCase(); } });
await Client.open({ version: '1', config: 'sdk-config.json', proxy: 'http://proxy:8080', stateDir: null });
const user: User = await client.license('key');
const level: number = user.tier('Pro')?.level ?? user.level;
const payload: Buffer = await client.getPayload('core');
const answer: unknown = (await client.call('quote', { symbol: 'ACME' })).json();
const update: Update | null = await client.checkUpdate();
if (update?.canDownload) {
  const file: string = await client.downloadUpdate(update, { folder: 'x', onProgress: (done, total) => done / total, signal: AbortSignal.timeout(5) });
  await client.verifyFile(file, update);
  const later: boolean = await client.reportUpdate(update, 'failed', 'exit code 5');
  // @ts-expect-error no such state
  await client.reportUpdate(update, 'exploded');
  // @ts-expect-error nobody may change it
  update.sha256 = 'x';
  void later;
}
const notices: Notice[] = await client.notices('fr');
await client.noticeShown(notices[0]!);
const until: number | null = client.offlineStatus().until;
try {
  await client.check();
} catch (error) {
  if (error instanceof RateLimitedError) { const wait: number = error.retryAfter; void wait; }
  if (error instanceof AuthError) { const code: string = error.code; void code; }
  if (error instanceof NetworkError) { const why: string = error.offline; void why; }
  if (error instanceof UpdateError && error.code === 'BAD_SIGNATURE') { const base: SDKError = error; void base; }
  // @ts-expect-error no code of an update
  if (error instanceof UpdateError && error.code === 'NONSENSE') void 0;
}
// @ts-expect-error the version is needed
await Client.open({});
// @ts-expect-error use Client.open
new Client();
void [level, payload, answer, until];
