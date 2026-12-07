import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import Fastify from 'fastify';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createMcpOAuth, OAUTH_MIGRATION_SQL } from './mcp-oauth.js';

const enabled = process.env.CLAUDE_OAUTH_PG_TEST === '1';
describe.skipIf(!enabled)('isolated multi-client OAuth', () => {
  const name = `claude-oauth-test-${randomUUID()}`;
  const oauth = createMcpOAuth({ slug: 'todo', name: 'ToDo' });
  const config = {
    PUBLIC_URL: 'https://example.test/todo',
    OAUTH_CLIENT_ID: 'legacy-client',
    OAUTH_REDIRECT_URIS: 'https://legacy.example/callback',
    OAUTH_ALLOWED_USER_IDS: 'test-owner',
    OAUTH_CLAUDE_CLIENT_ID: 'claude-client',
    OAUTH_CLAUDE_REDIRECT_URI: 'https://example.test/claude/callback',
  };
  const verifier = 'x'.repeat(43);
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  let pool: pg.Pool;
  let app: ReturnType<typeof Fastify>;

  beforeAll(async () => {
    execFileSync('docker', [
      'run',
      '-d',
      '--rm',
      '--pull=never',
      '-p',
      '127.0.0.1::5432',
      '-e',
      'POSTGRES_PASSWORD=synthetic',
      '-e',
      'POSTGRES_DB=synthetic',
      '--name',
      name,
      'postgres:16-alpine',
    ]);
    const port = execFileSync('docker', ['port', name, '5432/tcp'], { encoding: 'utf8' }).trim();
    pool = new pg.Pool({
      connectionString: `postgres://postgres:synthetic@${port}/synthetic`,
      connectionTimeoutMillis: 1000,
    });
    for (let attempt = 0; ; attempt++) {
      try {
        await pool.query('select 1');
        break;
      } catch (error) {
        if (attempt === 59) throw error;
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
    }
    await pool.query(OAUTH_MIGRATION_SQL);
    app = Fastify();
    app.decorateRequest('user', undefined);
    app.addHook('onRequest', async (request) => {
      request.user = { userId: 'test-owner', email: 'fake@example.test' };
    });
    await oauth.registerOAuthRoutes(app, pool, config);
  }, 30000);

  afterAll(async () => {
    if (app) await app.close();
    if (pool) await pool.end();
    try {
      execFileSync('docker', ['stop', '--time', '2', name], { stdio: 'ignore' });
    } catch {
      /* container not started */
    }
  }, 30000);

  async function connect(client: string, redirect: string, scope: string) {
    const query = new URLSearchParams({
      response_type: 'code',
      client_id: client,
      redirect_uri: redirect,
      resource: oauth.oauthResource(config),
      scope,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state: 'synthetic-state',
    });
    const consent = await app.inject(`/oauth/authorize?${query}`);
    expect(consent.statusCode).toBe(200);
    const nonce = /name="nonce" value="([^"]+)"/.exec(consent.body)?.[1];
    expect(nonce).toBeTruthy();
    const accepted = await app.inject({
      method: 'POST',
      url: '/oauth/authorize',
      headers: { origin: 'https://example.test' },
      payload: { nonce, decision: 'allow' },
    });
    expect(accepted.statusCode).toBe(302);
    const code = new URL(accepted.headers.location!).searchParams.get('code');
    expect(code).toBeTruthy();
    const token = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      payload: {
        grant_type: 'authorization_code',
        client_id: client,
        redirect_uri: redirect,
        resource: oauth.oauthResource(config),
        code,
        code_verifier: verifier,
      },
    });
    expect(token.statusCode).toBe(200);
    return token.json() as { access_token: string; refresh_token: string };
  }

  it('issues independent grants, rotates and revokes Claude without disabling the existing client', async () => {
    const invalid = new URLSearchParams({
      response_type: 'code',
      client_id: config.OAUTH_CLAUDE_CLIENT_ID,
      redirect_uri: config.OAUTH_REDIRECT_URIS,
      resource: oauth.oauthResource(config),
      scope: 'todo:read',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    expect((await app.inject(`/oauth/authorize?${invalid}`)).statusCode).toBe(400);
    const legacy = await connect(
      config.OAUTH_CLIENT_ID,
      config.OAUTH_REDIRECT_URIS,
      'todo:read todo:write',
    );
    const claude = await connect(
      config.OAUTH_CLAUDE_CLIENT_ID,
      config.OAUTH_CLAUDE_REDIRECT_URI,
      'todo:read',
    );
    expect(
      (await oauth.resolveOAuth(pool, config, `Bearer ${claude.access_token}`))?.clientId,
    ).toBe('claude-client');
    const refreshed = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      payload: {
        grant_type: 'refresh_token',
        client_id: config.OAUTH_CLAUDE_CLIENT_ID,
        refresh_token: claude.refresh_token,
      },
    });
    expect(refreshed.statusCode).toBe(200);
    const newTokens = refreshed.json() as { access_token: string; refresh_token: string };
    expect(newTokens.refresh_token).not.toBe(claude.refresh_token);
    const revoke = await app.inject({
      method: 'POST',
      url: '/oauth/revoke',
      payload: {
        client_id: config.OAUTH_CLAUDE_CLIENT_ID,
        token: newTokens.refresh_token,
      },
    });
    expect(revoke.statusCode).toBe(200);
    expect(await oauth.resolveOAuth(pool, config, `Bearer ${newTokens.access_token}`)).toBeNull();
    expect(
      (await oauth.resolveOAuth(pool, config, `Bearer ${legacy.access_token}`))?.clientId,
    ).toBe('legacy-client');
  });
});
