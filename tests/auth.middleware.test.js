'use strict';

const request = require('supertest');
const jwt = require('jsonwebtoken');
const createTestApp = require('./helpers/createTestApp');
const { generateKeyPairSync } = require('crypto');

describe('auth middleware — JWT algorithm pinning and config fallback', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    jest.resetModules();
  });

  it('rejects tokens with alg "none"', async () => {
    const { authenticateToken } = require('../src/middleware/auth');

    const app = createTestApp((app) => {
      app.get('/prot', authenticateToken, (req, res) => res.json({ ok: true, user: req.user }));
    });

    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify({ sub: 'u-none' })).toString('base64url');
    const token = `${header}.${payload}.`;

    const res = await request(app).get('/prot').set('Authorization', `Bearer ${token}`);

    expect(res.status).toBe(401);
    expect(res.body.error).toBeDefined();
    expect(res.body.error.message).toBeDefined();
    expect(['Token algorithm not allowed', 'Invalid token']).toContain(res.body.error.message);
  });

  it('rejects tokens signed with RS256 when only HS256 is allowed', async () => {
    const { authenticateToken } = require('../src/middleware/auth');

    const app = createTestApp((app) => {
      app.get('/prot', authenticateToken, (req, res) => res.json({ ok: true, user: req.user }));
    });

    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });

    const rsToken = jwt.sign({ sub: 'u-rs' }, privateKey, { algorithm: 'RS256' });

    const res = await request(app).get('/prot').set('Authorization', `Bearer ${rsToken}`);

    expect(res.status).toBe(401);
    expect(res.body.error.message).toBe('Token algorithm not allowed');
  });

  it('accepts valid HS256 tokens', async () => {
    const { authenticateToken } = require('../src/middleware/auth');

    const app = createTestApp((app) => {
      app.get('/prot', authenticateToken, (req, res) => res.json({ ok: true, user: req.user }));
    });

    const token = jwt.sign({ sub: 'u-hs' }, process.env.JWT_SECRET, { algorithm: 'HS256' });

    const res = await request(app).get('/prot').set('Authorization', `Bearer ${token}`);

    expect(res.status).toBe(200);
    expect(res.body.user).toBeDefined();
    expect(res.body.user.sub).toBe('u-hs');
  });

  it('rejects expired tokens', async () => {
    const { authenticateToken } = require('../src/middleware/auth');

    const app = createTestApp((app) => {
      app.get('/prot', authenticateToken, (req, res) => res.json({ ok: true, user: req.user }));
    });

    const expired = jwt.sign({ sub: 'u-exp', exp: Math.floor(Date.now() / 1000) - 10 }, process.env.JWT_SECRET, { algorithm: 'HS256' });

    const res = await request(app).get('/prot').set('Authorization', `Bearer ${expired}`);

    expect(res.status).toBe(401);
    expect(res.body.error.message).toBe('Token has expired');
  });

  it('rejects malformed tokens', async () => {
    const { authenticateToken } = require('../src/middleware/auth');

    const app = createTestApp((app) => {
      app.get('/prot', authenticateToken, (req, res) => res.json({ ok: true, user: req.user }));
    });

    const res = await request(app).get('/prot').set('Authorization', 'Bearer not.a.jwt');

    expect(res.status).toBe(401);
    expect(res.body.error.message).toBe('Invalid token');
  });

  it('rejects missing token with an authentication-required problem', async () => {
    const { authenticateToken } = require('../src/middleware/auth');

    const app = createTestApp((app) => {
      app.get('/prot', authenticateToken, (req, res) => res.json({ ok: true }));
    });

    const res = await request(app).get('/prot');

    expect(res.status).toBe(401);
    expect(res.body.error.message).toBe('Authentication token is required');
  });

  it('falls back to env values when config.get throws in test mode', () => {
    jest.resetModules();

    const originalNodeEnv = process.env.NODE_ENV;
    try {
      process.env.NODE_ENV = 'test';
      process.env.JWT_SECRET = 'env-fallback-secret';
      process.env.JWT_ALGORITHMS = 'HS256,RS256';

      jest.doMock('../../src/config', () => ({ get: () => { throw new Error('boom'); } }), { virtual: true });

      const { resolveJwtConfig } = require('../src/middleware/auth');
      const cfg = resolveJwtConfig('/x');

      expect(cfg.JWT_SECRET).toBe('env-fallback-secret');
      expect(cfg.JWT_ALGORITHMS).toBe('HS256,RS256');
    } finally {
      process.env.NODE_ENV = originalNodeEnv;
    }
  });

  it('throws AppError when config is unavailable outside test mode', () => {
    jest.resetModules();

    const originalNodeEnv = process.env.NODE_ENV;
    const originalJwt = process.env.JWT_SECRET;
    try {
      process.env.NODE_ENV = 'production';
      delete process.env.JWT_SECRET;

      jest.doMock('../../src/config', () => ({ get: () => { throw new Error('boom'); } }), { virtual: true });

      const { resolveJwtConfig } = require('../src/middleware/auth');

      expect(() => resolveJwtConfig('/x')).toThrow();
      try {
        resolveJwtConfig('/x');
      } catch (err) {
        expect(err.type).toBe('https://liquifact.com/probs/auth-config-unavailable');
        expect(err.status).toBe(401);
      }
    } finally {
      process.env.NODE_ENV = originalNodeEnv;
      process.env.JWT_SECRET = originalJwt;
    }
  });
});
