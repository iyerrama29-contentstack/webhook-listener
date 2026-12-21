// Tests for the security review findings RW-1 to RW-6 and the code quality items of the listener.
// No listen, no fixed port: the request handler is called with fake req and res objects, and
// the start tests use a fake server.
const crypto = require('crypto');
const http = require('http');
const util = require('util');
const { Readable } = require('stream');
const debugLib = require('debug');

const core = require('../../dist/core');
const { defaultConfig } = require('../../dist/defaults');
const security = require('../../dist/security');

const SECRET = 'review-test-secret-value';
const clone = (o) => JSON.parse(JSON.stringify(o));
const freshIndex = () => { let m; jest.isolateModules(() => { m = require('../../dist/index'); }); return m; };

const payload = {
  module: 'entry',
  event: 'publish',
  data: { locale: 'en-us', entry: { uid: 'e1' }, content_type: { uid: 'ct1' } },
};

function makeReq(opts = {}) {
  const raw = Buffer.from(opts.rawBody !== undefined ? opts.rawBody : JSON.stringify(payload));
  const req = Readable.from([raw]);
  req.method = opts.method || 'POST';
  req.url = opts.url || '/notify';
  req.headers = Object.assign({
    'content-type': 'application/json',
    'content-length': String(raw.length),
  }, opts.headers || {});
  Object.keys(req.headers).forEach((k) => { if (req.headers[k] === undefined) { delete req.headers[k]; } });
  return req;
}

function makeRes() {
  const res = {
    headersSent: false,
    destroyed: false,
    headers: {},
    statusCode: 0,
    setHeader(k, v) { this.headers[String(k).toLowerCase()] = v; },
    on() {},
    destroy() { this.destroyed = true; },
  };
  res.done = new Promise((resolve) => {
    res.end = (b) => { res.headersSent = true; res.body = b; resolve(res); };
  });
  return res;
}

async function call(config, notify, reqOpts) {
  const handler = core.createListener(config, notify).listeners('request')[0];
  const res = makeRes();
  handler(makeReq(reqOpts), res);
  await res.done;
  return res;
}

const okNotify = () => Promise.resolve(undefined);
const sign = (body, secret = SECRET) => crypto.createHmac('sha256', secret).update(body).digest('hex');
const body = (o) => JSON.stringify(o);

describe('RW-1 start warnings', () => {
  let warned;
  let logger;
  beforeEach(() => {
    warned = [];
    logger = {
      info() {}, log() {}, error() {}, debug() {},
      warn: (...a) => warned.push(util.format(...a)),
    };
    const handlers = {};
    const fake = { on(e, f) { handlers[e] = f; return this; }, listen() { handlers.listening(); }, close(cb) { cb && cb(); } };
    jest.spyOn(http, 'createServer').mockReturnValue(fake);
  });
  afterEach(() => { jest.restoreAllMocks(); });
  const startWith = async (listener) => {
    const index = freshIndex();
    index.register(okNotify);
    await index.start({ listener: Object.assign({ port: 0 }, listener) }, logger);
  };

  test('no authentication and no host: two warnings, and start still works', async () => {
    await startWith({});
    expect(warned.some((w) => /no authentication/.test(w))).toBe(true);
    expect(warned.some((w) => /listener\.host is not set/.test(w))).toBe(true);
  });
  test('basic auth and a host: no warning', async () => {
    await startWith({ host: '127.0.0.1', basic_auth: { user: 'u', pass: 'p' } });
    expect(warned).toEqual([]);
  });
  test('headers or a signature with a timestamp count as authentication', async () => {
    await startWith({ host: '127.0.0.1', headers: { 'x-h': 'v' } });
    expect(warned).toEqual([]);
    await startWith({ host: '127.0.0.1', signature: { secret: SECRET, timestampHeader: 'x-ts' } });
    expect(warned).toEqual([]);
  });
  test('a signature without timestampHeader warns about replay', async () => {
    await startWith({ host: '127.0.0.1', signature: { secret: SECRET } });
    expect(warned.length).toBe(1);
    expect(warned[0]).toMatch(/replayed/);
  });
});

describe('RW-3 malformed bodies are 4xx and quiet', () => {
  let errors;
  let spy;
  beforeEach(() => {
    errors = [];
    spy = jest.spyOn(require('../../dist/logger').logger, 'error').mockImplementation((...a) => errors.push(util.format(...a)));
  });
  afterEach(() => spy.mockRestore());

  const status = async (reqOpts, cfg = clone(defaultConfig)) => (await call(cfg, okNotify, reqOpts)).statusCode;

  test('bad JSON is 400', async () => { expect(await status({ rawBody: '{bad' })).toBe(400); });
  test('text/plain is 415', async () => { expect(await status({ headers: { 'content-type': 'text/plain' } })).toBe(415); });
  test('no content type is 415', async () => { expect(await status({ headers: { 'content-type': undefined } })).toBe(415); });
  test('an array is 400', async () => { expect(await status({ rawBody: '[]' })).toBe(400); });
  test('JSON null is 400', async () => { expect(await status({ rawBody: 'null' })).toBe(400); });
  test('no module or event is 400', async () => { expect(await status({ rawBody: '{}' })).toBe(400); });
  test('an entry event without data is 400', async () => {
    expect(await status({ rawBody: body({ module: 'entry', event: 'publish' }) })).toBe(400);
  });
  test('an entry event without a content type is 400', async () => {
    expect(await status({ rawBody: body({ module: 'entry', event: 'publish', data: { entry: {} } }) })).toBe(400);
  });
  test('an asset event without an asset is 400', async () => {
    expect(await status({ rawBody: body({ module: 'asset', event: 'publish', data: {} }) })).toBe(400);
  });
  test('a body over the limit is 413', async () => {
    const cfg = clone(defaultConfig);
    cfg.reqBodyLimit = '1kb';
    expect(await status({ rawBody: body({ pad: 'x'.repeat(3000) }) }, cfg)).toBe(413);
  });
  test('the limit is not kept by later handlers (built from the config each time)', async () => {
    const small = clone(defaultConfig);
    small.reqBodyLimit = '1kb';
    expect(await status({ rawBody: body(Object.assign({ pad: 'x'.repeat(3000) }, payload)) }, small)).toBe(413);
    expect(await status({ rawBody: body(Object.assign({ pad: 'x'.repeat(3000) }, payload)) })).toBe(200);
  });
  test('a module name from Object.prototype is 403, not 500', async () => {
    expect(await status({ rawBody: body({ module: 'constructor', event: 'publish' }) })).toBe(403);
    expect(await status({ rawBody: body({ module: '__proto__', event: 'publish' }) })).toBe(403);
  });
  test('none of these writes an error log line', async () => {
    await status({ rawBody: '{bad' });
    await status({ headers: { 'content-type': 'text/plain' } });
    await status({ rawBody: '[]' });
    await status({ rawBody: body({ pad: 'x'.repeat(3000) }) }, Object.assign(clone(defaultConfig), { reqBodyLimit: '1kb' }));
    expect(errors).toEqual([]);
  });
  test('a failure that is not the caller is still 500 and logged', async () => {
    const notifyThrows = () => { throw new Error('sync failed'); };
    const cfg = clone(defaultConfig);
    cfg.listener.respondWithErrorStatus = true;
    const res = await call(cfg, notifyThrows, {});
    expect(res.statusCode).toBe(500);
    expect(errors.join('\n')).toMatch(/sync failed/);
  });
});

describe('RW-4 header names are matched in lower case', () => {
  const cfg = () => { const c = clone(defaultConfig); c.listener.headers = { 'X-Hook-Secret': 'hook-value-1' }; return c; };
  test('an upper-case configured name matches the lower-case header of the request', async () => {
    expect((await call(cfg(), okNotify, { headers: { 'x-hook-secret': 'hook-value-1' } })).statusCode).toBe(200);
  });
  test('a wrong value is still 417 and a missing header is 417', async () => {
    expect((await call(cfg(), okNotify, { headers: { 'x-hook-secret': 'nope' } })).statusCode).toBe(417);
    expect((await call(cfg(), okNotify, {})).statusCode).toBe(417);
  });
});

describe('RW-5 signature is checked before the JSON parse', () => {
  const cfg = (extra = {}) => { const c = clone(defaultConfig); c.listener.signature = Object.assign({ secret: SECRET }, extra); return c; };
  const raw = JSON.stringify(payload);

  test('an unsigned body that is not valid JSON is 401, not 400: nothing was parsed', async () => {
    expect((await call(cfg(), okNotify, { rawBody: '{bad' })).statusCode).toBe(401);
  });
  test('JSON.parse is not called for an unsigned request', async () => {
    const spy = jest.spyOn(JSON, 'parse');
    const res = await call(cfg(), okNotify, {});
    const parsed = spy.mock.calls.map((c) => String(c[0]));
    spy.mockRestore();
    expect(res.statusCode).toBe(401);
    expect(parsed.filter((t) => t.indexOf('"module"') !== -1)).toEqual([]);
  });
  test('a signed body that is not valid JSON is 400', async () => {
    const bad = '{bad';
    expect((await call(cfg(), okNotify, { rawBody: bad, headers: { 'x-webhook-signature': sign(bad) } })).statusCode).toBe(400);
  });
  test('a request the parser skips (text/plain) cannot pass without a verified signature', async () => {
    const notify = jest.fn(okNotify);
    const res = await call(cfg(), notify, { headers: { 'content-type': 'text/plain', 'x-webhook-signature': sign(raw) } });
    expect(res.statusCode).toBe(401);
    expect(notify).not.toHaveBeenCalled();
  });
  test('a signed request still passes', async () => {
    expect((await call(cfg(), okNotify, { headers: { 'x-webhook-signature': sign(raw) } })).statusCode).toBe(200);
  });
  test('start refuses a toleranceSeconds that is not finite and above 0', async () => {
    const index = freshIndex();
    index.register(okNotify);
    for (const bad of [Infinity, -Infinity, NaN, 0, -5, '0', '-3', 'Infinity']) {
      await expect(index.start({ listener: { signature: { secret: SECRET, timestampHeader: 'x-ts', toleranceSeconds: bad } } }))
        .rejects.toThrow(/toleranceSeconds/);
    }
  });
  test('setConfig refuses it too', () => {
    const index = freshIndex();
    expect(() => index.setConfig({ listener: { signature: { secret: SECRET, toleranceSeconds: Infinity } } })).toThrow(/toleranceSeconds/);
  });
  test('createListener with Infinity fails closed (401) and checkSignature reports it', async () => {
    const ts = String(Math.floor(Date.now() / 1000) - 100000);
    const c = cfg({ timestampHeader: 'x-ts', toleranceSeconds: Infinity });
    const res = await call(c, okNotify, { headers: { 'x-ts': ts, 'x-webhook-signature': sign(ts + '.' + raw) } });
    expect(res.statusCode).toBe(401);
    expect(security.checkSignature({ secret: SECRET, timestampHeader: 'x-ts', toleranceSeconds: Infinity },
      { 'x-ts': ts, 'x-webhook-signature': 'x' }, Buffer.from(raw))).toMatch(/toleranceSeconds/);
  });
  test('a tolerance of 60 still rejects an old timestamp and accepts a fresh one', async () => {
    const c = () => cfg({ timestampHeader: 'x-ts', toleranceSeconds: 60 });
    const mk = (ts) => ({ 'x-ts': String(ts), 'x-webhook-signature': sign(ts + '.' + raw) });
    const now = Math.floor(Date.now() / 1000);
    expect((await call(c(), okNotify, { headers: mk(now) })).statusCode).toBe(200);
    expect((await call(c(), okNotify, { headers: mk(now - 3600) })).statusCode).toBe(401);
  });
});

describe('RW-6 derived forms of secrets, and no payload in debug output', () => {
  test('collectSecrets returns the base64 of user:pass, the URL-encoded and the JSON-escaped form', () => {
    const cfg = { listener: { basic_auth: { user: 'alice', pass: 'pa ss/wo"rd+1' } } };
    const secrets = security.collectSecrets(cfg);
    expect(secrets).toContain(Buffer.from('alice:pa ss/wo"rd+1').toString('base64'));
    expect(secrets).toContain(encodeURIComponent('pa ss/wo"rd+1'));
    expect(secrets).toContain('pa ss/wo\\"rd+1');
  });
  test('a Basic header, a URL-encoded value and a JSON-escaped value are masked in text', () => {
    const cfg = { listener: { basic_auth: { user: 'alice', pass: 'pa ss/wo"rd+1' } } };
    const secrets = security.collectSecrets(cfg);
    const b64 = Buffer.from('alice:pa ss/wo"rd+1').toString('base64');
    const text = `Authorization: Basic ${b64}; q=${encodeURIComponent('pa ss/wo"rd+1')}; j={"p":"pa ss/wo\\"rd+1"}`;
    const out = security.maskText(text, secrets);
    expect(out).not.toContain(b64);
    expect(out).not.toContain('pa%20ss');
    expect(out).not.toContain('wo\\"rd');
  });
  test('a key named pwd is masked', () => {
    expect(security.mask({ pwd: 'abc', other: 'ok' }, [])).toEqual({ pwd: '[MASKED]', other: 'ok' });
  });
  test('the debug output does not print the webhook payload or the notify result', async () => {
    const lines = [];
    debugLib.enable('webhook:*');
    debugLib.log = (...a) => { lines.push(util.format(...a)); };
    const marker = { module: 'entry', event: 'publish', data: { locale: 'en-us', entry: { uid: 'PAYLOAD-MARKER-XYZ' }, content_type: { uid: 'ct1' } } };
    const notify = () => Promise.resolve({ leak: 'NOTIFY-RESULT-MARKER' });
    try {
      await call(clone(defaultConfig), notify, { rawBody: body(marker) });
      await new Promise((r) => setImmediate(r));
    } finally {
      debugLib.disable();
      delete debugLib.log;
    }
    expect(lines.length).toBeGreaterThan(0);
    const all = lines.join('\n');
    expect(all).not.toContain('PAYLOAD-MARKER-XYZ');
    expect(all).not.toContain('NOTIFY-RESULT-MARKER');
  });
});

describe('code quality items', () => {
  test('getConfig returns a masked copy of the active config, not an empty object', () => {
    const index = freshIndex();
    index.setConfig({ listener: { basic_auth: { user: 'alice', pass: SECRET }, signature: { secret: SECRET } } });
    const cfg = index.getConfig();
    expect(cfg.listener.port).toBe(5000);
    expect(JSON.stringify(cfg)).not.toContain(SECRET);
    cfg.listener.port = 1;
    expect(index.getConfig().listener.port).toBe(5000);
  });
  test('setConfig normalises the endpoint like start', () => {
    const index = freshIndex();
    index.setConfig({ listener: { endpoint: 'hook' } });
    expect(index.getConfig().listener.endpoint).toBe('/hook');
  });
  test('the dead reconnection code is gone from the public API', () => {
    const index = freshIndex();
    expect(Object.keys(index).sort()).toEqual(
      ['getConfig', 'getEventEmitter', 'register', 'setConfig', 'setLogger', 'shutdown', 'start'].sort());
  });
});


describe('Round 2: R2-L1, R2-L3, R2-L5, R2-L2', () => {
  const cfg = (extra = {}) => { const c = clone(defaultConfig); c.listener.signature = Object.assign({ secret: SECRET }, extra); return c; };
  const raw = JSON.stringify(payload);
  afterEach(() => { jest.restoreAllMocks(); });
  // only for the tests that call start: the handler tests need the real createServer
  const fakeServer = () => {
    const handlers = {};
    const fake = { on(e, f) { handlers[e] = f; return this; }, listen() { handlers.listening(); }, close(cb) { cb && cb(); } };
    jest.spyOn(http, 'createServer').mockReturnValue(fake);
  };
  const warnLogger = () => ({ info: jest.fn(), warn: jest.fn(), log: jest.fn(), error: jest.fn(), debug: jest.fn() });
  test('R2-L1: a toleranceSeconds that is null or an object falls back to 300 with a warning, start does not stop', async () => {
    fakeServer();
    for (const odd of [null, {}, []]) {
      const index = freshIndex();
      index.register(okNotify);
      const logger = warnLogger();
      await index.start({ listener: { port: 0, host: '127.0.0.1', signature: { secret: SECRET, timestampHeader: 'x-ts', toleranceSeconds: odd } } }, logger);
      expect(logger.warn.mock.calls.some((c) => /toleranceSeconds is not a number/.test(c[0]))).toBe(true);
      await index.shutdown();
    }
  });
  test('R3-L1: a string that is not numeric throws at start and setConfig, and names the value', async () => {
    fakeServer();
    for (const bad of ['30s', 'text', '', ' ']) {
      const index = freshIndex();
      index.register(okNotify);
      const sig = { secret: SECRET, timestampHeader: 'x-ts', toleranceSeconds: bad };
      await expect(index.start({ listener: { port: 0, host: '127.0.0.1', signature: sig } })).rejects.toThrow(/toleranceSeconds.*got/);
      expect(() => index.setConfig({ listener: { signature: sig } })).toThrow(/toleranceSeconds/);
    }
    const index = freshIndex();
    index.register(okNotify);
    await expect(index.start({ listener: { signature: { secret: SECRET, timestampHeader: 'x-ts', toleranceSeconds: '30s' } } }))
      .rejects.toThrow(/"30s"/);
    expect(security.resolveTolerance('30s').error).toBe(true);
    expect(security.resolveTolerance(undefined)).toEqual({ seconds: 300, fallback: false, error: false });
    expect(security.resolveTolerance(null).fallback).toBe(true);
  });
  test('R2-L1: a numeric string is used as a number', () => {
    expect(security.resolveTolerance('60')).toEqual({ seconds: 60, fallback: false, error: false });
    expect(security.resolveTolerance(undefined).seconds).toBe(300);
    expect(security.resolveTolerance(null).fallback).toBe(true);
    expect(security.resolveTolerance(0).error).toBe(true);
    expect(security.resolveTolerance(Infinity).error).toBe(true);
  });
  test('R2-L1: createListener with a null tolerance uses 300 (a fresh timestamp passes, an old one fails)', async () => {
    const now = Math.floor(Date.now() / 1000);
    const mk = (ts) => ({ 'x-ts': String(ts), 'x-webhook-signature': sign(ts + '.' + raw) });
    const c = () => cfg({ timestampHeader: 'x-ts', toleranceSeconds: null });
    expect((await call(c(), okNotify, { headers: mk(now) })).statusCode).toBe(200);
    expect((await call(c(), okNotify, { headers: mk(now - 3600) })).statusCode).toBe(401);
  });
  test('R3-L1: createListener with a text tolerance rejects the request', async () => {
    const now = Math.floor(Date.now() / 1000);
    const headers = { 'x-ts': String(now), 'x-webhook-signature': sign(now + '.' + raw) };
    expect((await call(cfg({ timestampHeader: 'x-ts', toleranceSeconds: '30s' }), okNotify, { headers })).statusCode).toBe(401);
  });
  test('R2-L3: header names that differ only in case are refused at start and setConfig', async () => {
    fakeServer();
    const index = freshIndex();
    index.register(okNotify);
    await expect(index.start({ listener: { headers: { 'X-Secret': 'v1', 'x-secret': 'v2' } } })).rejects.toThrow(/differ only in case/);
    expect(() => index.setConfig({ listener: { headers: { 'X-Secret': 'v1', 'x-secret': 'v2' } } })).toThrow(/differ only in case/);
    // different names are fine
    expect(() => index.setConfig({ listener: { headers: { 'X-One': 'v1', 'x-two': 'v2' } } })).not.toThrow();
  });
  test('R2-L5: a notify function that returns nothing or a plain value does not cause a 500', async () => {
    for (const fn of [() => null, () => undefined, () => 5, () => ({ a: 1 })]) {
      const res = await call(clone(defaultConfig), fn);
      expect(res.statusCode).toBe(200);
    }
  });
  test('R2-L5: the same with respondWithErrorStatus on', async () => {
    const c = clone(defaultConfig);
    c.listener.respondWithErrorStatus = true;
    expect((await call(c, () => 'plain')).statusCode).toBe(200);
  });
  test('R2-L2: the signature covers the decoded body (a gzipped body is verified after it is inflated)', async () => {
    const zlib = require('zlib');
    const gz = zlib.gzipSync(Buffer.from(raw));
    const res = await call(cfg(), okNotify, { rawBody: gz, headers: { 'content-encoding': 'gzip', 'x-webhook-signature': sign(raw) } });
    expect(res.statusCode).toBe(200);
    const bad = await call(cfg(), okNotify, { rawBody: gz, headers: { 'content-encoding': 'gzip', 'x-webhook-signature': crypto.createHmac('sha256', SECRET).update(gz).digest('hex') } });
    expect(bad.statusCode).toBe(401);
  });
});
