/*!
 * contentstack-webhook-listener
 * copyright (c) Contentstack LLC
 * MIT Licensed
 */

'use strict';

import { debug as Debug } from 'debug';
import { merge } from 'lodash';
import { createListener } from './core';
import { defaultConfig } from './defaults';
import { logger as log, setLogger } from './logger';
import { MESSAGES } from './messages';
import { collectSecrets, mask, maskText, resolveTolerance } from './security';
import { EventEmitter } from 'events';

const debug = Debug('webhook:listener');
let notify;
let appConfig: any = defaultConfig;
let server: any = null;
let isShuttingDown = false;
const emitter = new EventEmitter();

/**
 * Register a function that will get called when webhook is triggered.
 * @public
 * @param {function} consumer Called with the event data. Should return a promise.
 * @returns {boolean} true
 * @throws {Error} when consumer is not a function
 */
export function register(consumer: any) {
  if (typeof consumer !== 'function') {
    throw new Error('Provide function to notify consumer.');
  }
  debug(MESSAGES.REGISTER_CALLED, notify);
  notify = consumer;
  return true;
}

/**
 * @typedef {Object} ListenerConfig
 * @property {Object} [listener]
 * @property {number} [listener.port=5000] Port to listen on. The PORT environment variable wins when set.
 * @property {string} [listener.host] Address to bind to. Not set: every interface.
 * @property {string} [listener.endpoint='/notify'] URL path of the webhook. A missing leading "/" is added.
 * @property {{user: string, pass: string}} [listener.basic_auth] Basic auth. Empty values make start fail.
 * @property {Object<string, string|number>} [listener.headers] Headers that must match. Names are matched in lower case.
 * @property {{secret: string, header?: string, algorithm?: string, encoding?: string, timestampHeader?: string, toleranceSeconds?: number}} [listener.signature]
 *   HMAC over the request body after any content-encoding is undone. Replay protection needs timestampHeader.
 *   toleranceSeconds must be finite and above 0 (a string that is not numeric, such as '30s', is refused; null or an object is read as 300 with a warning).
 * @property {Object<string, string[]>} [listener.actions] Events to process per module, for example `{ entry: ['publish'] }`.
 * @property {boolean} [listener.respondWithErrorStatus=false] true: answer 500 when the notification fails. Default: always 200.
 * @property {number} [listener.notifyWaitMs=2000] With respondWithErrorStatus: how long to wait for the notification.
 * @property {Object} [listener.reconnection] Not used by this version. Kept so existing configs stay valid.
 * @property {string|number} [reqBodyLimit='1mb'] Largest request body (top level, not under listener).
 */

/**
 * Start the webhook listener. Logs a warning when no authentication is set, when no host is set, and
 * when a signature has no timestampHeader. `register` must be called first.
 * @public
 * @param {ListenerConfig} userConfig JSON object that will override default config.
 * @param {Logger} customLogger Instance of a logger that should have info, debug, error, warn method.
 * @returns {Promise<http.Server>} Resolves with the listening server. Rejects on a bad config, a missing
 *   notify function or a listen error.
 */
export function start(userConfig: any, customLogger?: any) {
  return new Promise((resolve, reject) => {
    try {
      if (customLogger) {
        setLogger(customLogger);
      }
      debug(MESSAGES.START_CALLED, mask(userConfig, collectSecrets(userConfig)));
      const candidate = merge({}, appConfig, userConfig);
      validateConfig(candidate);
      appConfig = candidate;
      warnAboutOpenConfig(appConfig);

      if (!notify) {
        log.error(
          'Aborting start of webhook listener, since no function is provided to notify.',
        );
        return reject(
          new Error(
            `Aborting start of webhook listener, since no function is provided to notify.`,
          ),
        );
      }

      startServer()
        .then((serverInstance) => {
          server = serverInstance;
          resolve(serverInstance);
        })
        .catch(reject);
    } catch (error) {
      return reject(error);
    }
  });
}

/**
 * Start the HTTP server, closing a server that is already listening first.
 * @private
 */
function startServer(): Promise<any> {
  return new Promise((resolve, reject) => {
    try {
      // First, ensure any existing server is properly closed
      if (server && server.listening) {
        debug('Closing existing server before starting new one');
        server.close(() => {
          debug('Existing server closed, starting new server');
          createNewServer(resolve, reject);
        });
        return;
      }
      
      createNewServer(resolve, reject);
    } catch (error) {
      return reject(error);
    }
  });
}

/**
 * Create a new server instance with proper error handling
 * @private
 */
function createNewServer(resolve: Function, reject: Function) {
  try {
    debug(MESSAGES.STARTING_WITH_CONFIG(JSON.stringify(mask(appConfig, collectSecrets(appConfig)))));
    const port = process.env.PORT || appConfig.listener.port;
    
    const serverInstance = createListener(appConfig, notify);
    
    // Handle connection errors
    serverInstance.on('clientError', (error: any, socket: any) => {
      log.warn(MESSAGES.CLIENT_ERROR(error.message));
      debug('Client error details:', error);
      
      // Destroy the socket to prevent hanging connections
      if (socket && !socket.destroyed) {
        socket.destroy();
      }
    });
    
    // Handle server close events
    serverInstance.on('close', () => {
      log.info(MESSAGES.SERVER_CLOSED);
      if (!isShuttingDown) {
        debug('Server closed');
      }
    });
      
    // Handle server listen errors (like EADDRINUSE)
    serverInstance.on('listening', () => {
      log.info(MESSAGES.SERVER_RUNNING(port));
      emitter.emit('server-started', serverInstance);
      resolve(serverInstance);
    });
    
    // Handle listen errors specifically
    serverInstance.on('error', (error: any) => {
      log.error(MESSAGES.SERVER_ERROR(maskText(error.message, collectSecrets(appConfig)), error.code));
      debug('Server error details:', error);
      
      // For all errors (including EADDRINUSE), tell listeners and reject
      if (!isShuttingDown) {
        emitter.emit('server-error', error);
      }
      reject(error);
    });
    
    const host = appConfig.listener && appConfig.listener.host;
    if (host) {
      serverInstance.listen(port, host);
    } else {
      serverInstance.listen(port);
    }
  } catch (error) {
    reject(error);
  }
}

/**
 * Gracefully shutdown the webhook listener: stops accepting connections and resolves when the server is closed.
 * @public
 * @returns {Promise<void>}
 */
export function shutdown(): Promise<void> {
  return new Promise((resolve) => {
    isShuttingDown = true;
    
    if (server) {
      server.close(() => {
        log.info(MESSAGES.SERVER_SHUTDOWN_COMPLETE);
        resolve();
      });
    } else {
      resolve();
    }
  });
}

/**
 * Get the event emitter for webhook listener events: `server-started` (with the server) and
 * `server-error` (with the error).
 * @public
 * @returns {EventEmitter}
 */
export function getEventEmitter(): EventEmitter {
  return emitter;
}

/**
 * @public
 * @method setConfig
 * @description
 * Sets listener library's configuration. The merged config is validated first; a bad value throws
 * and nothing changes. The new config applies from the next request. A change of port or host needs a new start.
 * @param {ListenerConfig} _config Listener lib config
 */
export const setConfig = (_config) => {
  // validate a merged copy, then merge that copy: the endpoint is normalised the same way as in start
  const candidate = merge({}, appConfig, _config);
  validateConfig(candidate);
  appConfig = merge(appConfig, candidate);
}

/**
 * Get the active configuration (defaults merged with the config given to start and setConfig).
 * The result is a copy. Secrets are masked: a key that looks like a secret (password, token, key,
 * auth, signature, url, headers values) is returned as `[MASKED]`.
 * @public
 * @returns {Object} masked copy of the configuration
 */
export function getConfig() {
  return mask(appConfig, collectSecrets(appConfig));
}

/**
 * Logs a warning for each setting that leaves the listener open. The warnings change nothing.
 * @private
 */
function warnAboutOpenConfig(cfg: any) {
  const l = (cfg && cfg.listener) || {};
  const hasAuth = !!l.basic_auth || (!!l.headers && Object.keys(l.headers).length > 0) || !!l.signature;
  if (!hasAuth) {
    log.warn(MESSAGES.WARN_NO_AUTH);
  }
  if (!l.host) {
    log.warn(MESSAGES.WARN_NO_HOST);
  }
  if (l.signature && !l.signature.timestampHeader) {
    log.warn(MESSAGES.WARN_NO_TIMESTAMP);
  }
}

/**
 * Validates configuration. Throws a TypeError for an empty or wrong-typed secret, two header names that differ only in case,
 * a numeric toleranceSeconds that is not a finite positive number (a string that is not numeric is refused; null or an object becomes 300 with a warning), a bad endpoint or a bad port. Adds a leading "/" to the endpoint.
 * @private
 * @param {object} customConfig JSON object that needs to validate.
 */
function validateConfig(customConfig) {
  if (customConfig && customConfig.listener) {
    // A secret that is configured but empty must never authenticate: refuse to start.
    const plain = (v: any) => typeof v === 'string' || (typeof v === 'number' && !isNaN(v));
    const auth = customConfig.listener.basic_auth;
    if (auth && (!auth.user || !auth.pass || !plain(auth.user) || !plain(auth.pass))) {
      throw new TypeError(MESSAGES.EMPTY_SECRET('listener.basic_auth.user and listener.basic_auth.pass (strings or numbers)'));
    }
    const hdrs = customConfig.listener.headers;
    if (hdrs) {
      // names are matched in lower case: two names that differ only in case could never both match
      const seen: any = {};
      Object.keys(hdrs).forEach((k) => {
        const lower = k.toLowerCase();
        if (Object.prototype.hasOwnProperty.call(seen, lower)) {
          throw new TypeError(MESSAGES.DUPLICATE_HEADER(k));
        }
        seen[lower] = true;
      });
      Object.keys(hdrs).forEach((k) => {
        if (hdrs[k] === undefined || hdrs[k] === null || hdrs[k] === '' || !plain(hdrs[k])) {
          throw new TypeError(MESSAGES.EMPTY_SECRET(`listener.headers.${k}`));
        }
      });
    }
    const sig = customConfig.listener.signature;
    if (sig && (!sig.secret || typeof sig.secret !== 'string')) {
      throw new TypeError(MESSAGES.EMPTY_SECRET('listener.signature.secret'));
    }
    if (sig && sig.toleranceSeconds !== undefined) {
      const tolerance = resolveTolerance(sig.toleranceSeconds);
      if (tolerance.error) {
        throw new TypeError(MESSAGES.INVALID_TOLERANCE(sig.toleranceSeconds));
      }
      if (tolerance.fallback) {
        // not numeric: 300, as in earlier builds
        log.warn(MESSAGES.WARN_TOLERANCE_FALLBACK);
        sig.toleranceSeconds = tolerance.seconds;
      }
    }
    if (customConfig.listener.endpoint) {
      if (typeof customConfig.listener.endpoint === 'string') {
        const reg = /^\//;
        if (!reg.test(customConfig.listener.endpoint)) {
          customConfig.listener.endpoint = '/' + customConfig.listener.endpoint;
        }
      } else {
        throw new TypeError(MESSAGES.INVALID_LISTENER_ENDPOINT);
      }
    }
    if (
      customConfig.listener.port &&
      typeof customConfig.listener.port !== 'number'
    ) {
      throw new TypeError(MESSAGES.INVALID_LISTENER_PORT);
    }
  }
}

export { setLogger };
