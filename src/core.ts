/*!
 * contentstack-webhook-listener
 * copyright (c) Contentstack LLC
 * MIT Licensed
 */

'use strict';

import BasicAuth from 'basic-auth';
import * as bodyParser from 'body-parser';
import { debug as Debug } from 'debug';
import { createServer, STATUS_CODES } from 'http';
import { logger as log } from './logger';
import { MESSAGES } from './messages';
import { checkSignature, collectSecrets, mask, maskText, safeEqual } from './security';


let _config: any = {};
let _notify: any;
// secrets are collected when needed, so a value changed by setConfig is covered
const safeText = (e: any) => {
  let text: string;
  if (e && typeof e === 'object') {
    if (typeof e.stack === 'string') {
      text = e.stack;
    } else if (typeof e.message === 'string') {
      text = e.message;
    } else {
      try { text = JSON.stringify(e); } catch (x) { text = String(e); }
    }
  } else {
    text = String(e);
  }
  return maskText(text, collectSecrets(_config));
};
const debug = Debug('webhook:listener');

// The JSON parser is built once per body limit and kept. The limit is read from the config
// at each request, so a change made by setConfig applies from the next request.
let jsonParser: any;
let jsonParserLimit: any;
const getJsonParser = () => {
  const limit = _config.reqBodyLimit || '1mb';
  if (!jsonParser || jsonParserLimit !== limit) {
    jsonParserLimit = limit;
    jsonParser = bodyParser.json({
      limit,
      // The signature is checked here, before the JSON text is parsed. body-parser has already undone any
      // content-encoding (gzip), so the bytes are the decoded body, not the bytes on the wire.
      verify: (req: any, _res: any, buf: Buffer) => {
        const sigCfg = _config.listener && _config.listener.signature;
        if (!sigCfg) { return; }
        const sigError = checkSignature(sigCfg, req.headers, buf);
        if (sigError) {
          debug('Signature check failed: %s', sigError);
          const err: any = new Error('Invalid signature.');
          err.status = 401;
          err.statusCode = 401;
          throw err;
        }
        req.signatureVerified = true;
      },
    });
  }
  return jsonParser;
};

// Turns an error of the body parser into an answer. A 4xx of the parser is the caller's mistake and is
// answered as such. Anything else is a server error.
const clientStatus = (err: any): number | undefined => {
  const status = err && (err.status || err.statusCode);
  return typeof status === 'number' && status >= 400 && status < 500 ? status : undefined;
};
const reject4xx = (statusCode: number, body: string) =>
  Promise.reject({ body, statusCode, statusMessage: STATUS_CODES[statusCode] || 'Bad Request' });
const isObject = (v: any) => !!v && typeof v === 'object' && !Array.isArray(v);

/**
 * Handle requests with enhanced error handling for socket issues
 * @param {Object} request request object
 * @param {Object} response response object
 */
const requestHandler = (request, response) => {
  // Set up error handling for the request/response cycle
  const handleSocketError = (error) => {
    debug('Socket error in request handler:', error);
    if (!response.headersSent) {
      try {
        response.statusCode = 500;
        response.statusMessage = 'Internal Server Error';
        response.setHeader('Content-Type', 'application/json');
        response.end(JSON.stringify({ error: { message: 'Connection error occurred' } }));
      } catch (writeError) {
        debug('Failed to send error response:', writeError);
      }
    }
  };
  
  // Handle socket hang up and connection reset errors
  request.on('error', handleSocketError);
  response.on('error', handleSocketError);
  
  // Handle client disconnect
  request.on('close', () => {
    debug('Client disconnected during request processing');
  });
  
  log.info(MESSAGES.REQUEST_RECEIVED);
  if (debug.enabled) {
    debug('_config', mask(_config, collectSecrets(_config)));
  }
  // Explicitly remove or override the X-Powered-By header
  response.setHeader('X-Powered-By', ''); 
  return Promise.resolve().then(() => {
    // Should be a POST call.
    if (request.method && request.method !== 'POST') {
      debug(MESSAGES.ONLY_POST_SUPPORTED);
      return Promise.reject({
        body: `Only POST requests are supported.`,
        statusCode: 400,
        statusMessage: 'Not allowed',
      });
    }
  }).then(() => {
    // validate endpoint
    debug(MESSAGES.REQUEST_INVOKED(request.url));
    if (_config && _config.listener && request.url !== _config.listener.endpoint) {
      debug(MESSAGES.URL_AUTH_FAILED);
      return Promise.reject({
        body: `${request.url} not found.`,
        statusCode: 404,
        statusMessage: 'Not Found',
      });
    }
  }).then(() => {
    // verify authorization
      if (_config && _config.listener && _config.listener.basic_auth) {
        debug(MESSAGES.VALIDATING_BASIC_AUTH);
        const creds = BasicAuth(request);
        const userOk = !!creds && safeEqual(creds.name, _config.listener.basic_auth.user);
        const passOk = !!creds && safeEqual(creds.pass, _config.listener.basic_auth.pass);
        if (!userOk || !passOk) {
        debug(MESSAGES.BASIC_AUTH_FAILED);
        return Promise.reject({
          body: 'Invalid Basic auth.',
          statusCode: 401,
          statusMessage: 'Unauthorized',
        });
      }
    }
  }).then(() => {
    // validate custom headers
    debug(MESSAGES.VALIDATING_CUSTOM_HEADERS);
    if (_config && _config.listener) {
      for (const headerKey in _config.listener.headers) {
        debug(MESSAGES.VALIDATING_HEADERS);
        if (!safeEqual(request.headers[headerKey.toLowerCase()], _config.listener.headers[headerKey])) {
          debug(MESSAGES.HEADER_NOT_FOUND(headerKey));
          return Promise.reject({
              body: 'Header key mismatch.',
              statusCode: 417,
              statusMessage: 'Expectation failed',
            });
        }
      } 
    }
  }).then(async () => {
    debug(MESSAGES.PARSING_JSON);
    try {
      const sigCfg = _config.listener && _config.listener.signature;
      // a signature block with an empty secret fails closed instead of turning the check off
      const sigOn = !!sigCfg;
      try {
        await new Promise((resolve, reject) => {
          getJsonParser()(request, response, (err) => {
            if (err) {
              reject(err);
            } else {
              resolve(undefined);
            }
          });
        });
      } catch (parseError) {
        const status = clientStatus(parseError);
        if (status === undefined) {
          throw parseError;
        }
        // a bad body is the caller's mistake: quiet log, 4xx answer
        debug('Request body rejected: %s', parseError && (parseError as any).type);
        return reject4xx(status, status === 401 ? 'Invalid signature.' : 'Request body rejected.');
      }
      // a request the parser skipped (no JSON content type, or no body) was not verified: fail closed
      if (sigOn && !request.signatureVerified) {
        debug('Signature check failed: no signed JSON body');
        return reject4xx(401, 'Invalid signature.');
      }
      const body = request.body;
      if (body === undefined) {
        // body-parser leaves the body unset when the content type is not JSON
        debug('Request body missing or not JSON');
        return reject4xx(415, 'Content type must be application/json.');
      }
      if (!isObject(body)) {
        return reject4xx(400, 'Body must be a JSON object.');
      }
      const type = body.module;
      const event = body.event;
      if (typeof type !== 'string' || typeof event !== 'string') {
        return reject4xx(400, 'Body needs module and event.');
      }
      const actions = _config.listener.actions || {};
      debug(MESSAGES.EVENT, event);
      // validate event:type
      if (
        !Object.prototype.hasOwnProperty.call(actions, type) ||
        !Array.isArray(actions[type]) ||
        actions[type].indexOf(event) === -1
      ) {
        debug(MESSAGES.EVENT_NOT_DEFINED(event, type));
        return Promise.reject({
          body: `${event}:${type} not defined for processing`,
          statusCode: 403,
          statusMessage: 'Forbidden',
        });
      }
      // the shape of the data the event needs
      const content = body.data;
      let shapeOk = isObject(content);
      if (shapeOk && type === 'asset') { shapeOk = isObject(content.asset); }
      if (shapeOk && type === 'entry') { shapeOk = isObject(content.entry) && isObject(content.content_type) && !!content.content_type.uid; }
      if (!shapeOk) {
        return reject4xx(400, 'Body data is missing or malformed.');
      }
      let locale;
      if (type !== 'content_type') {
        locale = body.data.locale;
      }

      const data: any = {};
      switch (type) {
        case 'asset':
          data.data = body.data.asset;
          data.locale = locale;
          data.content_type_uid = '_assets';
          break;
        case 'entry':
          data.locale = locale;
          data.data = body.data.entry;
          data.content_type = body.data.content_type;
          data.content_type_uid = body.data.content_type.uid;
          break;
        default:
          data.content_type = body.data;
          data.content_type_uid = '_content_types';
          break;
      }
      data.event = event;
      if (_config.listener.respondWithErrorStatus !== true) {
        // Default, as before: do not wait, answer 200, log a failure.
        // a notify function that returns no promise is allowed: wrap its result
        Promise.resolve(_notify(data)).then((result) => {
          // the result is not printed: it is not known what it holds
          debug(MESSAGES.DATA_RECEIVED_NOTIFY, result === null ? 'null' : typeof result);
        }).catch((error) => {
          log.error(MESSAGES.ERROR_OCCURRED_NOTIFY, safeText(error));
          debug('Notify function error details:', safeText(error));
        });
      } else {
        // Option on: wait a short time for the engine and answer a failure with 500.
        // A long running sync is not waited for. A locked engine (null) is never a 503:
        // the engine runs again after an unlock, and repeated 5xx disable the webhook.
        const waitMs = typeof _config.listener.notifyWaitMs === 'number' ? _config.listener.notifyWaitMs : 2000;
        try {
          const pending = Promise.resolve(_notify(data));
          const first: any = await Promise.race([
            pending.then((v) => ({ value: v })),
            new Promise((resolve) => setTimeout(() => resolve({ pending: true }), waitMs).unref()),
          ]);
          if (first.pending) {
            pending.catch((error) => log.error(MESSAGES.ERROR_OCCURRED_NOTIFY, safeText(error)));
          } else if (first.value === null) {
            log.warn('Engine is locked, the notification was not processed now.');
          }
        } catch (error) {
          log.error(MESSAGES.ERROR_OCCURRED_NOTIFY, safeText(error));
          return Promise.reject({
            body: 'Notification failed.',
            statusCode: 500,
            statusMessage: 'Internal Error',
          });
        }
      }
      return Promise.resolve({ statusCode: 200, statusMessage: 'OK', body: data });
    } catch (err) {
      // Log the full error internally for debugging
      log.error('Error processing request:', safeText(err));
      
      // Return only safe, generic error message to client
      return Promise.reject({
        body: 'Failed to process request',
        statusCode: 500,
        statusMessage: 'Internal Error',
      });
    }
  }).then((value) => {
    // the answer is logged by status only: the webhook payload can hold content and is never printed
    debug(MESSAGES.VALUE, value.statusCode);
    
    // Check if response is still writable before sending
    if (!response.headersSent && !response.destroyed) {
      try {
        response.setHeader('Content-Type', 'application/json');
        response.statusCode = value.statusCode;
        response.statusMessage = value.statusMessage;
        // the success answer carries the notified data (entry, asset or content type) and nothing else
        const safeBody = {
          data: value.body?.data || value?.body || null
        };

        response.end(JSON.stringify(safeBody));
      } catch (writeError) {
        debug('Failed to send success response:', writeError);
      }
    }
    return;
  }).catch((error) => {
    debug(MESSAGES.ERROR, safeText(error));
    
    // Enhanced error response handling
    if (!response.headersSent && !response.destroyed) {
      try {
        // the client gets the status line only, never a body or an error text
        const safeError = {
          statusCode: error.statusCode || 500,
          statusMessage: error.statusMessage || 'Internal Server Error',
        };
        
        response.setHeader('Content-Type', 'application/json');
        response.statusCode = safeError.statusCode;
        response.statusMessage = safeError.statusMessage;
        response.end();
      } catch (writeError) {
        debug('Failed to send error response:', writeError);
        // Last resort - try to close the connection
        try {
          response.destroy();
        } catch (destroyError) {
          debug('Failed to destroy response:', destroyError);
        }
      }
    }
    return;
  });
};

/**
 * Creates the HTTP server of the webhook listener. It does not call listen.
 *
 * The request handler answers: 400 for a non-POST request, a body that is not a JSON object, bad JSON or
 * missing data; 404 for another URL; 401 for failed basic auth or signature; 413 for a body over the limit;
 * 415 for a content type that is not JSON; 417 for a custom header mismatch; 403 for an event that is not in
 * `listener.actions`; 200 when the notification was accepted. A failed notification is answered 200 unless
 * `listener.respondWithErrorStatus` is true (then 500).
 *
 * @param {Object} config listener config (see the README table): `listener.endpoint`, `listener.basic_auth`,
 *   `listener.headers`, `listener.signature`, `listener.actions`, `listener.respondWithErrorStatus`,
 *   `listener.notifyWaitMs` and, at the top level, `reqBodyLimit`
 * @param {Function} notify called with the event data; returns a promise (null means the engine is locked)
 * @returns {http.Server} the server, not listening yet
 */
export function createListener(config, notify) {
  if (!config) { throw new Error('Please provide configurations.'); }
  if (!notify) { throw new Error('Please provide notify function.'); }

  _config = config;
  _notify = notify;

  return createServer(requestHandler);
}
