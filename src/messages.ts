/*!
 * contentstack-webhook-listener
 * copyright (c) Contentstack LLC
 * MIT Licensed
 */

'use strict';

/**
 * Centralized messages for the webhook listener.
 * This file contains all log messages, debug messages, and error messages
 * used throughout the application.
 */

export const MESSAGES = {
  // Debug messages for index.ts
  REGISTER_CALLED: 'Register called with object: %O',
  START_CALLED: 'Start called with object: %O',
  STARTING_WITH_CONFIG: (config: string) => `Starting with config: ${config}`,
  
  // Log messages for index.ts
  SERVER_RUNNING: (port: string | number) => `Server is running on port ${port}.`,
  
  // Error messages for index.ts
  INVALID_LISTENER_ENDPOINT: 'Please provide a valid listener endpoint.',
  EMPTY_SECRET: (name: string) => `${name} is configured but empty or not a string or number. Set a value or remove it. An empty secret would never authenticate.`,
  INVALID_LISTENER_PORT: 'Please provide a valid listener port.',
  INVALID_TOLERANCE: (value: any) => `listener.signature.toleranceSeconds must be a finite number greater than 0, got ${JSON.stringify(typeof value === 'number' ? String(value) : value)}. Give seconds as a number, for example 30.`,
  WARN_TOLERANCE_FALLBACK: 'listener.signature.toleranceSeconds is not a number: 300 seconds is used.',
  DUPLICATE_HEADER: (name: string) => `listener.headers has two names that differ only in case ('${name}'). Header names are matched in lower case, so no request could match both. Keep one.`,
  WARN_NO_AUTH: 'Webhook listener has no authentication (no basic_auth, headers or signature): anyone who can reach the port can trigger a sync.',
  WARN_NO_HOST: 'listener.host is not set: the listener accepts connections on every interface, over plain HTTP.',
  WARN_NO_TIMESTAMP: 'listener.signature has no timestampHeader: a captured signed request can be replayed for ever.',
  
  // Log messages for core.ts
  REQUEST_RECEIVED: 'Request received.',
  
  // Debug messages for core.ts
  ONLY_POST_SUPPORTED: 'Only POST requests are supported.',
  REQUEST_INVOKED: (url: string) => `Request invoked: ${url}`,
  URL_AUTH_FAILED: 'URL authentication failed.',
  VALIDATING_BASIC_AUTH: 'Validating basic authentication...',
  BASIC_AUTH_FAILED: 'Basic authentication failed.',
  VALIDATING_CUSTOM_HEADERS: 'Validating custom headers...',
  VALIDATING_HEADERS: 'Validating headers...',
  HEADER_NOT_FOUND: (headerKey: string) => `Header '${headerKey}' was not found in the request.`,
  PARSING_JSON: 'Parsing JSON...',
  EVENT: 'Event',
  EVENT_NOT_DEFINED: (event: string, type: string) => `Event '${event}:${type}' not defined for processing.`,
  DATA_RECEIVED_NOTIFY: 'Data received for [_notify].',
  ERROR_OCCURRED_NOTIFY: 'Error occurred in [_notify].',
  VALUE: 'Value',
  ERROR: 'Error',
  
  // Logger messages
  LOGGER_REGISTRATION_FAILED: 'Failed to register logger.',
  LOGGER_REGISTERED_SUCCESS: 'Logger registered successfully.',
  UNABLE_TO_REGISTER_LOGGER: (name: string, instance: any) => 
    `Unable to register custom logger: '${name}()' does not exist on ${instance}.`,
    
  // Server and connection messages
  SERVER_ERROR: (message: string, code: string) => 
    `Webhook server error: ${message} (${code || 'NO_CODE'})`,
  CLIENT_ERROR: (message: string) => 
    `Webhook client error: ${message}`,
  SERVER_CLOSED: 'Webhook server closed unexpectedly.',
  SERVER_SHUTDOWN_COMPLETE: 'Webhook server shutdown completed.',
};

