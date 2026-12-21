/*!
* contentstack-webhook-listener
* copyright (c) Contentstack LLC
* MIT Licensed
*/

'use strict';

/**
 * Defaults, merged under the config given to `start`. Authentication is not on by default:
 * set `listener.basic_auth`, `listener.headers` or `listener.signature`. See the README.
 */
export const defaultConfig = {
  listener: {
    port: 5000,
    endpoint: '/notify',
    actions: {
      entry: [
        'delete',
        'publish',
        'unpublish',
      ],
      asset: [
        'delete',
        'publish',
        'unpublish',
      ],
      asset_folder: [
        'delete',
      ],
      content_type: [
        'delete',
      ],
    },
    // Not used by this version (the reconnection code was dead and is removed). Kept so a config that
    // sets these values stays valid.
    reconnection: {
      enabled: true,
      maxAttempts: 5,
      initialDelay: 5000, // 5 seconds
      maxDelay: 60000,    // 60 seconds
    },
  },
};
