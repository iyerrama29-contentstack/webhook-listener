[![Contentstack](https://www.contentstack.com/docs/static/images/contentstack.png)](https://www.contentstack.com/)

Contentstack is a headless CMS with an API-first approach. It is a CMS that developers can use to build powerful cross-platform applications in their favorite languages. Build your application frontend, and Contentstack will take care of the rest. [Read More](https://www.contentstack.com/). 


## Contentstack Webhook Listener

Contentstack DataSync lets you sync your Contentstack data with your database, enabling you to save data locally and serve content directly from your database. It is a combination of four powerful modules that is [DataSync Webhook Listener](https://github.com/contentstack/webhook-listener), [DataSync Manager](https://github.com/contentstack/datasync-manager), [DataSync Asset Store Filesystem](https://github.com/contentstack/datasync-asset-store-filesystem), DataSync Content Store — [Filesystem](https://github.com/contentstack/datasync-content-store-filesystem) and [MongoDB](https://github.com/contentstack/datasync-content-store-mongodb).

The Contentstack Webhook Listener is an HTTP web server used to notify the module when a webhook is triggered. As soon as the webhook is triggered, the data synchronization process begins by notifying the specific module, that is, DataSync Manager.

## Prerequisite

Node.js 20+


## Usage

```js
import * as listener from '@contentstack/webhook-listener';

// Function which will get called when webhook triggered
const notify = (data) => {
  return Promise.resolve();
};

listener.register(notify);

// Start listener
listener.start({
  listener: {
    endpoint: '/register',
    host: '127.0.0.1',
    basic_auth: {
      user: '<basic-auth-user>',
      pass: '<basic-auth-password>',
    },
  },
});
```

**NOTE**: Configure Contentstack webhook with public url of this webhook listener server.
Read more about Contentstack webhooks [here](https://www.contentstack.com/docs/guide/webhooks).

## Security: what is on by default and what is opt-in

A listener started with no options is open. Nothing below is on unless you set it.

| Protection | On by default? | How to turn it on |
| :--- | :--- | :--- |
| Authentication (any caller who can reach the port starts a sync without it) | No | `listener.basic_auth`, `listener.headers` or `listener.signature`. `start` logs a warning when none is set. |
| Bind to one address | No (all interfaces) | `listener.host`, for example `127.0.0.1`. `start` logs a warning when it is not set. |
| TLS | No, the listener speaks plain HTTP only | Terminate TLS in a proxy or load balancer in front of it. |
| Replay protection for signed requests | No | `listener.signature.timestampHeader`. Without it a captured signed request is valid for ever. `start` logs a warning. |
| A failed notification is answered with an error status | No, the answer is 200 | `listener.respondWithErrorStatus: true`. See the warning below. |

Always on, because they cannot break a working setup:

- Secrets are masked in logs and debug output (by key name and by value, including the base64 form of the basic auth
  pair, the URL-encoded form and the JSON-escaped form). The webhook payload is never printed.
- Basic auth, custom headers and the signature are compared in constant time. An empty secret never authenticates.
- A malformed request is answered 4xx and logged quietly: 400 (not POST, bad JSON, a body that is not an object, missing
  `module`, `event` or `data`), 413 (body over the limit), 415 (content type is not JSON).
- Header names in `listener.headers` are matched in lower case, so `X-Hook-Secret` and `x-hook-secret` are the same.
- With a signature set, the signature is verified before the JSON text is parsed. It covers the body after
  `content-encoding` (for example gzip) is undone, not the bytes on the wire. Contentstack does not compress webhooks.
- Two `listener.headers` names that differ only in case (`X-Secret` and `x-secret`) make `start` and `setConfig` throw:
  names are matched in lower case, so no request could match both.
- A header name is changed with a restart, not with `setConfig`. `setConfig` merges into the running config, so it cannot
  remove the old spelling, and a new spelling that differs only in case throws.

## Configuration

| Property       | DataType     | Default |Description |
| :------------- | :---------- | :---------- | :---------- |
|  listener.port | number      | 5000| **Optional.** A port for starting the webhook listener. The `PORT` environment variable wins when set. |
|  listener.endpoint | string      |  /notify| **Optional.** The URL where the webhook should be triggered. A missing leading `/` is added. |
|  listener.host | string      | all interfaces | **Optional.** Address to bind to, for example `127.0.0.1`. When not set the server listens on all interfaces. |
|  listener.basic_auth.user | string      | -| **Optional.** Basic auth username. |
|  listener.basic_auth.pass | string      |  -| **Optional.** Basic auth password. |
|  listener.headers | object      | -| **Optional.** Headers a request must carry, as `{ 'name': 'value' }`. Values are strings or numbers. A mismatch is answered 417. Names are matched in lower case. |
|  listener.actions | object      | see below | **Optional.** Events to process per module, as `{ entry: ['publish'] }`. Default: `entry`, `asset`: delete, publish, unpublish; `asset_folder`, `content_type`: delete. An event that is not listed is answered 403. The config is merged with the defaults by array position, so a shorter list does not remove a default event (`['publish']` gives `publish, publish, unpublish`). To limit events, check them in your notify function. |
|  listener.respondWithErrorStatus | boolean | false | **Optional.** Off: the answer is sent at once and is 200 even if the sync engine fails (the failure is only logged). On: the listener waits up to `notifyWaitMs` for the engine and answers 500 when it fails. See the warning below. |
|  listener.notifyWaitMs | number      | 2000 | **Optional.** Only used when `respondWithErrorStatus` is on. How long to wait for the engine. A sync that is still running after this time is answered 200. `0` is not "off": a failure that is already known is still answered 500. |
|  listener.signature.secret | string      | - | **Optional.** Turns on the shared secret HMAC check. If `listener.signature` is set with an empty secret, the listener refuses to start. |
|  listener.signature.header | string      | x-webhook-signature | Header that carries the signature. |
|  listener.signature.algorithm | string      | sha256 | Any algorithm supported by Node `crypto.createHmac`. |
|  listener.signature.encoding | string      | hex | `hex` or `base64`. |
|  listener.signature.timestampHeader | string      | - | **Optional.** Header with a timestamp. When set the signed text is `<timestamp>.<raw body>` and a timestamp older than `toleranceSeconds` is rejected. **This is the only replay protection.** Without it a captured signed request can be sent again at any time. |
|  listener.signature.toleranceSeconds | number      | 300 | Used with `timestampHeader`. A number, or a string that holds a number, must be finite and above 0: `Infinity`, `0` and negative numbers make `start` and `setConfig` throw. A string that is not numeric, such as `'30s'`, makes `start` and `setConfig` throw with the value in the message. `null` or an object is read as 300 and logged as a warning. |
|  reqBodyLimit | string or number | 1mb | **Optional.** Largest request body. This key is at the top level, not under `listener`. A larger body is answered 413. |
|  listener.reconnection | object      | see `src/defaults.ts` | Not used by this version. It is kept so that an existing config stays valid. |

### Payload fields

A body that is not a JSON object, or has no `module` and `event`, is answered 400. `data` must be an object. For
`module: "asset"` it must hold `data.asset` (an object). For `module: "entry"` it must hold `data.entry` and
`data.content_type.uid`. A body without these fields is answered 400 and no sync starts. Earlier versions accepted
an asset event without `data.asset` as a plain sync trigger, and crashed on a missing entry. Real Contentstack
webhook payloads carry these fields. A custom sender that only wants to trigger a sync must send them too.

### Warning: error statuses and webhook health

Contentstack treats any answer that is not 2xx as a failure, retries, and disables the webhook after repeated
5xx answers (reported as 10 in a row, from the Contentstack product wiki, not checked against the webhook
service). A disabled webhook must be turned on again by hand, and nothing reaches the listener until then.

That is why `respondWithErrorStatus` is **off by default**, and the default will stay off so that an upgrade does not
change what an existing setup answers. With it off, a failed notification is answered 200: Contentstack does not retry,
and the change waits for the next webhook for that item. The failure is written to the log with its masked stack.
If you turn the option on, a failed notification is answered 500, Contentstack retries, and you must watch the webhook
state in Contentstack. A locked engine is never answered 503: the engine runs again after it unlocks.

### Secrets and validation

An empty configured secret never authenticates. Header and basic auth values must be strings or numbers (not NaN), and
`signature.secret` must be a string. A `signature` block with an empty secret fails closed (401), and `setConfig`
refuses such a config. `basic_auth` with an empty user or password, a `headers` entry with an empty value, or an empty
`signature.secret` makes `start` fail with a message.

Masking by value applies to secrets of 6 characters or more; shorter values are masked by key name only, and the basic
auth user name is never masked by value.

### Transport security

The listener speaks plain HTTP only. It does not do TLS. Terminate TLS in front of it (a load balancer,
an ingress or a reverse proxy) and set `listener.host` to `127.0.0.1` or a private address when the proxy
runs on the same host.

### Webhook signature check (optional)

This is a generic shared secret HMAC over the request body (after any `content-encoding` is undone), with a configurable header name and
algorithm. It is not verified against the Contentstack webhook signature scheme. Use it when a proxy in
front of the listener adds a signature, or after you have checked how your webhook sender signs requests.
The signature may be given in upper or lower case hex, with or without an `<algorithm>=` prefix. Set
`timestampHeader` to limit replay (see the table).

### API

| Function | Description |
| :--- | :--- |
| `register(fn)` | Sets the function called with the event data. Call it before `start`. Throws if `fn` is not a function. It may return a promise or a plain value. |
| `start(config, logger?)` | Starts the listener. Resolves with the `http.Server`. Rejects on a bad config, when no function was registered, or on a listen error. |
| `setConfig(config)` | Merges a config into the active one. The merged result is validated first; a bad value throws and nothing changes. A new port or host needs a new `start`. |
| `getConfig()` | Returns a copy of the active config with secrets masked. |
| `shutdown()` | Closes the server. |
| `getEventEmitter()` | Emitter for `server-started` and `server-error`. |
| `setLogger(logger)` | Sets a logger with `info`, `warn`, `log`, `error` and `debug` methods. |


### Further Reading

- [Getting started with Contentstack DataSync](https://www.contentstack.com/docs/guide/synchronization/contentstack-datasync)
- [Contentstack DataSync](https://www.contentstack.com/docs/guide/synchronization/contentstack-datasync/configuration-files-for-contentstack-datasync) doc lists the configuration for different modules


### Support and Feature requests
If you have any issues working with the library, please file an issue here at Github.

You can send us an e-mail if you have any support or feature requests. Our support team is available 24/7 on the intercom. You can always get in touch and give us an opportunity to serve you better!


### License
This repository is published under the [MIT license](LICENSE).
