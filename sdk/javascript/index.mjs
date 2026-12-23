// The same objects as with `require`, so that `instanceof` works whichever way a program loads the SDK.
import sdk from './index.js';

export const {
  Client, SDKError, NetworkError, IntegrityError, SessionExpiredError, AuthError, RateLimitedError, UpdateRequiredError, MaintenanceError, UpdateError,
} = sdk;
