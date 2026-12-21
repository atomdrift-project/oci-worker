import { handle } from './oci.js';

/** @import { RegistryBindings } from './oci.js' */

// Cloudflare uses the default export to dispatch incoming HTTP requests.
export default {
  /**
   * @param {Request} request Incoming registry request.
   * @param {RegistryBindings} bindings Worker KV, R2 and analytics bindings.
   * @returns {Promise<Response>} Registry response.
   */
  fetch(request, bindings) {
    return handle(request, bindings);
  },
};
