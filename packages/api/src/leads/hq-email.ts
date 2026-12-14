/**
 * The address shape HQ's inbound lead endpoint accepts (same character class and a letters-only
 * top-level domain of at least two letters). An address that passes the API's own check but not
 * this one would be answered 422 by HQ forever, so POST /lead applies both.
 */
const HQ_EMAIL = /^[^\s@<>()[\],;:\\"]+@[^\s@<>()[\],;:\\"]+\.[A-Za-z]{2,}$/;

export function hqAcceptsEmail(address: string): boolean {
  return HQ_EMAIL.test(address);
}
