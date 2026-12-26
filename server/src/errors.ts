export type ErrorKind =
  | "bad_request" | "unauthenticated" | "forbidden" | "not_found" | "conflict"
  | "fw_unreachable" | "fw_tls" | "fw_auth" | "fw_forbidden" | "fw_package_missing" | "fw_rejected" | "fw_error";

const HTTP: Record<ErrorKind, number> = {
  bad_request: 400, unauthenticated: 401, forbidden: 403, not_found: 404, conflict: 409,
  fw_unreachable: 502, fw_tls: 502, fw_auth: 502, fw_forbidden: 502, fw_package_missing: 502, fw_rejected: 422, fw_error: 502,
};

/** An error whose message is written for the administrator and safe to show. */
export class AppError extends Error {
  constructor(readonly kind: ErrorKind, message: string) { super(message); }
  get status() { return HTTP[this.kind]; }
}
