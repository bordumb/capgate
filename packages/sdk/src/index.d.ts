export const SDK_PROTOCOL_V1: "capgate-connector-sdk/v1";

export type ConnectorOutcome =
  | { status: "succeeded"; data?: unknown }
  | { status: "no_effect"; reason?: string }
  | { status: "uncertain"; reason?: string }
  | { status: "conflict"; reason?: string };

export interface HttpJsonRequest {
  origin: string;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  headers?: Record<string, string>;
  body?: unknown;
  caPem?: string;
  timeoutMs?: number;
}

export interface HttpJsonResponse {
  status: number;
  json: unknown;
  raw: string;
}

/** Like `HttpJsonRequest`, but sets no content type for you. */
export type HttpTextRequest = HttpJsonRequest;

export interface HttpTextResponse {
  status: number;
  text: string;
}

export interface ConnectorHttpClient {
  request(req: HttpTextRequest): Promise<HttpTextResponse>;
  requestJson(req: HttpJsonRequest): Promise<HttpJsonResponse>;
}

export interface ConnectorContext {
  readonly operation: string;
  readonly resource: string;
  readonly fields: Readonly<Record<string, string | number>>;
  readonly key: string;
  readonly credentials: Readonly<Record<string, string>>;
  readonly timeoutMs: number;
  readonly http: ConnectorHttpClient;
}

export interface OperationHandlers {
  send(ctx: ConnectorContext): Promise<ConnectorOutcome>;
  find(ctx: ConnectorContext): Promise<ConnectorOutcome>;
}

export function succeeded(data?: unknown): ConnectorOutcome;
export function noEffect(reason?: string): ConnectorOutcome;
export function uncertain(reason?: string): ConnectorOutcome;
export function conflict(reason?: string): ConnectorOutcome;
export function dispatchRequest(
  handlers: Record<string, OperationHandlers>,
  req: Record<string, unknown>,
): Promise<ConnectorOutcome>;
export function connector(handlers: Record<string, OperationHandlers>): void;
