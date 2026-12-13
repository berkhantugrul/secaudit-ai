import type {
  AuditRequest,
  AuditResponse,
  DemoPreset,
  DemoProjectPreset,
  GuardrailChatRequest,
  GuardrailChatResponse,
  GuardrailPreset,
  HealthResponse,
  HtmlReportRequest,
  Language,
  PatchVerifyRequest,
  PatchVerifyResponse,
  ProjectAuditRequest,
  ProjectAuditResponse,
  ProjectHtmlReportRequest,
  ProviderMeta,
  SummarizeRequest,
  SummarizeResponse,
} from '../types/api';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly reason: string;
  readonly detail?: unknown;

  constructor(status: number, code: string, reason: string, detail?: unknown) {
    super(reason || `HTTP ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.reason = reason;
    this.detail = detail;
  }
}

export class PromptInjectionApiError extends ApiError {
  readonly matched_rules: string[];

  constructor(reason: string, matchedRules: string[], detail?: unknown) {
    super(400, 'PROMPT_INJECTION_BLOCKED', reason, detail);
    this.name = 'PromptInjectionApiError';
    this.matched_rules = matchedRules;
  }
}

interface FastApiErrorDetail {
  error?: string;
  reason?: string;
  matched_rules?: unknown;
}

interface FastApiValidationErrorItem {
  loc?: Array<string | number>;
  msg?: string;
}

function normalizeBaseUrl(baseUrl?: string): string {
  if (!baseUrl) {
    return '';
  }
  return baseUrl.trim().replace(/\/+$/, '');
}

function buildUrl(path: string, baseUrl?: string): string {
  const normalized = normalizeBaseUrl(baseUrl);
  return `${normalized}${path}`;
}

function extractErrorDetails(
  status: number,
  statusText: string,
  payload: unknown,
): { code: string; reason: string; matchedRules?: string[]; detail?: unknown } {
  const fallbackReason = statusText || `HTTP ${status}`;

  if (!payload || typeof payload !== 'object') {
    return { code: `HTTP_${status}`, reason: fallbackReason, detail: payload };
  }

  const record = payload as { detail?: unknown };
  const detail = record.detail;

  if (typeof detail === 'string') {
    return { code: `HTTP_${status}`, reason: detail, detail };
  }

  if (Array.isArray(detail)) {
    const messages = (detail as FastApiValidationErrorItem[])
      .map((item) => {
        const loc = Array.isArray(item.loc) ? item.loc.join('.') : '';
        return loc ? `${loc}: ${item.msg ?? 'invalid value'}` : (item.msg ?? 'invalid value');
      })
      .filter(Boolean);
    return {
      code: 'VALIDATION_ERROR',
      reason: messages.length > 0 ? messages.join('; ') : fallbackReason,
      detail,
    };
  }

  if (detail && typeof detail === 'object') {
    const structured = detail as FastApiErrorDetail;
    const code = typeof structured.error === 'string' ? structured.error : `HTTP_${status}`;
    const reason =
      typeof structured.reason === 'string' && structured.reason.trim().length > 0
        ? structured.reason
        : fallbackReason;
    const matchedRules = Array.isArray(structured.matched_rules)
      ? structured.matched_rules.map((item) => String(item))
      : undefined;
    return { code, reason, matchedRules, detail };
  }

  return { code: `HTTP_${status}`, reason: fallbackReason, detail: payload };
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
  baseUrl?: string,
): Promise<T> {
  const url = buildUrl(path, baseUrl);
  let response: Response;

  try {
    response = await fetch(url, {
      ...options,
      headers: {
        Accept: 'application/json',
        ...(options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers ?? {}),
      },
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    const message = err instanceof Error ? err.message : 'Network request failed';
    throw new ApiError(0, 'NETWORK_ERROR', message);
  }

  let payload: unknown = null;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
  } else {
    try {
      const text = await response.text();
      payload = text ? { detail: text } : null;
    } catch {
      payload = null;
    }
  }

  if (!response.ok) {
    const parsed = extractErrorDetails(response.status, response.statusText, payload);
    if (response.status === 400 && parsed.code === 'PROMPT_INJECTION_BLOCKED') {
      throw new PromptInjectionApiError(
        parsed.reason,
        parsed.matchedRules ?? [],
        parsed.detail,
      );
    }
    throw new ApiError(response.status, parsed.code, parsed.reason, parsed.detail);
  }

  return payload as T;
}

export async function fetchHealth(
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/api/v1/health', { method: 'GET', signal }, baseUrl);
}

export async function fetchProviders(
  lang: Language,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<ProviderMeta[]> {
  const query = new URLSearchParams({ lang }).toString();
  return requestJson<ProviderMeta[]>(
    `/api/v1/providers?${query}`,
    { method: 'GET', signal },
    baseUrl,
  );
}

export async function fetchPresets(
  lang: Language,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<DemoPreset[]> {
  const query = new URLSearchParams({ lang }).toString();
  return requestJson<DemoPreset[]>(
    `/api/v1/presets?${query}`,
    { method: 'GET', signal },
    baseUrl,
  );
}

export async function fetchGuardrailPresets(
  lang: Language,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<GuardrailPreset[]> {
  const query = new URLSearchParams({ lang }).toString();
  return requestJson<GuardrailPreset[]>(
    `/api/v1/guardrails/presets?${query}`,
    { method: 'GET', signal },
    baseUrl,
  );
}

export async function runAudit(
  req: AuditRequest,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<AuditResponse> {
  return requestJson<AuditResponse>(
    '/api/v1/audit',
    {
      method: 'POST',
      body: JSON.stringify(req),
      signal,
    },
    baseUrl,
  );
}

export async function summarizeAudit(
  req: SummarizeRequest,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<SummarizeResponse> {
  return requestJson<SummarizeResponse>(
    '/api/v1/summarize',
    {
      method: 'POST',
      body: JSON.stringify(req),
      signal,
    },
    baseUrl,
  );
}

export async function runGuardrailChat(
  req: GuardrailChatRequest,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<GuardrailChatResponse> {
  return requestJson<GuardrailChatResponse>(
    '/api/v1/guardrails/chat',
    {
      method: 'POST',
      body: JSON.stringify(req),
      signal,
    },
    baseUrl,
  );
}

function buildFallbackReportFilename(sourceFilename?: string): string {
  const raw = (sourceFilename ?? '').trim();
  const base = raw.split(/[\\/]/).pop() ?? '';
  const withoutExt = base.replace(/\.[^.]+$/, '');
  const safeStem = withoutExt
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .replace(/^[._-]+|[._-]+$/g, '');
  return `secaudit_report_${safeStem || 'audit'}.html`;
}

function extractFilenameFromContentDisposition(
  headerValue: string | null,
  fallbackFilename: string,
): string {
  if (!headerValue) {
    return fallbackFilename;
  }

  // RFC 5987 filename*=UTF-8''...
  const starMatch = headerValue.match(/filename\*\s*=\s*(?:UTF-8''|utf-8'')([^;\r\n]+)/i);
  if (starMatch?.[1]) {
    try {
      const decoded = decodeURIComponent(starMatch[1].trim().replace(/^["']|["']$/g, ''));
      const basename = decoded.split(/[\\/]/).pop()?.trim();
      if (basename) {
        return basename;
      }
    } catch {
      // Fall through to standard filename parameter parsing
    }
  }

  // Standard filename="..." or filename=...
  const quotedMatch = headerValue.match(/filename\s*=\s*"([^"\r\n]+)"/i);
  if (quotedMatch?.[1]) {
    const basename = quotedMatch[1].split(/[\\/]/).pop()?.trim();
    if (basename) {
      return basename;
    }
  }

  const unquotedMatch = headerValue.match(/filename\s*=\s*([^;\r\n]+)/i);
  if (unquotedMatch?.[1]) {
    const basename = unquotedMatch[1].trim().replace(/^["']|["']$/g, '').split(/[\\/]/).pop()?.trim();
    if (basename) {
      return basename;
    }
  }

  return fallbackFilename;
}

export async function generateHtmlReport(
  req: HtmlReportRequest,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<{ html: string; filename: string }> {
  const url = buildUrl('/api/v1/report/html', baseUrl);
  let response: Response;

  try {
    response = await fetch(url, {
      method: 'POST',
      signal,
      headers: {
        Accept: 'text/html, application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(req),
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    const message = err instanceof Error ? err.message : 'Network request failed';
    throw new ApiError(0, 'NETWORK_ERROR', message);
  }

  if (!response.ok) {
    let payload: unknown = null;
    const contentType = response.headers.get('content-type') ?? '';
    if (contentType.includes('application/json')) {
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
    } else {
      try {
        const text = await response.text();
        payload = text ? { detail: text } : null;
      } catch {
        payload = null;
      }
    }
    const parsed = extractErrorDetails(response.status, response.statusText, payload);
    throw new ApiError(response.status, parsed.code, parsed.reason, parsed.detail);
  }

  const html = await response.text();
  const fallbackFilename = buildFallbackReportFilename(req.audit.filename);
  const filename = extractFilenameFromContentDisposition(
    response.headers.get('content-disposition'),
    fallbackFilename,
  );

  return { html, filename };
}

export async function fetchDemoProject(
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<DemoProjectPreset> {
  return requestJson<DemoProjectPreset>(
    '/api/v1/presets/demo-project',
    { method: 'GET', signal },
    baseUrl,
  );
}

export async function runProjectAudit(
  req: ProjectAuditRequest,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<ProjectAuditResponse> {
  return requestJson<ProjectAuditResponse>(
    '/api/v1/audit/project',
    {
      method: 'POST',
      body: JSON.stringify(req),
      signal,
    },
    baseUrl,
  );
}

export async function generateProjectHtmlReport(
  req: ProjectHtmlReportRequest,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<{ html: string; filename: string }> {
  const url = buildUrl('/api/v1/report/project/html', baseUrl);
  let response: Response;

  try {
    response = await fetch(url, {
      method: 'POST',
      signal,
      headers: {
        Accept: 'text/html, application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(req),
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    const message = err instanceof Error ? err.message : 'Network request failed';
    throw new ApiError(0, 'NETWORK_ERROR', message);
  }

  if (!response.ok) {
    let payload: unknown = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
    const parsed = extractErrorDetails(response.status, response.statusText, payload);
    throw new ApiError(response.status, parsed.code, parsed.reason, parsed.detail);
  }

  const html = await response.text();
  const fallback = `secaudit_project_${req.project_audit.project_name.replace(/[^a-zA-Z0-9_-]+/g, '_') || 'project'}.html`;
  const filename = extractFilenameFromContentDisposition(
    response.headers.get('content-disposition'),
    fallback,
  );
  return { html, filename };
}

export async function verifyPatch(
  req: PatchVerifyRequest,
  baseUrl?: string,
  signal?: AbortSignal,
): Promise<PatchVerifyResponse> {
  return requestJson<PatchVerifyResponse>(
    '/api/v1/verify-patch',
    {
      method: 'POST',
      body: JSON.stringify(req),
      signal,
    },
    baseUrl,
  );
}
