import {
  OAuthProvider,
  OAuthError,
  type ConsentDescription,
  type OAuthHelpers,
} from "@cloudflare/workers-oauth-provider";
import {
  McpServer,
  WebStandardStreamableHTTPServerTransport,
} from "@modelcontextprotocol/server";
import { z } from "zod";

interface Env {
  OAUTH_KV: KVNamespace;
  OAUTH_PROVIDER: OAuthHelpers;
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
  ALLOWED_EMAILS: string;
  MCP_SERVER_URL?: string;
  ALLOW_WRITES?: string;
}

interface UserProps {
  email: string;
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
}

interface HealthGoals {
  dailySteps?: number;
  weeklyWorkouts?: number;
  dailySleepHours?: number;
  dailyActiveZoneMinutes?: number;
  dailyCaloriesKcal?: number;
  dailyProteinGrams?: number;
  dailyWaterMl?: number;
  targetWeightKg?: number;
  updatedAt?: string;
}

type EditableLogType =
  | "exercise"
  | "sleep"
  | "nutrition-log"
  | "hydration-log"
  | "weight"
  | "body-fat";

const GOOGLE_HEALTH_BASE = "https://health.googleapis.com/v4/users/me";

const GOOGLE_SCOPES = [
  "openid",
  "https://www.googleapis.com/auth/userinfo.email",
  "https://www.googleapis.com/auth/googlehealth.activity_and_fitness.readonly",
  "https://www.googleapis.com/auth/googlehealth.activity_and_fitness.writeonly",
  "https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.readonly",
  "https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.writeonly",
  "https://www.googleapis.com/auth/googlehealth.sleep.readonly",
  "https://www.googleapis.com/auth/googlehealth.sleep.writeonly",
  "https://www.googleapis.com/auth/googlehealth.nutrition.readonly",
  "https://www.googleapis.com/auth/googlehealth.nutrition.writeonly",
  "https://www.googleapis.com/auth/googlehealth.profile.readonly",
  "https://www.googleapis.com/auth/googlehealth.profile.writeonly",
  "https://www.googleapis.com/auth/googlehealth.settings.readonly",
  "https://www.googleapis.com/auth/googlehealth.settings.writeonly",
  "https://www.googleapis.com/auth/googlehealth.location.readonly",
  "https://www.googleapis.com/auth/googlehealth.ecg.readonly",
  "https://www.googleapis.com/auth/googlehealth.irn.readonly",
  "https://www.googleapis.com/auth/googlehealth.logged_symptoms.writeonly",
  "https://www.googleapis.com/auth/googlehealth.mindfulness.writeonly",
  "https://www.googleapis.com/auth/googlehealth.reproductive_health.writeonly",
];

const SHORT_ROLLUP_TYPES = new Set([
  "calories-in-heart-rate-zone",
  "heart-rate",
  "active-minutes",
  "total-calories",
]);

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

const APPEND_WRITE_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
};

const DESTRUCTIVE_UPDATE_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: true,
  openWorldHint: false,
};

const escapeHtml = (value: string): string =>
  value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

function parseYmd(ymd: string): Date {
  const [y, m, d] = ymd.split("-").map(Number);
  return new Date(Date.UTC(y, m - 1, d));
}

function formatYmd(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function addDays(date: Date, days: number): Date {
  return new Date(date.getTime() + days * 24 * 60 * 60 * 1000);
}

function toCivilDateTime(date: Date) {
  return {
    date: {
      year: date.getUTCFullYear(),
      month: date.getUTCMonth() + 1,
      day: date.getUTCDate(),
    },
    time: { hours: 0, minutes: 0, seconds: 0 },
  };
}

function civilDateToYmd(civil?: { date?: { year?: number; month?: number; day?: number } }): string | null {
  const d = civil?.date;
  if (!d?.year || !d?.month || !d?.day) return null;
  return `${String(d.year).padStart(4, "0")}-${String(d.month).padStart(2, "0")}-${String(d.day).padStart(2, "0")}`;
}

function writesDisabledResponse(env: Env) {
  if ((env.ALLOW_WRITES ?? "true").trim().toLowerCase() === "false") {
    return {
      content: [
        {
          type: "text" as const,
          text: JSON.stringify({
            error: "Writes are disabled (ALLOW_WRITES=false in Cloudflare Worker settings).",
          }),
        },
      ],
    };
  }
  return null;
}

function extractSafeDataPointId(raw: string, expectedType: EditableLogType): string | null {
  const trimmed = raw.trim();
  const fullMatch = trimmed.match(
    /^users\/[^/]+\/dataTypes\/([a-z-]+)\/dataPoints\/([A-Za-z0-9._-]+)$/,
  );
  if (fullMatch) {
    return fullMatch[1] === expectedType ? fullMatch[2] : null;
  }
  if (/^[A-Za-z0-9._-]+$/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

function renderConsentPage(details: ConsentDescription, handle: string): string {
  const clientName = escapeHtml(details.clientName);
  const redirectHost = escapeHtml(details.redirectHost);
  const originLine = details.clientDomain
    ? `Published by <strong>${escapeHtml(details.clientDomain)}</strong>.`
    : "This app registered itself dynamically; verify its name before continuing.";
  const loopbackNote = details.redirectIsLoopback
    ? "<p><strong>Local app:</strong> Access will be sent to an app on your own device.</p>"
    : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize ${clientName}</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 460px; margin: 40px auto; padding: 0 16px; line-height: 1.5; }
    .card { border: 1px solid #ddd; border-radius: 12px; padding: 20px; }
    .actions { display: flex; gap: 12px; margin-top: 20px; }
    button { flex: 1; padding: 12px; border-radius: 8px; border: 0; font-size: 15px; cursor: pointer; }
    .allow { background: #0b57d0; color: #fff; }
    .deny { background: #eee; color: #222; }
  </style>
</head>
<body>
  <div class="card">
    <h2>Authorize ${clientName}?</h2>
    <p>${originLine}</p>
    <p>Access tokens will be sent to <code>${redirectHost}</code>.</p>
    ${loopbackNote}
    <p>Next, you will sign in with Google to grant Google Health API access.</p>
    <form method="POST" action="/authorize">
      <input type="hidden" name="handle" value="${escapeHtml(handle)}" />
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny">Deny</button>
        <button class="allow" type="submit" name="decision" value="approve">Continue to Google</button>
      </div>
    </form>
  </div>
</body>
</html>`;
}

async function healthFetch(
  accessToken: string,
  path: string,
  init?: RequestInit,
): Promise<Record<string, unknown>> {
  const resp = await fetch(`${GOOGLE_HEALTH_BASE}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });
  const text = await resp.text();
  let parsed: Record<string, unknown>;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    parsed = { raw: text };
  }
  if (!resp.ok) {
    return { error: resp.status, details: parsed };
  }
  return parsed;
}

async function fetchDailyRollupChunked(
  accessToken: string,
  dataType: string,
  startDateStr: string,
  endDateStr: string,
  dataSourceFamily = "all-sources",
): Promise<{ dataPoints: Record<string, unknown>[]; chunksFetched: number; errors: unknown[] }> {
  const maxSpanDays = SHORT_ROLLUP_TYPES.has(dataType) ? 14 : 90;
  const start = parseYmd(startDateStr);
  const endExclusive = addDays(parseYmd(endDateStr), 1);

  const chunks: Array<{ chunkStart: Date; chunkEnd: Date }> = [];
  let cursor = start;
  while (cursor < endExclusive) {
    const next = addDays(cursor, maxSpanDays);
    const chunkEnd = next < endExclusive ? next : endExclusive;
    chunks.push({ chunkStart: cursor, chunkEnd });
    cursor = chunkEnd;
  }

  const dataPoints: Record<string, unknown>[] = [];
  const errors: unknown[] = [];

  for (const { chunkStart, chunkEnd } of chunks) {
    const body = {
      range: {
        start: toCivilDateTime(chunkStart),
        end: toCivilDateTime(chunkEnd),
      },
      windowSizeDays: 1,
      pageSize: maxSpanDays,
      dataSourceFamily: `users/me/dataSourceFamilies/${dataSourceFamily}`,
    };

    const res = await healthFetch(
      accessToken,
      `/dataTypes/${encodeURIComponent(dataType)}/dataPoints:dailyRollUp`,
      { method: "POST", body: JSON.stringify(body) },
    );

    if (res.error) {
      errors.push({ chunkStart: formatYmd(chunkStart), chunkEnd: formatYmd(chunkEnd), ...res });
    } else if (Array.isArray(res.rollupDataPoints)) {
      dataPoints.push(...(res.rollupDataPoints as Record<string, unknown>[]));
    }
  }

  return { dataPoints, chunksFetched: chunks.length, errors };
}

async function fetchReconcilePaginated(
  accessToken: string,
  dataType: string,
  filter: string,
  pageSize = 200,
  maxPages = 5,
): Promise<{ dataPoints: Record<string, unknown>[]; truncated: boolean; error?: unknown }> {
  const effectivePageSize =
    dataType === "sleep" || dataType === "exercise" ? Math.min(page
