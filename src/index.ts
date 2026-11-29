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

function subtractMonthsUtc(date: Date, months: number): Date {
  const d = new Date(date.getTime());
  d.setUTCMonth(d.getUTCMonth() - months);
  return addDays(d, 1);
}

function resolveEndTimeIso(
  startTime: string,
  endTime: string | undefined,
  fallbackDurationMs: number,
): { endTimeIso: string } | { error: string } {
  const startMs = Date.parse(startTime);
  if (Number.isNaN(startMs)) {
    return { error: "Invalid startTime timestamp." };
  }

  if (endTime !== undefined) {
    const endMs = Date.parse(endTime);
    if (Number.isNaN(endMs)) {
      return { error: "Invalid endTime timestamp." };
    }
    if (endMs <= startMs) {
      return { error: "endTime must be strictly later than startTime." };
    }
    return { endTimeIso: new Date(endMs).toISOString() };
  }

  return { endTimeIso: new Date(startMs + fallbackDurationMs).toISOString() };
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

async function getValidGoogleAccessToken(props: UserProps, env: Env): Promise<string> {
  const bufferMs = 60_000;
  if (props.accessToken && Date.now() + bufferMs < props.expiresAt) {
    return props.accessToken;
  }

  if (!props.refreshToken) {
    return props.accessToken;
  }

  const tokenResp = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      refresh_token: props.refreshToken,
      grant_type: "refresh_token",
    }),
  });

  if (!tokenResp.ok) {
    return props.accessToken;
  }

  const refreshed = (await tokenResp.json()) as {
    access_token?: string;
    expires_in?: number;
  };

  if (refreshed.access_token) {
    props.accessToken = refreshed.access_token;
    props.expiresAt = Date.now() + (refreshed.expires_in ?? 3600) * 1000;
  }

  return props.accessToken;
}

async function healthFetch(
  props: UserProps,
  env: Env,
  path: string,
  init?: RequestInit,
): Promise<Record<string, unknown>> {
  const accessToken = await getValidGoogleAccessToken(props, env);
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
  props: UserProps,
  env: Env,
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
      props,
      env,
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
  props: UserProps,
  env: Env,
  dataType: string,
  filter: string,
  pageSize = 200,
  maxPages = 5,
): Promise<{ dataPoints: Record<string, unknown>[]; truncated: boolean; error?: unknown }> {
  const effectivePageSize =
    dataType === "sleep" || dataType === "exercise" ? Math.min(pageSize, 25) : pageSize;
  const dataPoints: Record<string, unknown>[] = [];
  let pageToken: string | undefined;
  let pages = 0;

  while (pages < maxPages) {
    const params = new URLSearchParams({ pageSize: String(effectivePageSize) });
    if (filter) params.set("filter", filter);
    if (pageToken) params.set("pageToken", pageToken);

    const res = await healthFetch(
      props,
      env,
      `/dataTypes/${encodeURIComponent(dataType)}/dataPoints:reconcile?${params.toString()}`,
    );

    if (res.error) {
      return { dataPoints, truncated: false, error: res };
    }

    if (Array.isArray(res.dataPoints)) {
      dataPoints.push(...(res.dataPoints as Record<string, unknown>[]));
    }

    pageToken = typeof res.nextPageToken === "string" ? res.nextPageToken : undefined;
    pages += 1;
    if (!pageToken) break;
  }

  return { dataPoints, truncated: Boolean(pageToken) };
}

function summarizeDailyMetric(
  dailyMap: Map<string, number>,
  target: number,
  allDates: string[],
) {
  let trackedDays = 0;
  let hitDays = 0;
  let currentStreak = 0;
  let longestStreak = 0;
  let sum = 0;

  const monthly = new Map<string, { tracked: number; hit: number; sum: number }>();

  for (const ymd of allDates) {
    const month = ymd.slice(0, 7);
    if (!monthly.has(month)) monthly.set(month, { tracked: 0, hit: 0, sum: 0 });
    const mStats = monthly.get(month)!;

    if (dailyMap.has(ymd)) {
      const val = dailyMap.get(ymd)!;
      trackedDays += 1;
      sum += val;
      mStats.tracked += 1;
      mStats.sum += val;

      if (val >= target) {
        hitDays += 1;
        mStats.hit += 1;
        currentStreak += 1;
        if (currentStreak > longestStreak) longestStreak = currentStreak;
      } else {
        currentStreak = 0;
      }
    } else {
      currentStreak = 0;
    }
  }

  return {
    target,
    totalCalendarDays: allDates.length,
    trackedDays,
    missingUnwornDays: allDates.length - trackedDays,
    hitDays,
    hitRatePct: trackedDays > 0 ? Number(((hitDays / trackedDays) * 100).toFixed(1)) : 0,
    averageOnTrackedDays: trackedDays > 0 ? Number((sum / trackedDays).toFixed(1)) : 0,
    longestStreakDays: longestStreak,
    currentStreakDays: currentStreak,
    byMonth: Array.from(monthly.entries()).map(([month, s]) => ({
      month,
      trackedDays: s.tracked,
      hitDays: s.hit,
      hitRatePct: s.tracked > 0 ? Number(((s.hit / s.tracked) * 100).toFixed(1)) : 0,
      avg: s.tracked > 0 ? Number((s.sum / s.tracked).toFixed(1)) : 0,
    })),
  };
}

function createHealthMcpServer(props: UserProps, env: Env): McpServer {
  const server = new McpServer({
    name: "my-health-mcp",
    version: "2.1.1",
  });

  const goalsKey = `goals:${props.email}`;

  // 1. Custom Goals in Cloudflare KV
  server.registerTool(
    "set_health_goals",
    {
      description:
        "Save or update personal health and fitness goals in Cloudflare KV (since Google Health API does not expose goal targets).",
      inputSchema: {
        dailySteps: z.number().int().positive().optional().describe("Daily step target (e.g. 10000)."),
        weeklyWorkouts: z.number().int().positive().optional().describe("Workouts per week target (e.g. 4)."),
        dailySleepHours: z.number().positive().optional().describe("Nightly sleep target in hours (e.g. 7.5)."),
        dailyActiveZoneMinutes: z.number().int().positive().optional().describe("Daily active zone minutes target (e.g. 30)."),
        dailyCaloriesKcal: z.number().positive().optional().describe("Daily calorie intake target in kcal."),
        dailyProteinGrams: z.number().positive().optional().describe("Daily protein intake target in grams."),
        dailyWaterMl: z.number().positive().optional().describe("Daily hydration target in milliliters (e.g. 3000)."),
        targetWeightKg: z.number().positive().optional().describe("Target body weight in kg."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async (updates) => {
      const existingRaw = await env.OAUTH_KV.get(goalsKey);
      const existing: HealthGoals = existingRaw ? (JSON.parse(existingRaw) as HealthGoals) : {};
      const merged: HealthGoals = {
        ...existing,
        ...Object.fromEntries(Object.entries(updates).filter(([, v]) => v !== undefined)),
        updatedAt: new Date().toISOString(),
      };
      await env.OAUTH_KV.put(goalsKey, JSON.stringify(merged));
      return {
        content: [{ type: "text", text: JSON.stringify({ saved: true, goals: merged }, null, 2) }],
      };
    },
  );

  server.registerTool(
    "get_health_goals",
    {
      description: "Retrieve your saved personal health goals from Cloudflare KV.",
      inputSchema: {},
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async () => {
      const raw = await env.OAUTH_KV.get(goalsKey);
      const goals = raw ? JSON.parse(raw) : null;
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              goals ? { goals } : { goals: null, note: "No goals saved yet. Use set_health_goals to configure them." },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  // 2. 12+ Month Chunked Goal Adherence Summary
  server.registerTool(
    "get_goal_adherence",
    {
      description:
        "Analyze how well you stuck to your saved health goals over 1 to 24 months (automatically chunks Google Health API dailyRollUp calls and separates missing/unworn days from missed days).",
      inputSchema: {
        months: z.number().int().min(1).max(24).default(6).describe("Lookback window in months (1 to 24)."),
        endDate: z.string().optional().describe("End date YYYY-MM-DD (defaults to today UTC)."),
        metrics: z
          .array(z.enum(["steps", "active_zone_minutes", "workouts", "sleep"]))
          .default(["steps", "active_zone_minutes", "workouts"])
          .describe("Which goal metrics to evaluate (keep to 2-3 metrics for 12+ months to stay fast)."),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ months, endDate, metrics }) => {
      const rawGoals = await env.OAUTH_KV.get(goalsKey);
      const goals: HealthGoals = rawGoals ? (JSON.parse(rawGoals) as HealthGoals) : {};

      const endDt = endDate ? parseYmd(endDate) : parseYmd(formatYmd(new Date()));
      const startDt = subtractMonthsUtc(endDt, months);
      const startStr = formatYmd(startDt);
      const endStr = formatYmd(endDt);

      const allDates: string[] = [];
      for (let d = startDt; d <= endDt; d = addDays(d, 1)) {
        allDates.push(formatYmd(d));
      }

      const report: Record<string, unknown> = {
        window: { startDate: startStr, endDate: endStr, months, totalDays: allDates.length },
        savedGoals: goals,
        adherence: {},
      };
      const adherence: Record<string, unknown> = {};

      if (metrics.includes("steps")) {
        const res = await fetchDailyRollupChunked(props, env, "steps", startStr, endStr);
        const daily = new Map<string, number>();
        for (const pt of res.dataPoints) {
          const ymd = civilDateToYmd(pt.civilStartTime as { date?: { year?: number; month?: number; day?: number } });
          const stepsObj = pt.steps as { countSum?: string | number } | undefined;
          if (ymd && stepsObj?.countSum !== undefined) {
            daily.set(ymd, Number(stepsObj.countSum));
          }
        }
        adherence.steps = {
          ...summarizeDailyMetric(daily, goals.dailySteps ?? 8000, allDates),
          targetSource: goals.dailySteps ? "saved_goal" : "default_8000",
          errors: res.errors.length ? res.errors : undefined,
        };
      }

      if (metrics.includes("active_zone_minutes")) {
        const res = await fetchDailyRollupChunked(props, env, "active-zone-minutes", startStr, endStr);
        const daily = new Map<string, number>();
        for (const pt of res.dataPoints) {
          const ymd = civilDateToYmd(pt.civilStartTime as { date?: { year?: number; month?: number; day?: number } });
          const azmObj = pt.activeZoneMinutes as { activeZoneMinutesSum?: string | number } | undefined;
          if (ymd && azmObj?.activeZoneMinutesSum !== undefined) {
            daily.set(ymd, Number(azmObj.activeZoneMinutesSum));
          }
        }
        adherence.activeZoneMinutes = {
          ...summarizeDailyMetric(daily, goals.dailyActiveZoneMinutes ?? 22, allDates),
          targetSource: goals.dailyActiveZoneMinutes ? "saved_goal" : "default_22",
          errors: res.errors.length ? res.errors : undefined,
        };
      }

      if (metrics.includes("workouts")) {
        const startIso = `${startStr}T00:00:00Z`;
        const endIso = `${formatYmd(addDays(endDt, 1))}T00:00:00Z`;
        const exRes = await fetchReconcilePaginated(
          props,
          env,
          "exercise",
          `exercise.interval.start_time >= "${startIso}" AND exercise.interval.start_time < "${endIso}"`,
          25,
          12,
        );
        const weeklyCounts = new Map<string, number>();
        const monthlyCounts = new Map<string, number>();

        for (const pt of exRes.dataPoints) {
          const ex = pt.exercise as { interval?: { startTime?: string } } | undefined;
          const st = ex?.interval?.startTime;
          if (!st) continue;
          const dt = new Date(st);
          const month = st.slice(0, 7);
          monthlyCounts.set(month, (monthlyCounts.get(month) ?? 0) + 1);
          const dayOfWeek = (dt.getUTCDay() + 6) % 7;
          const monday = formatYmd(addDays(parseYmd(st.slice(0, 10)), -dayOfWeek));
          weeklyCounts.set(monday, (weeklyCounts.get(monday) ?? 0) + 1);
        }

        const totalWeeks = Math.max(1, Math.ceil(allDates.length / 7));
        const target = goals.weeklyWorkouts ?? 4;
        const hitWeeks = Array.from(weeklyCounts.values()).filter((c) => c >= target).length;

        adherence.workouts = {
          targetPerWeek: target,
          targetSource: goals.weeklyWorkouts ? "saved_goal" : "default_4",
          totalWorkoutsLogged: exRes.dataPoints.length,
          totalWeeksInWindow: totalWeeks,
          weeksHitGoal: hitWeeks,
          weeklyHitRatePct: Number(((hitWeeks / totalWeeks) * 100).toFixed(1)),
          byMonth: Array.from(monthlyCounts.entries()).map(([month, count]) => ({ month, workouts: count })),
          truncated: exRes.truncated,
          error: exRes.error,
        };
      }

      if (metrics.includes("sleep")) {
        const startIso = `${startStr}T00:00:00Z`;
        const endIso = `${formatYmd(addDays(endDt, 1))}T00:00:00Z`;
        const slRes = await fetchReconcilePaginated(
          props,
          env,
          "sleep",
          `sleep.interval.end_time >= "${startIso}" AND sleep.interval.end_time < "${endIso}"`,
          25,
          15,
        );
        const dailySleepHours = new Map<string, number>();
        for (const pt of slRes.dataPoints) {
          const sl = pt.sleep as {
            interval?: { endTime?: string };
            summary?: { minutesAsleep?: number };
          } | undefined;
          const endTime = sl?.interval?.endTime;
          const mins = sl?.summary?.minutesAsleep;
          if (endTime && typeof mins === "number") {
            const ymd = endTime.slice(0, 10);
            dailySleepHours.set(ymd, Number(((dailySleepHours.get(ymd) ?? 0) + mins / 60).toFixed(2)));
          }
        }
        adherence.sleep = {
          ...summarizeDailyMetric(dailySleepHours, goals.dailySleepHours ?? 7, allDates),
          targetSource: goals.dailySleepHours ? "saved_goal" : "default_7h",
          truncated: slRes.truncated,
          error: slRes.error,
        };
      }

      report.adherence = adherence;
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
    },
  );

  // 3. Daily Activity Trends (Chunked Rollups)
  server.registerTool(
    "get_daily_trends",
    {
      description:
        "Fetch server-side daily rollups (steps, distance, floors, active-zone-minutes, active-energy-burned, total-calories, active-minutes) over any date range.",
      inputSchema: {
        startDate: z.string().describe("Start date YYYY-MM-DD."),
        endDate: z.string().describe("End date YYYY-MM-DD."),
        dataTypes: z
          .array(
            z.enum([
              "steps",
              "distance",
              "floors",
              "active-zone-minutes",
              "active-energy-burned",
              "total-calories",
              "active-minutes",
            ]),
          )
          .default(["steps", "active-zone-minutes", "active-energy-burned"])
          .describe("Activity metrics to roll up daily."),
        dataSourceFamily: z
          .enum(["all-sources", "google-wearables", "google-sources", "self-sources"])
          .default("all-sources"),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ startDate, endDate, dataTypes, dataSourceFamily }) => {
      const entries = await Promise.all(
        dataTypes.map(async (dt) => [
          dt,
          await fetchDailyRollupChunked(props, env, dt, startDate, endDate, dataSourceFamily),
        ]),
      );
      return {
        content: [{ type: "text", text: JSON.stringify(Object.fromEntries(entries), null, 2) }],
      };
    },
  );

  // 4. Recovery & Vitals
  server.registerTool(
    "get_recovery_and_vitals",
    {
      description:
        "Fetch daily resting heart rate, HRV, sleep SpO2, respiratory rate, nightly skin temperature delta, and VO2 max for the last N days.",
      inputSchema: {
        days: z.number().int().min(1).max(90).default(7).describe("Number of past days (1 to 90)."),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ days }) => {
      const endDt = new Date();
      const startDt = addDays(endDt, -days);
      const startDate = formatYmd(startDt);
      const endDate = formatYmd(endDt);

      const q = (filter: string) => `?pageSize=100&filter=${encodeURIComponent(filter)}`;
      const [rhr, hrv, spo2, respRate, skinTemp, vo2] = await Promise.all([
        healthFetch(
          props,
          env,
          `/dataTypes/daily-resting-heart-rate/dataPoints:reconcile${q(`daily_resting_heart_rate.date >= "${startDate}" AND daily_resting_heart_rate.date <= "${endDate}"`)}`,
        ),
        healthFetch(
          props,
          env,
          `/dataTypes/daily-heart-rate-variability/dataPoints:reconcile${q(`daily_heart_rate_variability.date >= "${startDate}" AND daily_heart_rate_variability.date <= "${endDate}"`)}`,
        ),
        healthFetch(
          props,
          env,
          `/dataTypes/daily-oxygen-saturation/dataPoints:reconcile${q(`daily_oxygen_saturation.date >= "${startDate}" AND daily_oxygen_saturation.date <= "${endDate}"`)}`,
        ),
        healthFetch(
          props,
          env,
          `/dataTypes/daily-respiratory-rate/dataPoints:reconcile${q(`daily_respiratory_rate.date >= "${startDate}" AND daily_respiratory_rate.date <= "${endDate}"`)}`,
        ),
        healthFetch(
          props,
          env,
          `/dataTypes/daily-sleep-temperature-derivations/dataPoints:reconcile${q(`daily_sleep_temperature_derivations.date >= "${startDate}" AND daily_sleep_temperature_derivations.date <= "${endDate}"`)}`,
        ),
        healthFetch(
          props,
          env,
          `/dataTypes/daily-vo2-max/dataPoints:reconcile${q(`daily_vo2_max.date >= "${startDate}" AND daily_vo2_max.date <= "${endDate}"`)}`,
        ),
      ]);

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              { window: { startDate, endDate }, rhr, hrv, spo2, respRate, skinTemp, vo2 },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  // 5. Sleep (Read & Write)
  server.registerTool(
    "get_sleep_details",
    {
      description: "Fetch detailed sleep sessions (IDs, start/end times, and wake, light, deep, REM stage durations).",
      inputSchema: {
        days: z.number().int().min(1).max(60).default(7).describe("Number of past days (1 to 60)."),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ days }) => {
      const endIso = new Date().toISOString();
      const startIso = addDays(new Date(), -days).toISOString();
      const data = await fetchReconcilePaginated(
        props,
        env,
        "sleep",
        `sleep.interval.end_time >= "${startIso}" AND sleep.interval.end_time < "${endIso}"`,
        25,
        4,
      );
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    },
  );

  server.registerTool(
    "log_sleep",
    {
      description:
        "Manually log a sleep session (bedtime to wake time) to Google Health when you forget to wear your tracker.",
      inputSchema: {
        startTime: z.string().describe("UTC ISO-8601 bedtime timestamp (e.g. 2026-11-28T17:30:00Z for 11:00 PM IST)."),
        endTime: z.string().describe("UTC ISO-8601 wake timestamp (e.g. 2026-11-29T01:00:00Z for 6:30 AM IST)."),
        utcOffset: z.string().default("+19800s").describe('Local UTC offset in seconds (e.g. "+19800s" for IST, "0s" for UTC).'),
        mainSleep: z.boolean().default(true).describe("True for main overnight sleep, false for a nap."),
      },
      annotations: APPEND_WRITE_ANNOTATIONS,
    },
    async ({ startTime, endTime, utcOffset, mainSleep }) => {
      const blocked = writesDisabledResponse(env);
      if (blocked) return blocked;

      const checked = resolveEndTimeIso(startTime, endTime, 60 * 60 * 1000);
      if ("error" in checked) {
        return { content: [{ type: "text", text: JSON.stringify({ error: checked.error }) }] };
      }

      const body = {
        sleep: {
          interval: {
            startTime,
            startUtcOffset: utcOffset,
            endTime: checked.endTimeIso,
            endUtcOffset: utcOffset,
          },
          type: "CLASSIC",
          metadata: {
            manuallyEdited: true,
            mainSleep,
          },
        },
      };
      const result = await healthFetch(props, env, "/dataTypes/sleep/dataPoints", {
        method: "POST",
        body: JSON.stringify(body),
      });
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    },
  );

  // 6. Workouts (Read & Write)
  server.registerTool(
    "get_workouts",
    {
      description: "List recorded workout/exercise sessions (including dataPointName IDs for editing) over the last N days.",
      inputSchema: {
        days: z.number().int().min(1).max(180).default(14).describe("Number of past days (1 to 180)."),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ days }) => {
      const endIso = new Date().toISOString();
      const startIso = addDays(new Date(), -days).toISOString();
      const data = await fetchReconcilePaginated(
        props,
        env,
        "exercise",
        `exercise.interval.start_time >= "${startIso}" AND exercise.interval.start_time < "${endIso}"`,
        25,
        6,
      );
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    },
  );

  server.registerTool(
    "log_workout",
    {
      description: "Log a completed workout session to Google Health.",
      inputSchema: {
        exerciseType: z
          .string()
          .describe("Google Health ExerciseType enum (e.g. RUNNING, WEIGHTLIFTING, WALKING, CYCLING, FREE_WEIGHTS, FUNCTIONAL_STRENGTH_TRAINING)."),
        displayName: z.string().describe("Short name for the workout."),
        startTime: z.string().describe("UTC ISO-8601 start timestamp (e.g. 2026-11-29T02:00:00Z)."),
        endTime: z.string().describe("UTC ISO-8601 end timestamp (e.g. 2026-11-29T03:00:00Z)."),
        utcOffset: z.string().default("+19800s").describe('Local UTC offset in seconds (e.g. "+19800s" for IST, "0s" for UTC).'),
        notes: z.string().optional().describe("Optional workout notes."),
      },
      annotations: APPEND_WRITE_ANNOTATIONS,
    },
    async ({ exerciseType, displayName, startTime, endTime, utcOffset, notes }) => {
      const blocked = writesDisabledResponse(env);
      if (blocked) return blocked;

      const checked = resolveEndTimeIso(startTime, endTime, 30 * 60 * 1000);
      if ("error" in checked) {
        return { content: [{ type: "text", text: JSON.stringify({ error: checked.error }) }] };
      }

      const body = {
        exercise: {
          interval: {
            startTime,
            startUtcOffset: utcOffset,
            endTime: checked.endTimeIso,
            endUtcOffset: utcOffset,
          },
          exerciseType,
          displayName,
          ...(notes ? { notes } : {}),
        },
      };
      const result = await healthFetch(props, env, "/dataTypes/exercise/dataPoints", {
        method: "POST",
        body: JSON.stringify(body),
      });
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    },
  );

  // 7. Nutrition & Hydration (Read & Write)
  server.registerTool(
    "get_nutrition_and_hydration",
    {
      description: "Read logged meals (nutrition-log) and water intake (hydration-log) including record IDs for editing.",
      inputSchema: {
        days: z.number().int().min(1).max(30).default(7),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ days }) => {
      const endIso = new Date().toISOString();
      const startIso = addDays(new Date(), -days).toISOString();
      const [nutrition, hydration] = await Promise.all([
        fetchReconcilePaginated(
          props,
          env,
          "nutrition-log",
          `nutrition_log.interval.start_time >= "${startIso}" AND nutrition_log.interval.start_time < "${endIso}"`,
          100,
          2,
        ),
        fetchReconcilePaginated(
          props,
          env,
          "hydration-log",
          `hydration_log.interval.start_time >= "${startIso}" AND hydration_log.interval.start_time < "${endIso}"`,
          100,
          2,
        ),
      ]);
      return { content: [{ type: "text", text: JSON.stringify({ nutrition, hydration }, null, 2) }] };
    },
  );

  server.registerTool(
    "log_meal",
    {
      description: "Log a meal or food item with calories and macros to Google Health.",
      inputSchema: {
        foodDisplayName: z.string().describe("Name of the meal or food item."),
        mealType: z.enum(["BREAKFAST", "LUNCH", "DINNER", "SNACK"]).describe("Meal category."),
        calories: z.number().min(0).describe("Total calories in kcal."),
        proteinGrams: z.number().min(0).optional().describe("Protein in grams."),
        carbsGrams: z.number().min(0).optional().describe("Total carbohydrates in grams."),
        fatGrams: z.number().min(0).optional().describe("Total fat in grams."),
        startTime: z.string().describe("UTC ISO-8601 timestamp when eaten."),
        endTime: z
          .string()
          .optional()
          .describe("Optional UTC ISO-8601 end timestamp (defaults to 30 minutes after startTime)."),
        utcOffset: z.string().default("+19800s").describe('Local UTC offset in seconds (e.g. "+19800s" for IST).'),
      },
      annotations: APPEND_WRITE_ANNOTATIONS,
    },
    async ({
      foodDisplayName,
      mealType,
      calories,
      proteinGrams,
      carbsGrams,
      fatGrams,
      startTime,
      endTime,
      utcOffset,
    }) => {
      const blocked = writesDisabledResponse(env);
      if (blocked) return blocked;

      const checked = resolveEndTimeIso(startTime, endTime, 30 * 60 * 1000);
      if ("error" in checked) {
        return { content: [{ type: "text", text: JSON.stringify({ error: checked.error }) }] };
      }

      const nutrients =
        proteinGrams !== undefined
          ? [{ nutrient: "PROTEIN", quantity: { grams: proteinGrams } }]
          : undefined;
      const body = {
        nutritionLog: {
          interval: {
            startTime,
            startUtcOffset: utcOffset,
            endTime: checked.endTimeIso,
            endUtcOffset: utcOffset,
          },
          foodDisplayName,
          mealType,
          energy: { kcal: calories },
          ...(carbsGrams !== undefined ? { totalCarbohydrate: { grams: carbsGrams } } : {}),
          ...(fatGrams !== undefined ? { totalFat: { grams: fatGrams } } : {}),
          ...(nutrients ? { nutrients } : {}),
        },
      };
      const result = await healthFetch(props, env, "/dataTypes/nutrition-log/dataPoints", {
        method: "POST",
        body: JSON.stringify(body),
      });
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    },
  );

  server.registerTool(
    "log_hydration",
    {
      description: "Log water or fluid intake (in milliliters) to Google Health.",
      inputSchema: {
        milliliters: z.number().positive().describe("Fluid volume in ml (e.g. 500)."),
        startTime: z.string().describe("UTC ISO-8601 timestamp."),
        endTime: z
          .string()
          .optional()
          .describe("Optional UTC ISO-8601 end timestamp (defaults to 1 minute after startTime)."),
        utcOffset: z.string().default("+19800s"),
      },
      annotations: APPEND_WRITE_ANNOTATIONS,
    },
    async ({ milliliters, startTime, endTime, utcOffset }) => {
      const blocked = writesDisabledResponse(env);
      if (blocked) return blocked;

      const checked = resolveEndTimeIso(startTime, endTime, 60 * 1000);
      if ("error" in checked) {
        return { content: [{ type: "text", text: JSON.stringify({ error: checked.error }) }] };
      }

      const body = {
        hydrationLog: {
          interval: {
            startTime,
            startUtcOffset: utcOffset,
            endTime: checked.endTimeIso,
            endUtcOffset: utcOffset,
          },
          volume: { milliliters },
        },
      };
      const result = await healthFetch(props, env, "/dataTypes/hydration-log/dataPoints", {
        method: "POST",
        body: JSON.stringify(body),
      });
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    },
  );

  // 8. Body Metrics (Read & Write)
  server.registerTool(
    "get_body_metrics",
    {
      description: "Read weight, body fat percentage, and height history (with record IDs for editing) for the last N days.",
      inputSchema: {
        days: z.number().int().min(1).max(365).default(90),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ days }) => {
      const endIso = new Date().toISOString();
      const startIso = addDays(new Date(), -days).toISOString();
      const [weight, bodyFat, height] = await Promise.all([
        fetchReconcilePaginated(
          props,
          env,
          "weight",
          `weight.sample_time.physical_time >= "${startIso}" AND weight.sample_time.physical_time < "${endIso}"`,
          100,
          2,
        ),
        fetchReconcilePaginated(
          props,
          env,
          "body-fat",
          `body_fat.sample_time.physical_time >= "${startIso}" AND body_fat.sample_time.physical_time < "${endIso}"`,
          100,
          2,
        ),
        healthFetch(props, env, "/dataTypes/height/dataPoints:reconcile?pageSize=5"),
      ]);
      return { content: [{ type: "text", text: JSON.stringify({ weight, bodyFat, height }, null, 2) }] };
    },
  );

  server.registerTool(
    "log_body_metrics",
    {
      description: "Log body weight (kg) and/or body fat (%) to Google Health.",
      inputSchema: {
        weightKg: z.number().positive().optional().describe("Weight in kilograms (e.g. 72.4)."),
        bodyFatPct: z.number().min(1).max(75).optional().describe("Body fat percentage (e.g. 16.5)."),
        timestamp: z.string().describe("UTC ISO-8601 timestamp."),
        utcOffset: z.string().default("+19800s"),
      },
      annotations: APPEND_WRITE_ANNOTATIONS,
    },
    async ({ weightKg, bodyFatPct, timestamp, utcOffset }) => {
      const blocked = writesDisabledResponse(env);
      if (blocked) return blocked;

      const results: Record<string, unknown> = {};
      if (weightKg !== undefined) {
        results.weight = await healthFetch(props, env, "/dataTypes/weight/dataPoints", {
          method: "POST",
          body: JSON.stringify({
            weight: {
              weightGrams: Math.round(weightKg * 1000),
              sampleTime: { physicalTime: timestamp, utcOffset },
            },
          }),
        });
      }
      if (bodyFatPct !== undefined) {
        results.bodyFat = await healthFetch(props, env, "/dataTypes/body-fat/dataPoints", {
          method: "POST",
          body: JSON.stringify({
            bodyFat: {
              percentage: bodyFatPct,
              sampleTime: { physicalTime: timestamp, utcOffset },
            },
          }),
        });
      }
      return { content: [{ type: "text", text: JSON.stringify(results, null, 2) }] };
    },
  );

  // 9. Update Existing Logs (Workouts, Sleep, Meals, Hydration, Weight, Body Fat)
  server.registerTool(
    "update_log",
    {
      description:
        "Update an existing workout, sleep, hydration, weight, or body-fat record via PATCH—or safely replace an existing custom meal (creates the corrected meal first, then removes the old one). First call the matching get_* tool to obtain the record's dataPointName or ID.",
      inputSchema: {
        logType: z
          .enum(["exercise", "sleep", "nutrition-log", "hydration-log", "weight", "body-fat"])
          .describe("Type of log to update."),
        dataPointId: z
          .string()
          .describe("The full dataPointName (e.g. users/me/dataTypes/exercise/dataPoints/{id}) or raw ID."),
        utcOffset: z.string().default("+19800s").describe('Local UTC offset in seconds (e.g. "+19800s" for IST).'),
        // Interval fields (exercise, sleep, nutrition-log, hydration-log)
        startTime: z.string().optional().describe("UTC ISO-8601 start time (required for exercise, sleep, nutrition-log, hydration-log)."),
        endTime: z.string().optional().describe("UTC ISO-8601 end time (required for exercise and sleep; optional for nutrition-log and hydration-log)."),
        // Exercise fields
        exerciseType: z.string().optional().describe("ExerciseType enum (required for exercise)."),
        displayName: z.string().optional().describe("Workout display name (required for exercise)."),
        notes: z.string().optional().describe("Optional workout notes."),
        // Sleep fields
        mainSleep: z.boolean().optional().describe("True for main sleep, false for nap (used for sleep)."),
        // Meal fields
        foodDisplayName: z.string().optional().describe("Meal name (required for nutrition-log)."),
        mealType: z.enum(["BREAKFAST", "LUNCH", "DINNER", "SNACK"]).optional().describe("Meal category (required for nutrition-log)."),
        calories: z.number().min(0).optional().describe("Calories in kcal (required for nutrition-log)."),
        proteinGrams: z.number().min(0).optional(),
        carbsGrams: z.number().min(0).optional(),
        fatGrams: z.number().min(0).optional(),
        // Hydration fields
        milliliters: z.number().positive().optional().describe("Fluid volume in ml (required for hydration-log)."),
        // Weight / Body Fat fields
        timestamp: z.string().optional().describe("UTC ISO-8601 sample timestamp (required for weight and body-fat)."),
        weightKg: z.number().positive().optional().describe("Updated weight in kg (required for weight)."),
        bodyFatPct: z.number().min(1).max(75).optional().describe("Updated body fat % (required for body-fat)."),
      },
      annotations: DESTRUCTIVE_UPDATE_ANNOTATIONS,
    },
    async (args) => {
      const blocked = writesDisabledResponse(env);
      if (blocked) return blocked;

      const safeId = extractSafeDataPointId(args.dataPointId, args.logType);
      if (!safeId) {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: `Invalid dataPointId for logType "${args.logType}". Pass the exact dataPointName or raw ID returned by the corresponding get_* tool.`,
              }),
            },
          ],
        };
      }

      const resourcePath = `/dataTypes/${args.logType}/dataPoints/${encodeURIComponent(safeId)}`;
      const fullResourceName = `users/me${resourcePath}`;

      if (args.logType === "nutrition-log") {
        if (!args.startTime || !args.foodDisplayName || !args.mealType || args.calories === undefined) {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  error: "For nutrition-log updates, startTime, foodDisplayName, mealType, and calories are required.",
                }),
              },
            ],
          };
        }

        const checked = resolveEndTimeIso(args.startTime, args.endTime, 30 * 60 * 1000);
        if ("error" in checked) {
          return { content: [{ type: "text", text: JSON.stringify({ error: checked.error }) }] };
        }

        const nutrients =
          args.proteinGrams !== undefined
            ? [{ nutrient: "PROTEIN", quantity: { grams: args.proteinGrams } }]
            : undefined;
        const replacementBody = {
          nutritionLog: {
            interval: {
              startTime: args.startTime,
              startUtcOffset: args.utcOffset,
              endTime: checked.endTimeIso,
              endUtcOffset: args.utcOffset,
            },
            foodDisplayName: args.foodDisplayName,
            mealType: args.mealType,
            energy: { kcal: args.calories },
            ...(args.carbsGrams !== undefined ? { totalCarbohydrate: { grams: args.carbsGrams } } : {}),
            ...(args.fatGrams !== undefined ? { totalFat: { grams: args.fatGrams } } : {}),
            ...(nutrients ? { nutrients } : {}),
          },
        };

        // Safety: create the replacement meal first so we never lose data if creation fails
        const created = await healthFetch(props, env, "/dataTypes/nutrition-log/dataPoints", {
          method: "POST",
          body: JSON.stringify(replacementBody),
        });
        if (created.error) {
          return {
            content: [
              {
                type: "text",
                text: JSON.stringify({ error: "Replacement meal creation failed; original meal was NOT deleted.", details: created }, null, 2),
              },
            ],
          };
        }

        const deleted = await healthFetch(props, env, "/dataTypes/nutrition-log/dataPoints:batchDelete", {
          method: "POST",
          body: JSON.stringify({ names: [fullResourceName] }),
        });

        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({ replaced: true, created, removedOld: deleted }, null, 2),
            },
          ],
        };
      }

      let patchBody: Record<string, unknown> | null = null;

      if (args.logType === "exercise") {
        if (!args.startTime || !args.endTime || !args.exerciseType || !args.displayName) {
          return {
            content: [{ type: "text", text: JSON.stringify({ error: "exercise update requires startTime, endTime, exerciseType, and displayName." }) }],
          };
        }
        const checked = resolveEndTimeIso(args.startTime, args.endTime, 30 * 60 * 1000);
        if ("error" in checked) {
          return { content: [{ type: "text", text: JSON.stringify({ error: checked.error }) }] };
        }
        patchBody = {
          name: fullResourceName,
          exercise: {
            interval: {
              startTime: args.startTime,
              startUtcOffset: args.utcOffset,
              endTime: checked.endTimeIso,
              endUtcOffset: args.utcOffset,
            },
            exerciseType: args.exerciseType,
            displayName: args.displayName,
            ...(args.notes ? { notes: args.notes } : {}),
          },
        };
      } else if (args.logType === "sleep") {
        if (!args.startTime || !args.endTime) {
          return {
            content: [{ type: "text", text: JSON.stringify({ error: "sleep update requires startTime and endTime." }) }],
          };
        }
        const checked = resolveEndTimeIso(args.startTime, args.endTime, 60 * 60 * 1000);
        if ("error" in checked) {
          return { content: [{ type: "text", text: JSON.stringify({ error: checked.error }) }] };
        }
        patchBody = {
          name: fullResourceName,
          sleep: {
            interval: {
              startTime: args.startTime,
              startUtcOffset: args.utcOffset,
              endTime: checked.endTimeIso,
              endUtcOffset: args.utcOffset,
            },
            type: "CLASSIC",
            metadata: {
              manuallyEdited: true,
              mainSleep: args.mainSleep ?? true,
            },
          },
        };
      } else if (args.logType === "hydration-log") {
        if (!args.startTime || args.milliliters === undefined) {
          return {
            content: [{ type: "text", text: JSON.stringify({ error: "hydration-log update requires startTime and milliliters." }) }],
          };
        }
        const checked = resolveEndTimeIso(args.startTime, args.endTime, 60 * 1000);
        if ("error" in checked) {
          return { content: [{ type: "text", text: JSON.stringify({ error: checked.error }) }] };
        }
        patchBody = {
          name: fullResourceName,
          hydrationLog: {
            interval: {
              startTime: args.startTime,
              startUtcOffset: args.utcOffset,
              endTime: checked.endTimeIso,
              endUtcOffset: args.utcOffset,
            },
            volume: { milliliters: args.milliliters },
          },
        };
      } else if (args.logType === "weight") {
        if (!args.timestamp || args.weightKg === undefined) {
          return {
            content: [{ type: "text", text: JSON.stringify({ error: "weight update requires timestamp and weightKg." }) }],
          };
        }
        patchBody = {
          name: fullResourceName,
          weight: {
            weightGrams: Math.round(args.weightKg * 1000),
            sampleTime: { physicalTime: args.timestamp, utcOffset: args.utcOffset },
          },
        };
      } else if (args.logType === "body-fat") {
        if (!args.timestamp || args.bodyFatPct === undefined) {
          return {
            content: [{ type: "text", text: JSON.stringify({ error: "body-fat update requires timestamp and bodyFatPct." }) }],
          };
        }
        patchBody = {
          name: fullResourceName,
          bodyFat: {
            percentage: args.bodyFatPct,
            sampleTime: { physicalTime: args.timestamp, utcOffset: args.utcOffset },
          },
        };
      }

      const result = await healthFetch(props, env, resourcePath, {
        method: "PATCH",
        body: JSON.stringify(patchBody),
      });
      return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
    },
  );

  // 10. Paired Devices, Profile & Settings
  server.registerTool(
    "get_device_and_profile",
    {
      description:
        "Fetch connected trackers/watches (battery, last sync, firmware), user profile, and measurement settings.",
      inputSchema: {},
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async () => {
      const [pairedDevices, profile, settings] = await Promise.all([
        healthFetch(props, env, "/pairedDevices?pageSize=20"),
        healthFetch(props, env, "/profile"),
        healthFetch(props, env, "/settings"),
      ]);
      return {
        content: [{ type: "text", text: JSON.stringify({ pairedDevices, profile, settings }, null, 2) }],
      };
    },
  );

  // 11. Universal Fallback Read-Only Query Tool
  server.registerTool(
    "query_health_data",
    {
      description:
        "Read-only query for any Google Health API v4 data type (e.g. heart-rate, electrocardiogram, irregular-rhythm-notification, blood-glucose, swim-lengths-data, sedentary-period) via reconcile, list, or dailyRollUp.",
      inputSchema: {
        dataType: z.string().describe("Kebab-case Google Health data type."),
        method: z.enum(["reconcile", "list", "dailyRollUp"]).default("reconcile"),
        filter: z.string().optional().describe("AIP-160 filter for reconcile/list."),
        startDate: z.string().optional().describe("Start date YYYY-MM-DD (required when method is dailyRollUp)."),
        endDate: z.string().optional().describe("End date YYYY-MM-DD (required when method is dailyRollUp)."),
        pageSize: z.number().int().min(1).max(200).default(50),
      },
      annotations: READ_ONLY_ANNOTATIONS,
    },
    async ({ dataType, method, filter, startDate, endDate, pageSize }) => {
      if (method === "dailyRollUp") {
        if (!startDate || !endDate) {
          return {
            content: [{ type: "text", text: JSON.stringify({ error: "startDate and endDate are required for dailyRollUp." }) }],
          };
        }
        const rolled = await fetchDailyRollupChunked(props, env, dataType, startDate, endDate);
        return { content: [{ type: "text", text: JSON.stringify(rolled, null, 2) }] };
      }

      const effectivePageSize =
        dataType === "sleep" || dataType === "exercise" ? Math.min(pageSize, 25) : pageSize;
      const params = new URLSearchParams({ pageSize: String(effectivePageSize) });
      if (filter) params.set("filter", filter);
      const endpoint =
        method === "list"
          ? `/dataTypes/${encodeURIComponent(dataType)}/dataPoints?${params.toString()}`
          : `/dataTypes/${encodeURIComponent(dataType)}/dataPoints:reconcile?${params.toString()}`;
      const data = await healthFetch(props, env, endpoint);
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    },
  );

  return server;
}

const mcpApiHandler = {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext & { props: UserProps },
  ): Promise<Response> {
    const server = createHealthMcpServer(ctx.props, env);
    const transport = new WebStandardStreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });
    await server.connect(transport);
    return transport.handleRequest(request);
  },
};

const defaultHandler = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const oauth = env.OAUTH_PROVIDER;

    if (url.pathname === "/" && request.method === "GET") {
      return Response.json({
        name: "my-health-mcp",
        version: "2.1.1",
        status: "ok",
        writesEnabled: (env.ALLOW_WRITES ?? "true").trim().toLowerCase() !== "false",
        mcpEndpoint: `${url.origin}/mcp`,
      });
    }

    if (url.pathname === "/authorize" && request.method === "GET") {
      const authRequest = await oauth.parseAuthRequest(request);
      const details = await oauth.describeConsent(authRequest);
      const consent = await oauth.beginConsent(authRequest);
      consent.headers.set("Content-Type", "text/html; charset=utf-8");
      return new Response(renderConsentPage(details, consent.handle), {
        headers: consent.headers,
      });
    }

    if (url.pathname === "/authorize" && request.method === "POST") {
      const form = await request.formData();
      const handle = String(form.get("handle") ?? "");
      if (form.get("decision") !== "approve") {
        const denied = await oauth.denyConsent(request, handle);
        return new Response(null, { status: 302, headers: denied.headers });
      }

      const approved = await oauth.approveConsent(request, handle);
      const { state, headers } = await oauth.beginUpstream(approved.request, {
        data: {},
        headers: approved.headers,
      });

      const googleAuthUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
      googleAuthUrl.searchParams.set("client_id", env.GOOGLE_CLIENT_ID);
      googleAuthUrl.searchParams.set("redirect_uri", `${url.origin}/callback`);
      googleAuthUrl.searchParams.set("response_type", "code");
      googleAuthUrl.searchParams.set("scope", GOOGLE_SCOPES.join(" "));
      googleAuthUrl.searchParams.set("access_type", "offline");
      googleAuthUrl.searchParams.set("prompt", "consent");
      googleAuthUrl.searchParams.set("state", state);

      headers.set("Location", googleAuthUrl.toString());
      return new Response(null, { status: 302, headers });
    }

    if (url.pathname === "/callback" && request.method === "GET") {
      const { request: original, headers: clearHeaders } = await oauth.finishUpstream(request);
      const googleError = url.searchParams.get("error");
      const code = url.searchParams.get("code");

      if (googleError || !code) {
        return new Response(`Google sign-in failed: ${googleError ?? "missing code"}`, {
          status: 400,
          headers: clearHeaders,
        });
      }

      const tokenResp = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code,
          client_id: env.GOOGLE_CLIENT_ID,
          client_secret: env.GOOGLE_CLIENT_SECRET,
          redirect_uri: `${url.origin}/callback`,
          grant_type: "authorization_code",
        }),
      });

      if (!tokenResp.ok) {
        return new Response(`Token exchange failed: ${await tokenResp.text()}`, {
          status: 502,
          headers: clearHeaders,
        });
      }

      const tokenData = (await tokenResp.json()) as {
        access_token: string;
        refresh_token?: string;
        expires_in?: number;
      };

      const userResp = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      });
      if (!userResp.ok) {
        return new Response("Could not verify Google account email.", {
          status: 502,
          headers: clearHeaders,
        });
      }

      const userInfo = (await userResp.json()) as { email?: string; email_verified?: boolean };
      const email = (userInfo.email ?? "").trim().toLowerCase();
      const allowed = (env.ALLOWED_EMAILS ?? "")
        .split(",")
        .map((e) => e.trim().toLowerCase())
        .filter(Boolean);

      if (!email || !userInfo.email_verified || !allowed.includes(email)) {
        await fetch("https://oauth2.googleapis.com/revoke", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ token: tokenData.access_token }),
        });
        return new Response("Access denied: this Google account is not in ALLOWED_EMAILS.", {
          status: 403,
          headers: clearHeaders,
        });
      }

      const { redirectTo } = await oauth.completeAuthorization({
        request: original,
        userId: email,
        metadata: { label: email },
        scope: original.scope,
        props: {
          email,
          accessToken: tokenData.access_token,
          refreshToken: tokenData.refresh_token,
          expiresAt: Date.now() + (tokenData.expires_in ?? 3600) * 1000,
        } satisfies UserProps,
      });

      clearHeaders.set("Location", redirectTo);
      return new Response(null, { status: 302, headers: clearHeaders });
    }

    return new Response("Not Found", { status: 404 });
  },
};

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const resource = (env.MCP_SERVER_URL ?? `${new URL(request.url).origin}/mcp`).toLowerCase();

    const provider = new OAuthProvider({
      apiRoute: "/mcp",
      apiHandler: mcpApiHandler,
      defaultHandler,
      authorizeEndpoint: "/authorize",
      tokenEndpoint: "/oauth/token",
      clientRegistrationEndpoint: "/oauth/register",
      clientIdMetadataDocumentEnabled: true,
      scopesSupported: ["health:read", "health:write"],
      accessTokenTTL: 3500,
      resourceMetadata: { resource },
      tokenExchangeCallback: async (options) => {
        if (options.grantType !== "refresh_token") return undefined;
        const props = options.props as UserProps;
        if (!props?.refreshToken) {
          throw new OAuthError("invalid_grant", {
            description: "Missing Google refresh token. Please sign in again.",
          });
        }

        const tokenResp = await fetch("https://oauth2.googleapis.com/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            client_id: env.GOOGLE_CLIENT_ID,
            client_secret: env.GOOGLE_CLIENT_SECRET,
            refresh_token: props.refreshToken,
            grant_type: "refresh_token",
          }),
        });

        if (!tokenResp.ok) {
          const errText = await tokenResp.text();
          if (tokenResp.status === 400 && errText.includes("invalid_grant")) {
            throw new OAuthError("invalid_grant", {
              description: "Google authorization expired or was revoked.",
            });
          }
          throw new OAuthError("temporarily_unavailable", {
            description: "Failed to refresh Google access token.",
            statusCode: 503,
          });
        }

        const refreshed = (await tokenResp.json()) as {
          access_token: string;
          refresh_token?: string;
          expires_in?: number;
        };

        return {
          newProps: {
            ...props,
            accessToken: refreshed.access_token,
            refreshToken: refreshed.refresh_token ?? props.refreshToken,
            expiresAt: Date.now() + (refreshed.expires_in ?? 3600) * 1000,
          } satisfies UserProps,
        };
      },
    });

    return provider.fetch(request, env, ctx);
  },
};
