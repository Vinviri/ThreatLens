// Fetch and validate the engine's exported JSON before any view renders it.
// Validation is hand-written (no schema library): it checks the schema version,
// every top-level key the dashboard uses, and the identifier of every record.

import type { AnalysisOutput, ScenarioIndex } from "./analysisTypes";

export const SUPPORTED_SCHEMA_VERSION = "1.0";
const DATA_DIR = "./data/";
const INDEX_FILE = "index.json";
const FILE_NAME_PATTERN = /^[a-z0-9][a-z0-9_]{0,63}\.json$/;
const EXPORT_HINT = "Run python scripts/export_dashboard_data.py, then reload.";

/** A data problem the page can explain to the person viewing it. */
export class DataError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DataError";
  }
}

type JsonObject = Record<string, unknown>;

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireObject(value: unknown, path: string): JsonObject {
  if (!isObject(value)) throw new DataError(`Expected "${path}" to be an object.`);
  return value;
}

function requireSchemaVersion(value: unknown, what: string): void {
  if (value !== SUPPORTED_SCHEMA_VERSION) {
    throw new DataError(
      `This ${what} uses schema version ${String(value)}; the dashboard reads version ${SUPPORTED_SCHEMA_VERSION}. ${EXPORT_HINT}`,
    );
  }
}

function requireRecords(parent: JsonObject, key: string, idField: string | null): JsonObject[] {
  const list = parent[key];
  if (!Array.isArray(list)) throw new DataError(`Expected "${key}" to be a list.`);
  return list.map((item, index) => {
    const record = requireObject(item, `${key}[${index}]`);
    if (idField !== null && typeof record[idField] !== "string") {
      throw new DataError(`Record ${key}[${index}].${idField} is missing.`);
    }
    return record;
  });
}

function requireFileName(name: unknown): string {
  if (typeof name !== "string" || !FILE_NAME_PATTERN.test(name)) {
    throw new DataError(`Unexpected data file name ${JSON.stringify(name)}.`);
  }
  return name;
}

export function validateIndex(data: unknown): ScenarioIndex {
  const index = requireObject(data, "index");
  requireSchemaVersion(index.schema_version, "index");
  const scenarios = requireRecords(index, "scenarios", "scenario_id");
  if (scenarios.length === 0) throw new DataError(`The index lists no scenarios. ${EXPORT_HINT}`);
  scenarios.forEach((scenario) => {
    requireFileName(scenario.file);
    requireObject(scenario.summary, "summary");
  });
  return data as ScenarioIndex;
}

const RECORD_LISTS: [string, string | null][] = [
  ["actors", "source_ip"],
  ["campaigns", "campaign_id"],
  ["findings", "finding_id"],
  ["alerts", "finding_id"],
  ["timeline", "ref_id"],
  ["parse_errors", null],
  ["skipped_lines", null],
  ["events", "event_id"],
  ["correlation_edges", "ip_a"],
];

export function validateAnalysis(data: unknown): AnalysisOutput {
  const analysis = requireObject(data, "report");
  const metadata = requireObject(analysis.metadata, "metadata");
  requireSchemaVersion(metadata.schema_version, "report");
  requireObject(metadata.scenario, "metadata.scenario");
  requireObject(metadata.configuration, "metadata.configuration");
  requireObject(analysis.summary, "summary");
  for (const [key, idField] of RECORD_LISTS) requireRecords(analysis, key, idField);
  return data as AnalysisOutput;
}

async function fetchJson(file: string, fetchFn: typeof fetch): Promise<unknown> {
  const url = DATA_DIR + requireFileName(file);
  let response: Response;
  try {
    response = await fetchFn(url);
  } catch {
    throw new DataError(`Couldn't reach ${url}. ${EXPORT_HINT}`);
  }
  if (!response.ok) throw new DataError(`Couldn't load ${url} (HTTP ${response.status}). ${EXPORT_HINT}`);
  try {
    return await response.json();
  } catch {
    throw new DataError(`${url} is not valid JSON. ${EXPORT_HINT}`);
  }
}

export async function loadIndex(fetchFn: typeof fetch = fetch): Promise<ScenarioIndex> {
  return validateIndex(await fetchJson(INDEX_FILE, fetchFn));
}

export async function loadAnalysis(file: string, fetchFn: typeof fetch = fetch): Promise<AnalysisOutput> {
  return validateAnalysis(await fetchJson(file, fetchFn));
}
