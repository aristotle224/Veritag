import { VeritagError } from "./errors.js";

export interface BatchUnitInput {
  serial: string;
  secret: string;
  metadata?: string;
}

export type CsvDelimiter = "," | "\t" | ";";

export interface BatchValidationError {
  index: number;
  field: "serial" | "secret" | "batch";
  message: string;
}

export interface BatchValidationResult {
  valid: boolean;
  errors: BatchValidationError[];
}

export interface ValidateBatchIngestionOptions {
  maxBatchSize?: number;
}

/**
 * Detects the most likely delimiter (`,`, `\t`, or `;`) from a CSV/TSV header line,
 * ignoring delimiter characters inside double-quoted fields.
 */
export function detectDelimiter(headerLine: string): CsvDelimiter {
  let tabCount = 0;
  let commaCount = 0;
  let semiCount = 0;
  let inQuotes = false;

  for (let i = 0; i < headerLine.length; i++) {
    const ch = headerLine[i];
    if (ch === '"') {
      if (inQuotes && headerLine[i + 1] === '"') {
        i++;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }
    if (inQuotes) continue;
    if (ch === "\t") tabCount++;
    else if (ch === ",") commaCount++;
    else if (ch === ";") semiCount++;
  }

  if (tabCount > commaCount && tabCount >= semiCount) return "\t";
  if (semiCount > commaCount && semiCount > tabCount) return ";";
  return ",";
}

/**
 * Extracts the first logical (unquoted-newline-terminated) line from CSV input
 * for delimiter auto-detection.
 */
function extractHeaderLine(input: string): string {
  let inQuotes = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '"') {
      if (inQuotes && input[i + 1] === '"') {
        i++;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }
    if (!inQuotes && (ch === "\n" || ch === "\r")) {
      return input.slice(0, i);
    }
  }
  return input;
}

/**
 * RFC 4180-compliant delimited row parser supporting quoted fields, embedded commas/newlines,
 * and `""` quote escaping.
 */
function parseDelimitedRows(input: string, delimiter: CsvDelimiter): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let fieldStarted = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;

    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (!fieldStarted && ch === '"') {
      inQuotes = true;
      fieldStarted = true;
      continue;
    }

    if (ch === delimiter) {
      row.push(field.trim());
      field = "";
      fieldStarted = false;
      continue;
    }

    if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && input[i + 1] === "\n") {
        i++;
      }
      row.push(field.trim());
      if (row.some((col) => col.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = "";
      fieldStarted = false;
      continue;
    }

    field += ch;
    fieldStarted = true;
  }

  if (inQuotes) {
    throw new VeritagError("Unterminated quoted field in CSV input", "INVALID_CSV");
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field.trim());
    if (row.some((col) => col.length > 0)) {
      rows.push(row);
    }
  }

  return rows;
}

export function parseBatchIngestion(rawInput: string): BatchUnitInput[] {
  const trimmed = rawInput.trim();
  if (!trimmed) return [];

  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new VeritagError(
        `Malformed JSON in batch ingestion input: ${err instanceof Error ? err.message : String(err)}`,
        "INVALID_JSON",
      );
    }

    const items = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === "object"
        ? ((parsed as Record<string, unknown>).units ?? [])
        : null;

    if (!Array.isArray(items)) {
      throw new VeritagError(
        "Invalid JSON batch ingestion payload: expected an array or an object with a 'units' array",
        "INVALID_JSON",
      );
    }

    return items.map((rawItem: unknown, idx: number) => {
      if (!rawItem || typeof rawItem !== "object") {
        throw new VeritagError(
          `Invalid JSON batch item at index ${idx}: expected an object`,
          "INVALID_JSON",
        );
      }
      const item = rawItem as Record<string, unknown>;
      return {
        serial: String(item.serial ?? "").trim(),
        secret: String(item.secret ?? "").trim(),
        metadata: item.metadata !== undefined ? String(item.metadata) : undefined,
      };
    });
  }

  const headerLine = extractHeaderLine(trimmed);
  const delimiter = detectDelimiter(headerLine);
  const rows = parseDelimitedRows(trimmed, delimiter);
  if (rows.length === 0) return [];

  const headers = rows[0]!.map((h) => h.trim().toLowerCase());
  const serialIdx = headers.indexOf("serial");
  const secretIdx = headers.indexOf("secret");
  const metaIdx = headers.indexOf("metadata");

  const startRow = serialIdx !== -1 && secretIdx !== -1 ? 1 : 0;
  return rows.slice(startRow).map((cols) => ({
    serial: cols[serialIdx !== -1 ? serialIdx : 0] ?? "",
    secret: cols[secretIdx !== -1 ? secretIdx : 1] ?? "",
    metadata: metaIdx !== -1 ? cols[metaIdx] : cols[2],
  }));
}

/**
 * Validates parsed batch ingestion units for non-empty serial/secret, duplicate serials,
 * and optional maximum batch size bounds.
 */
export function validateBatchIngestion(
  units: BatchUnitInput[],
  options: ValidateBatchIngestionOptions = {},
): BatchValidationResult {
  const errors: BatchValidationError[] = [];

  if (options.maxBatchSize !== undefined && units.length > options.maxBatchSize) {
    errors.push({
      index: -1,
      field: "batch",
      message: `Batch size (${units.length}) exceeds maximum allowed (${options.maxBatchSize})`,
    });
  }

  const seenSerials = new Map<string, number>();

  for (let i = 0; i < units.length; i++) {
    const unit = units[i]!;
    const serial = unit.serial.trim();
    const secret = unit.secret.trim();

    if (!serial) {
      errors.push({
        index: i,
        field: "serial",
        message: `Row ${i}: serial must not be empty`,
      });
    } else {
      const prevIdx = seenSerials.get(serial);
      if (prevIdx !== undefined) {
        errors.push({
          index: i,
          field: "serial",
          message: `Row ${i}: duplicate serial "${serial}" (first seen at row ${prevIdx})`,
        });
      } else {
        seenSerials.set(serial, i);
      }
    }

    if (!secret) {
      errors.push({
        index: i,
        field: "secret",
        message: `Row ${i}: secret must not be empty`,
      });
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}
