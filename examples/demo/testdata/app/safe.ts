// TypeScript sample with a regex literal that looks risky but is not a call.
// The strings below intentionally mention risky sinks to prove the AST
// extractor ignores comments and string literals instead of regex-scanning.
export interface ReportRow {
  id: string;
  region: string;
  generatedAt: string;
}

export function matchPattern(input: string): boolean {
  const re = /eval\(/;
  const label = "fetch('https://example.test')";
  const hint = "child_process.exec('decoy')";
  return re.test(input) || label.length > 0 || hint.length > 0;
}

export function formatRows(rows: ReportRow[]): string[] {
  const lines: string[] = [];
  for (const row of rows) {
    lines.push(`${row.id} region=${row.region} at=${row.generatedAt}`);
  }
  return lines;
}
