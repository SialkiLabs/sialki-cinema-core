import type { StudioDocument } from "./gen/sialki/cinema/v1/cinema_pb";

export const OUTLINE_PAGE_SIZE = 80;

export interface TitleEntry {
  key: string;
  value: string;
  line: number;
}

export interface BlockEntry {
  index: number;
  id: string;
  preview: string;
  searchText: string;
  startLine: number;
  endLine: number;
}

export interface DocumentIndex {
  titles: TitleEntry[];
  blocks: BlockEntry[];
  hasTitleHeader: boolean;
  fountain: string;
}

export type FindingTarget =
  | {
      kind: "block";
      blockIndex: number;
      blockId: string;
      startLine: number;
      endLine: number;
      line: number;
      lineEnd: number;
      snippet: string;
    }
  | {
      kind: "title";
      key: string;
      line: number;
      lineEnd: number;
      snippet: string;
    }
  | {
      kind: "line";
      line: number;
      lineEnd: number;
      snippet: string;
    };

export function countNewlines(text: string): number {
  let count = 0;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) count++;
  }
  return count;
}

export function boundedRowCount(text: string, minRows = 6, maxRows = 24): number {
  let lines = 1;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      lines++;
      if (lines >= maxRows) return maxRows;
    }
  }
  return Math.max(minRows, Math.min(maxRows, lines + 1));
}

export function utf8Length(text: string): number {
  let total = 0;
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit < 128) total++;
    else if (unit < 2048) total += 2;
    else if (unit >= 0xd800 && unit <= 0xdbff) {
      i++;
      total += 4;
    } else total += 3;
  }
  return total;
}

export function extractLineContext(
  fountain: string,
  line: number,
  lineEnd: number,
  maxChars = 140,
): string {
  if (!fountain || line <= 0) return "";
  const endLine = Math.max(line, lineEnd);
  let current = 1;
  let pos = 0;
  while (current < line && pos < fountain.length) {
    const nl = fountain.indexOf("\n", pos);
    if (nl === -1) return "";
    pos = nl + 1;
    current++;
  }
  if (pos >= fountain.length) return "";
  const collected: string[] = [];
  let charCount = 0;
  while (current <= endLine && pos <= fountain.length) {
    const nl = fountain.indexOf("\n", pos);
    const sliceEnd = nl === -1 ? fountain.length : nl;
    let part = fountain.slice(pos, sliceEnd);
    if (part.endsWith("\r")) part = part.slice(0, -1);
    const trimmed = part.trim();
    if (trimmed) {
      collected.push(trimmed);
      charCount += trimmed.length;
    }
    if (nl === -1 || charCount >= maxChars + 16) break;
    pos = nl + 1;
    current++;
  }
  const joined = collected.join(" / ");
  if (joined.length <= maxChars) return joined;
  return joined.slice(0, maxChars - 3).trimEnd() + "...";
}

export function buildDocumentIndex(doc?: StudioDocument): DocumentIndex {
  if (!doc) {
    return {
      titles: [],
      blocks: [],
      hasTitleHeader: false,
      fountain: "",
    };
  }
  const keys = Object.keys(doc.titles).sort((a, b) => {
    if (a === "Title" && b !== "Title") return -1;
    if (b === "Title" && a !== "Title") return 1;
    return a < b ? -1 : a > b ? 1 : 0;
  });
  const hasTitleHeader =
    keys.length > 0 &&
    (!doc.fountain || doc.fountain.startsWith(keys[0] + ": "));
  const titles: TitleEntry[] = keys.map((key, i) => ({
    key,
    value: doc.titles[key] ?? "",
    line: hasTitleHeader ? i + 1 : 0,
  }));
  let currentLine = hasTitleHeader ? keys.length + 2 : 1;
  const blocks: BlockEntry[] = new Array(doc.blocks.length);
  for (let i = 0; i < doc.blocks.length; i++) {
    const source = doc.blocks[i].source;
    const span = countNewlines(source) + 1;
    const startLine = currentLine;
    const endLine = currentLine + span - 1;
    currentLine = endLine + 1;
    blocks[i] = {
      index: i,
      id: doc.blocks[i].id,
      preview: source.trim().slice(0, 72) || "Blank line",
      searchText: source.toLowerCase(),
      startLine,
      endLine,
    };
  }
  return {
    titles,
    blocks,
    hasTitleHeader,
    fountain: doc.fountain,
  };
}

export function filterOutline(
  blocks: BlockEntry[],
  query: string,
): BlockEntry[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return blocks;
  return blocks.filter((entry) => entry.searchText.includes(needle));
}

export function formatSpanLabel(line: number, lineEnd?: number): string {
  if (line <= 0) return "";
  const end = lineEnd && lineEnd > line ? lineEnd : line;
  return end > line ? `Lines ${line} to ${end}` : `Line ${line}`;
}

export function locateFinding(
  index: DocumentIndex,
  line: number,
  lineEnd?: number,
): FindingTarget | undefined {
  if (line <= 0) return undefined;
  const end = lineEnd && lineEnd >= line ? lineEnd : line;
  if (index.hasTitleHeader && line <= index.titles.length) {
    const title = index.titles[line - 1];
    const snippet =
      extractLineContext(index.fountain, line, end) ||
      `${title.key}: ${title.value}`;
    return {
      kind: "title",
      key: title.key,
      line,
      lineEnd: end,
      snippet,
    };
  }
  let lo = 0;
  let hi = index.blocks.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const entry = index.blocks[mid];
    if (line < entry.startLine) hi = mid - 1;
    else if (line > entry.endLine) lo = mid + 1;
    else {
      const snippet =
        extractLineContext(index.fountain, line, end) || entry.preview;
      return {
        kind: "block",
        blockIndex: entry.index,
        blockId: entry.id,
        startLine: entry.startLine,
        endLine: entry.endLine,
        line,
        lineEnd: end,
        snippet,
      };
    }
  }
  return {
    kind: "line",
    line,
    lineEnd: end,
    snippet: extractLineContext(index.fountain, line, end),
  };
}
