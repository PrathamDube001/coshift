import { MAX_PYTHON_FILE_BYTES, MAX_PYTHON_FILE_LABEL } from "./types";
import type { PlaygroundSource } from "./types";

export class PythonFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PythonFileError";
  }
}

export function displayFileName(name: string): string {
  const base = name.split(/[\\/]/).pop()?.trim();
  return base && base.length > 0 ? base : "untitled.py";
}

export function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kilobytes = bytes / 1024;
  if (kilobytes < 1024) return `${kilobytes.toFixed(1)} KB`;
  return `${(kilobytes / 1024).toFixed(2)} MB`;
}

export function splitCodeLines(code: string): string[] {
  if (code.length === 0) return [];
  return code.split(/\r\n|\n|\r/);
}

/**
 * Picks the dominant line ending from source text. Diff rows are rendered as
 * individual lines, so the original ending is restored when the complete diff
 * is copied to the clipboard.
 */
export function detectLineEnding(text: string | null | undefined): "\r\n" | "\n" | "\r" {
  if (!text) return "\n";

  let crlf = 0;
  let lf = 0;
  let cr = 0;
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 13) {
      if (text.charCodeAt(index + 1) === 10) {
        crlf += 1;
        index += 1;
      } else {
        cr += 1;
      }
    } else if (code === 10) {
      lf += 1;
    }
  }

  if (crlf >= lf && crlf >= cr && crlf > 0) return "\r\n";
  if (cr > lf && cr > 0) return "\r";
  return "\n";
}

export function proposedFileName(originalName: string): string {
  const stem = displayFileName(originalName)
    .replace(/\.py$/i, "")
    .replace(/[^a-zA-Z0-9._-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^[.-]+|[.-]+$/g, "")
    .slice(0, 80);
  return `${stem || "source"}.proposed.py`;
}

function readArrayBuffer(file: File): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(reader.result);
      } else {
        reject(new PythonFileError("The selected file could not be read as binary data."));
      }
    };
    reader.onerror = () => {
      reject(new PythonFileError("The selected file could not be read. Try choosing it again."));
    };
    reader.onabort = () => {
      reject(new PythonFileError("Reading the selected file was cancelled."));
    };
    reader.readAsArrayBuffer(file);
  });
}

/**
 * Read a Python file locally. Choosing or dropping a file does not send it
 * anywhere; the Playground only POSTs its contents after the user presses
 * Analyze.
 */
export async function readPythonFile(file: File): Promise<PlaygroundSource> {
  const name = displayFileName(file.name);

  if (!/\.py$/i.test(name)) {
    throw new PythonFileError("Only Python files with a .py extension are supported.");
  }

  if (file.size === 0) {
    throw new PythonFileError("This file is empty. Choose a non-empty Python file.");
  }

  if (file.size > MAX_PYTHON_FILE_BYTES) {
    throw new PythonFileError(
      `This file is ${formatFileSize(file.size)}. The playground accepts files up to ${MAX_PYTHON_FILE_LABEL}.`,
    );
  }

  const buffer = await readArrayBuffer(file);
  const bytes = new Uint8Array(buffer);

  if (bytes.includes(0)) {
    throw new PythonFileError(
      "This file contains binary data and cannot be displayed as Python source.",
    );
  }

  let content: string;
  try {
    content = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new PythonFileError("This file is not valid UTF-8 text. Save it as UTF-8 and try again.");
  }

  if (content.length === 0) {
    throw new PythonFileError("This file is empty. Choose a non-empty Python file.");
  }

  return {
    name,
    size: file.size,
    content,
    lineCount: splitCodeLines(content).length,
  };
}
