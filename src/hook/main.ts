import {
  handlePreToolUsePayload,
  handleSessionStartPayload,
  type HookInputPayload,
} from "./handler.js";

function readStdinWithTimeout(timeoutMs: number): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let settled = false;
    const finish = (text: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(text);
    };
    const timer = setTimeout(() => finish(""), timeoutMs);
    process.stdin.on("data", (chunk: Buffer | string) => {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
    });
    process.stdin.on("error", () => finish(""));
    process.stdin.on("end", () => finish(Buffer.concat(chunks).toString("utf8")));
  });
}

async function runCliHook(): Promise<void> {
  const mode = process.argv[2] ?? "pre-tool-use";
  const raw = await readStdinWithTimeout(3500);
  let payload: HookInputPayload = {};
  try {
    if (raw.trim()) {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        payload = parsed as HookInputPayload;
      }
    }
  } catch {
    payload = {};
  }

  const out =
    mode === "session-start"
      ? handleSessionStartPayload(payload)
      : handlePreToolUsePayload(payload);

  process.stdout.write(`${JSON.stringify(out)}\n`, () => {
    process.exit(0);
  });
}

void runCliHook();
