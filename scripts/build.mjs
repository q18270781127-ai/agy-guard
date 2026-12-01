import { build } from "esbuild";
import { promises as fs } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const distDir = path.join(rootDir, "dist");

const entrypoints = [
  {
    in: path.join(rootDir, "src", "hook", "main.ts"),
    out: path.join(distDir, "hook.mjs"),
    banner: "// SafeLatch Hook Entrypoint (bundled zero-dependency ESM)\n",
    executable: false,
  },
  {
    in: path.join(rootDir, "src", "mcp", "server.ts"),
    out: path.join(distDir, "mcp-server.mjs"),
    banner: "#!/usr/bin/env node\n// SafeLatch MCP Stdio Server (bundled zero-dependency ESM)\n",
    executable: true,
  },
  {
    in: path.join(rootDir, "src", "cli", "main.ts"),
    out: path.join(distDir, "cli.mjs"),
    banner: "#!/usr/bin/env node\n// SafeLatch CLI (bundled zero-dependency ESM)\n",
    executable: true,
  },
];

await fs.mkdir(distDir, { recursive: true });

for (const entry of entrypoints) {
  await build({
    entryPoints: [entry.in],
    outfile: entry.out,
    bundle: true,
    platform: "node",
    target: "node20",
    format: "esm",
    minify: false,
    sourcemap: false,
    legalComments: "none",
    banner: { js: entry.banner },
  });
  if (entry.executable && process.platform !== "win32") {
    await fs.chmod(entry.out, 0o755);
  }
  const stat = await fs.stat(entry.out);
  const rel = path.relative(rootDir, entry.out);
  console.log(`Built ${rel} (${(stat.size / 1024).toFixed(1)} KB)`);
}

if (process.platform !== "win32") {
  for (const scriptRel of ["scripts/hook.mjs", "scripts/install.mjs", "install.sh"]) {
    const scriptPath = path.join(rootDir, scriptRel);
    try {
      await fs.chmod(scriptPath, 0o755);
    } catch {
      // Ignore missing optional helper scripts
    }
  }
}
