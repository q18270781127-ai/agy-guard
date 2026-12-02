import { readFile, writeFile } from "node:fs/promises";

const assets = new URL("../assets/", import.meta.url);
const logo = await readFile(new URL("logo.svg", assets), "utf8");
const shield = logo.slice(logo.indexOf(">") + 1, logo.lastIndexOf("</svg>")).trim();

function svg(width, height, title, description, body) {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="title desc">
  <title id="title">${title}</title>
  <desc id="desc">${description}</desc>
  <defs>
    <linearGradient id="background" x2="1" y2="1">
      <stop stop-color="#0c1e28"/>
      <stop offset=".62" stop-color="#0a1420"/>
      <stop offset="1" stop-color="#08131d"/>
    </linearGradient>
    <style>
      text { font-family: 'Segoe UI', system-ui, sans-serif; fill: #f4f8fc; }
      .mono { font-family: Consolas, 'Liberation Mono', monospace; }
      .muted { fill: #b1c2d0; }
      .mint { fill: #77edc5; }
      .sky { fill: #92ddff; }
      .amber { fill: #ffcf87; }
      .panel { fill: #101f2d; stroke: #304959; }
    </style>
  </defs>
  <rect width="${width}" height="${height}" fill="url(#background)"/>
${body}
</svg>
`;
}

const social = svg(1280, 640, "SafeLatch",
  "Shell-Aware Rewind &amp; Offline MCP/Plugin Security X-Ray. Follow an unintended shell edit from mutation to restore.", `  <rect x="22" y="22" width="1236" height="596" rx="28" fill="none" stroke="#2c4454"/>
  <path d="M72 534H1208" stroke="#314756"/>
  <g transform="translate(61 74) scale(.79)">
${shield.split(/\r?\n/).map((line) => `    ${line}`).join("\n")}
  </g>
  <text x="72" y="264" font-size="93" font-weight="750" letter-spacing="-4">SafeLatch</text>
  <text x="78" y="331" font-size="34" font-weight="650">Shell-Aware Rewind</text>
  <text x="78" y="375" class="muted" font-size="27">&amp; Offline MCP/Plugin Security X-Ray</text>
  <rect x="694" y="69" width="514" height="414" rx="20" fill="#0a1520" stroke="#386070"/>
  <path d="M694 116H1208" stroke="#2c4454"/>
  <circle cx="718" cy="93" r="4.5" fill="#ffcf87"/>
  <circle cx="734" cy="93" r="4.5" fill="#8cb2c3"/>
  <circle cx="750" cy="93" r="4.5" fill="#77edc5"/>
  <text x="778" y="99" class="mono muted" font-size="16">Recover a shell edit</text>
  <path d="M727 168V411" stroke="#3d5968" stroke-width="2"/>
  <circle cx="727" cy="170" r="6" fill="#ffcf87" stroke="#0a1520" stroke-width="2"/>
  <circle cx="727" cy="280" r="6" fill="#a3b9c8" stroke="#0a1520" stroke-width="2"/>
  <circle cx="727" cy="396" r="6" fill="#77edc5" stroke="#0a1520" stroke-width="2"/>
  <text x="751" y="171" class="amber" font-size="24" font-weight="650">A shell edit breaks config</text>
  <text x="751" y="201" class="mono muted" font-size="17">sed -i or &gt; changes config.json</text>
  <path d="M751 225H1174" stroke="#243b4b"/>
  <text x="751" y="282" font-size="24" font-weight="650">Native /rewind misses the edit</text>
  <text x="751" y="312" class="mono muted" font-size="17">Antigravity issue #851</text>
  <path d="M751 337H1174" stroke="#243b4b"/>
  <text x="751" y="396" class="mint" font-size="24" font-weight="650">Restore from the pre-write copy</text>
  <text x="751" y="426" class="mono muted" font-size="17">safelatch restore</text>
  <g font-size="17" font-weight="600">
    <rect x="72" y="555" width="167" height="39" rx="9" class="panel"/>
    <text x="91" y="580" class="mint">0 Runtime Deps</text>
    <rect x="251" y="555" width="132" height="39" rx="9" class="panel"/>
    <text x="272" y="580" class="mint">0 Network</text>
    <rect x="395" y="555" width="67" height="39" rx="9" class="panel"/>
    <text x="415" y="580" class="muted">MIT</text>
    <rect x="858" y="555" width="350" height="39" rx="9" class="panel"/>
    <text x="875" y="580" class="sky">Antigravity / Claude Code / Cursor</text>
  </g>`);

const flow = svg(960, 360, "SafeLatch shell rewind",
  "PreToolUse parses supported operations, records a content-addressed pre-write snapshot, and makes CLI diff and restore available.", `  <rect x="12" y="12" width="936" height="336" rx="20" fill="none" stroke="#2c4454"/>
  <text x="32" y="64" font-size="34" font-weight="700" letter-spacing="-.7">Shell rewind</text>
  <text x="33" y="91" class="muted" font-size="17">From a supported tool call to a verified restore</text>
  <g fill="none" stroke="#78cdbc" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M309 192H330m-6-6 6 6-6 6"/>
    <path d="M628 192H649m-6-6 6 6-6 6"/>
  </g>
  <g>
    <rect x="32" y="115" width="272" height="153" rx="13" class="panel"/>
    <rect x="344" y="115" width="272" height="153" rx="13" class="panel"/>
    <rect x="656" y="115" width="272" height="153" rx="13" class="panel"/>
  </g>
  <g class="mono" font-size="15" font-weight="600">
    <text x="51" y="145" class="sky">PreToolUse</text>
    <text x="363" y="145" class="sky">sha256</text>
    <text x="675" y="145" class="mint">CLI only</text>
  </g>
  <g font-size="21" font-weight="650">
    <text x="51" y="180">Parse tool and command</text>
    <text x="363" y="180">Snapshot before write</text>
    <text x="675" y="180">Inspect and restore</text>
  </g>
  <g class="mono muted" font-size="15">
    <text x="51" y="216">edit_file</text>
    <text x="51" y="240">sed -i / &gt; / PowerShell</text>
    <text x="363" y="216">Content-addressed bytes</text>
    <text x="363" y="240">~/.safelatch/snapshots</text>
    <text x="675" y="216">safelatch diff</text>
    <text x="675" y="240">restore --yes</text>
  </g>
  <path d="M32 288H928" stroke="#314756"/>
  <g font-size="16">
    <text x="33" y="319" class="mono mint">G004</text>
    <text x="89" y="319" class="muted">Protect guard configuration</text>
    <text x="520" y="319" class="mono sky">audit --sarif</text>
    <text x="658" y="319" class="muted">Export offline audit findings</text>
  </g>`);

await Promise.all([
  writeFile(new URL("social-preview.svg", assets), social),
  writeFile(new URL("rewind-flow.svg", assets), flow),
]);
