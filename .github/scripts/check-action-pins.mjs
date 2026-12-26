// Supply-chain ratchet: every GitHub Actions `uses:` is pinned to a full commit SHA and names
// its release, every `services.*.image` is pinned to a `@sha256:` digest (never `-alpine`
// PostgreSQL), and every `npm ci` in workflows/actions, `render.yaml`, or `Dockerfile` passes
// `--ignore-scripts`. Fleet rule: mule-fleet-docs jobs.md items 58 & 77. Keep this file
// byte-identical across the fleet; change it in every repo or none.
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const PREFIX = "check-action-pins:";
const USES = /^\s*(?:-\s+)?uses:\s*(['"]?)([^'"\s#]+)\1\s*(#.*)?$/;
const ACTION_PIN = /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/;
const VERSION_TAG = /^#\s+v\d+(?:\.\d+\.\d+)?\b/;
const DOCKER_ACTION = /^docker:\/\/\S+@sha256:[0-9a-f]{64}$/;
const IMAGE_PREFIX = "(?:[A-Za-z0-9][\\w.-]*(?::\\d+)?\\/)?";
const IMAGE_PATH = "[A-Za-z0-9][\\w.-]*(?:\\/[A-Za-z0-9][\\w.-]*)*(?::[\\w][\\w.-]*)?";
const IMAGE_DIGEST = new RegExp(`^${IMAGE_PREFIX}${IMAGE_PATH}@sha256:[0-9a-f]{64}$`);
const BLOCK_SCALAR = /^([|>])(?:([+-])([1-9])?|([1-9])([+-])?)?\s*(?:#.*)?$/;
const QUOTED_KEY = "\"((?:[^\"\\\\]|\\\\.)+)\"|'((?:[^']|'')+)'";
const PLAIN_KEY = "([^\\s\"'#:{\\[\\],!&*|>@`](?:[^\\s\"':]|:(?!\\s|$|['\"{\\[]))*)";
const KEY_LINE = new RegExp(`^(?:${QUOTED_KEY}|${PLAIN_KEY})\\s*:(?:\\s+(.*)|(['"{[].*)|\\s*)$`);
const SHELL_KEYWORDS = new Set("if then elif else do while until ! { }".split(" "));
const SHELL_WRAPPERS = new Set(["command", "time", "nohup", "corepack"]);
const ENV_VALUE_FLAGS = new Set(["-u", "--unset", "-C", "--chdir"]);
const SUDO_VALUE_FLAGS = new Set("-u --user -g --group -C --chdir -h -p -r -t -T".split(" "));
const TIMEOUT_VALUE_FLAGS = new Set(["-k", "--kill-after", "-s", "--signal"]);
const NPM_CI_SUBCOMMANDS = new Set([
  "ci",
  "clean-install",
  "install-clean",
  "ic",
  "cit",
  "install-ci-test",
  "clean-install-test",
  "cleanInstall",
]);
const NPM_VALUE_FLAGS = new Set([
  "--prefix",
  "-C",
  "--cache",
  "--loglevel",
  "-L",
  "--registry",
  "--userconfig",
  "--globalconfig",
  "--workspace",
  "-w",
  "--omit",
  "--include",
  "--audit-level",
  "--tag",
  "--scope",
  "--cafile",
  "--proxy",
  "--https-proxy",
  "--noproxy",
  "--cert",
  "--key",
  "--script-shell",
  "--shell",
  "--before",
  "--location",
  "--color",
  "--fetch-retries",
  "--fetch-retry-mintimeout",
  "--fetch-retry-maxtimeout",
  "--fetch-timeout",
  "--maxsockets",
  "--cpu",
  "--os",
  "--libc",
  "--otp",
  "--install-strategy",
  "--min-release-age",
  "--sbom-format",
  "--sbom-type",
  "--format",
]);
const WORKFLOW_RUN_KEYS = new Set(["run"]);
const RENDER_KEYS = new Set(["buildCommand", "preDeployCommand", "startCommand", "dockerCommand"]);
const ENV_ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/;
const SHELL_BIN = /^(?:ba|da|a|z)?sh(?:\.exe)?$/i;
const DOCKER_BARE_HEREDOC = /^<<(-)?(?:\\([^\s]+)|'([^']+)'|"([^"]+)"|([^\s'"]+))\s*$/;
const DOCKER_HEREDOC_TOKEN = /<<(-)?(?:\\([^\s]+)|'([^']+)'|"([^"]+)"|([^\s'"]+))/g;

function collectWorkflowFiles(rootDir) {
  const files = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const fullPath = join(dir, name);
      if (statSync(fullPath).isDirectory()) walk(fullPath);
      else if (/\.ya?ml$/.test(name)) files.push(fullPath);
    }
  };
  for (const sub of [".github/workflows", ".github/actions"]) {
    const dir = join(rootDir, sub);
    if (existsSync(dir)) walk(dir);
  }
  return files.sort();
}

function isValidActionRef(ref, comment) {
  if (ref.startsWith("./")) return true;
  if (ref.startsWith("docker://")) return DOCKER_ACTION.test(ref);
  return ACTION_PIN.test(ref) && VERSION_TAG.test(comment);
}

function parseImageValue(raw) {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("#")) return null;
  if (trimmed.startsWith("'") || trimmed.startsWith('"')) {
    const quote = trimmed[0];
    const end = trimmed.indexOf(quote, 1);
    if (end === -1) return null;
    const after = trimmed.slice(end + 1);
    if (after && !/^\s+(?:#.*)?$/.test(after)) return null;
    return trimmed.slice(1, end);
  }
  const match = /^([^\s#'"]+)(?:\s+#.*)?$/.exec(trimmed);
  return match ? match[1] : null;
}

function isAlpinePostgres(ref) {
  if (!ref) return false;
  const withoutDigest = ref.split("@")[0];
  const slash = withoutDigest.lastIndexOf("/");
  const nameAndTag = slash === -1 ? withoutDigest : withoutDigest.slice(slash + 1);
  const colon = nameAndTag.indexOf(":");
  if (colon === -1) return false;
  const repoName = nameAndTag.slice(0, colon);
  const tag = nameAndTag.slice(colon + 1);
  return /^postgres(?:ql)?$/i.test(repoName) && /(?:^|[-_])alpine/i.test(tag);
}

function isServiceImageContext(stack, key) {
  if (key !== "image" || stack.length !== 4) return false;
  return stack[0].key === "jobs" && stack[2].key === "services";
}

function isJobOrServiceHeader(stack, key) {
  if (stack.length === 0) return key === "jobs";
  if (stack.length === 1) return stack[0].key === "jobs";
  if (stack.length === 2) return stack[0].key === "jobs" && key === "services";
  return stack.length === 3 && stack[0].key === "jobs" && stack[2].key === "services";
}

function isStepRunContext(stack, key) {
  if (key !== "run") return false;
  if (stack.length === 4) {
    return stack[0].key === "jobs" && stack[2].key === "steps" && stack[3].key === null;
  }
  if (stack.length === 3) {
    return stack[0].key === "runs" && stack[1].key === "steps" && stack[2].key === null;
  }
  return false;
}

function isStepsHeader(stack, key) {
  if (key !== "steps") return false;
  if (stack.length === 2) return stack[0].key === "jobs";
  return stack.length === 1 && stack[0].key === "runs";
}

function isDirectStepsContext(stack) {
  if (stack.length === 3 && stack[0].key === "jobs" && stack[2].key === "steps") return true;
  if (stack.length === 4 && stack[0].key === "jobs" && stack[2].key === "steps") {
    return stack[3].key === null;
  }
  if (stack.length === 2 && stack[0].key === "runs" && stack[1].key === "steps") return true;
  if (stack.length === 3 && stack[0].key === "runs" && stack[1].key === "steps") {
    return stack[2].key === null;
  }
  return false;
}

function hasInlineBody(rest) {
  const cleaned = rest.replace(/(?:^|\s)#.*$/, "").trim();
  if (!cleaned || /^\{\s*\}$/.test(cleaned)) return false;
  return cleaned !== "null" && cleaned !== "~";
}

function popSequenceScope(stack, indent) {
  while (stack.length > 0) {
    const top = stack.at(-1);
    if (top.indent > indent || (top.indent === indent && top.key === null)) stack.pop();
    else break;
  }
}

function appendViolations(messages, items, description) {
  if (items.length === 0) return;
  messages.push(`${PREFIX} ${items.length} ${description}`);
  for (const item of items) messages.push(`  ${item}`);
}

function stripYamlPlainComment(text) {
  const idx = text.search(/(?:^|\s)#/);
  return (idx === -1 ? text : text.slice(0, idx)).trimEnd();
}

function scanSingleQuoted(raw, startIndex) {
  let text = "";
  for (let i = startIndex; i < raw.length; i += 1) {
    if (raw[i] === "'") {
      if (raw[i + 1] === "'") {
        text += "'";
        i += 1;
      } else {
        return { text, closed: true, end: i + 1 };
      }
    } else {
      text += raw[i];
    }
  }
  return { text, closed: false, end: raw.length };
}

function scanDoubleQuoted(raw, startIndex) {
  let text = "";
  let escapedEol = false;
  for (let i = startIndex; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '"') return { text, closed: true, end: i + 1, escapedEol: false };
    if (ch === "\\") {
      if (i + 1 >= raw.length) {
        escapedEol = true;
        break;
      }
      const next = raw[i + 1];
      i += 1;
      if (next === "n") text += "\n";
      else if (next === "r") text += "\r";
      else if (next === "t") text += "\t";
      else text += next;
    } else {
      text += ch;
    }
  }
  return { text, closed: false, end: raw.length, escapedEol };
}

function createFlowState(allowedKeys, indent, checkUses = false) {
  return { allowedKeys, indent, checkUses, stack: [], objDepth: 0, active: null };
}

function isDirectFlowEntry(stack) {
  if (stack.length === 1) return stack[0] === "{" || stack[0] === "[";
  return stack.length === 2 && stack[0] === "[" && stack[1] === "{";
}

function peekFlowComment(text, start) {
  let p = start;
  const n = text.length;
  const skip = () => {
    while (p < n && (text[p] === " " || text[p] === "\t")) p += 1;
  };
  skip();
  if (p < n && text[p] === "#") return text.slice(p).trim();
  if (p < n && text[p] === ",") {
    p += 1;
    skip();
    return p < n && text[p] === "#" ? text.slice(p).trim() : "";
  }
  let closed = false;
  while (p < n && (text[p] === "}" || text[p] === "]")) {
    closed = true;
    p += 1;
    skip();
    if (p < n && text[p] === "#") return text.slice(p).trim();
  }
  if (closed && p < n && text[p] === ",") {
    p += 1;
    skip();
    if (p < n && text[p] === "#") return text.slice(p).trim();
  }
  return "";
}

function finishFlowValue(flow, active, trailingComment, ctx) {
  if (!active.direct) return;
  if (flow.checkUses && active.key === "uses") {
    ctx.state.usesSeen += 1;
    const ref = active.chunks
      .map((chunk) => chunk.text)
      .join(" ")
      .trim();
    const line = active.chunks[0]?.line ?? active.startLine;
    const comment = (active.inlineComment || trailingComment || "").trim();
    if (!ref || !isValidActionRef(ref, comment)) {
      const excerpt = (ctx.lines[line - 1] ?? "").trim();
      ctx.state.unpinnedUses.push(`${ctx.file}:${line}: ${excerpt}`);
    }
    return;
  }
  if (flow.allowedKeys.has(active.key) && active.chunks.length > 0) {
    inspectShellChunks(active.chunks, ctx);
  }
}

function flushFlowState(flow, ctx) {
  if (flow && flow.active !== null) {
    if (!flow.active.isKeyOrItem) finishFlowValue(flow, flow.active, "", ctx);
    flow.active = null;
  }
}

function stepFlowLine(flow, text, lineNumber, ctx) {
  let i = 0;
  const n = text.length;
  const skipWs = () => {
    while (i < n && (text[i] === " " || text[i] === "\t")) i += 1;
  };
  const readPlainFlow = () => {
    const start = i;
    while (i < n && text[i] !== "," && text[i] !== "}" && text[i] !== "]") {
      if (text[i] === "#" && (i === start || /\s/.test(text[i - 1]))) break;
      i += 1;
    }
    return text.slice(start, i).trim();
  };
  const readColonValue = (key, direct) => {
    i += 1;
    skipWs();
    const makeActive = (kind, chunks, noSpace = false, inlineComment = "") => ({
      key: key ?? "",
      direct,
      kind,
      chunks,
      sawBlank: false,
      noSpace,
      startLine: lineNumber,
      inlineComment,
      isKeyOrItem: false,
    });
    if (i >= n || text[i] === "#") {
      if (key) flow.active = makeActive("await", []);
      return true;
    }
    if (text[i] === "{" || text[i] === "[") {
      if (flow.checkUses && direct && key === "uses") {
        ctx.state.usesSeen += 1;
        const excerpt = (ctx.lines[lineNumber - 1] ?? "").trim();
        ctx.state.unpinnedUses.push(`${ctx.file}:${lineNumber}: ${excerpt}`);
      }
      return false;
    }
    if (text[i] === "," || text[i] === "}" || text[i] === "]") {
      if (key) finishFlowValue(flow, makeActive("plain", []), peekFlowComment(text, i), ctx);
      return false;
    }
    if (text[i] === "'" || text[i] === '"') {
      const kind = text[i] === "'" ? "single" : "double";
      const q = kind === "single" ? scanSingleQuoted(text, i + 1) : scanDoubleQuoted(text, i + 1);
      const chunks = q.text ? [{ line: lineNumber, text: q.text }] : [];
      if (!q.closed) {
        if (key) flow.active = makeActive(kind, chunks, Boolean(q.escapedEol));
        return true;
      }
      i = q.end;
      if (key) finishFlowValue(flow, makeActive(kind, chunks), peekFlowComment(text, i), ctx);
      return false;
    }
    const val = readPlainFlow();
    const chunks = val ? [{ line: lineNumber, text: val }] : [];
    if (i < n && (text[i] === "," || text[i] === "}" || text[i] === "]")) {
      if (key) finishFlowValue(flow, makeActive("plain", chunks), peekFlowComment(text, i), ctx);
      return false;
    }
    const comment = i < n && text[i] === "#" ? text.slice(i).trim() : "";
    if (key) flow.active = makeActive("plain", chunks, false, comment);
    return true;
  };

  if (flow.active !== null) {
    const act = flow.active;
    if (act.kind === "single" || act.kind === "double") {
      const scan = act.kind === "single" ? scanSingleQuoted : scanDoubleQuoted;
      const q = scan(text, i);
      const sep = act.noSpace ? "" : act.sawBlank ? "\n" : " ";
      act.sawBlank = false;
      act.noSpace = Boolean(q.escapedEol);
      if (act.isKeyOrItem) {
        act.keyBuf = act.keyBuf ? act.keyBuf + sep + q.text : q.text;
        if (!q.closed) return flow;
        i = q.end;
        flow.active = null;
        skipWs();
        if (i < n && text[i] === ":") {
          if (readColonValue(act.keyBuf, isDirectFlowEntry(flow.stack))) return flow;
        }
      } else {
        if (q.text) act.chunks.push({ line: lineNumber, text: q.text, sep });
        if (!q.closed) return flow;
        i = q.end;
        finishFlowValue(flow, act, peekFlowComment(text, i), ctx);
        flow.active = null;
      }
    } else {
      skipWs();
      if (i >= n || text[i] === "#") {
        if (i < n && act.kind === "plain" && !act.inlineComment) {
          act.inlineComment = text.slice(i).trim();
        }
        return flow;
      }
      if (act.kind === "await" && (text[i] === "{" || text[i] === "[")) {
        if (flow.checkUses && act.direct && act.key === "uses") {
          ctx.state.usesSeen += 1;
          const excerpt = (ctx.lines[act.startLine - 1] ?? "").trim();
          ctx.state.unpinnedUses.push(`${ctx.file}:${act.startLine}: ${excerpt}`);
        }
        flow.active = null;
      } else if (text[i] === "," || text[i] === "}" || text[i] === "]") {
        finishFlowValue(flow, act, peekFlowComment(text, i), ctx);
        flow.active = null;
      } else if (act.kind === "await" && (text[i] === "'" || text[i] === '"')) {
        const kind = text[i] === "'" ? "single" : "double";
        const q = kind === "single" ? scanSingleQuoted(text, i + 1) : scanDoubleQuoted(text, i + 1);
        act.kind = kind;
        act.noSpace = Boolean(q.escapedEol);
        if (q.text) act.chunks.push({ line: lineNumber, text: q.text });
        if (!q.closed) return flow;
        i = q.end;
        finishFlowValue(flow, act, peekFlowComment(text, i), ctx);
        flow.active = null;
      } else {
        const part = readPlainFlow();
        const sep = act.chunks.length === 0 ? undefined : act.sawBlank ? "\n" : " ";
        act.sawBlank = false;
        act.kind = "plain";
        if (part) act.chunks.push({ line: lineNumber, text: part, sep });
        if (i < n && (text[i] === "," || text[i] === "}" || text[i] === "]")) {
          finishFlowValue(flow, act, peekFlowComment(text, i), ctx);
          flow.active = null;
        } else {
          if (i < n && text[i] === "#") act.inlineComment = text.slice(i).trim();
          return flow;
        }
      }
    }
  }

  while (i < n) {
    skipWs();
    if (i >= n || text[i] === "#") break;
    const iterStart = i;
    const ch = text[i];
    if (ch === "{") {
      flow.stack.push("{");
      flow.objDepth += 1;
      i += 1;
      continue;
    }
    if (ch === "[") {
      flow.stack.push("[");
      i += 1;
      continue;
    }
    if (ch === "}") {
      const openIdx = flow.stack.lastIndexOf("{");
      if (openIdx !== -1) {
        while (flow.stack.length > openIdx) {
          if (flow.stack.pop() === "{") flow.objDepth -= 1;
        }
      }
      i += 1;
      continue;
    }
    if (ch === "]") {
      const openIdx = flow.stack.lastIndexOf("[");
      if (openIdx !== -1) {
        while (flow.stack.length > openIdx) {
          if (flow.stack.pop() === "{") flow.objDepth -= 1;
        }
      }
      i += 1;
      continue;
    }
    if (ch === ",") {
      i += 1;
      continue;
    }

    let key = null;
    if (ch === "'" || ch === '"') {
      const kind = ch === "'" ? "single" : "double";
      const q = kind === "single" ? scanSingleQuoted(text, i + 1) : scanDoubleQuoted(text, i + 1);
      if (!q.closed) {
        flow.active = {
          key: "",
          direct: false,
          kind,
          chunks: [],
          sawBlank: false,
          noSpace: Boolean(q.escapedEol),
          startLine: lineNumber,
          inlineComment: "",
          isKeyOrItem: true,
          keyBuf: q.text,
        };
        break;
      }
      key = q.text;
      i = q.end;
    } else {
      const start = i;
      while (i < n && !/[,\]{}[]/.test(text[i])) {
        if (text[i] === "#" && (i === start || /\s/.test(text[i - 1]))) break;
        if (text[i] === ":" && (i + 1 >= n || /[\s,[\]{}]/.test(text[i + 1]))) break;
        i += 1;
      }
      key = text.slice(start, i).trim();
    }
    skipWs();
    if (i >= n || text[i] !== ":") {
      if (i === iterStart) i += 1;
      continue;
    }
    if (readColonValue(key, isDirectFlowEntry(flow.stack))) break;
    if (i === iterStart) i += 1;
  }
  if (flow.stack.length === 0) {
    flushFlowState(flow, ctx);
    return null;
  }
  return flow;
}

function buildSource(chunks) {
  let src = "";
  const lineAt = [];
  for (let i = 0; i < chunks.length; i += 1) {
    const { line, text, sep } = chunks[i];
    if (i > 0 && sep) {
      src += sep;
      lineAt.push(chunks[i - 1].line);
    }
    for (let j = 0; j < text.length; j += 1) {
      src += text[j];
      lineAt.push(line);
    }
  }
  return { src, lineAt };
}

function consumeBalancedParens(src, openIndex) {
  let i = openIndex + 1;
  let depth = 1;
  while (i < src.length && depth > 0) {
    const ch = src[i];
    if (ch === "\\") {
      i += 2;
    } else if (ch === "#" && (i === openIndex + 1 || /[\s;(]/.test(src[i - 1]))) {
      while (i < src.length && src[i] !== "\n") i += 1;
    } else if (ch === "'") {
      i += 1;
      while (i < src.length && src[i] !== "'") i += 1;
      if (i < src.length) i += 1;
    } else if (ch === '"') {
      i += 1;
      while (i < src.length && src[i] !== '"') {
        if (src[i] === "\\") i += 2;
        else if (src[i] === "$" && src[i + 1] === "(") i = consumeBalancedParens(src, i + 1);
        else i += 1;
      }
      if (i < src.length) i += 1;
    } else if (ch === "(") {
      depth += 1;
      i += 1;
    } else if (ch === ")") {
      depth -= 1;
      i += 1;
    } else {
      i += 1;
    }
  }
  return i;
}

function consumeGhaExpr(src, start) {
  let i = start + 3;
  while (i < src.length) {
    if (src[i] === "'") {
      i += 1;
      while (i < src.length) {
        if (src[i] === "'") {
          if (src[i + 1] === "'") i += 2;
          else {
            i += 1;
            break;
          }
        } else {
          i += 1;
        }
      }
    } else if (src[i] === "}" && src[i + 1] === "}") {
      return i + 2;
    } else {
      i += 1;
    }
  }
  return i;
}

function readCommandSub(src, i, lineAt, nested) {
  const pushNested = (from, to) => {
    if (to > from) nested.push({ src: src.slice(from, to), lineAt: lineAt.slice(from, to) });
  };
  if (src[i] === "$" && src[i + 1] === "(") {
    const end = consumeBalancedParens(src, i + 1);
    const innerEnd = src[end - 1] === ")" ? end - 1 : end;
    pushNested(i + 2, innerEnd);
    return { next: end, text: src.slice(i, end), lines: lineAt.slice(i, end) };
  }
  if (src[i] === "`") {
    const subStart = i + 1;
    let end = subStart;
    while (end < src.length && src[end] !== "`") {
      if (src[end] === "\\") end += 2;
      else end += 1;
    }
    pushNested(subStart, end);
    const next = end < src.length ? end + 1 : end;
    return { next, text: "`", lines: [lineAt[i]] };
  }
  return null;
}

function readRedirectOp(src, i) {
  if (src.startsWith("<<<", i) || src.startsWith("&>>", i)) return { len: 3, hasTarget: false };
  if (src.startsWith("<<-", i)) return { len: 3, hasTarget: false, heredoc: true, stripTabs: true };
  if (src.startsWith("<<", i)) return { len: 2, hasTarget: false, heredoc: true, stripTabs: false };
  if (src.startsWith(">|", i) || src.startsWith("&>", i) || src.startsWith(">>", i)) {
    return { len: 2, hasTarget: false };
  }
  if (src.startsWith("<>", i)) return { len: 2, hasTarget: false };
  if (src.startsWith(">&", i) || src.startsWith("<&", i)) {
    let end = i + 2;
    while (end < src.length && /[0-9-]/.test(src[end])) end += 1;
    return { len: end - i, hasTarget: end > i + 2 };
  }
  if (src[i] === ">" || src[i] === "<") return { len: 1, hasTarget: false };
  return null;
}

function commandStartsShell(tokens) {
  const { words, idx } = unwrapCommandPrefix(tokens, () => {});
  if (idx >= words.length) return false;
  return SHELL_BIN.test(commandBasename(words[idx].value));
}

function tokenizeShell(src, lineAt) {
  const commands = [];
  const nested = [];
  let current = [];
  let pendingHeredocs = [];
  let awaitHeredoc = null;

  const flush = () => {
    if (current.length > 0) {
      const isShell = commandStartsShell(current);
      for (const h of pendingHeredocs) {
        if (h.isShell === null) h.isShell = isShell;
      }
      commands.push(current);
      current = [];
    }
  };

  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === " " || ch === "\t" || ch === "\r") {
      i += 1;
      continue;
    }
    if (ch === "\n") {
      flush();
      i += 1;
      if (pendingHeredocs.length > 0) {
        for (const doc of pendingHeredocs) {
          const bodyStart = i;
          let bodyEnd = i;
          while (i < n) {
            const lineStart = i;
            let lineEnd = src.indexOf("\n", i);
            if (lineEnd === -1) lineEnd = n;
            const lineText = src.slice(lineStart, lineEnd);
            const compare = doc.stripTabs ? lineText.replace(/^\t+/, "") : lineText;
            i = lineEnd < n ? lineEnd + 1 : n;
            if (compare === doc.delimiter) break;
            bodyEnd = lineEnd;
          }
          if (doc.isShell && bodyEnd > bodyStart) {
            nested.push({
              src: src.slice(bodyStart, bodyEnd),
              lineAt: lineAt.slice(bodyStart, bodyEnd),
            });
          }
        }
        pendingHeredocs = [];
        awaitHeredoc = null;
      }
      continue;
    }
    if (ch === "#") {
      while (i < n && src[i] !== "\n") i += 1;
      continue;
    }
    if ((ch === "<" || ch === ">") && src[i + 1] === "(") {
      const end = consumeBalancedParens(src, i + 1);
      const innerEnd = src[end - 1] === ")" ? end - 1 : end;
      if (innerEnd > i + 2) {
        nested.push({ src: src.slice(i + 2, innerEnd), lineAt: lineAt.slice(i + 2, innerEnd) });
      }
      current.push({
        value: src.slice(i, end),
        line: lineAt[i],
        charLines: lineAt.slice(i, end),
      });
      i = end;
      continue;
    }
    const redir = readRedirectOp(src, i);
    if (redir) {
      current.push({
        value: src.slice(i, i + redir.len),
        line: lineAt[i],
        isRedirect: true,
        hasTarget: redir.hasTarget,
      });
      if (redir.heredoc) awaitHeredoc = { stripTabs: redir.stripTabs };
      i += redir.len;
      continue;
    }
    if (src.startsWith("&&", i) || src.startsWith("||", i) || src.startsWith("|&", i)) {
      flush();
      i += 2;
      continue;
    }
    if (ch === ";" || ch === "|" || ch === "&" || ch === "(" || ch === ")") {
      flush();
      i += 1;
      continue;
    }

    const wordStart = i;
    let tokenLine = lineAt[i];
    let value = "";
    const charLines = [];
    let quoted = false;
    const appendText = (str, linesSlice) => {
      value += str;
      for (let k = 0; k < str.length; k += 1) charLines.push(linesSlice[k] ?? tokenLine);
    };
    while (i < n) {
      const c = src[i];
      if (
        c === " " ||
        c === "\t" ||
        c === "\r" ||
        c === "\n" ||
        c === ";" ||
        c === "|" ||
        c === "&" ||
        c === "(" ||
        c === ")"
      ) {
        break;
      }
      if (c === ">" || c === "<") {
        if (!quoted && /^\d+$/.test(value)) {
          const fdRedir = readRedirectOp(src, i);
          if (fdRedir) {
            current.push({
              value: value + src.slice(i, i + fdRedir.len),
              line: tokenLine,
              isRedirect: true,
              hasTarget: fdRedir.hasTarget,
            });
            if (fdRedir.heredoc) awaitHeredoc = { stripTabs: fdRedir.stripTabs };
            i += fdRedir.len;
            value = "";
            charLines.length = 0;
            quoted = false;
            break;
          }
        }
        break;
      }
      if (src.startsWith("${{", i)) {
        const end = consumeGhaExpr(src, i);
        appendText(src.slice(i, end), lineAt.slice(i, end));
        i = end;
      } else if (c === "$" && src[i + 1] === "'") {
        quoted = true;
        i += 2;
        while (i < n && src[i] !== "'") {
          if (src[i] === "\\" && i + 1 < n) {
            appendText(src[i + 1], [lineAt[i + 1]]);
            i += 2;
          } else {
            appendText(src[i], [lineAt[i]]);
            i += 1;
          }
        }
        if (i < n) i += 1;
      } else if (c === "'") {
        quoted = true;
        i += 1;
        while (i < n && src[i] !== "'") {
          appendText(src[i], [lineAt[i]]);
          i += 1;
        }
        if (i < n) i += 1;
      } else if (c === '"') {
        quoted = true;
        i += 1;
        while (i < n && src[i] !== '"') {
          if (src.startsWith("${{", i)) {
            const end = consumeGhaExpr(src, i);
            appendText(src.slice(i, end), lineAt.slice(i, end));
            i = end;
          } else if (src[i] === "\\" && src[i + 1] === "\n") {
            i += 2;
          } else if (src[i] === "\\" && /["\\$`]/.test(src[i + 1] ?? "")) {
            appendText(src[i + 1], [lineAt[i + 1]]);
            i += 2;
          } else {
            const sub = readCommandSub(src, i, lineAt, nested);
            if (sub) {
              appendText(sub.text, sub.lines);
              i = sub.next;
            } else {
              appendText(src[i], [lineAt[i]]);
              i += 1;
            }
          }
        }
        if (i < n) i += 1;
      } else if (c === "\\") {
        if (src[i + 1] === "\n") {
          i += 2;
          if (value === "" && !quoted && i < n) tokenLine = lineAt[i];
        } else if (i + 1 < n) {
          quoted = true;
          appendText(src[i + 1], [lineAt[i + 1]]);
          i += 2;
        } else {
          appendText("\\", [lineAt[i]]);
          i += 1;
        }
      } else {
        const sub = readCommandSub(src, i, lineAt, nested);
        if (sub) {
          appendText(sub.text, sub.lines);
          i = sub.next;
        } else {
          appendText(c, [lineAt[i]]);
          i += 1;
        }
      }
    }
    if (value !== "" || quoted) {
      current.push({ value, line: tokenLine, charLines });
      if (awaitHeredoc !== null) {
        pendingHeredocs.push({
          stripTabs: awaitHeredoc.stripTabs,
          delimiter: value,
          isShell: null,
        });
        awaitHeredoc = null;
      }
    } else if (i === wordStart) {
      i += 1;
    }
  }
  flush();
  return { commands, nested };
}

function commandBasename(cmd) {
  const slash = Math.max(cmd.lastIndexOf("/"), cmd.lastIndexOf("\\"));
  return slash === -1 ? cmd : cmd.slice(slash + 1);
}

function unwrapCommandPrefix(tokens, inspectSubshell) {
  const words = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok.isRedirect) {
      if (!tok.hasTarget) i += 1;
      continue;
    }
    words.push(tok);
  }

  let idx = 0;
  while (idx < words.length) {
    const w = words[idx].value;
    if (SHELL_KEYWORDS.has(w) || ENV_ASSIGN.test(w)) {
      idx += 1;
      continue;
    }
    const cmd = commandBasename(w);
    if (SHELL_WRAPPERS.has(cmd)) {
      idx += 1;
      while (idx < words.length && words[idx].value.startsWith("-")) {
        const flag = words[idx].value;
        idx += 1;
        if (flag === "--") break;
      }
      continue;
    }
    if (cmd === "exec") {
      idx += 1;
      while (idx < words.length && words[idx].value.startsWith("-")) {
        const flag = words[idx].value;
        idx += 1;
        if (flag === "--") break;
        if (/^-[A-Za-z]*a$/.test(flag) && idx < words.length) idx += 1;
      }
      continue;
    }
    if (cmd === "nice") {
      idx += 1;
      while (idx < words.length && words[idx].value.startsWith("-")) {
        const flag = words[idx].value;
        idx += 1;
        if (flag === "--") break;
        if ((flag === "-n" || flag === "--adjustment") && idx < words.length) idx += 1;
      }
      continue;
    }
    if (cmd === "timeout") {
      idx += 1;
      while (idx < words.length && words[idx].value.startsWith("-")) {
        const flag = words[idx].value;
        idx += 1;
        if (flag === "--") break;
        if (TIMEOUT_VALUE_FLAGS.has(flag) && idx < words.length) idx += 1;
      }
      if (idx < words.length) idx += 1;
      continue;
    }
    if (cmd === "sudo") {
      idx += 1;
      while (idx < words.length && words[idx].value.startsWith("-")) {
        const flag = words[idx].value;
        idx += 1;
        if (flag === "--") break;
        const takesArg = SUDO_VALUE_FLAGS.has(flag) || /^-[A-Za-z]*[ugChprtT]$/.test(flag);
        if (takesArg && idx < words.length) idx += 1;
      }
      continue;
    }
    if (cmd === "env") {
      idx += 1;
      while (idx < words.length) {
        const arg = words[idx].value;
        if (arg === "--") {
          idx += 1;
          break;
        }
        if (arg.startsWith("--split-string=")) {
          inspectSubshell({ value: arg.slice("--split-string=".length), line: words[idx].line });
          return { words, idx: words.length };
        }
        const attachedS = /^-[A-Za-z]*S(.+)$/.exec(arg);
        if (attachedS) {
          inspectSubshell({ value: attachedS[1], line: words[idx].line });
          return { words, idx: words.length };
        }
        if ((arg === "--split-string" || /^-[A-Za-z]*S$/.test(arg)) && idx + 1 < words.length) {
          inspectSubshell(words[idx + 1]);
          return { words, idx: words.length };
        }
        if (ENV_VALUE_FLAGS.has(arg) || /^-[A-Za-z]*[uC]$/.test(arg)) {
          idx += 2;
          continue;
        }
        if (arg.startsWith("-") || ENV_ASSIGN.test(arg)) {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }
    break;
  }
  return { words, idx };
}

function inspectArgv(tokens, onNpmCi, inspectSubshell) {
  const { words, idx } = unwrapCommandPrefix(tokens, inspectSubshell);
  if (idx >= words.length) return;
  const cmdTok = words[idx];
  const base = commandBasename(cmdTok.value);

  if (SHELL_BIN.test(base)) {
    let sawC = false;
    let j = idx + 1;
    while (j < words.length) {
      const arg = words[j].value;
      if (arg === "--") {
        j += 1;
        break;
      }
      if (!arg.startsWith("-") && !arg.startsWith("+")) break;
      if (arg === "--rcfile" || arg === "--init-file") {
        j += 2;
        continue;
      }
      if (/^-[A-Za-z]*c[A-Za-z]*$/.test(arg)) sawC = true;
      if (/^[-+][A-Za-z]+$/.test(arg)) {
        const oCount = (arg.match(/[oO]/g) ?? []).length;
        j += oCount;
      }
      j += 1;
    }
    if (sawC && j < words.length) inspectSubshell(words[j]);
    return;
  }

  if (!/^npm(?:\.cmd|\.exe)?$/i.test(base)) return;

  let subcommand = null;
  let ignoreScripts = false;
  let afterDoubleDash = false;
  for (let j = idx + 1; j < words.length; j += 1) {
    const arg = words[j].value;
    if (afterDoubleDash) continue;
    if (arg === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (arg === "--ignore-scripts") {
      const nextVal = words[j + 1]?.value;
      if (nextVal === "false") {
        ignoreScripts = false;
        j += 1;
      } else if (nextVal === "true") {
        ignoreScripts = true;
        j += 1;
      } else {
        ignoreScripts = true;
      }
      continue;
    }
    if (arg === "--ignore-scripts=true") {
      ignoreScripts = true;
      continue;
    }
    if (arg === "--no-ignore-scripts" || arg === "--ignore-scripts=false") {
      ignoreScripts = false;
      continue;
    }
    if (arg.startsWith("-")) {
      const nextVal = words[j + 1]?.value;
      if (NPM_VALUE_FLAGS.has(arg) && j + 1 < words.length) {
        j += 1;
      } else if (!arg.includes("=") && (nextVal === "true" || nextVal === "false")) {
        j += 1;
      }
      continue;
    }
    if (subcommand === null) subcommand = arg;
  }

  if (subcommand !== null && NPM_CI_SUBCOMMANDS.has(subcommand)) {
    onNpmCi({ line: cmdTok.line, hasIgnoreScripts: ignoreScripts });
  }
}

function makeShellCallbacks(ctx) {
  const onNpmCi = ({ line, hasIgnoreScripts }) => {
    ctx.state.npmCiSeen += 1;
    if (!hasIgnoreScripts) {
      const excerpt = (ctx.lines[line - 1] ?? "").trim();
      ctx.state.unsafeNpmCi.push(`${ctx.file}:${line}: ${excerpt}`);
    }
  };
  const inspectSubshell = (tok) => {
    const scriptText = tok.value;
    if (tok.charLines && tok.charLines.length === scriptText.length) {
      inspectShellSource(scriptText, tok.charLines, ctx);
      return;
    }
    const subLines = scriptText.split(/\r?\n/);
    const chunks = subLines.map((text) => ({ line: tok.line, text, sep: "\n" }));
    const built = buildSource(chunks);
    inspectShellSource(built.src, built.lineAt, ctx);
  };
  return { onNpmCi, inspectSubshell };
}

function inspectShellSource(src, lineAt, ctx) {
  const { commands, nested } = tokenizeShell(src, lineAt);
  const { onNpmCi, inspectSubshell } = makeShellCallbacks(ctx);
  for (const tokens of commands) inspectArgv(tokens, onNpmCi, inspectSubshell);
  for (const sub of nested) inspectShellSource(sub.src, sub.lineAt, ctx);
}

function inspectShellChunks(chunks, ctx) {
  if (chunks.length === 0) return;
  const { src, lineAt } = buildSource(chunks);
  inspectShellSource(src, lineAt, ctx);
}

function makeBlock(indent, style, scanShell, baseIndent = null) {
  return { indent, style, scanShell, baseIndent, lines: [] };
}

function parseBlockScalar(rest, keyIndent, scanShell) {
  const match = BLOCK_SCALAR.exec(rest);
  if (!match) return null;
  const explicitIndent = match[3] ?? match[4];
  const baseIndent = explicitIndent ? keyIndent + Number(explicitIndent) : null;
  return makeBlock(keyIndent, match[1], scanShell, baseIndent);
}

function flushYamlBlock(block, ctx) {
  if (!block || !block.scanShell) return;
  const chunks = [];
  let prevBlank = false;
  let prevMoreIndented = false;
  for (const entry of block.lines) {
    if (entry.blank) {
      prevBlank = true;
      continue;
    }
    const moreIndented = block.baseIndent !== null && entry.indent > block.baseIndent;
    if (chunks.length === 0) {
      chunks.push({ line: entry.line, text: entry.text });
    } else {
      const keepNl = block.style === "|" || prevBlank || prevMoreIndented || moreIndented;
      chunks.push({ line: entry.line, text: entry.text, sep: keepNl ? "\n" : " " });
    }
    prevBlank = false;
    prevMoreIndented = moreIndented;
  }
  inspectShellChunks(chunks, ctx);
}

function startInlineYamlScalar(trimmed, keyIndent, lineNumber, ctx, scanShell) {
  if (trimmed[0] === "'") {
    const q = scanSingleQuoted(trimmed, 1);
    if (q.closed) {
      if (scanShell && q.text) inspectShellChunks([{ line: lineNumber, text: q.text }], ctx);
      return null;
    }
    return {
      kind: "single",
      indent: keyIndent,
      scanShell,
      chunks: scanShell ? [{ line: lineNumber, text: q.text }] : [],
      sawBlank: false,
      noSpace: false,
    };
  }
  if (trimmed[0] === '"') {
    const q = scanDoubleQuoted(trimmed, 1);
    if (q.closed) {
      if (scanShell && q.text) inspectShellChunks([{ line: lineNumber, text: q.text }], ctx);
      return null;
    }
    return {
      kind: "double",
      indent: keyIndent,
      scanShell,
      chunks: scanShell ? [{ line: lineNumber, text: q.text }] : [],
      sawBlank: false,
      noSpace: q.escapedEol,
    };
  }
  if (!scanShell) return null;
  const hasComment = /(?:^|\s)#/.test(trimmed);
  const text = stripYamlPlainComment(trimmed);
  if (hasComment) {
    if (text) inspectShellChunks([{ line: lineNumber, text }], ctx);
    return null;
  }
  return {
    kind: "plain",
    indent: keyIndent,
    scanShell: true,
    chunks: text ? [{ line: lineNumber, text }] : [],
    sawBlank: false,
    noSpace: false,
  };
}

function startYamlScalar(rest, keyIndent, lineNumber, ctx, scanShell) {
  const block = parseBlockScalar(rest, keyIndent, scanShell);
  if (block) return { block, pending: null };
  const trimmed = rest.trimStart();
  if (!trimmed || trimmed.startsWith("#")) {
    if (!scanShell) return { block: null, pending: null };
    return {
      block: null,
      pending: {
        kind: "unknown",
        indent: keyIndent,
        scanShell: true,
        chunks: [],
        sawBlank: false,
        noSpace: false,
      },
    };
  }
  return {
    block: null,
    pending: startInlineYamlScalar(trimmed, keyIndent, lineNumber, ctx, scanShell),
  };
}

function advanceYamlPending(pending, raw, indent, lineNumber, ctx) {
  const trimmed = raw.slice(indent);
  const docEnd = indent === 0 && /^(?:---|\.\.\.)(?:\s|$)/.test(trimmed);
  if (pending.kind === "unknown") {
    if (indent <= pending.indent || docEnd) return { consumed: false, pending: null };
    if (raw[indent] === "#") return { consumed: true, pending };
    const nextPending = startInlineYamlScalar(trimmed, pending.indent, lineNumber, ctx, true);
    return { consumed: true, pending: nextPending };
  }
  if (pending.kind === "plain") {
    if (raw[indent] === "#" || indent <= pending.indent || docEnd) {
      inspectShellChunks(pending.chunks, ctx);
      return { consumed: false, pending: null };
    }
    const hasComment = /(?:^|\s)#/.test(trimmed);
    const text = stripYamlPlainComment(trimmed);
    const sep = pending.sawBlank ? "\n" : " ";
    pending.sawBlank = false;
    if (text) pending.chunks.push({ line: lineNumber, text, sep });
    if (hasComment) {
      inspectShellChunks(pending.chunks, ctx);
      return { consumed: true, pending: null };
    }
    return { consumed: true, pending };
  }

  if (indent <= pending.indent || docEnd) {
    if (pending.scanShell) inspectShellChunks(pending.chunks, ctx);
    return { consumed: false, pending: null };
  }
  const scan = pending.kind === "single" ? scanSingleQuoted : scanDoubleQuoted;
  const q = scan(trimmed, 0);
  const sep = pending.noSpace ? "" : pending.sawBlank ? "\n" : " ";
  pending.sawBlank = false;
  pending.noSpace = Boolean(q.escapedEol);
  if (pending.scanShell) pending.chunks.push({ line: lineNumber, text: q.text, sep });
  if (q.closed) {
    if (pending.scanShell) inspectShellChunks(pending.chunks, ctx);
    return { consumed: true, pending: null };
  }
  return { consumed: true, pending };
}

function stepYamlScalar(scalar, raw, lineNumber, ctx) {
  if (/^\s*$/.test(raw)) {
    if (scalar.block && scalar.block.scanShell) {
      scalar.block.lines.push({ line: lineNumber, blank: true, indent: 0, text: "" });
    } else if (scalar.pending) {
      scalar.pending.sawBlank = true;
      scalar.pending.noSpace = false;
    } else if (scalar.flow && scalar.flow.active) {
      scalar.flow.active.sawBlank = true;
      scalar.flow.active.noSpace = false;
    }
    return { skip: true, indent: 0 };
  }
  const indent = raw.search(/\S/);
  if (scalar.block !== null) {
    if (indent > scalar.block.indent) {
      if (scalar.block.scanShell) {
        if (scalar.block.baseIndent === null) scalar.block.baseIndent = indent;
        const sliceAt = Math.min(indent, scalar.block.baseIndent);
        scalar.block.lines.push({
          line: lineNumber,
          blank: false,
          indent,
          text: raw.slice(sliceAt),
        });
      }
      return { skip: true, indent };
    }
    flushYamlBlock(scalar.block, ctx);
    scalar.block = null;
  }
  if (scalar.pending !== null) {
    const next = advanceYamlPending(scalar.pending, raw, indent, lineNumber, ctx);
    scalar.pending = next.pending;
    if (next.consumed) return { skip: true, indent };
  }
  if (scalar.flow !== null) {
    const act = scalar.flow.active;
    const inFlowQuote = act !== null && (act.kind === "single" || act.kind === "double");
    if (raw[indent] === "#" && !inFlowQuote) return { skip: true, indent };
    const trimmed = raw.slice(indent);
    const docEnd = indent === 0 && /^(?:---|\.\.\.)(?:\s|$)/.test(trimmed);
    const dedentEnd = indent <= scalar.flow.indent && !/^[}\]]/.test(trimmed);
    if (docEnd || dedentEnd) {
      flushFlowState(scalar.flow, ctx);
      scalar.flow = null;
      return { skip: false, indent };
    }
    scalar.flow = stepFlowLine(scalar.flow, trimmed, lineNumber, ctx);
    return { skip: true, indent };
  }
  return { skip: false, indent };
}

function flushYamlScalar(scalar, ctx) {
  flushYamlBlock(scalar.block, ctx);
  if (scalar.pending !== null && scalar.pending.scanShell) {
    inspectShellChunks(scalar.pending.chunks, ctx);
  }
  flushFlowState(scalar.flow, ctx);
}

function checkRenderYaml(rootDir, state) {
  const fullPath = join(rootDir, "render.yaml");
  if (!existsSync(fullPath) || !statSync(fullPath).isFile()) return;
  const lines = readFileSync(fullPath, "utf8").split(/\r?\n/);
  const ctx = { file: "render.yaml", lines, state };
  const scalar = { block: null, pending: null, flow: null };
  let parentIndent = null;

  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index];
    const lineNumber = index + 1;
    const step = stepYamlScalar(scalar, raw, lineNumber, ctx);
    if (step.skip) continue;
    const { indent } = step;
    if (raw[indent] === "#") continue;
    const trimmed = raw.slice(indent);
    if (indent === 0 && /^(?:---|\.\.\.)(?:\s|$)/.test(trimmed)) {
      parentIndent = null;
      continue;
    }

    let keyPart = trimmed;
    let keyIndent = indent;
    const isSeqItem = trimmed === "-" || /^-\s+/.test(trimmed);
    if (isSeqItem) {
      const afterDash = trimmed.slice(1);
      keyPart = afterDash.trimStart();
      keyIndent = indent + 1 + (afterDash.length - keyPart.length);
      if (!keyPart) {
        parentIndent = indent;
        continue;
      }
    }

    const keyMatch = KEY_LINE.exec(keyPart);
    if (!keyMatch) {
      const bareBlock = isSeqItem ? parseBlockScalar(keyPart, indent, false) : null;
      if (bareBlock) {
        scalar.block = bareBlock;
      } else if (keyPart.startsWith("{") || keyPart.startsWith("[")) {
        const flowIndent = isSeqItem ? indent : (parentIndent ?? indent);
        const flow = createFlowState(RENDER_KEYS, flowIndent);
        scalar.flow = stepFlowLine(flow, keyPart, lineNumber, ctx);
      }
      parentIndent = null;
      continue;
    }

    const key = keyMatch[1] ?? keyMatch[2] ?? keyMatch[3];
    const rest = keyMatch[4] ?? keyMatch[5] ?? "";
    parentIndent = rest.trim() === "" ? keyIndent : null;
    const isCmd = RENDER_KEYS.has(key);
    const trimmedRest = rest.trimStart();
    if (!isCmd && (trimmedRest.startsWith("{") || trimmedRest.startsWith("["))) {
      if (key === "services") {
        const flow = createFlowState(RENDER_KEYS, keyIndent);
        scalar.flow = stepFlowLine(flow, trimmedRest, lineNumber, ctx);
      }
      continue;
    }
    const started = startYamlScalar(rest, keyIndent, lineNumber, ctx, isCmd);
    scalar.block = started.block;
    scalar.pending = started.pending;
  }
  flushYamlScalar(scalar, ctx);
}

function stripDockerContinuation(line) {
  const t = line.replace(/[ \t]+$/, "");
  let slashes = 0;
  while (slashes < t.length && t[t.length - 1 - slashes] === "\\") slashes += 1;
  if (slashes % 2 === 1) return { continued: true, text: t.slice(0, -1) };
  return { continued: false, text: line };
}

function consumeHeredoc(lines, startIndex, stripTabs, delimiter) {
  const chunks = [];
  let index = startIndex;
  while (index < lines.length) {
    const raw = lines[index];
    const compare = stripTabs ? raw.replace(/^\t+/, "") : raw;
    if (compare === delimiter) {
      return { nextIndex: index, chunks, endChunk: { line: index + 1, text: raw, sep: "\n" } };
    }
    chunks.push({ line: index + 1, text: raw, sep: "\n" });
    index += 1;
  }
  return { nextIndex: lines.length - 1, chunks, endChunk: null };
}

function extractDockerHeredocs(text) {
  const docs = [];
  let cleaned = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\\" && !inSingle && i + 1 < text.length) {
      cleaned += ch + text[i + 1];
      i += 1;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cleaned += ch;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cleaned += ch;
    } else if (ch === "#" && !inSingle && !inDouble && (i === 0 || /\s/.test(text[i - 1]))) {
      break;
    } else {
      cleaned += inSingle || inDouble ? " " : ch;
    }
  }
  DOCKER_HEREDOC_TOKEN.lastIndex = 0;
  for (const m of cleaned.matchAll(DOCKER_HEREDOC_TOKEN)) {
    const pos = m.index;
    if (cleaned[pos + 2] === "<") continue;
    const rawToken = text.slice(pos, pos + m[0].length);
    const parsed = DOCKER_BARE_HEREDOC.exec(rawToken);
    if (!parsed) continue;
    const delimiter = parsed[2] ?? parsed[3] ?? parsed[4] ?? parsed[5];
    docs.push({ stripTabs: Boolean(parsed[1]), delimiter });
  }
  return docs;
}

function skipDockerRunFlags(src) {
  let pos = 0;
  while (pos < src.length && (src[pos] === " " || src[pos] === "\t")) pos += 1;
  while (src.startsWith("--", pos)) {
    while (pos < src.length && src[pos] !== " " && src[pos] !== "\t") {
      if (src[pos] === '"' || src[pos] === "'") {
        const q = src[pos];
        pos += 1;
        while (pos < src.length && src[pos] !== q) {
          if (q === '"' && src[pos] === "\\") pos += 2;
          else pos += 1;
        }
        if (pos < src.length) pos += 1;
      } else {
        pos += 1;
      }
    }
    while (pos < src.length && (src[pos] === " " || src[pos] === "\t")) pos += 1;
  }
  return pos;
}

function checkDockerfile(rootDir, state) {
  const fullPath = join(rootDir, "Dockerfile");
  if (!existsSync(fullPath) || !statSync(fullPath).isFile()) return;
  const lines = readFileSync(fullPath, "utf8").split(/\r?\n/);
  const ctx = { file: "Dockerfile", lines, state };

  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index];
    if (/^\s*$/.test(raw) || /^\s*#/.test(raw)) continue;

    const instLines = [];
    let current = stripDockerContinuation(raw);
    instLines.push({ line: index + 1, text: current.text });
    while (current.continued && index + 1 < lines.length) {
      index += 1;
      while (index < lines.length && (/^\s*$/.test(lines[index]) || /^\s*#/.test(lines[index]))) {
        index += 1;
      }
      if (index >= lines.length) break;
      current = stripDockerContinuation(lines[index]);
      instLines.push({ line: index + 1, text: current.text });
    }

    const first = instLines[0].text;
    const runMatch = /^\s*(?:ONBUILD\s+)?RUN(?=\s|$)/i.exec(first);
    if (!runMatch) {
      if (/^\s*(?:ONBUILD\s+)?(?:COPY|ADD)(?=\s|$)/i.test(first)) {
        const joined = instLines.map((item) => item.text).join("");
        for (const doc of extractDockerHeredocs(joined)) {
          const res = consumeHeredoc(lines, index + 1, doc.stripTabs, doc.delimiter);
          index = res.nextIndex;
        }
      }
      continue;
    }

    instLines[0] = { line: instLines[0].line, text: first.slice(runMatch[0].length) };
    const { src, lineAt } = buildSource(instLines);
    const pos = skipDockerRunFlags(src);
    const body = src.slice(pos);
    const bodyLineAt = lineAt.slice(pos);

    const bareDoc = DOCKER_BARE_HEREDOC.exec(body);
    if (bareDoc) {
      const delimiter = bareDoc[2] ?? bareDoc[3] ?? bareDoc[4] ?? bareDoc[5];
      const res = consumeHeredoc(lines, index + 1, Boolean(bareDoc[1]), delimiter);
      index = res.nextIndex;
      inspectShellChunks(res.chunks, ctx);
      continue;
    }

    if (body.startsWith("[")) {
      let parsed = null;
      try {
        const candidate = JSON.parse(body);
        if (Array.isArray(candidate) && candidate.every((item) => typeof item === "string")) {
          parsed = candidate;
        }
      } catch {
        parsed = null;
      }
      if (parsed !== null) {
        const line = bodyLineAt[0] ?? instLines[0].line;
        const tokens = parsed.map((value) => ({ value, line }));
        const { onNpmCi, inspectSubshell } = makeShellCallbacks(ctx);
        inspectArgv(tokens, onNpmCi, inspectSubshell);
        continue;
      }
    }

    const docs = extractDockerHeredocs(body);
    if (docs.length > 0) {
      let fullSrc = body;
      const fullLineAt = [...bodyLineAt];
      for (const doc of docs) {
        const res = consumeHeredoc(lines, index + 1, doc.stripTabs, doc.delimiter);
        index = res.nextIndex;
        const extra = res.endChunk ? [...res.chunks, res.endChunk] : res.chunks;
        for (const chunk of extra) {
          fullSrc += "\n";
          fullLineAt.push(chunk.line);
          for (let k = 0; k < chunk.text.length; k += 1) {
            fullSrc += chunk.text[k];
            fullLineAt.push(chunk.line);
          }
        }
      }
      inspectShellSource(fullSrc, fullLineAt, ctx);
      continue;
    }

    inspectShellSource(body, bodyLineAt, ctx);
  }
}

export function checkActionPins(rootDir = ".") {
  const files = collectWorkflowFiles(rootDir);
  const state = {
    usesSeen: 0,
    imagesSeen: 0,
    npmCiSeen: 0,
    unpinnedUses: [],
    unpinnedImages: [],
    alpinePostgres: [],
    unsafeNpmCi: [],
  };

  for (const fullPath of files) {
    const file = relative(rootDir, fullPath).replaceAll("\\", "/");
    const lines = readFileSync(fullPath, "utf8").split(/\r?\n/);
    const ctx = { file, lines, state };
    const scalar = { block: null, pending: null, flow: null };
    const stack = [];

    for (let index = 0; index < lines.length; index += 1) {
      const raw = lines[index];
      const lineNumber = index + 1;
      const step = stepYamlScalar(scalar, raw, lineNumber, ctx);
      if (step.skip) continue;
      const { indent } = step;
      if (raw[indent] === "#") continue;
      const trimmed = raw.slice(indent);
      if (indent === 0 && /^(?:---|\.\.\.)(?:\s|$)/.test(trimmed)) {
        stack.length = 0;
        continue;
      }

      const loc = `${file}:${lineNumber}: ${raw.trim()}`;
      if (/^(?:-\s+)?uses:/.test(trimmed)) {
        state.usesSeen += 1;
        const match = USES.exec(raw);
        const ref = match?.[2] ?? "";
        const comment = (match?.[3] ?? "").trim();
        if (!isValidActionRef(ref, comment)) state.unpinnedUses.push(loc);
      }

      let keyPart = trimmed;
      let keyIndent = indent;
      const isSeqItem = trimmed === "-" || /^-\s+/.test(trimmed);
      if (isSeqItem) {
        popSequenceScope(stack, indent);
        stack.push({ indent, key: null });
        const afterDash = trimmed.slice(1);
        keyPart = afterDash.trimStart();
        keyIndent = indent + 1 + (afterDash.length - keyPart.length);
      }

      const keyMatch = KEY_LINE.exec(keyPart);
      if (!keyMatch) {
        const bareBlock = isSeqItem ? parseBlockScalar(keyPart, indent, false) : null;
        const startsFlow = keyPart.startsWith("{") || keyPart.startsWith("[");
        if (bareBlock) {
          scalar.block = bareBlock;
        } else if (isDirectStepsContext(stack) && startsFlow) {
          const flowIndent = isSeqItem ? indent : (stack.at(-1)?.indent ?? indent);
          const flow = createFlowState(WORKFLOW_RUN_KEYS, flowIndent, true);
          scalar.flow = stepFlowLine(flow, keyPart, lineNumber, ctx);
        }
        continue;
      }

      const key = keyMatch[1] ?? keyMatch[2] ?? keyMatch[3];
      const noSpaceRest = keyMatch[5];
      const rest = keyMatch[4] ?? noSpaceRest ?? "";
      while (stack.length > 0 && stack.at(-1).indent >= keyIndent) stack.pop();

      if (isServiceImageContext(stack, key)) {
        state.imagesSeen += 1;
        if (noSpaceRest !== undefined) {
          state.unpinnedImages.push(loc);
        } else {
          const ref = parseImageValue(rest);
          if (!ref || !IMAGE_DIGEST.test(ref)) state.unpinnedImages.push(loc);
          if (ref && isAlpinePostgres(ref)) state.alpinePostgres.push(loc);
        }
      } else if (isJobOrServiceHeader(stack, key) && hasInlineBody(rest)) {
        state.imagesSeen += 1;
        state.unpinnedImages.push(loc);
      } else if (isStepRunContext(stack, key)) {
        const started = startYamlScalar(rest, keyIndent, lineNumber, ctx, true);
        scalar.block = started.block;
        scalar.pending = started.pending;
        stack.push({ indent: keyIndent, key });
        continue;
      } else if (isStepsHeader(stack, key) && hasInlineBody(rest)) {
        const flow = createFlowState(WORKFLOW_RUN_KEYS, keyIndent, true);
        scalar.flow = stepFlowLine(flow, rest, lineNumber, ctx);
        stack.push({ indent: keyIndent, key });
        continue;
      }

      const nonCmdBlock = parseBlockScalar(rest, keyIndent, false);
      if (nonCmdBlock) scalar.block = nonCmdBlock;
      stack.push({ indent: keyIndent, key });
    }
    flushYamlScalar(scalar, ctx);
  }

  checkRenderYaml(rootDir, state);
  checkDockerfile(rootDir, state);

  const messages = [];
  if (state.usesSeen === 0) {
    messages.push(`${PREFIX} found no \`uses:\` lines under .github/; run it from the repo root.`);
  }
  const usesDesc = 'action reference(s) not pinned to a full commit SHA with a "# vX.Y.Z" comment:';
  const imgDesc = 'service image(s) not pinned to a "@sha256:<64-hex>" digest:';
  const alpineDesc = "PostgreSQL service image(s) use -alpine (use Debian postgres:17@sha256:...):";
  const npmCiDesc = 'npm ci command(s) missing "--ignore-scripts":';
  appendViolations(messages, state.unpinnedUses, usesDesc);
  appendViolations(messages, state.unpinnedImages, imgDesc);
  appendViolations(messages, state.alpinePostgres, alpineDesc);
  appendViolations(messages, state.unsafeNpmCi, npmCiDesc);

  const counts = `${state.usesSeen} action references and ${state.imagesSeen} service images`;
  return {
    ok: messages.length === 0,
    usesSeen: state.usesSeen,
    imagesSeen: state.imagesSeen,
    npmCiSeen: state.npmCiSeen,
    unpinnedUses: state.unpinnedUses,
    unpinnedImages: state.unpinnedImages,
    alpinePostgres: state.alpinePostgres,
    unsafeNpmCi: state.unsafeNpmCi,
    summary: `${PREFIX} all ${counts} are pinned.`,
    messages,
  };
}

function isMain() {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync.native(entry) === realpathSync.native(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  const result = checkActionPins(".");
  if (!result.ok) {
    for (const line of result.messages) console.error(line);
    process.exit(1);
  }
  console.log(result.summary);
}
