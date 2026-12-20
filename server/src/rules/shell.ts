/**
 * Bounded static shell projection shared with the sensor implementation.
 * It never executes shell code and returns parseFailed for malformed,
 * unsupported, or over-bound input.
 */
export interface ShellProjection {
  dialect: 'posix' | 'powershell' | 'cmd';
  parsed: boolean;
  parseFailed: boolean;
  commandNames: string[];
  pipePairs: string[];
  redirectTargets: string[];
  redirectWriteTargets: string[];
  wrapperNames: string[];
  hasCommandSubstitution: boolean;
  hasBackground: boolean;
}

type Token =
  | { kind: 'word'; value: string }
  | { kind: 'sep'; value: string }
  | { kind: 'pipe'; value: '' }
  | { kind: 'redirect'; value: string };

interface SimpleCommand {
  name: string;
  argv: string[];
  wrappers: string[];
  redirects: string[];
  write: string[];
}

const ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;
const WRAPPERS = new Set(['sudo', 'doas', 'pkexec', 'env', 'command', 'nohup', 'time', 'timeout']);
const SUDO_VALUE_FLAGS = new Set(['-u', '-g', '-h', '-p', '-C', '-T', '-r', '-t', '-U', '-R']);

function commandBase(word: string): string {
  const trimmed = word.trim();
  if (!trimmed) return '';
  const normalized = trimmed.replaceAll('\\', '/');
  const base = normalized.slice(normalized.lastIndexOf('/') + 1).toLowerCase();
  return base.endsWith('.exe') ? base.slice(0, -4) : base;
}

export function inferShellDialect(dialect: string | undefined, toolName: string | undefined): 'posix' | 'powershell' | 'cmd' {
  const explicit = (dialect ?? '').trim().toLowerCase();
  if (explicit === 'posix' || explicit === 'powershell' || explicit === 'cmd') return explicit;
  const lower = (toolName ?? '').toLowerCase();
  if (lower.includes('powershell') || lower === 'pwsh' || lower === 'powershell.exe') return 'powershell';
  if (lower.includes('cmd')) return 'cmd';
  return 'posix';
}

function parseSimpleCommand(words: string[], dialect: string): SimpleCommand {
  let idx = 0;
  const wrappersSeen: string[] = [];
  while (dialect === 'posix') {
    if (idx < words.length && ASSIGNMENT_RE.test(words[idx]!)) {
      idx++;
      continue;
    }
    if (idx >= words.length) break;
    const base = commandBase(words[idx]!);
    if (!WRAPPERS.has(base)) break;
    wrappersSeen.push(base);
    idx++;
    if (base === 'env' || base === 'command') {
      while (idx < words.length && (words[idx]!.startsWith('-') || ASSIGNMENT_RE.test(words[idx]!))) {
        if (words[idx] === '--') {
          idx++;
          break;
        }
        idx++;
      }
      continue;
    }
    if (base === 'timeout') {
      while (idx < words.length && words[idx]!.startsWith('-')) idx++;
      if (idx < words.length) idx++;
      continue;
    }
    if (base === 'sudo' || base === 'doas' || base === 'pkexec') {
      while (idx < words.length && words[idx]!.startsWith('-')) {
        const flag = words[idx]!;
        idx++;
        if (flag === '--') break;
        if (SUDO_VALUE_FLAGS.has(flag) && idx < words.length) idx++;
      }
      continue;
    }
    while (idx < words.length && words[idx]!.startsWith('-')) idx++;
  }
  if (idx >= words.length) {
    if (wrappersSeen.length > 0) return { name: wrappersSeen[wrappersSeen.length - 1]!, argv: [], wrappers: wrappersSeen, redirects: [], write: [] };
    return { name: '', argv: [], wrappers: [], redirects: [], write: [] };
  }
  return {
    name: commandBase(words[idx]!),
    argv: words.slice(idx),
    wrappers: wrappersSeen,
    redirects: [],
    write: [],
  };
}

interface LexResult {
  tokens: Token[];
  substitution: boolean;
  background: boolean;
  failed: boolean;
  commentOnly: boolean;
}

function lexShell(command: string, dialect: string): LexResult {
  const runes = Array.from(command);
  const tokens: Token[] = [];
  let cur = '';
  let quote = '';
  let escape = false;
  let wordStarted = false;
  let substitution = false;
  let background = false;
  let failed = false;
  let onlyComments = true;
  let hasComment = false;

  const flush = (): void => {
    if (cur.length > 0 || wordStarted) {
      if (tokens.length >= 1024) {
        failed = true;
        return;
      }
      tokens.push({ kind: 'word', value: cur });
      cur = '';
      wordStarted = false;
    }
  };
  const pushSep = (value: string): void => {
    flush();
    if (tokens.length < 1024) tokens.push({ kind: 'sep', value });
    else failed = true;
  };

  for (let i = 0; i < runes.length && !failed; i++) {
    const r = runes[i]!;
    if (escape) {
      cur += r;
      wordStarted = true;
      escape = false;
      continue;
    }
    if (quote) {
      if (r === quote) {
        quote = '';
        continue;
      }
      if (r === '\\' && quote === '"' && dialect === 'posix') {
        escape = true;
        continue;
      }
      cur += r;
      wordStarted = true;
      continue;
    }
    if (r === '#' && dialect === 'posix' && cur.length === 0 && !wordStarted) {
      hasComment = true;
      while (i < runes.length && runes[i] !== '\n') i++;
      if (i < runes.length && runes[i] === '\n') pushSep(';');
      continue;
    }
    if (![' ', '\t', '\r'].includes(r)) onlyComments = false;
    switch (r) {
      case "'":
      case '"':
        quote = r;
        wordStarted = true;
        break;
      case '\\':
        if (dialect === 'posix' || dialect === 'cmd') {
          escape = true;
          wordStarted = true;
        } else {
          cur += r;
          wordStarted = true;
        }
        break;
      case '`':
        if (dialect === 'posix') {
          substitution = true;
          const end = runes.indexOf('`', i + 1);
          if (end < 0) {
            failed = true;
            break;
          }
          cur += '$(substitution)';
          wordStarted = true;
          i = end;
        } else if (dialect === 'powershell') {
          escape = true;
          wordStarted = true;
        } else {
          cur += r;
          wordStarted = true;
        }
        break;
      case '$':
        if (dialect === 'posix' && runes[i + 1] === '(') {
          substitution = true;
          let depth = 1;
          let j = i + 2;
          for (; j < runes.length; j++) {
            if (runes[j] === '(') depth++;
            else if (runes[j] === ')') {
              depth--;
              if (depth === 0) break;
            }
          }
          if (depth !== 0) {
            failed = true;
            break;
          }
          cur += '$(substitution)';
          wordStarted = true;
          i = j;
        } else {
          cur += r;
          wordStarted = true;
        }
        break;
      case '|':
        flush();
        if (runes[i + 1] === '|') {
          if (tokens.length < 1024) tokens.push({ kind: 'sep', value: 'or' });
          i++;
        } else {
          if (runes[i + 1] === '&') i++;
          if (tokens.length < 1024) tokens.push({ kind: 'pipe', value: '' });
        }
        break;
      case '&':
        if (runes[i + 1] === '&') {
          pushSep('and');
          i++;
        } else if (dialect === 'powershell') {
          if (wordStarted) cur += r;
        } else if (dialect === 'cmd') {
          pushSep('and');
        } else {
          pushSep('bg');
        }
        break;
      case ';':
      case '\n':
        pushSep(';');
        break;
      case '>': {
        flush();
        let op = '>';
        if (runes[i + 1] === '>') {
          op = '>>';
          i++;
        } else if (runes[i + 1] === '&') {
          op = '>&';
          i++;
        }
        const last = tokens[tokens.length - 1];
        if (last?.kind === 'word' && /^\d+$/.test(last.value)) tokens.pop();
        if (tokens.length < 1024) tokens.push({ kind: 'redirect', value: op });
        break;
      }
      case '<':
        flush();
        if (runes[i + 1] === '<') {
          failed = true;
          break;
        }
        if (tokens.length < 1024) tokens.push({ kind: 'redirect', value: '<' });
        break;
      case '(':
        flush();
        break;
      case ')':
        pushSep(';');
        break;
      case ' ':
      case '\t':
      case '\r':
        flush();
        break;
      default:
        cur += r;
        wordStarted = true;
    }
  }
  if (failed) return { tokens: [], substitution, background, failed: true, commentOnly: false };
  if (quote || escape) return { tokens: [], substitution, background, failed: true, commentOnly: false };
  flush();
  return { tokens, substitution, background, failed: false, commentOnly: onlyComments || (hasComment && tokens.length === 0) };
}

export function projectShell(command: string | undefined, dialectInput: string | undefined, toolName: string | undefined): ShellProjection {
  const dialect = inferShellDialect(dialectInput, toolName);
  const out: ShellProjection = {
    dialect,
    parsed: false,
    parseFailed: false,
    commandNames: [],
    pipePairs: [],
    redirectTargets: [],
    redirectWriteTargets: [],
    wrapperNames: [],
    hasCommandSubstitution: false,
    hasBackground: false,
  };
  const trimmed = (command ?? '').trim();
  if (!trimmed) return out;
  if ((command ?? '').length > 262144) {
    out.parseFailed = true;
    return out;
  }
  const lexed = lexShell(command!, dialect);
  out.hasCommandSubstitution = lexed.substitution;
  out.hasBackground = lexed.background;
  if (lexed.failed) {
    out.parseFailed = true;
    return out;
  }
  if (lexed.tokens.length === 0) {
    if (!lexed.commentOnly) out.parseFailed = true;
    return out;
  }

  const addUnique = (arr: string[], value: string): void => {
    if (!arr.includes(value)) arr.push(value);
  };
  const commands: SimpleCommand[] = [];
  let words: string[] = [];
  let redirects: string[] = [];
  let writeTargets: string[] = [];
  let redirectOp = '';
  let pipePrev = '';
  let separatorBefore = 'start';
  let malformed = false;
  const parseCurrent = (): SimpleCommand | undefined => {
    if (words.length === 0 && redirects.length === 0) return undefined;
    const cmd = parseSimpleCommand(words, dialect);
    cmd.redirects = redirects;
    cmd.write = writeTargets;
    words = [];
    redirects = [];
    writeTargets = [];
    return cmd;
  };
  const flush = (sep: string): void => {
    const cmd = parseCurrent();
    if (!cmd) {
      pipePrev = '';
      separatorBefore = sep;
      return;
    }
    commands.push(cmd);
    cmd.wrappers.forEach((w) => addUnique(out.wrapperNames, w));
    cmd.redirects.forEach((t) => addUnique(out.redirectTargets, t));
    cmd.write.forEach((t) => addUnique(out.redirectWriteTargets, t));
    if (separatorBefore === 'pipe' && pipePrev && cmd.name) addUnique(out.pipePairs, `${pipePrev}>${cmd.name}`);
    if (cmd.name) {
      addUnique(out.commandNames, cmd.name);
      pipePrev = cmd.name;
    } else {
      pipePrev = '';
    }
    separatorBefore = sep;
  };

  for (const tok of lexed.tokens) {
    if (tok.kind === 'word') {
      if (redirectOp) {
        redirects.push(tok.value);
        if (redirectOp === '>' || redirectOp === '>>') writeTargets.push(tok.value);
        redirectOp = '';
      } else {
        words.push(tok.value);
      }
    } else if (tok.kind === 'redirect') {
      if (redirectOp) malformed = true;
      redirectOp = tok.value;
    } else if (tok.kind === 'pipe') {
      if (redirectOp) malformed = true;
      flush('pipe');
    } else {
      if (redirectOp) malformed = true;
      if (tok.value === 'bg') out.hasBackground = true;
      flush(tok.value);
    }
  }
  if (redirectOp) malformed = true;
  if (!malformed) flush('end');
  if (malformed) {
    out.commandNames = [];
    out.pipePairs = [];
    out.redirectTargets = [];
    out.redirectWriteTargets = [];
    out.wrapperNames = [];
    out.parseFailed = true;
    return out;
  }
  out.wrapperNames.sort();
  out.parsed = commands.length > 0;
  if (!out.parsed) out.parseFailed = true;
  return out;
}

export function shellFieldValue(event: Record<string, unknown>, field: string): { value?: unknown; exists: boolean } {
  const command = typeof event['input'] === 'string' ? event['input'] : undefined;
  const dialect = typeof event['commandDialect'] === 'string' ? event['commandDialect'] : undefined;
  const toolName = typeof event['toolName'] === 'string' ? event['toolName'] : undefined;
  const p = projectShell(command, dialect, toolName);
  switch (field) {
    case 'shell.parsed': return { value: p.parsed, exists: true };
    case 'shell.parseFailed': return { value: p.parseFailed, exists: true };
    case 'shell.commandNames': return { value: p.commandNames, exists: true };
    case 'shell.pipePairs': return { value: p.pipePairs, exists: true };
    case 'shell.redirectTargets': return { value: p.redirectTargets, exists: true };
    case 'shell.redirectWriteTargets': return { value: p.redirectWriteTargets, exists: true };
    case 'shell.wrapperNames': return { value: p.wrapperNames, exists: true };
    case 'shell.hasCommandSubstitution': return { value: p.hasCommandSubstitution, exists: true };
    case 'shell.hasBackground': return { value: p.hasBackground, exists: true };
    default: return { exists: false };
  }
}
