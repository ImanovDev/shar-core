#!/usr/bin/env node
// Проверка проектной документации (v2):
// 1. Локальные ссылки в AGENTS.md, CLAUDE.md, README.md и живых docs/**/*.md.
// 2. Бюджеты размеров: AGENTS.md (≤100L / ≤10 КБ), docs/STATE.md (≤80L / ≤8 КБ),
//    живые docs/**/*.md (≤25 КБ).
// 3. Наличие CLAUDE.md с @AGENTS.md при наличии AGENTS.md.
// 4. Синхронизация docs/tasks/*.md с docs/tasks/INDEX.md.
//
// Опции:
//   --root <dir>     проверить указанный корень репозитория (по умолчанию родитель скрипта)
//   --links-only     проверять только локальные ссылки (для поэтапного внедрения)
import { execFile } from 'node:child_process';
import { readdir, readFile, stat } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);

function parseArgs(argv) {
  let root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  let linksOnly = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--links-only') {
      linksOnly = true;
    } else if (arg === '--root' && argv[i + 1]) {
      root = resolve(argv[i + 1]);
      i += 1;
    }
  }
  return { root, linksOnly };
}

const { root: ROOT, linksOnly: LINKS_ONLY } = parseArgs(process.argv.slice(2));

/** Каталоги, внутрь которых заглядывать незачем. */
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', 'vendor']);

/** Откуда собираем ссылки. */
const ENTRY_FILES = ['AGENTS.md', 'CLAUDE.md', 'README.md'];
const ENTRY_DIRS = ['docs'];

/** Бюджеты размеров живой документации. */
const BUDGETS = {
  agentsLines: 100,
  agentsBytes: 10 * 1024,
  stateLines: 80,
  stateBytes: 8 * 1024,
  docBytes: 25 * 1024,
};

/**
 * Документы-записи, а не документы-описания.
 *
 * План, спека и Task-ADR фиксируют решения на дату; проверять в них битые
 * ссылки после рефакторинга или сжимать их задним числом не нужно.
 */
const ARCHIVE_PATTERNS = [/(^|\/)docs\/superpowers\//u, /(^|\/)docs\/archive\//u, /(^|\/)docs\/tasks\//u, /(^|\/)docs\/reviews\//u];

function isArchive(path) {
  const normalized = relative(ROOT, path).split('\\').join('/');
  return ARCHIVE_PATTERNS.some((pattern) => pattern.test(`/${normalized}`));
}

async function exists(path) {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
}

async function markdownFilesIn(dir) {
  const found = [];
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return found;
  }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) {
        found.push(...(await markdownFilesIn(join(dir, entry.name))));
      }
    } else if (entry.name.endsWith('.md')) {
      found.push(join(dir, entry.name));
    }
  }
  return found;
}

const PATH_EXTENSIONS = new Set([
  'cjs', 'css', 'dart', 'env', 'go', 'html', 'js', 'json', 'jsx', 'lock', 'md',
  'mjs', 'py', 'rs', 'scss', 'sh', 'sql', 'toml', 'ts', 'tsx', 'yaml', 'yml',
]);

async function ignoredAmong(paths) {
  if (paths.length === 0) return new Set();
  try {
    const { stdout } = await run('git', ['check-ignore', '--', ...paths], { cwd: ROOT });
    return new Set(stdout.split('\n').filter((line) => line !== ''));
  } catch (error) {
    if (error !== null && typeof error === 'object' && 'stdout' in error && typeof error.stdout === 'string') {
      return new Set(error.stdout.split('\n').filter((line) => line !== ''));
    }
    return new Set();
  }
}

function normalize(raw) {
  return raw
    .replace(/[#?].*$/u, '')
    .replace(/:\d+(?::\d+)?$/u, '')
    .replace(/[.,;:)\]]+$/u, '');
}

function isInsideRoot(path) {
  const rel = relative(ROOT, path);
  return rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function cleanMarkdownTarget(raw) {
  const trimmed = raw.trim();
  if (trimmed.startsWith('<')) {
    const closing = trimmed.indexOf('>');
    return closing > 0 ? trimmed.slice(1, closing) : '';
  }
  return trimmed.split(/\s+["']/u, 1)[0] ?? '';
}

function repoRelativeMarkdownTarget(raw, source) {
  const cleaned = normalize(cleanMarkdownTarget(raw));
  if (cleaned === '' || /^(?:[a-z][a-z0-9+.-]*:|#|\/|~)/iu.test(cleaned)) return null;
  if (/[*?<>|]/u.test(cleaned)) return null;
  let decoded;
  try {
    decoded = decodeURIComponent(cleaned);
  } catch {
    return null;
  }
  const absolute = resolve(dirname(source), decoded);
  return isInsideRoot(absolute) ? relative(ROOT, absolute).split(sep).join('/') : null;
}

function repoRelativeCodePath(raw, source) {
  const candidate = normalize(raw.trim());
  if (candidate === '' || /^(?:[a-z][a-z0-9+.-]*:|#|\/|~)/iu.test(candidate)) return null;
  if (/[*?<>|\s]/u.test(candidate)) return null;
  const extension = candidate.includes('.') ? candidate.slice(candidate.lastIndexOf('.') + 1).toLowerCase() : '';
  if (!PATH_EXTENSIONS.has(extension)) return null;
  const base = /^\.\.?\//u.test(candidate) ? dirname(source) : ROOT;
  const absolute = resolve(base, candidate);
  return isInsideRoot(absolute) ? relative(ROOT, absolute).split(sep).join('/') : null;
}

function referencesFrom(text, source) {
  const found = new Set();
  const withoutFences = text.replace(/```[\s\S]*?```/gu, '');

  for (const match of withoutFences.matchAll(/\[[^\]]*\]\(([^)]+)\)/gu)) {
    const candidate = repoRelativeMarkdownTarget(match[1] ?? '', source);
    if (candidate !== null) found.add(candidate);
  }

  for (const match of withoutFences.matchAll(/`([^`\n]+)`/gu)) {
    const candidate = repoRelativeCodePath(match[1] ?? '', source);
    if (candidate !== null) found.add(candidate);
  }

  return found;
}

async function checkStructureAndBudgets(sources) {
  const violations = [];

  // 1. Бюджет AGENTS.md и наличие CLAUDE.md (@AGENTS.md)
  const agentsPath = join(ROOT, 'AGENTS.md');
  if (await exists(agentsPath)) {
    const raw = await readFile(agentsPath);
    const lines = raw.toString('utf8').split(/\r?\n/u).length;
    if (lines > BUDGETS.agentsLines || raw.length > BUDGETS.agentsBytes) {
      violations.push(
        `AGENTS.md превышает бюджет (${String(lines)}L / ${(raw.length / 1024).toFixed(1)} КБ > ` +
          `${String(BUDGETS.agentsLines)}L / ${String(BUDGETS.agentsBytes / 1024)} КБ). Вынеси детали в docs/topics/.`,
      );
    }

    const claudePath = join(ROOT, 'CLAUDE.md');
    if (!(await exists(claudePath))) {
      violations.push('CLAUDE.md отсутствует при наличии AGENTS.md (добавь файл с `@AGENTS.md`).');
    } else {
      const claudeText = await readFile(claudePath, 'utf8');
      if (!claudeText.includes('@AGENTS.md')) {
        violations.push('CLAUDE.md не импортирует `@AGENTS.md`.');
      }
    }
  }

  // 2. Бюджет docs/STATE.md (снимок, а не журнал)
  const statePath = join(ROOT, 'docs', 'STATE.md');
  if (await exists(statePath)) {
    const raw = await readFile(statePath);
    const lines = raw.toString('utf8').split(/\r?\n/u).length;
    if (lines > BUDGETS.stateLines || raw.length > BUDGETS.stateBytes) {
      violations.push(
        `docs/STATE.md превышает бюджет снимка (${String(lines)}L / ${(raw.length / 1024).toFixed(1)} КБ > ` +
          `${String(BUDGETS.stateLines)}L / ${String(BUDGETS.stateBytes / 1024)} КБ). Перенеси историю в docs/tasks/.`,
      );
    }
  }

  // 3. Бюджет живых docs/**/*.md
  for (const source of sources) {
    const rel = relative(ROOT, source).split(sep).join('/');
    if (!rel.startsWith('docs/') || rel === 'docs/STATE.md') continue;
    const raw = await readFile(source);
    if (raw.length > BUDGETS.docBytes) {
      violations.push(
        `${rel} превышает бюджет живого документа (${(raw.length / 1024).toFixed(1)} КБ > ` +
          `${String(BUDGETS.docBytes / 1024)} КБ). Разбей на docs/topics/.`,
      );
    }
  }

  // 4. Синхронизация docs/tasks/*.md с docs/tasks/INDEX.md
  const tasksDir = join(ROOT, 'docs', 'tasks');
  if (await exists(tasksDir)) {
    let entries = [];
    try {
      entries = await readdir(tasksDir, { withFileTypes: true });
    } catch {
      entries = [];
    }
    const taskFiles = entries
      .filter((e) => e.isFile() && e.name.endsWith('.md') && e.name !== 'INDEX.md')
      .map((e) => e.name)
      .sort();

    if (taskFiles.length > 0) {
      const indexPath = join(tasksDir, 'INDEX.md');
      if (!(await exists(indexPath))) {
        violations.push(`В docs/tasks/ есть ${String(taskFiles.length)} файл(ов), но нет docs/tasks/INDEX.md.`);
      } else {
        const indexText = await readFile(indexPath, 'utf8');
        for (const name of taskFiles) {
          if (!indexText.includes(name)) {
            violations.push(`docs/tasks/${name} не указан в docs/tasks/INDEX.md.`);
          }
        }
      }
    }
  }

  return violations;
}

async function main() {
  const sources = [];
  for (const name of ENTRY_FILES) {
    if (await exists(join(ROOT, name))) sources.push(join(ROOT, name));
  }
  for (const dir of ENTRY_DIRS) {
    sources.push(...(await markdownFilesIn(join(ROOT, dir))).filter((path) => !isArchive(path)));
  }

  if (sources.length === 0) {
    console.log('Документов для проверки не нашлось.');
    return 0;
  }

  const candidates = [];

  for (const source of sources) {
    const text = await readFile(source, 'utf8');
    for (const reference of referencesFrom(text, source)) {
      candidates.push({ source: relative(ROOT, source), reference });
    }
  }

  const ignored = await ignoredAmong([...new Set(candidates.map((item) => item.reference))]);
  const broken = [];
  let checked = 0;

  for (const { source, reference } of candidates) {
    if (ignored.has(reference)) continue;
    checked += 1;
    if (!(await exists(join(ROOT, reference)))) {
      broken.push({ source, reference });
    }
  }

  const structureViolations = LINKS_ONLY ? [] : await checkStructureAndBudgets(sources);

  if (broken.length > 0) {
    console.error(`Документы ссылаются на то, чего нет (${String(broken.length)}):\n`);
    for (const { source, reference } of broken) {
      console.error(`  ${source} → ${reference}`);
    }
    console.error('\nЛибо путь устарел, либо файл потеряли. Проверьте оба варианта.');
  }

  if (structureViolations.length > 0) {
    console.error(`\nНарушения структуры и бюджетов документации (${String(structureViolations.length)}):\n`);
    for (const msg of structureViolations) {
      console.error(`  - ${msg}`);
    }
  }

  if (broken.length > 0 || structureViolations.length > 0) {
    return 1;
  }

  if (checked === 0) {
    console.warn(`Предупреждение: в ${String(sources.length)} документах не найдено ни одной проверяемой локальной ссылки.`);
  }

  const modeNote = LINKS_ONLY ? ' (links-only)' : ' (ссылки + бюджеты + tasks/INDEX)';
  console.log(`Документация в порядке${modeNote}: ${String(checked)} ссылок в ${String(sources.length)} файлах.`);
  return 0;
}

process.exit(await main());
