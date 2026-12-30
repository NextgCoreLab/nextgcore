// Runs the script of the dashboard page with node, against a server of the test:
//   node dashboard_tests.js PAGE BASE-URL STEPS
// STEPS is JavaScript that can use what the script of the page has. The last line of the output
// is JSON: what STEPS returned, the texts of alert(), and the rows of the table.
const { readFileSync } = require('node:fs');

const [pagePath, base, steps] = process.argv.slice(2);
const page = readFileSync(pagePath, 'utf8');

// An element with text and children.
function element(tag) {
  const children = [];
  return {
    tag,
    style: {},
    textContent: '',
    children,
    append(...more) { children.push(...more); },
    replaceChildren(...more) { children.splice(0, children.length, ...more); },
    set innerHTML(v) { throw new Error('not an element of text'); },
  };
}

// The elements that the page has, with as much of a browser as the script uses.
const elements = new Map();
for (const [tag, name, attributes] of page.matchAll(/<(\w+)(\s[^<>]*)>/g)) {
  const id = /\sid="([^"]*)"/.exec(attributes);
  if (!id) continue;
  let value = /\svalue="([^"]*)"/.exec(attributes)?.[1] ?? '';
  let allowed = () => true;
  if (name === 'select') {
    const rest = page.slice(page.indexOf(tag));
    const inner = rest.slice(0, rest.indexOf('</select>'));
    const options = [...inner.matchAll(/<option value="([^"]*)"/g)].map((o) => o[1]);
    allowed = (v) => options.includes(v);
    value = options[0];
  } else if (/\stype="number"/.test(attributes)) {
    allowed = (v) => v !== '' && Number.isFinite(Number(v));
  }
  elements.set(id[1], Object.assign(element(name), {
    classes: new Set(),
    classList: {
      add(c) { elements.get(id[1]).classes.add(c); },
      remove(c) { elements.get(id[1]).classes.delete(c); },
    },
  }));
  Object.defineProperty(elements.get(id[1]), 'value', {
    get: () => value,
    set: (v) => { value = allowed(String(v)) ? String(v) : ''; },
  });
}

const document = {
  getElementById(id) {
    if (!elements.has(id)) throw new Error(`the page has no element ${id}`);
    return elements.get(id);
  },
  createElement: element,
};
const alerts = [];
const browser = {
  document,
  sessionStorage: { getItem: () => 'token', setItem() {}, removeItem() {} },
  prompt: () => 'token',
  alert: (text) => alerts.push(text),
  confirm: () => true,
  fetch: (path, options) => fetch(base + path, options),
  // For the steps.
  set: (id, value) => { document.getElementById(id).value = value; },
  get: (id) => document.getElementById(id).value,
  // Click the button with this text in the first row.
  click: (text) => document.getElementById('subTable').children[0].children.at(-1).children
    .find((b) => b.textContent === text).onclick(),
  open: () => document.getElementById('modal').classes.has('active'),
};

// The page ends with a load() of its own, which the steps have to come after.
const script = /<script>([\s\S]*)\nload\(\);\s*<\/script>/.exec(page)[1];
const AsyncFunction = (async () => {}).constructor;
const run = new AsyncFunction(...Object.keys(browser), `${script}\nawait load();\n${steps}`);
run(...Object.values(browser)).then(async (result) => {
  // Each cell as its texts, or the texts of what is in it.
  const table = document.getElementById('subTable').children.map((row) => row.children.map(
    (cell) => cell.textContent + cell.children.map((c) => c.textContent ?? c).join('|')));
  console.log(JSON.stringify({ result: result ?? null, alerts, table }));
}).catch((e) => { console.error(e); process.exitCode = 1; });
