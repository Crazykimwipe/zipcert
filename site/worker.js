// Runs the Python certifier (zipcert) inside Pyodide, off the main thread.
// Files never leave the browser: bytes go into Pyodide's in-memory file system.
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.27.2/full/";
importScripts(PYODIDE + "pyodide.js");

let py = null;
let seq = 0;

async function init() {
  py = await loadPyodide({ indexURL: PYODIDE });
  const manifest = await (await fetch("py/manifest.json")).json();
  py.FS.mkdirTree("/home/pyodide/zipcert");
  py.FS.mkdirTree("/tmp/in");
  for (const f of manifest.files) {
    const text = await (await fetch("py/" + f)).text();
    py.FS.writeFile("/home/pyodide/" + f, text);
  }
  py.runPython("import sys; sys.path.insert(0, '/home/pyodide'); import demo_api");
}

// Uint8Array arguments become {"__file__": path}; the Python side does the same for bytes it returns.
function encode(x) {
  if (x instanceof Uint8Array) {
    const p = "/tmp/in/a" + (seq++);
    py.FS.writeFile(p, x);
    return { __file__: p };
  }
  if (Array.isArray(x)) return x.map(encode);
  if (x && typeof x === "object") {
    const o = {};
    for (const k in x) o[k] = encode(x[k]);
    return o;
  }
  return x;
}

function decode(x) {
  if (Array.isArray(x)) return x.map(decode);
  if (x && typeof x === "object") {
    if ("__file__" in x) return py.FS.readFile(x.__file__);
    const o = {};
    for (const k in x) o[k] = decode(x[k]);
    return o;
  }
  return x;
}

const ready = init().then(
  () => postMessage({ type: "ready" }),
  (e) => postMessage({ type: "fatal", error: String(e) })
);

onmessage = async (ev) => {
  const { id, cmd, args } = ev.data;
  await ready;
  const t0 = performance.now();
  try {
    py.globals.set("_cmd", cmd);
    py.globals.set("_args", JSON.stringify(encode(args)));
    const out = py.runPython("demo_api.call(_cmd, _args)");
    const result = decode(JSON.parse(out));
    postMessage({ id, ok: true, result, ms: performance.now() - t0 });
  } catch (e) {
    postMessage({ id, ok: false, error: String(e) });
  } finally {
    for (const f of py.FS.readdir("/tmp/in")) if (f !== "." && f !== "..") py.FS.unlink("/tmp/in/" + f);
  }
};
