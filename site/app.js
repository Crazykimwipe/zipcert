// Page logic for the zipcert demo. The certifier itself runs in worker.js.
const $ = (id) => document.getElementById(id);
const fmt = (n) => Number(n).toLocaleString("en-US");

// ------------------------------------------------------------------ i18n
const JA = {
  "tagline": "デモ",
  "tab.git": "Git のビット腐りを直す",
  "g.h1": "強いハッシュがあれば、修復は推測ではなくなる",
  "g.lead": "CRC-32 は短すぎて、修復が正しいことを証明できない。けれど多くのファイルには暗号学的ハッシュが付いている。Git のオブジェクトは中身の SHA-1 が名前そのもので、wheel やロックファイルには SHA-256 が記録されている。それと照合して一致すれば、修復は証明される。文章を入力して Git のオブジェクトとして保存し、1ビットを腐らせてみよう。",
  "g.go": "保存して、ランダムに1ビット反転し、修復する",
  "g.note": "ブラウザ版はすべての1ビットを総当たりで試す。コマンドライン版の hashfix は flipscan を使い、2ビットの損傷、SHA-256 が分かっている gzip と ZIP、自分の RECORD と照合する wheel にも対応する。",
  "tab.recover": "セクタを失って、取り戻す", "tab.crc": "CRC は嘘をつく", "tab.about": "仕組み",
  "engine.loading": "復元エンジンを読み込み中（ブラウザ内の Python、初回のみ約10 MB）…",
  "r.h1": "Word ファイルの512バイトが1セクタ読めなくなった。何を信じてよいか？",
  "r.lead": "普通の展開ツールは、壊れた所で止まるか、黙って間違ったバイトを返す。このツールは返すバイトのひとつひとつに印を付ける。<mark class=\"k2\">確定</mark>は、失われたセクタの中身がどうであってもこの値。<mark class=\"k1\">仮定つき確定</mark>は、名前のついた仮定のもとで確定。<mark class=\"k0\">不明</mark>は決まらない。ファイルはどこにも送られず、このタブの中だけで処理される。",
  "r.s1": "ファイルを選ぶ", "r.sample": "見本を使う: 不思議の国のアリス（.docx）", "r.or": "または",
  "r.drop": ".docx / .xlsx / .pptx / .zip をここにドロップ、またはクリックして選択",
  "r.already": "すでに壊れているファイル（次の手順を飛ばす）",
  "r.s2": "ディスクのセクタを1つ読めなくする", "r.member": "ファイル内の部品", "r.where": "失うセクタの位置",
  "r.damage": "512バイトを1セクタ消す",
  "r.s3": "復元する", "r.run": "復元して、普通の展開と比べる",
  "r.running": "失われたセクタのあり得る中身をすべて考慮して計算中…",
  "r.naive": "普通の展開（zlib inflate）", "r.ours": "zipcert",
  "l.correct": "正しい", "l.wrong": "誤り", "l.missing": "出力なし",
  "l.cert": "確定", "l.assume": "仮定つき確定", "l.unknown": "不明",
  "l.stripNote": "帯は展開後のファイルの先頭から末尾まで。各区画の色の高さは、その区画のバイトに占める割合。",
  "r.dl": "復元したファイルをダウンロード", "r.cert": "証明書（JSON）をダウンロード", "r.report": "バイト単位の報告を表示",
  "r.rebuildNote": "復元ファイルでは、不明な部分を目に見える印に置き換えているので、文書は開けて、どこが欠けているかも分かる。",
  "c.h1": "この698バイトの ZIP は、45バイトが変わっているのに、すべての検査を通る",
  "c.lead": "ZIP や gzip は、展開後の中身の CRC-32 で壊れていないかを確かめる。教科書には「CRC-32 は2ビットの誤りを必ず検出する」とある。それは中身に入った誤りの話で、ディスクや通信で壊れるのは圧縮データのほうだ。TeX Live にある普通の LaTeX ファイル（1,671バイト）を zlib で ZIP にした。圧縮データの特定の2ビットを反転させて、標準の検査が何と言うか見てほしい。",
  "c.two": "その2ビットを反転", "c.one": "ランダムに1ビット反転", "c.many": "ランダムな1ビット反転を500回",
  "c.note": "同じ2ビットの反転は unzip -t、gzip -t、bsdtar も通る。ファイルは Latin Modern フォントの l7xlmss.fd（GUST Font License、",
  "c.whyH": "なぜ教科書の保証が効かないのか",
  "c.why": "圧縮データの1ビットの反転は1ビットのままではない。符号が変わり、後ろのバイトのコピーのされ方が変わり、何十バイトにも広がる。CRC から見るとそれは長いランダムな誤りで、32ビットの CRC はその約43億分の1を見逃す。1つのファイルに有効な反転が何十万もあるので、打ち消し合う組が数キロバイトで現れる。実測では、見逃される3ビットの誤りが圧縮431バイトで、2ビットの誤りが23 KB から現れた。件数も簡単な式で予測でき、TeX Live の30,871ファイルで実測90,068件、予測90,796件だった。",
  "a.h1": "仕組み", "a.h2a": "色の意味",
  "a.k2": "失われたセクタに何が入っていたとしても、記録された長さと CRC-32 を持つ正しい DEFLATE ストリームである限り、このバイトはこの値になる。仮定なし。",
  "a.k1": "同じことが、述べられた仮定のもとで成り立つ。典型的には「失われたセクタの中に圧縮ブロックの境目がない」。仮定は証明書に書かれ、ファイルから仮定が偽だと分かればツールは印を取り下げる。",
  "a.k0": "決まらない。抽出した事例では、この印のバイトの99.9%は、正しい補完の中で本当に2通り以上の値を取りうる。取りこぼしはほとんどない。",
  "a.h2b": "約束ではなく、測った結果",
  "a.m1": "公開ソフトウェアのアーカイブ25本で1,854か所のセクタ欠損: 普通の inflate は欠損後に9,956,382バイトを出力し、7,763,532バイトが誤り。確定器は16,047,772バイトに印を付け、誤りは0。",
  "a.m2": "3バイトと4バイトの欠損では、あり得る埋め方（最大43億通り）を GPU ですべて試した。確定器の答えは50件中50件で全数探索と一致した。",
  "a.m3": "このデモは、コマンドライン版と同じ Python コードを Pyodide（WebAssembly）で動かしている。",
  "f.research": "研究",
  "f.privacy": "すべてブラウザ内で動き、ファイルは送信されない。",
};
const EN = {};
let lang = (navigator.language || "").startsWith("ja") ? "ja" : "en";
function applyLang() {
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const k = el.dataset.i18n;
    if (!(k in EN)) EN[k] = el.innerHTML;
    el.innerHTML = lang === "ja" && JA[k] ? JA[k] : EN[k];
  });
  $("lang").textContent = lang === "ja" ? "English" : "日本語";
  if (lastRecover) showRecover(lastRecover);
  if (lastCrc) showCrc(lastCrc);
  if (lastTally) showTally(lastTally);
  if (lastGit) showGit(lastGit);
}
const T = (en, ja) => (lang === "ja" ? ja : en);
$("lang").onclick = () => { lang = lang === "ja" ? "en" : "ja"; applyLang(); };

// ------------------------------------------------------------------ tabs
document.querySelectorAll(".tabs button").forEach((b) => {
  b.onclick = () => {
    document.querySelectorAll(".tabs button").forEach((x) => x.setAttribute("aria-selected", x === b));
    document.querySelectorAll(".tab").forEach((s) => (s.hidden = s.id !== "tab-" + b.dataset.tab));
  };
});

// ------------------------------------------------------------------ worker
const worker = new Worker("worker.js");
const pending = new Map();
let nextId = 1;
function call(cmd, ...args) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, cmd, args });
  });
}
worker.onmessage = (ev) => {
  const m = ev.data;
  if (m.type === "ready") {
    $("engine").classList.add("done");
    document.querySelectorAll("#useSample, #flipTwo, #flipOne, #flipMany, #gitGo").forEach((b) => (b.disabled = false));
    return;
  }
  if (m.type === "fatal") {
    $("engine").classList.add("error");
    $("engine").textContent = T("The engine failed to load: ", "エンジンの読み込みに失敗: ") + m.error;
    return;
  }
  const p = pending.get(m.id);
  pending.delete(m.id);
  if (m.ok) p.resolve(m.result); else p.reject(new Error(m.error));
};

function download(name, bytes, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

// ------------------------------------------------------------------ tab 1
let original = null, damaged = null, fileName = null, lastRecover = null;

async function loadFile(bytes, name) {
  fileName = name;
  const already = $("already").checked;
  original = already ? null : bytes;
  damaged = already ? bytes : null;
  $("results").hidden = true;
  $("fileInfo").textContent = `${name} · ${fmt(bytes.length)} bytes`;
  if (already) {
    $("step2").hidden = true;
    $("step3").hidden = false;
    return;
  }
  const info = await call("inspect", bytes);
  if (!info.ok) {
    $("fileInfo").textContent = `${name}: ${info.error}`;
    $("step2").hidden = $("step3").hidden = true;
    return;
  }
  $("member").innerHTML = info.members
    .map((m) => `<option value="${m.name}">${m.name} (${fmt(m.size)} → ${fmt(m.csize)} B)</option>`).join("");
  $("step2").hidden = false;
  $("step3").hidden = true;
  $("damageInfo").textContent = "";
}

$("useSample").onclick = async () => {
  $("already").checked = false;
  const b = new Uint8Array(await (await fetch("samples/alice.docx")).arrayBuffer());
  await loadFile(b, "alice.docx");
};
$("file").onchange = async (e) => {
  const f = e.target.files[0];
  if (f) await loadFile(new Uint8Array(await f.arrayBuffer()), f.name);
};
const drop = $("drop");
drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = async (e) => {
  e.preventDefault();
  drop.classList.remove("over");
  const f = e.dataTransfer.files[0];
  if (f) await loadFile(new Uint8Array(await f.arrayBuffer()), f.name);
};

$("doDamage").onclick = async () => {
  const r = await call("damage", original, $("member").value, Number($("where").value));
  damaged = r.damaged;
  $("damageInfo").textContent = T(
    `Zeroed bytes ${fmt(r.sector)}–${fmt(r.sector + 511)} of the file: compressed byte ${fmt(r.payload_offset)} of ${fmt(r.csize)} in ${r.member}.`,
    `ファイルの ${fmt(r.sector)}〜${fmt(r.sector + 511)} バイト目を0で埋めた（${r.member} の圧縮データ ${fmt(r.csize)} バイト中 ${fmt(r.payload_offset)} バイト目から）。`);
  $("step3").hidden = false;
  $("results").hidden = true;
};

$("doRecover").onclick = async () => {
  $("doRecover").disabled = true;
  $("recStatus").hidden = false;
  $("results").hidden = true;
  const t0 = performance.now();
  try {
    const r = await call("recover", damaged, fileName, original);
    r.seconds = (performance.now() - t0) / 1000;
    lastRecover = r;
    showRecover(r);
  } catch (e) {
    $("recStatus").hidden = false;
    $("recStatus").classList.add("error");
    $("recStatus").textContent = String(e);
    return;
  } finally {
    $("doRecover").disabled = false;
  }
  $("recStatus").hidden = true;
};

// Each slice is a vertical stack: the height of each colour is its share of the bytes in that slice.
const VAR = { 2: "--k2", 1: "--k1", 3: "--k3", 0: "--k0", 4: "--k4" };
function strip(el, s) {
  el.innerHTML = s.mix.map((fr) => {
    let at = 0;
    const stops = [];
    fr.forEach((f, j) => {
      if (f <= 0) return;
      const c = `var(${VAR[s.order[j]]})`;
      stops.push(`${c} ${(at * 100).toFixed(1)}%`, `${c} ${((at + f) * 100).toFixed(1)}%`);
      at += f;
    });
    return `<i style="background:linear-gradient(to bottom, ${stops.join(",")})"></i>`;
  }).join("");
}

function showRecover(r) {
  const s = r.streams.find((x) => x.naive) || r.streams[0];
  if (!s) {
    $("results").hidden = false;
    $("oursBig").textContent = T("Nothing to recover", "復元する対象なし");
    return;
  }
  const n = s.naive || {};
  const cert = s.certified + s.assumption;
  if (n.wrong !== undefined) {
    $("naiveBig").textContent = T(`${fmt(n.wrong)} wrong bytes`, `誤り ${fmt(n.wrong)} バイト`);
    $("naiveText").textContent = n.error
      ? T(`Stopped with "${n.error}" after ${fmt(n.emitted)} of ${fmt(n.size)} bytes. Only the first ${fmt(n.correct_prefix)} are right.`,
          `${fmt(n.size)} バイト中 ${fmt(n.emitted)} バイトで「${n.error}」で停止。正しいのは先頭の ${fmt(n.correct_prefix)} バイトだけ。`)
      : T(`Produced ${fmt(n.emitted)} of ${fmt(n.size)} bytes without reporting any error. Only the first ${fmt(n.correct_prefix)} are right; nothing tells you where the wrong part starts.`,
          `${fmt(n.size)} バイト中 ${fmt(n.emitted)} バイトを、エラーを一度も出さずに出力。正しいのは先頭の ${fmt(n.correct_prefix)} バイトだけで、どこから間違っているかは何も教えてくれない。`);
    strip($("naiveStrip"), n.strip);
  } else {
    $("naiveBig").textContent = T(`${fmt(n.emitted || 0)} bytes out`, `${fmt(n.emitted || 0)} バイト出力`);
    $("naiveText").textContent = n.error ? T(`Stopped: ${n.error}`, `停止: ${n.error}`)
      : T("No error reported. Without the original nobody can tell which bytes are right.", "エラーなし。原本がなければ、どのバイトが正しいか誰にも分からない。");
    $("naiveStrip").innerHTML = "";
  }
  const checked = s.wrong_certified !== undefined;
  const wrong = checked ? s.wrong_certified + s.wrong_assumption : null;
  $("oursBig").textContent = checked
    ? T(`${fmt(cert)} bytes labelled, ${fmt(wrong)} wrong`, `${fmt(cert)} バイトに印、誤り ${fmt(wrong)}`)
    : T(`${fmt(cert)} bytes labelled`, `${fmt(cert)} バイトに印`);
  $("oursText").textContent = T(
    `${fmt(s.certified)} certified, ${fmt(s.assumption)} certified under an assumption, ${fmt(s.unknown)} marked unknown${checked ? "; every label checked against the original" : ""}. ${r.seconds.toFixed(1)} s in your browser.`,
    `確定 ${fmt(s.certified)}、仮定つき確定 ${fmt(s.assumption)}、不明 ${fmt(s.unknown)} バイト${checked ? "。すべての印を原本と照合済み" : ""}。ブラウザ内で ${r.seconds.toFixed(1)} 秒。`);
  strip($("oursStrip"), s.strip);
  const cert0 = r.certificate.find((c) => c.stream === s.name) || {};
  const rows = [
    [T("Part of the file", "部品"), s.name],
    [T("Size after unpacking", "展開後のサイズ"), fmt(s.size) + " B"],
    [T("Route", "経路"), cert0.route || "—"],
    [T("Assumption used", "使った仮定"), cert0.assumption || T("none", "なし")],
  ];
  if (checked) rows.push([T("Labelled bytes that differ from the original", "印を付けたのに原本と違うバイト"),
    `<span class="${wrong === 0 ? "ok" : "no"}">${fmt(wrong)}</span>`]);
  $("numTable").innerHTML = rows.map(([a, b]) => `<tr><th>${a}</th><td>${b}</td></tr>`).join("");
  $("dlRebuilt").hidden = !r.rebuilt;
  $("results").hidden = false;
}

$("dlRebuilt").onclick = () => lastRecover.rebuilt && download(lastRecover.rebuilt.name, lastRecover.rebuilt.data);
$("dlCert").onclick = () => download("certificate.json", JSON.stringify(lastRecover.certificate, null, 1), "application/json");
$("showReport").onclick = () => {
  const f = $("report");
  f.hidden = !f.hidden;
  if (!f.hidden) f.srcdoc = lastRecover.report;
};

// ------------------------------------------------------------------ tab 2
let example = null, lastCrc = null, lastTally = null;
const TWO = [[325, 7], [609, 2]];
async function getExample() {
  if (!example) example = new Uint8Array(await (await fetch("samples/l7xlmss.zip")).arrayBuffer());
  return example;
}
$("flipTwo").onclick = async () => { lastCrc = await call("crc_example", await getExample(), TWO); lastCrc.which = "two"; showCrc(lastCrc); };
$("flipOne").onclick = async () => {
  lastCrc = await call("random_flip", await getExample(), Math.floor(Math.random() * 1e9));
  lastCrc.which = "one";
  showCrc(lastCrc);
};
$("flipMany").onclick = async () => {
  $("flipMany").disabled = true;
  try { lastTally = await call("tally", await getExample(), 500, Math.floor(Math.random() * 1e6)); showTally(lastTally); }
  finally { $("flipMany").disabled = false; }
};

const dec = new TextDecoder("latin1");
function showCrc(r) {
  const ok = r.testzip === "OK";
  const flips = r.which === "two"
    ? T("bit 7 of byte 325 and bit 2 of byte 609", "325バイト目のビット7と609バイト目のビット2")
    : T(`compressed bit ${fmt(r.payload_bit)}`, `圧縮データの ${fmt(r.payload_bit)} ビット目`);
  const rows = [
    [T("Flipped", "反転したビット"), flips],
    [T("Python zipfile.testzip()", "Python zipfile.testzip()"),
      `<span class="${ok ? "ok" : "no"}">${ok ? T("OK, no problem found", "OK（問題なし）") : r.testzip}</span>`],
  ];
  if (r.after) {
    rows.push([T("CRC-32 recorded / computed", "記録された CRC-32 / 計算値"), `${r.crc_recorded} / ${r.crc_after}`]);
    rows.push([T("Size recorded / unpacked", "記録されたサイズ / 展開後"), `${fmt(r.size_recorded)} / ${fmt(r.size_after)}`]);
    rows.push([T("Bytes of content changed", "変わった中身のバイト数"), `<span class="${r.changed ? "no" : "ok"}">${fmt(r.changed)}</span>`]);
  }
  $("checkTable").innerHTML = rows.map(([a, b]) => `<tr><th>${a}</th><td>${b}</td></tr>`).join("");
  $("checkTable").hidden = false;
  if (r.after && r.changed) showDiff(r.before, r.after); else $("diff").hidden = true;
}

function showDiff(a, b) {
  const la = dec.decode(a).split("\n"), lb = dec.decode(b).split("\n");
  const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  const mark = (x, y) => {
    let out = "";
    for (let i = 0; i < x.length; i++) out += x[i] !== y[i] ? `<b>${esc(x[i])}</b>` : esc(x[i]);
    return out;
  };
  const html = [];
  for (let i = 0; i < Math.max(la.length, lb.length); i++) {
    const x = la[i] ?? "", y = lb[i] ?? "";
    if (x === y) continue;
    html.push(`<div class="ln a"><span>${i + 1} −</span><span>${mark(x, y)}</span></div>`);
    html.push(`<div class="ln b"><span>${i + 1} +</span><span>${mark(y, x)}</span></div>`);
  }
  $("diff").innerHTML = html.join("");
  $("diff").hidden = false;
}

function showTally(c) {
  const total = c.decoder + c.crc + c.same + c.passed;
  const bar = (label, v, cls) => `<span>${label}</span><div class="bar ${cls}" style="width:${Math.max(2, (100 * v) / total)}%"></div><span class="n">${fmt(v)}</span>`;
  $("tally").innerHTML = `<div class="bars">${
    bar(T("Decoder error", "展開エラー"), c.decoder, "k1") +
    bar(T("CRC-32 mismatch", "CRC-32 不一致"), c.crc, "k2") +
    bar(T("Output unchanged", "出力が変わらない"), c.same, "k0") +
    bar(T("Passed, content changed", "通過・中身が変化"), c.passed, "k4")}</div>
    <p class="muted">${T(
      `One flip at a time, the CRC almost always catches what the decoder misses: ${fmt(c.crc)} of ${fmt(total)} flips were caught only by the CRC. The danger is in pairs, as the two-bit example shows.`,
      `1ビットずつなら、展開で気づけない誤りも CRC がほぼ必ず捕まえる（${fmt(total)}回中 ${fmt(c.crc)}回は CRC だけが検出）。危ないのは2ビットの組で、上の例がそれ。`)}</p>`;
  $("tally").hidden = false;
}

// ------------------------------------------------------------------ tab 4
let lastGit = null;
$("gitText").value = "Alice was beginning to get very tired of sitting by her sister on the bank,\n" +
  "and of having nothing to do: once or twice she had peeped into the book her sister was reading,\n" +
  "but it had no pictures or conversations in it, 'and what is the use of a book,' thought Alice\n" +
  "'without pictures or conversations?'\n";
$("gitGo").onclick = async () => {
  $("gitGo").disabled = true;
  try { lastGit = await call("git_demo", $("gitText").value, Math.floor(Math.random() * 1e9)); showGit(lastGit); }
  finally { $("gitGo").disabled = false; }
};
function showGit(r) {
  const d = r.damaged;
  const rows = [
    [T("Object name (SHA-1 of the content)", "オブジェクト名（中身の SHA-1）"), `<code>${r.oid}</code>`],
    [T("Stored object", "保存されたオブジェクト"), T(`${fmt(r.stored_bytes)} bytes, zlib`, `${fmt(r.stored_bytes)} バイト（zlib）`)],
    [T("Rotten bit", "腐ったビット"), fmt(r.flipped_bit)],
    [T("Reading the damaged object", "壊れたオブジェクトを読む"),
      `<span class="no">${d.inflate === "ok" ? T("inflates, but SHA-1 ", "展開はできるが SHA-1 が ") + d.sha1 : d.inflate}</span>`],
    [T("Single-bit repairs tried", "試した1ビット修復"), fmt(r.tried)],
    [T("…that inflate and pass zlib's Adler-32", "…そのうち展開でき zlib の Adler-32 も通るもの"), fmt(r.inflated)],
    [T("…whose SHA-1 equals the object name", "…そのうち SHA-1 がオブジェクト名と一致するもの"),
      r.fixed ? `<span class="ok">${T("1: bit ", "1件: ビット ")}${fmt(r.fixed.bit)}${r.fixed.identical ? T(", byte-identical to the original", "、原本とバイト単位で一致") : ""}</span>`
              : `<span class="no">0</span>`],
    [T("Time in your browser", "ブラウザでの所要時間"), `${r.seconds} s`],
  ];
  $("gitTable").innerHTML = rows.map(([a, b]) => `<tr><th>${a}</th><td>${b}</td></tr>`).join("");
  $("gitTable").hidden = false;
}

applyLang();
