// Page logic for the zipcert demo. The certifier itself runs in worker.js (Pyodide).
const $ = (id) => document.getElementById(id);
const fmt = (n) => Number(n).toLocaleString("en-US");
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const pct = (a, b) => (b ? (100 * a / b).toFixed(1) : "0.0");

// ====================================================================== text
const JA = {
  "h.title": "壊れた ZIP や Word ファイルを復元し、どのバイトが正しいと証明できるかを示す",
  "h.lead": "ディスクの故障で圧縮ファイルの一部が読めなくなると、普通の展開ツールは止まるか、間違った中身を何も言わずに返します。zipcert は取り戻した 1 バイトごとに、次の 3 つのどれかの印を付けます。",
  "l.cert": "確定", "l.assume": "仮定つき確定", "l.unknown": "不明",
  "d.k2": "失われた部分に何が入っていたとしても、このバイトはこの値になる。仮定は使わない。",
  "d.k1": "失われた部分について 1 つの仮定を置けば確定。仮定は書き出され、ファイルと矛盾すれば取り消される。",
  "d.k0": "決められなかった。目に見える印に置き換えるので、ファイルは開けて、どこが欠けたか分かる。",
  "h.privacy": "以下はすべてこのブラウザのタブの中で動きます。ファイルはどこにも送信されません。",
  "engine.loading": "復元エンジンを読み込み中です（コマンドライン版と同じ Python のコード。初回のみ約 10 MB）…",
  "p.recover": "Word ファイルの一部を消して、取り戻す", "p.recoverSub": "普通の展開と zipcert を 1 バイト単位で比べる",
  "p.crc": "ZIP の検査は、壊れたデータに気づくか", "p.crcSub": "小さな ZIP のビットを反転して、検査の答えを見る",
  "p.git": "強いハッシュがあれば、壊れたデータを直せる", "p.gitSub": "Git と同じ形のデータを壊して、直す（模擬実験）",
  "p.how": "仕組みと用語", "p.howSub": "方法、測った結果、用語集",
  "r.h": "デモ 1：Word ファイルの 512 バイトを消して、取り戻す",
  "r.lead": "Word ファイルの中の 512 バイトを 0 で塗りつぶします。ディスクの<span class=\"term\" data-term=\"sector\">セクタ</span>が読めなくなったときと同じ状態です。それを普通の展開と zipcert で取り戻し、壊す前の原本と比べます。",
  "r.st1": "ファイルを選ぶ", "r.st2": "消す場所を決める", "r.st3": "取り戻して比べる",
  "r.s1": "ファイルを選ぶ", "r.sample": "見本で試す：『不思議の国のアリス』の Word ファイル",
  "r.own": "自分のファイルを使う（.docx、.xlsx、.pptx、.zip）", "r.modeLegend": "ファイルの使い方",
  "r.modeDamage": "壊れていないファイル：512 バイトを消して比べる（原本が残るので、印が正しいか確かめられる）",
  "r.modeAlready": "すでに壊れているファイル：そのまま復元する（原本がないので、ここでは印を確かめられない）",
  "r.drop": "ここにファイルをドロップ、またはクリックして選ぶ",
  "r.s2": "消す 512 バイトを選ぶ", "r.lock2": "先にファイルを選んでください。", "r.member": "ファイルの中の部品",
  "r.memberHelp": "<span class=\"term\" data-term=\"docx\">.docx ファイル</span>の中身は、本文・書式・画像などの小さなファイルをまとめた ZIP です。文書の本文は <code>word/document.xml</code> に入っています。どの部品も圧縮して保存されています。",
  "r.where": "その部品の圧縮データの、どこを消すか", "r.damage": "この 512 バイトを 0 で塗りつぶす",
  "r.s3": "取り戻して、普通の展開と比べる", "r.lock3": "先に 512 バイトを消してください。", "r.run": "取り戻す",
  "r.usually": "（ふつう 5 秒ほど）",
  "r.working": "消えた 512 バイトに入っていた可能性のある中身をすべて考え、どの場合でも同じになるバイトを探しています。",
  "c.h": "デモ 2：ZIP の検査は、壊れたデータに気づくか",
  "c.lead": "ZIP ファイルは、元の中身から計算した 32 ビットの検査値 <span class=\"term\" data-term=\"crc\">CRC-32</span> を一緒に保存しています。展開するときにもう一度計算し、値が違えば「壊れている」と分かります。教科書には「CRC-32 は 1 ビットや 2 ビットの誤りを必ず見つける」と書かれています。",
  "c.material": "材料は、<span class=\"term\" data-term=\"tex\">TeX Live</span> に入っている 1,671 バイトのテキストファイル（フォントの設定ファイル <code>l7xlmss.fd</code>）を ZIP にした、698 バイトのファイルです。故障したディスクや通信と同じように<span class=\"term\" data-term=\"deflate\">圧縮データ</span>のビットを反転させ、Python 標準の <span class=\"term\" data-term=\"testzip\">zipfile の検査</span>が「問題なし」と言うかを見ます。",
  "c.aH": "実験 A：ランダムな 1 ビットを反転する", "c.aBtn": "ランダムな 1 ビットを反転",
  "c.bH": "実験 B：それを 500 回くり返す", "c.bHelp": "毎回、元の ZIP からやり直して、ランダムな 1 ビットだけを反転します。", "c.bBtn": "1 ビットの反転を 500 回試す",
  "c.cH": "実験 C：決まった 2 ビットを同時に反転する",
  "c.cHelp": "325 バイト目のビット 7 と、609 バイト目のビット 2 です。すべての 2 ビットの組を試して見つけた組です。", "c.cBtn": "この 2 ビットを反転",
  "c.whyH": "なぜ教科書の保証が当てはまらないのか",
  "c.why1": "教科書の保証は、元の中身に入った誤りについての話です。ディスクが壊すのは圧縮データのほうです。圧縮データの 1 ビットが変わると、その後ろの展開のされ方が変わり、中身の何十か所もが一度に変わることがあります。",
  "c.why2": "32 ビットの検査値は、そうした広がった誤りを約 43 億回に 1 回見逃します。めったにないようですが、1 つのファイルにはビットの組がとても多く、その中には打ち消し合う組が混ざります。TeX Live の 30,871 ファイルで、そうした組が 90,068 個見つかりました。簡単な式による予測は 90,796 個でした。",
  "c.license": "見本のファイルは Latin Modern フォントの一部で、GUST Font License に従います", "c.licenseLink": "ライセンス本文",
  "g.h": "デモ 3：強いハッシュがあれば、壊れたデータを直せて、直ったことも証明できる",
  "g.sim": "<b>これはブラウザの中の模擬実験です。</b>入力した文章を、Git がファイルを保存するのとまったく同じ形（zlib で圧縮し、SHA-1 を名前にする）で保存し、それを壊して直します。本物の Git リポジトリを直すにはコマンドライン版を使います。本物の Git オブジェクトでは、1 ビットの破損 40 件中 40 件、2 ビットの破損 40 件中 36 件を直し、間違った修復は 0 件でした。",
  "g.lead": "デモ 2 のとおり 32 ビットの CRC はだまされることがあるので、「CRC が合った」だけでは修復が正しい証明になりません。<span class=\"term\" data-term=\"sha1\">SHA-1 ハッシュ</span>は 160 ビットあり、違う中身が偶然同じ値になった例は知られていません。<span class=\"term\" data-term=\"gitobj\">Git は保存するファイルの名前</span>を、中身の SHA-1 にしています。だから、直した結果の SHA-1 が名前と一致すれば、修復は正しいと言えます。",
  "g.st1": "保存", "g.st2": "壊す", "g.st3": "直す",
  "g.s1": "文章を Git と同じ形で保存する", "g.store": "保存する",
  "g.s2": "保存したデータを壊す", "g.lock2": "先に文章を保存してください。", "g.howMany": "壊すビットの数",
  "g.one": "1 ビット", "g.two": "2 ビット（ブラウザ版では直せない）", "g.damage": "ランダムにビットを反転する",
  "g.s3": "直す：1 ビットだけ戻す候補をすべて試し、SHA-1 が名前と一致するものだけを残す", "g.lock3": "先にデータを壊してください。", "g.repair": "すべてのビットを試す",
  "a.h": "仕組み",
  "a.lead": "ひとことで言うと、zipcert は「失われた部分に何が入っていたとしても同じ値になる」バイトだけを「確定」にします。",
  "a.f1h": "読めない場所を知る", "a.f1": "読むとすべて 0 になるセクタ、または ddrescue などのディスク複製ツールが記録した、読めなかった範囲の一覧。",
  "a.f2h": "その手前まで展開する", "a.f2": "失われた部分より前は、失われた部分の影響を受けません。ここは確定です。",
  "a.f3h": "あり得る中身をすべて考える", "a.f3": "失われた部分の中身のうち、圧縮形式の規則に合い、ファイルに記録された長さと CRC-32 に合うものだけを残します。",
  "a.f4h": "1 バイトずつ印を付ける", "a.f4": "残ったすべての場合で同じになるバイトが確定、それ以外は不明です。1 つの仮定を置いてもう一度調べると、さらに多くが仮定つき確定になります。",
  "a.labelsH": "3 つの印",
  "a.k2": "失われた部分に何が入っていたとしても、ファイルが記録どおりの長さと CRC-32 を持つ正しい圧縮データである限り、このバイトはこの値になります。仮定は使いません。",
  "a.k1": "「失われた部分の中に、圧縮ブロックの境目がない」という仮定のもとで同じことが言えるバイトです。仮定は証明書に書き出され、ファイルから仮定が偽だと分かれば印は取り消されます。",
  "a.k0": "決められなかったバイトです。確かめた事例では、この印のバイトの 99.9% は、本当に 2 通り以上の値を取り得ました。取りこぼしはほとんどありません。",
  "a.measH": "測った結果", "a.mq": "問い", "a.mr": "結果",
  "a.m1q": "間違ったバイトを「確定」にすることはあるか",
  "a.m1r": "ありませんでした。公開ソフトウェアのアーカイブ 25 本で 1,854 か所のセクタを失わせたところ、16,047,772 バイトに印を付け、誤りは 0 でした。同じ条件で、普通の展開は 7,763,532 バイトを間違えました。",
  "a.m2q": "決められたはずのバイトを取りこぼしていないか",
  "a.m2r": "ほとんどしていません。3 バイトと 4 バイトの欠損について、あり得る中身（最大 43 億通り）を GPU ですべて試した答えと比べ、50 件中 50 件で zipcert の印が一致しました。",
  "a.m3q": "ZIP の検査は、どのくらい壊れたデータを見逃すか",
  "a.m3r": "1 ビットの反転は 9 億 9,700 万回試して一度も見逃しませんでした。2 ビットの組は見逃されます。30,871 ファイルで 90,068 組が見つかり、式による予測 90,796 組とほぼ一致しました。",
  "a.glossH": "用語集",
  "f.code": "ソースコードとコマンドライン版（GitHub）", "f.research": "背景の研究：証明と実験（別のリポジトリ）",
};

const GLOSS = {
  sector: ["sector", "The smallest unit a disk reads and writes, usually 512 or 4,096 bytes. When a disk wears out, whole sectors become unreadable.",
    "セクタ", "ディスクが読み書きする最小の単位。ふつう 512 バイトか 4,096 バイト。ディスクが傷むと、セクタ単位でまるごと読めなくなる。"],
  deflate: ["compressed data (DEFLATE)", "The compression used by ZIP, .docx, gzip and PNG. It saves space by writing \"copy N bytes from M bytes back\" instead of repeating text, so damage in one place also corrupts every later copy of it.",
    "圧縮データ（DEFLATE）", "ZIP、.docx、gzip、PNG などが使う圧縮方式。同じ文字列をくり返す代わりに「M バイト前から N バイトをコピー」と書いて小さくする。だから 1 か所が壊れると、それをコピーした後ろの部分も狂う。"],
  crc: ["CRC-32", "A 32-bit check value computed from content (about 4.3 billion possible values). ZIP records the CRC-32 of the original content and compares it after unpacking.",
    "CRC-32", "中身から計算する 32 ビットの検査値（約 43 億通り）。ZIP は元の中身の CRC-32 を記録しておき、展開した結果と比べる。"],
  testzip: ["zipfile check", "testzip() in Python's standard zipfile module. It unpacks every file and checks the recorded size and CRC-32, like unzip -t.",
    "zipfile の検査", "Python の標準ライブラリ zipfile の testzip()。中のファイルをすべて展開し、記録されたサイズと CRC-32 に合うかを確かめる。unzip -t と同じ種類の検査。"],
  tex: ["TeX Live", "The standard distribution of TeX, the typesetting system used for papers and books. It contains tens of thousands of small text files, which made it good test material.",
    "TeX Live", "論文や本の組版に使われるソフトウェア TeX の標準的な配布物。数万の小さなテキストファイルを含むので、実験の材料に使った。"],
  docx: [".docx / .xlsx / .pptx", "Word, Excel and PowerPoint files are ZIP archives. The text, styles and images are separate parts inside, each compressed.",
    ".docx / .xlsx / .pptx", "Word、Excel、PowerPoint のファイルの中身は ZIP。本文、書式、画像などが別々の部品として、それぞれ圧縮されて入っている。"],
  docxml: ["word/document.xml", "The part of a .docx that holds the document's text, written as XML: tags such as <w:t> surround the actual words.",
    "word/document.xml", ".docx の中で文書の本文を収めた部品。XML という形式で書かれ、<w:t> のようなタグの間に実際の文章が入っている。"],
  sha1: ["SHA-1 hash", "A 160-bit value computed from content. Changing a single bit changes it completely, and different contents do not match by accident.",
    "SHA-1 ハッシュ", "中身から計算する 160 ビットの値。1 ビットでも変われば値はまったく別になり、違う中身が偶然一致することは事実上ない。"],
  gitobj: ["Git object", "Git stores each file's content compressed with zlib, and names it by the SHA-1 of that content. The name doubles as a check value.",
    "Git のオブジェクト", "Git はファイルの中身を zlib で圧縮して保存し、その中身の SHA-1 を名前にする。名前が検査値を兼ねている。"],
  cert: ["certificate", "The JSON file zipcert writes: which bytes got which label, the assumption used, and where the lost area was.",
    "証明書", "zipcert が書き出す JSON ファイル。どのバイトにどの印を付けたか、使った仮定、失われた範囲を記録する。"],
  pyodide: ["Pyodide", "A build of Python that runs inside a web browser (WebAssembly). This demo runs the command-line tool's Python code with it.",
    "Pyodide", "ブラウザの中で動く Python（WebAssembly）。このデモは、コマンドライン版と同じ Python のコードをこれで動かしている。"],
  bitflip: ["bit flip", "A 0 that becomes 1 or a 1 that becomes 0 while data is stored or sent. Slow damage to stored data is also called bit rot.",
    "ビット反転", "保存や通信の途中で 0 と 1 が入れ替わること。保存しているうちに起きるものはビット腐りとも呼ばれる。"],
};

const EN = {};
let lang = (navigator.language || "").startsWith("ja") ? "ja" : "en";
const T = (en, ja) => (lang === "ja" ? ja : en);
const term = (k, text) => `<span class="term" data-term="${k}">${text ?? (lang === "ja" ? GLOSS[k][2] : GLOSS[k][0])}</span>`;

function applyLang() {
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const k = el.dataset.i18n;
    if (!(k in EN)) EN[k] = el.innerHTML;
    el.innerHTML = lang === "ja" && JA[k] ? JA[k] : EN[k];
  });
  $("lang").textContent = lang === "ja" ? "English" : "日本語";
  $("glossary").innerHTML = Object.keys(GLOSS).map((k) => {
    const g = GLOSS[k];
    return `<dt>${esc(lang === "ja" ? g[2] : g[0])}</dt><dd>${esc(lang === "ja" ? g[3] : g[1])}</dd>`;
  }).join("");
  if (R.raw && mode() === "already") $("lock2").textContent = T("An already damaged file is recovered as it is, so this step is skipped", "すでに壊れているファイルはそのまま復元するので、この手順は使いません。");
  if (R.info) fillMembers();
  if (R.info) showWhere();
  if (R.dmg) showDamaged();
  if (R.result) showResults();
  if (C.one) showOne();
  if (C.tally) showTally();
  if (C.two) showTwo();
  if (G.store) showStore();
  if (G.dmg) showGitDamage();
  if (G.rep) showRepair();
}
$("lang").onclick = () => { lang = lang === "ja" ? "en" : "ja"; applyLang(); };

// ====================================================================== tooltips
const tip = $("tip");
function placeTip(html, x, y) {
  tip.innerHTML = html;
  tip.hidden = false;
  const w = tip.offsetWidth, h = tip.offsetHeight;
  let left = x + 12, top = y + 16;
  if (left + w > window.scrollX + document.documentElement.clientWidth - 8) left = x - w - 12;
  if (left < window.scrollX + 8) left = window.scrollX + 8;
  if (top + h > window.scrollY + window.innerHeight - 8) top = y - h - 12;
  tip.style.left = left + "px";
  tip.style.top = top + "px";
}
function termTip(el) {
  const g = GLOSS[el.dataset.term];
  if (!g) return;
  const r = el.getBoundingClientRect();
  placeTip(`<b>${esc(lang === "ja" ? g[2] : g[0])}</b><br>${esc(lang === "ja" ? g[3] : g[1])}`,
    r.left + window.scrollX, r.bottom + window.scrollY - 8);
}
document.addEventListener("mouseover", (e) => { const t = e.target.closest(".term"); if (t) termTip(t); });
document.addEventListener("mouseout", (e) => { if (e.target.closest(".term")) tip.hidden = true; });
document.addEventListener("focusin", (e) => { const t = e.target.closest(".term"); if (t) termTip(t); });
document.addEventListener("focusout", (e) => { if (e.target.closest(".term")) tip.hidden = true; });
document.addEventListener("click", (e) => {
  const t = e.target.closest(".term");
  if (t) { e.preventDefault(); termTip(t); } else if (!e.target.closest(".lanewrap")) tip.hidden = true;
});
new MutationObserver(() => document.querySelectorAll(".term:not([tabindex])").forEach((t) => t.setAttribute("tabindex", "0")))
  .observe(document.body, { childList: true, subtree: true });

// ====================================================================== tabs
function selectTab(name) {
  if (!document.getElementById("tab-" + name)) name = "recover";
  document.querySelectorAll(".picker button").forEach((b) => b.setAttribute("aria-selected", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach((s) => (s.hidden = s.id !== "tab-" + name));
}
document.querySelectorAll(".picker button").forEach((b) => {
  b.onclick = () => { selectTab(b.dataset.tab); history.replaceState(null, "", "#" + b.dataset.tab); };
});
selectTab(location.hash.slice(1));

// ====================================================================== worker
const worker = new Worker("worker.js");
const pending = new Map();
let nextId = 1;
const call = (cmd, ...args) => new Promise((resolve, reject) => {
  const id = nextId++;
  pending.set(id, { resolve, reject });
  worker.postMessage({ id, cmd, args });
});
worker.onmessage = (ev) => {
  const m = ev.data;
  if (m.type === "ready") {
    $("engine").classList.add("done");
    document.querySelectorAll("#useSample, #flipTwo, #flipOne, #flipMany, #gitStore").forEach((b) => (b.disabled = false));
    return;
  }
  if (m.type === "fatal") {
    $("engine").classList.add("error");
    $("engine").textContent = T("The recovery engine could not be loaded. Check your connection and reload the page. Details: ",
      "復元エンジンを読み込めませんでした。接続を確かめて、ページを再読み込みしてください。詳細：") + m.error;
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
function setStepper(id, cur) {
  $(id).querySelectorAll("li").forEach((li) => {
    const s = Number(li.dataset.step);
    li.classList.toggle("done", s < cur);
    li.classList.toggle("current", s === cur);
  });
}

// ====================================================================== demo 1
const R = { raw: null, name: null, info: null, dmg: null, damaged: null, original: null, result: null, sel: null };
const ROLE = {
  body: ["the document text", "文書の本文"], sheet: ["a worksheet", "ワークシート"], strings: ["the cell text", "セルの文字列"],
  slide: ["a slide", "スライド"], image: ["an image", "画像"], xml: ["settings (XML)", "設定（XML）"], file: ["a file", "ファイル"],
};
const role = (k) => (ROLE[k] || ROLE.file)[lang === "ja" ? 1 : 0];
const mode = () => document.querySelector('input[name="mode"]:checked').value;
const lock = (id, on) => $(id).classList.toggle("locked", on);

function resetAfterFile() {
  $("lock2").textContent = T("Pick a file first", "先にファイルを選んでください。");
  R.info = R.dmg = R.damaged = R.original = R.result = null;
  $("results").hidden = true;
  $("recError").hidden = true;
  $("damageMsg").textContent = "";
  lock("step2", true);
  lock("step3", true);
  setStepper("stepper", 1);
}

async function useFile() {
  resetAfterFile();
  if (!R.raw) return;
  const m = $("fileMsg");
  m.className = "msg";
  m.textContent = `${R.name} · ${fmt(R.raw.length)} ${T("bytes", "バイト")}`;
  if (mode() === "already") {
    R.damaged = R.raw;
    $("lock2").textContent = T("An already damaged file is recovered as it is, so this step is skipped", "すでに壊れているファイルはそのまま復元するので、この手順は使いません。");
    lock("step3", false);
    setStepper("stepper", 3);
    m.textContent += T(" · will be recovered as it is (step 2 is skipped)", " · このまま復元します（手順 2 は使いません）");
    $("step3").scrollIntoView({ behavior: "smooth", block: "start" });
    return;
  }
  const info = await call("inspect", R.raw);
  if (!info.ok) {
    m.className = "msg error";
    m.textContent = info.error === "not_zip"
      ? T("This is not a ZIP-based file. The demo accepts .docx, .xlsx, .pptx, .zip, .odt, .epub and .jar.",
          "ZIP 形式のファイルではありません。このデモで使えるのは .docx、.xlsx、.pptx、.zip、.odt、.epub、.jar です。")
      : T("No compressed part of this file is large enough to lose a whole 512-byte sector. Try a larger file.",
          "512 バイトをまるごと消せるほど大きな圧縮部品がありません。もっと大きなファイルで試してください。");
    return;
  }
  R.original = R.raw;
  R.info = info;
  fillMembers();
  $("where").value = 0.5;
  showWhere();
  lock("step2", false);
  setStepper("stepper", 2);
  $("step2").scrollIntoView({ behavior: "smooth", block: "start" });
}

function fillMembers() {
  const cur = $("member").value;
  $("member").innerHTML = R.info.members.map((m) =>
    `<option value="${esc(m.name)}">${esc(m.name)}: ${role(m.role)} (${T("compressed", "圧縮")} ${fmt(m.csize)} B → ${T("unpacked", "展開")} ${fmt(m.size)} B)</option>`).join("");
  if (cur) $("member").value = cur;
}
const curMember = () => R.info.members.find((m) => m.name === $("member").value) || R.info.members[0];
function sectorAt(m, frac) {
  return m.first + Math.floor(Math.floor((m.last - m.first) * frac) / 512) * 512;
}
function showWhere() {
  const m = curMember(), s = sectorAt(m, Number($("where").value)), off = s - m.start;
  $("mapHit").style.left = (100 * off / m.csize) + "%";
  $("mapHit").style.width = (100 * 512 / m.csize) + "%";
  $("mapEnd").textContent = fmt(m.csize) + " B";
  $("whereText").textContent = T(
    `Bytes ${fmt(off)}–${fmt(off + 511)} of the ${fmt(m.csize)}-byte compressed data of ${m.name} (bytes ${fmt(s)}–${fmt(s + 511)} of the whole file). The red mark above shows the place.`,
    `${m.name} の圧縮データ ${fmt(m.csize)} バイトのうち ${fmt(off)}〜${fmt(off + 511)} バイト目（ファイル全体では ${fmt(s)}〜${fmt(s + 511)} バイト目）。上の赤い印がその位置です。`);
}
function changedWhere() {
  showWhere();
  if (R.dmg) {
    R.dmg = R.damaged = R.result = null;
    $("damageMsg").textContent = "";
    $("results").hidden = true;
    lock("step3", true);
    setStepper("stepper", 2);
  }
}
$("member").onchange = changedWhere;
$("where").oninput = changedWhere;

$("useSample").onclick = async () => {
  document.querySelector('input[name="mode"][value="damage"]').checked = true;
  R.raw = new Uint8Array(await (await fetch("samples/alice.docx")).arrayBuffer());
  R.name = "alice.docx";
  await useFile();
};
async function takeFile(f) {
  if (!f) return;
  R.raw = new Uint8Array(await f.arrayBuffer());
  R.name = f.name;
  await useFile();
}
$("file").onchange = (e) => takeFile(e.target.files[0]);
document.querySelectorAll('input[name="mode"]').forEach((r) => (r.onchange = () => useFile()));
const drop = $("drop");
drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); takeFile(e.dataTransfer.files[0]); };

$("doDamage").onclick = async () => {
  const m = curMember();
  R.dmg = await call("damage", R.original, m.name, Number($("where").value));
  R.damaged = R.dmg.damaged;
  R.result = null;
  $("results").hidden = true;
  showDamaged();
  lock("step3", false);
  setStepper("stepper", 3);
  $("step3").scrollIntoView({ behavior: "smooth", block: "start" });
};
function showDamaged() {
  const d = R.dmg;
  $("damageMsg").className = "msg ok";
  $("damageMsg").textContent = T(
    `Done: bytes ${fmt(d.sector)}–${fmt(d.sector + 511)} of the file are now zeros.`,
    `消しました：ファイルの ${fmt(d.sector)}〜${fmt(d.sector + 511)} バイト目が 0 になりました。`);
}

let timer = null;
$("doRecover").onclick = async () => {
  $("doRecover").disabled = true;
  $("results").hidden = true;
  $("recError").hidden = true;
  $("progress").hidden = false;
  const t0 = performance.now();
  timer = setInterval(() => ($("elapsed").textContent = ((performance.now() - t0) / 1000).toFixed(1) + " s"), 100);
  try {
    const gap = R.dmg ? [R.dmg.sector, R.dmg.sector + 512] : null;
    const r = await call("recover", R.damaged, R.name, R.original, gap);
    r.seconds = (performance.now() - t0) / 1000;
    R.result = r;
    R.sel = null;
    showResults();
    $("results").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (e) {
    $("recError").hidden = false;
    $("recError").textContent = T("Recovery failed. Details: ", "復元に失敗しました。詳細：") + e.message.split("\n").slice(-2).join(" ");
  } finally {
    clearInterval(timer);
    $("progress").hidden = true;
    $("doRecover").disabled = false;
  }
};

// ---------------------------------------------------------------------- results
const B = 480;
const ASSUME = {
  "no-block-boundary-in-erasure": ["no compressed-block boundary lies inside the lost bytes", "消えたバイトの中に、圧縮ブロックの境目がない"],
};
function pickStream(r) {
  return r.streams.find((s) => s.naive && s.truth) || r.streams.find((s) => s.unknown || s.assumption) || r.streams[0];
}
function buckets(size, n, lab) {
  // lab(i) -> lane index; returns per-lane per-bucket counts
  const out = Array.from({ length: n }, () => new Uint32Array(B));
  for (let i = 0; i < size; i++) {
    const k = lab(i);
    if (k >= 0) out[k][Math.floor(i * B / size)]++;
  }
  return out;
}
const bRange = (k, size) => [Math.floor(k * size / B), Math.max(Math.floor(k * size / B), Math.floor((k + 1) * size / B) - 1)];

function showResults() {
  const r = R.result, el = $("results");
  el.hidden = false;
  const s = pickStream(r);
  if (!s) {
    el.innerHTML = `<p class="msg">${T("No compressed part of this file was damaged, so there is nothing to recover.",
      "圧縮された部品に壊れた所が見つからなかったので、復元するものはありません。")}</p>`;
    return;
  }
  const size = s.size, cls = s.cls, truth = s.truth, n = s.naive, out = n && n.out;
  const checked = s.wrong_certified !== undefined;
  const wrong = checked ? s.wrong_certified + s.wrong_assumption : 0;
  const proven = s.certified + s.assumption + s.verified;
  let b0 = 0;
  while (b0 < size && cls[b0] === 2) b0++;
  const cert = r.certificate.find((c) => c.stream === s.name) || {};
  const mem = R.info ? R.info.members.find((m) => m.name === s.name) : null;
  const what = mem ? role(mem.role) : "";

  // ---------- summary
  let naiveHtml;
  if (n && checked && n.wrong !== undefined) {
    naiveHtml = `<div class="big">${T(`${fmt(n.wrong)} wrong bytes (${pct(n.wrong, size)}%)`, `${fmt(size)} バイト中 ${fmt(n.wrong)} バイト（${pct(n.wrong, size)}%）が間違い`)}</div>
      <p>${n.error ? T(`It stopped with an error after ${fmt(n.emitted)} bytes.`, `${fmt(n.emitted)} バイト出力したところでエラーで止まりました。`)
                   : T(`It produced ${fmt(n.emitted)} bytes and reported no error at all.`, `${fmt(n.emitted)} バイトを出力し、エラーは一度も出ませんでした。`)}</p>
      <p>${T(`Only the first ${fmt(n.correct_prefix)} bytes are right, and nothing tells you where the wrong part begins.`,
             `正しいのは先頭の ${fmt(n.correct_prefix)} バイトだけで、どこから間違っているかは何も示されません。`)}</p>`;
  } else if (n) {
    naiveHtml = `<div class="big">${n.error ? T("Stopped with an error", "エラーで停止") : T("No error reported", "エラーなし")}</div>
      <p>${T(`It produced ${fmt(n.emitted)} of ${fmt(size)} bytes.`, `${fmt(size)} バイト中 ${fmt(n.emitted)} バイトを出力しました。`)}</p>
      <p>${T("With no original, nobody can tell which of these bytes are right.", "原本がないので、どのバイトが正しいかは誰にも分かりません。")}</p>`;
  }
  const verdict = checked
    ? (wrong === 0 ? `<p class="ok">${T("Checked against the original: none of the proven bytes is wrong", "原本と照合：証明したバイトに誤りは 1 つもありません。")}</p>`
                   : `<p class="no">${T(`Checked against the original: ${fmt(wrong)} proven bytes are wrong.`, `原本と照合：証明したバイトのうち ${fmt(wrong)} バイトが間違っています。`)}</p>`)
    : `<p class="muted">${T("There is no original here to check the labels against", "ここには印を確かめるための原本がありません。")}</p>`;
  const summary = `<div class="versus">
    ${naiveHtml ? `<div class="side bad"><h4>${T("Ordinary unzip (zlib, used by most unzip tools)", "普通の展開（多くの展開ツールが使う zlib）")}</h4>${naiveHtml}</div>` : ""}
    <div class="side good"><h4>zipcert</h4>
      <div class="big">${T(`${fmt(proven)} of ${fmt(size)} bytes proven (${pct(proven, size)}%)`, `${fmt(size)} バイト中 ${fmt(proven)} バイト（${pct(proven, size)}%）を証明`)}</div>
      <p>${T(`${fmt(s.certified)} certified with no assumption, ${fmt(s.assumption)} certified under the stated assumption${s.verified ? `, ${fmt(s.verified)} verified from another release` : ""}.`,
             `仮定なしの確定 ${fmt(s.certified)}、仮定つき確定 ${fmt(s.assumption)}${s.verified ? `、別の版から検証 ${fmt(s.verified)}` : ""}。`)}</p>
      <p>${T(`The other ${fmt(s.unknown)} bytes (${pct(s.unknown, size)}%) are marked unknown.`, `残りの ${fmt(s.unknown)} バイト（${pct(s.unknown, size)}%）は「不明」と表示します。`)}</p>
      ${verdict}
      <p class="muted small">${T(`${r.seconds.toFixed(1)} s in your browser`, `ブラウザ内で ${r.seconds.toFixed(1)} 秒`)}</p>
    </div></div>`;

  // ---------- chart
  const lanes = [];
  if (out && truth) {
    const nb = buckets(size, 3, (i) => (i >= out.length ? 2 : out[i] === truth[i] ? 0 : 1));
    lanes.push({ grp: T("Ordinary unzip", "普通の展開") });
    lanes.push({ cls: "kc", label: T("right", "正しい"), counts: nb[0] });
    lanes.push({ cls: "k4", label: T("wrong", "間違い"), counts: nb[1] });
    if (nb[2].some((v) => v)) lanes.push({ cls: "km", label: T("not produced", "出力されない"), counts: nb[2] });
  }
  const order = [2, 1, 3, 0];
  const zb = buckets(size, 4, (i) => order.indexOf(cls[i]));
  lanes.push({ grp: "zipcert" });
  lanes.push({ cls: "k2", label: T("certified", "確定"), counts: zb[0] });
  lanes.push({ cls: "k1", label: T("certified under assumption", "仮定つき確定"), counts: zb[1] });
  if (s.verified) lanes.push({ cls: "k3", label: T("verified", "別の版から検証"), counts: zb[2] });
  lanes.push({ cls: "k0", label: T("unknown", "不明"), counts: zb[3] });

  const pos = (x) => (100 * x / size).toFixed(3) + "%";
  const rows = lanes.map((L) => {
    if (L.grp) return `<div class="grp">${esc(L.grp)}</div>`;
    const tot = L.counts.reduce((a, b) => a + b, 0);
    let rects = "";
    for (let k = 0; k < B; k++) {
      const c = L.counts[k];
      if (!c) continue;
      const [lo, hi] = bRange(k, size);
      const share = c / (hi - lo + 1);
      rects += `<rect class="${L.cls}" x="${(100 * k / B).toFixed(3)}%" width="${(100 / B + 0.02).toFixed(3)}%" y="0" height="100%" opacity="${(0.35 + 0.65 * share).toFixed(2)}"/>`;
    }
    return `<div class="lab"><span class="sw ${L.cls}"></span>${esc(L.label)}</div>
      <div class="lanewrap"><svg class="lane" preserveAspectRatio="none">${rects}</svg></div>
      <div class="pct">${pct(tot, size)}%</div>`;
  }).join("");
  const narrow = window.innerWidth < 600;
  const step = niceStep(size, narrow ? 3 : 5);
  let ticks = `<span class="first">0</span>`;
  for (let x = step; x < size * (narrow ? 0.68 : 0.86); x += step) ticks += `<span style="left:${pos(x)}">${kb(x)}</span>`;
  ticks += `<span class="last" style="left:100%">${kb(size)}</span>`;
  const mnote = b0 >= size ? "" : `<div></div><div class="marker-note"><i></i><span>${T(
    `Dashed line: from byte ${fmt(b0)} on, the content depends on the lost bytes. Everything to its left is certified.`,
    `点線：${fmt(b0)} バイト目から先が、消したバイトの影響を受ける範囲です。点線より左はすべて確定です。`)}</span></div><div></div>`;
  const figure = `<div class="figure">
    <h4>${T(`Where each kind of byte is in ${esc(s.name)}${what ? ` (${what})` : ""}`, `${esc(s.name)}${what ? `（${what}）` : ""}の、どこがどうなったか`)}</h4>
    <p class="cap">${T("Each row runs across the whole unpacked part, from its first byte (left) to its last (right). A darker mark means more of the bytes at that position. Hover to see the counts; click to see the actual bytes. For the ordinary unzip, \"right\" means right by luck: without the original, nobody could tell.",
      "各行は、展開した部品の先頭（左）から末尾（右）までを表します。色が濃いほど、その位置のバイトの多くがその種類です。カーソルを合わせると内訳、クリックすると実際の中身が見えます。普通の展開の「正しい」は結果的に正しかったバイトで、原本がなければ見分けられません。")}</p>
    <div class="chart" id="chart">${rows}<div></div><div class="axis">${ticks}</div><div></div>
      <div></div><div class="axis-title">${T("position in the unpacked part (bytes)", "展開した部品の中の位置（バイト）")}</div><div></div>${mnote}</div>
  </div>`;

  // ---------- explanations
  const asm = cert.assumption ? (ASSUME[cert.assumption] || [cert.assumption, cert.assumption])[lang === "ja" ? 1 : 0] : null;
  const explain = `
    <details class="explain"><summary>${T("Why does the ordinary unzip get so much wrong, without an error?", "なぜ普通の展開は、エラーも出さずにこれほど間違えるのか")}</summary>
      <p>${T(`Compressed data is a sequence of instructions such as "copy 12 bytes from 300 bytes back". The ordinary unzip reads the zeroed bytes as if they were real instructions. From there on it copies from the wrong places, and every later copy repeats the mistake. The zeros often still follow the format's rules, so no error is raised.`,
             `圧縮データは「300 バイト前から 12 バイトをコピー」のような指示の並びです。普通の展開は、0 になったバイトも本物の指示として読みます。そこから先は間違った場所からコピーし、後ろのコピーも同じ間違いをくり返します。0 の並びも形式の規則に合ってしまうことが多いので、エラーは出ません。`)}</p></details>
    <details class="explain"><summary>${T("Why is the unknown part spread out?", "なぜ「不明」は散らばっているのか")}</summary>
      <p>${T("Most unknown bytes sit right after the lost part. The short unknown stretches further on are places where the compressed data copies text from the unknown part. Everything else in those positions is still proven.",
             "不明の多くは、消えた部分のすぐ後ろにまとまっています。その先に短い不明が散らばるのは、圧縮データが不明な部分の文字列を後でもう一度コピーして使っている箇所です。それ以外のバイトは証明できています。")}</p></details>
    ${asm ? `<details class="explain"><summary>${T("What is the assumption?", "「仮定」とは何か")}</summary>
      <p>${T(`For the blue bytes zipcert assumed: ${esc(asm)}. Compressed data is split into blocks, and a block boundary inside the lost bytes would change how the rest is read. zipcert writes this assumption into the certificate and checks it against the rest of the file; if the file contradicts it, those bytes are not labelled.`,
             `青いバイトについて、zipcert は「${esc(asm)}」と仮定しました。圧縮データはブロックに分かれていて、消えたバイトの中にブロックの境目があると、その後ろの読み方が変わります。zipcert はこの仮定を証明書に書き出し、ファイルの他の部分と照らし合わせます。矛盾すれば、そのバイトには印を付けません。`)}</p></details>` : ""}
    <details class="explain"><summary>${T("What does \"checked against the original\" mean?", "「原本と照合」とは")}</summary>
      <p>${T("This demo keeps the file from before the damage, so every label can be checked byte by byte. With a really damaged file there is no original. That is why the labels matter: they tell you what to trust without one.",
             "このデモは壊す前のファイルを持っているので、付けた印が正しいかを 1 バイトずつ確かめられます。本当に壊れたファイルを直すときは原本がありません。だからこそ、原本なしで何を信じてよいかを示す印が必要です。")}</p></details>`;

  // ---------- downloads
  const dl = `<h4>${T("Take the results with you", "結果を持ち帰る")}</h4><div class="downloads">
    ${r.rebuilt ? `<div><button class="btn primary" id="dlRebuilt">${T("Download the recovered file", "復元したファイルをダウンロード")}</button>
      <p>${T("Opens normally. Unknown stretches are replaced by visible markers, so you can see where text is missing.", "普通に開けます。不明な部分は目に見える印に置き換えてあるので、どこが欠けたか分かります。")}</p></div>` : ""}
    <div><button class="btn" id="dlCert">${T("Download the certificate (JSON)", "証明書（JSON）をダウンロード")}</button>
      <p>${T("Which bytes got which label, the assumption used, and where the lost area was. For checking by other programs.", "どのバイトにどの印を付けたか、使った仮定、失われた範囲の記録。ほかのプログラムで検証するためのものです。")}</p></div>
    <div><button class="btn" id="dlReport">${T("Download the full report (HTML)", "詳しいレポート（HTML）をダウンロード")}</button>
      <p>${T("Every byte, coloured by label. The same report the command-line tool writes.", "すべてのバイトを印の色で表示します。コマンドライン版が書き出すものと同じです（英語）。")}</p></div>
  </div>
  <div class="row">${R.dmg ? `<button class="btn" id="again">${T("Destroy a different place", "別の場所を消して試す")}</button>` : ""}
    <button class="btn subtle" id="restart">${T("Start over", "最初からやり直す")}</button></div>`;

  el.innerHTML = summary + figure + `<div class="detail" id="detail"></div>` + explain + dl;
  wireChart(s, lanes, size, b0);
  showDetail(s, R.sel ?? Math.max(0, b0 - 60), b0);
  if ($("dlRebuilt")) $("dlRebuilt").onclick = () => download(r.rebuilt.name, r.rebuilt.data);
  $("dlCert").onclick = () => download("certificate.json", JSON.stringify(r.certificate, null, 1), "application/json");
  $("dlReport").onclick = () => download("report.html", r.report, "text/html");
  if ($("again")) $("again").onclick = () => { $("step2").scrollIntoView({ behavior: "smooth", block: "start" }); };
  $("restart").onclick = () => { R.raw = null; resetAfterFile(); $("fileMsg").textContent = ""; window.scrollTo({ top: $("tab-recover").offsetTop - 70, behavior: "smooth" }); };
}

function niceStep(size, n) {
  const raw = size / n, p = Math.pow(10, Math.floor(Math.log10(raw)));
  return [1, 2, 2.5, 5, 10].map((m) => m * p).find((v) => v >= raw);
}
const kb = (x) => (x >= 10000 ? fmt(Math.round(x / 1000)) + " KB" : fmt(x) + " B");

function wireChart(s, lanes, size, b0) {
  const chart = $("chart");
  const wraps = [...chart.querySelectorAll(".lanewrap")];
  const ov = document.createElement("div");
  ov.className = "overlay";
  ov.innerHTML = `${b0 < size ? `<div class="marker" style="left:${(100 * b0 / size).toFixed(3)}%"></div>` : ""}<div class="sel-line" hidden></div><div class="hover-line" hidden></div>`;
  chart.style.position = "relative";
  chart.append(ov);
  const layout = () => {
    const a = wraps[0], z = wraps[wraps.length - 1];
    ov.style.left = a.offsetLeft + "px";
    ov.style.width = a.offsetWidth + "px";
    ov.style.top = a.offsetTop + "px";
    ov.style.height = (z.offsetTop + z.offsetHeight - a.offsetTop) + "px";
  };
  layout();
  new ResizeObserver(layout).observe(chart);
  const sel = ov.querySelector(".sel-line"), hov = ov.querySelector(".hover-line");
  const markSel = (p) => {
    sel.hidden = false;
    sel.style.left = (100 * p / size) + "%";
    sel.style.width = Math.max(100 * 160 / size, 0.3) + "%";
  };
  markSel(R.sel ?? Math.max(0, b0 - 60));
  const bucketAt = (e) => {
    const rc = wraps[0].getBoundingClientRect();
    const f = (e.clientX - rc.left) / rc.width;
    return f < 0 || f > 1 ? -1 : Math.min(B - 1, Math.floor(f * B));
  };
  const onMove = (e) => {
    const k = bucketAt(e);
    if (k < 0) { hov.hidden = true; tip.hidden = true; return; }
    hov.hidden = false;
    hov.style.left = (100 * (k + 0.5) / B) + "%";
    const [lo, hi] = bRange(k, size);
    let rows = "";
    for (const L of lanes) {
      if (L.grp) { rows += `<tr><th colspan="2"><b>${esc(L.grp)}</b></th></tr>`; continue; }
      rows += `<tr><td><span class="sw ${L.cls}"></span> ${esc(L.label)}</td><td class="n">${fmt(L.counts[k])}</td></tr>`;
    }
    placeTip(`<b>${T("Bytes", "バイト")} ${fmt(lo)}–${fmt(hi)}</b><table>${rows}</table><div class="hint">${T("Click to see these bytes", "クリックで中身を表示")}</div>`,
      e.pageX, e.pageY);
  };
  wraps.forEach((w) => {
    w.addEventListener("mousemove", onMove);
    w.addEventListener("mouseleave", () => { hov.hidden = true; tip.hidden = true; });
    w.addEventListener("click", (e) => {
      const k = bucketAt(e);
      if (k < 0) return;
      const p = bRange(k, size)[0];
      R.sel = p;
      markSel(p);
      showDetail(s, p, b0);
      $("detail").scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  });
}

const W = 160;
function showDetail(s, p, b0) {
  const size = s.size;
  p = Math.max(0, Math.min(size - W, p));
  R.sel = p;
  const ch = (c) => (c >= 32 && c < 127 ? esc(String.fromCharCode(c)) : c === 10 ? "↵" : "·");
  const run = (n, klass) => {
    let html = "", cur = null, buf = "";
    for (let i = p; i < Math.min(p + W, size); i++) {
      const [k, c] = klass(i);
      if (k !== cur) { if (buf) html += cur ? `<span class="${cur}">${buf}</span>` : buf; buf = ""; cur = k; }
      buf += c;
    }
    if (buf) html += cur ? `<span class="${cur}">${buf}</span>` : buf;
    return html;
  };
  const cls = s.cls, val = s.values, truth = s.truth, out = s.naive && s.naive.out;
  const KC = { 2: "b2", 1: "b1", 3: "b3", 0: "b0" };
  let rows = "";
  if (truth) rows += `<div class="who">${T("original", "原本")}</div><pre>${run(W, (i) => [null, ch(truth[i])])}</pre>`;
  rows += `<div class="who">zipcert</div><pre>${run(W, (i) => [KC[cls[i]], cls[i] === 0 ? "?" : ch(val[i])])}</pre>`;
  if (out) rows += `<div class="who">${T("ordinary unzip", "普通の展開")}</div><pre>${run(W, (i) =>
    i >= out.length ? ["bm", " "] : truth ? [out[i] === truth[i] ? null : "bw", ch(out[i])] : [null, ch(out[i])])}</pre>`;
  $("detail").innerHTML = `<div class="detail-head">
      <div><b>${T(`Bytes ${fmt(p)}–${fmt(Math.min(size, p + W) - 1)} of ${fmt(size)}`, `${fmt(size)} バイト中 ${fmt(p)}〜${fmt(Math.min(size, p + W) - 1)} バイト目`)}</b></div>
      <div class="row" style="margin:0"><button class="btn" id="dPrev"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="m15 18-6-6 6-6"/></svg>${T("earlier", "前へ")}</button><button class="btn" id="dNext">${T("later", "後へ")}<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 18 6-6-6-6"/></svg></button>
      ${b0 < size ? `<button class="btn" id="dB0">${T("to where the loss starts to matter", "影響が始まる位置へ")}</button>` : ""}</div></div>
    <div class="bytes">${rows}</div>
    <p class="help">${T(`Background: <span class="b2">certified</span> <span class="b1">certified under assumption</span> <span class="b0">? unknown</span>${out && truth ? ` <span class="bw">wrong</span>` : ""}. ↵ is a line break, · a byte that is not a printable character.${s.name.endsWith(".xml") ? " The text of a Word file is stored as XML: the words sit between tags such as &lt;w:t&gt;." : ""}`,
      `背景色：<span class="b2">確定</span> <span class="b1">仮定つき確定</span> <span class="b0">? 不明</span>${out && truth ? ` <span class="bw">間違い</span>` : ""}。↵ は改行、· は文字として表示できないバイトです。${s.name.endsWith(".xml") ? "Word の本文は XML という形式で保存されていて、&lt;w:t&gt; などのタグの間に文章が入っています。" : ""}`)}</p>`;
  const go = (q) => {
    showDetail(s, q, b0);
    const sl = document.querySelector("#chart .sel-line");
    if (sl) sl.style.left = (100 * R.sel / size) + "%";
  };
  $("dPrev").onclick = () => go(p - W);
  $("dNext").onclick = () => go(p + W);
  if ($("dB0")) $("dB0").onclick = () => go(b0 - 60);
}

// ====================================================================== demo 2
const C = { example: null, one: null, tally: null, two: null };
const TWO = [[325, 7], [609, 2]];
async function getExample() {
  if (!C.example) C.example = new Uint8Array(await (await fetch("samples/l7xlmss.zip")).arrayBuffer());
  return C.example;
}
$("flipOne").onclick = async () => { C.one = await call("random_flip", await getExample(), Math.floor(Math.random() * 1e9)); showOne(); };
$("flipMany").onclick = async () => {
  $("flipMany").disabled = true;
  try { C.tally = await call("tally", await getExample(), 500, Math.floor(Math.random() * 1e6)); showTally(); }
  finally { $("flipMany").disabled = false; }
};
$("flipTwo").onclick = async () => { C.two = await call("crc_example", await getExample(), TWO); showTwo(); };

const KIND = {
  decoder: ["caught", "Caught: unpacking failed with an error", "見つかった：展開の途中でエラーになりました",
    "The damaged data broke the rules of the compressed format, so unpacking stopped.", "壊れたデータが圧縮形式の規則に合わなくなり、展開が止まりました。"],
  crc: ["caught", "Caught: the CRC-32 did not match", "見つかった：CRC-32 が合いませんでした",
    "Unpacking finished, but the check value of the content differed from the recorded one.", "展開は最後まで進みましたが、中身の検査値が記録と違いました。"],
  same: ["", "Harmless: the content did not change", "無害：中身は変わりませんでした",
    "This bit happened not to affect the unpacked content.", "この 1 ビットは、たまたま展開後の中身に影響しない場所でした。"],
  passed: ["missed", "Missed: the check passed, but the content changed", "見逃し：検査は合格したのに、中身が変わっています",
    "", ""],
};
function showOne() {
  const r = C.one, k = KIND[r.kind];
  $("oneOut").className = "verdict " + k[0];
  $("oneOut").innerHTML = `<p class="v">${T(k[1], k[2])}</p>
    <p>${T(k[3], k[4]) || T(`${fmt(r.changed)} bytes of content changed.`, `中身が ${fmt(r.changed)} バイト変わりました。`)}</p>
    <p class="muted small">${T(`Flipped: bit ${fmt(r.payload_bit)} of the compressed data.`, `反転した場所：圧縮データの ${fmt(r.payload_bit)} ビット目。`)}
    ${r.detail ? `${T("Message from Python's zipfile:", "Python の zipfile のメッセージ：")} <code>${esc(r.detail)}</code>` : ""}</p>`;
  $("oneOut").hidden = false;
}
function showTally() {
  const c = C.tally, total = c.decoder + c.crc + c.same + c.passed;
  const row = (label, v, cls) => `<div>${label}</div><div class="track"><div class="fill ${cls}" style="width:${(100 * v / total).toFixed(1)}%"></div></div>
    <div class="n">${fmt(v)} (${pct(v, total)}%)</div>`;
  const caught = c.decoder + c.crc;
  $("tally").innerHTML = `<div class="hbars">
      ${row(T("Caught: unpacking error", "見つかった：展開エラー"), c.decoder, "caught")}
      ${row(T("Caught: CRC-32 mismatch", "見つかった：CRC-32 不一致"), c.crc, "caught")}
      ${row(T("Harmless: content unchanged", "無害：中身は変わらない"), c.same, "harmless")}
      ${row(T("Missed: passed, content changed", "見逃し：合格なのに中身が変化"), c.passed, "missed")}
      <div class="scale"><span>0%</span><span>50%</span><span>100%</span></div><div></div></div>
    <p>${c.passed === 0
      ? T(`Of ${fmt(total)} single-bit flips, ${fmt(caught)} were caught and none slipped through. One bit at a time, the check works. Now try Experiment C.`,
          `1 ビットの反転 ${fmt(total)} 回のうち ${fmt(caught)} 回が見つかり、見逃しは 0 回でした。1 ビットずつなら検査は働きます。次は実験 C を試してください。`)
      : T(`Of ${fmt(total)} single-bit flips, ${fmt(c.passed)} slipped through.`, `1 ビットの反転 ${fmt(total)} 回のうち ${fmt(c.passed)} 回が見逃されました。`)}</p>`;
  $("tally").hidden = false;
}
const dec = new TextDecoder("latin1");
function showTwo() {
  const r = C.two;
  if (!r.after) { $("twoOut").innerHTML = `<p class="msg">${esc(r.testzip)}</p>`; $("twoOut").hidden = false; return; }
  const ok = r.testzip === "OK", same = r.crc_recorded === r.crc_after, sameSize = r.size_recorded === r.size_after;
  const yes = (b, y, n) => `<span class="${b ? "ok" : "no"}">${b ? y : n}</span>`;
  const la = dec.decode(r.before).split("\n"), lb = dec.decode(r.after).split("\n");
  const mark = (x, y) => [...x].map((ch, i) => (ch !== y[i] ? `<b>${esc(ch)}</b>` : esc(ch))).join("");
  let diff = "";
  for (let i = 0; i < Math.max(la.length, lb.length); i++) {
    const x = la[i] ?? "", y = lb[i] ?? "";
    if (x === y) continue;
    diff += `<div class="ln"><span>${T(`line ${i + 1}, before`, `${i + 1} 行目・元`)}</span><span>${esc(x)}</span></div>`;
    diff += `<div class="ln after"><span>${T(`line ${i + 1}, after`, `${i + 1} 行目・反転後`)}</span><span>${mark(y, x)}</span></div>`;
  }
  $("twoOut").innerHTML = `<table>
      <tr><th>${T("Python zipfile check (testzip)", "Python の zipfile の検査（testzip）")}</th><td>${yes(ok, T("passed: no problem found", "合格：問題なし"), r.testzip)}</td></tr>
      <tr><th>${T("CRC-32: recorded / of the unpacked content", "CRC-32：記録された値 / 展開した中身の値")}</th><td><code>${r.crc_recorded}</code> / <code>${r.crc_after}</code> ${yes(same, T("match", "一致"), T("differ", "不一致"))}</td></tr>
      <tr><th>${T("Size: recorded / unpacked", "サイズ：記録 / 展開後")}</th><td>${fmt(r.size_recorded)} / ${fmt(r.size_after)} ${yes(sameSize, T("match", "一致"), T("differ", "不一致"))}</td></tr>
    </table>
    ${r.changed ? `<p class="reveal">${T(`Every check passed. But ${fmt(r.changed)} bytes of the content have changed:`, `検査はすべて合格。でも中身は ${fmt(r.changed)} バイト変わっています。`)}</p>
    <p class="help">${T("Each changed line is shown as it was and as unpacked after the two flips; changed characters are highlighted. The same file also passes unzip -t, gzip -t and bsdtar.",
      "変わった行を、元の行と 2 ビット反転後に展開した行で並べ、変わった文字に色を付けています。同じファイルは unzip -t、gzip -t、bsdtar の検査も通ります。")}</p>
    <div class="diff">${diff}</div>` : ""}`;
  $("twoOut").hidden = false;
}

// ====================================================================== demo 3
const G = { store: null, dmg: null, rep: null };
$("gitText").value = "Alice was beginning to get very tired of sitting by her sister on the bank,\n" +
  "and of having nothing to do: once or twice she had peeped into the book her sister was reading,\n" +
  "but it had no pictures or conversations in it, 'and what is the use of a book,' thought Alice\n" +
  "'without pictures or conversations?'\n";
function gitReset(from) {
  if (from <= 2) { G.dmg = null; $("g2Out").hidden = true; }
  G.rep = null;
  $("g3Out").hidden = true;
  lock("g3", true);
  if (from <= 1) { lock("g2", true); }
}
$("gitText").oninput = () => { G.store = null; $("g1Out").hidden = true; gitReset(1); setStepper("gitStepper", 1); };
$("gitStore").onclick = async () => {
  G.store = await call("git_store", $("gitText").value);
  gitReset(1);
  showStore();
  lock("g2", false);
  setStepper("gitStepper", 2);
};
function showStore() {
  const g = G.store;
  $("g1Out").innerHTML = `<dt>${T("Name (SHA-1 of the content)", "名前（中身の SHA-1）")}</dt><dd><code>${g.oid}</code></dd>
    <dt>${T("Stored data", "保存したデータ")}</dt><dd>${T(`${fmt(g.stored_bytes)} bytes (compressed with zlib from ${fmt(g.content_bytes)})`, `${fmt(g.stored_bytes)} バイト（${fmt(g.content_bytes)} バイトを zlib で圧縮）`)}</dd>`;
  $("g1Out").hidden = false;
}
$("gitDamage").onclick = async () => {
  const nb = Number(document.querySelector('input[name="gbits"]:checked').value);
  G.dmg = await call("git_damage", G.store.stored, nb, Math.floor(Math.random() * 1e9));
  gitReset(3);
  showGitDamage();
  lock("g3", false);
  setStepper("gitStepper", 3);
};
function showGitDamage() {
  const d = G.dmg, rd = d.read;
  const read = !rd.ok
    ? `<span class="no">${T("Unpacking fails with an error: the object cannot be read.", "展開の途中でエラーになり、読めません。")}</span> <code>${esc(rd.error)}</code>`
    : `<span class="no">${T("It unpacks, but its SHA-1 no longer equals its name: the content has changed.", "展開はできますが、SHA-1 が名前と一致しません。中身が変わっています。")}</span>
       <pre class="preview">${esc(rd.text)}</pre>`;
  $("g2Out").innerHTML = `<dt>${T("Flipped", "反転した場所")}</dt><dd>${d.bits.map((b) => T(`bit ${fmt(b)}`, `${fmt(b)} ビット目`)).join(T(" and ", " と "))} ${T(`of ${fmt(G.store.stored_bytes * 8)}`, `（全 ${fmt(G.store.stored_bytes * 8)} ビット中）`)}</dd>
    <dt>${T("Reading the damaged object", "壊れたデータを読むと")}</dt><dd>${read}</dd>`;
  $("g2Out").hidden = false;
}
$("gitRepair").onclick = async () => {
  $("gitRepair").disabled = true;
  try { G.rep = await call("git_repair", G.dmg.bad, G.store.oid, G.store.stored); showRepair(); setStepper("gitStepper", 4); }
  finally { $("gitRepair").disabled = false; }
};
function showRepair() {
  const r = G.rep, n = G.store.stored_bytes;
  const lines = [
    T(`Tried every single-bit change: ${fmt(n)} bytes × 8 = ${fmt(r.tried)} candidates.`, `${fmt(n)} バイト × 8 = ${fmt(r.tried)} 通りの「1 ビットだけ戻す」候補をすべて試しました。`),
    T(`${fmt(r.inflated)} of them unpack without error.`, `そのうち、エラーなく展開できたもの：${fmt(r.inflated)} 通り。`),
  ];
  let v;
  if (r.fixed) {
    lines.push(T(`Exactly one has a SHA-1 equal to the name: bit ${fmt(r.fixed.bit)}.${r.inflated > 1 ? " The others unpack too, but to different content, and the SHA-1 rejects them." : ""}`,
      `SHA-1 が名前と一致したもの：1 通り（${fmt(r.fixed.bit)} ビット目）。${r.inflated > 1 ? "ほかの候補も展開はできますが、中身が違うので SHA-1 で弾かれます。" : ""}`));
    if (r.fixed.identical) lines.push(T("The repaired data is byte-for-byte the data stored in step 1.", "直したデータは、手順 1 で保存したデータと 1 バイトも違いません。"));
    v = `<div class="verdict caught"><p class="v">${T("Repaired, and the repair is proven by the SHA-1", "直りました。正しいことは SHA-1 が証明しています")}</p>${lines.map((l) => `<p>${l}</p>`).join("")}
      <pre class="preview">${esc(r.fixed.text)}</pre></div>`;
  } else {
    lines.push(T("None has a SHA-1 equal to the name. Two flipped bits cannot be undone by changing one, and zipcert does not return a guess. The command-line tool also searches two-bit repairs.",
      "SHA-1 が名前と一致するものはありませんでした。2 ビット壊れたものは、1 ビット戻すだけでは直りません。zipcert は推測の答えを返しません。コマンドライン版は 2 ビットの修復まで探します。"));
    v = `<div class="verdict"><p class="v">${T("Not repaired, and nothing guessed", "直せませんでした。推測の答えも返しません")}</p>${lines.map((l) => `<p>${l}</p>`).join("")}</div>`;
  }
  $("g3Out").innerHTML = v + `<p class="muted small">${T(`${r.seconds} s in your browser`, `ブラウザ内で ${r.seconds} 秒`)}</p>`;
  $("g3Out").hidden = false;
}

applyLang();
