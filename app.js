'use strict';
/* Meu Financeiro — tudo roda e fica guardado só neste aparelho.
   Os dados são gravados cifrados (AES-256-GCM) com chave derivada da senha (PBKDF2). */

const VAULT = 'fin.vault', FAIL = 'fin.fail', ITER = 600000;
const CATS = {
  in: ['Salário', 'Renda extra', 'Vendas', 'Investimentos', 'Outros'],
  out: ['Moradia', 'Alimentação', 'Transporte', 'Contas', 'Saúde', 'Educação', 'Lazer', 'Compras', 'Assinaturas', 'Outros']
};
const TITULOS = { inicio: 'Início', lanc: 'Lançamentos', metas: 'Metas', rel: 'Relatório', aj: 'Ajustes' };

let key = null, salt = null, iter = ITER, S = null;
let tab = 'inicio', mes = null, filtro = 'todos';
let fila = Promise.resolve(), oculto = 0, timerOcioso = null;

/* ---------- utilidades ---------- */
const $ = s => document.querySelector(s);
const p2 = n => String(n).padStart(2, '0');
const uid = () => crypto.randomUUID ? crypto.randomUUID() : Date.now().toString(36) + Math.random().toString(36).slice(2);
const hoje = () => { const d = new Date(); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`; };
const mesAtual = () => hoje().slice(0, 7);
const BRL = new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' });
const fmt = c => BRL.format((c || 0) / 100);
const soma = (a, f) => a.reduce((t, x) => t + f(x), 0);

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'style') Object.assign(e.style, v);
    else if (k in e) e[k] = v;
    else e.setAttribute(k, v);
  }
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false) continue;
    e.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return e;
}

function parseValor(str) {
  let s = String(str || '').replace(/[^\d.,]/g, '');
  if (!s) return 0;
  if (s.includes(',')) s = s.replace(/\./g, '').replace(',', '.');
  else if (!/\.\d{1,2}$/.test(s)) s = s.replace(/\./g, '');
  const n = Math.round(parseFloat(s) * 100);
  return Number.isFinite(n) && n > 0 && n < 1e13 ? n : 0;
}
const valorInput = c => c ? (c / 100).toFixed(2).replace('.', ',') : '';

function addMes(ym, n) {
  const [y, m] = ym.split('-').map(Number);
  const d = new Date(y, m - 1 + n, 1);
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}`;
}
function diffMes(a, b) { // meses de a até b
  const [ya, ma] = a.split('-').map(Number), [yb, mb] = b.split('-').map(Number);
  return (yb - ya) * 12 + (mb - ma);
}
function mesLabel(ym, curto) {
  const [y, m] = ym.split('-').map(Number);
  const d = new Date(y, m - 1, 1);
  const s = curto ? d.toLocaleDateString('pt-BR', { month: 'short' }).replace('.', '') + '/' + String(y).slice(2)
    : d.toLocaleDateString('pt-BR', { month: 'long', year: 'numeric' });
  return s.charAt(0).toUpperCase() + s.slice(1);
}
function diaLabel(iso) {
  const [y, m, d] = iso.split('-').map(Number);
  return new Date(y, m - 1, d).toLocaleDateString('pt-BR', { weekday: 'short', day: '2-digit', month: 'short' });
}
const ultimoDia = ym => { const [y, m] = ym.split('-').map(Number); return new Date(y, m, 0).getDate(); };

let toastT;
function aviso(msg) {
  const t = $('#toast'); t.textContent = msg; t.hidden = false;
  clearTimeout(toastT); toastT = setTimeout(() => { t.hidden = true; }, 3200);
}

/* ---------- criptografia ---------- */
const enc = new TextEncoder(), dec = new TextDecoder();
function b64(buf) {
  const b = new Uint8Array(buf); let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function derivar(senha, sal, it) {
  const base = await crypto.subtle.importKey('raw', enc.encode(senha), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: sal, iterations: it, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function cifrar(obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return { app: 'meu-financeiro', v: 1, kdf: 'PBKDF2-SHA256', iter, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}
async function decifrar(vault, k) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(vault.iv) }, k, unb64(vault.ct));
  return JSON.parse(dec.decode(pt));
}
function vaultValido(v) {
  return v && typeof v === 'object' && v.v === 1 && typeof v.salt === 'string' && typeof v.iv === 'string' &&
    typeof v.ct === 'string' && Number.isInteger(v.iter) && v.iter >= 100000 && v.iter <= 5000000;
}
function lerVault() {
  try { const v = JSON.parse(localStorage.getItem(VAULT)); return vaultValido(v) ? v : null; } catch { return null; }
}
function salvar() {
  fila = fila.then(async () => { localStorage.setItem(VAULT, JSON.stringify(await cifrar(S))); })
    .catch(e => aviso('Não foi possível salvar: ' + e.message));
  return fila;
}

/* ---------- estado ---------- */
function novoEstado() {
  return { v: 1, tx: [], rec: [], recGerado: {}, metaMensal: 0, metas: [], cfg: { autoLockMin: 2, relVisto: mesAtual() } };
}
const str = (x, max) => String(x == null ? '' : x).slice(0, max);
const cent = x => (Number.isInteger(x) && x > 0 && x < 1e13) ? x : 0;
const isData = x => typeof x === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(x);
const isYM = x => typeof x === 'string' && /^\d{4}-\d{2}$/.test(x);

// Os dados decifrados (inclusive de um backup importado) são tratados como não confiáveis e normalizados.
function normalizar(d) {
  const n = novoEstado();
  if (!d || typeof d !== 'object') return n;
  const tipo = t => t === 'in' ? 'in' : 'out';
  n.tx = (Array.isArray(d.tx) ? d.tx : []).filter(x => x && isData(x.data) && cent(x.valor)).map(x => ({
    id: str(x.id, 64) || uid(), tipo: tipo(x.tipo), valor: x.valor, desc: str(x.desc, 80), cat: str(x.cat, 40) || 'Outros',
    data: x.data, recId: x.recId ? str(x.recId, 64) : null, ext: x.ext ? str(x.ext, 80) : null
  }));
  n.rec = (Array.isArray(d.rec) ? d.rec : []).filter(x => x && isYM(x.inicio) && cent(x.valor)).map(x => ({
    id: str(x.id, 64) || uid(), tipo: tipo(x.tipo), valor: x.valor, desc: str(x.desc, 80), cat: str(x.cat, 40) || 'Outros',
    dia: Math.min(31, Math.max(1, parseInt(x.dia, 10) || 1)), inicio: x.inicio, ativo: x.ativo !== false
  }));
  if (d.recGerado && typeof d.recGerado === 'object') for (const k of Object.keys(d.recGerado)) n.recGerado[str(k, 80)] = true;
  n.metaMensal = cent(d.metaMensal);
  n.metas = (Array.isArray(d.metas) ? d.metas : []).filter(x => x && isYM(x.inicio) && cent(x.alvo)).map(x => ({
    id: str(x.id, 64) || uid(), nome: str(x.nome, 60) || 'Meta', alvo: x.alvo, inicio: x.inicio,
    meses: Math.min(600, Math.max(1, parseInt(x.meses, 10) || 1)),
    aportes: (Array.isArray(x.aportes) ? x.aportes : []).filter(a => a && isData(a.data) && cent(a.valor))
      .map(a => ({ id: str(a.id, 64) || uid(), data: a.data, valor: a.valor }))
  }));
  const c = d.cfg || {};
  n.cfg.autoLockMin = [1, 2, 5, 15].includes(c.autoLockMin) ? c.autoLockMin : 2;
  n.cfg.relVisto = isYM(c.relVisto) ? c.relVisto : mesAtual();
  return n;
}

// Lança automaticamente os recorrentes de cada mês (até o mês atual), uma única vez por mês.
function gerarRecorrentes() {
  const atual = mesAtual(); let criou = 0;
  for (const r of S.rec) {
    if (!r.ativo) continue;
    for (let m = r.inicio; m <= atual; m = addMes(m, 1)) {
      const k = r.id + '|' + m;
      if (S.recGerado[k]) continue;
      S.recGerado[k] = true;
      S.tx.push({ id: uid(), tipo: r.tipo, valor: r.valor, desc: r.desc, cat: r.cat, data: `${m}-${p2(Math.min(r.dia, ultimoDia(m)))}`, recId: r.id });
      criou++;
    }
  }
  return criou;
}

/* ---------- cálculos ---------- */
function resumoMes(m) {
  const t = hoje(); let e = 0, s = 0, pe = 0, ps = 0; const cat = {}; const itens = [];
  for (const x of S.tx) {
    if (!x.data.startsWith(m)) continue;
    itens.push(x);
    const fut = x.data > t;
    if (x.tipo === 'in') { if (fut) pe += x.valor; else e += x.valor; }
    else if (fut) ps += x.valor;
    else { s += x.valor; cat[x.cat] = (cat[x.cat] || 0) + x.valor; }
  }
  return { e, s, pe, ps, saldo: e - s, cat, itens };
}

// Sobra média (entradas − saídas) dos últimos meses fechados que têm lançamentos (até 3).
function sobraMedia() {
  const vals = []; const catTot = {};
  for (let i = 1; i <= 6 && vals.length < 3; i++) {
    const r = resumoMes(addMes(mesAtual(), -i));
    if (!r.itens.length) continue;
    vals.push(r.saldo);
    for (const [c, v] of Object.entries(r.cat)) catTot[c] = (catTot[c] || 0) + v;
  }
  if (!vals.length) return null;
  const top = Object.entries(catTot).sort((a, b) => b[1] - a[1])[0];
  return { media: Math.round(soma(vals, v => v) / vals.length), n: vals.length, topCat: top ? { nome: top[0], media: Math.round(top[1] / vals.length) } : null };
}

function metaCalc(g) {
  const atual = mesAtual();
  const guardado = soma(g.aportes, a => a.valor);
  const falta = Math.max(0, g.alvo - guardado);
  const decorridos = Math.max(0, diffMes(g.inicio, atual));
  const restantes = Math.max(1, g.meses - decorridos);
  const noMes = soma(g.aportes.filter(a => a.data.startsWith(atual)), a => a.valor);
  const porMes = Math.ceil((falta + noMes) / restantes);       // quanto precisa guardar neste mês (total)
  return {
    guardado, falta, restantes, noMes, porMes, faltaMes: falta ? Math.max(0, porMes - noMes) : 0,
    pct: Math.min(100, Math.round(guardado / g.alvo * 100)), concluida: falta === 0,
    atrasada: falta > 0 && decorridos >= g.meses, fim: addMes(g.inicio, g.meses - 1)
  };
}

/* ---------- tela de bloqueio ---------- */
function falhas() { try { const f = JSON.parse(localStorage.getItem(FAIL)); return f && Number.isInteger(f.n) ? f : { n: 0, ate: 0 }; } catch { return { n: 0, ate: 0 }; } }

function mostrarLock() {
  const v = lerVault(); const novo = !v;
  $('#app').hidden = true; $('#lock').hidden = false;
  $('#lock-msg').textContent = novo ? 'Crie uma senha para proteger seus dados.' : 'Digite sua senha para abrir.';
  $('#lock-l1').textContent = novo ? 'Nova senha (mínimo 8 caracteres)' : 'Senha';
  $('#lock-p1').autocomplete = novo ? 'new-password' : 'current-password';
  $('#lock-f2').hidden = !novo;
  $('#lock-btn').textContent = novo ? 'Criar e entrar' : 'Entrar';
  $('#lock-note').textContent = novo
    ? 'Importante: a senha não pode ser recuperada. Se esquecer, os dados só voltam por um backup cuja senha você lembre.'
    : 'Seus dados ficam cifrados e guardados somente neste aparelho.';
  $('#lock-p1').focus();
}

async function enviarLock(ev) {
  ev.preventDefault();
  const err = $('#lock-err'), btn = $('#lock-btn'); err.textContent = '';
  const p1 = $('#lock-p1').value, p2v = $('#lock-p2').value, v = lerVault();
  try {
    if (!v) {
      if (p1.length < 8) { err.textContent = 'Use pelo menos 8 caracteres.'; return; }
      if (p1 !== p2v) { err.textContent = 'As senhas não são iguais.'; return; }
      btn.disabled = true;
      salt = crypto.getRandomValues(new Uint8Array(16)); iter = ITER;
      key = await derivar(p1, salt, iter);
      S = novoEstado();
      await salvar();
    } else {
      const f = falhas();
      if (f.ate > Date.now()) { err.textContent = `Muitas tentativas. Aguarde ${Math.ceil((f.ate - Date.now()) / 1000)} s.`; return; }
      btn.disabled = true;
      const sal = unb64(v.salt), k = await derivar(p1, sal, v.iter);
      let dados;
      try { dados = await decifrar(v, k); }
      catch {
        f.n++; f.ate = f.n >= 5 ? Date.now() + Math.min(900, 30 * 2 ** (f.n - 5)) * 1000 : 0;
        localStorage.setItem(FAIL, JSON.stringify(f));
        err.textContent = 'Senha incorreta.'; return;
      }
      localStorage.removeItem(FAIL);
      key = k; salt = sal; iter = v.iter; S = normalizar(dados);
    }
    $('#lock-p1').value = ''; $('#lock-p2').value = '';
    abrirApp();
  } catch (e) {
    err.textContent = 'Erro: ' + e.message;
  } finally { btn.disabled = false; }
}

function bloquear() { key = null; S = null; location.reload(); }

function abrirApp() {
  $('#lock').hidden = true; $('#app').hidden = false;
  mes = mesAtual(); tab = 'inicio';
  const n = gerarRecorrentes();
  if (n) { salvar(); aviso(n === 1 ? '1 lançamento recorrente adicionado' : `${n} lançamentos recorrentes adicionados`); }
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  armarOcioso();
  render();
}

function armarOcioso() {
  clearTimeout(timerOcioso);
  if (S) timerOcioso = setTimeout(bloquear, S.cfg.autoLockMin * 60000);
}

/* ---------- componentes ---------- */
function abrirSheet(titulo, corpo) {
  $('#sheet-title').textContent = titulo;
  $('#sheet-body').replaceChildren(corpo);
  const d = $('#sheet'); if (!d.open) d.showModal();
}
const fecharSheet = () => { const d = $('#sheet'); if (d.open) d.close(); };

const campo = (rotulo, input, dica) => h('label', { class: 'field' }, h('span', null, rotulo), input, dica && h('small', { class: 'muted' }, dica));
const barra = (pct, cls) => h('div', { class: 'bar' }, h('i', { class: cls || '', style: { width: Math.max(0, Math.min(100, pct)) + '%' } }));
const card = (...k) => h('section', { class: 'card' }, k);
const vazio = txt => h('p', { class: 'empty' }, txt);

function seletorMes() {
  return h('div', { class: 'month' },
    h('button', { class: 'icon-btn', 'aria-label': 'Mês anterior', onclick: () => { mes = addMes(mes, -1); render(); } }, '‹'),
    h('strong', null, mesLabel(mes)),
    h('button', { class: 'icon-btn', 'aria-label': 'Próximo mês', onclick: () => { mes = addMes(mes, 1); render(); } }, '›'));
}

function linhaTx(x) {
  const fut = x.data > hoje();
  return h('button', { class: 'tx', onclick: () => formTx(x) },
    h('span', { class: 'dot ' + x.tipo }),
    h('span', { class: 'tx-main' },
      h('b', null, x.desc || x.cat),
      h('small', null, x.cat, x.recId ? ' · recorrente' : '', fut ? ' · previsto' : '')),
    h('span', { class: 'tx-val ' + x.tipo + (fut ? ' fut' : '') }, (x.tipo === 'in' ? '+ ' : '− ') + fmt(x.valor)));
}

/* ---------- Início ---------- */
function vInicio() {
  const r = resumoMes(mes), out = [];
  const ant = addMes(mesAtual(), -1);
  if (S.cfg.relVisto < ant && resumoMes(ant).itens.length) {
    out.push(h('button', { class: 'banner', onclick: () => { S.cfg.relVisto = ant; salvar(); mes = ant; ir('rel'); } },
      h('b', null, `Relatório de ${mesLabel(ant)} pronto`), h('span', null, 'Toque para ver o fechamento do mês ›')));
  }
  out.push(seletorMes());
  out.push(h('section', { class: 'card hero' },
    h('small', null, 'Saldo do mês'),
    h('div', { class: 'big' }, fmt(r.saldo)),
    h('div', { class: 'duo' },
      h('div', null, h('small', null, 'Entradas'), h('b', null, fmt(r.e))),
      h('div', null, h('small', null, 'Saídas'), h('b', null, fmt(r.s)))),
    (r.pe || r.ps) ? h('p', { class: 'prev' },
      r.pe ? `A receber: ${fmt(r.pe)}` : '', r.pe && r.ps ? ' · ' : '', r.ps ? `A pagar: ${fmt(r.ps)}` : '',
      ` · Previsão de fechamento: ${fmt(r.saldo + r.pe - r.ps)}`) : null));

  if (S.metaMensal) {
    const pct = Math.round(r.saldo / S.metaMensal * 100);
    out.push(card(h('div', { class: 'row' }, h('h3', null, 'Meta de economia do mês'), h('b', null, Math.max(0, pct) + '%')),
      barra(pct, pct >= 100 ? 'ok' : ''),
      h('p', { class: 'muted' }, r.saldo >= S.metaMensal
        ? `Meta batida: sobrou ${fmt(r.saldo)} de ${fmt(S.metaMensal)}.`
        : `Sobrou ${fmt(Math.max(0, r.saldo))} de ${fmt(S.metaMensal)}. Faltam ${fmt(S.metaMensal - Math.max(0, r.saldo))}.`)));
  } else {
    out.push(card(h('h3', null, 'Meta de economia do mês'), h('p', { class: 'muted' }, 'Defina quanto quer guardar por mês e acompanhe aqui.'),
      h('button', { class: 'btn', onclick: formMetaMensal }, 'Definir meta mensal')));
  }

  const ativas = S.metas.filter(g => !metaCalc(g).concluida);
  if (ativas.length) {
    out.push(card(h('h3', null, 'Metas de compra'), ativas.map(g => {
      const c = metaCalc(g);
      return h('button', { class: 'goal-mini', onclick: () => detalheMeta(g.id) },
        h('div', { class: 'row' }, h('b', null, g.nome), h('span', null, c.pct + '%')),
        barra(c.pct),
        h('small', null, c.faltaMes ? `Guardar ${fmt(c.faltaMes)} este mês` : 'Aporte do mês feito'));
    })));
  }

  const ult = [...r.itens].sort((a, b) => b.data.localeCompare(a.data)).slice(0, 5);
  out.push(card(h('div', { class: 'row' }, h('h3', null, 'Últimos lançamentos'),
    h('button', { class: 'link', onclick: () => ir('lanc') }, 'Ver todos')),
    ult.length ? ult.map(linhaTx) : vazio('Nada lançado neste mês. Toque em + para começar.')));
  return out;
}

/* ---------- Lançamentos ---------- */
function vLanc() {
  const r = resumoMes(mes);
  const itens = r.itens.filter(x => filtro === 'todos' || x.tipo === filtro).sort((a, b) => b.data.localeCompare(a.data));
  const chips = h('div', { class: 'chips' }, [['todos', 'Todos'], ['in', 'Entradas'], ['out', 'Saídas']].map(([k, l]) =>
    h('button', { class: filtro === k ? 'on' : '', onclick: () => { filtro = k; render(); } }, l)));
  const grupos = [];
  let dia = null;
  for (const x of itens) {
    if (x.data !== dia) { dia = x.data; grupos.push(h('h4', { class: 'day' }, diaLabel(dia))); }
    grupos.push(linhaTx(x));
  }
  return [seletorMes(), chips,
    h('div', { class: 'duo flat' },
      h('div', null, h('small', null, 'Entradas'), h('b', { class: 'in' }, fmt(r.e + r.pe))),
      h('div', null, h('small', null, 'Saídas'), h('b', { class: 'out' }, fmt(r.s + r.ps)))),
    card(grupos.length ? grupos : vazio('Nenhum lançamento neste mês.')),
    botaoImportar('btn block')];
}

function formTx(x) {
  const ed = !!x;
  let tipo = ed ? x.tipo : 'out';
  const valor = h('input', { type: 'text', inputMode: 'decimal', placeholder: '0,00', value: ed ? valorInput(x.valor) : '', required: true, class: 'money' });
  const desc = h('input', { type: 'text', maxLength: 80, placeholder: 'Ex.: mercado, salário…', value: ed ? x.desc : '' });
  const cat = h('select');
  const data = h('input', { type: 'date', value: ed ? x.data : (mes === mesAtual() ? hoje() : mes + '-01'), required: true });
  const rep = h('input', { type: 'checkbox' });
  const err = h('p', { class: 'err' });
  const preencher = () => cat.replaceChildren(...CATS[tipo].map(c => h('option', { value: c, selected: ed && x.cat === c }, c)));
  const seg = h('div', { class: 'seg' }, [['out', 'Saída'], ['in', 'Entrada']].map(([k, l]) =>
    h('button', { type: 'button', class: (tipo === k ? 'on ' : '') + k, onclick: ev => {
      tipo = k; preencher();
      for (const b of seg.children) b.classList.remove('on'); ev.currentTarget.classList.add('on');
    } }, l)));
  preencher();
  const form = h('form', {
    onsubmit: ev => {
      ev.preventDefault();
      const v = parseValor(valor.value);
      if (!v) { err.textContent = 'Informe um valor válido.'; return; }
      if (!isData(data.value)) { err.textContent = 'Informe a data.'; return; }
      const base = { tipo, valor: v, desc: desc.value.trim().slice(0, 80), cat: cat.value, data: data.value };
      if (ed) Object.assign(x, base);
      else {
        const t = { id: uid(), recId: null, ...base };
        if (rep.checked) {
          const r = { id: uid(), tipo, valor: v, desc: base.desc, cat: base.cat, dia: Number(data.value.slice(8)), inicio: data.value.slice(0, 7), ativo: true };
          S.rec.push(r); S.recGerado[r.id + '|' + r.inicio] = true; t.recId = r.id;
        }
        S.tx.push(t);
        gerarRecorrentes();
      }
      salvar(); fecharSheet(); render(); aviso(ed ? 'Lançamento atualizado' : 'Lançamento salvo');
    }
  },
    seg, campo('Valor (R$)', valor), campo('Descrição', desc), campo('Categoria', cat), campo('Data', data, 'Datas futuras entram como previsto (a receber / a pagar).'),
    !ed && h('label', { class: 'check' }, rep, h('span', null, 'Repetir todo mês automaticamente')),
    err,
    h('button', { class: 'btn primary block', type: 'submit' }, ed ? 'Salvar alterações' : 'Salvar'),
    ed && h('button', { class: 'btn danger block', type: 'button', onclick: () => {
      if (!confirm('Excluir este lançamento?')) return;
      S.tx = S.tx.filter(t => t.id !== x.id); salvar(); fecharSheet(); render(); aviso('Lançamento excluído');
    } }, 'Excluir'));
  abrirSheet(ed ? 'Editar lançamento' : 'Novo lançamento', form);
  if (!ed) valor.focus();
}

/* ---------- Metas ---------- */
function planejamento() {
  const ativas = S.metas.filter(g => !metaCalc(g).concluida);
  const pedem = soma(ativas, g => metaCalc(g).porMes);
  const sm = sobraMedia();
  const linhas = [];
  if (!ativas.length && !S.metaMensal) return null;
  if (ativas.length) linhas.push(`Suas metas de compra pedem ${fmt(pedem)} por mês no total.`);
  if (!sm) {
    linhas.push('Ainda não há um mês fechado com lançamentos. Registre entradas e saídas por um mês para eu avaliar se o plano cabe no orçamento.');
  } else {
    linhas.push(`Sua sobra média ${sm.n > 1 ? `nos últimos ${sm.n} meses` : 'no último mês'} foi de ${fmt(sm.media)}.`);
    if (S.metaMensal) linhas.push(sm.media >= S.metaMensal
      ? `A meta mensal de ${fmt(S.metaMensal)} está dentro do que você costuma guardar.`
      : `Para a meta mensal de ${fmt(S.metaMensal)}, faltam ${fmt(S.metaMensal - sm.media)} por mês.`);
    if (ativas.length) {
      if (sm.media >= pedem) linhas.push(`O plano cabe no orçamento, com folga de ${fmt(sm.media - pedem)} por mês.`);
      else {
        const dif = pedem - sm.media;
        linhas.push(`O plano não cabe hoje: faltam ${fmt(dif)} por mês.`);
        if (sm.topCat) linhas.push(`Onde cortar: sua maior categoria é ${sm.topCat.nome} (${fmt(sm.topCat.media)}/mês em média).`);
        if (sm.media > 0) {
          const falta = soma(ativas, g => metaCalc(g).falta);
          linhas.push(`Sem cortar nada, guardando a sobra média, você completa tudo em cerca de ${Math.ceil(falta / sm.media)} meses.`);
        } else linhas.push('Como a sobra média está zerada ou negativa, o primeiro passo é reduzir saídas ou aumentar entradas.');
      }
    }
    if (S.metaMensal && ativas.length && S.metaMensal < pedem)
      linhas.push(`Atenção: a meta mensal (${fmt(S.metaMensal)}) é menor que o necessário para as metas de compra (${fmt(pedem)}). Considere aumentá-la.`);
  }
  return card(h('h3', null, 'Planejamento'), h('ul', { class: 'tips' }, linhas.map(l => h('li', null, l))));
}

function vMetas() {
  const out = [];
  out.push(card(h('div', { class: 'row' }, h('h3', null, 'Meta mensal de economia'), h('b', null, S.metaMensal ? fmt(S.metaMensal) : '—')),
    h('p', { class: 'muted' }, 'Quanto você quer que sobre todo mês (entradas − saídas).'),
    h('button', { class: 'btn', onclick: formMetaMensal }, S.metaMensal ? 'Alterar' : 'Definir')));
  const pl = planejamento(); if (pl) out.push(pl);
  out.push(h('div', { class: 'row pad' }, h('h3', null, 'Metas de compra'), h('button', { class: 'btn primary sm', onclick: () => formMeta() }, 'Nova meta')));
  if (!S.metas.length) out.push(card(vazio('Ex.: “Quero comprar um notebook de R$ 6.000 em 10 meses”. O app calcula quanto guardar por mês e monta o plano.')));
  for (const g of S.metas) {
    const c = metaCalc(g);
    out.push(h('button', { class: 'card goal', onclick: () => detalheMeta(g.id) },
      h('div', { class: 'row' }, h('h3', null, g.nome), h('span', { class: 'tag ' + (c.concluida ? 'ok' : c.atrasada ? 'late' : '') }, c.concluida ? 'Concluída' : c.atrasada ? 'Prazo vencido' : `até ${mesLabel(c.fim, true)}`)),
      barra(c.pct, c.concluida ? 'ok' : ''),
      h('div', { class: 'row' }, h('small', null, `${fmt(c.guardado)} de ${fmt(g.alvo)}`), h('small', null, c.pct + '%')),
      !c.concluida && h('p', { class: 'need' }, 'Guardar por mês: ', h('b', null, fmt(c.porMes)), c.noMes ? ` (já guardou ${fmt(c.noMes)} este mês)` : '')));
  }
  return out;
}

function formMetaMensal() {
  const v = h('input', { type: 'text', inputMode: 'decimal', class: 'money', placeholder: '0,00', value: valorInput(S.metaMensal) });
  abrirSheet('Meta mensal de economia', h('form', { onsubmit: ev => {
    ev.preventDefault(); S.metaMensal = parseValor(v.value); salvar(); fecharSheet(); render(); aviso('Meta mensal salva');
  } }, campo('Quanto guardar por mês (R$)', v, 'Deixe em branco para remover a meta.'),
    h('button', { class: 'btn primary block', type: 'submit' }, 'Salvar')));
  v.focus();
}

function formMeta(g) {
  const ed = !!g;
  const nome = h('input', { type: 'text', maxLength: 60, placeholder: 'Ex.: Notebook', value: ed ? g.nome : '', required: true });
  const alvo = h('input', { type: 'text', inputMode: 'decimal', class: 'money', placeholder: '0,00', value: ed ? valorInput(g.alvo) : '', required: true });
  const tenho = h('input', { type: 'text', inputMode: 'decimal', placeholder: '0,00' });
  const meses = h('input', { type: 'number', inputMode: 'numeric', min: 1, max: 600, placeholder: 'Ex.: 10', value: ed ? g.meses : '', required: true });
  const calc = h('div', { class: 'calc' }), err = h('p', { class: 'err' });
  const ja = () => ed ? soma(g.aportes, a => a.valor) : parseValor(tenho.value);
  const atualizar = () => {
    const a = parseValor(alvo.value), n = parseInt(meses.value, 10), falta = Math.max(0, a - ja());
    if (!a || !(n > 0)) { calc.replaceChildren(h('span', { class: 'muted' }, 'Preencha valor e prazo para ver quanto guardar por mês.')); return; }
    const pm = Math.ceil(falta / n), sm = sobraMedia(), kids = [h('small', null, 'Você precisa guardar'), h('div', { class: 'big' }, fmt(pm), h('span', null, ' por mês')),
      h('small', null, `durante ${n} ${n === 1 ? 'mês' : 'meses'}, até ${mesLabel(addMes(ed ? g.inicio : mesAtual(), n - 1))}.`)];
    if (sm && sm.media > 0 && sm.media < pm) kids.push(h('small', { class: 'warn' }, `Sua sobra média é ${fmt(sm.media)}/mês: nesse ritmo levaria ${Math.ceil(falta / sm.media)} meses.`));
    else if (sm && sm.media >= pm) kids.push(h('small', { class: 'good' }, `Cabe na sua sobra média de ${fmt(sm.media)}/mês.`));
    calc.replaceChildren(...kids);
  };
  for (const i of [alvo, tenho, meses]) i.addEventListener('input', atualizar);
  atualizar();
  abrirSheet(ed ? 'Editar meta' : 'Nova meta de compra', h('form', { onsubmit: ev => {
    ev.preventDefault();
    const a = parseValor(alvo.value), n = parseInt(meses.value, 10);
    if (!nome.value.trim()) { err.textContent = 'Dê um nome à meta.'; return; }
    if (!a) { err.textContent = 'Informe o valor do que quer comprar.'; return; }
    if (!(n >= 1 && n <= 600)) { err.textContent = 'Informe o prazo em meses (1 a 600).'; return; }
    if (ed) Object.assign(g, { nome: nome.value.trim().slice(0, 60), alvo: a, meses: n });
    else {
      const t = Math.min(parseValor(tenho.value), a);
      S.metas.push({ id: uid(), nome: nome.value.trim().slice(0, 60), alvo: a, inicio: mesAtual(), meses: n, aportes: t ? [{ id: uid(), data: addMes(mesAtual(), -1) + '-01', valor: t }] : [] });
    }
    salvar(); fecharSheet(); render(); aviso('Meta salva');
  } },
    campo('O que você quer comprar', nome), campo('Quanto custa (R$)', alvo),
    !ed && campo('Quanto já tem guardado (R$)', tenho, 'Opcional.'),
    campo('Em quantos meses', meses), calc, err,
    h('button', { class: 'btn primary block', type: 'submit' }, 'Salvar meta')));
  if (!ed) nome.focus();
}

function detalheMeta(id) {
  const g = S.metas.find(m => m.id === id); if (!g) return;
  const c = metaCalc(g), atual = mesAtual();
  const linhas = [];
  let acum = 0;
  const ini = g.aportes.reduce((m, a) => a.data.slice(0, 7) < m ? a.data.slice(0, 7) : m, g.inicio);
  for (let m = ini; m < atual; m = addMes(m, 1)) {
    const v = soma(g.aportes.filter(a => a.data.startsWith(m)), a => a.valor); acum += v;
    if (v || m >= g.inicio) linhas.push(h('tr', { class: 'past' }, h('td', null, mesLabel(m, true)), h('td', null, v ? fmt(v) : 'não guardou'), h('td', null, fmt(acum))));
  }
  if (!c.concluida) {
    acum = c.guardado - c.noMes;
    for (let i = 0; i < c.restantes; i++) {
      const m = addMes(atual, i);
      const v = Math.min(c.porMes, g.alvo - acum); acum += v;
      linhas.push(h('tr', { class: i === 0 ? 'now' : '' }, h('td', null, mesLabel(m, true), i === 0 ? ' (agora)' : ''), h('td', null, fmt(v)), h('td', null, fmt(acum))));
    }
  }
  const corpo = h('div', null,
    h('div', { class: 'calc' }, h('small', null, c.concluida ? 'Meta concluída' : 'Guardar este mês'),
      h('div', { class: 'big' }, c.concluida ? fmt(g.alvo) : fmt(c.faltaMes)),
      h('small', null, `${fmt(c.guardado)} de ${fmt(g.alvo)} · ${c.pct}%`), barra(c.pct, c.concluida ? 'ok' : ''),
      c.atrasada && h('small', { class: 'warn' }, 'O prazo original venceu. Edite a meta para definir um novo prazo.')),
    !c.concluida && h('button', { class: 'btn primary block', onclick: () => formAporte(g) }, 'Registrar valor guardado'),
    h('h4', null, 'Plano mês a mês'),
    h('table', { class: 'plan' }, h('thead', null, h('tr', null, h('th', null, 'Mês'), h('th', null, 'Guardar'), h('th', null, 'Acumulado'))), h('tbody', null, linhas)),
    g.aportes.length ? h('h4', null, 'Valores guardados') : null,
    [...g.aportes].sort((a, b) => b.data.localeCompare(a.data)).map(a => h('div', { class: 'row line' },
      h('span', null, diaLabel(a.data)), h('b', null, fmt(a.valor)),
      h('button', { class: 'link danger', onclick: () => {
        if (!confirm('Remover este valor guardado?')) return;
        g.aportes = g.aportes.filter(x => x.id !== a.id); salvar(); render(); detalheMeta(id);
      } }, 'remover'))),
    h('div', { class: 'duo-btn' },
      h('button', { class: 'btn', onclick: () => formMeta(g) }, 'Editar'),
      h('button', { class: 'btn danger', onclick: () => {
        if (!confirm(`Excluir a meta “${g.nome}”?`)) return;
        S.metas = S.metas.filter(m => m.id !== id); salvar(); fecharSheet(); render(); aviso('Meta excluída');
      } }, 'Excluir')));
  abrirSheet(g.nome, corpo);
}

function formAporte(g) {
  const c = metaCalc(g);
  const v = h('input', { type: 'text', inputMode: 'decimal', class: 'money', value: valorInput(c.faltaMes || c.porMes), required: true });
  const d = h('input', { type: 'date', value: hoje(), max: hoje(), required: true });
  const err = h('p', { class: 'err' });
  abrirSheet('Registrar valor guardado', h('form', { onsubmit: ev => {
    ev.preventDefault();
    const val = parseValor(v.value);
    if (!val) { err.textContent = 'Informe um valor válido.'; return; }
    if (!isData(d.value) || d.value > hoje()) { err.textContent = 'Informe uma data até hoje.'; return; }
    g.aportes.push({ id: uid(), data: d.value, valor: val });
    salvar(); render(); detalheMeta(g.id);
    aviso(metaCalc(g).concluida ? 'Meta concluída!' : 'Valor registrado');
  } }, campo('Valor guardado (R$)', v), campo('Data', d), err, h('button', { class: 'btn primary block', type: 'submit' }, 'Registrar')));
}

/* ---------- Relatório ---------- */
function dadosRelatorio(m) {
  const r = resumoMes(m), a = resumoMes(addMes(m, -1));
  const cats = Object.entries(r.cat).sort((x, y) => y[1] - x[1]);
  const gastos = r.itens.filter(x => x.tipo === 'out' && x.data <= hoje()).sort((x, y) => y.valor - x.valor).slice(0, 5);
  const ins = [];
  if (r.e) { const tx = Math.round(r.saldo / r.e * 100); ins.push(tx >= 0 ? `Você guardou ${tx}% do que entrou.` : `Você gastou ${-tx}% a mais do que entrou.`); }
  if (a.s && r.s) { const d = Math.round((r.s - a.s) / a.s * 100); if (d) ins.push(`As saídas ${d > 0 ? 'subiram' : 'caíram'} ${Math.abs(d)}% em relação a ${mesLabel(addMes(m, -1))} (${fmt(a.s)} → ${fmt(r.s)}).`); }
  if (cats.length && r.s) ins.push(`Maior categoria: ${cats[0][0]}, com ${fmt(cats[0][1])} (${Math.round(cats[0][1] / r.s * 100)}% das saídas).`);
  if (gastos.length) ins.push(`Maior gasto: ${gastos[0].desc || gastos[0].cat}, ${fmt(gastos[0].valor)}.`);
  if (S.metaMensal) ins.push(r.saldo >= S.metaMensal ? `Meta mensal de ${fmt(S.metaMensal)} batida.` : `Meta mensal de ${fmt(S.metaMensal)} não atingida: faltaram ${fmt(S.metaMensal - r.saldo)}.`);
  const ap = soma(S.metas, g => soma(g.aportes.filter(x => x.data.startsWith(m)), x => x.valor));
  if (ap) ins.push(`Você destinou ${fmt(ap)} às metas de compra neste mês.`);
  if (m === mesAtual() && (r.pe || r.ps)) ins.push(`Mês em andamento: ainda há ${fmt(r.pe)} a receber e ${fmt(r.ps)} a pagar.`);
  return { r, cats, gastos, ins };
}

function vRel() {
  const { r, cats, gastos, ins } = dadosRelatorio(mes);
  if (!r.itens.length) return [seletorMes(), card(vazio('Sem lançamentos neste mês — nada para relatar.'))];
  const max = cats.length ? cats[0][1] : 1;
  return [seletorMes(),
    h('section', { class: 'card hero' }, h('small', null, `Fechamento de ${mesLabel(mes)}`), h('div', { class: 'big' }, fmt(r.saldo)),
      h('div', { class: 'duo' }, h('div', null, h('small', null, 'Entradas'), h('b', null, fmt(r.e))), h('div', null, h('small', null, 'Saídas'), h('b', null, fmt(r.s))))),
    card(h('h3', null, 'Resumo'), h('ul', { class: 'tips' }, ins.map(i => h('li', null, i)))),
    cats.length ? card(h('h3', null, 'Saídas por categoria'), cats.map(([c, v]) => h('div', { class: 'catrow' },
      h('div', { class: 'row' }, h('span', null, c), h('b', null, fmt(v))), barra(v / max * 100, 'out')))) : null,
    gastos.length ? card(h('h3', null, 'Maiores gastos'), gastos.map(linhaTx)) : null,
    S.metas.length ? card(h('h3', null, 'Metas de compra'), S.metas.map(g => { const c = metaCalc(g); return h('div', { class: 'catrow' },
      h('div', { class: 'row' }, h('span', null, g.nome), h('b', null, `${fmt(c.guardado)} / ${fmt(g.alvo)}`)), barra(c.pct, c.concluida ? 'ok' : '')); })) : null,
    h('div', { class: 'duo-btn noprint' },
      h('button', { class: 'btn', onclick: () => window.print() }, 'Imprimir / PDF'),
      h('button', { class: 'btn', onclick: exportarCSV }, 'Exportar planilha'))];
}

// Evita que um texto digitado vire fórmula ao abrir no Excel.
const csvCel = v => { let s = String(v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
function exportarCSV() {
  const linhas = [['Data', 'Tipo', 'Categoria', 'Descrição', 'Valor'].map(csvCel).join(';')];
  for (const x of resumoMes(mes).itens.sort((a, b) => a.data.localeCompare(b.data)))
    linhas.push([csvCel(x.data.split('-').reverse().join('/')), csvCel(x.tipo === 'in' ? 'Entrada' : 'Saída'), csvCel(x.cat), csvCel(x.desc),
      '"' + ((x.tipo === 'in' ? 1 : -1) * x.valor / 100).toFixed(2).replace('.', ',') + '"'].join(';'));
  baixar(`financeiro-${mes}.csv`, '﻿' + linhas.join('\r\n'), 'text/csv');
}

async function baixar(nome, conteudo, mime) {
  const file = new File([conteudo], nome, { type: mime });
  try {
    if (navigator.canShare && navigator.canShare({ files: [file] })) { await navigator.share({ files: [file], title: nome }); return; }
  } catch (e) { if (e.name === 'AbortError') return; }
  const url = URL.createObjectURL(file), a = h('a', { href: url, download: nome });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
}

/* ---------- Ajustes ---------- */
function vAj() {
  const lock = h('select', { onchange: ev => { S.cfg.autoLockMin = Number(ev.target.value); salvar(); armarOcioso(); aviso('Bloqueio automático atualizado'); } },
    [1, 2, 5, 15].map(n => h('option', { value: n, selected: S.cfg.autoLockMin === n }, n === 1 ? '1 minuto' : n + ' minutos')));
  const arq = h('input', { type: 'file', accept: 'application/json,.json', hidden: true, onchange: importar });
  return [
    card(h('h3', null, 'Importar extrato'),
      h('p', { class: 'muted' }, 'Baixe o extrato no app ou site do banco em OFX (preferível) ou CSV e importe aqui. Você confere tudo antes de entrar, e o que já existe não é duplicado. PDF não é aceito.'),
      botaoImportar('btn block')),
    card(h('h3', null, 'Lançamentos recorrentes'),
      h('p', { class: 'muted' }, 'São lançados sozinhos todo mês (salário, aluguel, assinaturas…). Para criar um, marque “Repetir todo mês” ao lançar.'),
      S.rec.length ? S.rec.map(r => h('div', { class: 'row line' },
        h('span', { class: 'tx-main' }, h('b', null, r.desc || r.cat), h('small', null, `Todo dia ${r.dia} · ${r.tipo === 'in' ? '+' : '−'} ${fmt(r.valor)}${r.ativo ? '' : ' · pausado'}`)),
        h('button', { class: 'link', onclick: () => { r.ativo = !r.ativo; if (r.ativo) { // ao reativar, não lança os meses em que ficou pausado
          for (let m = r.inicio; m < mesAtual(); m = addMes(m, 1)) S.recGerado[r.id + '|' + m] = true; gerarRecorrentes(); }
          salvar(); render(); } }, r.ativo ? 'pausar' : 'ativar'),
        h('button', { class: 'link danger', onclick: () => {
          if (!confirm('Excluir esta recorrência? Os lançamentos já feitos são mantidos.')) return;
          S.rec = S.rec.filter(x => x.id !== r.id); salvar(); render();
        } }, 'excluir'))) : vazio('Nenhuma recorrência.')),
    card(h('h3', null, 'Segurança'),
      campo('Bloquear após ficar sem uso por', lock, 'O app também bloqueia ao sair dele por esse tempo.'),
      h('button', { class: 'btn block', onclick: formSenha }, 'Trocar senha'),
      h('button', { class: 'btn block', onclick: bloquear }, 'Bloquear agora')),
    card(h('h3', null, 'Backup'),
      h('p', { class: 'muted' }, 'Os dados existem só neste aparelho. Faça backup de vez em quando e guarde o arquivo em local seguro (ele é cifrado com a sua senha atual).'),
      h('button', { class: 'btn block', onclick: () => fila.then(() => baixar(`financeiro-backup-${hoje()}.json`, localStorage.getItem(VAULT), 'application/json')) }, 'Exportar backup cifrado'),
      arq, h('button', { class: 'btn block', onclick: () => arq.click() }, 'Restaurar backup')),
    card(h('h3', null, 'Zona de perigo'),
      h('button', { class: 'btn danger block', onclick: () => {
        if (!confirm('Apagar TODOS os dados deste aparelho? Isso não pode ser desfeito.')) return;
        if (!confirm('Tem certeza? Sem um backup, os dados serão perdidos para sempre.')) return;
        fila.then(() => { localStorage.removeItem(VAULT); localStorage.removeItem(FAIL); bloquear(); });
      } }, 'Apagar todos os dados')),
    h('p', { class: 'muted small center' }, 'Meu Financeiro · funciona offline · nenhum dado sai do aparelho')];
}

function formSenha() {
  const atual = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const n1 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const n2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const err = h('p', { class: 'err' }), btn = h('button', { class: 'btn primary block', type: 'submit' }, 'Trocar senha');
  abrirSheet('Trocar senha', h('form', { onsubmit: async ev => {
    ev.preventDefault(); err.textContent = '';
    if (n1.value.length < 8) { err.textContent = 'A nova senha precisa de pelo menos 8 caracteres.'; return; }
    if (n1.value !== n2.value) { err.textContent = 'As senhas novas não são iguais.'; return; }
    btn.disabled = true;
    try {
      await fila;
      try { await decifrar(lerVault(), await derivar(atual.value, salt, iter)); }
      catch { err.textContent = 'Senha atual incorreta.'; return; }
      salt = crypto.getRandomValues(new Uint8Array(16)); iter = ITER;
      key = await derivar(n1.value, salt, iter);
      await salvar(); fecharSheet(); aviso('Senha alterada');
    } finally { btn.disabled = false; }
  } }, campo('Senha atual', atual), campo('Nova senha (mínimo 8 caracteres)', n1), campo('Repita a nova senha', n2), err, btn));
}

async function importar(ev) {
  const f = ev.target.files[0]; ev.target.value = '';
  if (!f) return;
  if (f.size > 20 * 1024 * 1024) { aviso('Arquivo grande demais para ser um backup.'); return; }
  let v;
  try { v = JSON.parse(await f.text()); } catch { v = null; }
  if (!vaultValido(v)) { aviso('Este arquivo não é um backup válido do Meu Financeiro.'); return; }
  const senha = h('input', { type: 'password', autocomplete: 'off', required: true });
  const err = h('p', { class: 'err' }), btn = h('button', { class: 'btn danger block', type: 'submit' }, 'Substituir dados por este backup');
  abrirSheet('Restaurar backup', h('form', { onsubmit: async e => {
    e.preventDefault(); err.textContent = ''; btn.disabled = true;
    try {
      const sal = unb64(v.salt), k = await derivar(senha.value, sal, v.iter);
      let dados;
      try { dados = await decifrar(v, k); } catch { err.textContent = 'Senha do backup incorreta.'; return; }
      await fila;
      key = k; salt = sal; iter = v.iter; S = normalizar(dados);
      gerarRecorrentes(); await salvar();
      fecharSheet(); mes = mesAtual(); ir('inicio'); aviso('Backup restaurado. A senha agora é a do backup.');
    } finally { btn.disabled = false; }
  } },
    h('p', { class: 'muted' }, 'Os dados atuais deste aparelho serão substituídos pelos do backup. Digite a senha que estava em uso quando o backup foi feito.'),
    campo('Senha do backup', senha), err, btn));
}

/* ---------- Importar extrato (OFX / CSV) ---------- */
const PAL_OUT = [
  ['Alimentação', /mercado|supermerc|padaria|restaur|ifood|lanch|pizza|burger|a[cç]ougue|hortifruti|atacad|caf[eé] /],
  ['Transporte', /uber|99 ?app|99pop|posto |combust|gasolina|estaciona|ped[aá]gio|metr[oô]|[oô]nibus|passagem/],
  ['Moradia', /aluguel|condom|iptu|imobili/],
  ['Contas', /energia|celesc|enel|cemig|copel|luz |[aá]gua|sanea|internet|claro|vivo|tim |telefon|g[aá]s /],
  ['Saúde', /farm[aá]c|drog|hospital|cl[ií]nica|m[eé]dic|dentista|laborat|unimed/],
  ['Assinaturas', /netflix|spotify|prime|disney|hbo|youtube|icloud|apple\.com|google one|assinatura/],
  ['Educação', /escola|faculdade|univers|curso|mensalidade|livraria/],
  ['Lazer', /cinema|ingresso|show |viagem|hotel|airbnb|steam|playstation/],
  ['Compras', /amazon|mercado ?livre|shopee|magalu|americanas|shein|aliexpress/]
];
const PAL_IN = [['Salário', /sal[aá]rio|folha|proventos/], ['Investimentos', /rendimento|juros|dividend|resgate|cdb/], ['Vendas', /venda/]];

// Categoria sugerida: primeiro o que você já usou para a mesma descrição, depois palavras-chave.
function chutarCat(tipo, desc) {
  const d = desc.toLowerCase();
  for (let i = S.tx.length - 1; i >= 0; i--) {
    const x = S.tx[i];
    if (x.tipo === tipo && x.desc.toLowerCase() === d && CATS[tipo].includes(x.cat)) return x.cat;
  }
  for (const [c, re] of tipo === 'in' ? PAL_IN : PAL_OUT) if (re.test(d + ' ')) return c;
  return 'Outros';
}

function parseSinal(str) {
  let s = String(str || '').trim();
  if (!s) return 0;
  const neg = /^\(.*\)$/.test(s) || s.includes('-') || /\d\s*D$/i.test(s);
  s = s.replace(/[^\d.,]/g, '');
  if (!s) return 0;
  const lc = s.lastIndexOf(','), ld = s.lastIndexOf('.');
  if (lc > -1 && ld > -1) s = lc > ld ? s.replace(/\./g, '').replace(',', '.') : s.replace(/,/g, '');
  else if (lc > -1) s = s.replace(',', '.');
  else if (!/\.\d{1,2}$/.test(s)) s = s.replace(/\./g, '');
  const n = Math.round(parseFloat(s) * 100);
  return Number.isFinite(n) && n < 1e13 ? (neg ? -n : n) : 0;
}
function parseData(s) {
  s = String(s || '').trim();
  let y, mo, d, m;
  if ((m = s.match(/^(\d{4})-?(\d{2})-?(\d{2})/))) [, y, mo, d] = m;
  else if ((m = s.match(/^(\d{1,2})[\/.-](\d{1,2})[\/.-](\d{4}|\d{2})(?!\d)/))) { d = m[1]; mo = m[2]; y = m[3].length === 2 ? '20' + m[3] : m[3]; }
  else return null;
  y = +y; mo = +mo; d = +d;
  if (y < 2000 || y > 2100 || mo < 1 || mo > 12 || d < 1 || d > ultimoDia(`${y}-${p2(mo)}`)) return null;
  return `${y}-${p2(mo)}-${p2(d)}`;
}
const limpar = s => String(s || '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/\s+/g, ' ').trim().slice(0, 80);

function lerOFX(txt) {
  const out = [];
  for (const b of txt.split(/<STMTTRN>/i).slice(1)) {
    const bloco = b.split(/<\/STMTTRN>/i)[0];
    const campo = n => { const m = bloco.match(new RegExp('<' + n + '>([^<\\r\\n]*)', 'i')); return m ? m[1].trim() : ''; };
    const data = parseData(campo('DTPOSTED')), valor = parseSinal(campo('TRNAMT'));
    if (data && valor) out.push({ data, valor, desc: limpar(campo('MEMO') || campo('NAME')), ext: campo('FITID').slice(0, 80) });
  }
  return out;
}

function lerCSV(txt) {
  const linhas = txt.replace(/^﻿/, '').split(/\r?\n/).filter(l => l.trim());
  if (!linhas.length) return [];
  const sep = [';', '\t', ','].map(c => [c, linhas[0].split(c).length]).sort((a, b) => b[1] - a[1])[0][0];
  const celulas = l => {
    const out = []; let cur = '', q = false;
    for (let i = 0; i < l.length; i++) {
      const ch = l[i];
      if (q) { if (ch === '"') { if (l[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += ch; }
      else if (ch === '"') q = true;
      else if (ch === sep) { out.push(cur); cur = ''; }
      else cur += ch;
    }
    out.push(cur); return out;
  };
  const rows = linhas.map(celulas);
  const norm = s => String(s).toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').trim();
  const hi = rows.findIndex(r => r.some(c => /^(data|date)/.test(norm(c))));
  let iData, iDesc, iValor, iCred = -1, iDeb = -1, inicio = 0;
  if (hi >= 0) {
    const hd = rows[hi].map(norm); inicio = hi + 1;
    iData = hd.findIndex(c => /^(data|date)/.test(c));
    iDesc = hd.findIndex((c, i) => i !== iData && /descri|histor|lancamento|title|titulo|estabelec|memo|detalhe/.test(c));
    iValor = hd.findIndex(c => /^(valor|amount|quantia|montante)/.test(c));
    iCred = hd.findIndex(c => /credito|entrada/.test(c)); iDeb = hd.findIndex(c => /debito|saida/.test(c));
  } else { // sem cabeçalho: deduz pelas células da primeira linha
    const r = rows[0];
    iData = r.findIndex(c => parseData(c));
    iValor = r.findLastIndex((c, i) => i !== iData && /^[\s\-+(R$]*[\d.,]+\)?$/.test(c.trim()) && parseSinal(c));
    iDesc = r.reduce((best, c, i) => i !== iData && i !== iValor && /[a-zA-Z]/.test(c) && (best < 0 || c.length > r[best].length) ? i : best, -1);
  }
  if (iData < 0 || (iValor < 0 && iCred < 0 && iDeb < 0)) return [];
  const out = [];
  for (const r of rows.slice(inicio)) {
    const data = parseData(r[iData]);
    const valor = iValor >= 0 ? parseSinal(r[iValor]) : Math.abs(parseSinal(r[iCred])) - Math.abs(parseSinal(r[iDeb]));
    const desc = limpar(iDesc >= 0 ? r[iDesc] : '');
    if (!data || !valor || /^saldo\b/i.test(desc)) continue;
    out.push({ data, valor, desc, ext: '' });
  }
  return out;
}

async function importarExtrato(ev) {
  const f = ev.target.files[0]; ev.target.value = '';
  if (!f) return;
  if (f.size > 5 * 1024 * 1024) { aviso('Arquivo grande demais (máximo 5 MB).'); return; }
  if (/\.pdf$/i.test(f.name) || f.type === 'application/pdf') { aviso('PDF não é aceito. Exporte o extrato em OFX ou CSV.'); return; }
  const buf = await f.arrayBuffer();
  let txt;
  try { txt = new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch { txt = new TextDecoder('windows-1252').decode(buf); }
  const itens = (/<STMTTRN>/i.test(txt) ? lerOFX(txt) : lerCSV(txt)).slice(0, 2000);
  if (!itens.length) { aviso('Não encontrei lançamentos neste arquivo. Use um extrato em OFX ou CSV.'); return; }
  previaExtrato(itens);
}

function previaExtrato(itens) {
  let inverter = false;
  const lista = h('div', { class: 'imp-list' }), btn = h('button', { class: 'btn primary block', type: 'button' });
  const resumo = h('p', { class: 'muted' });
  const preparar = () => {
    for (const it of itens) {
      const v = inverter ? -it.valor : it.valor;
      it.tipo = v > 0 ? 'in' : 'out'; it.abs = Math.abs(v);
      it.dup = S.tx.some(x => (it.ext && x.ext === it.ext) ||
        (x.data === it.data && x.valor === it.abs && x.tipo === it.tipo && x.desc.toLowerCase() === it.desc.toLowerCase()));
      it.sel = !it.dup; it.cat = chutarCat(it.tipo, it.desc);
    }
  };
  const contar = () => {
    const n = itens.filter(i => i.sel).length, d = itens.filter(i => i.dup).length;
    btn.textContent = n ? `Importar ${n} ${n === 1 ? 'lançamento' : 'lançamentos'}` : 'Nada selecionado'; btn.disabled = !n;
    resumo.textContent = `${itens.length} encontrados` + (d ? ` · ${d} já ${d === 1 ? 'existe' : 'existem'} no app (desmarcados)` : '') + '. Confira as categorias antes de importar.';
  };
  const desenhar = () => {
    lista.replaceChildren(...itens.map(it => h('div', { class: 'imp' },
      h('input', { type: 'checkbox', checked: it.sel, 'aria-label': 'Importar ' + it.desc, onchange: ev => { it.sel = ev.target.checked; contar(); } }),
      h('div', { class: 'tx-main' }, h('b', null, it.desc || 'Sem descrição'),
        h('small', null, it.data.split('-').reverse().join('/'), it.dup ? ' · já existe' : '')),
      h('div', { class: 'imp-r' },
        h('span', { class: 'tx-val ' + it.tipo }, (it.tipo === 'in' ? '+ ' : '− ') + fmt(it.abs)),
        h('select', { 'aria-label': 'Categoria', onchange: ev => { it.cat = ev.target.value; } },
          CATS[it.tipo].map(c => h('option', { value: c, selected: c === it.cat }, c)))))));
    contar();
  };
  btn.addEventListener('click', () => {
    const sel = itens.filter(i => i.sel);
    for (const it of sel) S.tx.push({ id: uid(), tipo: it.tipo, valor: it.abs, desc: it.desc, cat: it.cat, data: it.data, recId: null, ext: it.ext || null });
    salvar(); fecharSheet();
    mes = sel.reduce((m, i) => i.data > m ? i.data : m, '').slice(0, 7); filtro = 'todos'; ir('lanc');
    aviso(`${sel.length} ${sel.length === 1 ? 'lançamento importado' : 'lançamentos importados'}`);
  });
  preparar(); desenhar();
  abrirSheet('Importar extrato', h('div', null, resumo,
    h('label', { class: 'check' }, h('input', { type: 'checkbox', onchange: ev => { inverter = ev.target.checked; preparar(); desenhar(); } }),
      h('span', null, 'Inverter entradas e saídas (use em fatura de cartão, quando as compras aparecem como entrada)')),
    lista, btn));
}

function botaoImportar(cls) {
  const arq = h('input', { type: 'file', hidden: true, onchange: importarExtrato } /* sem "accept": o iPhone bloqueia a escolha de .ofx quando há filtro */);
  return [arq, h('button', { class: cls, onclick: () => arq.click() }, 'Importar extrato')];
}

/* ---------- navegação ---------- */
function ir(t) { tab = t; render(); window.scrollTo(0, 0); }
function render() {
  if (!S) return;
  $('#titulo').textContent = TITULOS[tab];
  for (const b of document.querySelectorAll('.tabs button')) b.classList.toggle('on', b.dataset.tab === tab);
  $('#fab').hidden = !(tab === 'inicio' || tab === 'lanc');
  const v = { inicio: vInicio, lanc: vLanc, metas: vMetas, rel: vRel, aj: vAj }[tab]();
  $('#view').replaceChildren(...v.flat().filter(Boolean));
}

/* ---------- inicialização ---------- */
function iniciar() {
  if (!window.isSecureContext || !crypto.subtle) {
    document.body.replaceChildren(h('p', { class: 'empty' }, 'Este app precisa ser aberto por um endereço seguro (https) para proteger seus dados.'));
    return;
  }
  $('#lock-form').addEventListener('submit', enviarLock);
  $('#btn-lock').addEventListener('click', bloquear);
  $('#fab').addEventListener('click', () => formTx());
  $('#sheet-close').addEventListener('click', fecharSheet);
  $('#sheet').addEventListener('click', ev => { if (ev.target === ev.currentTarget) fecharSheet(); });
  for (const b of document.querySelectorAll('.tabs button')) b.addEventListener('click', () => ir(b.dataset.tab));
  for (const ev of ['pointerdown', 'keydown']) document.addEventListener(ev, armarOcioso, { passive: true });
  document.addEventListener('visibilitychange', () => {
    if (!S) return;
    if (document.hidden) oculto = Date.now();
    else if (oculto && Date.now() - oculto > S.cfg.autoLockMin * 60000) bloquear();
  });
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  mostrarLock();
}
iniciar();
