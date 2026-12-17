'use strict';
const byId = id => document.getElementById(id);
const controls = [...document.querySelectorAll('.control')];
const selects = [...document.querySelectorAll('select')];
const search = byId('search');
const canonical = text => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().trim();
const titles = controls.map(item => canonical(item.dataset.checkId + ' ' + item.querySelector('.title').textContent));
function filter() {
  const tokens = canonical(search.value).split(/\s+/);
  let count = 0;
  controls.forEach((item, i) => {
    item.hidden = !tokens.every(word => titles[i].includes(word)) ||
      selects.some(field => field.value && item.dataset[field.dataset.key] !== field.value);
    if (!item.hidden) count++;
  });
  for (const family of document.querySelectorAll('.family')) {
    family.hidden = !family.querySelector('.control:not([hidden])');
  }
  byId('matches').textContent = count + ' / ' + controls.length + ' contrôles affichés';
}
function reset() {
  search.value = '';
  for (const field of selects) field.value = '';
  filter();
}
function reveal(hash) {
  const target = byId(hash.slice(1));
  if (!target) return;
  if (target.hidden) reset();
  if (target.matches('details')) target.open = true;
}
document.addEventListener('click', event => {
  const link = event.target.closest('a[href^="#"]');
  if (!link) return;
  reveal(link.hash);
  if (window !== window.top) {
    event.preventDefault();
    byId(link.hash.slice(1))?.scrollIntoView();
  }
});
window.addEventListener('hashchange', () => reveal(location.hash));
search.oninput = filter;
for (const field of selects) field.onchange = filter;
byId('reset').onclick = reset;
byId('expand').onclick = () => controls.forEach(item => { if (!item.hidden) item.open = true; });
byId('collapse').onclick = () => document.querySelectorAll('#controles details').forEach(item => item.open = false);
byId('print').onclick = () => window.print();
let closed;
window.addEventListener('beforeprint', () => {
  if (closed) return;
  closed = [...document.querySelectorAll('details:not([open])')];
  closed.forEach(item => item.open = true);
  for (const item of document.querySelectorAll('[hidden]')) item.classList.add('print-hidden');
  for (const item of document.querySelectorAll('.print-hidden')) item.hidden = false;
});
window.addEventListener('afterprint', () => {
  for (const item of closed || []) item.open = false;
  closed = null;
  for (const item of document.querySelectorAll('.print-hidden')) {
    item.hidden = true;
    item.classList.remove('print-hidden');
  }
});
byId('filters').hidden = byId('print').hidden = false;
filter();
reveal(location.hash);
